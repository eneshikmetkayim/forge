//! Pure-safe PostgreSQL authentication primitives:
//! - RFC 5802 / RFC 7677 **`SCRAM-SHA-256`** client state machine backed by
//!   [`forge_foundation::fill_os_random_bytes`] (fail-closed OS CSPRNG) and
//!   audited `forge-security` SHA-256 / HMAC-SHA256 / PBKDF2-HMAC-SHA256 /
//!   constant-time verification primitives.
//! - Legacy PostgreSQL **`AuthenticationMD5Password`** (`"md5" + hex(md5(hex(md5(password + user)) + salt))`).
//! - Strict RFC 4648 standard Base64 encoder/decoder.

use forge_foundation::{ForgeError, Result, fill_os_random_bytes};
use forge_security::{
    SHA256_DIGEST_LEN, SecretString, Zeroizing, ct_eq_bytes, encode_hex_lower, hmac_sha256,
    pbkdf2_hmac_sha256, sha256,
};

use crate::ERR_DATA_PG_AUTH;

/// SASL mechanism name for PostgreSQL `SCRAM-SHA-256` authentication (RFC 7677).
pub const SCRAM_SHA_256_MECHANISM: &str = "SCRAM-SHA-256";

/// Number of OS CSPRNG random bytes used for the SCRAM client nonce
/// (encodes to 24 Base64 ASCII characters).
pub const SCRAM_CLIENT_NONCE_BYTES: usize = 18;

/// Maximum permitted SCRAM PBKDF2 iteration count to guard against CPU-exhaustion `DoS`
/// from a hostile or misconfigured server.
pub const MAX_SCRAM_ITERATIONS: u32 = 1_000_000;

/// Pure-safe RFC 5802 / RFC 7677 `SCRAM-SHA-256` client state machine.
///
/// The client nonce is generated exclusively from [`fill_os_random_bytes`]
/// (fail-closed — no PRNG, timestamp, or counter fallback), all intermediate key
/// material is held in [`Zeroizing`] buffers, and the server's final signature
/// is verified in constant time via [`ct_eq_bytes`].
pub struct ScramClient {
    password: SecretString,
    client_nonce: String,
    client_first_bare: String,
    expected_server_signature: Option<Zeroizing<[u8; SHA256_DIGEST_LEN]>>,
    completed: bool,
}

impl ScramClient {
    /// Initializes a new `SCRAM-SHA-256` client handshake using OS CSPRNG entropy
    /// for the 18-byte (24-character Base64) client nonce.
    ///
    /// # Errors
    ///
    /// Returns an error (fail-closed) if [`fill_os_random_bytes`] fails to obtain
    /// OS entropy.
    pub fn new(password: SecretString) -> Result<Self> {
        let mut raw_nonce = [0_u8; SCRAM_CLIENT_NONCE_BYTES];
        fill_os_random_bytes(&mut raw_nonce)?;
        let client_nonce = encode_base64(&raw_nonce);
        Ok(Self::from_nonce_and_user(password, client_nonce, ""))
    }

    pub(crate) fn from_nonce_and_user(
        password: SecretString,
        client_nonce: String,
        sasl_user: &str,
    ) -> Self {
        let escaped_user = escape_sasl_username(sasl_user);
        let client_first_bare = format!("n={escaped_user},r={client_nonce}");
        Self {
            password,
            client_nonce,
            client_first_bare,
            expected_server_signature: None,
            completed: false,
        }
    }

    /// Returns the client nonce generated for this handshake.
    pub fn client_nonce(&self) -> &str {
        &self.client_nonce
    }

    /// Builds the RFC 5802 `client-first-message` (`n,,n=,r=<nonce>`).
    pub fn client_first_message(&self) -> String {
        format!("n,,{}", self.client_first_bare)
    }

    /// Processes the server's `server-first-message` (`r=...,s=...,i=...`),
    /// derives `SaltedPassword`, `ClientProof`, and `ExpectedServerSignature`,
    /// and returns the `client-final-message` (`c=biws,r=...,p=...`).
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_PG_AUTH`] if:
    /// - The state machine is out of order (already processed `server-first-message`).
    /// - `server_first` is not valid UTF-8 or has malformed/duplicate SCRAM attributes.
    /// - The server nonce does not start with the client's nonce or adds no server entropy.
    /// - The salt is empty or invalid Base64.
    /// - `iterations < 1` or `iterations > MAX_SCRAM_ITERATIONS`.
    pub fn handle_server_first(&mut self, server_first: &[u8]) -> Result<String> {
        if self.expected_server_signature.is_some() || self.completed {
            return Err(auth_error(
                "unexpected SCRAM-SHA-256 server-first-message out of order",
            ));
        }

        let server_first_str = core::str::from_utf8(server_first)
            .map_err(|err| auth_error(format!("SCRAM server-first-message is not UTF-8: {err}")))?;
        let parsed = parse_server_first_message(server_first_str)?;

        if !parsed.nonce.starts_with(&self.client_nonce)
            || parsed.nonce.len() <= self.client_nonce.len()
        {
            return Err(auth_error(
                "SCRAM server-first-message nonce does not extend the client nonce",
            ));
        }

        if parsed.iterations == 0 || parsed.iterations > MAX_SCRAM_ITERATIONS {
            return Err(auth_error(format!(
                "SCRAM iteration count {} is outside allowed range 1..={MAX_SCRAM_ITERATIONS}",
                parsed.iterations
            )));
        }

        let salt = decode_base64(parsed.salt_b64)
            .map_err(|err| auth_error(format!("invalid SCRAM salt Base64: {err}")))?;
        if salt.is_empty() {
            return Err(auth_error("SCRAM server salt must not be empty"));
        }

        let salted_password = pbkdf2_hmac_sha256(
            self.password.expose_secret().as_bytes(),
            &salt,
            parsed.iterations,
            SHA256_DIGEST_LEN,
        )?;
        let client_key = Zeroizing::new(hmac_sha256(salted_password.as_slice(), b"Client Key")?);
        let stored_key = sha256(client_key.as_slice());

        // "biws" == Base64("n,,") per RFC 5802 §5.1.
        let client_final_without_proof = format!("c=biws,r={}", parsed.nonce);
        let auth_message = format!(
            "{},{server_first_str},{client_final_without_proof}",
            self.client_first_bare
        );

        let client_signature = hmac_sha256(&stored_key, auth_message.as_bytes())?;
        let mut client_proof = Zeroizing::new([0_u8; SHA256_DIGEST_LEN]);
        for idx in 0..SHA256_DIGEST_LEN {
            client_proof[idx] = client_key[idx] ^ client_signature[idx];
        }

        let server_key = Zeroizing::new(hmac_sha256(salted_password.as_slice(), b"Server Key")?);
        let expected_server_sig =
            Zeroizing::new(hmac_sha256(server_key.as_slice(), auth_message.as_bytes())?);
        self.expected_server_signature = Some(expected_server_sig);

        let proof_b64 = encode_base64(client_proof.as_slice());
        Ok(format!("{client_final_without_proof},p={proof_b64}"))
    }

    /// Verifies the server's `server-final-message` (`v=<server-sig-b64>`) in
    /// constant time via [`ct_eq_bytes`].
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_PG_AUTH`] if the server returned an error (`e=...`),
    /// the message is malformed, or the server signature does not match in
    /// constant time.
    pub fn verify_server_final(&mut self, server_final: &[u8]) -> Result<()> {
        let Some(expected) = self.expected_server_signature.as_ref() else {
            return Err(auth_error(
                "unexpected SCRAM-SHA-256 server-final-message before server-first-message",
            ));
        };
        if self.completed {
            return Err(auth_error("SCRAM-SHA-256 handshake already completed"));
        }

        let server_final_str = core::str::from_utf8(server_final)
            .map_err(|err| auth_error(format!("SCRAM server-final-message is not UTF-8: {err}")))?;

        let mut verifier_b64: Option<&str> = None;
        for part in server_final_str.split(',') {
            if let Some(err_val) = part.strip_prefix("e=") {
                return Err(auth_error(format!(
                    "SCRAM-SHA-256 server reported authentication error: {err_val}"
                )));
            }
            if let Some(v_val) = part.strip_prefix("v=") {
                if verifier_b64.is_some() {
                    return Err(auth_error(
                        "duplicate 'v=' attribute in SCRAM server-final-message",
                    ));
                }
                verifier_b64 = Some(v_val);
            }
        }

        let Some(v_b64) = verifier_b64 else {
            return Err(auth_error(
                "missing 'v=' server signature in SCRAM server-final-message",
            ));
        };

        let received_sig = decode_base64(v_b64)
            .map_err(|err| auth_error(format!("invalid SCRAM server signature Base64: {err}")))?;
        if received_sig.len() != SHA256_DIGEST_LEN
            || !ct_eq_bytes(&received_sig, expected.as_slice())
        {
            return Err(auth_error(
                "SCRAM-SHA-256 server signature verification failed (possible tampering or MITM)",
            ));
        }

        self.completed = true;
        Ok(())
    }

    /// Returns `true` once the server's final proof has been verified.
    pub const fn is_completed(&self) -> bool {
        self.completed
    }
}

struct ParsedServerFirst<'a> {
    nonce: &'a str,
    salt_b64: &'a str,
    iterations: u32,
}

fn parse_server_first_message(msg: &str) -> Result<ParsedServerFirst<'_>> {
    let mut nonce: Option<&str> = None;
    let mut salt_b64: Option<&str> = None;
    let mut iterations: Option<u32> = None;

    for part in msg.split(',') {
        if let Some(r_val) = part.strip_prefix("r=") {
            if nonce.is_some() {
                return Err(auth_error(
                    "duplicate 'r=' nonce in SCRAM server-first-message",
                ));
            }
            if r_val.is_empty() || r_val.as_bytes().contains(&0) {
                return Err(auth_error(
                    "invalid 'r=' nonce in SCRAM server-first-message",
                ));
            }
            nonce = Some(r_val);
        } else if let Some(s_val) = part.strip_prefix("s=") {
            if salt_b64.is_some() {
                return Err(auth_error(
                    "duplicate 's=' salt in SCRAM server-first-message",
                ));
            }
            salt_b64 = Some(s_val);
        } else if let Some(i_val) = part.strip_prefix("i=") {
            if iterations.is_some() {
                return Err(auth_error(
                    "duplicate 'i=' iteration count in SCRAM server-first-message",
                ));
            }
            if i_val.is_empty() || !i_val.bytes().all(|b| b.is_ascii_digit()) {
                return Err(auth_error(format!(
                    "invalid 'i=' iteration count in SCRAM server-first-message: '{i_val}'"
                )));
            }
            let parsed_i = i_val.parse::<u32>().map_err(|_| {
                auth_error(format!(
                    "SCRAM iteration count '{i_val}' overflows u32 range"
                ))
            })?;
            iterations = Some(parsed_i);
        } else if part.starts_with("m=") {
            return Err(auth_error(
                "unsupported mandatory SCRAM extension ('m=') in server-first-message",
            ));
        }
    }

    let Some(nonce) = nonce else {
        return Err(auth_error(
            "missing 'r=' nonce in SCRAM server-first-message",
        ));
    };
    let Some(salt_b64) = salt_b64 else {
        return Err(auth_error(
            "missing 's=' salt in SCRAM server-first-message",
        ));
    };
    let Some(iterations) = iterations else {
        return Err(auth_error(
            "missing 'i=' iteration count in SCRAM server-first-message",
        ));
    };

    Ok(ParsedServerFirst {
        nonce,
        salt_b64,
        iterations,
    })
}

fn escape_sasl_username(user: &str) -> String {
    let mut out = String::with_capacity(user.len());
    for ch in user.chars() {
        match ch {
            '=' => out.push_str("=3D"),
            ',' => out.push_str("=2C"),
            other => out.push(other),
        }
    }
    out
}

/// Computes the legacy PostgreSQL `AuthenticationMD5Password` response string:
/// `"md5" + hex(md5(hex(md5(password + user)) + salt))`.
///
/// Provided solely for interoperability with legacy PostgreSQL servers using
/// `md5` authentication; modern deployments should use `SCRAM-SHA-256`.
pub fn compute_pg_md5_password(user: &str, password: &SecretString, salt: [u8; 4]) -> String {
    let mut inner_input = Zeroizing::new(Vec::with_capacity(
        password.len().saturating_add(user.len()),
    ));
    inner_input.extend_from_slice(password.expose_secret().as_bytes());
    inner_input.extend_from_slice(user.as_bytes());

    let inner_digest = md5_rfc1321(&inner_input);
    let inner_hex = Zeroizing::new(encode_hex_lower(&inner_digest));

    let mut outer_input = Zeroizing::new(Vec::with_capacity(inner_hex.len() + 4));
    outer_input.extend_from_slice(inner_hex.as_bytes());
    outer_input.extend_from_slice(&salt);

    let outer_digest = md5_rfc1321(&outer_input);
    format!("md5{}", encode_hex_lower(&outer_digest))
}

const MD5_SHIFTS: [u32; 64] = [
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9,
    14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10, 15,
    21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
];

const MD5_K: [u32; 64] = [
    0xd76a_a478,
    0xe8c7_b756,
    0x2420_70db,
    0xc1bd_ceee,
    0xf57c_0faf,
    0x4787_c62a,
    0xa830_4613,
    0xfd46_9501,
    0x6980_98d8,
    0x8b44_f7af,
    0xffff_5bb1,
    0x895c_d7be,
    0x6b90_1122,
    0xfd98_7193,
    0xa679_438e,
    0x49b4_0821,
    0xf61e_2562,
    0xc040_b340,
    0x265e_5a51,
    0xe9b6_c7aa,
    0xd62f_105d,
    0x0244_1453,
    0xd8a1_e681,
    0xe7d3_fbc8,
    0x21e1_cde6,
    0xc337_07d6,
    0xf4d5_0d87,
    0x455a_14ed,
    0xa9e3_e905,
    0xfcef_a3f8,
    0x676f_02d9,
    0x8d2a_4c8a,
    0xfffa_3942,
    0x8771_f681,
    0x6d9d_6122,
    0xfde5_380c,
    0xa4be_ea44,
    0x4bde_cfa9,
    0xf6bb_4b60,
    0xbebf_bc70,
    0x289b_7ec6,
    0xeaa1_27fa,
    0xd4ef_3085,
    0x0488_1d05,
    0xd9d4_d039,
    0xe6db_99e5,
    0x1fa2_7cf8,
    0xc4ac_5665,
    0xf429_2244,
    0x432a_ff97,
    0xab94_23a7,
    0xfc93_a039,
    0x655b_59c3,
    0x8f0c_cc92,
    0xffef_f47d,
    0x8584_5dd1,
    0x6fa8_7e4f,
    0xfe2c_e6e0,
    0xa301_4314,
    0x4e08_11a1,
    0xf753_7e82,
    0xbd3a_f235,
    0x2ad7_d2bb,
    0xeb86_d391,
];

/// Pure-safe RFC 1321 MD5 digest used exclusively for legacy PostgreSQL
/// `AuthenticationMD5Password` wire interoperability.
pub(crate) fn md5_rfc1321(input: &[u8]) -> [u8; 16] {
    let bit_len = (input.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(input.len() + 72);
    padded.extend_from_slice(input);
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_le_bytes());

    let mut a0: u32 = 0x6745_2301;
    let mut b0: u32 = 0xefcd_ab89;
    let mut c0: u32 = 0x98ba_dcfe;
    let mut d0: u32 = 0x1032_5476;

    for chunk in padded.as_chunks::<64>().0 {
        let mut words = [0_u32; 16];
        for (idx, word) in words.iter_mut().enumerate() {
            let base = idx * 4;
            *word = u32::from_le_bytes([
                chunk[base],
                chunk[base + 1],
                chunk[base + 2],
                chunk[base + 3],
            ]);
        }

        let (mut reg_a, mut reg_b, mut reg_c, mut reg_d) = (a0, b0, c0, d0);
        for round in 0..64 {
            let (func_val, word_idx) = match round {
                0..=15 => ((reg_b & reg_c) | ((!reg_b) & reg_d), round),
                16..=31 => ((reg_d & reg_b) | ((!reg_d) & reg_c), (5 * round + 1) % 16),
                32..=47 => (reg_b ^ reg_c ^ reg_d, (3 * round + 5) % 16),
                _ => (reg_c ^ (reg_b | (!reg_d)), (7 * round) % 16),
            };
            let temp = reg_d;
            reg_d = reg_c;
            reg_c = reg_b;
            let sum = reg_a
                .wrapping_add(func_val)
                .wrapping_add(MD5_K[round])
                .wrapping_add(words[word_idx]);
            reg_b = reg_b.wrapping_add(sum.rotate_left(MD5_SHIFTS[round]));
            reg_a = temp;
        }

        a0 = a0.wrapping_add(reg_a);
        b0 = b0.wrapping_add(reg_b);
        c0 = c0.wrapping_add(reg_c);
        d0 = d0.wrapping_add(reg_d);
    }

    let mut digest = [0_u8; 16];
    digest[0..4].copy_from_slice(&a0.to_le_bytes());
    digest[4..8].copy_from_slice(&b0.to_le_bytes());
    digest[8..12].copy_from_slice(&c0.to_le_bytes());
    digest[12..16].copy_from_slice(&d0.to_le_bytes());
    digest
}

/// Encodes `input` as canonical RFC 4648 standard Base64 with `=` padding.
pub fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let (chunks, rem) = input.as_chunks::<3>();
    for chunk in chunks {
        let n = (u32::from(chunk[0]) << 16) | (u32::from(chunk[1]) << 8) | u32::from(chunk[2]);
        out.push(char::from(TABLE[((n >> 18) & 0x3f) as usize]));
        out.push(char::from(TABLE[((n >> 12) & 0x3f) as usize]));
        out.push(char::from(TABLE[((n >> 6) & 0x3f) as usize]));
        out.push(char::from(TABLE[(n & 0x3f) as usize]));
    }

    match rem.len() {
        1 => {
            let n = u32::from(rem[0]) << 16;
            out.push(char::from(TABLE[((n >> 18) & 0x3f) as usize]));
            out.push(char::from(TABLE[((n >> 12) & 0x3f) as usize]));
            out.push('=');
            out.push('=');
        }
        2 => {
            let n = (u32::from(rem[0]) << 16) | (u32::from(rem[1]) << 8);
            out.push(char::from(TABLE[((n >> 18) & 0x3f) as usize]));
            out.push(char::from(TABLE[((n >> 12) & 0x3f) as usize]));
            out.push(char::from(TABLE[((n >> 6) & 0x3f) as usize]));
            out.push('=');
        }
        _ => {}
    }

    out
}

/// Decodes canonical RFC 4648 standard Base64 with strict padding and non-zero
/// trailing bit rejection.
///
/// # Errors
///
/// Returns [`ERR_DATA_PG_AUTH`] if `input` has an invalid length, illegal
/// characters, misplaced padding, or non-zero unused padding bits.
pub fn decode_base64(input: &str) -> Result<Vec<u8>> {
    let bytes = input.as_bytes();
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    if !bytes.len().is_multiple_of(4) {
        return Err(auth_error("Base64 input length must be a multiple of 4"));
    }

    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    let total_chunks = bytes.len() / 4;
    for (chunk_idx, chunk) in bytes.as_chunks::<4>().0.iter().enumerate() {
        let is_last = chunk_idx + 1 == total_chunks;
        let v0 = decode_b64_char(chunk[0])?;
        let v1 = decode_b64_char(chunk[1])?;

        match (chunk[2], chunk[3]) {
            (b'=', b'=') => {
                if !is_last {
                    return Err(auth_error("Base64 padding '=' found before final block"));
                }
                if (v1 & 0x0f) != 0 {
                    return Err(auth_error("non-canonical trailing bits in Base64 padding"));
                }
                out.push((v0 << 2) | (v1 >> 4));
            }
            (b'=', _) => {
                return Err(auth_error("malformed Base64 padding sequence"));
            }
            (c2, b'=') => {
                if !is_last {
                    return Err(auth_error("Base64 padding '=' found before final block"));
                }
                let v2 = decode_b64_char(c2)?;
                if (v2 & 0x03) != 0 {
                    return Err(auth_error("non-canonical trailing bits in Base64 padding"));
                }
                out.push((v0 << 2) | (v1 >> 4));
                out.push((v1 << 4) | (v2 >> 2));
            }
            (c2, c3) => {
                let v2 = decode_b64_char(c2)?;
                let v3 = decode_b64_char(c3)?;
                out.push((v0 << 2) | (v1 >> 4));
                out.push((v1 << 4) | (v2 >> 2));
                out.push((v2 << 6) | v3);
            }
        }
    }

    Ok(out)
}

fn decode_b64_char(byte: u8) -> Result<u8> {
    match byte {
        b'A'..=b'Z' => Ok(byte - b'A'),
        b'a'..=b'z' => Ok(byte - b'a' + 26),
        b'0'..=b'9' => Ok(byte - b'0' + 52),
        b'+' => Ok(62),
        b'/' => Ok(63),
        _ => Err(auth_error(format!(
            "invalid Base64 character byte: 0x{byte:02x}"
        ))),
    }
}

pub(crate) fn auth_error(message: impl Into<String>) -> ForgeError {
    ForgeError::new(ERR_DATA_PG_AUTH, message)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc_7677_section_3_scram_sha_256_known_answer_vector() -> Result<()> {
        let mut client = ScramClient::from_nonce_and_user(
            SecretString::new("pencil"),
            "rOprNGfwEbeRWgbNEkqO".to_owned(),
            "user",
        );
        assert_eq!(
            client.client_first_message(),
            "n,,n=user,r=rOprNGfwEbeRWgbNEkqO"
        );

        let server_first =
            b"r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096";
        let client_final = client.handle_server_first(server_first)?;
        assert_eq!(
            client_final,
            "c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ="
        );

        let server_final = b"v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=";
        client.verify_server_final(server_final)?;
        assert!(client.is_completed());
        Ok(())
    }

    #[test]
    fn scram_rejects_tampered_server_signature_and_bad_parameters() -> Result<()> {
        // Nonce generated via OS CSPRNG produces 24-char Base64 and unique nonces.
        let c1 = ScramClient::new(SecretString::new("pw"))?;
        let c2 = ScramClient::new(SecretString::new("pw"))?;
        assert_eq!(c1.client_nonce().len(), 24);
        assert_ne!(c1.client_nonce(), c2.client_nonce());
        assert!(c1.client_first_message().starts_with("n,,n=,r="));

        // Server nonce not extending client nonce must be rejected.
        let mut bad_nonce = ScramClient::from_nonce_and_user(
            SecretString::new("pencil"),
            "clientnonce".to_owned(),
            "",
        );
        assert!(
            bad_nonce
                .handle_server_first(b"r=wrongprefix123,s=AAAA,i=4096")
                .is_err()
        );
        assert!(
            bad_nonce
                .handle_server_first(b"r=clientnonce,s=AAAA,i=4096")
                .is_err()
        );

        // Zero or excessive iterations must be rejected.
        assert!(
            bad_nonce
                .handle_server_first(b"r=clientnonceXYZ,s=AAAA,i=0")
                .is_err()
        );
        assert!(
            bad_nonce
                .handle_server_first(b"r=clientnonceXYZ,s=AAAA,i=1000001")
                .is_err()
        );

        // Tampered server signature must fail constant-time check.
        let mut tampered = ScramClient::from_nonce_and_user(
            SecretString::new("pencil"),
            "rOprNGfwEbeRWgbNEkqO".to_owned(),
            "user",
        );
        let _ = tampered.handle_server_first(
            b"r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096",
        )?;
        let res = tampered.verify_server_final(b"v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G5=");
        assert!(res.is_err());
        if let Err(err) = res {
            assert_eq!(err.code(), ERR_DATA_PG_AUTH);
        }
        Ok(())
    }

    #[test]
    fn rfc_1321_md5_vectors_and_pg_md5_password() {
        let vectors = [
            ("", "d41d8cd98f00b204e9800998ecf8427e"),
            ("a", "0cc175b9c0f1b6a831c399e269772661"),
            ("abc", "900150983cd24fb0d6963f7d28e17f72"),
            ("message digest", "f96b697d7cb7938d525a2f31aaf161d0"),
            (
                "abcdefghijklmnopqrstuvwxyz",
                "c3fcd3d76192e4007dfb496cca67e13b",
            ),
            (
                "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
                "d174ab98d277d9f5a5611c2c9f419d9f",
            ),
            (
                "12345678901234567890123456789012345678901234567890123456789012345678901234567890",
                "57edf4a22be3c955ac49da2e2107b67a",
            ),
        ];
        for (input, expected) in vectors {
            assert_eq!(encode_hex_lower(&md5_rfc1321(input.as_bytes())), expected);
        }

        let pw = SecretString::new("pencil");
        let resp = compute_pg_md5_password("postgres", &pw, [0x01, 0x02, 0x03, 0x04]);
        assert!(resp.starts_with("md5"));
        assert_eq!(resp.len(), 35);
    }

    #[test]
    fn rfc_4648_base64_vectors_and_strict_validation() -> Result<()> {
        let vectors = [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ];
        for (plain, encoded) in vectors {
            assert_eq!(encode_base64(plain.as_bytes()), encoded);
            assert_eq!(decode_base64(encoded)?, plain.as_bytes());
        }
        assert!(decode_base64("Zg=").is_err());
        assert!(decode_base64("Zh==").is_err()); // non-canonical trailing bits
        assert!(decode_base64("Zg==AAAA").is_err()); // padding before final block
        assert!(decode_base64("Zm9$").is_err()); // invalid char
        Ok(())
    }
}
