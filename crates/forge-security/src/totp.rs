//! Pure-safe RFC 4226 HOTP, RFC 6238 TOTP MFA, RFC 4648 Base32, `otpauth://`
//! provisioning URIs, and single-use salted recovery codes.
//!
//! All OTP verification uses constant-time comparisons via [`crate::ct_eq_bytes`],
//! sensitive MAC, SHA-1 message-schedule/padding, key, and recovery-seed buffers
//! are wrapped in [`zeroize::Zeroizing`] (which performs a volatile write on drop
//! to prevent compiler dead-store elimination of those buffers, without claiming
//! OS swap/paging, core-dump, or CPU register protection), and
//! [`ProvisioningUri`] stores decoded shared secrets in [`SecretBytes`].
//!
//! # Standards & Interoperability
//!
//! - **RFC 4648 §6 Base32:** [`encode_base32`], [`encode_base32_nopad`], and
//!   [`decode_base32`] (case-insensitive, optional `=` padding, canonical trailing
//!   bit enforcement, strict invalid-character rejection).
//! - **RFC 4226 HOTP & RFC 6238 TOTP:** [`TotpConfig`], [`TotpAuthenticator`],
//!   [`OtpAlgorithm`] (`Sha1`, `Sha256`, `Sha512`), and [`TotpReplayGuard`].
//!   FIPS 180-4 SHA-1 / RFC 2104 HMAC-SHA1 is implemented strictly scoped inside
//!   this module for RFC 4226/6238 authenticator interoperability alongside the
//!   audited `hmac` + `sha2` HMAC-SHA256 and HMAC-SHA512 primitives.
//! - **Single-Use Recovery Codes:** [`RecoveryCodeSet`] generates seeds directly
//!   from the operating-system CSPRNG via [`forge_foundation::OsEntropySource`]
//!   (failing closed on OS entropy errors with zero fallback), hashes every backup
//!   code with a unique per-code salt and SHA-256, verifies in constant time
//!   across all entries, and burns redeemed codes atomically.

use core::fmt;
use std::collections::BTreeMap;
use std::sync::{Mutex, PoisonError};

use forge_foundation::{EntropySource, ForgeError, OsEntropySource, Result};
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Sha256, Sha512};
use zeroize::Zeroizing;

use crate::crypto::{SHA256_DIGEST_LEN, sha256};
use crate::kdf::hkdf_sha256;
use crate::secret::{REDACTED_PLACEHOLDER, SecretBytes, SecretString, ct_eq_bytes};
use crate::{
    ERR_SECURITY_INVALID_BASE32, ERR_SECURITY_INVALID_KEY, ERR_SECURITY_INVALID_OTP_CONFIG,
    ERR_SECURITY_INVALID_PROVISIONING_URI, ERR_SECURITY_INVALID_RECOVERY_CODE_PARAMS,
};

/// Minimum allowed OTP digit length (RFC 4226 / RFC 6238).
pub const MIN_OTP_DIGITS: u32 = 6;

/// Maximum allowed OTP digit length (RFC 4226 / RFC 6238).
pub const MAX_OTP_DIGITS: u32 = 8;

/// Default TOTP period in seconds (RFC 6238).
pub const DEFAULT_TOTP_PERIOD_SECS: u64 = 30;

/// Default TOTP verification skew in time-steps (±1 step = ±30s by default).
pub const DEFAULT_TOTP_SKEW_STEPS: u64 = 1;

/// Minimum byte length for recovery code derivation seeds and salts (128 bits).
pub const MIN_RECOVERY_SEED_LEN: usize = 16;

/// Maximum number of recovery codes generated in a single set.
pub const MAX_RECOVERY_CODE_COUNT: usize = 64;

const BASE32_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const RECOVERY_HKDF_INFO: &[u8] = b"forge-security-recovery-codes-v1";
const RECOVERY_HASH_DOMAIN: &[u8] = b"forge-security-recovery-hash-v1:";
const RECOVERY_SALT_DOMAIN: &[u8] = b"forge-security-recovery-salt-v1:";

type HmacSha256 = Hmac<Sha256>;
type HmacSha512 = Hmac<Sha512>;

// =============================================================================
// Pure-Safe RFC 4648 §6 Base32
// =============================================================================

/// Encodes `data` into uppercase RFC 4648 §6 Base32 with `=` padding.
///
/// # Examples
///
/// ```
/// use forge_security::encode_base32;
///
/// assert_eq!(encode_base32(b"foobar"), "MZXW6YTBOI======");
/// ```
pub fn encode_base32(data: &[u8]) -> String {
    encode_base32_inner(data, true)
}

/// Encodes `data` into uppercase RFC 4648 §6 Base32 without `=` padding.
///
/// Preferred for `otpauth://` provisioning URIs.
///
/// # Examples
///
/// ```
/// use forge_security::encode_base32_nopad;
///
/// assert_eq!(encode_base32_nopad(b"foobar"), "MZXW6YTBOI");
/// ```
pub fn encode_base32_nopad(data: &[u8]) -> String {
    encode_base32_inner(data, false)
}

fn encode_base32_inner(data: &[u8], pad: bool) -> String {
    if data.is_empty() {
        return String::new();
    }

    let full_groups = data.len() / 5;
    let remainder = data.len() % 5;
    let out_len = if pad {
        data.len().div_ceil(5) * 8
    } else {
        full_groups * 8
            + match remainder {
                0 => 0,
                1 => 2,
                2 => 4,
                3 => 5,
                _ => 7,
            }
    };

    let mut out = String::with_capacity(out_len);
    for chunk in data.chunks(5) {
        let mut buf = [0_u8; 5];
        buf[..chunk.len()].copy_from_slice(chunk);

        let indices = [
            buf[0] >> 3,
            ((buf[0] & 0x07) << 2) | (buf[1] >> 6),
            (buf[1] >> 1) & 0x1f,
            ((buf[1] & 0x01) << 4) | (buf[2] >> 4),
            ((buf[2] & 0x0f) << 1) | (buf[3] >> 7),
            (buf[3] >> 2) & 0x1f,
            ((buf[3] & 0x03) << 3) | (buf[4] >> 5),
            buf[4] & 0x1f,
        ];

        let emit = match chunk.len() {
            1 => 2,
            2 => 4,
            3 => 5,
            4 => 7,
            _ => 8,
        };

        for &idx in &indices[..emit] {
            out.push(char::from(BASE32_ALPHABET[usize::from(idx)]));
        }
        if pad {
            for _ in emit..8 {
                out.push('=');
            }
        }
    }

    out
}

/// Decodes an RFC 4648 §6 Base32 string (case-insensitive, optional `=` padding)
/// into raw bytes.
///
/// Rejects invalid characters, misplaced or malformed `=` padding, invalid
/// unpadded lengths, and non-zero canonical trailing bits.
///
/// # Errors
///
/// Returns [`ERR_SECURITY_INVALID_BASE32`] if `input` is not valid RFC 4648 Base32.
///
/// # Examples
///
/// ```
/// use forge_security::decode_base32;
///
/// assert_eq!(decode_base32("MZXW6YTBOI======")?, b"foobar");
/// assert_eq!(decode_base32("mzxw6ytboi")?, b"foobar");
/// # Ok::<(), forge_foundation::ForgeError>(())
/// ```
pub fn decode_base32(input: &str) -> Result<Vec<u8>> {
    if input.is_empty() {
        return Ok(Vec::new());
    }

    let bytes = input.as_bytes();
    let pad_start = bytes.iter().position(|&b| b == b'=');
    let data_bytes = match pad_start {
        Some(pos) => {
            if !bytes.len().is_multiple_of(8) {
                return Err(ForgeError::new(
                    ERR_SECURITY_INVALID_BASE32,
                    "padded Base32 length must be a multiple of 8",
                ));
            }
            if !bytes[pos..].iter().all(|&b| b == b'=') {
                return Err(ForgeError::new(
                    ERR_SECURITY_INVALID_BASE32,
                    "Base32 '=' padding may only appear at the end",
                ));
            }
            let pad_len = bytes.len() - pos;
            if !matches!(pad_len, 1 | 3 | 4 | 6) {
                return Err(ForgeError::new(
                    ERR_SECURITY_INVALID_BASE32,
                    "invalid Base32 padding length",
                ));
            }
            &bytes[..pos]
        }
        None => bytes,
    };

    let rem = data_bytes.len() % 8;
    if matches!(rem, 1 | 3 | 6) {
        return Err(ForgeError::new(
            ERR_SECURITY_INVALID_BASE32,
            "invalid Base32 data length",
        ));
    }

    let mut out = Vec::with_capacity((data_bytes.len() * 5) / 8);
    for chunk in data_bytes.chunks(8) {
        decode_base32_chunk(chunk, &mut out)?;
    }

    Ok(out)
}

fn decode_base32_chunk(chunk: &[u8], out: &mut Vec<u8>) -> Result<()> {
    let mut vals = [0_u8; 8];
    for (slot, &ch) in vals.iter_mut().zip(chunk.iter()) {
        *slot = decode_base32_char(ch)?;
    }

    // Enforce RFC 4648 §3.5 canonical zero trailing bits on partial blocks.
    match chunk.len() {
        2 => {
            if (vals[1] & 0x03) != 0 {
                return Err(ForgeError::new(
                    ERR_SECURITY_INVALID_BASE32,
                    "non-canonical trailing bits in Base32 input",
                ));
            }
            out.push((vals[0] << 3) | (vals[1] >> 2));
        }
        4 => {
            if (vals[3] & 0x0f) != 0 {
                return Err(ForgeError::new(
                    ERR_SECURITY_INVALID_BASE32,
                    "non-canonical trailing bits in Base32 input",
                ));
            }
            out.push((vals[0] << 3) | (vals[1] >> 2));
            out.push((vals[1] << 6) | (vals[2] << 1) | (vals[3] >> 4));
        }
        5 => {
            if (vals[4] & 0x01) != 0 {
                return Err(ForgeError::new(
                    ERR_SECURITY_INVALID_BASE32,
                    "non-canonical trailing bits in Base32 input",
                ));
            }
            out.push((vals[0] << 3) | (vals[1] >> 2));
            out.push((vals[1] << 6) | (vals[2] << 1) | (vals[3] >> 4));
            out.push((vals[3] << 4) | (vals[4] >> 1));
        }
        7 => {
            if (vals[6] & 0x07) != 0 {
                return Err(ForgeError::new(
                    ERR_SECURITY_INVALID_BASE32,
                    "non-canonical trailing bits in Base32 input",
                ));
            }
            out.push((vals[0] << 3) | (vals[1] >> 2));
            out.push((vals[1] << 6) | (vals[2] << 1) | (vals[3] >> 4));
            out.push((vals[3] << 4) | (vals[4] >> 1));
            out.push((vals[4] << 7) | (vals[5] << 2) | (vals[6] >> 3));
        }
        8 => {
            out.push((vals[0] << 3) | (vals[1] >> 2));
            out.push((vals[1] << 6) | (vals[2] << 1) | (vals[3] >> 4));
            out.push((vals[3] << 4) | (vals[4] >> 1));
            out.push((vals[4] << 7) | (vals[5] << 2) | (vals[6] >> 3));
            out.push((vals[6] << 5) | vals[7]);
        }
        _ => {
            return Err(ForgeError::new(
                ERR_SECURITY_INVALID_BASE32,
                "invalid Base32 chunk length",
            ));
        }
    }
    Ok(())
}

fn decode_base32_char(byte: u8) -> Result<u8> {
    match byte {
        b'A'..=b'Z' => Ok(byte - b'A'),
        b'a'..=b'z' => Ok(byte - b'a'),
        b'2'..=b'7' => Ok(byte - b'2' + 26),
        _ => Err(ForgeError::new(
            ERR_SECURITY_INVALID_BASE32,
            "invalid RFC 4648 Base32 character",
        )),
    }
}

// =============================================================================
// Scoped FIPS 180-4 SHA-1 & RFC 2104 HMAC-SHA1 (for RFC 4226 / RFC 6238 OTP)
// =============================================================================

/// Computes a FIPS 180-4 SHA-1 digest, wrapping internal padding, message-schedule,
/// and digest buffers in [`Zeroizing`] so secret HMAC inputs receive a volatile
/// overwrite on drop (preventing dead-store elimination of those buffers; this does
/// not protect against OS swap/paging, core dumps, or CPU register retention).
fn sha1_digest(data: &[u8]) -> Zeroizing<[u8; 20]> {
    let mut h0: u32 = 0x6745_2301;
    let mut h1: u32 = 0xefcd_ab89;
    let mut h2: u32 = 0x98ba_dcfe;
    let mut h3: u32 = 0x1032_5476;
    let mut h4: u32 = 0xc3d2_e1f0;

    let bit_len = u64::try_from(data.len()).map_or(u64::MAX, |n| n.wrapping_mul(8));
    let mut padded = Zeroizing::new(Vec::with_capacity(data.len() + 72));
    padded.extend_from_slice(data);
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0x00);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    let mut words = Zeroizing::new([0_u32; 80]);
    for block in padded.as_chunks::<64>().0 {
        for (idx, word) in block.as_chunks::<4>().0.iter().enumerate() {
            words[idx] = u32::from_be_bytes(*word);
        }
        for round in 16..80 {
            words[round] =
                (words[round - 3] ^ words[round - 8] ^ words[round - 14] ^ words[round - 16])
                    .rotate_left(1);
        }

        let mut reg_a = h0;
        let mut reg_b = h1;
        let mut reg_c = h2;
        let mut reg_d = h3;
        let mut reg_e = h4;

        for (round, &word) in words.iter().enumerate() {
            let (round_fn, round_k) = match round {
                0..=19 => ((reg_b & reg_c) | ((!reg_b) & reg_d), 0x5a82_7999_u32),
                20..=39 => (reg_b ^ reg_c ^ reg_d, 0x6ed9_eba1_u32),
                40..=59 => (
                    (reg_b & reg_c) | (reg_b & reg_d) | (reg_c & reg_d),
                    0x8f1b_bcdc_u32,
                ),
                _ => (reg_b ^ reg_c ^ reg_d, 0xca62_c1d6_u32),
            };

            let temp = reg_a
                .rotate_left(5)
                .wrapping_add(round_fn)
                .wrapping_add(reg_e)
                .wrapping_add(round_k)
                .wrapping_add(word);
            reg_e = reg_d;
            reg_d = reg_c;
            reg_c = reg_b.rotate_left(30);
            reg_b = reg_a;
            reg_a = temp;
        }

        h0 = h0.wrapping_add(reg_a);
        h1 = h1.wrapping_add(reg_b);
        h2 = h2.wrapping_add(reg_c);
        h3 = h3.wrapping_add(reg_d);
        h4 = h4.wrapping_add(reg_e);
    }

    let mut out = Zeroizing::new([0_u8; 20]);
    out[0..4].copy_from_slice(&h0.to_be_bytes());
    out[4..8].copy_from_slice(&h1.to_be_bytes());
    out[8..12].copy_from_slice(&h2.to_be_bytes());
    out[12..16].copy_from_slice(&h3.to_be_bytes());
    out[16..20].copy_from_slice(&h4.to_be_bytes());
    out
}

fn hmac_sha1(key: &[u8], message: &[u8]) -> Zeroizing<[u8; 20]> {
    let mut key_block = Zeroizing::new([0_u8; 64]);
    if key.len() > 64 {
        let hashed = sha1_digest(key);
        key_block[..20].copy_from_slice(hashed.as_slice());
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut inner_input = Zeroizing::new(Vec::with_capacity(64 + message.len()));
    for &byte in key_block.iter() {
        inner_input.push(byte ^ 0x36);
    }
    inner_input.extend_from_slice(message);
    let inner_hash = sha1_digest(inner_input.as_slice());

    let mut outer_input = Zeroizing::new([0_u8; 84]);
    for (dst, &byte) in outer_input[..64].iter_mut().zip(key_block.iter()) {
        *dst = byte ^ 0x5c;
    }
    outer_input[64..84].copy_from_slice(inner_hash.as_slice());

    sha1_digest(outer_input.as_slice())
}

// =============================================================================
// RFC 4226 HOTP & RFC 6238 TOTP Authenticator
// =============================================================================

/// HMAC hash algorithm supported for RFC 4226 HOTP and RFC 6238 TOTP.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum OtpAlgorithm {
    /// HMAC-SHA1 (RFC 4226 / RFC 6238 default for authenticator app interoperability).
    #[default]
    Sha1,
    /// HMAC-SHA256 (RFC 6238).
    Sha256,
    /// HMAC-SHA512 (RFC 6238).
    Sha512,
}

impl OtpAlgorithm {
    /// Returns the canonical `otpauth://` URI algorithm name (`"SHA1"`, `"SHA256"`, `"SHA512"`).
    pub const fn as_uri_str(self) -> &'static str {
        match self {
            Self::Sha1 => "SHA1",
            Self::Sha256 => "SHA256",
            Self::Sha512 => "SHA512",
        }
    }

    /// Parses an `otpauth://` algorithm parameter value (case-insensitive).
    ///
    /// # Errors
    ///
    /// Returns [`ERR_SECURITY_INVALID_OTP_CONFIG`] if `value` is not one of
    /// `SHA1`, `SHA256`, or `SHA512`.
    pub fn parse_uri_str(value: &str) -> Result<Self> {
        if value.eq_ignore_ascii_case("SHA1") {
            Ok(Self::Sha1)
        } else if value.eq_ignore_ascii_case("SHA256") {
            Ok(Self::Sha256)
        } else if value.eq_ignore_ascii_case("SHA512") {
            Ok(Self::Sha512)
        } else {
            Err(ForgeError::new(
                ERR_SECURITY_INVALID_OTP_CONFIG,
                format!("unsupported OTP algorithm '{value}'"),
            ))
        }
    }
}

impl fmt::Display for OtpAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_uri_str())
    }
}

/// Configuration parameters for RFC 4226 HOTP and RFC 6238 TOTP generation and verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TotpConfig {
    /// HMAC digest algorithm (`Sha1`, `Sha256`, or `Sha512`).
    pub algorithm: OtpAlgorithm,
    /// Number of decimal digits emitted in each OTP code (`6..=8`).
    pub digits: u32,
    /// TOTP time-step duration in seconds (default `30`, must be `>= 1`).
    pub period_secs: u64,
    /// Maximum tolerated clock skew in time-steps in either direction (default `1`).
    pub allowed_skew_steps: u64,
}

impl Default for TotpConfig {
    fn default() -> Self {
        Self {
            algorithm: OtpAlgorithm::Sha1,
            digits: MIN_OTP_DIGITS,
            period_secs: DEFAULT_TOTP_PERIOD_SECS,
            allowed_skew_steps: DEFAULT_TOTP_SKEW_STEPS,
        }
    }
}

impl TotpConfig {
    /// Creates a new [`TotpConfig`] with standard defaults (SHA-1, 6 digits, 30s, ±1 step).
    pub const fn new() -> Self {
        Self {
            algorithm: OtpAlgorithm::Sha1,
            digits: MIN_OTP_DIGITS,
            period_secs: DEFAULT_TOTP_PERIOD_SECS,
            allowed_skew_steps: DEFAULT_TOTP_SKEW_STEPS,
        }
    }

    /// Sets the HMAC [`OtpAlgorithm`].
    #[must_use]
    pub const fn with_algorithm(mut self, algorithm: OtpAlgorithm) -> Self {
        self.algorithm = algorithm;
        self
    }

    /// Sets the number of decimal digits (`6..=8`).
    #[must_use]
    pub const fn with_digits(mut self, digits: u32) -> Self {
        self.digits = digits;
        self
    }

    /// Sets the TOTP time-step period in seconds (`>= 1`).
    #[must_use]
    pub const fn with_period_secs(mut self, period_secs: u64) -> Self {
        self.period_secs = period_secs;
        self
    }

    /// Sets the maximum allowed clock skew in time-steps in either direction.
    #[must_use]
    pub const fn with_allowed_skew_steps(mut self, allowed_skew_steps: u64) -> Self {
        self.allowed_skew_steps = allowed_skew_steps;
        self
    }

    /// Validates that `digits` is in `6..=8` and `period_secs >= 1`.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_SECURITY_INVALID_OTP_CONFIG`] if any parameter is out of range.
    pub fn validate(&self) -> Result<()> {
        if !(MIN_OTP_DIGITS..=MAX_OTP_DIGITS).contains(&self.digits) {
            return Err(ForgeError::new(
                ERR_SECURITY_INVALID_OTP_CONFIG,
                format!(
                    "OTP digits must be in {MIN_OTP_DIGITS}..={MAX_OTP_DIGITS}, got {}",
                    self.digits
                ),
            ));
        }
        if self.period_secs == 0 {
            return Err(ForgeError::new(
                ERR_SECURITY_INVALID_OTP_CONFIG,
                "TOTP period_secs must be at least 1",
            ));
        }
        Ok(())
    }
}

/// Parsed `otpauth://totp/...` provisioning URI.
///
/// The decoded shared secret is stored inside a zeroizing redacted [`SecretBytes`]
/// wrapper so formatting never leaks key material.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProvisioningUri {
    /// Optional issuer label (e.g. `"FORGE Cloud"`).
    pub issuer: Option<String>,
    /// Account identifier (e.g. `"alice@example.com"`).
    pub account_name: String,
    /// Decoded shared OTP secret bytes (redacted on `Debug`/`Display`).
    pub secret: SecretBytes,
    /// Parsed TOTP parameters (`algorithm`, `digits`, `period_secs`, default skew).
    pub config: TotpConfig,
}

/// Pure-safe RFC 4226 HOTP / RFC 6238 TOTP generator, constant-time verifier,
/// and `otpauth://` provisioning URI codec.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TotpAuthenticator {
    config: TotpConfig,
}

impl TotpAuthenticator {
    /// Creates a new validated [`TotpAuthenticator`].
    ///
    /// # Errors
    ///
    /// Returns [`ERR_SECURITY_INVALID_OTP_CONFIG`] if `config` is invalid.
    pub fn new(config: TotpConfig) -> Result<Self> {
        config.validate()?;
        Ok(Self { config })
    }

    /// Returns the validated [`TotpConfig`] used by this authenticator.
    pub const fn config(&self) -> &TotpConfig {
        &self.config
    }

    /// Generates an RFC 4226 HOTP code for `secret` and 64-bit `counter`.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_SECURITY_INVALID_KEY`] if `secret` is empty or HMAC
    /// initialization fails.
    pub fn generate_hotp(&self, secret: &[u8], counter: u64) -> Result<String> {
        if secret.is_empty() {
            return Err(ForgeError::new(
                ERR_SECURITY_INVALID_KEY,
                "OTP shared secret must not be empty",
            ));
        }

        let counter_bytes = counter.to_be_bytes();
        let digest: Zeroizing<Vec<u8>> = match self.config.algorithm {
            OtpAlgorithm::Sha1 => {
                let tag = hmac_sha1(secret, &counter_bytes);
                Zeroizing::new(tag.as_slice().to_vec())
            }
            OtpAlgorithm::Sha256 => {
                let mut mac = HmacSha256::new_from_slice(secret).map_err(|err| {
                    ForgeError::new(
                        ERR_SECURITY_INVALID_KEY,
                        "failed to initialize HMAC-SHA256 for OTP",
                    )
                    .with_context(err.to_string())
                })?;
                mac.update(&counter_bytes);
                Zeroizing::new(mac.finalize().into_bytes().to_vec())
            }
            OtpAlgorithm::Sha512 => {
                let mut mac = HmacSha512::new_from_slice(secret).map_err(|err| {
                    ForgeError::new(
                        ERR_SECURITY_INVALID_KEY,
                        "failed to initialize HMAC-SHA512 for OTP",
                    )
                    .with_context(err.to_string())
                })?;
                mac.update(&counter_bytes);
                Zeroizing::new(mac.finalize().into_bytes().to_vec())
            }
        };

        let Some(&last_byte) = digest.last() else {
            return Err(ForgeError::new(
                ERR_SECURITY_INVALID_KEY,
                "empty HMAC digest during OTP generation",
            ));
        };
        let offset = usize::from(last_byte & 0x0f);
        let b0 = u32::from(digest[offset] & 0x7f);
        let b1 = u32::from(digest[offset + 1]);
        let b2 = u32::from(digest[offset + 2]);
        let b3 = u32::from(digest[offset + 3]);
        let binary = (b0 << 24) | (b1 << 16) | (b2 << 8) | b3;

        let (width, modulo) = match self.config.digits {
            6 => (6_usize, 1_000_000_u32),
            7 => (7_usize, 10_000_000_u32),
            8 => (8_usize, 100_000_000_u32),
            _ => {
                return Err(ForgeError::new(
                    ERR_SECURITY_INVALID_OTP_CONFIG,
                    "invalid OTP digit length",
                ));
            }
        };
        let code = binary % modulo;
        Ok(format!("{code:0width$}"))
    }

    /// Generates an RFC 6238 TOTP code for `secret` at Unix epoch timestamp `unix_secs`.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_SECURITY_INVALID_KEY`] if `secret` is empty.
    pub fn generate_totp(&self, secret: &[u8], unix_secs: u64) -> Result<String> {
        let step = unix_secs / self.config.period_secs;
        self.generate_hotp(secret, step)
    }

    /// Verifies a candidate TOTP `code` against `secret` at `unix_secs` within
    /// `±allowed_skew_steps` using constant-time byte comparison.
    ///
    /// Evaluates every candidate step in the configured skew window without
    /// short-circuiting so timing does not reveal skew offset. Returns
    /// `Ok(Some(matched_step))` on match, or `Ok(None)` if invalid.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_SECURITY_INVALID_KEY`] if `secret` is empty.
    pub fn verify_totp(&self, secret: &[u8], code: &str, unix_secs: u64) -> Result<Option<u64>> {
        if secret.is_empty() {
            return Err(ForgeError::new(
                ERR_SECURITY_INVALID_KEY,
                "OTP shared secret must not be empty",
            ));
        }

        let expected_len = match self.config.digits {
            6 => 6_usize,
            7 => 7_usize,
            8 => 8_usize,
            _ => {
                return Err(ForgeError::new(
                    ERR_SECURITY_INVALID_OTP_CONFIG,
                    "invalid OTP digit length",
                ));
            }
        };
        if code.len() != expected_len || !code.bytes().all(|b| b.is_ascii_digit()) {
            return Ok(None);
        }

        let center_step = unix_secs / self.config.period_secs;
        let min_step = center_step.saturating_sub(self.config.allowed_skew_steps);
        let max_step = center_step.saturating_add(self.config.allowed_skew_steps);

        let mut matched: Option<u64> = None;
        for step in min_step..=max_step {
            let expected = self.generate_hotp(secret, step)?;
            if ct_eq_bytes(expected.as_bytes(), code.as_bytes()) {
                matched = Some(step);
            }
        }
        Ok(matched)
    }

    /// Verifies a TOTP code and atomically records the matched time-step in
    /// `guard`, rejecting replay of any already-consumed or older time-step
    /// for `subject`.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_SECURITY_INVALID_KEY`] if `secret` is empty.
    pub fn verify_totp_with_guard(
        &self,
        guard: &TotpReplayGuard,
        subject: &str,
        secret: &[u8],
        code: &str,
        unix_secs: u64,
    ) -> Result<Option<u64>> {
        let Some(matched_step) = self.verify_totp(secret, code, unix_secs)? else {
            return Ok(None);
        };
        if guard.try_consume(subject, matched_step) {
            Ok(Some(matched_step))
        } else {
            Ok(None)
        }
    }

    /// Generates a standard `otpauth://totp/...` provisioning URI with RFC 3986
    /// percent-encoding and unpadded Base32 secret encoding.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_SECURITY_INVALID_PROVISIONING_URI`] if `issuer` is empty or
    /// contains `:`, or if `account_name` is empty; returns [`ERR_SECURITY_INVALID_KEY`]
    /// if `secret` is empty.
    pub fn provisioning_uri(
        &self,
        issuer: &str,
        account_name: &str,
        secret: &[u8],
    ) -> Result<String> {
        if issuer.trim().is_empty() || issuer.contains(':') {
            return Err(ForgeError::new(
                ERR_SECURITY_INVALID_PROVISIONING_URI,
                "provisioning URI issuer must be non-empty and must not contain ':'",
            ));
        }
        if account_name.trim().is_empty() {
            return Err(ForgeError::new(
                ERR_SECURITY_INVALID_PROVISIONING_URI,
                "provisioning URI account_name must not be empty",
            ));
        }
        if secret.is_empty() {
            return Err(ForgeError::new(
                ERR_SECURITY_INVALID_KEY,
                "OTP shared secret must not be empty",
            ));
        }

        let enc_issuer = percent_encode(issuer);
        let enc_account = percent_encode(account_name);
        let secret_b32 = encode_base32_nopad(secret);

        Ok(format!(
            "otpauth://totp/{enc_issuer}:{enc_account}?secret={secret_b32}&issuer={enc_issuer}&algorithm={}&digits={}&period={}",
            self.config.algorithm.as_uri_str(),
            self.config.digits,
            self.config.period_secs,
        ))
    }

    /// Strictly parses an `otpauth://totp/...` provisioning URI.
    ///
    /// Rejects non-`totp` schemes/types, malformed percent-escapes, duplicate query
    /// keys, missing or invalid Base32 `secret`, conflicting label vs query
    /// `issuer`, unsupported `algorithm`, out-of-range `digits`, or zero `period`.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_SECURITY_INVALID_PROVISIONING_URI`] if `uri` is malformed.
    pub fn parse_provisioning_uri(uri: &str) -> Result<ProvisioningUri> {
        let Some(rest) = uri.strip_prefix("otpauth://totp/") else {
            return Err(ForgeError::new(
                ERR_SECURITY_INVALID_PROVISIONING_URI,
                "provisioning URI must start with 'otpauth://totp/'",
            ));
        };
        if rest.contains('#') {
            return Err(ForgeError::new(
                ERR_SECURITY_INVALID_PROVISIONING_URI,
                "provisioning URI must not contain a '#' fragment",
            ));
        }

        let Some((raw_label, raw_query)) = rest.split_once('?') else {
            return Err(ForgeError::new(
                ERR_SECURITY_INVALID_PROVISIONING_URI,
                "provisioning URI missing '?' query parameters",
            ));
        };
        if raw_query.contains('?') || raw_label.is_empty() {
            return Err(ForgeError::new(
                ERR_SECURITY_INVALID_PROVISIONING_URI,
                "malformed provisioning URI label or query",
            ));
        }

        let (label_issuer, account_name) = parse_provisioning_label(raw_label)?;
        let params = parse_provisioning_query(raw_query)?;

        let Some(secret_b32) = params.get("secret") else {
            return Err(ForgeError::new(
                ERR_SECURITY_INVALID_PROVISIONING_URI,
                "provisioning URI missing required 'secret' parameter",
            ));
        };
        if secret_b32.is_empty() {
            return Err(ForgeError::new(
                ERR_SECURITY_INVALID_PROVISIONING_URI,
                "provisioning URI 'secret' parameter must not be empty",
            ));
        }
        let secret_bytes = decode_base32(secret_b32).map_err(|err| {
            ForgeError::new(
                ERR_SECURITY_INVALID_PROVISIONING_URI,
                "invalid Base32 secret in provisioning URI",
            )
            .with_source(err)
        })?;
        if secret_bytes.is_empty() {
            return Err(ForgeError::new(
                ERR_SECURITY_INVALID_PROVISIONING_URI,
                "decoded OTP secret must not be empty",
            ));
        }

        let issuer = resolve_provisioning_issuer(label_issuer, params.get("issuer").cloned())?;
        let config = parse_provisioning_config(&params)?;

        Ok(ProvisioningUri {
            issuer,
            account_name,
            secret: SecretBytes::new(secret_bytes),
            config,
        })
    }
}

fn parse_provisioning_label(raw_label: &str) -> Result<(Option<String>, String)> {
    if let Some((iss_enc, acc_enc)) = raw_label.split_once(':') {
        let iss = percent_decode(iss_enc)?;
        let acc = percent_decode(acc_enc)?;
        if iss.trim().is_empty() || acc.trim().is_empty() {
            return Err(ForgeError::new(
                ERR_SECURITY_INVALID_PROVISIONING_URI,
                "provisioning URI label issuer and account must be non-empty",
            ));
        }
        Ok((Some(iss), acc))
    } else {
        let acc = percent_decode(raw_label)?;
        if acc.trim().is_empty() {
            return Err(ForgeError::new(
                ERR_SECURITY_INVALID_PROVISIONING_URI,
                "provisioning URI account must not be empty",
            ));
        }
        Ok((None, acc))
    }
}

fn parse_provisioning_query(raw_query: &str) -> Result<BTreeMap<String, String>> {
    let mut params: BTreeMap<String, String> = BTreeMap::new();
    for pair in raw_query.split('&') {
        let Some((raw_k, raw_v)) = pair.split_once('=') else {
            return Err(ForgeError::new(
                ERR_SECURITY_INVALID_PROVISIONING_URI,
                "malformed query parameter in provisioning URI",
            ));
        };
        let key = raw_k.to_ascii_lowercase();
        if key.is_empty() || params.contains_key(&key) {
            return Err(ForgeError::new(
                ERR_SECURITY_INVALID_PROVISIONING_URI,
                format!("empty or duplicate query parameter '{key}'"),
            ));
        }
        let val = percent_decode(raw_v)?;
        params.insert(key, val);
    }
    Ok(params)
}

fn resolve_provisioning_issuer(
    label_issuer: Option<String>,
    query_issuer: Option<String>,
) -> Result<Option<String>> {
    match (label_issuer, query_issuer) {
        (Some(li), Some(qi)) => {
            if li != qi {
                return Err(ForgeError::new(
                    ERR_SECURITY_INVALID_PROVISIONING_URI,
                    "provisioning URI label issuer does not match query issuer",
                ));
            }
            Ok(Some(li))
        }
        (Some(li), None) => Ok(Some(li)),
        (None, Some(qi)) => {
            if qi.trim().is_empty() {
                return Err(ForgeError::new(
                    ERR_SECURITY_INVALID_PROVISIONING_URI,
                    "provisioning URI query issuer must not be empty",
                ));
            }
            Ok(Some(qi))
        }
        (None, None) => Ok(None),
    }
}

fn parse_provisioning_config(params: &BTreeMap<String, String>) -> Result<TotpConfig> {
    let algorithm = match params.get("algorithm") {
        Some(alg) => OtpAlgorithm::parse_uri_str(alg).map_err(|err| {
            ForgeError::new(
                ERR_SECURITY_INVALID_PROVISIONING_URI,
                "invalid algorithm in provisioning URI",
            )
            .with_source(err)
        })?,
        None => OtpAlgorithm::Sha1,
    };

    let digits = match params.get("digits") {
        Some(raw_digits) => raw_digits.parse::<u32>().map_err(|_| {
            ForgeError::new(
                ERR_SECURITY_INVALID_PROVISIONING_URI,
                "invalid digits parameter in provisioning URI",
            )
        })?,
        None => MIN_OTP_DIGITS,
    };

    let period_secs = match params.get("period") {
        Some(raw_period) => raw_period.parse::<u64>().map_err(|_| {
            ForgeError::new(
                ERR_SECURITY_INVALID_PROVISIONING_URI,
                "invalid period parameter in provisioning URI",
            )
        })?,
        None => DEFAULT_TOTP_PERIOD_SECS,
    };

    let config = TotpConfig {
        algorithm,
        digits,
        period_secs,
        allowed_skew_steps: DEFAULT_TOTP_SKEW_STEPS,
    };
    config.validate().map_err(|err| {
        ForgeError::new(
            ERR_SECURITY_INVALID_PROVISIONING_URI,
            "invalid TOTP configuration in provisioning URI",
        )
        .with_source(err)
    })?;
    Ok(config)
}

/// Thread-safe replay protection tracker for RFC 6238 TOTP time-steps.
///
/// Enforces RFC 6238 §5.2 monotonic time-step consumption per subject so a TOTP
/// code from an already-consumed (or earlier) time-step cannot be replayed.
#[derive(Debug, Default)]
pub struct TotpReplayGuard {
    last_consumed: Mutex<BTreeMap<String, u64>>,
}

impl TotpReplayGuard {
    /// Creates an empty [`TotpReplayGuard`].
    pub const fn new() -> Self {
        Self {
            last_consumed: Mutex::new(BTreeMap::new()),
        }
    }

    /// Atomically attempts to consume `time_step` for `subject`.
    ///
    /// Returns `true` if `subject` has not previously consumed `time_step` or
    /// any newer step (recording `time_step`), and `false` if this is a replay
    /// (`time_step <= last_consumed_step`).
    pub fn try_consume(&self, subject: &str, time_step: u64) -> bool {
        let mut guard = self
            .last_consumed
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(&last) = guard.get(subject)
            && time_step <= last
        {
            return false;
        }
        guard.insert(subject.to_owned(), time_step);
        true
    }

    /// Returns the highest consumed time-step recorded for `subject`, if any.
    pub fn last_consumed_step(&self, subject: &str) -> Option<u64> {
        let guard = self
            .last_consumed
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        guard.get(subject).copied()
    }

    /// Clears replay tracking state for `subject` (e.g. after MFA re-enrollment).
    pub fn clear_subject(&self, subject: &str) {
        let mut guard = self
            .last_consumed
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        guard.remove(subject);
    }
}

// =============================================================================
// Single-Use Salted Recovery Codes
// =============================================================================

#[derive(Clone)]
struct RecoveryCodeEntry {
    salt: [u8; 16],
    hash: [u8; SHA256_DIGEST_LEN],
    used: bool,
}

/// Set of single-use MFA backup recovery codes stored exclusively as uniquely
/// salted SHA-256 hashes (never plaintext).
///
/// Redemption compares against every slot in constant time via
/// [`crate::ct_eq_bytes`] and burns the matched slot atomically so backup codes
/// can never be reused.
#[derive(Clone)]
pub struct RecoveryCodeSet {
    entries: Vec<RecoveryCodeEntry>,
}

impl RecoveryCodeSet {
    /// Generates `count` single-use recovery codes seeded with 32 bytes (256 bits)
    /// directly from the operating-system CSPRNG ([`OsEntropySource`]) and expanded
    /// via RFC 5869 HKDF-SHA256.
    ///
    /// Returns the hashed [`RecoveryCodeSet`] alongside the one-time plaintext
    /// [`SecretString`] codes to display once to the user. The temporary 32-byte
    /// OS seed is wrapped in [`Zeroizing`] and scrubbed on drop.
    ///
    /// # Errors
    ///
    /// - Returns [`ERR_SECURITY_INVALID_RECOVERY_CODE_PARAMS`] if `count` is `0`
    ///   or exceeds [`MAX_RECOVERY_CODE_COUNT`].
    /// - Fails closed with [`forge_foundation::ERR_OS_ENTROPY_FAILED`] if the
    ///   operating-system CSPRNG fails (there is no fallback entropy generator).
    pub fn generate(count: usize) -> Result<(Self, Vec<SecretString>)> {
        Self::generate_with_entropy(count, &OsEntropySource)
    }

    /// Generates `count` single-use recovery codes seeded with 32 bytes (256 bits)
    /// from the supplied [`EntropySource`] and expanded via RFC 5869 HKDF-SHA256.
    ///
    /// Production callers should use [`Self::generate`] (which supplies
    /// [`OsEntropySource`]). This method enables deterministic failure-injection
    /// testing of fail-closed entropy error handling.
    ///
    /// # Errors
    ///
    /// - Returns [`ERR_SECURITY_INVALID_RECOVERY_CODE_PARAMS`] if `count` is `0`
    ///   or exceeds [`MAX_RECOVERY_CODE_COUNT`].
    /// - Propagates any [`EntropySource::fill_bytes`] error fail-closed without
    ///   producing any codes.
    pub fn generate_with_entropy(
        count: usize,
        entropy: &dyn EntropySource,
    ) -> Result<(Self, Vec<SecretString>)> {
        if count == 0 || count > MAX_RECOVERY_CODE_COUNT {
            return Err(ForgeError::new(
                ERR_SECURITY_INVALID_RECOVERY_CODE_PARAMS,
                format!(
                    "recovery code count must be in 1..={MAX_RECOVERY_CODE_COUNT}, got {count}"
                ),
            ));
        }
        let mut seed = Zeroizing::new([0_u8; SHA256_DIGEST_LEN]);
        entropy.fill_bytes(seed.as_mut_slice())?;
        Self::generate_from_seed(seed.as_slice(), count)
    }

    /// Deterministically generates `count` single-use recovery codes from a
    /// caller-supplied `seed` using RFC 5869 HKDF-SHA256.
    ///
    /// **Security Note:** This API is explicitly deterministic for testing and
    /// reproducible key-derivation workflows. If used in production, the caller
    /// MUST supply a cryptographically secure random seed (at least
    /// [`MIN_RECOVERY_SEED_LEN`] bytes; 32 bytes from an OS CSPRNG recommended).
    /// Most production callers should prefer [`Self::generate`].
    ///
    /// Each code is formatted as `XXXX-XXXX-XXXX-XXXX` (16 uppercase RFC 4648
    /// Base32 characters = 80 bits of entropy) and stored with a unique 16-byte
    /// salt and SHA-256 hash.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_SECURITY_INVALID_RECOVERY_CODE_PARAMS`] if `seed` is shorter
    /// than [`MIN_RECOVERY_SEED_LEN`] (16 bytes) or `count` is not in
    /// `1..=MAX_RECOVERY_CODE_COUNT`.
    pub fn generate_from_seed(seed: &[u8], count: usize) -> Result<(Self, Vec<SecretString>)> {
        if seed.len() < MIN_RECOVERY_SEED_LEN {
            return Err(ForgeError::new(
                ERR_SECURITY_INVALID_RECOVERY_CODE_PARAMS,
                format!(
                    "recovery code seed must be at least {MIN_RECOVERY_SEED_LEN} bytes, got {}",
                    seed.len()
                ),
            ));
        }
        if count == 0 || count > MAX_RECOVERY_CODE_COUNT {
            return Err(ForgeError::new(
                ERR_SECURITY_INVALID_RECOVERY_CODE_PARAMS,
                format!(
                    "recovery code count must be in 1..={MAX_RECOVERY_CODE_COUNT}, got {count}"
                ),
            ));
        }

        // Per code: 10 bytes (80 bits -> 16 Base32 chars) + 16 bytes unique salt = 26 bytes.
        let total_bytes = count * 26;
        let material = hkdf_sha256(None, seed, RECOVERY_HKDF_INFO, total_bytes)?;

        let mut entries = Vec::with_capacity(count);
        let mut plaintext_codes = Vec::with_capacity(count);

        for idx in 0..count {
            let chunk = &material[idx * 26..(idx + 1) * 26];
            let raw_code = Zeroizing::new(encode_base32_nopad(&chunk[..10]));
            let formatted = format!(
                "{}-{}-{}-{}",
                &raw_code[0..4],
                &raw_code[4..8],
                &raw_code[8..12],
                &raw_code[12..16],
            );

            let mut salt = [0_u8; 16];
            salt.copy_from_slice(&chunk[10..26]);
            let hash = hash_recovery_code(&salt, raw_code.as_str());

            entries.push(RecoveryCodeEntry {
                salt,
                hash,
                used: false,
            });
            plaintext_codes.push(SecretString::new(formatted));
        }

        Ok((Self { entries }, plaintext_codes))
    }

    /// Constructs a [`RecoveryCodeSet`] from caller-supplied plaintext codes and
    /// a master `salt` (deriving a distinct 16-byte per-code salt for each entry).
    ///
    /// # Errors
    ///
    /// Returns [`ERR_SECURITY_INVALID_RECOVERY_CODE_PARAMS`] if `codes` is empty,
    /// `salt` is shorter than [`MIN_RECOVERY_SEED_LEN`], or any code normalizes
    /// to an empty string.
    pub fn from_codes(codes: &[SecretString], salt: &[u8]) -> Result<Self> {
        if codes.is_empty() || codes.len() > MAX_RECOVERY_CODE_COUNT {
            return Err(ForgeError::new(
                ERR_SECURITY_INVALID_RECOVERY_CODE_PARAMS,
                format!(
                    "recovery code count must be in 1..={MAX_RECOVERY_CODE_COUNT}, got {}",
                    codes.len()
                ),
            ));
        }
        if salt.len() < MIN_RECOVERY_SEED_LEN {
            return Err(ForgeError::new(
                ERR_SECURITY_INVALID_RECOVERY_CODE_PARAMS,
                format!(
                    "recovery code salt must be at least {MIN_RECOVERY_SEED_LEN} bytes, got {}",
                    salt.len()
                ),
            ));
        }

        let mut entries = Vec::with_capacity(codes.len());
        for (idx, code) in codes.iter().enumerate() {
            let normalized = Zeroizing::new(normalize_recovery_code(code.expose_secret()));
            if normalized.is_empty() {
                return Err(ForgeError::new(
                    ERR_SECURITY_INVALID_RECOVERY_CODE_PARAMS,
                    "recovery code must not be empty",
                ));
            }
            let entry_salt = derive_entry_salt(salt, idx);
            let hash = hash_recovery_code(&entry_salt, normalized.as_str());
            entries.push(RecoveryCodeEntry {
                salt: entry_salt,
                hash,
                used: false,
            });
        }

        Ok(Self { entries })
    }

    /// Verifies `candidate` in constant time across all entries and atomically
    /// burns the matching unused recovery code.
    ///
    /// Input is normalized by stripping ASCII whitespace and hyphens (`-`) and
    /// uppercasing ASCII letters so user-entered formatting differences match
    /// reliably. Returns `true` if a valid unused code was redeemed and burned,
    /// or `false` if invalid or already used.
    pub fn redeem(&mut self, candidate: &str) -> bool {
        let normalized = Zeroizing::new(normalize_recovery_code(candidate));
        if normalized.is_empty() {
            return false;
        }

        let mut matched_idx: Option<usize> = None;
        for (idx, entry) in self.entries.iter().enumerate() {
            let candidate_hash = hash_recovery_code(&entry.salt, normalized.as_str());
            if ct_eq_bytes(&candidate_hash, &entry.hash) && !entry.used {
                matched_idx = Some(idx);
            }
        }

        if let Some(idx) = matched_idx {
            self.entries[idx].used = true;
            true
        } else {
            false
        }
    }

    /// Returns the total number of recovery codes originally in this set.
    pub fn total_count(&self) -> usize {
        self.entries.len()
    }

    /// Returns the number of unredeemed recovery codes remaining.
    pub fn remaining_count(&self) -> usize {
        self.entries.iter().filter(|entry| !entry.used).count()
    }

    /// Returns the number of recovery codes already burned.
    pub fn used_count(&self) -> usize {
        self.entries.iter().filter(|entry| entry.used).count()
    }

    /// Returns `true` when every recovery code in this set has been redeemed.
    pub fn is_exhausted(&self) -> bool {
        self.remaining_count() == 0
    }
}

impl fmt::Debug for RecoveryCodeSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecoveryCodeSet")
            .field("total", &self.total_count())
            .field("remaining", &self.remaining_count())
            .field("hashes", &REDACTED_PLACEHOLDER)
            .finish()
    }
}

fn normalize_recovery_code(raw: &str) -> String {
    raw.chars()
        .filter(|c| !c.is_ascii_whitespace() && *c != '-')
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

fn derive_entry_salt(master_salt: &[u8], index: usize) -> [u8; 16] {
    let idx_u64 = u64::try_from(index).unwrap_or(u64::MAX);
    let mut input = Vec::with_capacity(RECOVERY_SALT_DOMAIN.len() + master_salt.len() + 8);
    input.extend_from_slice(RECOVERY_SALT_DOMAIN);
    input.extend_from_slice(master_salt);
    input.extend_from_slice(&idx_u64.to_be_bytes());
    let digest = sha256(&input);
    let mut salt = [0_u8; 16];
    salt.copy_from_slice(&digest[..16]);
    salt
}

fn hash_recovery_code(salt: &[u8; 16], normalized_code: &str) -> [u8; SHA256_DIGEST_LEN] {
    let mut input = Zeroizing::new(Vec::with_capacity(
        RECOVERY_HASH_DOMAIN.len() + salt.len() + 1 + normalized_code.len(),
    ));
    input.extend_from_slice(RECOVERY_HASH_DOMAIN);
    input.extend_from_slice(salt);
    input.push(b':');
    input.extend_from_slice(normalized_code.as_bytes());
    sha256(input.as_slice())
}

// =============================================================================
// RFC 3986 Percent-Encoding / Decoding for otpauth:// URIs
// =============================================================================

fn percent_encode(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len());
    for &byte in input.as_bytes() {
        let is_unreserved =
            byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~');
        if is_unreserved {
            out.push(char::from(byte));
        } else {
            out.push('%');
            out.push(char::from(HEX[usize::from(byte >> 4)]));
            out.push(char::from(HEX[usize::from(byte & 0x0f)]));
        }
    }
    out
}

fn percent_decode(input: &str) -> Result<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(ForgeError::new(
                    ERR_SECURITY_INVALID_PROVISIONING_URI,
                    "truncated percent-escape in provisioning URI",
                ));
            }
            let hi = hex_val(bytes[i + 1])?;
            let lo = hex_val(bytes[i + 2])?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| {
        ForgeError::new(
            ERR_SECURITY_INVALID_PROVISIONING_URI,
            "invalid UTF-8 in percent-decoded provisioning URI",
        )
    })
}

fn hex_val(byte: u8) -> Result<u8> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(ForgeError::new(
            ERR_SECURITY_INVALID_PROVISIONING_URI,
            "invalid hexadecimal digit in percent-escape",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::encode_hex_lower;

    #[test]
    fn fips_180_4_sha1_vectors() {
        assert_eq!(
            encode_hex_lower(sha1_digest(b"").as_slice()),
            "da39a3ee5e6b4b0d3255bfef95601890afd80709"
        );
        assert_eq!(
            encode_hex_lower(sha1_digest(b"abc").as_slice()),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        assert_eq!(
            encode_hex_lower(
                sha1_digest(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq").as_slice()
            ),
            "84983e441c3bd26ebaae4aa1f95129e5e54670f1"
        );
    }

    #[test]
    fn rfc_4648_base32_vectors_and_strict_rejection() -> Result<()> {
        let vectors = [
            (b"".as_slice(), "", ""),
            (b"f".as_slice(), "MY======", "MY"),
            (b"fo".as_slice(), "MZXQ====", "MZXQ"),
            (b"foo".as_slice(), "MZXW6===", "MZXW6"),
            (b"foob".as_slice(), "MZXW6YQ=", "MZXW6YQ"),
            (b"fooba".as_slice(), "MZXW6YTB", "MZXW6YTB"),
            (b"foobar".as_slice(), "MZXW6YTBOI======", "MZXW6YTBOI"),
        ];

        for (raw, padded, nopad) in vectors {
            assert_eq!(encode_base32(raw), padded);
            assert_eq!(encode_base32_nopad(raw), nopad);
            assert_eq!(decode_base32(padded)?, raw);
            assert_eq!(decode_base32(&padded.to_ascii_lowercase())?, raw);
            assert_eq!(decode_base32(nopad)?, raw);
        }

        // Strict rejections: invalid chars, bad padding, bad length, non-canonical bits
        for bad in [
            "0189",
            "MZXW6YTBOI=",
            "MZX=6YTB",
            "M",
            "MZX",
            "MZXW6Y",
            "MZ======", // trailing bits of 'Z' (25 = 11001) are non-zero (01)
        ] {
            let err = decode_base32(bad);
            assert!(err.is_err(), "expected Base32 failure for '{bad}'");
            if let Err(e) = err {
                assert_eq!(e.code(), ERR_SECURITY_INVALID_BASE32);
            }
        }
        Ok(())
    }
}
