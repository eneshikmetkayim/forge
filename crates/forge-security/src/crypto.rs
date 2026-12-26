//! Audited SHA-256 hashing, HMAC-SHA256 authentication, and constant-time verification.

use forge_foundation::{ForgeError, Result};
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};

use crate::secret::{SecretString, ct_eq_bytes};
use crate::{ERR_SECURITY_INVALID_HEX, ERR_SECURITY_INVALID_KEY};

/// Length in bytes of a SHA-256 digest and a full HMAC-SHA256 tag (256 bits).
pub const SHA256_DIGEST_LEN: usize = 32;

/// Minimum allowed byte length for truncated HMAC-SHA256 verification (128 bits,
/// matching RFC 4231 Test Case 5 and NIST SP 800-107).
pub const MIN_TRUNCATED_HMAC_LEN: usize = 16;

type HmacSha256 = Hmac<Sha256>;

/// Computes the SHA-256 digest of `data` using the audited `sha2` crate.
///
/// # Examples
///
/// ```
/// use forge_security::{encode_hex_lower, sha256};
///
/// let digest = sha256(b"abc");
/// assert_eq!(
///     encode_hex_lower(&digest),
///     "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
/// );
/// ```
pub fn sha256(data: &[u8]) -> [u8; SHA256_DIGEST_LEN] {
    let digest = Sha256::digest(data);
    digest.into()
}

/// Computes the lowercase hexadecimal SHA-256 digest of `data`.
///
/// # Examples
///
/// ```
/// use forge_security::sha256_hex;
///
/// assert_eq!(
///     sha256_hex(b""),
///     "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
/// );
/// ```
pub fn sha256_hex(data: &[u8]) -> String {
    encode_hex_lower(&sha256(data))
}

/// Computes an HMAC-SHA256 authentication tag for `message` under `key`.
///
/// Uses the audited `hmac` and `sha2` crates. Returns a structured [`ForgeError`]
/// if MAC initialization fails.
///
/// # Errors
///
/// Returns [`ERR_SECURITY_INVALID_KEY`] if HMAC key initialization reports an
/// invalid key length error.
pub fn hmac_sha256(key: &[u8], message: &[u8]) -> Result<[u8; SHA256_DIGEST_LEN]> {
    let mut mac = HmacSha256::new_from_slice(key).map_err(|err| {
        ForgeError::new(
            ERR_SECURITY_INVALID_KEY,
            "failed to initialize HMAC-SHA256 key",
        )
        .with_context(err.to_string())
    })?;
    mac.update(message);
    let tag: [u8; SHA256_DIGEST_LEN] = mac.finalize().into_bytes().into();
    Ok(tag)
}

/// Computes the lowercase hexadecimal HMAC-SHA256 tag for `message` under `key`.
///
/// # Errors
///
/// Returns [`ERR_SECURITY_INVALID_KEY`] if HMAC key initialization fails.
pub fn hmac_sha256_hex(key: &[u8], message: &[u8]) -> Result<String> {
    let tag = hmac_sha256(key, message)?;
    Ok(encode_hex_lower(&tag))
}

/// Verifies a full 32-byte HMAC-SHA256 tag in constant time using
/// [`subtle::ConstantTimeEq`].
///
/// Never uses short-circuiting slice equality (`==`) on MAC tags. Truncated or
/// oversized tags are rejected (`Ok(false)`); for explicit 128-bit+ truncated
/// verification (such as RFC 4231 Test Case 5), use [`verify_hmac_sha256_truncated`].
///
/// # Errors
///
/// Returns [`ERR_SECURITY_INVALID_KEY`] if HMAC key initialization fails.
pub fn verify_hmac_sha256(key: &[u8], message: &[u8], expected_tag: &[u8]) -> Result<bool> {
    let computed = hmac_sha256(key, message)?;
    Ok(ct_eq_bytes(&computed, expected_tag))
}

/// Verifies a truncated HMAC-SHA256 tag in constant time using
/// [`subtle::ConstantTimeEq`].
///
/// Accepts tags of length `16..=32` bytes (128 to 256 bits) and returns `Ok(false)`
/// for tags shorter than [`MIN_TRUNCATED_HMAC_LEN`] or longer than [`SHA256_DIGEST_LEN`].
///
/// # Errors
///
/// Returns [`ERR_SECURITY_INVALID_KEY`] if HMAC key initialization fails.
pub fn verify_hmac_sha256_truncated(
    key: &[u8],
    message: &[u8],
    expected_tag: &[u8],
) -> Result<bool> {
    if !(MIN_TRUNCATED_HMAC_LEN..=SHA256_DIGEST_LEN).contains(&expected_tag.len()) {
        return Ok(false);
    }
    let computed = hmac_sha256(key, message)?;
    let prefix = &computed[..expected_tag.len()];
    Ok(ct_eq_bytes(prefix, expected_tag))
}

/// Compares a caller-provided secret token against an expected secret token in
/// constant time via [`SecretString::ct_eq`].
///
/// # Examples
///
/// ```
/// use forge_security::{SecretString, constant_time_verify_token};
///
/// let expected = SecretString::new("bearer-token-value");
/// assert!(constant_time_verify_token(
///     &SecretString::new("bearer-token-value"),
///     &expected,
/// ));
/// assert!(!constant_time_verify_token(
///     &SecretString::new("bearer-token-wrong"),
///     &expected,
/// ));
/// ```
pub fn constant_time_verify_token(provided: &SecretString, expected: &SecretString) -> bool {
    provided.ct_eq(expected)
}

/// Encodes `bytes` into a lowercase hexadecimal [`String`].
pub fn encode_hex_lower(bytes: &[u8]) -> String {
    const LUT: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(char::from(LUT[usize::from(byte >> 4)]));
        out.push(char::from(LUT[usize::from(byte & 0x0f)]));
    }
    out
}

/// Decodes an even-length ASCII hexadecimal string into raw bytes.
///
/// # Errors
///
/// Returns [`ERR_SECURITY_INVALID_HEX`] if `hex` has an odd length or contains
/// any non-hexadecimal character.
pub fn decode_hex(hex: &str) -> Result<Vec<u8>> {
    let bytes = hex.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return Err(ForgeError::new(
            ERR_SECURITY_INVALID_HEX,
            "hexadecimal input must have an even number of characters",
        ));
    }

    let mut out = Vec::with_capacity(bytes.len() / 2);
    let (pairs, _) = bytes.as_chunks::<2>();
    for pair in pairs {
        let hi = decode_nibble(pair[0])?;
        let lo = decode_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn decode_nibble(byte: u8) -> Result<u8> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(ForgeError::new(
            ERR_SECURITY_INVALID_HEX,
            "invalid hexadecimal character",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // =========================================================================
    // NIST FIPS 180-4 SHA-256 Official Test Vectors
    // =========================================================================

    #[test]
    fn nist_fips_180_4_sha256_empty() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn nist_fips_180_4_sha256_abc() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn nist_fips_180_4_sha256_two_block_message() {
        assert_eq!(
            sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn nist_fips_180_4_sha256_one_million_a() {
        let input = vec![b'a'; 1_000_000];
        assert_eq!(
            sha256_hex(&input),
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
        );
    }

    // =========================================================================
    // RFC 4231 HMAC-SHA-256 Official Test Vectors (ALL 7 Test Cases)
    // =========================================================================

    #[test]
    fn rfc_4231_case_1() -> Result<()> {
        let key = [0x0b_u8; 20];
        let data = b"Hi There";
        let expected_hex = "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7";

        assert_eq!(hmac_sha256_hex(&key, data)?, expected_hex);
        let expected_tag = decode_hex(expected_hex)?;
        assert!(verify_hmac_sha256(&key, data, &expected_tag)?);
        Ok(())
    }

    #[test]
    fn rfc_4231_case_2_short_key() -> Result<()> {
        let key = b"Jefe";
        let data = b"what do ya want for nothing?";
        let expected_hex = "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843";

        assert_eq!(hmac_sha256_hex(key, data)?, expected_hex);
        let expected_tag = decode_hex(expected_hex)?;
        assert!(verify_hmac_sha256(key, data, &expected_tag)?);
        Ok(())
    }

    #[test]
    fn rfc_4231_case_3() -> Result<()> {
        let key = [0xaa_u8; 20];
        let data = [0xdd_u8; 50];
        let expected_hex = "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe";

        assert_eq!(hmac_sha256_hex(&key, &data)?, expected_hex);
        let expected_tag = decode_hex(expected_hex)?;
        assert!(verify_hmac_sha256(&key, &data, &expected_tag)?);
        Ok(())
    }

    #[test]
    fn rfc_4231_case_4() -> Result<()> {
        let key = decode_hex("0102030405060708090a0b0c0d0e0f10111213141516171819")?;
        let data = [0xcd_u8; 50];
        let expected_hex = "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b";

        assert_eq!(hmac_sha256_hex(&key, &data)?, expected_hex);
        let expected_tag = decode_hex(expected_hex)?;
        assert!(verify_hmac_sha256(&key, &data, &expected_tag)?);
        Ok(())
    }

    #[test]
    fn rfc_4231_case_5_truncation_128_bit() -> Result<()> {
        let key = [0x0c_u8; 20];
        let data = b"Test With Truncation";
        let expected_truncated_hex = "a3b6167473100ee06e0c796c2955552b";
        let expected_truncated = decode_hex(expected_truncated_hex)?;

        let full_hex = hmac_sha256_hex(&key, data)?;
        assert!(full_hex.starts_with(expected_truncated_hex));

        // Full verification must reject a truncated tag to prevent downgrade attacks.
        assert!(!verify_hmac_sha256(&key, data, &expected_truncated)?);
        // Explicit truncated verification accepts 128-bit (16-byte) tags.
        assert!(verify_hmac_sha256_truncated(
            &key,
            data,
            &expected_truncated
        )?);
        // Tags shorter than 16 bytes (128 bits) are always rejected.
        assert!(!verify_hmac_sha256_truncated(
            &key,
            data,
            &expected_truncated[..15]
        )?);
        Ok(())
    }

    #[test]
    fn rfc_4231_case_6_long_key_over_block_size() -> Result<()> {
        let key = [0xaa_u8; 131];
        let data = b"Test Using Larger Than Block-Size Key - Hash Key First";
        let expected_hex = "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54";

        assert_eq!(hmac_sha256_hex(&key, data)?, expected_hex);
        let expected_tag = decode_hex(expected_hex)?;
        assert!(verify_hmac_sha256(&key, data, &expected_tag)?);
        Ok(())
    }

    #[test]
    fn rfc_4231_case_7_long_key_and_long_data() -> Result<()> {
        let key = [0xaa_u8; 131];
        let data = b"This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm.";
        let expected_hex = "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2";

        assert_eq!(hmac_sha256_hex(&key, data)?, expected_hex);
        let expected_tag = decode_hex(expected_hex)?;
        assert!(verify_hmac_sha256(&key, data, &expected_tag)?);
        Ok(())
    }

    #[test]
    fn hmac_rejects_tampered_tags_wrong_key_and_wrong_message() -> Result<()> {
        let key = b"production-hmac-key";
        let msg = b"important-audit-record";
        let tag = hmac_sha256(key, msg)?;

        assert!(verify_hmac_sha256(key, msg, &tag)?);

        // Flip every byte individually and verify each tampered tag is rejected.
        for idx in 0..tag.len() {
            let mut tampered = tag;
            tampered[idx] ^= 0x01;
            assert!(!verify_hmac_sha256(key, msg, &tampered)?);
        }

        // Flip a bit in a truncated tag and verify rejection.
        let mut tampered_trunc = tag[..MIN_TRUNCATED_HMAC_LEN].to_vec();
        tampered_trunc[0] ^= 0x80;
        assert!(!verify_hmac_sha256_truncated(key, msg, &tampered_trunc)?);

        // Wrong key or wrong message fails verification.
        assert!(!verify_hmac_sha256(b"production-hmac-keY", msg, &tag)?);
        assert!(!verify_hmac_sha256(key, b"important-audit-recorD", &tag)?);
        assert!(!verify_hmac_sha256(key, msg, &[])?);
        Ok(())
    }

    #[test]
    fn constant_time_verify_token_accepts_match_and_rejects_mismatches() {
        let expected = SecretString::new("forge_live_9876543210abcdef");
        let matching = SecretString::new("forge_live_9876543210abcdef");
        let wrong_char = SecretString::new("forge_live_9876543210abcdeF");
        let wrong_len = SecretString::new("forge_live_9876543210abcde");

        assert!(constant_time_verify_token(&matching, &expected));
        assert!(!constant_time_verify_token(&wrong_char, &expected));
        assert!(!constant_time_verify_token(&wrong_len, &expected));
    }

    #[test]
    fn decode_hex_rejects_odd_length_and_invalid_chars() {
        let odd = decode_hex("abc");
        assert!(odd.is_err());
        if let Err(err) = odd {
            assert_eq!(err.code(), ERR_SECURITY_INVALID_HEX);
        }

        let bad_char = decode_hex("zz");
        assert!(bad_char.is_err());
        if let Err(err) = bad_char {
            assert_eq!(err.code(), ERR_SECURITY_INVALID_HEX);
        }
    }
}
