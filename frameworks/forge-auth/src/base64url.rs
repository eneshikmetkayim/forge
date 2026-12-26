//! Pure-Rust strict RFC 4648 §5 `Base64URL` encoding and decoding (no padding).

use forge_foundation::{ForgeError, Result};

use crate::ERR_AUTH_INVALID_BASE64URL;

const ENCODE_TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Encodes `input` using RFC 4648 §5 URL-safe Base64 without `=` padding.
pub fn encode_base64url(input: &[u8]) -> String {
    if input.is_empty() {
        return String::new();
    }

    let out_len = input.len().div_ceil(3) * 4;
    let mut out = String::with_capacity(out_len);

    let (chunks, rem) = input.as_chunks::<3>();
    for chunk in chunks {
        let n = (u32::from(chunk[0]) << 16) | (u32::from(chunk[1]) << 8) | u32::from(chunk[2]);
        out.push(char::from(ENCODE_TABLE[((n >> 18) & 0x3f) as usize]));
        out.push(char::from(ENCODE_TABLE[((n >> 12) & 0x3f) as usize]));
        out.push(char::from(ENCODE_TABLE[((n >> 6) & 0x3f) as usize]));
        out.push(char::from(ENCODE_TABLE[(n & 0x3f) as usize]));
    }

    match rem.len() {
        1 => {
            let n = u32::from(rem[0]) << 16;
            out.push(char::from(ENCODE_TABLE[((n >> 18) & 0x3f) as usize]));
            out.push(char::from(ENCODE_TABLE[((n >> 12) & 0x3f) as usize]));
        }
        2 => {
            let n = (u32::from(rem[0]) << 16) | (u32::from(rem[1]) << 8);
            out.push(char::from(ENCODE_TABLE[((n >> 18) & 0x3f) as usize]));
            out.push(char::from(ENCODE_TABLE[((n >> 12) & 0x3f) as usize]));
            out.push(char::from(ENCODE_TABLE[((n >> 6) & 0x3f) as usize]));
        }
        _ => {}
    }

    out
}

/// Strictly decodes an unpadded RFC 4648 §5 URL-safe Base64 string.
///
/// Rejects:
/// - Any `=` padding characters
/// - Standard Base64 characters `+` or `/`
/// - Whitespace or non-alphabet bytes
/// - Invalid encoded lengths (`len % 4 == 1`)
/// - Non-canonical trailing bits (RFC 4648 §3.5)
///
/// # Errors
///
/// Returns [`ERR_AUTH_INVALID_BASE64URL`] if `input` is malformed or non-canonical.
pub fn decode_base64url(input: &str) -> Result<Vec<u8>> {
    let bytes = input.as_bytes();
    if bytes.is_empty() {
        return Ok(Vec::new());
    }

    let rem_len = bytes.len() % 4;
    if rem_len == 1 {
        return Err(ForgeError::new(
            ERR_AUTH_INVALID_BASE64URL,
            "invalid base64url length",
        ));
    }

    let out_len = (bytes.len() / 4) * 3
        + match rem_len {
            2 => 1,
            3 => 2,
            _ => 0,
        };
    let mut out = Vec::with_capacity(out_len);

    let (chunks, rem) = bytes.as_chunks::<4>();
    for chunk in chunks {
        let v0 = decode_sextet(chunk[0])?;
        let v1 = decode_sextet(chunk[1])?;
        let v2 = decode_sextet(chunk[2])?;
        let v3 = decode_sextet(chunk[3])?;

        out.push((v0 << 2) | (v1 >> 4));
        out.push((v1 << 4) | (v2 >> 2));
        out.push((v2 << 6) | v3);
    }

    match rem.len() {
        2 => {
            let v0 = decode_sextet(rem[0])?;
            let v1 = decode_sextet(rem[1])?;
            if (v1 & 0x0f) != 0 {
                return Err(ForgeError::new(
                    ERR_AUTH_INVALID_BASE64URL,
                    "non-canonical trailing bits in base64url input",
                ));
            }
            out.push((v0 << 2) | (v1 >> 4));
        }
        3 => {
            let v0 = decode_sextet(rem[0])?;
            let v1 = decode_sextet(rem[1])?;
            let v2 = decode_sextet(rem[2])?;
            if (v2 & 0x03) != 0 {
                return Err(ForgeError::new(
                    ERR_AUTH_INVALID_BASE64URL,
                    "non-canonical trailing bits in base64url input",
                ));
            }
            out.push((v0 << 2) | (v1 >> 4));
            out.push((v1 << 4) | (v2 >> 2));
        }
        _ => {}
    }

    Ok(out)
}

fn decode_sextet(byte: u8) -> Result<u8> {
    match byte {
        b'A'..=b'Z' => Ok(byte - b'A'),
        b'a'..=b'z' => Ok(byte - b'a' + 26),
        b'0'..=b'9' => Ok(byte - b'0' + 52),
        b'-' => Ok(62),
        b'_' => Ok(63),
        _ => Err(ForgeError::new(
            ERR_AUTH_INVALID_BASE64URL,
            "invalid character in base64url input",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc_4648_unpadded_vectors_round_trip() -> Result<()> {
        let cases: &[(&[u8], &str)] = &[
            (b"", ""),
            (b"f", "Zg"),
            (b"fo", "Zm8"),
            (b"foo", "Zm9v"),
            (b"foob", "Zm9vYg"),
            (b"fooba", "Zm9vYmE"),
            (b"foobar", "Zm9vYmFy"),
            (&[0xfb, 0xff, 0xfe], "-__-"),
        ];

        for &(raw, expected) in cases {
            let encoded = encode_base64url(raw);
            assert_eq!(encoded, expected);
            assert_eq!(decode_base64url(&encoded)?, raw);
        }
        Ok(())
    }

    #[test]
    fn rejects_padding_standard_alphabet_whitespace_bad_length_and_non_canonical_bits() {
        let invalid_inputs = [
            "Zg==",   // '=' padding rejected
            "Zm8=",   // '=' padding rejected
            "ab+c",   // '+' standard base64 rejected
            "ab/c",   // '/' standard base64 rejected
            "Zm9v\n", // whitespace rejected
            " Zm9v",  // leading space rejected
            "A",      // len % 4 == 1 invalid
            "AAAAA",  // len % 4 == 1 invalid
            "Zh",     // non-canonical trailing bits for 2-char tail ('h' has low 4 bits != 0)
            "Zm9",    // non-canonical trailing bits for 3-char tail ('9' = 61, 61 & 3 == 1 != 0)
            "non-ascii-\u{00e9}",
        ];

        for invalid in invalid_inputs {
            let err = decode_base64url(invalid);
            assert!(err.is_err(), "expected base64url rejection for '{invalid}'");
            if let Err(err) = err {
                assert_eq!(err.code(), ERR_AUTH_INVALID_BASE64URL);
            }
        }
    }
}
