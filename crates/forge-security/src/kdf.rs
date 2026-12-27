//! Key Derivation Functions (RFC 5869 HKDF-SHA256 and RFC 2898 / NIST SP 800-132 PBKDF2-HMAC-SHA256).
//!
//! All primitives in this module are implemented strictly over the audited `hmac`,
//! `sha2`, and `zeroize` crates with `#![forbid(unsafe_code)]`. Intermediate key
//! material and derived outputs are wrapped in [`zeroize::Zeroizing`] so secret
//! bytes are deterministically scrubbed on drop.

use forge_foundation::{ForgeError, Result};
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::crypto::SHA256_DIGEST_LEN;
use crate::{ERR_SECURITY_INVALID_KDF_PARAMS, ERR_SECURITY_INVALID_KEY};

type HmacSha256 = Hmac<Sha256>;

/// Maximum output key material length permitted by RFC 5869 §2.3 for HKDF-SHA256
/// (`255 * HashLen = 255 * 32 = 8160` bytes).
pub const HKDF_SHA256_MAX_OUTPUT_LEN: usize = 255 * SHA256_DIGEST_LEN;

/// Maximum number of derived key blocks permitted by RFC 2898 §5.2 (`2^32 - 1`).
const PBKDF2_MAX_BLOCKS: u64 = u32::MAX as u64;

fn init_hmac_sha256(key: &[u8]) -> Result<HmacSha256> {
    HmacSha256::new_from_slice(key).map_err(|err| {
        ForgeError::new(
            ERR_SECURITY_INVALID_KEY,
            "failed to initialize HMAC-SHA256 key",
        )
        .with_context(err.to_string())
    })
}

/// RFC 5869 §2.2 `HKDF-Extract(salt, IKM) -> PRK` using HMAC-SHA256.
///
/// When `salt` is `None` or empty, RFC 5869 specifies a salt consisting of
/// `HashLen` (32) zero octets. The returned pseudorandom key (`PRK`) is wrapped
/// in [`Zeroizing`] so it is wiped from memory on drop.
///
/// # Errors
///
/// Returns [`ERR_SECURITY_INVALID_KEY`] if HMAC initialization fails.
///
/// # Examples
///
/// ```
/// use forge_security::{encode_hex_lower, hkdf_extract};
///
/// let ikm = [0x0b_u8; 22];
/// let salt = [0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c];
/// let prk = hkdf_extract(Some(&salt), &ikm)?;
/// assert_eq!(
///     encode_hex_lower(prk.as_slice()),
///     "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5",
/// );
/// # Ok::<(), forge_foundation::ForgeError>(())
/// ```
pub fn hkdf_extract(salt: Option<&[u8]>, ikm: &[u8]) -> Result<Zeroizing<[u8; SHA256_DIGEST_LEN]>> {
    let default_salt = [0_u8; SHA256_DIGEST_LEN];
    let effective_salt = match salt {
        Some(bytes) if !bytes.is_empty() => bytes,
        _ => &default_salt,
    };

    let mut mac = init_hmac_sha256(effective_salt)?;
    mac.update(ikm);
    let prk: [u8; SHA256_DIGEST_LEN] = mac.finalize().into_bytes().into();
    Ok(Zeroizing::new(prk))
}

/// RFC 5869 §2.3 `HKDF-Expand(PRK, info, L) -> OKM` using HMAC-SHA256.
///
/// Expands a pseudorandom key `prk` (at least [`SHA256_DIGEST_LEN`] bytes) and
/// optional context `info` into `okm_len` bytes of output keying material wrapped
/// in [`Zeroizing`].
///
/// # Errors
///
/// - Returns [`ERR_SECURITY_INVALID_KDF_PARAMS`] if `prk.len() < SHA256_DIGEST_LEN`
///   or `okm_len > HKDF_SHA256_MAX_OUTPUT_LEN` (`8160` bytes).
/// - Returns [`ERR_SECURITY_INVALID_KEY`] if HMAC initialization fails.
pub fn hkdf_expand(prk: &[u8], info: &[u8], okm_len: usize) -> Result<Zeroizing<Vec<u8>>> {
    if prk.len() < SHA256_DIGEST_LEN {
        return Err(ForgeError::new(
            ERR_SECURITY_INVALID_KDF_PARAMS,
            "HKDF-SHA256 PRK must be at least 32 bytes (HashLen)",
        ));
    }
    if okm_len > HKDF_SHA256_MAX_OUTPUT_LEN {
        return Err(ForgeError::new(
            ERR_SECURITY_INVALID_KDF_PARAMS,
            format!(
                "HKDF-SHA256 output length {okm_len} exceeds RFC 5869 maximum of {HKDF_SHA256_MAX_OUTPUT_LEN} bytes"
            ),
        ));
    }
    if okm_len == 0 {
        return Ok(Zeroizing::new(Vec::new()));
    }

    let blocks = okm_len.div_ceil(SHA256_DIGEST_LEN);
    let base_mac = init_hmac_sha256(prk)?;
    let mut okm = Zeroizing::new(Vec::with_capacity(okm_len));
    let mut prev_block = Zeroizing::new([0_u8; SHA256_DIGEST_LEN]);

    for block_idx in 1..=blocks {
        let counter = u8::try_from(block_idx).map_err(|_| {
            ForgeError::new(
                ERR_SECURITY_INVALID_KDF_PARAMS,
                "HKDF-SHA256 block counter overflow",
            )
        })?;

        let mut mac = base_mac.clone();
        if block_idx > 1 {
            mac.update(prev_block.as_slice());
        }
        mac.update(info);
        mac.update(&[counter]);

        *prev_block = mac.finalize().into_bytes().into();
        let remaining = okm_len - okm.len();
        let to_copy = remaining.min(SHA256_DIGEST_LEN);
        okm.extend_from_slice(&prev_block[..to_copy]);
    }

    Ok(okm)
}

/// One-shot RFC 5869 HKDF-SHA256 (`HKDF-Extract` followed by `HKDF-Expand`).
///
/// # Errors
///
/// - Returns [`ERR_SECURITY_INVALID_KDF_PARAMS`] if `okm_len > HKDF_SHA256_MAX_OUTPUT_LEN`.
/// - Returns [`ERR_SECURITY_INVALID_KEY`] if HMAC initialization fails.
///
/// # Examples
///
/// ```
/// use forge_security::{encode_hex_lower, hkdf_sha256};
///
/// let ikm = [0x0b_u8; 22];
/// let okm = hkdf_sha256(None, &ikm, b"", 42)?;
/// assert_eq!(
///     encode_hex_lower(okm.as_slice()),
///     "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8",
/// );
/// # Ok::<(), forge_foundation::ForgeError>(())
/// ```
pub fn hkdf_sha256(
    salt: Option<&[u8]>,
    ikm: &[u8],
    info: &[u8],
    okm_len: usize,
) -> Result<Zeroizing<Vec<u8>>> {
    let prk = hkdf_extract(salt, ikm)?;
    hkdf_expand(prk.as_slice(), info, okm_len)
}

/// RFC 2898 §5.2 / NIST SP 800-132 `PBKDF2-HMAC-SHA256` key derivation.
///
/// Derives `dk_len` bytes from `password`, `salt`, and `iterations` using
/// HMAC-SHA256 as the pseudorandom function. Intermediate state and the returned
/// derived key buffer are wrapped in [`Zeroizing`].
///
/// # Errors
///
/// - Returns [`ERR_SECURITY_INVALID_KDF_PARAMS`] if `iterations == 0`,
///   `dk_len == 0`, or `dk_len` exceeds RFC 2898's `(2^32 - 1) * 32` byte bound.
/// - Returns [`ERR_SECURITY_INVALID_KEY`] if HMAC initialization fails.
///
/// # Examples
///
/// ```
/// use forge_security::{encode_hex_lower, pbkdf2_hmac_sha256};
///
/// let dk = pbkdf2_hmac_sha256(b"password", b"salt", 1, 32)?;
/// assert_eq!(
///     encode_hex_lower(dk.as_slice()),
///     "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b",
/// );
/// # Ok::<(), forge_foundation::ForgeError>(())
/// ```
pub fn pbkdf2_hmac_sha256(
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    dk_len: usize,
) -> Result<Zeroizing<Vec<u8>>> {
    if iterations == 0 {
        return Err(ForgeError::new(
            ERR_SECURITY_INVALID_KDF_PARAMS,
            "PBKDF2-HMAC-SHA256 iterations must be at least 1",
        ));
    }
    if dk_len == 0 {
        return Err(ForgeError::new(
            ERR_SECURITY_INVALID_KDF_PARAMS,
            "PBKDF2-HMAC-SHA256 dk_len must be at least 1",
        ));
    }

    let block_count = dk_len.div_ceil(SHA256_DIGEST_LEN);
    let block_count_u64 = u64::try_from(block_count).unwrap_or(u64::MAX);
    if block_count_u64 > PBKDF2_MAX_BLOCKS {
        return Err(ForgeError::new(
            ERR_SECURITY_INVALID_KDF_PARAMS,
            "PBKDF2-HMAC-SHA256 dk_len exceeds RFC 2898 maximum output size",
        ));
    }

    let base_mac = init_hmac_sha256(password)?;
    let mut dk = Zeroizing::new(Vec::with_capacity(dk_len));
    let mut u_block = Zeroizing::new([0_u8; SHA256_DIGEST_LEN]);
    let mut t_block = Zeroizing::new([0_u8; SHA256_DIGEST_LEN]);

    for block_idx in 1..=block_count {
        let block_num = u32::try_from(block_idx).map_err(|_| {
            ForgeError::new(
                ERR_SECURITY_INVALID_KDF_PARAMS,
                "PBKDF2-HMAC-SHA256 block index overflow",
            )
        })?;

        // U_1 = PRF(Password, Salt || INT_32_BE(i))
        let mut mac = base_mac.clone();
        mac.update(salt);
        mac.update(&block_num.to_be_bytes());
        *u_block = mac.finalize().into_bytes().into();
        *t_block = *u_block;

        // U_2 .. U_c
        for _ in 1..iterations {
            let mut iter_mac = base_mac.clone();
            iter_mac.update(u_block.as_slice());
            *u_block = iter_mac.finalize().into_bytes().into();
            for (t_byte, u_byte) in t_block.iter_mut().zip(u_block.iter()) {
                *t_byte ^= *u_byte;
            }
        }

        let remaining = dk_len - dk.len();
        let to_copy = remaining.min(SHA256_DIGEST_LEN);
        dk.extend_from_slice(&t_block[..to_copy]);
    }

    Ok(dk)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{decode_hex, encode_hex_lower};

    // =========================================================================
    // RFC 5869 Appendix A Official HKDF-SHA256 Test Vectors (Cases 1, 2, 3)
    // =========================================================================

    #[test]
    fn rfc_5869_appendix_a_test_case_1() -> Result<()> {
        let ikm = [0x0b_u8; 22];
        let salt = decode_hex("000102030405060708090a0b0c")?;
        let info = decode_hex("f0f1f2f3f4f5f6f7f8f9")?;
        let expected_prk = "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5";
        let expected_okm =
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865";

        let prk = hkdf_extract(Some(&salt), &ikm)?;
        assert_eq!(encode_hex_lower(prk.as_slice()), expected_prk);

        let okm = hkdf_expand(prk.as_slice(), &info, 42)?;
        assert_eq!(encode_hex_lower(okm.as_slice()), expected_okm);

        let one_shot = hkdf_sha256(Some(&salt), &ikm, &info, 42)?;
        assert_eq!(one_shot.as_slice(), okm.as_slice());
        Ok(())
    }

    #[test]
    fn rfc_5869_appendix_a_test_case_2_longer_inputs_and_outputs() -> Result<()> {
        let ikm: Vec<u8> = (0x00_u8..=0x4f_u8).collect();
        let salt: Vec<u8> = (0x60_u8..=0xaf_u8).collect();
        let info: Vec<u8> = (0xb0_u8..=0xff_u8).collect();
        let expected_prk = "06a6b88c5853361a06104c9ceb35b45cef760014904671014a193f40c15fc244";
        let expected_okm = concat!(
            "b11e398dc80327a1c8e7f78c596a4934",
            "4f012eda2d4efad8a050cc4c19afa97c",
            "59045a99cac7827271cb41c65e590e09",
            "da3275600c2f09b8367793a9aca3db71",
            "cc30c58179ec3e87c14c01d5c1f3434f",
            "1d87"
        );

        let prk = hkdf_extract(Some(&salt), &ikm)?;
        assert_eq!(encode_hex_lower(prk.as_slice()), expected_prk);

        let okm = hkdf_expand(prk.as_slice(), &info, 82)?;
        assert_eq!(encode_hex_lower(okm.as_slice()), expected_okm);

        let one_shot = hkdf_sha256(Some(&salt), &ikm, &info, 82)?;
        assert_eq!(one_shot.as_slice(), okm.as_slice());
        Ok(())
    }

    #[test]
    fn rfc_5869_appendix_a_test_case_3_zero_length_salt_and_info() -> Result<()> {
        let ikm = [0x0b_u8; 22];
        let expected_prk = "19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04";
        let expected_okm =
            "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8";

        // Both None and Some(&[]) must produce identical RFC 5869 zero-salt PRK & OKM.
        let prk_none = hkdf_extract(None, &ikm)?;
        let prk_empty = hkdf_extract(Some(&[]), &ikm)?;
        assert_eq!(encode_hex_lower(prk_none.as_slice()), expected_prk);
        assert_eq!(encode_hex_lower(prk_empty.as_slice()), expected_prk);

        let okm_none = hkdf_sha256(None, &ikm, b"", 42)?;
        let okm_empty = hkdf_sha256(Some(&[]), &ikm, b"", 42)?;
        assert_eq!(encode_hex_lower(okm_none.as_slice()), expected_okm);
        assert_eq!(encode_hex_lower(okm_empty.as_slice()), expected_okm);
        Ok(())
    }

    #[test]
    fn hkdf_enforces_max_output_length_and_prk_length_boundaries() -> Result<()> {
        let prk = hkdf_extract(Some(b"salt"), b"ikm")?;

        // Exact max boundary (255 * 32 = 8160 bytes) succeeds.
        let max_okm = hkdf_expand(prk.as_slice(), b"boundary", HKDF_SHA256_MAX_OUTPUT_LEN)?;
        assert_eq!(max_okm.len(), 8160);

        // Zero-length OKM returns an empty buffer cleanly.
        let zero_okm = hkdf_expand(prk.as_slice(), b"empty", 0)?;
        assert!(zero_okm.is_empty());

        // 8161 bytes (255 * 32 + 1) MUST be rejected with ERR_SECURITY_INVALID_KDF_PARAMS.
        let overflow = hkdf_expand(prk.as_slice(), b"boundary", HKDF_SHA256_MAX_OUTPUT_LEN + 1);
        assert!(overflow.is_err());
        if let Err(err) = overflow {
            assert_eq!(err.code(), ERR_SECURITY_INVALID_KDF_PARAMS);
        }

        // One-shot hkdf_sha256 also rejects > 8160 bytes.
        let one_shot_overflow = hkdf_sha256(
            Some(b"salt"),
            b"ikm",
            b"info",
            HKDF_SHA256_MAX_OUTPUT_LEN + 1,
        );
        assert!(one_shot_overflow.is_err());
        if let Err(err) = one_shot_overflow {
            assert_eq!(err.code(), ERR_SECURITY_INVALID_KDF_PARAMS);
        }

        // PRK shorter than 32 bytes (HashLen) is rejected.
        let short_prk = hkdf_expand(&[0xaa_u8; 31], b"info", 32);
        assert!(short_prk.is_err());
        if let Err(err) = short_prk {
            assert_eq!(err.code(), ERR_SECURITY_INVALID_KDF_PARAMS);
        }
        Ok(())
    }

    // =========================================================================
    // RFC 2898 / RFC 6070 / NIST SP 800-132 PBKDF2-HMAC-SHA256 Test Vectors
    // =========================================================================

    #[test]
    fn pbkdf2_hmac_sha256_official_test_vectors() -> Result<()> {
        struct Pbkdf2Vector {
            password: &'static [u8],
            salt: &'static [u8],
            iterations: u32,
            dk_len: usize,
            expected_hex: &'static str,
        }

        let cases = [
            Pbkdf2Vector {
                password: b"password",
                salt: b"salt",
                iterations: 1,
                dk_len: 32,
                expected_hex: "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b",
            },
            Pbkdf2Vector {
                password: b"password",
                salt: b"salt",
                iterations: 2,
                dk_len: 32,
                expected_hex: "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43",
            },
            Pbkdf2Vector {
                password: b"password",
                salt: b"salt",
                iterations: 4096,
                dk_len: 32,
                expected_hex: "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a",
            },
            Pbkdf2Vector {
                password: b"passwordPASSWORDpassword",
                salt: b"saltSALTsaltSALTsaltSALTsaltSALTsalt",
                iterations: 4096,
                dk_len: 40,
                expected_hex: "348c89dbcbd32b2f32d814b8116e84cf2b17347ebc1800181c4e2a1fb8dd53e1c635518c7dac47e9",
            },
            Pbkdf2Vector {
                password: b"pass\0word",
                salt: b"sa\0lt",
                iterations: 4096,
                dk_len: 16,
                expected_hex: "89b69d0516f829893c696226650a8687",
            },
        ];

        for case in cases {
            let dk = pbkdf2_hmac_sha256(case.password, case.salt, case.iterations, case.dk_len)?;
            assert_eq!(dk.len(), case.dk_len);
            assert_eq!(encode_hex_lower(dk.as_slice()), case.expected_hex);
        }
        Ok(())
    }

    #[test]
    fn pbkdf2_rejects_zero_iterations_and_zero_dk_len() {
        let zero_iters = pbkdf2_hmac_sha256(b"password", b"salt", 0, 32);
        assert!(zero_iters.is_err());
        if let Err(err) = zero_iters {
            assert_eq!(err.code(), ERR_SECURITY_INVALID_KDF_PARAMS);
        }

        let zero_len = pbkdf2_hmac_sha256(b"password", b"salt", 1000, 0);
        assert!(zero_len.is_err());
        if let Err(err) = zero_len {
            assert_eq!(err.code(), ERR_SECURITY_INVALID_KDF_PARAMS);
        }
    }
}
