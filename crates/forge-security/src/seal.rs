//! Authenticated encryption (`SealBox`) using domain-separated HKDF-SHA256,
//! SHA-256-CTR encryption, and HMAC-SHA256 Encrypt-then-MAC authentication.
//!
//! # Cryptographic Construction & Interoperability Note
//!
//! [`SealBox`] is a **domain-separated SHA-256-CTR + HMAC-SHA256 Encrypt-then-MAC**
//! authenticated encryption construction built exclusively on audited workspace
//! `RustCrypto` and Dalek primitives (`sha2`, `hmac`, `subtle`, `zeroize`) with
//! `#![forbid(unsafe_code)]` and zero additional external crate dependencies:
//!
//! 1. **Per-Message Subkey Derivation:** Splits a 32-byte master key and a 16-byte
//!    nonce via RFC 5869 [`crate::hkdf_sha256`] into two independent 32-byte keys
//!    (`enc_key`, `mac_key`) stored in [`zeroize::Zeroizing`].
//! 2. **Encryption (SHA-256-CTR):** Generates 32-byte keystream blocks as
//!    `SHA256(enc_key || nonce || counter_be_u64)` for `counter = 0, 1, 2, ...`
//!    and XORs them with the plaintext, enforcing [`SEAL_MAX_PLAINTEXT_LEN`] to
//!    prevent counter wraparound or excessive memory allocation.
//! 3. **Authentication (Encrypt-then-MAC):** Computes a 32-byte tag over all
//!    framing, associated data, and ciphertext:
//!    `tag = HMAC-SHA256(mac_key, version_byte || nonce || (aad_len_be_u64) || aad || (ct_len_be_u64) || ciphertext)`.
//! 4. **Verify-Before-Decrypt (`open`):** Verifies the version byte and computes
//!    the expected MAC tag **first** using [`subtle::ConstantTimeEq`]. On any
//!    mismatch, [`SealBox::open`] immediately returns
//!    [`ERR_SECURITY_AUTHENTICATION_FAILED`] without ever decrypting or releasing
//!    plaintext bytes.
//!
//! **Wire-Protocol Interoperability:** [`SealBox`] is designed for internal FORGE
//! storage/token sealing where zero additional external crates are desired. For
//! external network or cross-language wire-protocol interoperability, prefer
//! IETF/NIST standardized AEAD schemes such as **AES-256-GCM** or
//! **ChaCha20-Poly1305**.
//!
//! **Nonce Uniqueness Requirement:** Callers MUST NEVER reuse the same 16-byte
//! `nonce` with the same master key across distinct plaintexts.

use core::fmt;

use forge_foundation::{ForgeError, Result};
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::crypto::SHA256_DIGEST_LEN;
use crate::kdf::hkdf_sha256;
use crate::secret::{REDACTED_PLACEHOLDER, SecretBytes};
use crate::{ERR_SECURITY_AUTHENTICATION_FAILED, ERR_SECURITY_INVALID_KEY};

type HmacSha256 = Hmac<Sha256>;
type Subkey = Zeroizing<[u8; SEAL_KEY_LEN]>;

/// Wire format version byte for [`SealBox`] v1 envelopes.
pub const SEAL_VERSION_V1: u8 = 0x01;

/// Required master key length in bytes (256 bits).
pub const SEAL_KEY_LEN: usize = 32;

/// Required per-message nonce length in bytes (128 bits).
pub const SEAL_NONCE_LEN: usize = 16;

/// Authentication tag length in bytes (256-bit HMAC-SHA256).
pub const SEAL_TAG_LEN: usize = SHA256_DIGEST_LEN;

/// Fixed envelope overhead in bytes (`1`-byte version header + `32`-byte HMAC tag).
pub const SEAL_OVERHEAD_LEN: usize = 1 + SEAL_TAG_LEN;

/// Maximum permitted plaintext/ciphertext length (64 MiB), guarding against
/// CTR counter wraparound and unbounded allocation.
pub const SEAL_MAX_PLAINTEXT_LEN: usize = 64 * 1024 * 1024;

const SEAL_KDF_INFO: &[u8] = b"forge-security:sealbox:v1:enc+mac";

/// Authenticated encryption box implementing HKDF-SHA256 + SHA-256-CTR +
/// HMAC-SHA256 Encrypt-then-MAC (`version_byte || ciphertext || tag`).
///
/// The master key is deterministically wiped on drop via [`ZeroizeOnDrop`], and
/// both [`fmt::Debug`] and [`fmt::Display`] unconditionally emit `"[REDACTED]"`.
///
/// # Examples
///
/// ```
/// use forge_security::{SEAL_KEY_LEN, SEAL_NONCE_LEN, SealBox};
///
/// let box_ = SealBox::new([0x42_u8; SEAL_KEY_LEN]);
/// let nonce = [0x11_u8; SEAL_NONCE_LEN];
/// let aad = b"tenant=42;purpose=session";
/// let sealed = box_.seal(&nonce, aad, b"top-secret payload")?;
/// let opened = box_.open(&nonce, aad, &sealed)?;
/// assert_eq!(opened.as_slice(), b"top-secret payload");
/// # Ok::<(), forge_foundation::ForgeError>(())
/// ```
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SealBox {
    master_key: [u8; SEAL_KEY_LEN],
}

impl SealBox {
    /// Constructs a [`SealBox`] from a fixed 32-byte master key.
    pub const fn new(master_key: [u8; SEAL_KEY_LEN]) -> Self {
        Self { master_key }
    }

    /// Constructs a [`SealBox`] from a key slice, requiring exact length [`SEAL_KEY_LEN`].
    ///
    /// # Errors
    ///
    /// Returns [`ERR_SECURITY_INVALID_KEY`] if `master_key.len() != SEAL_KEY_LEN`.
    pub fn from_slice(master_key: &[u8]) -> Result<Self> {
        let key: [u8; SEAL_KEY_LEN] = master_key.try_into().map_err(|_| {
            ForgeError::new(
                ERR_SECURITY_INVALID_KEY,
                format!(
                    "SealBox master key must be exactly {SEAL_KEY_LEN} bytes, got {}",
                    master_key.len()
                ),
            )
        })?;
        Ok(Self::new(key))
    }

    /// Constructs a [`SealBox`] from a [`SecretBytes`] buffer, requiring exact length
    /// [`SEAL_KEY_LEN`].
    ///
    /// # Errors
    ///
    /// Returns [`ERR_SECURITY_INVALID_KEY`] if `master_key.len() != SEAL_KEY_LEN`.
    pub fn from_secret(master_key: &SecretBytes) -> Result<Self> {
        Self::from_slice(master_key.expose_secret())
    }

    /// Encrypts `plaintext` and authenticates `(SEAL_VERSION_V1, nonce, aad, ciphertext)`
    /// using Encrypt-then-MAC, returning `version_byte || ciphertext || tag`.
    ///
    /// # Errors
    ///
    /// - Returns [`ERR_SECURITY_AUTHENTICATION_FAILED`] if `plaintext.len()` exceeds
    ///   [`SEAL_MAX_PLAINTEXT_LEN`].
    /// - Propagates KDF/HMAC initialization errors if cryptographic primitives fail.
    pub fn seal(
        &self,
        nonce: &[u8; SEAL_NONCE_LEN],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>> {
        self.seal_with_limit(nonce, aad, plaintext, SEAL_MAX_PLAINTEXT_LEN)
    }

    /// Verifies the version header and HMAC-SHA256 tag in constant time **before**
    /// decrypting `sealed` (`version_byte || ciphertext || tag`).
    ///
    /// Plaintext is NEVER decrypted or returned when verification fails. Any 1-bit
    /// modification to the version byte, nonce, associated data, ciphertext, or tag
    /// is rejected with [`ERR_SECURITY_AUTHENTICATION_FAILED`].
    ///
    /// # Errors
    ///
    /// Returns [`ERR_SECURITY_AUTHENTICATION_FAILED`] if `sealed` is truncated,
    /// exceeds [`SEAL_MAX_PLAINTEXT_LEN`], has an unsupported version byte, or fails
    /// constant-time HMAC-SHA256 authentication.
    pub fn open(
        &self,
        nonce: &[u8; SEAL_NONCE_LEN],
        aad: &[u8],
        sealed: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>> {
        if sealed.len() < SEAL_OVERHEAD_LEN {
            return Err(ForgeError::new(
                ERR_SECURITY_AUTHENTICATION_FAILED,
                "sealed envelope is truncated or malformed",
            ));
        }

        let version = sealed[0];
        let tag_offset = sealed.len() - SEAL_TAG_LEN;
        let ciphertext = &sealed[1..tag_offset];
        let provided_tag = &sealed[tag_offset..];

        if ciphertext.len() > SEAL_MAX_PLAINTEXT_LEN {
            return Err(ForgeError::new(
                ERR_SECURITY_AUTHENTICATION_FAILED,
                "sealed ciphertext exceeds maximum supported length",
            ));
        }

        let (enc_key, mac_key) = self.derive_subkeys(nonce)?;

        // Encrypt-then-MAC invariant: compute and verify the MAC tag FIRST in constant
        // time, and check the version byte before invoking decryption.
        let expected_tag = compute_mac_tag(&mac_key, version, nonce, aad, ciphertext)?;
        let tag_matches = bool::from(expected_tag.ct_eq(provided_tag));
        let version_matches = version == SEAL_VERSION_V1;
        if !(tag_matches && version_matches) {
            return Err(ForgeError::new(
                ERR_SECURITY_AUTHENTICATION_FAILED,
                "authenticated decryption failed: integrity tag or envelope header mismatch",
            ));
        }

        let mut plaintext = Zeroizing::new(vec![0_u8; ciphertext.len()]);
        apply_sha256_ctr_keystream(&enc_key, nonce, ciphertext, &mut plaintext)?;
        Ok(plaintext)
    }

    fn seal_with_limit(
        &self,
        nonce: &[u8; SEAL_NONCE_LEN],
        aad: &[u8],
        plaintext: &[u8],
        max_len: usize,
    ) -> Result<Vec<u8>> {
        if plaintext.len() > max_len {
            return Err(ForgeError::new(
                ERR_SECURITY_AUTHENTICATION_FAILED,
                format!(
                    "plaintext length {} exceeds maximum permitted size of {max_len} bytes",
                    plaintext.len()
                ),
            ));
        }

        let (enc_key, mac_key) = self.derive_subkeys(nonce)?;

        let mut out = Vec::with_capacity(SEAL_OVERHEAD_LEN + plaintext.len());
        out.push(SEAL_VERSION_V1);
        out.resize(1 + plaintext.len(), 0_u8);

        apply_sha256_ctr_keystream(&enc_key, nonce, plaintext, &mut out[1..])?;
        let tag = compute_mac_tag(&mac_key, SEAL_VERSION_V1, nonce, aad, &out[1..])?;
        out.extend_from_slice(&tag);
        Ok(out)
    }

    fn derive_subkeys(&self, nonce: &[u8; SEAL_NONCE_LEN]) -> Result<(Subkey, Subkey)> {
        let okm = hkdf_sha256(
            Some(nonce.as_slice()),
            &self.master_key,
            SEAL_KDF_INFO,
            SEAL_KEY_LEN * 2,
        )?;
        let mut enc_key = Zeroizing::new([0_u8; SEAL_KEY_LEN]);
        let mut mac_key = Zeroizing::new([0_u8; SEAL_KEY_LEN]);
        enc_key.copy_from_slice(&okm[..SEAL_KEY_LEN]);
        mac_key.copy_from_slice(&okm[SEAL_KEY_LEN..]);
        Ok((enc_key, mac_key))
    }
}

impl fmt::Debug for SealBox {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED_PLACEHOLDER)
    }
}

impl fmt::Display for SealBox {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED_PLACEHOLDER)
    }
}

fn apply_sha256_ctr_keystream(
    enc_key: &Subkey,
    nonce: &[u8; SEAL_NONCE_LEN],
    input: &[u8],
    output: &mut [u8],
) -> Result<()> {
    debug_assert_eq!(input.len(), output.len());

    let mut counter: u64 = 0;
    let mut keystream_block = Zeroizing::new([0_u8; SHA256_DIGEST_LEN]);

    for (in_chunk, out_chunk) in input
        .chunks(SHA256_DIGEST_LEN)
        .zip(output.chunks_mut(SHA256_DIGEST_LEN))
    {
        let mut hasher = Sha256::new();
        hasher.update(enc_key.as_slice());
        hasher.update(nonce);
        hasher.update(counter.to_be_bytes());
        *keystream_block = hasher.finalize().into();

        for ((dst, &src), &ks) in out_chunk
            .iter_mut()
            .zip(in_chunk.iter())
            .zip(keystream_block.iter())
        {
            *dst = src ^ ks;
        }

        counter = counter.checked_add(1).ok_or_else(|| {
            ForgeError::new(
                ERR_SECURITY_AUTHENTICATION_FAILED,
                "SHA-256-CTR block counter overflow",
            )
        })?;
    }

    Ok(())
}

fn compute_mac_tag(
    mac_key: &Subkey,
    version: u8,
    nonce: &[u8; SEAL_NONCE_LEN],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<[u8; SEAL_TAG_LEN]> {
    let aad_len = u64::try_from(aad.len()).map_err(|_| {
        ForgeError::new(
            ERR_SECURITY_AUTHENTICATION_FAILED,
            "associated data length exceeds u64 framing limit",
        )
    })?;
    let ct_len = u64::try_from(ciphertext.len()).map_err(|_| {
        ForgeError::new(
            ERR_SECURITY_AUTHENTICATION_FAILED,
            "ciphertext length exceeds u64 framing limit",
        )
    })?;

    let mut mac = HmacSha256::new_from_slice(mac_key.as_slice()).map_err(|err| {
        ForgeError::new(
            ERR_SECURITY_INVALID_KEY,
            "failed to initialize SealBox HMAC-SHA256 key",
        )
        .with_context(err.to_string())
    })?;

    mac.update(&[version]);
    mac.update(nonce);
    mac.update(&aad_len.to_be_bytes());
    mac.update(aad);
    mac.update(&ct_len.to_be_bytes());
    mac.update(ciphertext);

    Ok(mac.finalize().into_bytes().into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_and_open_round_trip_empty_single_and_multi_block_payloads() -> Result<()> {
        let master_key = [0x37_u8; SEAL_KEY_LEN];
        let seal_box = SealBox::new(master_key);
        let nonce = [0x9a_u8; SEAL_NONCE_LEN];
        let aad = b"header:v1:user=alice";

        let lengths = [0_usize, 1, 15, 31, 32, 33, 64, 65, 257, 1024];
        for len in lengths {
            let plaintext: Vec<u8> = (0..len)
                .map(|i| u8::try_from((i * 13 + 7) & 0xff).unwrap_or(0))
                .collect();
            let sealed = seal_box.seal(&nonce, aad, &plaintext)?;
            assert_eq!(sealed.len(), SEAL_OVERHEAD_LEN + len);
            assert_eq!(sealed[0], SEAL_VERSION_V1);
            if len >= 8 {
                // Ciphertext must differ from plaintext.
                assert_ne!(&sealed[1..=len], plaintext.as_slice());
            }

            let opened = seal_box.open(&nonce, aad, &sealed)?;
            assert_eq!(opened.as_slice(), plaintext.as_slice());
        }
        Ok(())
    }

    #[test]
    fn rejects_every_single_bit_flip_in_version_nonce_aad_ciphertext_and_tag() -> Result<()> {
        let seal_box = SealBox::from_slice(&[0x5c_u8; SEAL_KEY_LEN])?;
        let nonce = [0x24_u8; SEAL_NONCE_LEN];
        let aad = b"aad-context-payload";
        let plaintext = b"confidential-enterprise-record-1234567890-abcdef";
        let sealed = seal_box.seal(&nonce, aad, plaintext)?;

        // 1. Flip bit in version header byte.
        let mut flipped_version = sealed.clone();
        flipped_version[0] ^= 0x01;
        assert!(matches!(
            seal_box.open(&nonce, aad, &flipped_version),
            Err(err) if err.code() == ERR_SECURITY_AUTHENTICATION_FAILED
        ));

        // 2. Flip every byte in nonce (1-bit flip each).
        for idx in 0..SEAL_NONCE_LEN {
            let mut flipped_nonce = nonce;
            flipped_nonce[idx] ^= 0x01;
            assert!(matches!(
                seal_box.open(&flipped_nonce, aad, &sealed),
                Err(err) if err.code() == ERR_SECURITY_AUTHENTICATION_FAILED
            ));
        }

        // 3. Flip every byte in AAD (1-bit flip each).
        for idx in 0..aad.len() {
            let mut flipped_aad = aad.to_vec();
            flipped_aad[idx] ^= 0x01;
            assert!(matches!(
                seal_box.open(&nonce, &flipped_aad, &sealed),
                Err(err) if err.code() == ERR_SECURITY_AUTHENTICATION_FAILED
            ));
        }

        // 4. Flip every byte in ciphertext (1-bit flip each).
        let ct_start = 1;
        let ct_end = sealed.len() - SEAL_TAG_LEN;
        for idx in ct_start..ct_end {
            let mut flipped_ct = sealed.clone();
            flipped_ct[idx] ^= 0x01;
            assert!(matches!(
                seal_box.open(&nonce, aad, &flipped_ct),
                Err(err) if err.code() == ERR_SECURITY_AUTHENTICATION_FAILED
            ));
        }

        // 5. Flip every byte in authentication tag (1-bit flip each).
        for idx in ct_end..sealed.len() {
            let mut flipped_tag = sealed.clone();
            flipped_tag[idx] ^= 0x80;
            assert!(matches!(
                seal_box.open(&nonce, aad, &flipped_tag),
                Err(err) if err.code() == ERR_SECURITY_AUTHENTICATION_FAILED
            ));
        }

        // 6. Wrong master key fails authentication.
        let mut wrong_key = [0x5c_u8; SEAL_KEY_LEN];
        wrong_key[31] ^= 0x01;
        let wrong_box = SealBox::new(wrong_key);
        assert!(matches!(
            wrong_box.open(&nonce, aad, &sealed),
            Err(err) if err.code() == ERR_SECURITY_AUTHENTICATION_FAILED
        ));

        // 7. Truncated envelopes fail cleanly.
        for short_len in [0_usize, 1, SEAL_OVERHEAD_LEN - 1] {
            assert!(matches!(
                seal_box.open(&nonce, aad, &sealed[..short_len]),
                Err(err) if err.code() == ERR_SECURITY_AUTHENTICATION_FAILED
            ));
        }
        Ok(())
    }

    #[test]
    fn distinct_nonces_and_aad_framing_prevent_ambiguity_and_reuse_collisions() -> Result<()> {
        let seal_box = SealBox::new([0xab_u8; SEAL_KEY_LEN]);
        let nonce_a = [0x01_u8; SEAL_NONCE_LEN];
        let nonce_b = [0x02_u8; SEAL_NONCE_LEN];

        let sealed_a = seal_box.seal(&nonce_a, b"aad", b"same plaintext")?;
        let sealed_b = seal_box.seal(&nonce_b, b"aad", b"same plaintext")?;
        assert_ne!(sealed_a, sealed_b);

        // Derived enc_key and mac_key must be independent.
        let (enc_key, mac_key) = seal_box.derive_subkeys(&nonce_a)?;
        assert_ne!(enc_key.as_slice(), mac_key.as_slice());

        // Length-prefixed AAD framing distinguishes ("ab", "c") from ("a", "bc").
        let s1 = seal_box.seal(&nonce_a, b"ab", b"c")?;
        assert!(matches!(
            seal_box.open(&nonce_a, b"a", &s1),
            Err(err) if err.code() == ERR_SECURITY_AUTHENTICATION_FAILED
        ));
        Ok(())
    }

    #[test]
    fn enforces_key_length_plaintext_limit_and_redacted_formatting() -> Result<()> {
        assert!(matches!(
            SealBox::from_slice(&[0_u8; 31]),
            Err(err) if err.code() == ERR_SECURITY_INVALID_KEY
        ));
        assert!(matches!(
            SealBox::from_slice(&[0_u8; 33]),
            Err(err) if err.code() == ERR_SECURITY_INVALID_KEY
        ));

        let secret_key = SecretBytes::new(vec![0x77_u8; SEAL_KEY_LEN]);
        let seal_box = SealBox::from_secret(&secret_key)?;
        assert_eq!(format!("{seal_box}"), REDACTED_PLACEHOLDER);
        assert_eq!(format!("{seal_box:?}"), REDACTED_PLACEHOLDER);

        // Max-plaintext guard rejects inputs exceeding the configured limit cleanly.
        let nonce = [0x05_u8; SEAL_NONCE_LEN];
        let oversized = seal_box.seal_with_limit(&nonce, b"", &[0xaa_u8; 17], 16);
        assert!(matches!(
            oversized,
            Err(err) if err.code() == ERR_SECURITY_AUTHENTICATION_FAILED
        ));
        Ok(())
    }
}
