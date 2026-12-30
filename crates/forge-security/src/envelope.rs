//! Pure-safe hybrid authenticated encryption (`HybridEnvelope`) combining
//! ephemeral RFC 7748 X25519 key agreement, RFC 5869 HKDF-SHA256 key
//! derivation, and [`SealBox`] Encrypt-then-MAC authenticated encryption.
//!
//! # Construction
//!
//! 1. Generate a fresh ephemeral [`X25519SecretKey`] and 16-byte nonce via the
//!    OS CSPRNG ([`forge_foundation::fill_os_random_bytes`]).
//! 2. Compute `shared = X25519(ephemeral_secret, recipient_public)` (rejecting
//!    all-zero low-order points per RFC 7748 §6.1).
//! 3. Derive a 32-byte [`SealBox`] master key via HKDF-SHA256 bound to the
//!    envelope domain, `(ephemeral_pub || recipient_pub || len(aad) || aad)`,
//!    and the per-message random nonce.
//! 4. Seal `plaintext` via [`SealBox`] with the same bound AAD context so any
//!    modification to the version byte, ephemeral public key, nonce, AAD,
//!    ciphertext, or tag is rejected in constant time before decryption.
//! 5. Zeroize all ephemeral secret keys, shared secrets, and derived keys
//!    deterministically on drop via [`Zeroizing`].

use forge_foundation::{ForgeError, fill_os_random_bytes};
use zeroize::Zeroizing;

use crate::kdf::hkdf_sha256;
use crate::seal::{SEAL_KEY_LEN, SEAL_NONCE_LEN, SEAL_OVERHEAD_LEN, SealBox};
use crate::x25519::{X25519_KEY_LEN, X25519PublicKey, X25519SecretKey};
use crate::{ERR_SECURITY_AUTHENTICATION_FAILED, ERR_SECURITY_INVALID_ENVELOPE, SecurityError};

/// Wire format version byte for [`HybridEnvelope`] v1.
pub const HYBRID_ENVELOPE_VERSION_V1: u8 = 0x01;

/// Fixed header length in bytes (`1` version + `32` ephemeral public key + `16` nonce).
pub const HYBRID_ENVELOPE_HEADER_LEN: usize = 1 + X25519_KEY_LEN + SEAL_NONCE_LEN;

/// Minimum serialized length of a valid [`HybridEnvelope`] in bytes.
pub const HYBRID_ENVELOPE_MIN_LEN: usize = HYBRID_ENVELOPE_HEADER_LEN + SEAL_OVERHEAD_LEN;

const HYBRID_ENVELOPE_KDF_DOMAIN: &[u8] = b"forge-security:hybrid-envelope:v1:x25519+hkdf+sealbox";

/// A hybrid-encrypted envelope addressed to a single X25519 recipient.
///
/// Contains only public header fields (`version`, `ephemeral_public_key`,
/// `nonce`) and authenticated `ciphertext`. All ephemeral secret key material
/// is wiped immediately upon return from [`Self::seal_for_recipient`] and
/// [`Self::open_for_recipient`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HybridEnvelope {
    version: u8,
    ephemeral_public_key: X25519PublicKey,
    nonce: [u8; SEAL_NONCE_LEN],
    ciphertext: Vec<u8>,
}

impl HybridEnvelope {
    /// Encrypts `plaintext` for `recipient_pub` with context-binding `aad`.
    ///
    /// Generates a fresh ephemeral X25519 keypair and 16-byte nonce from the
    /// OS CSPRNG, derives a 32-byte encryption key via HKDF-SHA256 bound to
    /// `(ephemeral_pub || recipient_pub || aad)`, encrypts with [`SealBox`],
    /// and zeroizes all ephemeral secrets before returning.
    ///
    /// # Errors
    ///
    /// - Returns [`crate::ERR_SECURITY_LOW_ORDER_POINT`] if `recipient_pub`
    ///   produces an all-zero X25519 shared secret.
    /// - Propagates CSPRNG, KDF, or [`SealBox`] errors.
    pub fn seal_for_recipient(
        recipient_pub: &X25519PublicKey,
        plaintext: &[u8],
        aad: &[u8],
    ) -> Result<Self, SecurityError> {
        let ephemeral_secret = X25519SecretKey::generate()?;
        let ephemeral_public_key = ephemeral_secret.public_key();
        let shared = ephemeral_secret.diffie_hellman(recipient_pub)?;

        let mut nonce = [0_u8; SEAL_NONCE_LEN];
        fill_os_random_bytes(&mut nonce)?;

        let context = build_binding_context(
            HYBRID_ENVELOPE_VERSION_V1,
            &ephemeral_public_key,
            recipient_pub,
            aad,
        )?;
        let derived_key = derive_envelope_key(shared.as_bytes(), &nonce, &context)?;
        let seal_box = SealBox::new(*derived_key);
        let ciphertext = seal_box.seal(&nonce, &context, plaintext)?;

        Ok(Self {
            version: HYBRID_ENVELOPE_VERSION_V1,
            ephemeral_public_key,
            nonce,
            ciphertext,
        })
    }

    /// Authenticates and decrypts `envelope` using `recipient_secret` and the
    /// expected associated data `aad`.
    ///
    /// Any mismatch in recipient key, ephemeral public key, version byte,
    /// nonce, `aad`, ciphertext, or MAC tag is rejected before releasing
    /// plaintext bytes.
    ///
    /// # Errors
    ///
    /// - Returns [`ERR_SECURITY_INVALID_ENVELOPE`] if the envelope version is
    ///   unsupported.
    /// - Returns [`crate::ERR_SECURITY_LOW_ORDER_POINT`] if the envelope's
    ///   ephemeral public key is a low-order point.
    /// - Returns [`ERR_SECURITY_AUTHENTICATION_FAILED`] if authentication fails.
    pub fn open_for_recipient(
        recipient_secret: &X25519SecretKey,
        envelope: &Self,
        aad: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, SecurityError> {
        if envelope.version != HYBRID_ENVELOPE_VERSION_V1 {
            return Err(ForgeError::new(
                ERR_SECURITY_INVALID_ENVELOPE,
                format!(
                    "unsupported hybrid envelope version 0x{:02x}",
                    envelope.version
                ),
            ));
        }

        let recipient_pub = recipient_secret.public_key();
        let shared = recipient_secret.diffie_hellman(&envelope.ephemeral_public_key)?;
        let context = build_binding_context(
            envelope.version,
            &envelope.ephemeral_public_key,
            &recipient_pub,
            aad,
        )?;
        let derived_key = derive_envelope_key(shared.as_bytes(), &envelope.nonce, &context)?;
        let seal_box = SealBox::new(*derived_key);
        seal_box.open(&envelope.nonce, &context, &envelope.ciphertext)
    }

    /// Returns the wire format version byte.
    pub const fn version(&self) -> u8 {
        self.version
    }

    /// Returns the ephemeral sender [`X25519PublicKey`] embedded in this envelope.
    pub const fn ephemeral_public_key(&self) -> &X25519PublicKey {
        &self.ephemeral_public_key
    }

    /// Returns the 16-byte per-message nonce embedded in this envelope.
    pub const fn nonce(&self) -> &[u8; SEAL_NONCE_LEN] {
        &self.nonce
    }

    /// Returns the inner authenticated [`SealBox`] ciphertext slice.
    pub fn ciphertext(&self) -> &[u8] {
        &self.ciphertext
    }

    /// Serializes this envelope into its canonical binary wire format:
    /// `version (1) || ephemeral_public_key (32) || nonce (16) || sealbox_ciphertext`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HYBRID_ENVELOPE_HEADER_LEN + self.ciphertext.len());
        out.push(self.version);
        out.extend_from_slice(self.ephemeral_public_key.as_bytes());
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&self.ciphertext);
        out
    }

    /// Deserializes a [`HybridEnvelope`] from its canonical binary wire format.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_SECURITY_INVALID_ENVELOPE`] if `bytes` is shorter than
    /// [`HYBRID_ENVELOPE_MIN_LEN`] or carries an unsupported version byte.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, SecurityError> {
        if bytes.len() < HYBRID_ENVELOPE_MIN_LEN {
            return Err(ForgeError::new(
                ERR_SECURITY_INVALID_ENVELOPE,
                format!(
                    "hybrid envelope too short: expected at least {HYBRID_ENVELOPE_MIN_LEN} bytes, got {}",
                    bytes.len()
                ),
            ));
        }

        let version = bytes[0];
        if version != HYBRID_ENVELOPE_VERSION_V1 {
            return Err(ForgeError::new(
                ERR_SECURITY_INVALID_ENVELOPE,
                format!("unsupported hybrid envelope version 0x{version:02x}"),
            ));
        }

        let ephem_end = 1 + X25519_KEY_LEN;
        let nonce_end = ephem_end + SEAL_NONCE_LEN;
        let ephemeral_public_key = X25519PublicKey::from_slice(&bytes[1..ephem_end])?;
        let mut nonce = [0_u8; SEAL_NONCE_LEN];
        nonce.copy_from_slice(&bytes[ephem_end..nonce_end]);
        let ciphertext = bytes[nonce_end..].to_vec();

        Ok(Self {
            version,
            ephemeral_public_key,
            nonce,
            ciphertext,
        })
    }
}

fn build_binding_context(
    version: u8,
    ephemeral_pub: &X25519PublicKey,
    recipient_pub: &X25519PublicKey,
    aad: &[u8],
) -> Result<Vec<u8>, SecurityError> {
    let aad_len = u64::try_from(aad.len()).map_err(|_| {
        ForgeError::new(
            ERR_SECURITY_AUTHENTICATION_FAILED,
            "hybrid envelope AAD exceeds u64 length framing limit",
        )
    })?;

    let mut ctx = Vec::with_capacity(
        HYBRID_ENVELOPE_KDF_DOMAIN.len() + 1 + X25519_KEY_LEN * 2 + 8 + aad.len(),
    );
    ctx.extend_from_slice(HYBRID_ENVELOPE_KDF_DOMAIN);
    ctx.push(version);
    ctx.extend_from_slice(ephemeral_pub.as_bytes());
    ctx.extend_from_slice(recipient_pub.as_bytes());
    ctx.extend_from_slice(&aad_len.to_be_bytes());
    ctx.extend_from_slice(aad);
    Ok(ctx)
}

fn derive_envelope_key(
    shared_secret: &[u8; X25519_KEY_LEN],
    nonce: &[u8; SEAL_NONCE_LEN],
    context: &[u8],
) -> Result<Zeroizing<[u8; SEAL_KEY_LEN]>, SecurityError> {
    let okm = hkdf_sha256(Some(nonce.as_slice()), shared_secret, context, SEAL_KEY_LEN)?;
    let mut key = Zeroizing::new([0_u8; SEAL_KEY_LEN]);
    key.copy_from_slice(okm.as_slice());
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ERR_SECURITY_LOW_ORDER_POINT;

    #[test]
    fn hybrid_envelope_round_trip_and_wire_serialization() -> Result<(), SecurityError> {
        let recipient_secret = X25519SecretKey::generate()?;
        let recipient_public = recipient_secret.public_key();
        let aad = b"tenant=demo;purpose=backup";
        let plaintext = b"hybrid authenticated payload for recipient";

        let envelope = HybridEnvelope::seal_for_recipient(&recipient_public, plaintext, aad)?;
        let encoded = envelope.to_bytes();
        let decoded = HybridEnvelope::from_bytes(&encoded)?;
        assert_eq!(decoded, envelope);

        let opened = HybridEnvelope::open_for_recipient(&recipient_secret, &decoded, aad)?;
        assert_eq!(opened.as_slice(), plaintext);
        Ok(())
    }

    #[test]
    fn hybrid_envelope_rejects_wrong_recipient_aad_tamper_and_low_order_key()
    -> Result<(), SecurityError> {
        let recipient_sk = X25519SecretKey::generate()?;
        let wrong_sk = X25519SecretKey::generate()?;
        let envelope = HybridEnvelope::seal_for_recipient(
            &recipient_sk.public_key(),
            b"sensitive record",
            b"aad-v1",
        )?;

        assert!(matches!(
            HybridEnvelope::open_for_recipient(&wrong_sk, &envelope, b"aad-v1"),
            Err(err) if err.code() == ERR_SECURITY_AUTHENTICATION_FAILED
        ));
        assert!(matches!(
            HybridEnvelope::open_for_recipient(&recipient_sk, &envelope, b"aad-v2"),
            Err(err) if err.code() == ERR_SECURITY_AUTHENTICATION_FAILED
        ));

        let mut tampered_bytes = envelope.to_bytes();
        let last = tampered_bytes.len() - 1;
        tampered_bytes[last] ^= 0x01;
        let tampered_env = HybridEnvelope::from_bytes(&tampered_bytes)?;
        assert!(matches!(
            HybridEnvelope::open_for_recipient(&recipient_sk, &tampered_env, b"aad-v1"),
            Err(err) if err.code() == ERR_SECURITY_AUTHENTICATION_FAILED
        ));

        let low_order_pk = X25519PublicKey::from_bytes([0_u8; X25519_KEY_LEN]);
        assert!(matches!(
            HybridEnvelope::seal_for_recipient(&low_order_pk, b"msg", b"aad"),
            Err(err) if err.code() == ERR_SECURITY_LOW_ORDER_POINT
        ));
        Ok(())
    }
}
