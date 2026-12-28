//! Detached Ed25519 cryptographic manifest signing and verification.
//!
//! [`SignedManifest`] binds a `key_id`, pinned algorithm (`"Ed25519"`), and the
//! lowercase hexadecimal SHA-256 digest of a payload under a deterministic,
//! domain-separated signing message (`"FORGE-MANIFEST-V1\n"`).

use forge_foundation::ForgeError;

use crate::crypto::sha256_hex;
use crate::ed25519::{
    ED25519_SIGNATURE_LEN, Ed25519Signature, Ed25519SigningKey, Ed25519VerifyingKey,
};
use crate::secret::ct_eq_bytes;
use crate::{ERR_SECURITY_INVALID_MANIFEST, SecurityError};

/// Pinned signature algorithm identifier for Ed25519 detached manifests.
pub const SIGNED_MANIFEST_ALGORITHM_ED25519: &str = "Ed25519";

/// Domain-separation prefix prepended to every canonical manifest signing message.
pub const SIGNED_MANIFEST_DOMAIN_V1: &str = "FORGE-MANIFEST-V1\n";

const BASE64URL_ENCODE_TABLE: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Detached cryptographic manifest authenticating an arbitrary byte payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedManifest {
    /// Identifier of the signing key (`kid`) used to produce this manifest.
    pub key_id: String,
    /// Cryptographic algorithm identifier (pinned to `"Ed25519"`).
    pub algorithm: String,
    /// Lowercase hexadecimal SHA-256 digest of the signed payload.
    pub payload_sha256_hex: String,
    /// Unpadded RFC 4648 §5 `Base64URL`-encoded 64-byte Ed25519 signature.
    pub signature_base64url: String,
}

impl SignedManifest {
    /// Builds the deterministic, domain-separated canonical signing message
    /// for `(key_id, algorithm, payload_sha256_hex)`.
    pub fn canonical_signing_message(
        key_id: &str,
        algorithm: &str,
        payload_sha256_hex: &str,
    ) -> String {
        format!(
            "{SIGNED_MANIFEST_DOMAIN_V1}algorithm={algorithm}\nkey_id={key_id}\npayload_sha256={payload_sha256_hex}\n"
        )
    }
}

/// Signs `payload` with `signing_key` and produces a detached [`SignedManifest`].
///
/// # Errors
///
/// Returns [`ERR_SECURITY_INVALID_MANIFEST`] if `key_id` is empty, whitespace-only,
/// or contains newline/control characters.
pub fn sign_manifest(
    signing_key: &Ed25519SigningKey,
    key_id: impl Into<String>,
    payload: &[u8],
) -> Result<SignedManifest, SecurityError> {
    let key_id = key_id.into();
    validate_manifest_key_id(&key_id)?;

    let payload_sha256_hex = sha256_hex(payload);
    let canonical = SignedManifest::canonical_signing_message(
        &key_id,
        SIGNED_MANIFEST_ALGORITHM_ED25519,
        &payload_sha256_hex,
    );
    let signature = signing_key.sign(canonical.as_bytes());
    let signature_base64url = encode_base64url_nopad(signature.as_bytes());

    Ok(SignedManifest {
        key_id,
        algorithm: SIGNED_MANIFEST_ALGORITHM_ED25519.to_owned(),
        payload_sha256_hex,
        signature_base64url,
    })
}

/// Verifies a detached [`SignedManifest`] against `payload` and `verifying_key`.
///
/// Enforces:
/// - Valid non-empty `key_id` without control characters.
/// - Strict algorithm pinning (`algorithm == "Ed25519"`).
/// - Constant-time SHA-256 payload digest verification.
/// - Strict unpadded RFC 4648 §5 `Base64URL` signature decoding (exact 64 bytes).
/// - Strict Ed25519 signature verification over the domain-separated canonical message.
///
/// # Errors
///
/// Returns [`ERR_SECURITY_INVALID_MANIFEST`] on manifest field/digest/encoding
/// violations, or [`crate::ERR_SECURITY_INVALID_ED25519_SIGNATURE`] if the
/// cryptographic signature fails verification.
pub fn verify_manifest(
    verifying_key: &Ed25519VerifyingKey,
    payload: &[u8],
    manifest: &SignedManifest,
) -> Result<(), SecurityError> {
    validate_manifest_key_id(&manifest.key_id)?;

    if manifest.algorithm != SIGNED_MANIFEST_ALGORITHM_ED25519 {
        return Err(ForgeError::new(
            ERR_SECURITY_INVALID_MANIFEST,
            format!(
                "unsupported manifest algorithm '{}': expected '{SIGNED_MANIFEST_ALGORITHM_ED25519}'",
                manifest.algorithm
            ),
        ));
    }

    let expected_sha256_hex = sha256_hex(payload);
    if !ct_eq_bytes(
        expected_sha256_hex.as_bytes(),
        manifest.payload_sha256_hex.as_bytes(),
    ) {
        return Err(ForgeError::new(
            ERR_SECURITY_INVALID_MANIFEST,
            "manifest payload SHA-256 digest mismatch",
        ));
    }

    let sig_bytes = decode_base64url_nopad(&manifest.signature_base64url)?;
    if sig_bytes.len() != ED25519_SIGNATURE_LEN {
        return Err(ForgeError::new(
            ERR_SECURITY_INVALID_MANIFEST,
            format!(
                "manifest signature must decode to {ED25519_SIGNATURE_LEN} bytes, got {}",
                sig_bytes.len()
            ),
        ));
    }
    let signature = Ed25519Signature::from_slice(&sig_bytes)?;

    let canonical = SignedManifest::canonical_signing_message(
        &manifest.key_id,
        &manifest.algorithm,
        &manifest.payload_sha256_hex,
    );
    verifying_key.verify(canonical.as_bytes(), &signature)
}

fn validate_manifest_key_id(key_id: &str) -> Result<(), SecurityError> {
    if key_id.trim().is_empty()
        || key_id
            .chars()
            .any(|ch| ch.is_control() || ch == '\n' || ch == '\r')
    {
        return Err(ForgeError::new(
            ERR_SECURITY_INVALID_MANIFEST,
            "manifest key_id must be non-empty and must not contain control characters",
        ));
    }
    Ok(())
}

fn encode_base64url_nopad(input: &[u8]) -> String {
    if input.is_empty() {
        return String::new();
    }
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let (chunks, rem) = input.as_chunks::<3>();
    for chunk in chunks {
        let n = (u32::from(chunk[0]) << 16) | (u32::from(chunk[1]) << 8) | u32::from(chunk[2]);
        out.push(char::from(
            BASE64URL_ENCODE_TABLE[((n >> 18) & 0x3f) as usize],
        ));
        out.push(char::from(
            BASE64URL_ENCODE_TABLE[((n >> 12) & 0x3f) as usize],
        ));
        out.push(char::from(
            BASE64URL_ENCODE_TABLE[((n >> 6) & 0x3f) as usize],
        ));
        out.push(char::from(BASE64URL_ENCODE_TABLE[(n & 0x3f) as usize]));
    }
    match rem.len() {
        1 => {
            let n = u32::from(rem[0]) << 16;
            out.push(char::from(
                BASE64URL_ENCODE_TABLE[((n >> 18) & 0x3f) as usize],
            ));
            out.push(char::from(
                BASE64URL_ENCODE_TABLE[((n >> 12) & 0x3f) as usize],
            ));
        }
        2 => {
            let n = (u32::from(rem[0]) << 16) | (u32::from(rem[1]) << 8);
            out.push(char::from(
                BASE64URL_ENCODE_TABLE[((n >> 18) & 0x3f) as usize],
            ));
            out.push(char::from(
                BASE64URL_ENCODE_TABLE[((n >> 12) & 0x3f) as usize],
            ));
            out.push(char::from(
                BASE64URL_ENCODE_TABLE[((n >> 6) & 0x3f) as usize],
            ));
        }
        _ => {}
    }
    out
}

fn decode_base64url_nopad(input: &str) -> Result<Vec<u8>, SecurityError> {
    let bytes = input.as_bytes();
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    let rem_len = bytes.len() % 4;
    if rem_len == 1 {
        return Err(ForgeError::new(
            ERR_SECURITY_INVALID_MANIFEST,
            "invalid base64url signature length",
        ));
    }

    let mut out = Vec::with_capacity((bytes.len() / 4) * 3 + rem_len.saturating_sub(1));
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
                    ERR_SECURITY_INVALID_MANIFEST,
                    "non-canonical trailing bits in base64url signature",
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
                    ERR_SECURITY_INVALID_MANIFEST,
                    "non-canonical trailing bits in base64url signature",
                ));
            }
            out.push((v0 << 2) | (v1 >> 4));
            out.push((v1 << 4) | (v2 >> 2));
        }
        _ => {}
    }
    Ok(out)
}

fn decode_sextet(byte: u8) -> Result<u8, SecurityError> {
    match byte {
        b'A'..=b'Z' => Ok(byte - b'A'),
        b'a'..=b'z' => Ok(byte - b'a' + 26),
        b'0'..=b'9' => Ok(byte - b'0' + 52),
        b'-' => Ok(62),
        b'_' => Ok(63),
        _ => Err(ForgeError::new(
            ERR_SECURITY_INVALID_MANIFEST,
            "invalid character in base64url signature",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_and_verify_manifest_round_trip_and_tamper_rejection() -> Result<(), SecurityError> {
        let sk = Ed25519SigningKey::generate()?;
        let vk = sk.verifying_key();
        let payload = b"forge-release-artifact-bytes-v1";

        let manifest = sign_manifest(&sk, "release-key-2026", payload)?;
        assert_eq!(manifest.key_id, "release-key-2026");
        assert_eq!(manifest.algorithm, SIGNED_MANIFEST_ALGORITHM_ED25519);
        assert_eq!(manifest.payload_sha256_hex, sha256_hex(payload));
        assert!(!manifest.signature_base64url.contains('='));

        verify_manifest(&vk, payload, &manifest)?;

        // Tampered payload rejected.
        assert!(verify_manifest(&vk, b"forge-release-artifact-bytes-v2", &manifest).is_err());

        // Tampered key_id rejected (bound inside signed canonical message).
        let mut bad_kid = manifest.clone();
        bad_kid.key_id = "other-key".to_owned();
        assert!(verify_manifest(&vk, payload, &bad_kid).is_err());

        // Algorithm downgrade rejected.
        let mut bad_alg = manifest.clone();
        bad_alg.algorithm = "none".to_owned();
        assert!(verify_manifest(&vk, payload, &bad_alg).is_err());

        // Wrong verifying key rejected.
        let other = Ed25519SigningKey::generate()?;
        assert!(verify_manifest(&other.verifying_key(), payload, &manifest).is_err());

        // Domain separation prevents raw digest signature reuse.
        let raw_sig = sk.sign(manifest.payload_sha256_hex.as_bytes());
        let mut raw_manifest = manifest;
        raw_manifest.signature_base64url = encode_base64url_nopad(raw_sig.as_bytes());
        assert!(verify_manifest(&vk, payload, &raw_manifest).is_err());

        Ok(())
    }
}
