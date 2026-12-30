//! Replay-protected multi-key webhook signature verification supporting both
//! HMAC-SHA256 (`t=<unix>,v1=<hex>`) and Ed25519 (`t=<unix>,v2=<base64url>`).
//!
//! # Canonical Signing Input
//!
//! Both `v1` (HMAC-SHA256) and `v2` (Ed25519) sign the exact byte sequence:
//!
//! ```text
//! "<unix_timestamp_decimal>." || raw_payload_bytes
//! ```
//!
//! # Security Properties
//!
//! - **Strict Replay & Future-Timestamp Window:** Rejects timestamps outside
//!   `[now_unix - max_skew_secs, now_unix + max_skew_secs]` with
//!   [`ERR_AUTH_WEBHOOK_TIMESTAMP_SKEW`].
//! - **Constant-Time HMAC Comparison:** Compares HMAC-SHA256 digests with
//!   [`forge_security::ct_eq_bytes`] across active and previous secrets without
//!   short-circuiting byte comparisons.
//! - **Zero-Downtime Secret Rotation:** Supports active + retiring (previous)
//!   HMAC secrets and Ed25519 verifying keys simultaneously and reports whether
//!   verification succeeded via a previous key.
//! - **Redacted `Debug`:** Never prints HMAC secret bytes in debug output.

use core::fmt;

use forge_foundation::ForgeError;
use forge_security::{
    Ed25519Signature, Ed25519SigningKey, Ed25519VerifyingKey, REDACTED_PLACEHOLDER,
    SHA256_DIGEST_LEN, SecretBytes, ct_eq_bytes, decode_hex, encode_hex_lower, hmac_sha256,
};

use crate::base64url::{decode_base64url, encode_base64url};
use crate::{
    AuthError, ERR_AUTH_INVALID_KEY, ERR_AUTH_WEBHOOK_INVALID_HEADER,
    ERR_AUTH_WEBHOOK_INVALID_SIGNATURE, ERR_AUTH_WEBHOOK_TIMESTAMP_SKEW,
};

/// Cryptographic scheme that authenticated a webhook request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WebhookSignatureScheme {
    /// `v1=<hex>` HMAC-SHA256 signature.
    HmacSha256V1,
    /// `v2=<base64url>` RFC 8032 Ed25519 signature.
    Ed25519V2,
}

/// Verified metadata returned by [`WebhookSignatureVerifier::verify`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifiedWebhook {
    /// Verified Unix epoch timestamp extracted from the `t=` header field.
    pub timestamp: u64,
    /// Signature scheme that authenticated the payload.
    pub scheme: WebhookSignatureScheme,
    /// `true` if verification matched a retiring (previous) signing key rather
    /// than the current active key.
    pub used_previous_key: bool,
}

/// Signs `payload` at `timestamp` with an HMAC-SHA256 secret and returns a
/// canonical `"t=<unix>,v1=<hex>"` webhook signature header value.
///
/// # Errors
///
/// Returns [`ERR_AUTH_INVALID_KEY`] if `secret` is empty.
pub fn sign_webhook_hmac_v1(
    secret: &SecretBytes,
    timestamp: u64,
    payload: &[u8],
) -> Result<String, AuthError> {
    if secret.is_empty() {
        return Err(ForgeError::new(
            ERR_AUTH_INVALID_KEY,
            "webhook HMAC signing secret must not be empty",
        ));
    }
    let message = build_signed_payload(timestamp, payload);
    let mac = hmac_sha256(secret.expose_secret(), &message)?;
    Ok(format!("t={timestamp},v1={}", encode_hex_lower(&mac)))
}

/// Signs `payload` at `timestamp` with an [`Ed25519SigningKey`] and returns a
/// canonical `"t=<unix>,v2=<base64url>"` webhook signature header value.
pub fn sign_webhook_ed25519_v2(
    signing_key: &Ed25519SigningKey,
    timestamp: u64,
    payload: &[u8],
) -> String {
    let message = build_signed_payload(timestamp, payload);
    let signature = signing_key.sign(&message);
    format!(
        "t={timestamp},v2={}",
        encode_base64url(signature.as_bytes())
    )
}

/// Replay-protected multi-key webhook signature verifier supporting HMAC-SHA256
/// (`v1`) and Ed25519 (`v2`) with zero-downtime key rotation.
#[derive(Clone)]
pub struct WebhookSignatureVerifier {
    max_skew_secs: u64,
    active_hmac_secret: Option<SecretBytes>,
    previous_hmac_secrets: Vec<SecretBytes>,
    active_ed25519_key: Option<Ed25519VerifyingKey>,
    previous_ed25519_keys: Vec<Ed25519VerifyingKey>,
}

impl WebhookSignatureVerifier {
    /// Creates an empty [`WebhookSignatureVerifier`] with the given timestamp
    /// tolerance window (`max_skew_secs`).
    pub const fn new(max_skew_secs: u64) -> Self {
        Self {
            max_skew_secs,
            active_hmac_secret: None,
            previous_hmac_secrets: Vec::new(),
            active_ed25519_key: None,
            previous_ed25519_keys: Vec::new(),
        }
    }

    /// Creates a [`WebhookSignatureVerifier`] configured with an active
    /// HMAC-SHA256 signing secret.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_AUTH_INVALID_KEY`] if `active_secret` is empty.
    pub fn new_hmac(active_secret: SecretBytes, max_skew_secs: u64) -> Result<Self, AuthError> {
        Self::new(max_skew_secs).with_hmac_secret(active_secret)
    }

    /// Creates a [`WebhookSignatureVerifier`] configured with an active
    /// Ed25519 verifying key.
    pub fn new_ed25519(active_key: Ed25519VerifyingKey, max_skew_secs: u64) -> Self {
        Self::new(max_skew_secs).with_ed25519_key(active_key)
    }

    /// Configures the active HMAC-SHA256 signing secret.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_AUTH_INVALID_KEY`] if `secret` is empty.
    pub fn with_hmac_secret(mut self, secret: SecretBytes) -> Result<Self, AuthError> {
        validate_hmac_secret(&secret)?;
        self.active_hmac_secret = Some(secret);
        Ok(self)
    }

    /// Adds a retiring (previous) HMAC-SHA256 signing secret accepted during
    /// key rotation overlap windows.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_AUTH_INVALID_KEY`] if `secret` is empty.
    pub fn with_previous_hmac_secret(mut self, secret: SecretBytes) -> Result<Self, AuthError> {
        validate_hmac_secret(&secret)?;
        self.previous_hmac_secrets.push(secret);
        Ok(self)
    }

    /// Rotates the active HMAC-SHA256 secret: demotes the previously active
    /// secret (if any) into the previous-secrets list and installs `new_active`.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_AUTH_INVALID_KEY`] if `new_active` is empty.
    pub fn rotate_hmac_secret(&mut self, new_active: SecretBytes) -> Result<(), AuthError> {
        validate_hmac_secret(&new_active)?;
        if let Some(old_active) = self.active_hmac_secret.replace(new_active) {
            self.previous_hmac_secrets.push(old_active);
        }
        Ok(())
    }

    /// Removes all retiring (previous) HMAC-SHA256 secrets once rotation is complete.
    pub fn clear_previous_hmac_secrets(&mut self) {
        self.previous_hmac_secrets.clear();
    }

    /// Configures the active Ed25519 verifying key for `v2` signatures.
    #[must_use]
    pub const fn with_ed25519_key(mut self, verifying_key: Ed25519VerifyingKey) -> Self {
        self.active_ed25519_key = Some(verifying_key);
        self
    }

    /// Adds a retiring (previous) Ed25519 verifying key accepted during key
    /// rotation overlap windows.
    #[must_use]
    pub fn with_previous_ed25519_key(mut self, verifying_key: Ed25519VerifyingKey) -> Self {
        self.previous_ed25519_keys.push(verifying_key);
        self
    }

    /// Rotates the active Ed25519 verifying key, demoting the previous active
    /// key into the retiring list.
    pub fn rotate_ed25519_key(&mut self, new_active: Ed25519VerifyingKey) {
        if let Some(old_active) = self.active_ed25519_key.replace(new_active) {
            self.previous_ed25519_keys.push(old_active);
        }
    }

    /// Removes all retiring (previous) Ed25519 verifying keys.
    pub fn clear_previous_ed25519_keys(&mut self) {
        self.previous_ed25519_keys.clear();
    }

    /// Returns the configured maximum clock skew tolerance in seconds.
    pub const fn max_skew_secs(&self) -> u64 {
        self.max_skew_secs
    }

    /// Verifies `signature_header` against `payload` at deterministic Unix
    /// timestamp `now_unix`.
    ///
    /// # Errors
    ///
    /// - [`ERR_AUTH_WEBHOOK_INVALID_HEADER`] if `signature_header` is malformed,
    ///   missing/duplicate `t=`, or contains no `v1=` / `v2=` signatures.
    /// - [`ERR_AUTH_WEBHOOK_TIMESTAMP_SKEW`] if `|now_unix - t| > max_skew_secs`.
    /// - [`ERR_AUTH_WEBHOOK_INVALID_SIGNATURE`] if no signature matches any
    ///   configured active or previous key.
    pub fn verify(
        &self,
        signature_header: &str,
        payload: &[u8],
        now_unix: u64,
    ) -> Result<VerifiedWebhook, AuthError> {
        let parsed = parse_signature_header(signature_header)?;

        if now_unix.abs_diff(parsed.timestamp) > self.max_skew_secs {
            let reason = if parsed.timestamp < now_unix {
                format!(
                    "webhook timestamp {} is stale relative to {} (max skew {}s)",
                    parsed.timestamp, now_unix, self.max_skew_secs
                )
            } else {
                format!(
                    "webhook timestamp {} is too far in the future relative to {} (max skew {}s)",
                    parsed.timestamp, now_unix, self.max_skew_secs
                )
            };
            return Err(ForgeError::new(ERR_AUTH_WEBHOOK_TIMESTAMP_SKEW, reason));
        }

        let signed_payload = build_signed_payload(parsed.timestamp, payload);

        // 1. Evaluate HMAC-SHA256 (v1) signatures in constant time across active + previous secrets.
        if !parsed.v1_signatures.is_empty()
            && (self.active_hmac_secret.is_some() || !self.previous_hmac_secrets.is_empty())
            && let Some(used_previous_key) =
                self.verify_v1_candidates(&parsed.v1_signatures, &signed_payload)?
        {
            return Ok(VerifiedWebhook {
                timestamp: parsed.timestamp,
                scheme: WebhookSignatureScheme::HmacSha256V1,
                used_previous_key,
            });
        }

        // 2. Evaluate Ed25519 (v2) signatures across active + previous verifying keys.
        if !parsed.v2_signatures.is_empty()
            && (self.active_ed25519_key.is_some() || !self.previous_ed25519_keys.is_empty())
            && let Some(used_previous_key) =
                self.verify_v2_candidates(&parsed.v2_signatures, &signed_payload)
        {
            return Ok(VerifiedWebhook {
                timestamp: parsed.timestamp,
                scheme: WebhookSignatureScheme::Ed25519V2,
                used_previous_key,
            });
        }

        Err(ForgeError::new(
            ERR_AUTH_WEBHOOK_INVALID_SIGNATURE,
            "webhook signature verification failed for all configured keys",
        ))
    }

    fn verify_v1_candidates(
        &self,
        candidates: &[&str],
        signed_payload: &[u8],
    ) -> Result<Option<bool>, AuthError> {
        let mut decoded_candidates = Vec::new();
        for hex_sig in candidates {
            if let Ok(raw) = decode_hex(hex_sig)
                && raw.len() == SHA256_DIGEST_LEN
            {
                decoded_candidates.push(raw);
            }
        }

        if decoded_candidates.is_empty() {
            return Ok(None);
        }

        let mut matched_active = false;
        if let Some(active) = &self.active_hmac_secret {
            let expected = hmac_sha256(active.expose_secret(), signed_payload)?;
            for candidate in &decoded_candidates {
                if ct_eq_bytes(&expected, candidate) {
                    matched_active = true;
                }
            }
        }

        let mut matched_previous = false;
        for prev in &self.previous_hmac_secrets {
            let expected = hmac_sha256(prev.expose_secret(), signed_payload)?;
            for candidate in &decoded_candidates {
                if ct_eq_bytes(&expected, candidate) {
                    matched_previous = true;
                }
            }
        }

        if matched_active {
            Ok(Some(false))
        } else if matched_previous {
            Ok(Some(true))
        } else {
            Ok(None)
        }
    }

    fn verify_v2_candidates(&self, candidates: &[&str], signed_payload: &[u8]) -> Option<bool> {
        let mut decoded_sigs = Vec::new();
        for b64_sig in candidates {
            if let Ok(raw) = decode_base64url(b64_sig)
                && let Ok(sig) = Ed25519Signature::from_slice(&raw)
            {
                decoded_sigs.push(sig);
            }
        }

        if decoded_sigs.is_empty() {
            return None;
        }

        if let Some(active_key) = &self.active_ed25519_key {
            for sig in &decoded_sigs {
                if active_key.verify(signed_payload, sig).is_ok() {
                    return Some(false);
                }
            }
        }

        for prev_key in &self.previous_ed25519_keys {
            for sig in &decoded_sigs {
                if prev_key.verify(signed_payload, sig).is_ok() {
                    return Some(true);
                }
            }
        }

        None
    }
}

impl fmt::Debug for WebhookSignatureVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebhookSignatureVerifier")
            .field("max_skew_secs", &self.max_skew_secs)
            .field(
                "active_hmac_secret",
                &self
                    .active_hmac_secret
                    .as_ref()
                    .map(|_| REDACTED_PLACEHOLDER),
            )
            .field(
                "previous_hmac_secret_count",
                &self.previous_hmac_secrets.len(),
            )
            .field("active_ed25519_key", &self.active_ed25519_key)
            .field(
                "previous_ed25519_key_count",
                &self.previous_ed25519_keys.len(),
            )
            .finish()
    }
}

struct ParsedSignatureHeader<'a> {
    timestamp: u64,
    v1_signatures: Vec<&'a str>,
    v2_signatures: Vec<&'a str>,
}

fn parse_signature_header(header: &str) -> Result<ParsedSignatureHeader<'_>, AuthError> {
    let trimmed = header.trim();
    if trimmed.is_empty() {
        return Err(ForgeError::new(
            ERR_AUTH_WEBHOOK_INVALID_HEADER,
            "webhook signature header must not be empty",
        ));
    }

    let mut timestamp: Option<u64> = None;
    let mut v1_signatures = Vec::new();
    let mut v2_signatures = Vec::new();

    for part in trimmed.split(',') {
        let entry = part.trim();
        let Some((key, value)) = entry.split_once('=') else {
            return Err(ForgeError::new(
                ERR_AUTH_WEBHOOK_INVALID_HEADER,
                "malformed webhook signature header segment: expected key=value",
            ));
        };
        let key = key.trim();
        let value = value.trim();
        if key.is_empty() || value.is_empty() {
            return Err(ForgeError::new(
                ERR_AUTH_WEBHOOK_INVALID_HEADER,
                "malformed webhook signature header segment: empty key or value",
            ));
        }

        match key {
            "t" => {
                if timestamp.is_some() {
                    return Err(ForgeError::new(
                        ERR_AUTH_WEBHOOK_INVALID_HEADER,
                        "duplicate timestamp 't' field in webhook signature header",
                    ));
                }
                if !value.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(ForgeError::new(
                        ERR_AUTH_WEBHOOK_INVALID_HEADER,
                        "webhook timestamp 't' must be an unsigned decimal integer",
                    ));
                }
                let parsed_ts = value.parse::<u64>().map_err(|_| {
                    ForgeError::new(
                        ERR_AUTH_WEBHOOK_INVALID_HEADER,
                        "webhook timestamp 't' exceeds u64 range",
                    )
                })?;
                timestamp = Some(parsed_ts);
            }
            "v1" => v1_signatures.push(value),
            "v2" => v2_signatures.push(value),
            _ => {}
        }
    }

    let Some(timestamp) = timestamp else {
        return Err(ForgeError::new(
            ERR_AUTH_WEBHOOK_INVALID_HEADER,
            "webhook signature header is missing required 't=' timestamp",
        ));
    };

    if v1_signatures.is_empty() && v2_signatures.is_empty() {
        return Err(ForgeError::new(
            ERR_AUTH_WEBHOOK_INVALID_HEADER,
            "webhook signature header contains no recognized 'v1' or 'v2' signatures",
        ));
    }

    Ok(ParsedSignatureHeader {
        timestamp,
        v1_signatures,
        v2_signatures,
    })
}

fn validate_hmac_secret(secret: &SecretBytes) -> Result<(), AuthError> {
    if secret.is_empty() {
        return Err(ForgeError::new(
            ERR_AUTH_INVALID_KEY,
            "webhook HMAC signing secret must not be empty",
        ));
    }
    Ok(())
}

fn build_signed_payload(timestamp: u64, payload: &[u8]) -> Vec<u8> {
    let ts = timestamp.to_string();
    let mut message = Vec::with_capacity(ts.len() + 1 + payload.len());
    message.extend_from_slice(ts.as_bytes());
    message.push(b'.');
    message.extend_from_slice(payload);
    message
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verifies_hmac_v1_rotation_and_enforces_timestamp_window() -> Result<(), AuthError> {
        let old_secret = SecretBytes::new(b"test-webhook-hmac-old-placeholder".as_slice());
        let new_secret = SecretBytes::new(b"test-webhook-hmac-new-placeholder".as_slice());
        let payload = br#"{"event":"invoice.paid","id":"evt_01"}"#;

        let mut verifier = WebhookSignatureVerifier::new_hmac(old_secret.clone(), 300)?;
        let header_old = sign_webhook_hmac_v1(&old_secret, 1_700_000_000, payload)?;

        let outcome = verifier.verify(&header_old, payload, 1_700_000_100)?;
        assert_eq!(outcome.scheme, WebhookSignatureScheme::HmacSha256V1);
        assert!(!outcome.used_previous_key);

        // Rotate secret: old signature still verifies with used_previous_key = true.
        verifier.rotate_hmac_secret(new_secret.clone())?;
        let outcome_prev = verifier.verify(&header_old, payload, 1_700_000_100)?;
        assert!(outcome_prev.used_previous_key);

        let header_new = sign_webhook_hmac_v1(&new_secret, 1_700_000_050, payload)?;
        let outcome_active = verifier.verify(&header_new, payload, 1_700_000_100)?;
        assert!(!outcome_active.used_previous_key);

        // Stale replay and far-future timestamps are rejected.
        assert!(matches!(
            verifier.verify(&header_new, payload, 1_700_000_351),
            Err(err) if err.code() == ERR_AUTH_WEBHOOK_TIMESTAMP_SKEW
        ));
        assert!(matches!(
            verifier.verify(&header_new, payload, 1_699_999_749),
            Err(err) if err.code() == ERR_AUTH_WEBHOOK_TIMESTAMP_SKEW
        ));

        // Redacted debug never leaks raw secret.
        let dbg = format!("{verifier:?}");
        assert!(dbg.contains(REDACTED_PLACEHOLDER));
        assert!(!dbg.contains("test-webhook-hmac"));
        Ok(())
    }

    #[test]
    fn verifies_ed25519_v2_and_rejects_tampered_payload() -> Result<(), AuthError> {
        let sk = Ed25519SigningKey::generate()?;
        let verifier = WebhookSignatureVerifier::new_ed25519(sk.verifying_key(), 60);
        let payload = br#"{"event":"deploy.succeeded"}"#;

        let header = sign_webhook_ed25519_v2(&sk, 1_700_000_000, payload);
        let outcome = verifier.verify(&header, payload, 1_700_000_030)?;
        assert_eq!(outcome.scheme, WebhookSignatureScheme::Ed25519V2);
        assert!(!outcome.used_previous_key);

        assert!(matches!(
            verifier.verify(&header, br#"{"event":"deploy.failed"}"#, 1_700_000_030),
            Err(err) if err.code() == ERR_AUTH_WEBHOOK_INVALID_SIGNATURE
        ));
        Ok(())
    }
}
