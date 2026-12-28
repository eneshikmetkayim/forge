//! Asymmetric Ed25519 (`EdDSA`) JWT signing, verification, key rotation, and
//! RFC 7517 JWKS public-key export/import.
//!
//! [`EdDsaKeyRing`] manages Ed25519 signing and verifying keys keyed by `kid`,
//! supports zero-downtime key rotation and immediate key retirement, strictly
//! pins `"alg": "EdDSA"` and `"typ": "JWT"` to block algorithm confusion
//! (`"none"`, `"HS256"`, etc.), and exports **only** public OKP JWKs
//! (`kty: "OKP"`, `crv: "Ed25519"`, `use: "sig"`, `alg: "EdDSA"`, `kid`, `x`)
//! without ever emitting private key material (`d`).

use core::fmt;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, PoisonError, RwLock};

use forge_foundation::ForgeError;
use forge_security::{
    ED25519_PUBLIC_KEY_LEN, ED25519_SIGNATURE_LEN, Ed25519Signature, Ed25519SigningKey,
    Ed25519VerifyingKey, REDACTED_PLACEHOLDER,
};
use serde::{Deserialize, Serialize};

use crate::base64url::{decode_base64url, encode_base64url};
use crate::jwt::{
    Claims, JWT_TYP_JWT, JwtHeader, TokenValidationConfig, decode_jwt_claims, split_jwt_segments,
};
use crate::{
    AuthError, ERR_AUTH_INVALID_JWKS, ERR_AUTH_INVALID_KEY, ERR_AUTH_TOKEN_ISSUE,
    ERR_AUTH_UNAUTHORIZED,
};

/// The sole JWT algorithm identifier accepted by [`EdDsaKeyRing`].
pub const JWT_ALG_EDDSA: &str = "EdDSA";

/// RFC 8037 Octet Key Pair (`OKP`) JWK key type.
pub const JWK_KTY_OKP: &str = "OKP";

/// RFC 8037 Ed25519 curve identifier.
pub const JWK_CRV_ED25519: &str = "Ed25519";

/// RFC 7517 JWK public key use value for digital signatures.
pub const JWK_USE_SIG: &str = "sig";

/// Public-only RFC 7517 / RFC 8037 Ed25519 JWK (`OKP`).
///
/// Strictly forbids unknown fields (including private scalar `"d"`) on
/// deserialization and never carries or serializes private key material.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JwkOkpEd25519 {
    /// Key type (must be `"OKP"`).
    pub kty: String,
    /// Elliptic curve name (must be `"Ed25519"`).
    pub crv: String,
    /// Public key use (must be `"sig"`).
    #[serde(rename = "use")]
    pub key_use: String,
    /// Algorithm intended for use with this key (must be `"EdDSA"`).
    pub alg: String,
    /// Unique key identifier (`kid`).
    pub kid: String,
    /// Unpadded RFC 4648 §5 `Base64URL`-encoded 32-byte public verifying key.
    pub x: String,
}

impl JwkOkpEd25519 {
    /// Builds a public-only [`JwkOkpEd25519`] from a `kid` and [`Ed25519VerifyingKey`].
    pub fn from_verifying_key(kid: impl Into<String>, key: &Ed25519VerifyingKey) -> Self {
        Self {
            kty: JWK_KTY_OKP.to_owned(),
            crv: JWK_CRV_ED25519.to_owned(),
            key_use: JWK_USE_SIG.to_owned(),
            alg: JWT_ALG_EDDSA.to_owned(),
            kid: kid.into(),
            x: encode_base64url(key.as_bytes()),
        }
    }

    /// Validates all JWK parameters and decodes the [`Ed25519VerifyingKey`].
    ///
    /// # Errors
    ///
    /// Returns [`ERR_AUTH_INVALID_JWKS`] if any metadata field does not match
    /// `OKP`/`Ed25519`/`sig`/`EdDSA`, `kid` is invalid, or `x` does not decode
    /// to a valid non-small-order 32-byte Ed25519 verifying key.
    pub fn to_verifying_key(&self) -> Result<Ed25519VerifyingKey, AuthError> {
        if self.kty != JWK_KTY_OKP {
            return Err(ForgeError::new(
                ERR_AUTH_INVALID_JWKS,
                format!(
                    "unsupported JWK kty '{}': expected '{JWK_KTY_OKP}'",
                    self.kty
                ),
            ));
        }
        if self.crv != JWK_CRV_ED25519 {
            return Err(ForgeError::new(
                ERR_AUTH_INVALID_JWKS,
                format!(
                    "unsupported JWK crv '{}': expected '{JWK_CRV_ED25519}'",
                    self.crv
                ),
            ));
        }
        if self.key_use != JWK_USE_SIG {
            return Err(ForgeError::new(
                ERR_AUTH_INVALID_JWKS,
                format!(
                    "unsupported JWK use '{}': expected '{JWK_USE_SIG}'",
                    self.key_use
                ),
            ));
        }
        if self.alg != JWT_ALG_EDDSA {
            return Err(ForgeError::new(
                ERR_AUTH_INVALID_JWKS,
                format!(
                    "unsupported JWK alg '{}': expected '{JWT_ALG_EDDSA}'",
                    self.alg
                ),
            ));
        }
        validate_kid(&self.kid)
            .map_err(|err| ForgeError::new(ERR_AUTH_INVALID_JWKS, err.message().to_owned()))?;

        let raw_x = decode_base64url(&self.x).map_err(|err| {
            ForgeError::new(ERR_AUTH_INVALID_JWKS, "malformed Base64URL JWK 'x' field")
                .with_source(err)
        })?;
        if raw_x.len() != ED25519_PUBLIC_KEY_LEN {
            return Err(ForgeError::new(
                ERR_AUTH_INVALID_JWKS,
                format!(
                    "JWK 'x' must decode to {ED25519_PUBLIC_KEY_LEN} bytes, got {}",
                    raw_x.len()
                ),
            ));
        }
        Ed25519VerifyingKey::from_slice(&raw_x).map_err(|err| {
            ForgeError::new(ERR_AUTH_INVALID_JWKS, "invalid Ed25519 public key in JWK")
                .with_source(err)
        })
    }
}

/// RFC 7517 JSON Web Key Set (`JWKS`) containing public Ed25519 verifying keys.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JwksDocument {
    /// Public OKP Ed25519 keys exposed for downstream JWT verification.
    pub keys: Vec<JwkOkpEd25519>,
}

struct EdDsaKeyRingInner {
    active_kid: Option<String>,
    signing_keys: HashMap<String, Ed25519SigningKey>,
    verifying_keys: BTreeMap<String, Ed25519VerifyingKey>,
    retired_kids: HashSet<String>,
    validation: TokenValidationConfig,
}

/// Thread-safe, clonable Ed25519 (`EdDSA`) JWT signing and verification key ring
/// with zero-downtime `kid` rotation and RFC 7517 JWKS public-key export/import.
///
/// Cloning an [`EdDsaKeyRing`] shares the underlying key state across signers
/// and verifiers. Private signing keys are held in zeroizing [`Ed25519SigningKey`]
/// instances, redacted in [`fmt::Debug`], and never exported in JWKS output.
#[derive(Clone)]
pub struct EdDsaKeyRing {
    inner: Arc<RwLock<EdDsaKeyRingInner>>,
}

impl Default for EdDsaKeyRing {
    fn default() -> Self {
        Self::new()
    }
}

impl EdDsaKeyRing {
    /// Creates an empty [`EdDsaKeyRing`] with strict default [`TokenValidationConfig`].
    pub fn new() -> Self {
        Self {
            inner: Arc::new(RwLock::new(EdDsaKeyRingInner {
                active_kid: None,
                signing_keys: HashMap::new(),
                verifying_keys: BTreeMap::new(),
                retired_kids: HashSet::new(),
                validation: TokenValidationConfig::new(),
            })),
        }
    }

    /// Configures claim validation rules (`iss`, `aud`, clock skew leeway).
    #[must_use]
    pub fn with_validation(self, validation: TokenValidationConfig) -> Self {
        self.set_validation(validation);
        self
    }

    /// Updates the [`TokenValidationConfig`] on this shared key ring.
    pub fn set_validation(&self, validation: TokenValidationConfig) {
        self.write_inner().validation = validation;
    }

    /// Registers an [`Ed25519SigningKey`] under `kid`, publishes its corresponding
    /// verifying key in the ring, and promotes `kid` as the active signing key.
    ///
    /// Previously active signing keys remain in the verification set so tokens
    /// issued before rotation continue verifying during the overlap window.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_AUTH_INVALID_KEY`] if `kid` is empty/whitespace or was
    /// previously retired.
    pub fn add_signing_key(
        &self,
        kid: impl Into<String>,
        key: Ed25519SigningKey,
    ) -> Result<(), AuthError> {
        let kid = kid.into();
        validate_kid(&kid)?;

        let mut guard = self.write_inner();
        if guard.retired_kids.contains(&kid) {
            return Err(ForgeError::new(
                ERR_AUTH_INVALID_KEY,
                format!("cannot add previously retired key ID '{kid}'"),
            ));
        }

        let verifying_key = key.verifying_key();
        guard.verifying_keys.insert(kid.clone(), verifying_key);
        guard.signing_keys.insert(kid.clone(), key);
        guard.active_kid = Some(kid);
        Ok(())
    }

    /// Registers a public [`Ed25519VerifyingKey`] under `kid` for verification only.
    ///
    /// Does not modify the active signing key.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_AUTH_INVALID_KEY`] if `kid` is empty/whitespace or was
    /// previously retired.
    pub fn add_verifying_key(
        &self,
        kid: impl Into<String>,
        key: Ed25519VerifyingKey,
    ) -> Result<(), AuthError> {
        let kid = kid.into();
        validate_kid(&kid)?;

        let mut guard = self.write_inner();
        if guard.retired_kids.contains(&kid) {
            return Err(ForgeError::new(
                ERR_AUTH_INVALID_KEY,
                format!("cannot add previously retired key ID '{kid}'"),
            ));
        }

        guard.verifying_keys.insert(kid, key);
        Ok(())
    }

    /// Retires `kid`, immediately removing its signing and verifying material
    /// from the key ring and preventing future verification or re-registration.
    ///
    /// Returns `Ok(true)` if `kid` was active or registered prior to retirement,
    /// or `Ok(false)` if it was not present (while still recording it as retired).
    ///
    /// # Errors
    ///
    /// Returns [`ERR_AUTH_INVALID_KEY`] if `kid` is empty or whitespace.
    pub fn retire_key(&self, kid: &str) -> Result<bool, AuthError> {
        validate_kid(kid)?;

        let mut guard = self.write_inner();
        let removed_signing = guard.signing_keys.remove(kid).is_some();
        let removed_verifying = guard.verifying_keys.remove(kid).is_some();
        if guard.active_kid.as_deref() == Some(kid) {
            guard.active_kid = None;
        }
        guard.retired_kids.insert(kid.to_owned());
        Ok(removed_signing || removed_verifying)
    }

    /// Returns the currently active signing key identifier (`kid`), if any.
    pub fn active_kid(&self) -> Option<String> {
        self.read_inner().active_kid.clone()
    }

    /// Returns `true` if `kid` has been retired.
    pub fn is_retired(&self, kid: &str) -> bool {
        self.read_inner().retired_kids.contains(kid)
    }

    /// Returns all currently active (non-retired) key identifiers in sorted order.
    pub fn valid_key_ids(&self) -> Vec<String> {
        self.read_inner().verifying_keys.keys().cloned().collect()
    }

    /// Signs `claims` with the active Ed25519 signing key, emitting protected
    /// header `{"alg":"EdDSA","typ":"JWT","kid":"<active_kid>"}`.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_AUTH_INVALID_KEY`] if no active signing key is configured
    /// (for example on a verifier-only ring imported from JWKS), or
    /// [`ERR_AUTH_TOKEN_ISSUE`] if `claims.sub` is empty or serialization fails.
    pub fn sign_jwt(&self, claims: &Claims) -> Result<String, AuthError> {
        if claims.sub.trim().is_empty() {
            return Err(ForgeError::new(
                ERR_AUTH_TOKEN_ISSUE,
                "JWT subject claim 'sub' must not be empty",
            ));
        }

        let (active_kid, signing_key) = {
            let guard = self.read_inner();
            let Some(kid) = guard.active_kid.as_ref() else {
                return Err(ForgeError::new(
                    ERR_AUTH_INVALID_KEY,
                    "no active EdDSA signing key configured in EdDsaKeyRing",
                ));
            };
            let Some(key) = guard.signing_keys.get(kid) else {
                return Err(ForgeError::new(
                    ERR_AUTH_INVALID_KEY,
                    format!("active signing key '{kid}' is unavailable"),
                ));
            };
            (kid.clone(), key.clone())
        };

        let header = JwtHeader {
            alg: JWT_ALG_EDDSA.to_owned(),
            typ: Some(JWT_TYP_JWT.to_owned()),
            kid: Some(active_kid),
        };
        let header_json = serde_json::to_vec(&header).map_err(|err| {
            ForgeError::new(ERR_AUTH_TOKEN_ISSUE, "failed to serialize JWT header").with_source(err)
        })?;
        let payload_json = serde_json::to_vec(claims).map_err(|err| {
            ForgeError::new(ERR_AUTH_TOKEN_ISSUE, "failed to serialize JWT claims").with_source(err)
        })?;

        let header_b64 = encode_base64url(&header_json);
        let payload_b64 = encode_base64url(&payload_json);
        let signing_input = format!("{header_b64}.{payload_b64}");

        let signature = signing_key.sign(signing_input.as_bytes());
        let sig_b64 = encode_base64url(signature.as_bytes());
        Ok(format!("{signing_input}.{sig_b64}"))
    }

    /// Strictly verifies a compact `EdDSA` JWT at Unix timestamp `now_unix`
    /// and returns its validated [`Claims`].
    ///
    /// Enforces:
    /// - Exact 3-segment compact JWS format with strict unpadded `Base64URL` encoding.
    /// - Header `"alg": "EdDSA"` (unconditionally rejecting `"none"`, `"HS256"`, etc.).
    /// - Header `"typ": "JWT"`.
    /// - Non-empty, non-retired `"kid"` present in the key ring.
    /// - Strict Ed25519 signature verification (canonical `S < L`, non-small-order `R`/`A`).
    /// - Non-empty `sub`, `exp`/`nbf`/`iat` clock-skew bounds, and configured `iss`/`aud`.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_AUTH_UNAUTHORIZED`] if any validation or cryptographic check fails.
    pub fn verify_jwt(&self, token: &str, now_unix: u64) -> Result<Claims, AuthError> {
        let (header_b64, payload_b64, sig_b64) =
            split_jwt_segments(token).map_err(|rej| rej.into_forge_error())?;

        let header_bytes = decode_base64url(header_b64)
            .map_err(|_| ForgeError::new(ERR_AUTH_UNAUTHORIZED, "malformed JWT header encoding"))?;
        let header: JwtHeader = serde_json::from_slice(&header_bytes).map_err(|_| {
            ForgeError::new(
                ERR_AUTH_UNAUTHORIZED,
                "invalid JWT header: missing or malformed JSON",
            )
        })?;

        if header.alg != JWT_ALG_EDDSA {
            return Err(ForgeError::new(
                ERR_AUTH_UNAUTHORIZED,
                format!(
                    "unsupported JWT algorithm '{}': only EdDSA is permitted",
                    header.alg
                ),
            ));
        }

        if header.typ.as_deref() != Some(JWT_TYP_JWT) {
            return Err(ForgeError::new(
                ERR_AUTH_UNAUTHORIZED,
                "invalid or missing JWT 'typ' header: expected 'JWT'",
            ));
        }

        let Some(kid) = header.kid.as_deref().filter(|k| !k.trim().is_empty()) else {
            return Err(ForgeError::new(
                ERR_AUTH_UNAUTHORIZED,
                "missing or empty JWT 'kid' header",
            ));
        };

        let (verifying_key, validation) = {
            let guard = self.read_inner();
            if guard.retired_kids.contains(kid) {
                return Err(ForgeError::new(
                    ERR_AUTH_UNAUTHORIZED,
                    format!("JWT key ID '{kid}' has been retired"),
                ));
            }
            let Some(&key) = guard.verifying_keys.get(kid) else {
                return Err(ForgeError::new(
                    ERR_AUTH_UNAUTHORIZED,
                    format!("unknown JWT key ID '{kid}'"),
                ));
            };
            (key, guard.validation.clone())
        };

        let sig_bytes = decode_base64url(sig_b64).map_err(|_| {
            ForgeError::new(ERR_AUTH_UNAUTHORIZED, "malformed JWT signature encoding")
        })?;
        if sig_bytes.len() != ED25519_SIGNATURE_LEN {
            return Err(ForgeError::new(
                ERR_AUTH_UNAUTHORIZED,
                format!(
                    "invalid EdDSA signature length: expected {ED25519_SIGNATURE_LEN} bytes, got {}",
                    sig_bytes.len()
                ),
            ));
        }
        let signature = Ed25519Signature::from_slice(&sig_bytes)
            .map_err(|_| ForgeError::new(ERR_AUTH_UNAUTHORIZED, "invalid EdDSA signature bytes"))?;

        let signing_input = format!("{header_b64}.{payload_b64}");
        verifying_key
            .verify(signing_input.as_bytes(), &signature)
            .map_err(|_| ForgeError::new(ERR_AUTH_UNAUTHORIZED, "invalid EdDSA JWT signature"))?;

        let claims = decode_jwt_claims(payload_b64).map_err(|rej| rej.into_forge_error())?;
        validate_eddsa_claims(&claims, now_unix, &validation)?;
        Ok(claims)
    }

    /// Exports all active public verifying keys as an RFC 7517 [`JwksDocument`].
    ///
    /// Private key material (`d`) is **never** included. Keys are deterministically
    /// ordered by `kid`.
    pub fn to_jwks_document(&self) -> JwksDocument {
        let guard = self.read_inner();
        let keys = guard
            .verifying_keys
            .iter()
            .map(|(kid, vk)| JwkOkpEd25519::from_verifying_key(kid.clone(), vk))
            .collect();
        JwksDocument { keys }
    }

    /// Exports all active public verifying keys as an RFC 7517 JWKS JSON string.
    ///
    /// Private key material (`d`) is **never** emitted.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_AUTH_INVALID_JWKS`] if JSON serialization fails.
    pub fn to_jwks_json(&self) -> Result<String, AuthError> {
        serde_json::to_string(&self.to_jwks_document()).map_err(|err| {
            ForgeError::new(ERR_AUTH_INVALID_JWKS, "failed to serialize JWKS document")
                .with_source(err)
        })
    }

    /// Imports an RFC 7517 [`JwksDocument`] into a verifier-only [`EdDsaKeyRing`].
    ///
    /// # Errors
    ///
    /// Returns [`ERR_AUTH_INVALID_JWKS`] if any JWK is invalid, contains a
    /// duplicate `kid`, or fails strict Ed25519 point validation.
    pub fn from_jwks_document(doc: &JwksDocument) -> Result<Self, AuthError> {
        let ring = Self::new();
        let mut seen = HashSet::with_capacity(doc.keys.len());
        for jwk in &doc.keys {
            if !seen.insert(jwk.kid.as_str()) {
                return Err(ForgeError::new(
                    ERR_AUTH_INVALID_JWKS,
                    format!("duplicate key ID '{}' in JWKS document", jwk.kid),
                ));
            }
            let vk = jwk.to_verifying_key()?;
            ring.add_verifying_key(jwk.kid.clone(), vk)?;
        }
        Ok(ring)
    }

    /// Parses an RFC 7517 JWKS JSON document into a verifier-only [`EdDsaKeyRing`].
    ///
    /// Rejects malformed JSON, non-Ed25519/non-OKP entries, duplicate `kid`s,
    /// invalid/small-order public keys, and any JWK containing private key
    /// fields such as `"d"`.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_AUTH_INVALID_JWKS`] on any parse or validation failure.
    pub fn from_jwks_json(json: &str) -> Result<Self, AuthError> {
        let doc: JwksDocument = serde_json::from_str(json).map_err(|err| {
            ForgeError::new(ERR_AUTH_INVALID_JWKS, "invalid JWKS JSON document").with_source(err)
        })?;
        Self::from_jwks_document(&doc)
    }

    fn read_inner(&self) -> std::sync::RwLockReadGuard<'_, EdDsaKeyRingInner> {
        self.inner.read().unwrap_or_else(PoisonError::into_inner)
    }

    fn write_inner(&self) -> std::sync::RwLockWriteGuard<'_, EdDsaKeyRingInner> {
        self.inner.write().unwrap_or_else(PoisonError::into_inner)
    }
}

impl fmt::Debug for EdDsaKeyRing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let guard = self.read_inner();
        f.debug_struct("EdDsaKeyRing")
            .field("active_kid", &guard.active_kid)
            .field("signing_keys", &REDACTED_PLACEHOLDER)
            .field("verifying_key_count", &guard.verifying_keys.len())
            .field("retired_kid_count", &guard.retired_kids.len())
            .field("validation", &guard.validation)
            .finish()
    }
}

fn validate_kid(kid: &str) -> Result<(), AuthError> {
    if kid.trim().is_empty() || kid.chars().any(char::is_control) {
        return Err(ForgeError::new(
            ERR_AUTH_INVALID_KEY,
            "JWT key ID 'kid' must be non-empty and free of control characters",
        ));
    }
    Ok(())
}

fn validate_eddsa_claims(
    claims: &Claims,
    now_unix: u64,
    validation: &TokenValidationConfig,
) -> Result<(), AuthError> {
    if claims.sub.trim().is_empty() {
        return Err(ForgeError::new(
            ERR_AUTH_UNAUTHORIZED,
            "JWT subject claim 'sub' must not be empty",
        ));
    }

    let leeway = validation.leeway_secs;

    if now_unix >= claims.exp.saturating_add(leeway) {
        return Err(ForgeError::new(
            ERR_AUTH_UNAUTHORIZED,
            "JWT token has expired",
        ));
    }

    if let Some(nbf) = claims.nbf
        && now_unix.saturating_add(leeway) < nbf
    {
        return Err(ForgeError::new(
            ERR_AUTH_UNAUTHORIZED,
            "JWT token is not yet valid (nbf)",
        ));
    }

    if let Some(iat) = claims.iat
        && iat > now_unix.saturating_add(leeway)
    {
        return Err(ForgeError::new(
            ERR_AUTH_UNAUTHORIZED,
            "JWT token issued-at (iat) is in the future beyond clock-skew leeway",
        ));
    }

    if let Some(ref expected_iss) = validation.expected_issuer
        && claims.iss.as_deref() != Some(expected_iss.as_str())
    {
        return Err(ForgeError::new(
            ERR_AUTH_UNAUTHORIZED,
            "JWT issuer mismatch",
        ));
    }

    if let Some(ref expected_aud) = validation.expected_audience
        && claims.aud.as_deref() != Some(expected_aud.as_str())
    {
        return Err(ForgeError::new(
            ERR_AUTH_UNAUTHORIZED,
            "JWT audience mismatch",
        ));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_760_000_000;

    #[test]
    fn eddsa_sign_verify_rotation_and_jwks_round_trip() -> Result<(), AuthError> {
        let ring = EdDsaKeyRing::new().with_validation(
            TokenValidationConfig::new()
                .with_issuer("https://auth.forge.local")
                .with_audience("forge-api")
                .with_leeway_secs(5),
        );

        let k1 = Ed25519SigningKey::generate()?;
        let k2 = Ed25519SigningKey::generate()?;

        ring.add_signing_key("ed-2026-01", k1)?;
        let claims = Claims::new("alice", NOW + 300)
            .with_issuer("https://auth.forge.local")
            .with_audience("forge-api")
            .with_not_before(NOW)
            .with_issued_at(NOW)
            .with_role("admin");
        let tok1 = ring.sign_jwt(&claims)?;

        // Rotate to k2; both k1 and k2 verify during overlap.
        ring.add_signing_key("ed-2026-02", k2)?;
        let tok2 = ring.sign_jwt(&claims)?;

        assert_eq!(ring.verify_jwt(&tok1, NOW)?.sub, "alice");
        assert_eq!(ring.verify_jwt(&tok2, NOW)?.sub, "alice");

        // Export JWKS JSON: must never contain private field "d".
        let jwks_json = ring.to_jwks_json()?;
        assert!(!jwks_json.contains("\"d\""));

        let verifier = EdDsaKeyRing::from_jwks_json(&jwks_json)?.with_validation(
            TokenValidationConfig::new()
                .with_issuer("https://auth.forge.local")
                .with_audience("forge-api")
                .with_leeway_secs(5),
        );
        assert!(verifier.sign_jwt(&claims).is_err());
        assert_eq!(verifier.verify_jwt(&tok1, NOW)?.sub, "alice");
        assert_eq!(verifier.verify_jwt(&tok2, NOW)?.sub, "alice");

        // Retire k1 -> tok1 immediately rejected, tok2 still passes.
        assert!(ring.retire_key("ed-2026-01")?);
        assert!(ring.verify_jwt(&tok1, NOW).is_err());
        assert!(ring.verify_jwt(&tok2, NOW).is_ok());
        Ok(())
    }

    #[test]
    fn rejects_algorithm_confusion_and_private_jwk_import() -> Result<(), AuthError> {
        let ring = EdDsaKeyRing::new();
        let sk = Ed25519SigningKey::generate()?;
        ring.add_signing_key("k1", sk)?;

        let payload_b64 =
            encode_base64url(format!(r#"{{"sub":"mallory","exp":{}}}"#, NOW + 600).as_bytes());
        for header_json in [
            r#"{"alg":"none","typ":"JWT","kid":"k1"}"#,
            r#"{"alg":"HS256","typ":"JWT","kid":"k1"}"#,
            r#"{"alg":"EdDSA","typ":"WRONG","kid":"k1"}"#,
            r#"{"alg":"EdDSA","kid":"k1"}"#,
        ] {
            let hdr_b64 = encode_base64url(header_json.as_bytes());
            let forged = format!("{hdr_b64}.{payload_b64}.{}", encode_base64url(&[0_u8; 64]));
            assert!(ring.verify_jwt(&forged, NOW).is_err());
        }

        // Reject JWKS JSON containing private key field "d".
        let leaked_jwk = format!(
            r#"{{"keys":[{{"kty":"OKP","crv":"Ed25519","use":"sig","alg":"EdDSA","kid":"k1","x":"{}","d":"{}"}}]}}"#,
            encode_base64url(&[1_u8; 32]),
            encode_base64url(&[2_u8; 32]),
        );
        assert!(EdDsaKeyRing::from_jwks_json(&leaked_jwk).is_err());
        Ok(())
    }
}
