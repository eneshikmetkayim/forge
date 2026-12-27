//! Zero-downtime multi-key HS256 JWT rotation (`Hs256KeyRing` and `KeyRingJwtValidator`).
//!
//! Supports an active signing key (emitting its `kid` in every signed JWT header)
//! alongside one or more verification-only retiring keys. Live rotations and
//! revocations propagate atomically across all cloned [`Hs256KeyRing`] and
//! [`KeyRingJwtValidator`] handles without service restarts.

use core::fmt;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, PoisonError, RwLock};

use forge_foundation::{ForgeError, Result};
use forge_http::HttpRequest;
use forge_security::{REDACTED_PLACEHOLDER, SecretBytes, hmac_sha256, verify_hmac_sha256};

use crate::base64url::{decode_base64url, encode_base64url};
use crate::clock::{AuthClock, SystemAuthClock};
use crate::jwt::{
    Claims, JWT_ALG_HS256, JWT_TYP_JWT, JwtHeader, Principal, TokenValidationConfig,
    decode_and_validate_hs256_header, decode_jwt_claims, extract_bearer_token, split_jwt_segments,
    validate_jwt_claims,
};
use crate::policy::{AuthPolicy, AuthRejection};
use crate::{ERR_AUTH_INVALID_KEY, ERR_AUTH_TOKEN_ISSUE};

struct KeyRingInner {
    active_kid: String,
    active_secret: SecretBytes,
    verification_keys: HashMap<String, SecretBytes>,
    revoked_kids: HashSet<String>,
}

enum KeyLookup {
    Found(SecretBytes),
    Revoked,
    Unknown,
}

/// Thread-safe, clonable HS256 signing and verification key ring supporting
/// zero-downtime key rotation and immediate key revocation.
///
/// Cloning an [`Hs256KeyRing`] shares the same underlying key state across
/// validators and rotation controllers. All key material is held exclusively in
/// zeroizing [`SecretBytes`] and redacted in [`fmt::Debug`].
#[derive(Clone)]
pub struct Hs256KeyRing {
    inner: Arc<RwLock<KeyRingInner>>,
}

impl Hs256KeyRing {
    /// Creates a new [`Hs256KeyRing`] with the given active key identifier (`active_kid`)
    /// and signing secret (`active_secret`).
    ///
    /// # Errors
    ///
    /// Returns [`ERR_AUTH_INVALID_KEY`] if `active_kid` is empty/whitespace or
    /// `active_secret` is empty.
    pub fn new(active_kid: impl Into<String>, active_secret: SecretBytes) -> Result<Self> {
        let active_kid = active_kid.into();
        validate_kid_and_secret(&active_kid, &active_secret)?;

        Ok(Self {
            inner: Arc::new(RwLock::new(KeyRingInner {
                active_kid,
                active_secret,
                verification_keys: HashMap::new(),
                revoked_kids: HashSet::new(),
            })),
        })
    }

    /// Returns the currently active signing key identifier (`kid`).
    pub fn active_kid(&self) -> String {
        self.read_inner().active_kid.clone()
    }

    /// Registers a verification-only (retiring or pre-staged) key under `kid`.
    ///
    /// Tokens carrying `kid` in their JWT header will verify against `secret`
    /// while newly signed tokens continue using the active signing key.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_AUTH_INVALID_KEY`] if `kid` is empty/whitespace, `secret` is
    /// empty, `kid` matches the active signing key, or `kid` was previously revoked.
    pub fn add_verification_key(&self, kid: impl Into<String>, secret: SecretBytes) -> Result<()> {
        let kid = kid.into();
        validate_kid_and_secret(&kid, &secret)?;

        let mut guard = self.write_inner();
        if guard.active_kid == kid {
            return Err(ForgeError::new(
                ERR_AUTH_INVALID_KEY,
                format!("key ID '{kid}' is already the active signing key"),
            ));
        }
        if guard.revoked_kids.contains(&kid) {
            return Err(ForgeError::new(
                ERR_AUTH_INVALID_KEY,
                format!("cannot add previously revoked key ID '{kid}'"),
            ));
        }

        guard.verification_keys.insert(kid, secret);
        Ok(())
    }

    /// Rotates the active signing key to `(new_kid, new_secret)` while demoting
    /// the previous active signing key into the verification-only retiring key set.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_AUTH_INVALID_KEY`] if `new_kid` is empty/whitespace, `new_secret`
    /// is empty, `new_kid` is already active, or `new_kid` was previously revoked.
    pub fn rotate_active_key(
        &self,
        new_kid: impl Into<String>,
        new_secret: SecretBytes,
    ) -> Result<()> {
        let new_kid = new_kid.into();
        validate_kid_and_secret(&new_kid, &new_secret)?;

        let mut guard = self.write_inner();
        if guard.active_kid == new_kid {
            return Err(ForgeError::new(
                ERR_AUTH_INVALID_KEY,
                format!("key ID '{new_kid}' is already the active signing key"),
            ));
        }
        if guard.revoked_kids.contains(&new_kid) {
            return Err(ForgeError::new(
                ERR_AUTH_INVALID_KEY,
                format!("cannot rotate to previously revoked key ID '{new_kid}'"),
            ));
        }

        let _ = guard.verification_keys.remove(&new_kid);
        let prev_kid = core::mem::replace(&mut guard.active_kid, new_kid);
        let prev_secret = core::mem::replace(&mut guard.active_secret, new_secret);
        guard.verification_keys.insert(prev_kid, prev_secret);
        Ok(())
    }

    /// Revokes a retiring verification key `kid`, immediately rejecting all future
    /// tokens signed with that `kid` and scrubbing its secret from the key ring.
    ///
    /// Returns `Ok(true)` if `kid` was present as a verification key and revoked, or
    /// `Ok(false)` if `kid` was not registered (while still recording it as revoked).
    ///
    /// # Errors
    ///
    /// Returns [`ERR_AUTH_INVALID_KEY`] if `kid` is empty or matches the currently
    /// active signing key (call [`Self::rotate_active_key`] before revoking the old key).
    pub fn revoke_key(&self, kid: &str) -> Result<bool> {
        if kid.trim().is_empty() {
            return Err(ForgeError::new(
                ERR_AUTH_INVALID_KEY,
                "JWT key ID 'kid' must not be empty",
            ));
        }

        let mut guard = self.write_inner();
        if guard.active_kid == kid {
            return Err(ForgeError::new(
                ERR_AUTH_INVALID_KEY,
                format!("cannot revoke active signing key '{kid}'; rotate to a new key first"),
            ));
        }

        let removed = guard.verification_keys.remove(kid).is_some();
        guard.revoked_kids.insert(kid.to_owned());
        Ok(removed)
    }

    /// Returns `true` if `kid` has been revoked.
    pub fn is_revoked(&self, kid: &str) -> bool {
        self.read_inner().revoked_kids.contains(kid)
    }

    /// Returns all currently valid key IDs (the active signing key plus all
    /// non-revoked verification keys).
    pub fn valid_key_ids(&self) -> Vec<String> {
        let guard = self.read_inner();
        let mut ids = Vec::with_capacity(1 + guard.verification_keys.len());
        ids.push(guard.active_kid.clone());
        ids.extend(guard.verification_keys.keys().cloned());
        ids.sort();
        ids
    }

    /// Signs `claims` with the currently active signing key, emitting its `kid`
    /// in the protected HS256 JWT header.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_AUTH_TOKEN_ISSUE`] if `claims.sub` is empty or JSON
    /// serialization fails, or propagates HMAC errors from `forge-security`.
    pub fn sign(&self, claims: &Claims) -> Result<String> {
        if claims.sub.trim().is_empty() {
            return Err(ForgeError::new(
                ERR_AUTH_TOKEN_ISSUE,
                "JWT subject claim 'sub' must not be empty",
            ));
        }

        let (active_kid, active_secret) = {
            let guard = self.read_inner();
            (guard.active_kid.clone(), guard.active_secret.clone())
        };

        let header = JwtHeader {
            alg: JWT_ALG_HS256.to_owned(),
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

        let signature = hmac_sha256(active_secret.expose_secret(), signing_input.as_bytes())?;
        let sig_b64 = encode_base64url(&signature);
        Ok(format!("{signing_input}.{sig_b64}"))
    }

    fn lookup_key(&self, kid: &str) -> KeyLookup {
        let guard = self.read_inner();
        if guard.revoked_kids.contains(kid) {
            return KeyLookup::Revoked;
        }
        if guard.active_kid == kid {
            return KeyLookup::Found(guard.active_secret.clone());
        }
        if let Some(secret) = guard.verification_keys.get(kid) {
            return KeyLookup::Found(secret.clone());
        }
        KeyLookup::Unknown
    }

    fn read_inner(&self) -> std::sync::RwLockReadGuard<'_, KeyRingInner> {
        self.inner.read().unwrap_or_else(PoisonError::into_inner)
    }

    fn write_inner(&self) -> std::sync::RwLockWriteGuard<'_, KeyRingInner> {
        self.inner.write().unwrap_or_else(PoisonError::into_inner)
    }
}

impl fmt::Debug for Hs256KeyRing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let guard = self.read_inner();
        f.debug_struct("Hs256KeyRing")
            .field("active_kid", &guard.active_kid)
            .field("active_secret", &REDACTED_PLACEHOLDER)
            .field("verification_key_count", &guard.verification_keys.len())
            .field("revoked_kid_count", &guard.revoked_kids.len())
            .finish()
    }
}

/// Multi-key HS256 JWT validator backed by [`Hs256KeyRing`], strict algorithm
/// pinning (`alg == "HS256"`), and an injectable [`AuthClock`].
#[derive(Clone)]
pub struct KeyRingJwtValidator {
    key_ring: Hs256KeyRing,
    validation: TokenValidationConfig,
    clock: Arc<dyn AuthClock>,
}

impl KeyRingJwtValidator {
    /// Creates a [`KeyRingJwtValidator`] backed by `key_ring`, strict default
    /// [`TokenValidationConfig`], and [`SystemAuthClock`].
    pub fn new(key_ring: Hs256KeyRing) -> Self {
        Self {
            key_ring,
            validation: TokenValidationConfig::new(),
            clock: Arc::new(SystemAuthClock),
        }
    }

    /// Configures claim validation rules (`iss`, `aud`, clock skew leeway).
    #[must_use]
    pub fn with_validation(mut self, validation: TokenValidationConfig) -> Self {
        self.validation = validation;
        self
    }

    /// Replaces the [`AuthClock`] used for `exp` and `nbf` validation.
    #[must_use]
    pub fn with_clock<C: AuthClock + 'static>(mut self, clock: Arc<C>) -> Self {
        self.clock = clock;
        self
    }

    /// Replaces the [`AuthClock`] with an already type-erased trait object.
    #[must_use]
    pub fn with_dyn_clock(mut self, clock: Arc<dyn AuthClock>) -> Self {
        self.clock = clock;
        self
    }

    /// Returns a reference to the underlying [`Hs256KeyRing`].
    pub const fn key_ring(&self) -> &Hs256KeyRing {
        &self.key_ring
    }

    /// Signs `claims` using the key ring's active signing key and `kid`.
    ///
    /// # Errors
    ///
    /// Propagates issuance errors from [`Hs256KeyRing::sign`].
    pub fn sign(&self, claims: &Claims) -> Result<String> {
        self.key_ring.sign(claims)
    }

    /// Strictly verifies a compact HS256 JWT carrying a `kid` header against the
    /// [`Hs256KeyRing`] and returns the authenticated [`Principal`].
    ///
    /// # Errors
    ///
    /// Returns [`AuthRejection::Unauthorized`] (`401`) if:
    /// - The token format or RFC 4648 §5 `Base64URL` encoding is malformed
    /// - `alg` is missing or anything other than `"HS256"` (e.g. `"none"`, `"RS256"`)
    /// - `kid` is missing, empty, unknown, or revoked
    /// - The constant-time HMAC-SHA256 signature verification fails
    /// - Claims (`sub`, `exp`, `nbf`, `iss`, `aud`) fail validation
    pub fn verify_token(&self, token: &str) -> std::result::Result<Principal, AuthRejection> {
        let (header_b64, payload_b64, sig_b64) = split_jwt_segments(token)?;
        let header = decode_and_validate_hs256_header(header_b64)?;

        let Some(kid) = header.kid.as_deref().filter(|k| !k.trim().is_empty()) else {
            return Err(AuthRejection::Unauthorized(
                "missing or empty JWT 'kid' header".to_owned(),
            ));
        };

        let secret = match self.key_ring.lookup_key(kid) {
            KeyLookup::Found(secret) => secret,
            KeyLookup::Revoked => {
                return Err(AuthRejection::Unauthorized(format!(
                    "JWT key ID '{kid}' has been revoked"
                )));
            }
            KeyLookup::Unknown => {
                return Err(AuthRejection::Unauthorized(format!(
                    "unknown JWT key ID '{kid}'"
                )));
            }
        };

        let signature_bytes = decode_base64url(sig_b64).map_err(|_| {
            AuthRejection::Unauthorized("malformed JWT signature encoding".to_owned())
        })?;
        let signing_input = format!("{header_b64}.{payload_b64}");

        let valid_signature = verify_hmac_sha256(
            secret.expose_secret(),
            signing_input.as_bytes(),
            &signature_bytes,
        )
        .map_err(|_| AuthRejection::Unauthorized("JWT signature verification error".to_owned()))?;
        if !valid_signature {
            return Err(AuthRejection::Unauthorized(
                "invalid JWT signature".to_owned(),
            ));
        }

        let claims = decode_jwt_claims(payload_b64)?;
        validate_jwt_claims(&claims, self.clock.as_ref(), &self.validation)?;
        Ok(Principal::from_claims(claims))
    }

    /// Authenticates an [`HttpRequest`] via `Authorization: Bearer <token>` and
    /// evaluates `policy`.
    ///
    /// # Errors
    ///
    /// Returns [`AuthRejection::Unauthorized`] (`401`) on authentication failure or
    /// [`AuthRejection::Forbidden`] (`403`) on policy denial.
    pub fn authorize_request(
        &self,
        request: &HttpRequest,
        policy: &AuthPolicy,
    ) -> std::result::Result<Principal, AuthRejection> {
        self.authorize_authorization_header(request.header("authorization"), policy)
    }

    /// Authenticates a raw `Authorization` header value and evaluates `policy`.
    ///
    /// # Errors
    ///
    /// Returns [`AuthRejection::Unauthorized`] (`401`) on authentication failure or
    /// [`AuthRejection::Forbidden`] (`403`) on policy denial.
    pub fn authorize_authorization_header(
        &self,
        authorization_header: Option<&str>,
        policy: &AuthPolicy,
    ) -> std::result::Result<Principal, AuthRejection> {
        let header_value = authorization_header.ok_or_else(|| {
            AuthRejection::Unauthorized("missing Authorization header".to_owned())
        })?;
        let token = extract_bearer_token(header_value)?;
        let principal = self.verify_token(token)?;
        policy.evaluate(&principal)?;
        Ok(principal)
    }
}

impl fmt::Debug for KeyRingJwtValidator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyRingJwtValidator")
            .field("key_ring", &self.key_ring)
            .field("validation", &self.validation)
            .finish_non_exhaustive()
    }
}

fn validate_kid_and_secret(kid: &str, secret: &SecretBytes) -> Result<()> {
    if kid.trim().is_empty() {
        return Err(ForgeError::new(
            ERR_AUTH_INVALID_KEY,
            "JWT key ID 'kid' must not be empty",
        ));
    }
    if secret.is_empty() {
        return Err(ForgeError::new(
            ERR_AUTH_INVALID_KEY,
            "HS256 key secret must not be empty",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::ManualAuthClock;
    use forge_http::StatusCode;

    const TEST_NOW: u64 = 1_750_000_000;
    const KEY_V1: &[u8] = b"forge-keyring-signing-secret-v1-32b!";
    const KEY_V2: &[u8] = b"forge-keyring-signing-secret-v2-32b!";
    const KEY_RETIRING: &[u8] = b"forge-keyring-retiring-secret-v0-32!";

    fn forge_raw_token(header_json: &str, payload_json: &str, key: &[u8]) -> Result<String> {
        let header_b64 = encode_base64url(header_json.as_bytes());
        let payload_b64 = encode_base64url(payload_json.as_bytes());
        let signing_input = format!("{header_b64}.{payload_b64}");
        let sig = hmac_sha256(key, signing_input.as_bytes())?;
        Ok(format!("{signing_input}.{}", encode_base64url(&sig)))
    }

    #[test]
    fn zero_downtime_rotation_retiring_keys_and_revocation() -> Result<()> {
        let clock = Arc::new(ManualAuthClock::new(TEST_NOW));
        let ring = Hs256KeyRing::new("key-v1", SecretBytes::new(KEY_V1))?;
        ring.add_verification_key("key-v0", SecretBytes::new(KEY_RETIRING))?;

        let validator = KeyRingJwtValidator::new(ring.clone()).with_clock(Arc::clone(&clock));

        // Debug must redact secrets.
        let dbg = format!("{validator:?}");
        assert!(dbg.contains(REDACTED_PLACEHOLDER));
        assert!(!dbg.contains("forge-keyring-signing-secret"));

        // Sign token with active key-v1.
        let claims = Claims::new("alice", TEST_NOW + 600).with_role("admin");
        let tok_v1 = validator.sign(&claims)?;
        let header_seg = tok_v1.split('.').next().unwrap_or("");
        let header_json: serde_json::Value = serde_json::from_slice(&decode_base64url(header_seg)?)
            .map_err(|err| ForgeError::foundation(1299, "header decode failed").with_source(err))?;
        assert_eq!(header_json["alg"], "HS256");
        assert_eq!(header_json["typ"], "JWT");
        assert_eq!(header_json["kid"], "key-v1");

        // Token signed with retiring verification-only key-v0 verifies cleanly.
        let tok_v0 = forge_raw_token(
            r#"{"alg":"HS256","typ":"JWT","kid":"key-v0"}"#,
            &format!(r#"{{"sub":"bob","exp":{}}}"#, TEST_NOW + 600),
            KEY_RETIRING,
        )?;
        let p0 = match validator.verify_token(&tok_v0) {
            Ok(p) => p,
            Err(err) => return Err(err.into_forge_error()),
        };
        assert_eq!(p0.sub(), "bob");

        // Rotate active key from key-v1 -> key-v2 without recreating validator!
        ring.rotate_active_key("key-v2", SecretBytes::new(KEY_V2))?;
        assert_eq!(ring.active_kid(), "key-v2");
        assert_eq!(ring.valid_key_ids(), vec!["key-v0", "key-v1", "key-v2"]);

        let tok_v2 = validator.sign(&claims)?;

        // Both old key-v1 and new key-v2 tokens pass during the overlap window.
        assert!(validator.verify_token(&tok_v1).is_ok());
        assert!(validator.verify_token(&tok_v2).is_ok());

        // Cannot revoke active key-v2 before rotating away from it.
        assert!(ring.revoke_key("key-v2").is_err());

        // Revoke retiring key-v1 -> key-v1 tokens immediately fail with 401, while key-v2 passes.
        assert!(ring.revoke_key("key-v1")?);
        assert!(ring.is_revoked("key-v1"));
        let revoked_res = validator.verify_token(&tok_v1);
        assert!(matches!(revoked_res, Err(AuthRejection::Unauthorized(_))));
        if let Err(rej) = revoked_res {
            assert_eq!(rej.status_code(), StatusCode::UNAUTHORIZED);
        }
        assert!(validator.verify_token(&tok_v2).is_ok());

        // Revoked kid cannot be re-added or re-promoted.
        assert!(
            ring.add_verification_key("key-v1", SecretBytes::new(KEY_V1))
                .is_err()
        );
        assert!(
            ring.rotate_active_key("key-v1", SecretBytes::new(KEY_V1))
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn rejects_unknown_missing_kid_and_algorithm_confusion_attacks() -> Result<()> {
        let clock = Arc::new(ManualAuthClock::new(TEST_NOW));
        let ring = Hs256KeyRing::new("key-v1", SecretBytes::new(KEY_V1))?;
        let validator = KeyRingJwtValidator::new(ring).with_clock(clock);
        let payload = format!(r#"{{"sub":"mallory","exp":{}}}"#, TEST_NOW + 600);

        let attack_headers = [
            r#"{"alg":"HS256","typ":"JWT"}"#,                    // missing kid
            r#"{"alg":"HS256","typ":"JWT","kid":""}"#,           // empty kid
            r#"{"alg":"HS256","typ":"JWT","kid":"unknown-id"}"#, // unknown kid
            r#"{"alg":"none","typ":"JWT","kid":"key-v1"}"#,      // alg=none
            r#"{"alg":"None","typ":"JWT","kid":"key-v1"}"#,      // alg=None
            r#"{"alg":"RS256","typ":"JWT","kid":"key-v1"}"#,     // RS256 confusion
            r#"{"alg":"HS512","typ":"JWT","kid":"key-v1"}"#,     // HS512 confusion
            r#"{"typ":"JWT","kid":"key-v1"}"#,                   // missing alg
        ];

        for header in attack_headers {
            let tok = forge_raw_token(header, &payload, KEY_V1)?;
            let err = validator.verify_token(&tok);
            assert!(
                matches!(err, Err(AuthRejection::Unauthorized(_))),
                "expected 401 Unauthorized for header {header}, got {err:?}"
            );
        }

        // Cross-key signature mismatch (claims kid=key-v1, signed with KEY_V2) is rejected.
        let wrong_sig = forge_raw_token(
            r#"{"alg":"HS256","typ":"JWT","kid":"key-v1"}"#,
            &payload,
            KEY_V2,
        )?;
        assert!(matches!(
            validator.verify_token(&wrong_sig),
            Err(AuthRejection::Unauthorized(_))
        ));
        Ok(())
    }

    #[test]
    fn keyring_validator_enforces_http_authorize_request_clock_and_validation_config() -> Result<()>
    {
        let clock = Arc::new(ManualAuthClock::new(TEST_NOW));
        let ring = Hs256KeyRing::new("k1", SecretBytes::new(KEY_V1))?;
        let validator = KeyRingJwtValidator::new(ring.clone())
            .with_clock(Arc::clone(&clock))
            .with_validation(
                TokenValidationConfig::new()
                    .with_issuer("https://idp.forge.local")
                    .with_audience("forge-api"),
            );

        let claims = Claims::new("svc-a", TEST_NOW + 120)
            .with_issuer("https://idp.forge.local")
            .with_audience("forge-api")
            .with_not_before(TEST_NOW + 10)
            .with_role("reader");
        let token = validator.sign(&claims)?;

        // Before nbf -> 401
        let req = HttpRequest::get("/api/items")?
            .try_with_header("Authorization", &format!("Bearer {token}"))?;
        assert!(matches!(
            validator.authorize_request(&req, &AuthPolicy::Authenticated),
            Err(AuthRejection::Unauthorized(_))
        ));

        // Within [nbf, exp): Authenticated and RequireRole("reader") succeed; RequireRole("admin") -> 403
        clock.set(TEST_NOW + 10);
        assert!(
            validator
                .authorize_request(&req, &AuthPolicy::RequireRole("reader".to_owned()))
                .is_ok()
        );
        assert!(matches!(
            validator.authorize_request(&req, &AuthPolicy::RequireRole("admin".to_owned())),
            Err(AuthRejection::Forbidden(_))
        ));

        // Rotate and revoke k1 -> HTTP request fails with 401 + WWW-Authenticate: Bearer
        ring.rotate_active_key("k2", SecretBytes::new(KEY_V2))?;
        assert!(ring.revoke_key("k1")?);
        let revoked = validator.authorize_request(&req, &AuthPolicy::Authenticated);
        assert!(matches!(revoked, Err(AuthRejection::Unauthorized(_))));
        if let Err(rej) = revoked {
            let resp = rej.into_http_response();
            assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
            assert_eq!(resp.header("www-authenticate"), Some("Bearer"));
        }

        // New token signed with k2 succeeds until exp, then fails at exp.
        let tok_k2 = validator.sign(&claims)?;
        let req_k2 = HttpRequest::get("/api/items")?
            .try_with_header("Authorization", &format!("Bearer {tok_k2}"))?;
        assert!(
            validator
                .authorize_request(&req_k2, &AuthPolicy::Authenticated)
                .is_ok()
        );
        clock.set(TEST_NOW + 120);
        assert!(matches!(
            validator.authorize_request(&req_k2, &AuthPolicy::Authenticated),
            Err(AuthRejection::Unauthorized(_))
        ));
        Ok(())
    }
}
