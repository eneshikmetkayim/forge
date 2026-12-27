//! Constant-time SHA-256 API key authentication (`ApiKeyRegistry`, `ApiKeyRecord`,
//! and [`AuthPrincipal`]).
//!
//! Plaintext API keys are **never** retained in memory or logs: [`ApiKeyRecord`]
//! stores only the 32-byte SHA-256 digest of each key, and [`ApiKeyRegistry`]
//! verifies incoming `X-Api-Key` headers by comparing digests across the registry
//! in constant time via [`forge_security::ct_eq_bytes`].

use std::sync::{Arc, PoisonError, RwLock};

use forge_foundation::{ForgeError, Result};
use forge_http::HttpRequest;
use forge_security::{SHA256_DIGEST_LEN, SecretString, ct_eq_bytes, sha256};
use serde::{Deserialize, Serialize};

use crate::ERR_AUTH_INVALID_KEY;
use crate::clock::{AuthClock, SystemAuthClock};
use crate::jwt::Principal;
use crate::policy::{AuthPolicy, AuthRejection};

/// Standard HTTP header name inspected for API key credentials (`X-Api-Key`).
pub const API_KEY_HEADER: &str = "x-api-key";

/// Typed authenticated principal carrying roles and fine-grained scopes.
///
/// Returned by [`ApiKeyRegistry::verify_key`] / [`ApiKeyRegistry::authenticate_request`]
/// and convertible from JWT [`Principal`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthPrincipal {
    sub: String,
    key_id: Option<String>,
    roles: Vec<String>,
    scopes: Vec<String>,
    expires_at: Option<u64>,
}

impl AuthPrincipal {
    /// Creates a new [`AuthPrincipal`] with subject `sub`.
    pub fn new(sub: impl Into<String>) -> Self {
        Self {
            sub: sub.into(),
            key_id: None,
            roles: Vec::new(),
            scopes: Vec::new(),
            expires_at: None,
        }
    }

    /// Returns the authenticated subject identifier (`sub`).
    pub fn sub(&self) -> &str {
        &self.sub
    }

    /// Returns the non-secret API key identifier (`key_id`), if authenticated via API key.
    pub fn key_id(&self) -> Option<&str> {
        self.key_id.as_deref()
    }

    /// Returns the roles granted to this principal.
    pub fn roles(&self) -> &[String] {
        &self.roles
    }

    /// Returns the fine-grained scopes granted to this principal.
    pub fn scopes(&self) -> &[String] {
        &self.scopes
    }

    /// Returns the credential expiration timestamp in Unix epoch seconds, if bounded.
    pub const fn expires_at(&self) -> Option<u64> {
        self.expires_at
    }

    /// Returns `true` if this principal holds `role` (exact match).
    pub fn has_role(&self, role: &str) -> bool {
        self.roles.iter().any(|candidate| candidate == role)
    }

    /// Returns `true` if this principal holds at least one role in `roles`.
    pub fn has_any_role(&self, roles: &[String]) -> bool {
        roles.iter().any(|required| self.has_role(required))
    }

    /// Returns `true` if this principal holds every role in `roles`.
    pub fn has_all_roles(&self, roles: &[String]) -> bool {
        roles.iter().all(|required| self.has_role(required))
    }

    /// Returns `true` if this principal holds `scope` (exact match).
    pub fn has_scope(&self, scope: &str) -> bool {
        self.scopes.iter().any(|candidate| candidate == scope)
    }

    /// Returns `true` if this principal holds every scope in `scopes`.
    pub fn has_all_scopes(&self, scopes: &[String]) -> bool {
        scopes.iter().all(|required| self.has_scope(required))
    }
}

impl From<Principal> for AuthPrincipal {
    fn from(principal: Principal) -> Self {
        Self {
            sub: principal.sub().to_owned(),
            key_id: None,
            roles: principal.roles().to_vec(),
            scopes: Vec::new(),
            expires_at: Some(principal.exp()),
        }
    }
}

/// Stored metadata and SHA-256 digest for a registered API key.
///
/// Never stores plaintext API keys—only the 32-byte SHA-256 hash (`key_hash`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiKeyRecord {
    key_id: String,
    subject: String,
    key_hash: [u8; SHA256_DIGEST_LEN],
    roles: Vec<String>,
    scopes: Vec<String>,
    expires_at: Option<u64>,
    revoked: bool,
}

impl ApiKeyRecord {
    /// Creates an [`ApiKeyRecord`] by hashing `plaintext_key` with SHA-256 immediately.
    ///
    /// The plaintext secret is never stored inside the returned record.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_AUTH_INVALID_KEY`] if `key_id`, `subject`, or `plaintext_key` is
    /// empty or if `plaintext_key` contains whitespace.
    pub fn from_plaintext_key(
        key_id: impl Into<String>,
        subject: impl Into<String>,
        plaintext_key: &SecretString,
    ) -> Result<Self> {
        let raw = plaintext_key.expose_secret();
        if raw.is_empty() || raw.chars().any(char::is_whitespace) {
            return Err(ForgeError::new(
                ERR_AUTH_INVALID_KEY,
                "API key must not be empty or contain whitespace",
            ));
        }
        let key_hash = sha256(raw.as_bytes());
        Self::from_sha256_hash(key_id, subject, key_hash)
    }

    /// Creates an [`ApiKeyRecord`] directly from a pre-computed 32-byte SHA-256 digest.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_AUTH_INVALID_KEY`] if `key_id` or `subject` is empty/whitespace.
    pub fn from_sha256_hash(
        key_id: impl Into<String>,
        subject: impl Into<String>,
        key_hash: [u8; SHA256_DIGEST_LEN],
    ) -> Result<Self> {
        let key_id = key_id.into();
        let subject = subject.into();
        if key_id.trim().is_empty() {
            return Err(ForgeError::new(
                ERR_AUTH_INVALID_KEY,
                "API key ID must not be empty",
            ));
        }
        if subject.trim().is_empty() {
            return Err(ForgeError::new(
                ERR_AUTH_INVALID_KEY,
                "API key subject must not be empty",
            ));
        }

        Ok(Self {
            key_id,
            subject,
            key_hash,
            roles: Vec::new(),
            scopes: Vec::new(),
            expires_at: None,
            revoked: false,
        })
    }

    /// Appends a single RBAC role to this API key record.
    #[must_use]
    pub fn with_role(mut self, role: impl Into<String>) -> Self {
        self.roles.push(role.into());
        self
    }

    /// Replaces the RBAC roles granted by this API key record.
    #[must_use]
    pub fn with_roles<I, S>(mut self, roles: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.roles = roles.into_iter().map(Into::into).collect();
        self
    }

    /// Appends a single authorization scope to this API key record.
    #[must_use]
    pub fn with_scope(mut self, scope: impl Into<String>) -> Self {
        self.scopes.push(scope.into());
        self
    }

    /// Replaces the authorization scopes granted by this API key record.
    #[must_use]
    pub fn with_scopes<I, S>(mut self, scopes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.scopes = scopes.into_iter().map(Into::into).collect();
        self
    }

    /// Sets an expiration timestamp in Unix epoch seconds (`now >= expires_at` rejected).
    #[must_use]
    pub const fn with_expires_at(mut self, expires_at: u64) -> Self {
        self.expires_at = Some(expires_at);
        self
    }

    /// Returns the non-secret API key identifier.
    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    /// Returns the subject associated with this API key.
    pub fn subject(&self) -> &str {
        &self.subject
    }

    /// Returns the stored 32-byte SHA-256 digest of the API key.
    pub const fn key_hash(&self) -> &[u8; SHA256_DIGEST_LEN] {
        &self.key_hash
    }

    /// Returns the roles associated with this API key.
    pub fn roles(&self) -> &[String] {
        &self.roles
    }

    /// Returns the scopes associated with this API key.
    pub fn scopes(&self) -> &[String] {
        &self.scopes
    }

    /// Returns the optional expiration timestamp in Unix epoch seconds.
    pub const fn expires_at(&self) -> Option<u64> {
        self.expires_at
    }

    /// Returns `true` if this record has been revoked.
    pub const fn is_revoked(&self) -> bool {
        self.revoked
    }

    fn to_auth_principal(&self) -> AuthPrincipal {
        AuthPrincipal {
            sub: self.subject.clone(),
            key_id: Some(self.key_id.clone()),
            roles: self.roles.clone(),
            scopes: self.scopes.clone(),
            expires_at: self.expires_at,
        }
    }
}

/// Thread-safe, constant-time API key registry verifying `X-Api-Key` headers
/// against stored SHA-256 digests without retaining plaintext keys.
#[derive(Clone)]
pub struct ApiKeyRegistry {
    records: Arc<RwLock<Vec<ApiKeyRecord>>>,
    clock: Arc<dyn AuthClock>,
}

impl Default for ApiKeyRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl ApiKeyRegistry {
    /// Creates an empty [`ApiKeyRegistry`] backed by [`SystemAuthClock`].
    pub fn new() -> Self {
        Self {
            records: Arc::new(RwLock::new(Vec::new())),
            clock: Arc::new(SystemAuthClock),
        }
    }

    /// Replaces the [`AuthClock`] used for expiration checks.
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

    /// Registers a hashed [`ApiKeyRecord`] in this registry.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_AUTH_INVALID_KEY`] if another record with the same `key_id` or
    /// `key_hash` is already registered.
    pub fn register(&self, record: ApiKeyRecord) -> Result<()> {
        let mut guard = self.write_records();
        if guard.iter().any(|existing| {
            existing.key_id == record.key_id || ct_eq_bytes(&existing.key_hash, &record.key_hash)
        }) {
            return Err(ForgeError::new(
                ERR_AUTH_INVALID_KEY,
                format!("duplicate API key ID or key digest for '{}'", record.key_id),
            ));
        }
        guard.push(record);
        Ok(())
    }

    /// Revokes the registered API key identified by `key_id`.
    ///
    /// Returns `true` if a matching record was found and marked revoked.
    pub fn revoke(&self, key_id: &str) -> bool {
        let mut guard = self.write_records();
        if let Some(record) = guard.iter_mut().find(|r| r.key_id == key_id) {
            record.revoked = true;
            true
        } else {
            false
        }
    }

    /// Returns the total number of registered API key records.
    pub fn len(&self) -> usize {
        self.read_records().len()
    }

    /// Returns `true` if no API keys are registered.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Verifies a raw presented API key using constant-time SHA-256 digest comparison
    /// across all registered records (without early-exit short-circuiting).
    ///
    /// # Errors
    ///
    /// Returns [`AuthRejection::Unauthorized`] (`401`) if the key is empty, contains
    /// whitespace, matches no registered SHA-256 digest, is revoked, or has expired
    /// (`now >= expires_at`).
    pub fn verify_key(
        &self,
        presented_key: &str,
    ) -> std::result::Result<AuthPrincipal, AuthRejection> {
        if presented_key.is_empty() || presented_key.chars().any(char::is_whitespace) {
            return Err(AuthRejection::Unauthorized(
                "invalid API key format".to_owned(),
            ));
        }

        let candidate_hash = sha256(presented_key.as_bytes());
        let now = self.clock.now_unix_secs();

        let guard = self.read_records();
        // Compare against every stored digest without breaking early to avoid
        // leaking key position or digest prefix timing.
        let mut matched_index: Option<usize> = None;
        for (idx, record) in guard.iter().enumerate() {
            if ct_eq_bytes(&candidate_hash, &record.key_hash) {
                matched_index = Some(idx);
            }
        }

        let Some(record) = matched_index.and_then(|idx| guard.get(idx)) else {
            return Err(AuthRejection::Unauthorized("invalid API key".to_owned()));
        };

        if record.revoked {
            return Err(AuthRejection::Unauthorized(
                "API key has been revoked".to_owned(),
            ));
        }

        if let Some(expires_at) = record.expires_at
            && now >= expires_at
        {
            return Err(AuthRejection::Unauthorized(
                "API key has expired".to_owned(),
            ));
        }

        Ok(record.to_auth_principal())
    }

    /// Authenticates an incoming [`HttpRequest`] using its `X-Api-Key` header.
    ///
    /// # Errors
    ///
    /// Returns [`AuthRejection::Unauthorized`] (`401`) if `X-Api-Key` is missing,
    /// invalid, revoked, or expired.
    pub fn authenticate_request(
        &self,
        request: &HttpRequest,
    ) -> std::result::Result<AuthPrincipal, AuthRejection> {
        let Some(raw_key) = request.header(API_KEY_HEADER) else {
            return Err(AuthRejection::Unauthorized(
                "missing X-Api-Key header".to_owned(),
            ));
        };
        self.verify_key(raw_key)
    }

    /// Authenticates an [`HttpRequest`] via `X-Api-Key` and enforces `policy`.
    ///
    /// # Errors
    ///
    /// Returns [`AuthRejection::Unauthorized`] (`401`) on API key failure or
    /// [`AuthRejection::Forbidden`] (`403`) if the principal lacks required roles.
    pub fn authorize_request(
        &self,
        request: &HttpRequest,
        policy: &AuthPolicy,
    ) -> std::result::Result<AuthPrincipal, AuthRejection> {
        let principal = self.authenticate_request(request)?;
        policy.evaluate_auth_principal(&principal)?;
        Ok(principal)
    }

    fn read_records(&self) -> std::sync::RwLockReadGuard<'_, Vec<ApiKeyRecord>> {
        self.records.read().unwrap_or_else(PoisonError::into_inner)
    }

    fn write_records(&self) -> std::sync::RwLockWriteGuard<'_, Vec<ApiKeyRecord>> {
        self.records.write().unwrap_or_else(PoisonError::into_inner)
    }
}

impl core::fmt::Debug for ApiKeyRegistry {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ApiKeyRegistry")
            .field("record_count", &self.len())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::ManualAuthClock;
    use forge_http::StatusCode;

    const TEST_NOW: u64 = 1_750_000_000;

    #[test]
    fn api_key_record_never_stores_plaintext_and_verifies_via_x_api_key_header() -> Result<()> {
        let clock = Arc::new(ManualAuthClock::new(TEST_NOW));
        let registry = ApiKeyRegistry::new().with_clock(Arc::clone(&clock));

        let raw_secret = SecretString::new("fg_live_9f8e7d6c5b4a3210fedcba");
        let record =
            ApiKeyRecord::from_plaintext_key("svc-orders-01", "orders-service", &raw_secret)?
                .with_roles(["service", "writer"])
                .with_scopes(["orders:read", "orders:write"])
                .with_expires_at(TEST_NOW + 300);

        // Ensure neither Debug nor JSON serialization contains the plaintext key!
        let dbg = format!("{record:?}");
        let json = serde_json::to_string(&record)
            .map_err(|err| ForgeError::foundation(1298, "serialize failed").with_source(err))?;
        assert!(!dbg.contains(raw_secret.expose_secret()));
        assert!(!json.contains(raw_secret.expose_secret()));
        assert_eq!(
            record.key_hash(),
            &sha256(raw_secret.expose_secret().as_bytes())
        );

        registry.register(record)?;
        assert_eq!(registry.len(), 1);

        // Duplicate registration is rejected.
        let dup = ApiKeyRecord::from_plaintext_key("svc-orders-02", "other", &raw_secret)?;
        assert!(registry.register(dup).is_err());

        // Valid X-Api-Key header authenticates and yields typed AuthPrincipal.
        let req = HttpRequest::get("/api/orders")?
            .try_with_header("X-Api-Key", raw_secret.expose_secret())?;
        let principal = match registry.authenticate_request(&req) {
            Ok(p) => p,
            Err(err) => return Err(err.into_forge_error()),
        };
        assert_eq!(principal.sub(), "orders-service");
        assert_eq!(principal.key_id(), Some("svc-orders-01"));
        assert!(principal.has_role("writer"));
        assert!(principal.has_scope("orders:write"));
        assert!(principal.has_all_scopes(&["orders:read".to_owned(), "orders:write".to_owned()]));
        assert!(!principal.has_scope("admin:all"));

        // RBAC enforcement via AuthPolicy returns 200 on allowed role and 403 on missing role.
        assert!(
            registry
                .authorize_request(&req, &AuthPolicy::RequireRole("writer".to_owned()))
                .is_ok()
        );
        let forbidden =
            registry.authorize_request(&req, &AuthPolicy::RequireRole("admin".to_owned()));
        assert!(matches!(forbidden, Err(AuthRejection::Forbidden(_))));
        Ok(())
    }

    #[test]
    fn rejects_missing_invalid_expired_and_revoked_api_keys_with_401() -> Result<()> {
        let clock = Arc::new(ManualAuthClock::new(TEST_NOW));
        let registry = ApiKeyRegistry::new().with_clock(Arc::clone(&clock));

        let key_expiring = SecretString::new("fg_live_expiring_key_11111111");
        let key_revokable = SecretString::new("fg_live_revokable_key_22222222");

        registry.register(
            ApiKeyRecord::from_plaintext_key("k-exp", "svc-exp", &key_expiring)?
                .with_expires_at(TEST_NOW + 60),
        )?;
        registry.register(ApiKeyRecord::from_plaintext_key(
            "k-rev",
            "svc-rev",
            &key_revokable,
        )?)?;

        // Missing header -> 401
        let no_hdr = HttpRequest::get("/api/data")?;
        let missing_err = registry.authenticate_request(&no_hdr);
        assert!(matches!(missing_err, Err(AuthRejection::Unauthorized(_))));
        if let Err(rej) = missing_err {
            assert_eq!(rej.status_code(), StatusCode::UNAUTHORIZED);
        }

        // Wrong key -> 401
        let bad_req = HttpRequest::get("/api/data")?
            .try_with_header("X-Api-Key", "fg_live_wrong_key_00000000")?;
        assert!(matches!(
            registry.authenticate_request(&bad_req),
            Err(AuthRejection::Unauthorized(_))
        ));

        // Valid before expiration, rejected at exact expiration (now >= expires_at).
        let exp_req = HttpRequest::get("/api/data")?
            .try_with_header("X-Api-Key", key_expiring.expose_secret())?;
        clock.set(TEST_NOW + 59);
        assert!(registry.authenticate_request(&exp_req).is_ok());

        clock.set(TEST_NOW + 60);
        let expired_err = registry.authenticate_request(&exp_req);
        assert!(matches!(expired_err, Err(AuthRejection::Unauthorized(_))));
        if let Err(rej) = expired_err {
            assert_eq!(rej.status_code(), StatusCode::UNAUTHORIZED);
        }

        // Revoked key -> 401
        let rev_req = HttpRequest::get("/api/data")?
            .try_with_header("X-Api-Key", key_revokable.expose_secret())?;
        assert!(registry.authenticate_request(&rev_req).is_ok());
        assert!(registry.revoke("k-rev"));
        let revoked_err = registry.authenticate_request(&rev_req);
        assert!(matches!(revoked_err, Err(AuthRejection::Unauthorized(_))));
        if let Err(rej) = revoked_err {
            assert_eq!(rej.status_code(), StatusCode::UNAUTHORIZED);
        }
        Ok(())
    }
}
