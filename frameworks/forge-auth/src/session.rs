//! OAuth-style refresh-token family rotation with automatic replay-breach detection
//! and family-wide revocation.
//!
//! [`RefreshTokenStore`] issues opaque 256-bit refresh tokens generated directly
//! from the operating-system CSPRNG via [`forge_foundation::OsEntropySource`]
//! (encoded as unpadded RFC 4648 §5 `Base64URL` with the `fgrt_` prefix, failing
//! closed on any OS entropy error) while storing **only** their 32-byte SHA-256
//! digests in memory—never plaintext tokens. Presenting an already-rotated token
//! immediately triggers replay-breach detection: the entire token family
//! (including its currently active descendant token) is revoked, a
//! [`ReuseBreachEvent`] is recorded, and [`ERR_AUTH_TOKEN_REUSE_DETECTED`] is
//! returned.

use core::fmt;
use std::collections::BTreeMap;
use std::sync::{Arc, PoisonError, RwLock};

use forge_foundation::{EntropySource, ForgeError, OsEntropySource, Result};
use forge_security::{SHA256_DIGEST_LEN, SecretString, Zeroizing, ct_eq_bytes, sha256};
use serde::{Deserialize, Serialize};

use crate::base64url::encode_base64url;
use crate::clock::{AuthClock, SystemAuthClock};
use crate::{
    ERR_AUTH_INVALID_SESSION_CONFIG, ERR_AUTH_REFRESH_TOKEN_INVALID, ERR_AUTH_SCOPE_ESCALATION,
    ERR_AUTH_TOKEN_REUSE_DETECTED,
};

/// Number of raw OS CSPRNG bytes (256 bits) encoded into each opaque refresh token.
const OPAQUE_TOKEN_ENTROPY_BYTES: usize = 32;

/// Session lifetime and concurrency bounds enforced by [`RefreshTokenStore`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionConfig {
    /// Maximum idle time-to-live in seconds for each individual refresh token.
    pub idle_ttl_secs: u64,
    /// Hard upper bound in seconds for an entire refresh-token family from issuance.
    pub absolute_ttl_secs: u64,
    /// Maximum number of concurrent active token families permitted per subject.
    pub max_sessions_per_subject: usize,
}

impl Default for SessionConfig {
    fn default() -> Self {
        Self {
            idle_ttl_secs: 3_600,
            absolute_ttl_secs: 604_800,
            max_sessions_per_subject: 5,
        }
    }
}

impl SessionConfig {
    /// Validates that TTLs and concurrency limits are non-zero and consistent.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_AUTH_INVALID_SESSION_CONFIG`] if `idle_ttl_secs == 0`,
    /// `absolute_ttl_secs < idle_ttl_secs`, or `max_sessions_per_subject == 0`.
    pub fn validate(&self) -> Result<()> {
        if self.idle_ttl_secs == 0 {
            return Err(ForgeError::new(
                ERR_AUTH_INVALID_SESSION_CONFIG,
                "idle_ttl_secs must be at least 1",
            ));
        }
        if self.absolute_ttl_secs < self.idle_ttl_secs {
            return Err(ForgeError::new(
                ERR_AUTH_INVALID_SESSION_CONFIG,
                "absolute_ttl_secs must be greater than or equal to idle_ttl_secs",
            ));
        }
        if self.max_sessions_per_subject == 0 {
            return Err(ForgeError::new(
                ERR_AUTH_INVALID_SESSION_CONFIG,
                "max_sessions_per_subject must be at least 1",
            ));
        }
        Ok(())
    }
}

/// Security audit event emitted when an already-rotated refresh token is replayed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReuseBreachEvent {
    /// Identifier of the compromised refresh-token family that was revoked.
    pub family_id: String,
    /// Subject owning the compromised token family.
    pub subject: String,
    /// Unix epoch timestamp (in seconds) when the replay was detected.
    pub detected_at_secs: u64,
}

/// Newly issued refresh token starting a new session family.
///
/// The raw opaque token is wrapped in a zeroizing, redacted [`SecretString`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssuedRefreshToken {
    token: SecretString,
    family_id: String,
    subject: String,
    scopes: Vec<String>,
    generation: u64,
    issued_at_secs: u64,
    expires_at_secs: u64,
    absolute_expires_at_secs: u64,
}

impl IssuedRefreshToken {
    /// Returns the redacted, zeroizing opaque refresh token secret.
    pub const fn token(&self) -> &SecretString {
        &self.token
    }

    /// Exposes the raw opaque refresh token string for delivery to the client.
    pub fn expose_token(&self) -> &str {
        self.token.expose_secret()
    }

    /// Returns the unique refresh-token family identifier.
    pub fn family_id(&self) -> &str {
        &self.family_id
    }

    /// Returns the subject associated with this token family.
    pub fn subject(&self) -> &str {
        &self.subject
    }

    /// Returns the scopes granted to this token.
    pub fn scopes(&self) -> &[String] {
        &self.scopes
    }

    /// Returns the token generation counter within the family (starts at `0`).
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// Returns the Unix timestamp when this token was issued.
    pub const fn issued_at_secs(&self) -> u64 {
        self.issued_at_secs
    }

    /// Returns the idle expiration Unix timestamp for this token.
    pub const fn expires_at_secs(&self) -> u64 {
        self.expires_at_secs
    }

    /// Returns the absolute family expiration Unix timestamp.
    pub const fn absolute_expires_at_secs(&self) -> u64 {
        self.absolute_expires_at_secs
    }
}

/// Fresh descendant refresh token returned by [`RefreshTokenStore::rotate`].
///
/// The raw opaque token is wrapped in a zeroizing, redacted [`SecretString`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RotatedRefreshToken {
    token: SecretString,
    family_id: String,
    subject: String,
    scopes: Vec<String>,
    generation: u64,
    issued_at_secs: u64,
    expires_at_secs: u64,
    absolute_expires_at_secs: u64,
}

impl RotatedRefreshToken {
    /// Returns the redacted, zeroizing opaque refresh token secret.
    pub const fn token(&self) -> &SecretString {
        &self.token
    }

    /// Exposes the raw opaque refresh token string for delivery to the client.
    pub fn expose_token(&self) -> &str {
        self.token.expose_secret()
    }

    /// Returns the refresh-token family identifier preserved across rotation.
    pub fn family_id(&self) -> &str {
        &self.family_id
    }

    /// Returns the subject associated with this token family.
    pub fn subject(&self) -> &str {
        &self.subject
    }

    /// Returns the effective scopes granted to this rotated token.
    pub fn scopes(&self) -> &[String] {
        &self.scopes
    }

    /// Returns the incremented token generation counter within the family.
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// Returns the Unix timestamp when this token was issued.
    pub const fn issued_at_secs(&self) -> u64 {
        self.issued_at_secs
    }

    /// Returns the idle expiration Unix timestamp for this rotated token.
    pub const fn expires_at_secs(&self) -> u64 {
        self.expires_at_secs
    }

    /// Returns the absolute family expiration Unix timestamp.
    pub const fn absolute_expires_at_secs(&self) -> u64 {
        self.absolute_expires_at_secs
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TokenStatus {
    Active,
    Rotated,
    Revoked,
}

#[derive(Clone)]
struct TokenFamily {
    family_id: String,
    subject: String,
    created_at_secs: u64,
    absolute_expires_at_secs: u64,
    current_generation: u64,
    revoked: bool,
    breached: bool,
}

#[derive(Clone)]
struct TokenRecord {
    token_hash: [u8; SHA256_DIGEST_LEN],
    family_id: String,
    scopes: Vec<String>,
    expires_at_secs: u64,
    status: TokenStatus,
}

#[derive(Default)]
struct StoreState {
    next_family_seq: u64,
    families: BTreeMap<String, TokenFamily>,
    tokens: Vec<TokenRecord>,
    breach_events: Vec<ReuseBreachEvent>,
}

/// Thread-safe refresh-token family store enforcing single-use rotation,
/// scope downscoping, session caps, TTL expiry, and automatic replay-breach
/// family revocation.
#[derive(Clone)]
pub struct RefreshTokenStore {
    config: SessionConfig,
    clock: Arc<dyn AuthClock>,
    entropy: Arc<dyn EntropySource>,
    state: Arc<RwLock<StoreState>>,
}

impl RefreshTokenStore {
    /// Creates a new [`RefreshTokenStore`] with validated `config`,
    /// [`SystemAuthClock`], and [`OsEntropySource`].
    ///
    /// # Errors
    ///
    /// Returns [`ERR_AUTH_INVALID_SESSION_CONFIG`] if `config` is invalid.
    pub fn new(config: SessionConfig) -> Result<Self> {
        config.validate()?;
        Ok(Self {
            config,
            clock: Arc::new(SystemAuthClock),
            entropy: Arc::new(OsEntropySource),
            state: Arc::new(RwLock::new(StoreState::default())),
        })
    }

    /// Replaces the [`AuthClock`] used by [`Self::issue_family_now`] and [`Self::rotate_now`].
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

    /// Replaces the [`EntropySource`] used to generate opaque refresh tokens.
    ///
    /// Production callers should retain the default [`OsEntropySource`]; this
    /// builder enables deterministic failure-injection testing of fail-closed
    /// entropy handling.
    #[must_use]
    pub fn with_entropy_source<E: EntropySource + 'static>(mut self, entropy: Arc<E>) -> Self {
        self.entropy = entropy;
        self
    }

    /// Replaces the [`EntropySource`] with an already type-erased trait object.
    #[must_use]
    pub fn with_dyn_entropy_source(mut self, entropy: Arc<dyn EntropySource>) -> Self {
        self.entropy = entropy;
        self
    }

    /// Returns the active [`SessionConfig`].
    pub const fn config(&self) -> SessionConfig {
        self.config
    }

    /// Issues a brand-new refresh-token family for `subject` with `scopes` at
    /// `now_secs`, storing only the SHA-256 digest of the opaque token in memory.
    ///
    /// If `subject` already has `max_sessions_per_subject` active non-expired
    /// families, the oldest active family for `subject` is automatically revoked
    /// to enforce the concurrency cap.
    ///
    /// # Errors
    ///
    /// - Returns [`ERR_AUTH_REFRESH_TOKEN_INVALID`] if `subject` is empty/whitespace.
    /// - Fails closed with [`forge_foundation::ERR_OS_ENTROPY_FAILED`] if the
    ///   configured [`EntropySource`] fails, leaving existing session families
    ///   unmodified.
    pub fn issue_family<I, S>(
        &self,
        subject: &str,
        scopes: I,
        now_secs: u64,
    ) -> Result<IssuedRefreshToken>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        if subject.trim().is_empty() {
            return Err(ForgeError::new(
                ERR_AUTH_REFRESH_TOKEN_INVALID,
                "refresh token subject must not be empty",
            ));
        }

        // Obtain OS CSPRNG token material before mutating or evicting any state.
        let raw_token = generate_opaque_token(self.entropy.as_ref())?;
        let token_hash = sha256(raw_token.expose_secret().as_bytes());
        let canonical_scopes = deduplicate_scopes(scopes);

        let mut state = self.write_state();

        // Enforce max_sessions_per_subject by revoking oldest active families if needed.
        let mut active_families: Vec<(u64, String)> = state
            .families
            .values()
            .filter(|fam| {
                fam.subject == subject
                    && !fam.revoked
                    && now_secs < fam.absolute_expires_at_secs
                    && has_active_non_expired_token(&state.tokens, &fam.family_id, now_secs)
            })
            .map(|fam| (fam.created_at_secs, fam.family_id.clone()))
            .collect();
        active_families.sort();

        while active_families.len() >= self.config.max_sessions_per_subject {
            let (_, oldest_id) = active_families.remove(0);
            revoke_family_locked(&mut state, &oldest_id);
        }

        state.next_family_seq = state.next_family_seq.saturating_add(1);
        let family_id = format!("fam_{:016x}", state.next_family_seq);
        let absolute_expires_at_secs = now_secs.saturating_add(self.config.absolute_ttl_secs);
        let expires_at_secs = now_secs
            .saturating_add(self.config.idle_ttl_secs)
            .min(absolute_expires_at_secs);

        state.families.insert(
            family_id.clone(),
            TokenFamily {
                family_id: family_id.clone(),
                subject: subject.to_owned(),
                created_at_secs: now_secs,
                absolute_expires_at_secs,
                current_generation: 0,
                revoked: false,
                breached: false,
            },
        );

        state.tokens.push(TokenRecord {
            token_hash,
            family_id: family_id.clone(),
            scopes: canonical_scopes.clone(),
            expires_at_secs,
            status: TokenStatus::Active,
        });

        Ok(IssuedRefreshToken {
            token: raw_token,
            family_id,
            subject: subject.to_owned(),
            scopes: canonical_scopes,
            generation: 0,
            issued_at_secs: now_secs,
            expires_at_secs,
            absolute_expires_at_secs,
        })
    }

    /// Issues a new refresh-token family using the configured [`AuthClock`].
    ///
    /// # Errors
    ///
    /// Returns [`ERR_AUTH_REFRESH_TOKEN_INVALID`] if `subject` is empty/whitespace,
    /// or propagates [`forge_foundation::ERR_OS_ENTROPY_FAILED`] fail-closed.
    pub fn issue_family_now<I, S>(&self, subject: &str, scopes: I) -> Result<IssuedRefreshToken>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.issue_family(subject, scopes, self.clock.now_unix_secs())
    }

    /// Rotates an active refresh token at `now_secs`, issuing a fresh descendant
    /// token in the same family and marking the presented token as `Rotated`.
    ///
    /// - When `requested_scopes` is `Some`, every requested scope must be a
    ///   subset of the parent token's scopes (privilege escalation is rejected
    ///   with [`ERR_AUTH_SCOPE_ESCALATION`]).
    /// - If an already-`Rotated` token is presented again, **replay-breach
    ///   detection** immediately revokes the entire token family (including its
    ///   currently active descendant), records a [`ReuseBreachEvent`], and
    ///   returns [`ERR_AUTH_TOKEN_REUSE_DETECTED`].
    ///
    /// # Errors
    ///
    /// Returns:
    /// - [`ERR_AUTH_TOKEN_REUSE_DETECTED`] on replay of an already-rotated token.
    /// - [`ERR_AUTH_SCOPE_ESCALATION`] if `requested_scopes` asks for scopes
    ///   not present on the presented token.
    /// - [`ERR_AUTH_REFRESH_TOKEN_INVALID`] if the token is unknown, revoked,
    ///   or expired.
    /// - [`forge_foundation::ERR_OS_ENTROPY_FAILED`] if the configured
    ///   [`EntropySource`] fails, leaving the existing active token family
    ///   unmodified and uncorrupted.
    pub fn rotate(
        &self,
        token: &str,
        requested_scopes: Option<&[String]>,
        now_secs: u64,
    ) -> Result<RotatedRefreshToken> {
        if token.is_empty() {
            return Err(ForgeError::new(
                ERR_AUTH_REFRESH_TOKEN_INVALID,
                "refresh token must not be empty",
            ));
        }

        let candidate_hash = sha256(token.as_bytes());
        let mut state = self.write_state();

        // Constant-time scan across all stored digests without short-circuiting.
        let mut matched_idx: Option<usize> = None;
        for (idx, record) in state.tokens.iter().enumerate() {
            if ct_eq_bytes(&candidate_hash, &record.token_hash) {
                matched_idx = Some(idx);
            }
        }

        let Some(idx) = matched_idx else {
            return Err(ForgeError::new(
                ERR_AUTH_REFRESH_TOKEN_INVALID,
                "unknown refresh token",
            ));
        };

        let record_status = state.tokens[idx].status;
        let family_id = state.tokens[idx].family_id.clone();
        let record_expires_at = state.tokens[idx].expires_at_secs;
        let record_scopes = state.tokens[idx].scopes.clone();

        let Some(family_snapshot) = state.families.get(&family_id).cloned() else {
            return Err(ForgeError::new(
                ERR_AUTH_REFRESH_TOKEN_INVALID,
                "refresh token family not found",
            ));
        };

        // Replay-breach detection: presenting any already-Rotated token revokes
        // the entire family and records a ReuseBreachEvent.
        if record_status == TokenStatus::Rotated {
            return Err(record_replay_breach(
                &mut state,
                &family_id,
                &family_snapshot.subject,
                now_secs,
            ));
        }

        if record_status == TokenStatus::Revoked || family_snapshot.revoked {
            return Err(ForgeError::new(
                ERR_AUTH_REFRESH_TOKEN_INVALID,
                "refresh token family has been revoked",
            )
            .with_context(family_id));
        }

        if now_secs >= record_expires_at || now_secs >= family_snapshot.absolute_expires_at_secs {
            state.tokens[idx].status = TokenStatus::Revoked;
            return Err(ForgeError::new(
                ERR_AUTH_REFRESH_TOKEN_INVALID,
                "refresh token has expired",
            )
            .with_context(family_id));
        }

        // Enforce downscoping only — never allow privilege escalation.
        let effective_scopes =
            resolve_downscoped_scopes(&record_scopes, requested_scopes, &family_id)?;

        // Obtain fresh OS CSPRNG token material BEFORE mutating parent/family
        // state so entropy failure leaves the existing active token uncorrupted.
        let raw_token = generate_opaque_token(self.entropy.as_ref())?;
        let new_hash = sha256(raw_token.expose_secret().as_bytes());

        // Mark parent token Rotated and issue fresh descendant in the same family.
        state.tokens[idx].status = TokenStatus::Rotated;

        let next_generation = family_snapshot.current_generation.saturating_add(1);
        if let Some(fam) = state.families.get_mut(&family_id) {
            fam.current_generation = next_generation;
        }

        let new_expires_at = now_secs
            .saturating_add(self.config.idle_ttl_secs)
            .min(family_snapshot.absolute_expires_at_secs);

        state.tokens.push(TokenRecord {
            token_hash: new_hash,
            family_id: family_id.clone(),
            scopes: effective_scopes.clone(),
            expires_at_secs: new_expires_at,
            status: TokenStatus::Active,
        });

        Ok(RotatedRefreshToken {
            token: raw_token,
            family_id,
            subject: family_snapshot.subject,
            scopes: effective_scopes,
            generation: next_generation,
            issued_at_secs: now_secs,
            expires_at_secs: new_expires_at,
            absolute_expires_at_secs: family_snapshot.absolute_expires_at_secs,
        })
    }

    /// Rotates a refresh token using the configured [`AuthClock`].
    ///
    /// # Errors
    ///
    /// Returns the same error variants as [`Self::rotate`].
    pub fn rotate_now(
        &self,
        token: &str,
        requested_scopes: Option<&[String]>,
    ) -> Result<RotatedRefreshToken> {
        self.rotate(token, requested_scopes, self.clock.now_unix_secs())
    }

    /// Immediately revokes an entire refresh-token family by `family_id`.
    ///
    /// Returns `true` if the family existed and was active prior to revocation.
    pub fn revoke_family(&self, family_id: &str) -> bool {
        let mut state = self.write_state();
        revoke_family_locked(&mut state, family_id)
    }

    /// Immediately revokes every active refresh-token family owned by `subject`.
    ///
    /// Returns the number of families that transitioned from active to revoked.
    pub fn revoke_all_for_subject(&self, subject: &str) -> usize {
        let mut state = self.write_state();
        let target_ids: Vec<String> = state
            .families
            .values()
            .filter(|fam| fam.subject == subject && !fam.revoked)
            .map(|fam| fam.family_id.clone())
            .collect();
        let mut count = 0;
        for id in target_ids {
            if revoke_family_locked(&mut state, &id) {
                count += 1;
            }
        }
        count
    }

    /// Returns all recorded [`ReuseBreachEvent`]s in detection order.
    pub fn breach_events(&self) -> Vec<ReuseBreachEvent> {
        self.read_state().breach_events.clone()
    }

    /// Returns the number of currently active, non-expired token families for `subject`.
    pub fn active_family_count(&self, subject: &str, now_secs: u64) -> usize {
        let state = self.read_state();
        state
            .families
            .values()
            .filter(|fam| {
                fam.subject == subject
                    && !fam.revoked
                    && now_secs < fam.absolute_expires_at_secs
                    && has_active_non_expired_token(&state.tokens, &fam.family_id, now_secs)
            })
            .count()
    }

    /// Returns `true` if `family_id` exists, is not revoked, and has an active
    /// non-expired token at `now_secs`.
    pub fn is_family_active(&self, family_id: &str, now_secs: u64) -> bool {
        let state = self.read_state();
        state.families.get(family_id).is_some_and(|fam| {
            !fam.revoked
                && now_secs < fam.absolute_expires_at_secs
                && has_active_non_expired_token(&state.tokens, family_id, now_secs)
        })
    }

    fn read_state(&self) -> std::sync::RwLockReadGuard<'_, StoreState> {
        self.state.read().unwrap_or_else(PoisonError::into_inner)
    }

    fn write_state(&self) -> std::sync::RwLockWriteGuard<'_, StoreState> {
        self.state.write().unwrap_or_else(PoisonError::into_inner)
    }
}

impl fmt::Debug for RefreshTokenStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = self.read_state();
        f.debug_struct("RefreshTokenStore")
            .field("config", &self.config)
            .field("family_count", &state.families.len())
            .field("breach_event_count", &state.breach_events.len())
            .finish_non_exhaustive()
    }
}

fn resolve_downscoped_scopes(
    parent_scopes: &[String],
    requested_scopes: Option<&[String]>,
    family_id: &str,
) -> Result<Vec<String>> {
    match requested_scopes {
        Some(req) => {
            for scope in req {
                if !parent_scopes.iter().any(|allowed| allowed == scope) {
                    return Err(ForgeError::new(
                        ERR_AUTH_SCOPE_ESCALATION,
                        format!("requested scope '{scope}' exceeds parent refresh token scopes"),
                    )
                    .with_context(family_id));
                }
            }
            Ok(deduplicate_scopes(req.iter().cloned()))
        }
        None => Ok(parent_scopes.to_vec()),
    }
}

fn record_replay_breach(
    state: &mut StoreState,
    family_id: &str,
    subject: &str,
    now_secs: u64,
) -> ForgeError {
    if let Some(fam) = state.families.get_mut(family_id) {
        fam.revoked = true;
        fam.breached = true;
    }
    for rec in &mut state.tokens {
        if rec.family_id == family_id && rec.status == TokenStatus::Active {
            rec.status = TokenStatus::Revoked;
        }
    }
    state.breach_events.push(ReuseBreachEvent {
        family_id: family_id.to_owned(),
        subject: subject.to_owned(),
        detected_at_secs: now_secs,
    });
    ForgeError::new(
        ERR_AUTH_TOKEN_REUSE_DETECTED,
        format!(
            "refresh token reuse detected for subject '{subject}'; entire family '{family_id}' revoked"
        ),
    )
    .with_context(family_id)
}

fn revoke_family_locked(state: &mut StoreState, family_id: &str) -> bool {
    let Some(fam) = state.families.get_mut(family_id) else {
        return false;
    };
    let was_active = !fam.revoked;
    fam.revoked = true;
    for rec in &mut state.tokens {
        if rec.family_id == family_id {
            rec.status = TokenStatus::Revoked;
        }
    }
    was_active
}

fn has_active_non_expired_token(tokens: &[TokenRecord], family_id: &str, now_secs: u64) -> bool {
    tokens.iter().any(|rec| {
        rec.family_id == family_id
            && rec.status == TokenStatus::Active
            && now_secs < rec.expires_at_secs
    })
}

fn deduplicate_scopes<I, S>(scopes: I) -> Vec<String>
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    let mut out = Vec::new();
    for raw in scopes {
        let scope = raw.into();
        if !scope.trim().is_empty() && !out.contains(&scope) {
            out.push(scope);
        }
    }
    out
}

fn generate_opaque_token(entropy: &dyn EntropySource) -> Result<SecretString> {
    let mut random_bytes = Zeroizing::new([0_u8; OPAQUE_TOKEN_ENTROPY_BYTES]);
    entropy.fill_bytes(random_bytes.as_mut_slice())?;
    let encoded = Zeroizing::new(encode_base64url(random_bytes.as_slice()));
    Ok(SecretString::new(format!("fgrt_{}", encoded.as_str())))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::ManualAuthClock;

    #[test]
    fn session_config_validates_bounds() {
        let bad_idle = SessionConfig {
            idle_ttl_secs: 0,
            absolute_ttl_secs: 60,
            max_sessions_per_subject: 1,
        };
        assert!(RefreshTokenStore::new(bad_idle).is_err());

        let bad_abs = SessionConfig {
            idle_ttl_secs: 120,
            absolute_ttl_secs: 60,
            max_sessions_per_subject: 1,
        };
        assert!(RefreshTokenStore::new(bad_abs).is_err());

        let bad_max = SessionConfig {
            idle_ttl_secs: 60,
            absolute_ttl_secs: 120,
            max_sessions_per_subject: 0,
        };
        assert!(RefreshTokenStore::new(bad_max).is_err());
    }

    #[test]
    fn clock_based_issue_and_rotate_work_deterministically() -> Result<()> {
        let clock = Arc::new(ManualAuthClock::new(1_750_000_000));
        let store = RefreshTokenStore::new(SessionConfig {
            idle_ttl_secs: 300,
            absolute_ttl_secs: 1_000,
            max_sessions_per_subject: 2,
        })?
        .with_clock(Arc::clone(&clock));

        let issued = store.issue_family_now("alice", ["read", "write"])?;
        assert_eq!(issued.generation(), 0);
        assert!(format!("{issued:?}").contains("[REDACTED]"));
        assert!(!format!("{issued:?}").contains(issued.expose_token()));

        clock.advance(100);
        let rotated = store.rotate_now(issued.expose_token(), Some(&["read".to_owned()]))?;
        assert_eq!(rotated.family_id(), issued.family_id());
        assert_eq!(rotated.generation(), 1);
        assert_eq!(rotated.scopes(), &["read".to_owned()]);
        Ok(())
    }
}
