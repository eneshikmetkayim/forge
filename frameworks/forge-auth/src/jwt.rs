//! Strict HS256 JWT signing, constant-time verification, and bearer extraction.

use core::fmt;
use std::sync::Arc;

use forge_foundation::{ForgeError, Result};
use forge_security::{SecretBytes, SecretString, hmac_sha256, verify_hmac_sha256};
use serde::{Deserialize, Serialize};

use crate::base64url::{decode_base64url, encode_base64url};
use crate::clock::{AuthClock, SystemAuthClock};
use crate::policy::AuthRejection;
use crate::{ERR_AUTH_INVALID_KEY, ERR_AUTH_TOKEN_ISSUE};

/// The sole JWT signing algorithm permitted by [`Hs256Auth`].
pub const JWT_ALG_HS256: &str = "HS256";

/// Standard JWT media type header value emitted during token issuance.
pub const JWT_TYP_JWT: &str = "JWT";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct JwtHeader {
    pub(crate) alg: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) typ: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) kid: Option<String>,
}

/// Standard and RBAC JWT claims signed and verified by [`Hs256Auth`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Claims {
    /// Subject identifier (user or service principal ID).
    pub sub: String,
    /// Optional token issuer (`iss`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iss: Option<String>,
    /// Optional intended audience (`aud`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aud: Option<String>,
    /// Required expiration timestamp in Unix epoch seconds (`exp`).
    pub exp: u64,
    /// Optional not-before timestamp in Unix epoch seconds (`nbf`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nbf: Option<u64>,
    /// Optional issued-at timestamp in Unix epoch seconds (`iat`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iat: Option<u64>,
    /// Role names granted to the principal for RBAC enforcement.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub roles: Vec<String>,
}

impl Claims {
    /// Creates a new [`Claims`] payload with required subject `sub` and
    /// expiration timestamp `exp` (Unix epoch seconds).
    pub fn new(sub: impl Into<String>, exp: u64) -> Self {
        Self {
            sub: sub.into(),
            iss: None,
            aud: None,
            exp,
            nbf: None,
            iat: None,
            roles: Vec::new(),
        }
    }

    /// Sets the issuer (`iss`) claim.
    #[must_use]
    pub fn with_issuer(mut self, issuer: impl Into<String>) -> Self {
        self.iss = Some(issuer.into());
        self
    }

    /// Sets the audience (`aud`) claim.
    #[must_use]
    pub fn with_audience(mut self, audience: impl Into<String>) -> Self {
        self.aud = Some(audience.into());
        self
    }

    /// Sets the not-before (`nbf`) claim in Unix epoch seconds.
    #[must_use]
    pub const fn with_not_before(mut self, nbf: u64) -> Self {
        self.nbf = Some(nbf);
        self
    }

    /// Sets the issued-at (`iat`) claim in Unix epoch seconds.
    #[must_use]
    pub const fn with_issued_at(mut self, iat: u64) -> Self {
        self.iat = Some(iat);
        self
    }

    /// Replaces the role list with `roles`.
    #[must_use]
    pub fn with_roles<I, S>(mut self, roles: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.roles = roles.into_iter().map(Into::into).collect();
        self
    }

    /// Appends a single role to the claims.
    #[must_use]
    pub fn with_role(mut self, role: impl Into<String>) -> Self {
        self.roles.push(role.into());
        self
    }
}

/// Verified authenticated principal extracted from a valid HS256 JWT.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Principal {
    sub: String,
    iss: Option<String>,
    aud: Option<String>,
    exp: u64,
    nbf: Option<u64>,
    iat: Option<u64>,
    roles: Vec<String>,
}

impl Principal {
    pub(crate) fn from_claims(claims: Claims) -> Self {
        Self {
            sub: claims.sub,
            iss: claims.iss,
            aud: claims.aud,
            exp: claims.exp,
            nbf: claims.nbf,
            iat: claims.iat,
            roles: claims.roles,
        }
    }

    /// Returns the authenticated subject identifier (`sub`).
    pub fn sub(&self) -> &str {
        &self.sub
    }

    /// Returns the verified issuer (`iss`), if present.
    pub fn issuer(&self) -> Option<&str> {
        self.iss.as_deref()
    }

    /// Returns the verified audience (`aud`), if present.
    pub fn audience(&self) -> Option<&str> {
        self.aud.as_deref()
    }

    /// Returns the token expiration timestamp (`exp`) in Unix epoch seconds.
    pub const fn exp(&self) -> u64 {
        self.exp
    }

    /// Returns the token not-before timestamp (`nbf`), if present.
    pub const fn nbf(&self) -> Option<u64> {
        self.nbf
    }

    /// Returns the token issued-at timestamp (`iat`), if present.
    pub const fn iat(&self) -> Option<u64> {
        self.iat
    }

    /// Returns the slice of roles carried by this principal.
    pub fn roles(&self) -> &[String] {
        &self.roles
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
}

/// Configuration controlling claim validation during [`Hs256Auth::verify_token`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TokenValidationConfig {
    /// Expected `iss` claim value; if `Some`, tokens without a matching `iss` are rejected.
    pub expected_issuer: Option<String>,
    /// Expected `aud` claim value; if `Some`, tokens without a matching `aud` are rejected.
    pub expected_audience: Option<String>,
    /// Allowed clock skew leeway in seconds for `exp` and `nbf` (defaults to `0`).
    pub leeway_secs: u64,
}

impl TokenValidationConfig {
    /// Creates a strict default [`TokenValidationConfig`] with `0` seconds leeway
    /// and no issuer/audience constraints.
    pub const fn new() -> Self {
        Self {
            expected_issuer: None,
            expected_audience: None,
            leeway_secs: 0,
        }
    }

    /// Requires verified tokens to carry an exact matching `iss` claim.
    #[must_use]
    pub fn with_issuer(mut self, issuer: impl Into<String>) -> Self {
        self.expected_issuer = Some(issuer.into());
        self
    }

    /// Requires verified tokens to carry an exact matching `aud` claim.
    #[must_use]
    pub fn with_audience(mut self, audience: impl Into<String>) -> Self {
        self.expected_audience = Some(audience.into());
        self
    }

    /// Configures clock skew leeway in seconds (default is `0`).
    #[must_use]
    pub const fn with_leeway_secs(mut self, leeway_secs: u64) -> Self {
        self.leeway_secs = leeway_secs;
        self
    }
}

/// Strict HS256 JWT issuer and verifier backed by zeroizing [`SecretBytes`] and
/// constant-time HMAC-SHA256 verification from `forge-security`.
///
/// # Security Guarantees
///
/// - Signing keys are stored inside [`SecretBytes`] (zeroized on drop, always
///   `"[REDACTED]"` in `Debug`/`Display`).
/// - Strictly pins `"alg": "HS256"` and rejects `"none"`, `"None"`, `"RS256"`,
///   unknown algorithms, and missing `alg` headers.
/// - Enforces strict unpadded RFC 4648 §5 `Base64URL` decoding (rejecting `=`
///   padding, standard Base64 `+`/`/`, invalid lengths, and non-canonical trailing bits).
/// - Verifies MAC signatures in constant time via [`verify_hmac_sha256`].
/// - Enforces required `exp` (`now >= exp` rejected) and optional `nbf`
///   (`now < nbf` rejected) against an injectable [`AuthClock`].
#[derive(Clone)]
pub struct Hs256Auth {
    signing_key: SecretBytes,
    validation: TokenValidationConfig,
    clock: Arc<dyn AuthClock>,
}

impl Hs256Auth {
    /// Constructs a new [`Hs256Auth`] using `signing_key`, strict default
    /// [`TokenValidationConfig`], and [`SystemAuthClock`].
    ///
    /// Production deployments should supply at least 32 bytes (256 bits) of
    /// cryptographically random key material.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_AUTH_INVALID_KEY`] if `signing_key` is empty.
    pub fn new(signing_key: SecretBytes) -> Result<Self> {
        if signing_key.is_empty() {
            return Err(ForgeError::new(
                ERR_AUTH_INVALID_KEY,
                "HS256 signing key must not be empty",
            ));
        }

        Ok(Self {
            signing_key,
            validation: TokenValidationConfig::new(),
            clock: Arc::new(SystemAuthClock),
        })
    }

    /// Constructs a new [`Hs256Auth`] from a redacted [`SecretString`].
    ///
    /// # Errors
    ///
    /// Returns [`ERR_AUTH_INVALID_KEY`] if `signing_key` is empty.
    pub fn from_secret_string(signing_key: &SecretString) -> Result<Self> {
        Self::new(SecretBytes::new(signing_key.expose_secret().as_bytes()))
    }

    /// Applies a [`TokenValidationConfig`] controlling issuer, audience, and
    /// optional clock leeway.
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

    /// Returns the current timestamp in Unix epoch seconds from the configured clock.
    pub fn now_unix_secs(&self) -> u64 {
        self.clock.now_unix_secs()
    }

    /// Signs `claims` as a compact HS256 JWT (`header.payload.signature`).
    ///
    /// # Errors
    ///
    /// Returns [`ERR_AUTH_TOKEN_ISSUE`] if `claims.sub` is empty or serialization
    /// fails, or propagates HMAC errors from `forge-security`.
    pub fn issue_token(&self, claims: &Claims) -> Result<String> {
        if claims.sub.trim().is_empty() {
            return Err(ForgeError::new(
                ERR_AUTH_TOKEN_ISSUE,
                "JWT subject claim 'sub' must not be empty",
            ));
        }

        let header = JwtHeader {
            alg: JWT_ALG_HS256.to_owned(),
            typ: Some(JWT_TYP_JWT.to_owned()),
            kid: None,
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

        let signature = hmac_sha256(self.signing_key.expose_secret(), signing_input.as_bytes())?;
        let sig_b64 = encode_base64url(&signature);

        Ok(format!("{signing_input}.{sig_b64}"))
    }

    /// Strictly verifies a compact HS256 JWT and returns the authenticated [`Principal`].
    ///
    /// # Errors
    ///
    /// Returns [`AuthRejection::Unauthorized`] if the token has an invalid
    /// segment count, malformed base64url encoding, non-`HS256` algorithm,
    /// invalid HMAC-SHA256 signature, missing or malformed claims (`exp`/`sub`),
    /// expired `exp` (`now >= exp`), future `nbf` (`now < nbf`), or mismatched
    /// `iss`/`aud`.
    pub fn verify_token(&self, token: &str) -> std::result::Result<Principal, AuthRejection> {
        let (header_b64, payload_b64, sig_b64) = split_jwt_segments(token)?;
        let _header = decode_and_validate_hs256_header(header_b64)?;

        let signature_bytes = decode_base64url(sig_b64).map_err(|_| {
            AuthRejection::Unauthorized("malformed JWT signature encoding".to_owned())
        })?;

        let signing_input = format!("{header_b64}.{payload_b64}");
        let valid_signature = verify_hmac_sha256(
            self.signing_key.expose_secret(),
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
}

pub(crate) fn decode_and_validate_hs256_header(
    header_b64: &str,
) -> std::result::Result<JwtHeader, AuthRejection> {
    let header_bytes = decode_base64url(header_b64)
        .map_err(|_| AuthRejection::Unauthorized("malformed JWT header encoding".to_owned()))?;
    let header: JwtHeader = serde_json::from_slice(&header_bytes).map_err(|_| {
        AuthRejection::Unauthorized("invalid JWT header: missing or malformed alg".to_owned())
    })?;

    if header.alg != JWT_ALG_HS256 {
        return Err(AuthRejection::Unauthorized(format!(
            "unsupported JWT algorithm '{}': only HS256 is permitted",
            header.alg
        )));
    }
    if let Some(ref typ) = header.typ
        && !typ.eq_ignore_ascii_case(JWT_TYP_JWT)
    {
        return Err(AuthRejection::Unauthorized(format!(
            "unsupported JWT typ '{typ}'"
        )));
    }

    Ok(header)
}

pub(crate) fn decode_jwt_claims(payload_b64: &str) -> std::result::Result<Claims, AuthRejection> {
    let payload_bytes = decode_base64url(payload_b64)
        .map_err(|_| AuthRejection::Unauthorized("malformed JWT payload encoding".to_owned()))?;
    serde_json::from_slice(&payload_bytes).map_err(|_| {
        AuthRejection::Unauthorized(
            "invalid JWT claims payload (missing required 'sub' or 'exp')".to_owned(),
        )
    })
}

pub(crate) fn validate_jwt_claims(
    claims: &Claims,
    clock: &dyn AuthClock,
    validation: &TokenValidationConfig,
) -> std::result::Result<(), AuthRejection> {
    if claims.sub.trim().is_empty() {
        return Err(AuthRejection::Unauthorized(
            "JWT subject claim 'sub' must not be empty".to_owned(),
        ));
    }

    let now = clock.now_unix_secs();
    let leeway = validation.leeway_secs;

    if now >= claims.exp.saturating_add(leeway) {
        return Err(AuthRejection::Unauthorized(
            "JWT token has expired".to_owned(),
        ));
    }

    if let Some(nbf) = claims.nbf
        && now.saturating_add(leeway) < nbf
    {
        return Err(AuthRejection::Unauthorized(
            "JWT token is not yet valid (nbf)".to_owned(),
        ));
    }

    if let Some(ref expected_iss) = validation.expected_issuer
        && claims.iss.as_deref() != Some(expected_iss.as_str())
    {
        return Err(AuthRejection::Unauthorized(
            "JWT issuer mismatch".to_owned(),
        ));
    }

    if let Some(ref expected_aud) = validation.expected_audience
        && claims.aud.as_deref() != Some(expected_aud.as_str())
    {
        return Err(AuthRejection::Unauthorized(
            "JWT audience mismatch".to_owned(),
        ));
    }

    Ok(())
}

pub(crate) fn split_jwt_segments(
    token: &str,
) -> std::result::Result<(&str, &str, &str), AuthRejection> {
    if token.is_empty() || token.chars().any(char::is_whitespace) {
        return Err(AuthRejection::Unauthorized(
            "malformed JWT token".to_owned(),
        ));
    }

    let mut parts = token.split('.');
    let (Some(header_b64), Some(payload_b64), Some(sig_b64), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(AuthRejection::Unauthorized(
            "invalid JWT segment count".to_owned(),
        ));
    };

    if header_b64.is_empty() || payload_b64.is_empty() || sig_b64.is_empty() {
        return Err(AuthRejection::Unauthorized(
            "invalid JWT segment count".to_owned(),
        ));
    }

    Ok((header_b64, payload_b64, sig_b64))
}

impl fmt::Debug for Hs256Auth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Hs256Auth")
            .field("signing_key", &self.signing_key)
            .field("validation", &self.validation)
            .finish_non_exhaustive()
    }
}

/// Extracts a raw bearer token from an HTTP `Authorization` header value.
///
/// Accepts ASCII case-insensitive `"Bearer <token>"` (RFC 6750 §2.1) and rejects
/// other schemes, missing tokens, empty tokens, or tokens containing whitespace.
///
/// # Errors
///
/// Returns [`AuthRejection::Unauthorized`] if the header is not a valid Bearer token.
pub fn extract_bearer_token(header_value: &str) -> std::result::Result<&str, AuthRejection> {
    let Some((scheme, rest)) = header_value.split_once(' ') else {
        return Err(AuthRejection::Unauthorized(
            "Authorization header must use 'Bearer <token>' scheme".to_owned(),
        ));
    };

    if !scheme.eq_ignore_ascii_case("Bearer") {
        return Err(AuthRejection::Unauthorized(
            "unsupported Authorization scheme: expected Bearer".to_owned(),
        ));
    }

    let token = rest.trim_start_matches(' ');
    if token.is_empty() || token.chars().any(char::is_whitespace) {
        return Err(AuthRejection::Unauthorized(
            "Bearer token is empty or contains whitespace".to_owned(),
        ));
    }

    Ok(token)
}
