//! Strict HS256 JWT authentication, deterministic clock verification, and
//! role-based authorization (RBAC) for **FORGE**.
//!
//! `forge-auth` sits in Layer 4 (`frameworks/`) of the FORGE workspace
//! dependency graph. It is strictly `#![forbid(unsafe_code)]`,
//! `#![deny(missing_docs)]`, stores signing keys exclusively in zeroizing
//! redacted [`forge_security::SecretBytes`], and performs all MAC verification
//! in constant time via [`forge_security::verify_hmac_sha256`].
//!
//! # Security Properties
//!
//! - **Strict Algorithm Pinning:** Only `"alg": "HS256"` is accepted. Tokens
//!   declaring `"none"`, `"None"`, `"RS256"`, unknown algorithms, or omitting
//!   `"alg"` are unconditionally rejected with `401 Unauthorized`.
//! - **Strict `Base64URL` (RFC 4648 §5):** Rejects `=` padding, `+`/`/` standard
//!   alphabet characters, invalid lengths, and non-canonical trailing bits.
//! - **Deterministic Clock Verification:** Enforces required `exp` (`now >= exp`
//!   rejected) and optional `nbf` (`now < nbf` rejected) via [`AuthClock`]
//!   ([`SystemAuthClock`] in production, [`ManualAuthClock`] in deterministic tests).
//! - **Strict `401` vs `403` HTTP Semantics:** [`AuthRejection::Unauthorized`]
//!   emits `401 Unauthorized` with `WWW-Authenticate: Bearer` and RFC 7807
//!   `application/problem+json`, while [`AuthRejection::Forbidden`] emits
//!   `403 Forbidden` with RFC 7807 JSON.
//! - **Zero-Downtime Multi-Key Rotation:** [`Hs256KeyRing`] and [`KeyRingJwtValidator`]
//!   emit `kid` headers on signing, accept active and retiring keys during overlap
//!   windows, and immediately reject revoked or unknown `kid`s with `401`.
//! - **Constant-Time API Key Authentication:** [`ApiKeyRegistry`] and [`ApiKeyRecord`]
//!   store only SHA-256 digests, verify `X-Api-Key` headers in constant time, and
//!   map valid non-expired keys to typed [`AuthPrincipal`]s with roles and scopes.
//!
//! # Examples
//!
//! ```
//! use std::sync::Arc;
//! use forge_auth::{AuthPolicy, Claims, Hs256Auth, ManualAuthClock};
//! use forge_security::SecretBytes;
//!
//! let clock = Arc::new(ManualAuthClock::new(1_700_000_000));
//! let auth = Hs256Auth::new(SecretBytes::new(b"forge-example-signing-key-32byte".as_slice()))?
//!     .with_clock(clock);
//!
//! let claims = Claims::new("alice", 1_700_003_600).with_role("admin");
//! let token = auth.issue_token(&claims)?;
//! let principal = auth.verify_token(&token)?;
//!
//! assert_eq!(principal.sub(), "alice");
//! assert!(AuthPolicy::RequireRole("admin".to_owned()).evaluate(&principal).is_ok());
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod abac;
pub mod api_key;
pub mod base64url;
pub mod clock;
pub mod eddsa;
pub mod jwt;
pub mod keyring;
pub mod pkce;
pub mod policy;
pub mod revocation;
pub mod session;
pub mod webhook;

use forge_foundation::{ErrorCode, ErrorDomain, ForgeError};

/// Structured error type returned by `forge-auth` operations.
pub type AuthError = ForgeError;

pub use abac::{AbacEngine, AbacPolicy, AuthzDecision, AuthzRequest, Condition, PolicyEffect};
pub use api_key::{API_KEY_HEADER, ApiKeyRecord, ApiKeyRegistry, AuthPrincipal};
pub use base64url::{decode_base64url, encode_base64url};
pub use clock::{AuthClock, ManualAuthClock, SystemAuthClock};
pub use eddsa::{
    EdDsaKeyRing, JWK_CRV_ED25519, JWK_KTY_OKP, JWK_USE_SIG, JWT_ALG_EDDSA, JwkOkpEd25519,
    JwksDocument,
};
pub use jwt::{
    Claims, Hs256Auth, JWT_ALG_HS256, JWT_TYP_JWT, Principal, TokenValidationConfig,
    extract_bearer_token,
};
pub use keyring::{Hs256KeyRing, KeyRingJwtValidator};
pub use pkce::{
    PKCE_VERIFIER_MAX_LEN, PKCE_VERIFIER_MIN_LEN, PkceChallenge, PkceMethod,
    compute_s256_challenge, validate_pkce_verifier, verify_pkce, verify_pkce_s256,
};
pub use policy::{
    AuthPolicy, AuthRejection, WWW_AUTHENTICATE_BEARER, authorize_authorization_header,
    authorize_request,
};
pub use revocation::{RevocationStats, TokenRevocationList};
pub use session::{
    IssuedRefreshToken, RefreshTokenStore, ReuseBreachEvent, RotatedRefreshToken, SessionConfig,
};
pub use webhook::{
    VerifiedWebhook, WebhookSignatureScheme, WebhookSignatureVerifier, sign_webhook_ed25519_v2,
    sign_webhook_hmac_v1,
};

/// Error code for an invalid or empty HS256 signing key.
pub const ERR_AUTH_INVALID_KEY: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 1200);

/// Error code for malformed or non-canonical RFC 4648 §5 `Base64URL` input.
pub const ERR_AUTH_INVALID_BASE64URL: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 1201);

/// Error code for failures during HS256 token issuance.
pub const ERR_AUTH_TOKEN_ISSUE: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 1202);

/// Error code for HTTP `401 Unauthorized` authentication failures.
pub const ERR_AUTH_UNAUTHORIZED: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 1203);

/// Error code for HTTP `403 Forbidden` authorization failures.
pub const ERR_AUTH_FORBIDDEN: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 1204);

/// Error code emitted when an already-rotated refresh token is replayed,
/// triggering automatic revocation of the entire token family.
pub const ERR_AUTH_TOKEN_REUSE_DETECTED: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 1205);

/// Error code for invalid refresh-token [`SessionConfig`] parameters.
pub const ERR_AUTH_INVALID_SESSION_CONFIG: ErrorCode =
    ErrorCode::new(ErrorDomain::Foundation, 1206);

/// Error code for unknown, expired, or revoked refresh tokens.
pub const ERR_AUTH_REFRESH_TOKEN_INVALID: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 1207);

/// Error code when refresh-token rotation requests scopes exceeding parent scopes.
pub const ERR_AUTH_SCOPE_ESCALATION: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 1208);

/// Error code for malformed, unsupported, or private-key-leaking RFC 7517 JWKS documents.
pub const ERR_AUTH_INVALID_JWKS: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 1209);

/// Error code for invalid RFC 7636 PKCE verifier, challenge, or disallowed method.
pub const ERR_AUTH_INVALID_PKCE: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 1210);

/// Error code when a PKCE `code_verifier` does not match its expected `code_challenge`.
pub const ERR_AUTH_PKCE_MISMATCH: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 1211);

/// Error code for invalid [`TokenRevocationList`] capacity or empty `jti` input.
pub const ERR_AUTH_INVALID_REVOCATION_CONFIG: ErrorCode =
    ErrorCode::new(ErrorDomain::Foundation, 1212);

/// Error code for malformed webhook signature headers.
pub const ERR_AUTH_WEBHOOK_INVALID_HEADER: ErrorCode =
    ErrorCode::new(ErrorDomain::Foundation, 1213);

/// Error code when a webhook timestamp falls outside the allowed replay/skew window.
pub const ERR_AUTH_WEBHOOK_TIMESTAMP_SKEW: ErrorCode =
    ErrorCode::new(ErrorDomain::Foundation, 1214);

/// Error code when a webhook signature fails cryptographic verification.
pub const ERR_AUTH_WEBHOOK_INVALID_SIGNATURE: ErrorCode =
    ErrorCode::new(ErrorDomain::Foundation, 1215);

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use forge_foundation::{ForgeError, Result};
    use forge_http::{HttpRequest, ProblemDetails, StatusCode};
    use forge_security::{REDACTED_PLACEHOLDER, SecretBytes, SecretString, hmac_sha256};

    use super::*;

    const TEST_NOW: u64 = 1_700_000_000;
    const TEST_KEY: &[u8] = b"forge-phase8e-test-signing-key-32bytes!";

    fn test_auth(clock: Arc<ManualAuthClock>) -> Result<Hs256Auth> {
        Ok(Hs256Auth::new(SecretBytes::new(TEST_KEY))?.with_clock(clock))
    }

    fn forge_raw_token(
        header_json: &str,
        payload_json: &str,
        key: Option<&[u8]>,
    ) -> Result<String> {
        let header_b64 = encode_base64url(header_json.as_bytes());
        let payload_b64 = encode_base64url(payload_json.as_bytes());
        let signing_input = format!("{header_b64}.{payload_b64}");
        let sig_b64 = match key {
            Some(k) => encode_base64url(&hmac_sha256(k, signing_input.as_bytes())?),
            None => encode_base64url(b"forged-unsigned-signature"),
        };
        Ok(format!("{signing_input}.{sig_b64}"))
    }

    #[test]
    fn valid_hs256_round_trip_and_redacted_debug() -> Result<()> {
        let clock = Arc::new(ManualAuthClock::new(TEST_NOW));
        let auth = Hs256Auth::from_secret_string(&SecretString::new(
            "forge-phase8e-test-signing-key-32bytes!",
        ))?
        .with_clock(clock)
        .with_validation(
            TokenValidationConfig::new()
                .with_issuer("https://auth.forge.local")
                .with_audience("forge-api"),
        );

        let debug_repr = format!("{auth:?}");
        assert!(debug_repr.contains(REDACTED_PLACEHOLDER));
        assert!(!debug_repr.contains("forge-phase8e-test-signing-key"));

        let claims = Claims::new("user-42", TEST_NOW + 600)
            .with_issuer("https://auth.forge.local")
            .with_audience("forge-api")
            .with_not_before(TEST_NOW - 10)
            .with_issued_at(TEST_NOW)
            .with_roles(["user", "admin"]);

        let token = auth.issue_token(&claims)?;
        let principal = match auth.verify_token(&token) {
            Ok(p) => p,
            Err(err) => return Err(err.into_forge_error()),
        };

        assert_eq!(principal.sub(), "user-42");
        assert_eq!(principal.issuer(), Some("https://auth.forge.local"));
        assert_eq!(principal.audience(), Some("forge-api"));
        assert_eq!(principal.exp(), TEST_NOW + 600);
        assert_eq!(principal.nbf(), Some(TEST_NOW - 10));
        assert_eq!(principal.iat(), Some(TEST_NOW));
        assert_eq!(principal.roles(), &["user".to_owned(), "admin".to_owned()]);
        assert!(principal.has_role("admin"));
        assert!(!principal.has_role("superadmin"));
        Ok(())
    }

    #[test]
    fn rejects_empty_signing_key() {
        let res = Hs256Auth::new(SecretBytes::new(Vec::new()));
        assert!(res.is_err());
        if let Err(err) = res {
            assert_eq!(err.code(), ERR_AUTH_INVALID_KEY);
        }
    }

    #[test]
    fn rejects_alg_none_rs256_unknown_and_missing_alg() -> Result<()> {
        let clock = Arc::new(ManualAuthClock::new(TEST_NOW));
        let auth = test_auth(clock)?;
        let payload = format!(r#"{{"sub":"mallory","exp":{}}}"#, TEST_NOW + 300);

        let forbidden_headers = [
            r#"{"alg":"none","typ":"JWT"}"#,
            r#"{"alg":"None","typ":"JWT"}"#,
            r#"{"alg":"NONE","typ":"JWT"}"#,
            r#"{"alg":"RS256","typ":"JWT"}"#,
            r#"{"alg":"HS384","typ":"JWT"}"#,
            r#"{"alg":"HS512","typ":"JWT"}"#,
            r#"{"alg":"UNKNOWN","typ":"JWT"}"#,
            r#"{"typ":"JWT"}"#,
            r#"{"alg":"HS256","typ":"NOTJWT"}"#,
        ];

        for header in forbidden_headers {
            // Even when signed with the real HMAC key, non-HS256 headers MUST be rejected.
            let signed_forged = forge_raw_token(header, &payload, Some(TEST_KEY))?;
            let err = auth.verify_token(&signed_forged);
            assert!(
                matches!(err, Err(AuthRejection::Unauthorized(_))),
                "expected 401 Unauthorized for header {header}, got {err:?}"
            );

            // Unsigned alg=none with empty signature segment MUST also be rejected.
            let unsigned_empty_sig = format!(
                "{}.{}.",
                encode_base64url(header.as_bytes()),
                encode_base64url(payload.as_bytes())
            );
            assert!(matches!(
                auth.verify_token(&unsigned_empty_sig),
                Err(AuthRejection::Unauthorized(_))
            ));
        }
        Ok(())
    }

    #[test]
    fn rejects_tampered_payload_tampered_signature_and_malformed_segments() -> Result<()> {
        let clock = Arc::new(ManualAuthClock::new(TEST_NOW));
        let auth = test_auth(clock)?;

        let claims = Claims::new("alice", TEST_NOW + 600).with_role("user");
        let token = auth.issue_token(&claims)?;
        let segments: Vec<&str> = token.split('.').collect();
        assert_eq!(segments.len(), 3);

        // 1. Tampered payload (privilege escalation attempt from user -> admin)
        let escalated_claims = Claims::new("alice", TEST_NOW + 600).with_role("admin");
        let escalated_payload_b64 =
            encode_base64url(&serde_json::to_vec(&escalated_claims).map_err(|err| {
                ForgeError::foundation(1299, "serialize failed").with_source(err)
            })?);
        let tampered_payload_token =
            format!("{}.{}.{}", segments[0], escalated_payload_b64, segments[2]);
        assert!(matches!(
            auth.verify_token(&tampered_payload_token),
            Err(AuthRejection::Unauthorized(_))
        ));

        // 2. Tampered signature (flip one character)
        let mut sig_bytes = decode_base64url(segments[2])?;
        sig_bytes[0] ^= 0x01;
        let tampered_sig_token = format!(
            "{}.{}.{}",
            segments[0],
            segments[1],
            encode_base64url(&sig_bytes)
        );
        assert!(matches!(
            auth.verify_token(&tampered_sig_token),
            Err(AuthRejection::Unauthorized(_))
        ));

        // 3. Wrong signing key
        let other_auth = Hs256Auth::new(SecretBytes::new(
            b"different-signing-key-32bytes!!!".as_slice(),
        ))?;
        let other_token = other_auth.issue_token(&claims)?;
        assert!(matches!(
            auth.verify_token(&other_token),
            Err(AuthRejection::Unauthorized(_))
        ));

        // 4. Invalid segment counts & malformed base64url (padding/non-canonical)
        let malformed_tokens = [
            "",
            "only-one-segment",
            "two.segments",
            "a.b.c.d",
            "a..c",
            &format!("{}.{}.{}=", segments[0], segments[1], segments[2]),
            &format!("{}==.{}.{}", segments[0], segments[1], segments[2]),
            "Zh.Zm9v.Zm9v", // non-canonical base64url trailing bits
        ];
        for bad in malformed_tokens {
            assert!(
                matches!(auth.verify_token(bad), Err(AuthRejection::Unauthorized(_))),
                "expected rejection for malformed token '{bad}'"
            );
        }
        Ok(())
    }

    #[test]
    fn rejects_missing_exp_and_enforces_exp_and_nbf_via_manual_clock() -> Result<()> {
        let clock = Arc::new(ManualAuthClock::new(TEST_NOW));
        let auth = test_auth(Arc::clone(&clock))?;

        // Missing exp claim must be rejected even with valid HS256 signature.
        let missing_exp = forge_raw_token(
            r#"{"alg":"HS256","typ":"JWT"}"#,
            r#"{"sub":"alice","roles":["admin"]}"#,
            Some(TEST_KEY),
        )?;
        assert!(matches!(
            auth.verify_token(&missing_exp),
            Err(AuthRejection::Unauthorized(_))
        ));

        // Token valid from [TEST_NOW + 60, TEST_NOW + 120)
        let claims = Claims::new("alice", TEST_NOW + 120).with_not_before(TEST_NOW + 60);
        let token = auth.issue_token(&claims)?;

        // Before nbf (now < nbf) -> rejected
        clock.set(TEST_NOW + 59);
        assert!(matches!(
            auth.verify_token(&token),
            Err(AuthRejection::Unauthorized(_))
        ));

        // At exact nbf (now == nbf) -> valid
        clock.set(TEST_NOW + 60);
        assert!(auth.verify_token(&token).is_ok());

        // One second before exp (now == exp - 1) -> valid
        clock.set(TEST_NOW + 119);
        assert!(auth.verify_token(&token).is_ok());

        // At exact exp (now >= exp) -> expired and rejected
        clock.set(TEST_NOW + 120);
        assert!(matches!(
            auth.verify_token(&token),
            Err(AuthRejection::Unauthorized(_))
        ));

        // Past exp -> expired and rejected
        clock.advance(500);
        assert!(matches!(
            auth.verify_token(&token),
            Err(AuthRejection::Unauthorized(_))
        ));
        Ok(())
    }

    #[test]
    fn rejects_issuer_and_audience_mismatches() -> Result<()> {
        let clock = Arc::new(ManualAuthClock::new(TEST_NOW));
        let auth = test_auth(clock)?.with_validation(
            TokenValidationConfig::new()
                .with_issuer("forge-idp")
                .with_audience("forge-web"),
        );

        let wrong_iss = Claims::new("alice", TEST_NOW + 600)
            .with_issuer("evil-idp")
            .with_audience("forge-web");
        let wrong_iss_tok = auth.issue_token(&wrong_iss)?;
        assert!(matches!(
            auth.verify_token(&wrong_iss_tok),
            Err(AuthRejection::Unauthorized(_))
        ));

        let missing_iss = Claims::new("alice", TEST_NOW + 600).with_audience("forge-web");
        let missing_iss_tok = auth.issue_token(&missing_iss)?;
        assert!(matches!(
            auth.verify_token(&missing_iss_tok),
            Err(AuthRejection::Unauthorized(_))
        ));

        let wrong_aud = Claims::new("alice", TEST_NOW + 600)
            .with_issuer("forge-idp")
            .with_audience("other-api");
        let wrong_aud_tok = auth.issue_token(&wrong_aud)?;
        assert!(matches!(
            auth.verify_token(&wrong_aud_tok),
            Err(AuthRejection::Unauthorized(_))
        ));

        let ok_claims = Claims::new("alice", TEST_NOW + 600)
            .with_issuer("forge-idp")
            .with_audience("forge-web");
        let ok_tok = auth.issue_token(&ok_claims)?;
        assert!(auth.verify_token(&ok_tok).is_ok());
        Ok(())
    }

    #[test]
    fn extract_bearer_token_is_case_insensitive_and_rejects_invalid_headers() {
        assert_eq!(
            extract_bearer_token("Bearer abc.def.ghi"),
            Ok("abc.def.ghi")
        );
        assert_eq!(
            extract_bearer_token("bearer abc.def.ghi"),
            Ok("abc.def.ghi")
        );
        assert_eq!(
            extract_bearer_token("BEARER   abc.def.ghi"),
            Ok("abc.def.ghi")
        );

        let invalid = [
            "",
            "Bearer",
            "Bearer ",
            "Bearer   ",
            "Basic dXNlcjpwYXNz",
            "Bearer token with spaces",
            "Bearer token\t",
            "abc.def.ghi",
        ];
        for bad in invalid {
            assert!(
                matches!(
                    extract_bearer_token(bad),
                    Err(AuthRejection::Unauthorized(_))
                ),
                "expected Unauthorized for header '{bad}'"
            );
        }
    }

    #[test]
    fn rbac_policy_matrix_enforces_strict_401_vs_403_with_rfc7807_and_www_authenticate()
    -> Result<()> {
        let clock = Arc::new(ManualAuthClock::new(TEST_NOW));
        let auth = test_auth(clock)?;

        let user_token = auth.issue_token(&Claims::new("bob", TEST_NOW + 600).with_role("user"))?;
        let editor_token =
            auth.issue_token(&Claims::new("carol", TEST_NOW + 600).with_roles(["user", "editor"]))?;
        let admin_token = auth.issue_token(
            &Claims::new("alice", TEST_NOW + 600).with_roles(["user", "admin", "auditor"]),
        )?;

        let admin_policy = AuthPolicy::RequireRole("admin".to_owned());

        // Missing Authorization header -> 401 + WWW-Authenticate: Bearer + RFC 7807 JSON
        let no_hdr_req = HttpRequest::get("/api/admin")?;
        let no_hdr_err = authorize_request(&auth, &no_hdr_req, &admin_policy);
        assert!(matches!(no_hdr_err, Err(AuthRejection::Unauthorized(_))));
        if let Err(rej) = no_hdr_err {
            let resp = rej.into_http_response();
            assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
            assert_eq!(
                resp.header("www-authenticate"),
                Some(WWW_AUTHENTICATE_BEARER)
            );
            assert_eq!(
                resp.header("content-type"),
                Some("application/problem+json")
            );
            let problem: ProblemDetails = resp.json_body()?;
            assert_eq!(problem.status, 401);
            assert_eq!(problem.code, ERR_AUTH_UNAUTHORIZED.to_string());
        }

        // Valid token lacking 'admin' role -> 403 Forbidden + RFC 7807 JSON (no WWW-Authenticate)
        let user_req = HttpRequest::get("/api/admin")?
            .try_with_header("Authorization", &format!("Bearer {user_token}"))?;
        let user_err = authorize_request(&auth, &user_req, &admin_policy);
        assert!(matches!(user_err, Err(AuthRejection::Forbidden(_))));
        if let Err(rej) = user_err {
            let resp = rej.into_http_response();
            assert_eq!(resp.status(), StatusCode::FORBIDDEN);
            assert!(resp.header("www-authenticate").is_none());
            assert_eq!(
                resp.header("content-type"),
                Some("application/problem+json")
            );
            let problem: ProblemDetails = resp.json_body()?;
            assert_eq!(problem.status, 403);
            assert_eq!(problem.code, ERR_AUTH_FORBIDDEN.to_string());
        }

        // Valid token with 'admin' role -> 200 Principal returned
        let admin_req = HttpRequest::get("/api/admin")?
            .try_with_header("Authorization", &format!("Bearer {admin_token}"))?;
        let principal = match authorize_request(&auth, &admin_req, &admin_policy) {
            Ok(p) => p,
            Err(err) => return Err(err.into_forge_error()),
        };
        assert_eq!(principal.sub(), "alice");

        // Authenticated policy accepts any valid token (even 'user')
        assert!(authorize_request(&auth, &user_req, &AuthPolicy::Authenticated).is_ok());

        // RequireAnyRole accepts editor or admin, rejects user
        let any_policy = AuthPolicy::RequireAnyRole(vec!["editor".to_owned(), "admin".to_owned()]);
        let editor_req = HttpRequest::get("/api/content")?
            .try_with_header("Authorization", &format!("Bearer {editor_token}"))?;
        assert!(authorize_request(&auth, &editor_req, &any_policy).is_ok());
        assert!(authorize_request(&auth, &admin_req, &any_policy).is_ok());
        assert!(matches!(
            authorize_request(&auth, &user_req, &any_policy),
            Err(AuthRejection::Forbidden(_))
        ));

        // RequireAllRoles requires both admin and auditor
        let all_policy =
            AuthPolicy::RequireAllRoles(vec!["admin".to_owned(), "auditor".to_owned()]);
        assert!(authorize_request(&auth, &admin_req, &all_policy).is_ok());
        assert!(matches!(
            authorize_request(&auth, &editor_req, &all_policy),
            Err(AuthRejection::Forbidden(_))
        ));
        Ok(())
    }
}
