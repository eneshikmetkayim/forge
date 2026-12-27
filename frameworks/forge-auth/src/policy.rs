//! Authorization policies, HTTP `401`/`403` RFC-7807 rejection responses, and
//! request authorization helpers.

use core::fmt;

use forge_foundation::ForgeError;
use forge_http::{HeaderValue, HttpRequest, HttpResponse, StatusCode, header};

use crate::api_key::AuthPrincipal;
use crate::jwt::{Hs256Auth, Principal, extract_bearer_token};
use crate::{ERR_AUTH_FORBIDDEN, ERR_AUTH_UNAUTHORIZED};

/// Standard RFC 6750 challenge header value returned on `401 Unauthorized`.
pub const WWW_AUTHENTICATE_BEARER: &str = "Bearer";

/// Role-based authorization policy evaluated against a verified [`Principal`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthPolicy {
    /// Any authenticated principal with a valid HS256 token is permitted.
    Authenticated,
    /// Principal must possess the exact specified role.
    RequireRole(String),
    /// Principal must possess at least one of the specified roles.
    RequireAnyRole(Vec<String>),
    /// Principal must possess every one of the specified roles.
    RequireAllRoles(Vec<String>),
}

impl AuthPolicy {
    /// Evaluates this policy against `principal`.
    ///
    /// # Errors
    ///
    /// Returns [`AuthRejection::Forbidden`] when the authenticated principal
    /// lacks the required role(s).
    pub fn evaluate(&self, principal: &Principal) -> Result<(), AuthRejection> {
        match self {
            Self::Authenticated => Ok(()),
            Self::RequireRole(role) => {
                if principal.has_role(role) {
                    Ok(())
                } else {
                    Err(AuthRejection::Forbidden(format!(
                        "principal '{}' lacks required role '{role}'",
                        principal.sub()
                    )))
                }
            }
            Self::RequireAnyRole(roles) => {
                if !roles.is_empty() && principal.has_any_role(roles) {
                    Ok(())
                } else {
                    Err(AuthRejection::Forbidden(format!(
                        "principal '{}' does not possess any required role",
                        principal.sub()
                    )))
                }
            }
            Self::RequireAllRoles(roles) => {
                if principal.has_all_roles(roles) {
                    Ok(())
                } else {
                    Err(AuthRejection::Forbidden(format!(
                        "principal '{}' does not possess all required roles",
                        principal.sub()
                    )))
                }
            }
        }
    }

    /// Evaluates this policy against an [`AuthPrincipal`] (e.g. from API key authentication).
    ///
    /// # Errors
    ///
    /// Returns [`AuthRejection::Forbidden`] when the authenticated principal
    /// lacks the required role(s).
    pub fn evaluate_auth_principal(&self, principal: &AuthPrincipal) -> Result<(), AuthRejection> {
        match self {
            Self::Authenticated => Ok(()),
            Self::RequireRole(role) => {
                if principal.has_role(role) {
                    Ok(())
                } else {
                    Err(AuthRejection::Forbidden(format!(
                        "principal '{}' lacks required role '{role}'",
                        principal.sub()
                    )))
                }
            }
            Self::RequireAnyRole(roles) => {
                if !roles.is_empty() && principal.has_any_role(roles) {
                    Ok(())
                } else {
                    Err(AuthRejection::Forbidden(format!(
                        "principal '{}' does not possess any required role",
                        principal.sub()
                    )))
                }
            }
            Self::RequireAllRoles(roles) => {
                if principal.has_all_roles(roles) {
                    Ok(())
                } else {
                    Err(AuthRejection::Forbidden(format!(
                        "principal '{}' does not possess all required roles",
                        principal.sub()
                    )))
                }
            }
        }
    }
}

/// Structured authentication (`401 Unauthorized`) or authorization (`403 Forbidden`)
/// failure that converts cleanly into an RFC 7807 [`HttpResponse`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthRejection {
    /// Caller failed authentication (missing, malformed, forged, tampered,
    /// wrong-alg, or expired bearer token). Maps to `401 Unauthorized` with
    /// `WWW-Authenticate: Bearer`.
    Unauthorized(String),
    /// Caller authenticated successfully but lacks the required role or policy.
    /// Maps to `403 Forbidden`.
    Forbidden(String),
}

impl AuthRejection {
    /// Returns the HTTP [`StatusCode`] (`401` or `403`) corresponding to this rejection.
    pub const fn status_code(&self) -> StatusCode {
        match self {
            Self::Unauthorized(_) => StatusCode::UNAUTHORIZED,
            Self::Forbidden(_) => StatusCode::FORBIDDEN,
        }
    }

    /// Returns the human-readable rejection detail message.
    pub fn detail(&self) -> &str {
        match self {
            Self::Unauthorized(msg) | Self::Forbidden(msg) => msg,
        }
    }

    /// Converts this rejection into a structured [`ForgeError`].
    pub fn into_forge_error(&self) -> ForgeError {
        match self {
            Self::Unauthorized(msg) => ForgeError::new(ERR_AUTH_UNAUTHORIZED, msg.clone()),
            Self::Forbidden(msg) => ForgeError::new(ERR_AUTH_FORBIDDEN, msg.clone()),
        }
    }

    /// Converts this rejection into an RFC 7807 `application/problem+json`
    /// [`HttpResponse`].
    ///
    /// - [`Self::Unauthorized`] returns `401 Unauthorized` with
    ///   `WWW-Authenticate: Bearer`.
    /// - [`Self::Forbidden`] returns `403 Forbidden`.
    pub fn into_http_response(&self) -> HttpResponse {
        let error = self.into_forge_error();
        match self {
            Self::Unauthorized(_) => {
                HttpResponse::problem_json_with_status(StatusCode::UNAUTHORIZED, &error)
                    .with_header(
                        header::WWW_AUTHENTICATE,
                        HeaderValue::from_static(WWW_AUTHENTICATE_BEARER),
                    )
            }
            Self::Forbidden(_) => {
                HttpResponse::problem_json_with_status(StatusCode::FORBIDDEN, &error)
            }
        }
    }
}

impl From<AuthRejection> for HttpResponse {
    fn from(rejection: AuthRejection) -> Self {
        rejection.into_http_response()
    }
}

impl fmt::Display for AuthRejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unauthorized(msg) => write!(f, "401 Unauthorized: {msg}"),
            Self::Forbidden(msg) => write!(f, "403 Forbidden: {msg}"),
        }
    }
}

impl std::error::Error for AuthRejection {}

/// Authenticates an incoming [`HttpRequest`] via its `Authorization: Bearer`
/// header and enforces `policy`.
///
/// # Errors
///
/// - Returns [`AuthRejection::Unauthorized`] if the `Authorization` header is
///   missing, malformed, or carries an invalid/expired/tampered HS256 token.
/// - Returns [`AuthRejection::Forbidden`] if the verified principal fails `policy`.
pub fn authorize_request(
    auth: &Hs256Auth,
    request: &HttpRequest,
    policy: &AuthPolicy,
) -> Result<Principal, AuthRejection> {
    authorize_authorization_header(auth, request.header("authorization"), policy)
}

/// Authenticates a raw `Authorization` header value and enforces `policy`.
///
/// # Errors
///
/// - Returns [`AuthRejection::Unauthorized`] if `authorization_header` is absent
///   or invalid.
/// - Returns [`AuthRejection::Forbidden`] if the verified principal fails `policy`.
pub fn authorize_authorization_header(
    auth: &Hs256Auth,
    authorization_header: Option<&str>,
    policy: &AuthPolicy,
) -> Result<Principal, AuthRejection> {
    let header_value = authorization_header
        .ok_or_else(|| AuthRejection::Unauthorized("missing Authorization header".to_owned()))?;
    let token = extract_bearer_token(header_value)?;
    let principal = auth.verify_token(token)?;
    policy.evaluate(&principal)?;
    Ok(principal)
}
