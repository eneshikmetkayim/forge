//! Pure-safe Double-Submit Cookie Cross-Site Request Forgery (CSRF) protection
//! middleware ([`CsrfMiddleware`]) for `forge-web`.
//!
//! Protects state-changing HTTP methods (`POST`, `PUT`, `PATCH`, `DELETE`, and
//! any non-safe method) while letting RFC 9110 safe methods (`GET`, `HEAD`,
//! `OPTIONS`, `TRACE`) pass through untouched:
//!
//! - Extracts the configured CSRF cookie (default `forge_csrf`) via
//!   [`forge_http::parse_cookie_header`] and the corresponding header (default
//!   `x-csrf-token`).
//! - Compares cookie and header tokens using constant-time byte comparison
//!   ([`constant_time_eq`]), rejecting missing, empty, too-short, ambiguous
//!   duplicate, or mismatched tokens with `403 Forbidden` RFC 9457
//!   [`ProblemDetails`] (`application/problem+json`).
//! - Optionally enforces strict `Origin` / `Sec-Fetch-Site` validation
//!   (`same-origin` or explicit origin allowlist).

use core::task::{Context, Poll};
use std::sync::Arc;

use forge_foundation::{ForgeError, Result};
use forge_http::{
    BoxHttpFuture, HeaderName, HttpRequest, HttpResponse, Method, header, parse_cookie_header,
};
use tower::{Layer, Service};

use crate::ERR_WEB_INVALID_CSRF_CONFIG;
use crate::problem::ProblemDetails;

/// Default CSRF cookie name validated by [`CsrfMiddleware`].
pub const DEFAULT_CSRF_COOKIE_NAME: &str = "forge_csrf";

/// Default HTTP request header name carrying the double-submit CSRF token.
pub const DEFAULT_CSRF_HEADER_NAME: &str = "x-csrf-token";

/// Canonical RFC 9457 `type` URI for `403 Forbidden` CSRF validation failures.
pub const CSRF_PROBLEM_TYPE: &str = "https://forge.dev/problems/csrf-validation-failed";

const HEADER_SEC_FETCH_SITE: &str = "sec-fetch-site";

/// Pure-safe constant-time byte-slice equality comparison.
///
/// Inspects every byte up to `max(a.len(), b.len())` without early returns and
/// passes the accumulated difference through [`core::hint::black_box`] to resist
/// timing side-channel short-circuiting.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let mut diff = a.len() ^ b.len();
    let max_len = a.len().max(b.len());
    let mut idx = 0_usize;
    while idx < max_len {
        let ba = a.get(idx).copied().unwrap_or(0);
        let bb = b.get(idx).copied().unwrap_or(0);
        diff |= usize::from(ba ^ bb);
        idx += 1;
    }
    core::hint::black_box(diff) == 0
}

/// Configuration for [`CsrfMiddleware`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CsrfConfig {
    /// Name of the cookie holding the CSRF token (default: `"forge_csrf"`).
    pub cookie_name: String,
    /// Name of the HTTP header holding the matching double-submit token
    /// (default: `"x-csrf-token"`).
    pub header_name: String,
    /// Minimum accepted token byte length (default: `1`; empty tokens are always rejected).
    pub min_token_len: usize,
    /// When `true`, enforces strict `Origin` / `Sec-Fetch-Site` validation in
    /// addition to double-submit cookie verification (default: `false`).
    pub strict_origin_validation: bool,
    /// Explicit allowlist of trusted origins (e.g., `"https://app.example.test"`)
    /// accepted when `strict_origin_validation` is enabled.
    pub allowed_origins: Vec<String>,
    /// Exact request paths exempt from CSRF checks (e.g., signed webhook receivers).
    pub exempt_paths: Vec<String>,
}

impl Default for CsrfConfig {
    fn default() -> Self {
        Self {
            cookie_name: String::from(DEFAULT_CSRF_COOKIE_NAME),
            header_name: String::from(DEFAULT_CSRF_HEADER_NAME),
            min_token_len: 1,
            strict_origin_validation: false,
            allowed_origins: Vec::new(),
            exempt_paths: Vec::new(),
        }
    }
}

impl CsrfConfig {
    /// Creates a [`CsrfConfig`] with safe Double-Submit Cookie defaults.
    pub fn new() -> Self {
        Self::default()
    }

    /// Overrides the CSRF cookie name.
    #[must_use]
    pub fn with_cookie_name(mut self, name: impl Into<String>) -> Self {
        self.cookie_name = name.into();
        self
    }

    /// Overrides the CSRF request header name (case-insensitive HTTP header token).
    #[must_use]
    pub fn with_header_name(mut self, name: impl Into<String>) -> Self {
        self.header_name = name.into();
        self
    }

    /// Sets the minimum acceptable token length in bytes (must be `>= 1`).
    #[must_use]
    pub const fn with_min_token_len(mut self, min_len: usize) -> Self {
        self.min_token_len = min_len;
        self
    }

    /// Enables or disables strict `Origin` / `Sec-Fetch-Site` verification.
    #[must_use]
    pub const fn with_strict_origin_validation(mut self, enabled: bool) -> Self {
        self.strict_origin_validation = enabled;
        self
    }

    /// Configures the allowlisted `Origin` values accepted under strict origin validation.
    #[must_use]
    pub fn with_allowed_origins<I, S>(mut self, origins: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.allowed_origins = origins.into_iter().map(Into::into).collect();
        self
    }

    /// Configures exact request paths exempt from CSRF enforcement.
    #[must_use]
    pub fn with_exempt_paths<I, S>(mut self, paths: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.exempt_paths = paths.into_iter().map(Into::into).collect();
        self
    }

    /// Validates all configured cookie/header names, bounds, and origins.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_WEB_INVALID_CSRF_CONFIG`] if any setting is empty or contains
    /// forbidden HTTP header/control characters.
    pub fn validate(&self) -> Result<()> {
        if self.cookie_name.is_empty()
            || !self
                .cookie_name
                .bytes()
                .all(|b| b.is_ascii_graphic() && !matches!(b, b';' | b'=' | b',' | b'"' | b'\\'))
        {
            return Err(ForgeError::new(
                ERR_WEB_INVALID_CSRF_CONFIG,
                format!("invalid CSRF cookie_name '{}'", self.cookie_name),
            ));
        }
        if self.header_name.is_empty()
            || HeaderName::from_bytes(self.header_name.as_bytes()).is_err()
        {
            return Err(ForgeError::new(
                ERR_WEB_INVALID_CSRF_CONFIG,
                format!("invalid CSRF header_name '{}'", self.header_name),
            ));
        }
        if self.min_token_len == 0 {
            return Err(ForgeError::new(
                ERR_WEB_INVALID_CSRF_CONFIG,
                "CsrfConfig min_token_len must be at least 1",
            ));
        }
        for origin in &self.allowed_origins {
            validate_origin_entry(origin)?;
        }
        Ok(())
    }
}

fn validate_origin_entry(origin: &str) -> Result<()> {
    let trimmed = origin.trim();
    let valid_scheme = trimmed.starts_with("https://") || trimmed.starts_with("http://");
    if trimmed.is_empty() || !valid_scheme || trimmed.bytes().any(|b| b <= 0x20 || b >= 0x7F) {
        return Err(ForgeError::new(
            ERR_WEB_INVALID_CSRF_CONFIG,
            format!("invalid CSRF allowed origin '{origin}'"),
        ));
    }
    let after_scheme = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .unwrap_or("");
    if after_scheme.is_empty() || after_scheme.contains('/') || after_scheme.contains('?') {
        return Err(ForgeError::new(
            ERR_WEB_INVALID_CSRF_CONFIG,
            format!("CSRF allowed origin '{origin}' must not contain path or query components"),
        ));
    }
    Ok(())
}

#[derive(Debug)]
struct PreparedCsrf {
    config: CsrfConfig,
    header_name: HeaderName,
    normalized_allowed_origins: Vec<String>,
}

impl PreparedCsrf {
    fn from_config(config: CsrfConfig) -> Self {
        let header_name = HeaderName::from_bytes(config.header_name.as_bytes())
            .unwrap_or_else(|_| HeaderName::from_static(DEFAULT_CSRF_HEADER_NAME));
        let normalized_allowed_origins = config
            .allowed_origins
            .iter()
            .map(|o| o.trim().trim_end_matches('/').to_ascii_lowercase())
            .collect();
        Self {
            config,
            header_name,
            normalized_allowed_origins,
        }
    }

    fn is_exempt(&self, path: &str) -> bool {
        self.config.exempt_paths.iter().any(|p| p == path)
    }

    fn validate_request(&self, req: &HttpRequest) -> core::result::Result<(), &'static str> {
        if is_safe_method(req.method()) || self.is_exempt(req.path()) {
            return Ok(());
        }

        if self.config.strict_origin_validation {
            self.validate_origin_and_fetch_site(req)?;
        }

        let header_token = self.extract_header_token(req)?;
        let cookie_token = self.extract_cookie_token(req)?;

        if header_token.is_empty() || cookie_token.is_empty() {
            return Err("CSRF token must not be empty");
        }
        if header_token.len() < self.config.min_token_len
            || cookie_token.len() < self.config.min_token_len
        {
            return Err("CSRF token does not meet minimum length requirement");
        }
        if !constant_time_eq(header_token.as_bytes(), cookie_token.as_bytes()) {
            return Err("CSRF token mismatch between header and cookie");
        }
        Ok(())
    }

    fn extract_header_token<'a>(
        &self,
        req: &'a HttpRequest,
    ) -> core::result::Result<&'a str, &'static str> {
        let mut values = req.headers().get_all(&self.header_name).iter();
        let Some(first) = values.next() else {
            return Err("missing CSRF token header");
        };
        if values.next().is_some() {
            return Err("multiple CSRF token headers are not permitted");
        }
        let raw = first
            .to_str()
            .map_err(|_| "CSRF token header is not valid ASCII/UTF-8")?;
        if raw.is_empty() {
            return Err("CSRF token header must not be empty");
        }
        Ok(raw)
    }

    fn extract_cookie_token(
        &self,
        req: &HttpRequest,
    ) -> core::result::Result<String, &'static str> {
        let mut matched: Option<String> = None;
        for header_val in req.headers().get_all(header::COOKIE) {
            let raw = header_val
                .to_str()
                .map_err(|_| "Cookie header is not valid ASCII/UTF-8")?;
            let cookies = parse_cookie_header(raw).map_err(|_| "malformed Cookie header")?;
            for cookie in cookies {
                if cookie.name == self.config.cookie_name {
                    if matched.is_some() {
                        return Err("duplicate CSRF cookies are not permitted");
                    }
                    matched = Some(cookie.value);
                }
            }
        }
        match matched {
            Some(tok) if !tok.is_empty() => Ok(tok),
            Some(_) => Err("CSRF cookie token must not be empty"),
            None => Err("missing CSRF token cookie"),
        }
    }

    fn validate_origin_and_fetch_site(
        &self,
        req: &HttpRequest,
    ) -> core::result::Result<(), &'static str> {
        let fetch_site = req.header(HEADER_SEC_FETCH_SITE).map(str::trim);
        let origin = req.header("origin").map(str::trim);

        if fetch_site.is_none() && origin.is_none() {
            return Err("strict CSRF policy requires Origin or Sec-Fetch-Site header");
        }

        if let Some(raw_origin) = origin {
            let normalized = raw_origin.trim_end_matches('/').to_ascii_lowercase();
            if !self.is_origin_allowed(&normalized, req) {
                return Err("Origin header is not permitted by CSRF policy");
            }
        }

        if let Some(site) = fetch_site {
            if site.eq_ignore_ascii_case("same-origin") || site.eq_ignore_ascii_case("none") {
                return Ok(());
            }
            if site.eq_ignore_ascii_case("same-site") || site.eq_ignore_ascii_case("cross-site") {
                // Allow cross-site/same-site only when an explicit allowlisted Origin matched above.
                let origin_explicitly_allowlisted = origin.is_some_and(|raw| {
                    let norm = raw.trim_end_matches('/').to_ascii_lowercase();
                    self.normalized_allowed_origins.iter().any(|a| a == &norm)
                });
                if !origin_explicitly_allowlisted {
                    return Err(
                        "Sec-Fetch-Site header rejected cross-origin state-changing request",
                    );
                }
                return Ok(());
            }
            return Err("unrecognized Sec-Fetch-Site header value");
        }

        Ok(())
    }

    fn is_origin_allowed(&self, normalized_origin: &str, req: &HttpRequest) -> bool {
        if self
            .normalized_allowed_origins
            .iter()
            .any(|allowed| allowed == normalized_origin)
        {
            return true;
        }
        if !self.normalized_allowed_origins.is_empty() {
            return false;
        }
        // When no explicit allowlist is configured, allow exact same-host Origin matching `Host`.
        let Some(host) = req.header("host").map(|h| h.trim().to_ascii_lowercase()) else {
            return false;
        };
        normalized_origin == format!("https://{host}")
            || normalized_origin == format!("http://{host}")
    }

    fn forbidden_response(req: &HttpRequest, detail: &str) -> HttpResponse {
        ProblemDetails::forbidden(detail)
            .with_type(CSRF_PROBLEM_TYPE)
            .with_instance(req.path())
            .with_trace_from_headers(req.headers())
            .into_response_lossy()
    }
}

fn is_safe_method(method: &Method) -> bool {
    matches!(
        *method,
        Method::GET | Method::HEAD | Method::OPTIONS | Method::TRACE
    )
}

/// Composable Tower [`Layer`] enforcing Double-Submit Cookie CSRF protection
/// and optional strict `Origin` / `Sec-Fetch-Site` verification.
#[derive(Debug, Clone)]
pub struct CsrfMiddleware {
    inner: Arc<PreparedCsrf>,
}

impl Default for CsrfMiddleware {
    fn default() -> Self {
        Self::new(CsrfConfig::default())
    }
}

impl CsrfMiddleware {
    /// Creates a [`CsrfMiddleware`] from `config`.
    pub fn new(config: CsrfConfig) -> Self {
        Self {
            inner: Arc::new(PreparedCsrf::from_config(config)),
        }
    }

    /// Validates `config` and constructs a [`CsrfMiddleware`].
    ///
    /// # Errors
    ///
    /// Returns [`ERR_WEB_INVALID_CSRF_CONFIG`] if `config` contains invalid
    /// cookie/header names, zero `min_token_len`, or malformed allowed origins.
    pub fn try_new(config: CsrfConfig) -> Result<Self> {
        config.validate()?;
        Ok(Self::new(config))
    }

    /// Returns a reference to the active [`CsrfConfig`].
    pub fn config(&self) -> &CsrfConfig {
        &self.inner.config
    }
}

impl<S> Layer<S> for CsrfMiddleware {
    type Service = CsrfService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        CsrfService {
            inner,
            prepared: Arc::clone(&self.inner),
        }
    }
}

/// Tower [`Service`] produced by [`CsrfMiddleware`].
#[derive(Debug, Clone)]
pub struct CsrfService<S> {
    inner: S,
    prepared: Arc<PreparedCsrf>,
}

impl<S> Service<HttpRequest> for CsrfService<S>
where
    S: Service<HttpRequest, Response = HttpResponse, Error = ForgeError> + Clone + Send + 'static,
    S::Future: Send + 'static,
{
    type Response = HttpResponse;
    type Error = ForgeError;
    type Future = BoxHttpFuture;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<()>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: HttpRequest) -> Self::Future {
        if let Err(reason) = self.prepared.validate_request(&req) {
            let resp = PreparedCsrf::forbidden_response(&req, reason);
            return Box::pin(async move { Ok(resp) });
        }

        let clone = self.inner.clone();
        let mut inner = std::mem::replace(&mut self.inner, clone);
        Box::pin(async move { inner.call(req).await })
    }
}

#[cfg(test)]
mod tests {
    use forge_http::StatusCode;
    use serde_json::Value;
    use tower::{ServiceBuilder, ServiceExt, service_fn};

    use crate::validation::CONTENT_TYPE_PROBLEM_JSON;

    use super::*;

    #[test]
    fn constant_time_eq_compares_equal_and_unequal_slices() {
        assert!(constant_time_eq(
            b"csrf-demo-token-01",
            b"csrf-demo-token-01"
        ));
        assert!(!constant_time_eq(
            b"csrf-demo-token-01",
            b"csrf-demo-token-02"
        ));
        assert!(!constant_time_eq(b"short", b"longer-value"));
        assert!(constant_time_eq(b"", b""));
    }

    #[tokio::test]
    async fn double_submit_csrf_allows_safe_methods_and_matching_tokens_and_rejects_invalid()
    -> Result<()> {
        let base = service_fn(|req: HttpRequest| async move {
            Ok::<HttpResponse, ForgeError>(HttpResponse::text(
                StatusCode::OK,
                format!("ok:{}:{}", req.method(), req.path()),
            ))
        });

        let mut svc = ServiceBuilder::new()
            .layer(CsrfMiddleware::try_new(CsrfConfig::new())?)
            .service(base);

        // Safe methods pass through without CSRF cookie or header.
        for method in [Method::GET, Method::HEAD, Method::OPTIONS] {
            let req = HttpRequest::builder(method, "/api/items")?;
            let resp = svc.ready().await?.call(req).await?;
            assert_eq!(resp.status(), StatusCode::OK);
        }

        // State-changing POST without token -> 403 RFC 9457 ProblemDetails
        let missing = HttpRequest::builder(Method::POST, "/api/items")?;
        let missing_resp = svc.ready().await?.call(missing).await?;
        assert_eq!(missing_resp.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            missing_resp.header("content-type"),
            Some(CONTENT_TYPE_PROBLEM_JSON)
        );
        let body: Value = missing_resp.json_body()?;
        assert_eq!(body["status"], 403);
        assert_eq!(body["type"], CSRF_PROBLEM_TYPE);
        assert_eq!(body["instance"], "/api/items");

        // Mismatched token -> 403
        let mismatch = HttpRequest::builder(Method::POST, "/api/items")?
            .try_with_header("cookie", "forge_csrf=demo-csrf-value-aaa")?
            .try_with_header("x-csrf-token", "demo-csrf-value-bbb")?;
        let mismatch_resp = svc.ready().await?.call(mismatch).await?;
        assert_eq!(mismatch_resp.status(), StatusCode::FORBIDDEN);

        // Empty token -> 403
        let empty = HttpRequest::builder(Method::DELETE, "/api/items/1")?
            .try_with_header("cookie", "forge_csrf=")?
            .try_with_header("x-csrf-token", "")?;
        let empty_resp = svc.ready().await?.call(empty).await?;
        assert_eq!(empty_resp.status(), StatusCode::FORBIDDEN);

        // Matching cookie + header -> 200 OK across POST/PUT/PATCH/DELETE
        for method in [Method::POST, Method::PUT, Method::PATCH, Method::DELETE] {
            let valid = HttpRequest::builder(method, "/api/items/1")?
                .try_with_header("cookie", "other=1; forge_csrf=demo-csrf-value-ok")?
                .try_with_header("x-csrf-token", "demo-csrf-value-ok")?;
            let resp = svc.ready().await?.call(valid).await?;
            assert_eq!(resp.status(), StatusCode::OK);
        }

        Ok(())
    }

    #[tokio::test]
    async fn strict_origin_and_sec_fetch_site_policy_enforces_same_origin_and_allowlist()
    -> Result<()> {
        let cfg = CsrfConfig::new()
            .with_strict_origin_validation(true)
            .with_allowed_origins(["https://app.forge.test"]);

        let base = service_fn(|_req: HttpRequest| async move {
            Ok::<HttpResponse, ForgeError>(HttpResponse::text(StatusCode::OK, "mutated"))
        });

        let mut svc = ServiceBuilder::new()
            .layer(CsrfMiddleware::try_new(cfg)?)
            .service(base);

        // Missing both Origin and Sec-Fetch-Site -> 403
        let no_origin = HttpRequest::builder(Method::POST, "/api/mutate")?
            .try_with_header("cookie", "forge_csrf=demo-token-123456")?
            .try_with_header("x-csrf-token", "demo-token-123456")?;
        assert_eq!(
            svc.ready().await?.call(no_origin).await?.status(),
            StatusCode::FORBIDDEN
        );

        // Cross-site with disallowed Origin -> 403
        let evil = HttpRequest::builder(Method::POST, "/api/mutate")?
            .try_with_header("cookie", "forge_csrf=demo-token-123456")?
            .try_with_header("x-csrf-token", "demo-token-123456")?
            .try_with_header("sec-fetch-site", "cross-site")?
            .try_with_header("origin", "https://attacker.example")?;
        assert_eq!(
            svc.ready().await?.call(evil).await?.status(),
            StatusCode::FORBIDDEN
        );

        // same-origin + allowlisted Origin -> 200 OK
        let good = HttpRequest::builder(Method::POST, "/api/mutate")?
            .try_with_header("cookie", "forge_csrf=demo-token-123456")?
            .try_with_header("x-csrf-token", "demo-token-123456")?
            .try_with_header("sec-fetch-site", "same-origin")?
            .try_with_header("origin", "https://app.forge.test")?;
        assert_eq!(
            svc.ready().await?.call(good).await?.status(),
            StatusCode::OK
        );

        Ok(())
    }
}
