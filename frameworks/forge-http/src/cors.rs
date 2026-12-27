//! Strict Cross-Origin Resource Sharing (CORS) policy and Tower middleware for
//! `forge-http`.
//!
//! [`CorsPolicy`] enforces explicit origin allowlists and rejects insecure
//! wildcard (`*`) + `allow_credentials = true` configurations during policy
//! construction with [`crate::ERR_HTTP_INVALID_CORS_POLICY`].

use core::task::{Context, Poll};
use std::collections::BTreeSet;
use std::sync::Arc;

use forge_foundation::{ForgeError, Result};
use http::header::{self, HeaderName, HeaderValue};
use http::{HeaderMap, Method, StatusCode};
use tower::{Layer, Service};

use crate::ERR_HTTP_INVALID_CORS_POLICY;
use crate::middleware::BoxHttpFuture;
use crate::types::{HttpRequest, HttpResponse};

const ACCESS_CONTROL_ALLOW_ORIGIN: &str = "access-control-allow-origin";
const ACCESS_CONTROL_ALLOW_METHODS: &str = "access-control-allow-methods";
const ACCESS_CONTROL_ALLOW_HEADERS: &str = "access-control-allow-headers";
const ACCESS_CONTROL_EXPOSE_HEADERS: &str = "access-control-expose-headers";
const ACCESS_CONTROL_ALLOW_CREDENTIALS: &str = "access-control-allow-credentials";
const ACCESS_CONTROL_MAX_AGE: &str = "access-control-max-age";
const ACCESS_CONTROL_REQUEST_METHOD: &str = "access-control-request-method";
const ACCESS_CONTROL_REQUEST_HEADERS: &str = "access-control-request-headers";

/// Validated Cross-Origin Resource Sharing (CORS) policy enforced by
/// [`CorsMiddleware`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CorsPolicy {
    allow_any_origin: bool,
    allowed_origins: BTreeSet<String>,
    allowed_methods: Vec<Method>,
    allow_any_header: bool,
    allowed_headers: Vec<String>,
    exposed_headers: Vec<String>,
    max_age_secs: Option<u64>,
    allow_credentials: bool,
}

impl CorsPolicy {
    /// Starts building a validated [`CorsPolicy`].
    pub fn builder() -> CorsPolicyBuilder {
        CorsPolicyBuilder::new()
    }

    /// Returns `true` if wildcard `*` origin matching is enabled.
    pub const fn allows_any_origin(&self) -> bool {
        self.allow_any_origin
    }

    /// Returns the explicit origin allowlist.
    pub const fn allowed_origins(&self) -> &BTreeSet<String> {
        &self.allowed_origins
    }

    /// Returns the allowed HTTP methods for cross-origin requests.
    pub fn allowed_methods(&self) -> &[Method] {
        &self.allowed_methods
    }

    /// Returns the allowed request header names.
    pub fn allowed_headers(&self) -> &[String] {
        &self.allowed_headers
    }

    /// Returns the response header names exposed to browsers.
    pub fn exposed_headers(&self) -> &[String] {
        &self.exposed_headers
    }

    /// Returns the optional preflight cache duration in seconds.
    pub const fn max_age_secs(&self) -> Option<u64> {
        self.max_age_secs
    }

    /// Returns whether `Access-Control-Allow-Credentials: true` is emitted.
    pub const fn allow_credentials(&self) -> bool {
        self.allow_credentials
    }

    /// Resolves the `Access-Control-Allow-Origin` header value for `origin`,
    /// returning `None` if `origin` is not permitted by this policy.
    pub fn match_origin<'a>(&self, origin: &'a str) -> Option<&'a str> {
        if self.allow_any_origin {
            Some("*")
        } else if self.allowed_origins.contains(origin) {
            Some(origin)
        } else {
            None
        }
    }

    fn is_method_allowed(&self, method: &Method) -> bool {
        self.allowed_methods.iter().any(|m| m == method)
    }

    fn are_request_headers_allowed(&self, requested: &str) -> bool {
        if self.allow_any_header {
            return true;
        }
        for raw_name in requested.split(',') {
            let trimmed = raw_name.trim();
            if trimmed.is_empty() {
                continue;
            }
            if !self
                .allowed_headers
                .iter()
                .any(|allowed| allowed.eq_ignore_ascii_case(trimmed))
            {
                return false;
            }
        }
        true
    }

    fn methods_header_value(&self) -> Option<HeaderValue> {
        let joined = self
            .allowed_methods
            .iter()
            .map(Method::as_str)
            .collect::<Vec<_>>()
            .join(", ");
        HeaderValue::from_str(&joined).ok()
    }

    fn allowed_headers_value(&self) -> Option<HeaderValue> {
        if self.allow_any_header {
            return Some(HeaderValue::from_static("*"));
        }
        if self.allowed_headers.is_empty() {
            return None;
        }
        HeaderValue::from_str(&self.allowed_headers.join(", ")).ok()
    }

    fn exposed_headers_value(&self) -> Option<HeaderValue> {
        if self.exposed_headers.is_empty() {
            return None;
        }
        HeaderValue::from_str(&self.exposed_headers.join(", ")).ok()
    }
}

/// Fluent builder for constructing a validated [`CorsPolicy`].
#[derive(Debug, Clone, Default)]
pub struct CorsPolicyBuilder {
    origins: Vec<String>,
    methods: Vec<Method>,
    headers: Vec<String>,
    exposed_headers: Vec<String>,
    max_age_secs: Option<u64>,
    allow_credentials: bool,
}

impl CorsPolicyBuilder {
    /// Creates an empty [`CorsPolicyBuilder`] with safe defaults (no allowed
    /// origins, `allow_credentials = false`).
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a single allowed origin (for example `"https://app.example.com"` or `"*"`).
    #[must_use]
    pub fn allow_origin(mut self, origin: impl Into<String>) -> Self {
        self.origins.push(origin.into());
        self
    }

    /// Adds multiple allowed origins.
    #[must_use]
    pub fn allow_origins<I, S>(mut self, origins: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.origins.extend(origins.into_iter().map(Into::into));
        self
    }

    /// Allows any origin (`*`).
    ///
    /// Note: combining [`Self::allow_any_origin`] with
    /// [`Self::allow_credentials`] (`true`) is rejected by [`Self::build`] with
    /// [`ERR_HTTP_INVALID_CORS_POLICY`].
    #[must_use]
    pub fn allow_any_origin(mut self) -> Self {
        self.origins.push(String::from("*"));
        self
    }

    /// Adds an allowed HTTP [`Method`].
    #[must_use]
    pub fn allow_method(mut self, method: Method) -> Self {
        self.methods.push(method);
        self
    }

    /// Adds multiple allowed HTTP [`Method`]s.
    #[must_use]
    pub fn allow_methods<I>(mut self, methods: I) -> Self
    where
        I: IntoIterator<Item = Method>,
    {
        self.methods.extend(methods);
        self
    }

    /// Adds an allowed request header name (or `"*"` when credentials are disabled).
    #[must_use]
    pub fn allow_header(mut self, header: impl Into<String>) -> Self {
        self.headers.push(header.into());
        self
    }

    /// Adds multiple allowed request header names.
    #[must_use]
    pub fn allow_headers<I, S>(mut self, headers: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.headers.extend(headers.into_iter().map(Into::into));
        self
    }

    /// Adds a response header name exposed to cross-origin browsers.
    #[must_use]
    pub fn expose_header(mut self, header: impl Into<String>) -> Self {
        self.exposed_headers.push(header.into());
        self
    }

    /// Adds multiple exposed response header names.
    #[must_use]
    pub fn expose_headers<I, S>(mut self, headers: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.exposed_headers
            .extend(headers.into_iter().map(Into::into));
        self
    }

    /// Sets `Access-Control-Max-Age` (in seconds) returned on preflight responses.
    #[must_use]
    pub const fn max_age_secs(mut self, secs: u64) -> Self {
        self.max_age_secs = Some(secs);
        self
    }

    /// Sets whether `Access-Control-Allow-Credentials: true` is allowed.
    #[must_use]
    pub const fn allow_credentials(mut self, allow: bool) -> Self {
        self.allow_credentials = allow;
        self
    }

    /// Validates all configured CORS settings and constructs a [`CorsPolicy`].
    ///
    /// # Errors
    ///
    /// Returns [`ERR_HTTP_INVALID_CORS_POLICY`] if:
    /// - Wildcard `*` origin is combined with `allow_credentials = true`.
    /// - Wildcard `*` request or exposed header is combined with `allow_credentials = true`.
    /// - Any origin, allowed header, or exposed header is empty or contains
    ///   invalid HTTP header characters (such as CR/LF control bytes).
    pub fn build(self) -> Result<CorsPolicy> {
        let (allow_any_origin, allowed_origins) =
            parse_allowed_origins(self.origins, self.allow_credentials)?;
        let (allow_any_header, allowed_headers) =
            parse_allowed_headers(self.headers, self.allow_credentials)?;
        let exposed_headers = parse_exposed_headers(self.exposed_headers, self.allow_credentials)?;
        let allowed_methods = normalize_allowed_methods(self.methods);

        Ok(CorsPolicy {
            allow_any_origin,
            allowed_origins,
            allowed_methods,
            allow_any_header,
            allowed_headers,
            exposed_headers,
            max_age_secs: self.max_age_secs,
            allow_credentials: self.allow_credentials,
        })
    }
}

fn parse_allowed_origins(
    origins: Vec<String>,
    allow_credentials: bool,
) -> Result<(bool, BTreeSet<String>)> {
    let mut allow_any_origin = false;
    let mut allowed_origins = BTreeSet::new();

    for raw_origin in origins {
        let trimmed = raw_origin.trim();
        if trimmed.is_empty() {
            return Err(ForgeError::new(
                ERR_HTTP_INVALID_CORS_POLICY,
                "CORS allowed origin must not be empty",
            ));
        }
        if trimmed == "*" {
            allow_any_origin = true;
            continue;
        }
        HeaderValue::from_str(trimmed).map_err(|err| {
            ForgeError::new(
                ERR_HTTP_INVALID_CORS_POLICY,
                format!("invalid CORS origin value '{trimmed}'"),
            )
            .with_source(err)
        })?;
        allowed_origins.insert(trimmed.to_owned());
    }

    if allow_any_origin && allow_credentials {
        return Err(ForgeError::new(
            ERR_HTTP_INVALID_CORS_POLICY,
            "CORS policy cannot combine wildcard '*' origin with allow_credentials = true",
        ));
    }

    Ok((allow_any_origin, allowed_origins))
}

fn parse_allowed_headers(
    headers: Vec<String>,
    allow_credentials: bool,
) -> Result<(bool, Vec<String>)> {
    let mut allow_any_header = false;
    let mut allowed_headers = Vec::new();

    for raw_hdr in headers {
        let trimmed = raw_hdr.trim();
        if trimmed.is_empty() {
            return Err(ForgeError::new(
                ERR_HTTP_INVALID_CORS_POLICY,
                "CORS allowed header name must not be empty",
            ));
        }
        if trimmed == "*" {
            if allow_credentials {
                return Err(ForgeError::new(
                    ERR_HTTP_INVALID_CORS_POLICY,
                    "CORS policy cannot combine wildcard '*' allowed header with allow_credentials = true",
                ));
            }
            allow_any_header = true;
            continue;
        }
        let normalized = validate_header_token(trimmed, "allowed")?;
        if !allowed_headers
            .iter()
            .any(|existing: &String| existing.eq_ignore_ascii_case(&normalized))
        {
            allowed_headers.push(normalized);
        }
    }

    Ok((allow_any_header, allowed_headers))
}

fn parse_exposed_headers(headers: Vec<String>, allow_credentials: bool) -> Result<Vec<String>> {
    let mut exposed_headers = Vec::new();
    for raw_hdr in headers {
        let trimmed = raw_hdr.trim();
        if trimmed.is_empty() {
            return Err(ForgeError::new(
                ERR_HTTP_INVALID_CORS_POLICY,
                "CORS exposed header name must not be empty",
            ));
        }
        if trimmed == "*" && allow_credentials {
            return Err(ForgeError::new(
                ERR_HTTP_INVALID_CORS_POLICY,
                "CORS policy cannot combine wildcard '*' exposed header with allow_credentials = true",
            ));
        }
        let normalized = if trimmed == "*" {
            String::from("*")
        } else {
            validate_header_token(trimmed, "exposed")?
        };
        if !exposed_headers
            .iter()
            .any(|existing: &String| existing.eq_ignore_ascii_case(&normalized))
        {
            exposed_headers.push(normalized);
        }
    }
    Ok(exposed_headers)
}

fn normalize_allowed_methods(methods: Vec<Method>) -> Vec<Method> {
    if methods.is_empty() {
        return vec![
            Method::GET,
            Method::POST,
            Method::PUT,
            Method::DELETE,
            Method::OPTIONS,
        ];
    }
    let mut deduped = Vec::with_capacity(methods.len());
    for method in methods {
        if !deduped.contains(&method) {
            deduped.push(method);
        }
    }
    deduped
}

fn validate_header_token(name: &str, kind: &str) -> Result<String> {
    let parsed = HeaderName::from_bytes(name.as_bytes()).map_err(|err| {
        ForgeError::new(
            ERR_HTTP_INVALID_CORS_POLICY,
            format!("invalid CORS {kind} header name '{name}'"),
        )
        .with_source(err)
    })?;
    Ok(parsed.as_str().to_owned())
}

/// Tower [`Layer`] enforcing a validated [`CorsPolicy`] on incoming HTTP
/// requests, including `OPTIONS` preflight negotiation and response header
/// decoration.
#[derive(Debug, Clone)]
pub struct CorsMiddleware {
    policy: Arc<CorsPolicy>,
}

impl CorsMiddleware {
    /// Creates a new [`CorsMiddleware`] backed by `policy`.
    pub fn new(policy: CorsPolicy) -> Self {
        Self {
            policy: Arc::new(policy),
        }
    }

    /// Returns a reference to the underlying [`CorsPolicy`].
    pub fn policy(&self) -> &CorsPolicy {
        &self.policy
    }
}

impl<S> Layer<S> for CorsMiddleware {
    type Service = CorsService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        CorsService {
            inner,
            policy: Arc::clone(&self.policy),
        }
    }
}

/// Tower [`Service`] produced by [`CorsMiddleware`].
#[derive(Debug, Clone)]
pub struct CorsService<S> {
    inner: S,
    policy: Arc<CorsPolicy>,
}

impl<S> Service<HttpRequest> for CorsService<S>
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
        let origin = req.header(header::ORIGIN.as_str()).map(ToOwned::to_owned);
        let policy = Arc::clone(&self.policy);

        // Handle CORS OPTIONS preflight before routing or inner handlers execute.
        if let Some(ref origin_val) = origin
            && *req.method() == Method::OPTIONS
            && req.header(ACCESS_CONTROL_REQUEST_METHOD).is_some()
        {
            let requested_method = req
                .header(ACCESS_CONTROL_REQUEST_METHOD)
                .map(ToOwned::to_owned);
            let requested_headers = req
                .header(ACCESS_CONTROL_REQUEST_HEADERS)
                .map(ToOwned::to_owned);
            let resp = handle_preflight(
                &policy,
                origin_val,
                requested_method.as_deref(),
                requested_headers.as_deref(),
            );
            return Box::pin(async move { Ok(resp) });
        }

        let clone = self.inner.clone();
        let mut inner = std::mem::replace(&mut self.inner, clone);

        Box::pin(async move {
            let mut resp = inner.call(req).await?;
            if let Some(origin_val) = origin {
                apply_actual_cors_headers(&policy, &origin_val, resp.headers_mut());
            }
            Ok(resp)
        })
    }
}

fn handle_preflight(
    policy: &CorsPolicy,
    origin: &str,
    requested_method: Option<&str>,
    requested_headers: Option<&str>,
) -> HttpResponse {
    let Some(allowed_origin) = policy.match_origin(origin) else {
        let err = ForgeError::new(
            ERR_HTTP_INVALID_CORS_POLICY,
            format!("CORS preflight rejected: origin '{origin}' is not allowed"),
        )
        .with_context(origin);
        let mut resp = HttpResponse::problem_json_with_status(StatusCode::FORBIDDEN, &err);
        append_vary_origin(resp.headers_mut());
        return resp;
    };

    if let Some(raw_method) = requested_method {
        let Ok(parsed_method) = Method::from_bytes(raw_method.trim().as_bytes()) else {
            let err = ForgeError::new(
                ERR_HTTP_INVALID_CORS_POLICY,
                format!("CORS preflight rejected: invalid method '{raw_method}'"),
            );
            let mut resp = HttpResponse::problem_json_with_status(StatusCode::FORBIDDEN, &err);
            append_vary_origin(resp.headers_mut());
            return resp;
        };
        if !policy.is_method_allowed(&parsed_method) {
            let err = ForgeError::new(
                ERR_HTTP_INVALID_CORS_POLICY,
                format!("CORS preflight rejected: method '{parsed_method}' is not allowed"),
            );
            let mut resp = HttpResponse::problem_json_with_status(StatusCode::FORBIDDEN, &err);
            append_vary_origin(resp.headers_mut());
            return resp;
        }
    }

    if let Some(req_hdrs) = requested_headers
        && !policy.are_request_headers_allowed(req_hdrs)
    {
        let err = ForgeError::new(
            ERR_HTTP_INVALID_CORS_POLICY,
            "CORS preflight rejected: one or more requested headers are not allowed",
        );
        let mut resp = HttpResponse::problem_json_with_status(StatusCode::FORBIDDEN, &err);
        append_vary_origin(resp.headers_mut());
        return resp;
    }

    let mut resp = HttpResponse::new(StatusCode::NO_CONTENT);
    let headers = resp.headers_mut();
    if let Ok(origin_hdr) = HeaderValue::from_str(allowed_origin) {
        headers.insert(
            HeaderName::from_static(ACCESS_CONTROL_ALLOW_ORIGIN),
            origin_hdr,
        );
    }
    if let Some(methods_val) = policy.methods_header_value() {
        headers.insert(
            HeaderName::from_static(ACCESS_CONTROL_ALLOW_METHODS),
            methods_val,
        );
    }
    if let Some(allowed_hdrs) = policy.allowed_headers_value() {
        headers.insert(
            HeaderName::from_static(ACCESS_CONTROL_ALLOW_HEADERS),
            allowed_hdrs,
        );
    }
    if policy.allow_credentials() {
        headers.insert(
            HeaderName::from_static(ACCESS_CONTROL_ALLOW_CREDENTIALS),
            HeaderValue::from_static("true"),
        );
    }
    if let Some(max_age) = policy.max_age_secs()
        && let Ok(val) = HeaderValue::from_str(&max_age.to_string())
    {
        headers.insert(HeaderName::from_static(ACCESS_CONTROL_MAX_AGE), val);
    }
    append_vary_origin(headers);
    resp
}

fn apply_actual_cors_headers(policy: &CorsPolicy, origin: &str, headers: &mut HeaderMap) {
    append_vary_origin(headers);
    if let Some(allowed_origin) = policy.match_origin(origin) {
        if let Ok(origin_hdr) = HeaderValue::from_str(allowed_origin) {
            headers.insert(
                HeaderName::from_static(ACCESS_CONTROL_ALLOW_ORIGIN),
                origin_hdr,
            );
        }
        if policy.allow_credentials() {
            headers.insert(
                HeaderName::from_static(ACCESS_CONTROL_ALLOW_CREDENTIALS),
                HeaderValue::from_static("true"),
            );
        }
        if let Some(exposed) = policy.exposed_headers_value() {
            headers.insert(
                HeaderName::from_static(ACCESS_CONTROL_EXPOSE_HEADERS),
                exposed,
            );
        }
    } else {
        // Explicitly ensure CORS allow headers are omitted for disallowed origins.
        headers.remove(HeaderName::from_static(ACCESS_CONTROL_ALLOW_ORIGIN));
        headers.remove(HeaderName::from_static(ACCESS_CONTROL_ALLOW_CREDENTIALS));
    }
}

fn append_vary_origin(headers: &mut HeaderMap) {
    if let Some(existing) = headers.get(header::VARY).and_then(|v| v.to_str().ok()) {
        if existing
            .split(',')
            .any(|token| token.trim().eq_ignore_ascii_case("origin"))
        {
            return;
        }
        let combined = format!("{existing}, Origin");
        if let Ok(val) = HeaderValue::from_str(&combined) {
            headers.insert(header::VARY, val);
        }
    } else {
        headers.insert(header::VARY, HeaderValue::from_static("Origin"));
    }
}

#[cfg(test)]
mod tests {
    use tower::{ServiceBuilder, ServiceExt, service_fn};

    use super::*;

    #[test]
    fn rejects_wildcard_origin_combined_with_allow_credentials() {
        let err = CorsPolicy::builder()
            .allow_any_origin()
            .allow_credentials(true)
            .build();
        assert!(matches!(
            err,
            Err(e) if e.code() == ERR_HTTP_INVALID_CORS_POLICY
        ));

        let err_explicit_star = CorsPolicy::builder()
            .allow_origin("*")
            .allow_credentials(true)
            .build();
        assert!(matches!(
            err_explicit_star,
            Err(e) if e.code() == ERR_HTTP_INVALID_CORS_POLICY
        ));

        let err_wildcard_header = CorsPolicy::builder()
            .allow_origin("https://app.forge.local")
            .allow_header("*")
            .allow_credentials(true)
            .build();
        assert!(matches!(
            err_wildcard_header,
            Err(e) if e.code() == ERR_HTTP_INVALID_CORS_POLICY
        ));
    }

    #[tokio::test]
    async fn preflight_and_actual_requests_enforce_strict_origin_allowlist() -> Result<()> {
        let policy = CorsPolicy::builder()
            .allow_origin("https://app.forge.local")
            .allow_methods([Method::GET, Method::POST])
            .allow_headers(["content-type", "authorization"])
            .expose_header("x-request-id")
            .max_age_secs(300)
            .allow_credentials(true)
            .build()?;

        let base = service_fn(|_req: HttpRequest| async {
            Ok::<HttpResponse, ForgeError>(HttpResponse::text(StatusCode::OK, "ok"))
        });
        let mut svc = ServiceBuilder::new()
            .layer(CorsMiddleware::new(policy))
            .service(base);

        // 1. Allowed preflight -> 204 No Content with full headers + Vary: Origin
        let preflight = HttpRequest::builder(Method::OPTIONS, "/api/data")?
            .try_with_header("origin", "https://app.forge.local")?
            .try_with_header("access-control-request-method", "POST")?
            .try_with_header(
                "access-control-request-headers",
                "Content-Type, Authorization",
            )?;
        let resp = svc.ready().await?.call(preflight).await?;
        assert_eq!(resp.status(), StatusCode::NO_CONTENT);
        assert_eq!(
            resp.header("access-control-allow-origin"),
            Some("https://app.forge.local")
        );
        assert_eq!(
            resp.header("access-control-allow-methods"),
            Some("GET, POST")
        );
        assert_eq!(
            resp.header("access-control-allow-headers"),
            Some("content-type, authorization")
        );
        assert_eq!(
            resp.header("access-control-allow-credentials"),
            Some("true")
        );
        assert_eq!(resp.header("access-control-max-age"), Some("300"));
        assert_eq!(resp.header("vary"), Some("Origin"));

        // 2. Disallowed origin preflight -> 403 Forbidden and no Allow-Origin header
        let bad_preflight = HttpRequest::builder(Method::OPTIONS, "/api/data")?
            .try_with_header("origin", "https://evil.example")?
            .try_with_header("access-control-request-method", "GET")?;
        let bad_resp = svc.ready().await?.call(bad_preflight).await?;
        assert_eq!(bad_resp.status(), StatusCode::FORBIDDEN);
        assert!(bad_resp.header("access-control-allow-origin").is_none());
        assert_eq!(bad_resp.header("vary"), Some("Origin"));

        // 3. Allowed actual request -> Access-Control-Allow-Origin + Expose + Credentials + Vary
        let allowed_req =
            HttpRequest::get("/api/data")?.try_with_header("origin", "https://app.forge.local")?;
        let allowed_resp = svc.ready().await?.call(allowed_req).await?;
        assert_eq!(allowed_resp.status(), StatusCode::OK);
        assert_eq!(
            allowed_resp.header("access-control-allow-origin"),
            Some("https://app.forge.local")
        );
        assert_eq!(
            allowed_resp.header("access-control-allow-credentials"),
            Some("true")
        );
        assert_eq!(
            allowed_resp.header("access-control-expose-headers"),
            Some("x-request-id")
        );
        assert_eq!(allowed_resp.header("vary"), Some("Origin"));

        // 4. Disallowed actual request -> omits Access-Control-Allow-Origin, keeps Vary: Origin
        let disallowed_req =
            HttpRequest::get("/api/data")?.try_with_header("origin", "https://evil.example")?;
        let disallowed_resp = svc.ready().await?.call(disallowed_req).await?;
        assert_eq!(disallowed_resp.status(), StatusCode::OK);
        assert!(
            disallowed_resp
                .header("access-control-allow-origin")
                .is_none()
        );
        assert!(
            disallowed_resp
                .header("access-control-allow-credentials")
                .is_none()
        );
        assert_eq!(disallowed_resp.header("vary"), Some("Origin"));
        Ok(())
    }

    #[tokio::test]
    async fn wildcard_origin_without_credentials_succeeds() -> Result<()> {
        let policy = CorsPolicy::builder()
            .allow_any_origin()
            .allow_method(Method::GET)
            .build()?;

        let base = service_fn(|_req: HttpRequest| async {
            Ok::<HttpResponse, ForgeError>(HttpResponse::text(StatusCode::OK, "public"))
        });
        let mut svc = ServiceBuilder::new()
            .layer(CorsMiddleware::new(policy))
            .service(base);

        let req =
            HttpRequest::get("/public")?.try_with_header("origin", "https://any-client.example")?;
        let resp = svc.ready().await?.call(req).await?;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.header("access-control-allow-origin"), Some("*"));
        assert!(resp.header("access-control-allow-credentials").is_none());
        assert_eq!(resp.header("vary"), Some("Origin"));
        Ok(())
    }
}
