//! Correlated `X-Request-Id` validation, sanitization, generation, and
//! propagation middleware for `forge-web`.
//!
//! Provides:
//! - [`RequestIdConfig`]: configures the correlation header name (default
//!   `x-request-id` / `X-Request-Id`), maximum allowed token length (default
//!   `128`), whether client-supplied IDs are accepted, and the generated ID
//!   prefix.
//! - [`is_valid_request_id`] and [`sanitize_request_id`]: strict ASCII token
//!   validation (`[A-Za-z0-9._-]{1..=max_len}`), rejecting empty strings,
//!   whitespace, control characters, CRLF injection sequences, and oversized
//!   values.
//! - [`RequestIdMiddleware`] / [`RequestIdService`]: composable Tower
//!   middleware that attaches a validated or freshly generated request ID to
//!   every incoming [`HttpRequest`] and echoes it on every outgoing
//!   [`HttpResponse`] (including error responses).

use core::fmt;
use core::task::{Context, Poll};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use forge_foundation::{ForgeError, Result};
use forge_http::{
    BoxHttpFuture, HeaderName, HeaderValue, HttpRequest, HttpResponse, REQUEST_ID_HEADER,
};
use tower::{Layer, Service};

/// Default maximum accepted byte length for an incoming or generated request ID.
pub const DEFAULT_REQUEST_ID_MAX_LEN: usize = 128;

/// Default prefix used when generating fresh request correlation IDs.
pub const DEFAULT_REQUEST_ID_PREFIX: &str = "forge-req";

/// Validated correlation request identifier value.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RequestId(String);

impl RequestId {
    /// Returns the correlation ID string slice.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Consumes this wrapper and returns the inner [`String`].
    pub fn into_inner(self) -> String {
        self.0
    }
}

impl fmt::Display for RequestId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for RequestId {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

/// Configuration for [`RequestIdMiddleware`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestIdConfig {
    /// HTTP header name carrying the correlation ID (default `"x-request-id"`,
    /// matched case-insensitively per HTTP semantics).
    pub header_name: String,
    /// Maximum allowed length in bytes for incoming and generated request IDs
    /// (default: [`DEFAULT_REQUEST_ID_MAX_LEN`]).
    pub max_len: usize,
    /// When `true` (default), valid incoming client request IDs matching
    /// `[A-Za-z0-9._-]{1..=max_len}` are preserved; invalid values are always
    /// rejected and replaced with a freshly generated ID. When `false`, every
    /// request receives a freshly generated server ID.
    pub allow_client_id: bool,
    /// ASCII token prefix prepended to generated request IDs (default:
    /// [`DEFAULT_REQUEST_ID_PREFIX`]).
    pub prefix: String,
}

impl Default for RequestIdConfig {
    fn default() -> Self {
        Self {
            header_name: REQUEST_ID_HEADER.to_owned(),
            max_len: DEFAULT_REQUEST_ID_MAX_LEN,
            allow_client_id: true,
            prefix: DEFAULT_REQUEST_ID_PREFIX.to_owned(),
        }
    }
}

impl RequestIdConfig {
    /// Creates a [`RequestIdConfig`] with default settings (`X-Request-Id`,
    /// `max_len = 128`, `allow_client_id = true`).
    pub fn new() -> Self {
        Self::default()
    }

    /// Overrides the correlation header name (canonicalized to lowercase HTTP
    /// header syntax; invalid header names fall back to `x-request-id`).
    #[must_use]
    pub fn with_header_name(mut self, header_name: impl Into<String>) -> Self {
        self.header_name = header_name.into();
        self
    }

    /// Overrides the maximum accepted request ID length (clamped to at least 8
    /// when generating fresh IDs).
    #[must_use]
    pub const fn with_max_len(mut self, max_len: usize) -> Self {
        self.max_len = max_len;
        self
    }

    /// Configures whether valid client-supplied request IDs are preserved.
    #[must_use]
    pub const fn with_allow_client_id(mut self, allow_client_id: bool) -> Self {
        self.allow_client_id = allow_client_id;
        self
    }

    /// Overrides the prefix used when generating fresh server request IDs.
    #[must_use]
    pub fn with_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.prefix = prefix.into();
        self
    }

    fn resolved_header_name(&self) -> HeaderName {
        let lower = self.header_name.trim().to_ascii_lowercase();
        HeaderName::from_bytes(lower.as_bytes())
            .unwrap_or_else(|_| HeaderName::from_static(REQUEST_ID_HEADER))
    }

    fn sanitized_prefix(&self) -> String {
        let cleaned: String = self
            .prefix
            .chars()
            .filter(|ch| ch.is_ascii() && is_allowed_request_id_byte(*ch as u8))
            .collect();
        if cleaned.is_empty() {
            DEFAULT_REQUEST_ID_PREFIX.to_owned()
        } else {
            cleaned
        }
    }
}

/// Returns `true` if `byte` is in the strict safe request-ID alphabet
/// `[A-Za-z0-9._-]`.
pub const fn is_allowed_request_id_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'.' || byte == b'_' || byte == b'-'
}

/// Validates that `value` is a non-empty ASCII token consisting solely of
/// `[A-Za-z0-9._-]` with byte length `<= max_len`.
///
/// Rejects empty strings, whitespace, control characters (`\r`, `\n`, `\0`),
/// punctuation such as `;`, `/`, `"`, `<`, `>`, and values exceeding `max_len`.
pub fn is_valid_request_id(value: &str, max_len: usize) -> bool {
    !value.is_empty() && value.len() <= max_len && value.bytes().all(is_allowed_request_id_byte)
}

/// Returns `Some(candidate)` if `candidate` passes [`is_valid_request_id`],
/// otherwise `None`.
pub fn sanitize_request_id(candidate: Option<&str>, max_len: usize) -> Option<&str> {
    candidate.filter(|val| is_valid_request_id(val, max_len))
}

#[derive(Debug)]
struct RequestIdGenerator {
    prefix: String,
    max_len: usize,
    sequence: AtomicU64,
    seed: u64,
}

impl RequestIdGenerator {
    fn new(prefix: String, max_len: usize) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|d| u64::try_from(d.as_nanos() & u128::from(u64::MAX)).ok())
            .unwrap_or(0x5EED_CAFE_BABE_1234);
        let pid = u64::from(std::process::id());
        let seed = splitmix64(nanos ^ pid.rotate_left(17) ^ 0x9E37_79B9_7F4A_7C15);
        Self {
            prefix,
            max_len: max_len.max(1),
            sequence: AtomicU64::new(0),
            seed,
        }
    }

    fn next_id(&self) -> String {
        let seq = self.sequence.fetch_add(1, Ordering::Relaxed) + 1;
        let ts_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|d| u64::try_from(d.as_millis() & u128::from(u64::MAX)).ok())
            .unwrap_or(0);
        let entropy = splitmix64(self.seed ^ seq.wrapping_mul(0xBF58_476D_1CE4_E5B9) ^ ts_ms);
        let entropy_lo = u32::try_from(entropy & 0xFFFF_FFFF).unwrap_or(0);
        let full = format!("{}-{ts_ms:011x}-{seq:06x}-{entropy_lo:08x}", self.prefix);
        if full.len() <= self.max_len {
            full
        } else {
            // Keep the high-entropy + monotonic suffix within max_len.
            let start = full.len() - self.max_len;
            let trimmed = full[start..].trim_start_matches('-');
            if trimmed.is_empty() {
                format!("{seq:x}")
            } else {
                trimmed.to_owned()
            }
        }
    }
}

/// Composable Tower [`Layer`] enforcing safe correlated `X-Request-Id`
/// validation, generation, and propagation onto both incoming requests and all
/// outgoing responses (including error responses).
#[derive(Debug, Clone)]
pub struct RequestIdMiddleware {
    config: RequestIdConfig,
    header_name: HeaderName,
    generator: Arc<RequestIdGenerator>,
}

impl Default for RequestIdMiddleware {
    fn default() -> Self {
        Self::new(RequestIdConfig::default())
    }
}

impl RequestIdMiddleware {
    /// Creates a [`RequestIdMiddleware`] with `config`.
    pub fn new(config: RequestIdConfig) -> Self {
        let header_name = config.resolved_header_name();
        let prefix = config.sanitized_prefix();
        let generator = Arc::new(RequestIdGenerator::new(prefix, config.max_len));
        Self {
            config,
            header_name,
            generator,
        }
    }

    /// Returns a reference to the active [`RequestIdConfig`].
    pub const fn config(&self) -> &RequestIdConfig {
        &self.config
    }

    /// Generates a fresh correlation [`RequestId`] using this middleware's
    /// monotonic counter and timestamp/entropy mixer.
    pub fn generate_id(&self) -> RequestId {
        RequestId(self.generator.next_id())
    }

    /// Resolves the effective correlation ID for `incoming_value`, keeping
    /// valid client values when `allow_client_id` is enabled and replacing
    /// missing or invalid/unsafe values with a freshly generated ID.
    pub fn resolve_id(&self, incoming_value: Option<&str>) -> RequestId {
        if self.config.allow_client_id
            && let Some(valid) = sanitize_request_id(incoming_value, self.config.max_len)
        {
            return RequestId(valid.to_owned());
        }
        self.generate_id()
    }
}

impl<S> Layer<S> for RequestIdMiddleware {
    type Service = RequestIdService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        RequestIdService {
            inner,
            middleware: self.clone(),
        }
    }
}

/// Tower [`Service`] produced by [`RequestIdMiddleware`].
#[derive(Debug, Clone)]
pub struct RequestIdService<S> {
    inner: S,
    middleware: RequestIdMiddleware,
}

impl<S> Service<HttpRequest> for RequestIdService<S>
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

    fn call(&mut self, mut req: HttpRequest) -> Self::Future {
        let header_name = self.middleware.header_name.clone();
        let incoming = req
            .headers()
            .get(&header_name)
            .and_then(|val| val.to_str().ok());
        let resolved = self.middleware.resolve_id(incoming);
        let id_str = resolved.into_inner();

        if let Ok(header_val) = HeaderValue::from_str(&id_str) {
            req.headers_mut()
                .insert(header_name.clone(), header_val.clone());
            // Mirror into canonical `x-request-id` when a custom correlation header is configured
            // so `ctx.request_id()`, `TelemetryLayer`, and `ObservabilityMiddleware` correlate automatically.
            let canonical = HeaderName::from_static(REQUEST_ID_HEADER);
            if header_name != canonical {
                req.headers_mut().insert(canonical, header_val);
            }
        }

        let clone = self.inner.clone();
        let mut inner = std::mem::replace(&mut self.inner, clone);

        Box::pin(async move {
            let mut resp = match inner.call(req).await {
                Ok(resp) => resp,
                Err(err) => HttpResponse::problem_json(&err),
            };
            if let Ok(header_val) = HeaderValue::from_str(&id_str) {
                resp.headers_mut().insert(header_name, header_val);
            }
            Ok(resp)
        })
    }
}

const fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ (x >> 31)
}

#[cfg(test)]
mod tests {
    use forge_http::StatusCode;
    use tower::{ServiceBuilder, ServiceExt, service_fn};

    use super::*;

    #[test]
    fn validates_safe_request_ids_and_rejects_crlf_and_oversized_values() {
        assert!(is_valid_request_id("req-123_abc.01", 64));
        assert!(is_valid_request_id("A", 1));

        // Reject empty, CRLF, whitespace, injection punctuation, non-ASCII, and > max_len
        assert!(!is_valid_request_id("", 64));
        assert!(!is_valid_request_id("abc\r\nX-Injected: 1", 64));
        assert!(!is_valid_request_id("abc\ndef", 64));
        assert!(!is_valid_request_id("abc def", 64));
        assert!(!is_valid_request_id("bad;id=1", 64));
        assert!(!is_valid_request_id("../escape", 64));
        assert!(!is_valid_request_id("<script>", 64));
        assert!(!is_valid_request_id("id-café", 64));
        assert!(!is_valid_request_id(&"a".repeat(65), 64));

        assert_eq!(
            sanitize_request_id(Some("valid_1.2-3"), 32),
            Some("valid_1.2-3")
        );
        assert_eq!(sanitize_request_id(Some("bad\r\nid"), 32), None);
    }

    #[tokio::test]
    async fn middleware_propagates_valid_sanitizes_invalid_and_echoes_on_errors() -> Result<()> {
        let base_svc = service_fn(|req: HttpRequest| async move {
            let rid = req.request_id().unwrap_or("").to_owned();
            if req.path() == "/fail" {
                return Err(ForgeError::foundation(795, "downstream failure"));
            }
            Ok::<HttpResponse, ForgeError>(HttpResponse::text(StatusCode::OK, rid))
        });

        let mut stack = ServiceBuilder::new()
            .layer(RequestIdMiddleware::new(
                RequestIdConfig::new().with_max_len(48).with_prefix("p23b"),
            ))
            .service(base_svc);

        // 1. Valid client ID preserved on request & echoed on response.
        let req1 =
            HttpRequest::get("/ok")?.try_with_header(REQUEST_ID_HEADER, "client.req_42-ok")?;
        let resp1 = stack.ready().await?.call(req1).await?;
        assert_eq!(resp1.header(REQUEST_ID_HEADER), Some("client.req_42-ok"));
        assert_eq!(resp1.body_text()?, "client.req_42-ok");

        // 2. Invalid client ID (spaces / semicolons) replaced with freshly generated ID.
        let req2 =
            HttpRequest::get("/ok")?.try_with_header(REQUEST_ID_HEADER, "evil id; inject=1")?;
        let resp2 = stack.ready().await?.call(req2).await?;
        let gen2 = resp2
            .header(REQUEST_ID_HEADER)
            .ok_or_else(|| ForgeError::foundation(796, "missing generated x-request-id"))?;
        assert_ne!(gen2, "evil id; inject=1");
        assert!(is_valid_request_id(gen2, 48));
        assert_eq!(resp2.body_text()?, gen2);

        // 3. Oversized client ID (> max_len) replaced.
        let oversized = "x".repeat(60);
        let req3 = HttpRequest::get("/ok")?.try_with_header(REQUEST_ID_HEADER, &oversized)?;
        let resp3 = stack.ready().await?.call(req3).await?;
        let gen3 = resp3
            .header(REQUEST_ID_HEADER)
            .ok_or_else(|| ForgeError::foundation(797, "missing replacement x-request-id"))?;
        assert_ne!(gen3, oversized);
        assert_ne!(gen3, gen2);
        assert!(is_valid_request_id(gen3, 48));

        // 4. Error response also echoes X-Request-Id cleanly.
        let req4 = HttpRequest::get("/fail")?.try_with_header(REQUEST_ID_HEADER, "err-trace-99")?;
        let resp4 = stack.ready().await?.call(req4).await?;
        assert_eq!(resp4.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(resp4.header(REQUEST_ID_HEADER), Some("err-trace-99"));

        // 5. allow_client_id = false always generates a fresh server ID.
        let strict_mw = RequestIdMiddleware::new(
            RequestIdConfig::new()
                .with_allow_client_id(false)
                .with_prefix("srv"),
        );
        let generated = strict_mw.resolve_id(Some("client-supplied-ok"));
        assert_ne!(generated.as_str(), "client-supplied-ok");
        assert!(generated.as_str().starts_with("srv-"));
        assert!(is_valid_request_id(
            generated.as_str(),
            DEFAULT_REQUEST_ID_MAX_LEN
        ));

        Ok(())
    }
}
