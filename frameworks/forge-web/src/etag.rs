//! RFC 9110 strong/weak `ETag` generation, `If-None-Match` conditional matching,
//! `304 Not Modified` response helpers, and composable Tower middleware.

use core::fmt;
use core::task::{Context, Poll};

use forge_foundation::{ForgeError, Result};
use forge_http::{
    BoxHttpFuture, Bytes, HeaderName, HeaderValue, HttpRequest, HttpResponse, Method,
    REQUEST_ID_HEADER, StatusCode, header,
};
use tower::{Layer, Service};

use crate::ERR_WEB_INVALID_ETAG;

/// FNV-1a 128-bit offset basis (`0x6c62272e07bb014262b821756295c58d`).
const FNV1A_128_OFFSET_BASIS: u128 = 0x6c62_272e_07bb_0142_62b8_2175_6295_c58d;
/// FNV-1a 128-bit prime (`2^88 + 2^8 + 0x3b`).
const FNV1A_128_PRIME: u128 = 0x0000_0000_0100_0000_0000_0000_0000_013b;

/// Headers preserved on `304 Not Modified` per RFC 9110 Section 15.4.5.
const NOT_MODIFIED_PRESERVED_HEADERS: [HeaderName; 6] = [
    header::ETAG,
    header::CACHE_CONTROL,
    header::CONTENT_LOCATION,
    header::DATE,
    header::EXPIRES,
    header::VARY,
];

/// RFC 9110 HTTP entity-tag (`ETag`) supporting strong (`"..."`) and weak (`W/"..."`)
/// validators with deterministic FNV-1a 128-bit digest generation.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ETag {
    opaque_tag: String,
    weak: bool,
}

impl ETag {
    /// Generates a deterministic strong [`ETag`] (`"<32-hex>"`) from `bytes`
    /// using FNV-1a 128-bit hashing.
    pub fn strong_from_bytes(bytes: &[u8]) -> Self {
        Self {
            opaque_tag: format!("{:032x}", fnv1a_128(bytes)),
            weak: false,
        }
    }

    /// Generates a deterministic weak [`ETag`] (`W/"<32-hex>"`) from `bytes`
    /// using FNV-1a 128-bit hashing.
    pub fn weak_from_bytes(bytes: &[u8]) -> Self {
        Self {
            opaque_tag: format!("{:032x}", fnv1a_128(bytes)),
            weak: true,
        }
    }

    /// Constructs a validated strong [`ETag`] from an unquoted `opaque_tag`.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_WEB_INVALID_ETAG`] if `opaque_tag` contains bytes disallowed
    /// by RFC 9110 Section 8.8.3 (`etagc`).
    pub fn strong(opaque_tag: impl Into<String>) -> Result<Self> {
        let tag = opaque_tag.into();
        validate_opaque_tag(&tag)?;
        Ok(Self {
            opaque_tag: tag,
            weak: false,
        })
    }

    /// Constructs a validated weak [`ETag`] from an unquoted `opaque_tag`.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_WEB_INVALID_ETAG`] if `opaque_tag` contains bytes disallowed
    /// by RFC 9110 Section 8.8.3 (`etagc`).
    pub fn weak(opaque_tag: impl Into<String>) -> Result<Self> {
        let tag = opaque_tag.into();
        validate_opaque_tag(&tag)?;
        Ok(Self {
            opaque_tag: tag,
            weak: true,
        })
    }

    /// Strictly parses an RFC 9110 entity-tag header value (`"..."` or `W/"..."`).
    ///
    /// Note that per RFC 9110 Section 8.8.3, the weak prefix `W/` is case-sensitive.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_WEB_INVALID_ETAG`] if `raw` is not a valid entity-tag.
    pub fn parse(raw: &str) -> Result<Self> {
        let trimmed = trim_http_ows(raw);
        let (weak, quoted) = if let Some(rest) = trimmed.strip_prefix("W/") {
            (true, rest)
        } else {
            (false, trimmed)
        };

        let inner = quoted
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .ok_or_else(|| {
                ForgeError::new(
                    ERR_WEB_INVALID_ETAG,
                    format!("invalid RFC 9110 ETag syntax: '{raw}'"),
                )
                .with_context(raw)
            })?;

        validate_opaque_tag(inner)?;
        Ok(Self {
            opaque_tag: inner.to_owned(),
            weak,
        })
    }

    /// Returns `true` if this entity-tag carries the weak `W/` indicator.
    pub const fn is_weak(&self) -> bool {
        self.weak
    }

    /// Returns the unquoted opaque-tag string.
    pub fn opaque_tag(&self) -> &str {
        &self.opaque_tag
    }

    /// Formats this entity-tag as an HTTP header value (`"..."` or `W/"..."`).
    pub fn to_header_value(&self) -> String {
        if self.weak {
            format!("W/\"{}\"", self.opaque_tag)
        } else {
            format!("\"{}\"", self.opaque_tag)
        }
    }

    /// RFC 9110 Section 8.8.3.2 strong comparison: both entity-tags MUST be
    /// strong (`!is_weak()`) and have identical opaque-tags.
    pub fn strong_eq(&self, other: &Self) -> bool {
        !self.weak && !other.weak && self.opaque_tag == other.opaque_tag
    }

    /// RFC 9110 Section 8.8.3.2 weak comparison: opaque-tags match regardless of
    /// whether either entity-tag is weak.
    pub fn weak_eq(&self, other: &Self) -> bool {
        self.opaque_tag == other.opaque_tag
    }
}

impl fmt::Display for ETag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_header_value())
    }
}

/// Evaluates an RFC 9110 `If-None-Match` header value against `current` using
/// strict list parsing and RFC 9110 Section 8.8.3.2 weak comparison.
///
/// Supports:
/// - Wildcard `"*"` (matches any current entity-tag).
/// - Single strong or weak entity-tags (`"abc"`, `W/"abc"`).
/// - Comma-separated entity-tag lists (`"a", W/"b", "c"`), including commas
///   embedded inside quoted opaque-tags.
pub fn etag_matches_if_none_match(if_none_match: &str, current: &ETag) -> bool {
    let trimmed = trim_http_ows(if_none_match);
    if trimmed == "*" {
        return true;
    }

    for token in split_entity_tag_list(trimmed) {
        let candidate_raw = trim_http_ows(token);
        if candidate_raw.is_empty() {
            continue;
        }
        if let Ok(candidate) = ETag::parse(candidate_raw)
            && current.weak_eq(&candidate)
        {
            return true;
        }
    }

    false
}

/// Attaches a deterministic strong or weak `ETag` to `response` (unless one is
/// already present) and returns `304 Not Modified` with an empty body when
/// `request` is `GET` or `HEAD` and carries a matching `If-None-Match` header.
///
/// On `304 Not Modified`, RFC 9110 Section 15.4.5 headers (`ETag`,
/// `Cache-Control`, `Content-Location`, `Date`, `Expires`, `Vary`) and
/// `x-request-id` are preserved from `response`.
pub fn with_etag_response(
    request: &HttpRequest,
    mut response: HttpResponse,
    weak: bool,
) -> HttpResponse {
    let current_etag = if let Some(existing) = response
        .header("etag")
        .and_then(|raw| ETag::parse(raw).ok())
    {
        existing
    } else {
        let computed = if weak {
            ETag::weak_from_bytes(response.body())
        } else {
            ETag::strong_from_bytes(response.body())
        };
        if let Ok(header_val) = HeaderValue::from_str(&computed.to_header_value()) {
            response.headers_mut().insert(header::ETAG, header_val);
        }
        computed
    };

    evaluate_if_none_match(request, response, &current_etag)
}

/// Applies an explicit `etag` to `response` and evaluates conditional
/// `If-None-Match` -> `304 Not Modified` semantics for `GET`/`HEAD` requests.
pub fn with_explicit_etag_response(
    request: &HttpRequest,
    mut response: HttpResponse,
    etag: &ETag,
) -> HttpResponse {
    if let Ok(header_val) = HeaderValue::from_str(&etag.to_header_value()) {
        response.headers_mut().insert(header::ETAG, header_val);
    }
    evaluate_if_none_match(request, response, etag)
}

fn evaluate_if_none_match(
    request: &HttpRequest,
    response: HttpResponse,
    current_etag: &ETag,
) -> HttpResponse {
    let is_conditional_method = matches!(*request.method(), Method::GET | Method::HEAD);
    if !is_conditional_method || !response.status().is_success() {
        return response;
    }

    let matched = request
        .headers()
        .get_all(header::IF_NONE_MATCH)
        .iter()
        .filter_map(|val| val.to_str().ok())
        .any(|raw| etag_matches_if_none_match(raw, current_etag));

    if !matched {
        return response;
    }

    let mut not_modified = HttpResponse::new(StatusCode::NOT_MODIFIED).with_body(Bytes::new());
    for header_name in &NOT_MODIFIED_PRESERVED_HEADERS {
        for value in response.headers().get_all(header_name) {
            not_modified
                .headers_mut()
                .append(header_name.clone(), value.clone());
        }
    }
    if let Some(req_id) = response.headers().get(REQUEST_ID_HEADER) {
        not_modified
            .headers_mut()
            .insert(HeaderName::from_static(REQUEST_ID_HEADER), req_id.clone());
    }
    not_modified
}

/// Composable Tower [`Layer`] automatically computing strong or weak `ETag`
/// headers on successful responses and serving `304 Not Modified` on matching
/// `GET`/`HEAD` `If-None-Match` requests.
#[derive(Debug, Clone, Copy, Default)]
pub struct ETagMiddleware {
    weak: bool,
}

impl ETagMiddleware {
    /// Creates an [`ETagMiddleware`] generating strong `ETag` values (`"..."`).
    pub const fn strong() -> Self {
        Self { weak: false }
    }

    /// Creates an [`ETagMiddleware`] generating weak `ETag` values (`W/"..."`).
    pub const fn weak() -> Self {
        Self { weak: true }
    }

    /// Creates an [`ETagMiddleware`] configured with `weak` mode.
    pub const fn new(weak: bool) -> Self {
        Self { weak }
    }

    /// Returns `true` when this middleware emits weak `ETag` values.
    pub const fn is_weak(&self) -> bool {
        self.weak
    }
}

impl<S> Layer<S> for ETagMiddleware {
    type Service = ETagService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        ETagService {
            inner,
            weak: self.weak,
        }
    }
}

/// Tower [`Service`] produced by [`ETagMiddleware`].
#[derive(Debug, Clone)]
pub struct ETagService<S> {
    inner: S,
    weak: bool,
}

impl<S> Service<HttpRequest> for ETagService<S>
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
        let snapshot = req.clone();
        let weak = self.weak;
        let clone = self.inner.clone();
        let mut inner = std::mem::replace(&mut self.inner, clone);

        Box::pin(async move {
            let response = inner.call(req).await?;
            if response.status().is_success() {
                Ok(with_etag_response(&snapshot, response, weak))
            } else {
                Ok(response)
            }
        })
    }
}

fn fnv1a_128(bytes: &[u8]) -> u128 {
    let mut hash = FNV1A_128_OFFSET_BASIS;
    for &byte in bytes {
        hash ^= u128::from(byte);
        hash = hash.wrapping_mul(FNV1A_128_PRIME);
    }
    hash
}

fn validate_opaque_tag(tag: &str) -> Result<()> {
    for byte in tag.bytes() {
        let allowed = byte == 0x21 || (0x23..=0x7E).contains(&byte) || byte >= 0x80;
        if !allowed {
            return Err(ForgeError::new(
                ERR_WEB_INVALID_ETAG,
                format!("opaque-tag contains invalid RFC 9110 byte 0x{byte:02x}"),
            ));
        }
    }
    Ok(())
}

fn trim_http_ows(input: &str) -> &str {
    input.trim_matches(|ch: char| ch == ' ' || ch == '\t')
}

fn split_entity_tag_list(input: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut start = 0;
    let mut in_quotes = false;

    for (idx, ch) in input.char_indices() {
        match ch {
            '"' => in_quotes = !in_quotes,
            ',' if !in_quotes => {
                parts.push(&input[start..idx]);
                start = idx + 1;
            }
            _ => {}
        }
    }
    parts.push(&input[start..]);
    parts
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_deterministic_strong_and_weak_etags_and_enforces_rfc9110_parsing() -> Result<()> {
        let strong_a = ETag::strong_from_bytes(b"hello forge");
        let strong_b = ETag::strong_from_bytes(b"hello forge");
        let strong_other = ETag::strong_from_bytes(b"hello world");
        let weak_a = ETag::weak_from_bytes(b"hello forge");

        assert_eq!(strong_a, strong_b);
        assert_ne!(strong_a, strong_other);
        assert!(!strong_a.is_weak());
        assert!(weak_a.is_weak());
        assert_eq!(strong_a.opaque_tag(), weak_a.opaque_tag());
        assert_eq!(strong_a.opaque_tag().len(), 32);
        assert!(strong_a.to_header_value().starts_with('"'));
        assert!(weak_a.to_header_value().starts_with("W/\""));

        // Strong vs weak comparison per RFC 9110 Section 8.8.3.2
        assert!(strong_a.strong_eq(&strong_b));
        assert!(!strong_a.strong_eq(&weak_a));
        assert!(!weak_a.strong_eq(&weak_a));
        assert!(strong_a.weak_eq(&weak_a));
        assert!(weak_a.weak_eq(&strong_a));
        assert!(weak_a.weak_eq(&weak_a));

        // Round-trip parsing
        assert_eq!(ETag::parse(&strong_a.to_header_value())?, strong_a);
        assert_eq!(ETag::parse(&weak_a.to_header_value())?, weak_a);

        // Strict RFC 9110 rejections (lowercase w/, unquoted, embedded quotes/spaces)
        assert!(ETag::parse("w/\"abc\"").is_err());
        assert!(ETag::parse("abc").is_err());
        assert!(ETag::parse("\"a\"b\"").is_err());
        assert!(ETag::strong("bad space").is_err());
        Ok(())
    }

    #[test]
    fn if_none_match_handles_wildcard_lists_weak_tags_and_quoted_commas() -> Result<()> {
        let strong = ETag::strong("v1,alpha")?;
        let weak = ETag::weak("v1,alpha")?;

        assert!(etag_matches_if_none_match("*", &strong));
        assert!(etag_matches_if_none_match(" * ", &weak));
        assert!(etag_matches_if_none_match(
            "\"other\", W/\"v1,alpha\", \"z\"",
            &strong
        ));
        assert!(etag_matches_if_none_match("\"v1,alpha\"", &weak));
        assert!(!etag_matches_if_none_match(
            "\"other\", W/\"nope\"",
            &strong
        ));
        assert!(!etag_matches_if_none_match("w/\"v1,alpha\"", &strong));
        Ok(())
    }

    #[test]
    fn with_etag_response_returns_304_on_matching_get_head_and_preserves_headers() -> Result<()> {
        let base_resp = HttpResponse::text(StatusCode::OK, "cached payload")
            .try_with_header("cache-control", "public, max-age=60")?;
        let expected_etag = ETag::strong_from_bytes(b"cached payload").to_header_value();

        // Unconditional GET -> 200 with ETag
        let get_req = HttpRequest::get("/api/doc")?;
        let first = with_etag_response(&get_req, base_resp.clone(), false);
        assert_eq!(first.status(), StatusCode::OK);
        assert_eq!(first.header("etag"), Some(expected_etag.as_str()));
        assert_eq!(first.body_text()?, "cached payload");

        // Conditional GET with matching weak If-None-Match -> 304 Not Modified, empty body
        let weak_header = format!("W/{expected_etag}");
        let cond_get =
            HttpRequest::get("/api/doc")?.try_with_header("if-none-match", &weak_header)?;
        let not_mod = with_etag_response(&cond_get, base_resp.clone(), false);
        assert_eq!(not_mod.status(), StatusCode::NOT_MODIFIED);
        assert!(not_mod.body().is_empty());
        assert_eq!(not_mod.header("etag"), Some(expected_etag.as_str()));
        assert_eq!(not_mod.header("cache-control"), Some("public, max-age=60"));

        // Conditional HEAD with '*' -> 304 Not Modified
        let cond_head = HttpRequest::builder(Method::HEAD, "/api/doc")?
            .try_with_header("if-none-match", "*")?;
        let head_not_mod = with_etag_response(&cond_head, base_resp.clone(), false);
        assert_eq!(head_not_mod.status(), StatusCode::NOT_MODIFIED);
        assert!(head_not_mod.body().is_empty());

        // Non-GET/HEAD (POST) with matching If-None-Match does NOT return 304
        let cond_post = HttpRequest::builder(Method::POST, "/api/doc")?
            .try_with_header("if-none-match", &expected_etag)?;
        let post_resp = with_etag_response(&cond_post, base_resp, false);
        assert_eq!(post_resp.status(), StatusCode::OK);
        assert_eq!(post_resp.body_text()?, "cached payload");
        Ok(())
    }
}
