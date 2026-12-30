//! Typed HTTP primitives, Tower middleware, and graceful Hyper server runtime
//! for FORGE Rust-native applications.
//!
//! `forge-http` sits in Layer 4 (`frameworks/`) and builds over [`hyper`],
//! [`hyper_util`], [`http`], [`tower`], [`tokio`], [`forge_telemetry`],
//! [`forge_logging`], and [`forge_hosting`] to provide:
//!
//! - Strongly-typed [`HttpRequest`], [`HttpResponse`], and RFC 7807
//!   [`ProblemDetails`] JSON error payloads mapped from [`forge_foundation::ForgeError`].
//! - Composable Tower 0.5 middleware layers: [`RequestIdLayer`] (`x-request-id`
//!   propagation/injection) and [`TelemetryLayer`] (OpenTelemetry spans, HTTP
//!   request count/duration metrics, and structured `tracing` logs).
//! - Graceful async [`HttpServer`] binding [`std::net::SocketAddr`] (including
//!   ephemeral `127.0.0.1:0` ports) with HTTP/1.1 + HTTP/2 auto-detection and
//!   cooperative shutdown via [`forge_hosting::ShutdownToken`].
//! - Rust-native async HTTP/1.1 [`ForgeHttpClient`] with strict URL/header
//!   validation, timeout enforcement, and bounded response streaming, plus the
//!   lightweight loopback helper [`client::send_http1_request`].
//!
//! # Examples
//!
//! ```
//! use forge_http::{HttpResponse, StatusCode};
//! use serde_json::json;
//!
//! let resp = HttpResponse::json(StatusCode::OK, &json!({ "ok": true }))?;
//! assert_eq!(resp.status(), StatusCode::OK);
//! assert_eq!(resp.header("content-type"), Some("application/json"));
//! # Ok::<(), forge_foundation::ForgeError>(())
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod body_limit;
pub mod chunked;
pub mod client;
pub mod cookie;
pub mod cors;
pub mod http_cache;
pub mod middleware;
pub mod multipart;
pub mod negotiation;
pub mod pool;
pub mod range;
pub mod rate_limit;
pub mod server;
pub mod sse;
pub mod tls;
pub mod types;
pub mod websocket;

use forge_foundation::{ErrorCode, ErrorDomain};

pub use body_limit::{BodyLimitMiddleware, BodyLimitService};
pub use bytes::Bytes;
pub use chunked::{decode_chunked, encode_chunked};
pub use client::{
    DEFAULT_CLIENT_TIMEOUT_MS, DEFAULT_MAX_RESPONSE_BYTES, ForgeHttpClient, HttpClientConfig,
    HttpClientRequestBuilder, HttpClientResponse, RedirectPolicy, send_http1_request,
};
pub use cookie::{Cookie, SameSite, SetCookie, parse_cookie_header, parse_set_cookie};
pub use cors::{CorsMiddleware, CorsPolicy, CorsPolicyBuilder, CorsService};
pub use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri, header};
pub use http_cache::{
    CacheControlDirectives, CacheLookup, CachedHttpResponse, CachingHttpClient,
    CachingRequestBuilder, DEFAULT_CACHE_MAX_BODY_BYTES, DEFAULT_CACHE_MAX_ENTRIES, HttpCacheClock,
    HttpCacheConfig, HttpCacheKey, HttpCacheStats, HttpResponseCache, ManualHttpCacheClock,
    SystemHttpCacheClock, VarySpec, parse_cache_control, parse_cache_control_str,
    parse_vary_headers,
};
pub use middleware::{
    BoxHttpFuture, REQUEST_ID_HEADER, RequestIdLayer, RequestIdService, TelemetryLayer,
    TelemetryService,
};
pub use multipart::{
    DEFAULT_MAX_MULTIPART_FIELD_NAME_BYTES, DEFAULT_MAX_MULTIPART_PARTS,
    DEFAULT_MAX_MULTIPART_TOTAL_BYTES, MultipartLimits, MultipartPart, parse_multipart,
    parse_multipart_boundary, parse_multipart_request,
};
pub use negotiation::{select_language, select_media_type};
pub use pool::{
    DEFAULT_IDLE_TTL_MS, DEFAULT_MAX_IDLE_PER_ORIGIN, DEFAULT_MAX_TOTAL_IDLE, HttpConnectionPool,
    HttpPoolConfig, OriginKey, PoolStats, is_keep_alive_eligible,
};
pub use range::{
    ByteRangeSpec, RangeError, ResolvedByteRange, format_content_range, parse_byte_range_header,
    resolve_single_range,
};
pub use rate_limit::{
    ClientKeyExtractor, ManualRateLimitClock, RATE_LIMIT_LIMIT_HEADER, RATE_LIMIT_REMAINING_HEADER,
    RETRY_AFTER_HEADER, RateLimitClock, RateLimitDecision, RateLimitPolicy, RateLimiterMiddleware,
    RateLimiterService, SystemRateLimitClock,
};
pub use server::{HttpServer, HttpServerHandle};
pub use sse::{
    CONTENT_TYPE_EVENT_STREAM, DEFAULT_MAX_SSE_EVENT_BYTES, SseEvent, SseParser, SseResponse,
    parse_sse_stream,
};
pub use tls::{
    AsyncTlsStream, MAX_DNS_LABEL_BYTES, MAX_SNI_HOSTNAME_BYTES, TlsAcceptor, TlsConfig,
    TlsConnector, TlsHandshakeFuture, TlsIoStream, TlsSessionInfo, TlsStream, TlsVersion,
    is_ip_literal, sni_extension_hostname, validate_sni_hostname, verify_tls_session,
};
pub use types::{HttpRequest, HttpResponse, ProblemDetails, status_for_error};
pub use websocket::{
    DEFAULT_MAX_PAYLOAD_BYTES, WEBSOCKET_GUID, WEBSOCKET_VERSION, WsConfig, WsConnection, WsFrame,
    WsOpcode, WsTransportStream, accept_websocket, accept_websocket_tls, compute_accept_key,
    connect_websocket, connect_websocket_tls, connect_websocket_with_tls, decode_frame,
    encode_frame, validate_sec_websocket_key, validate_upgrade_request,
};

/// Error code for malformed client HTTP requests.
pub const ERR_HTTP_BAD_REQUEST: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 600);
/// Error code for failures reading or deserializing HTTP request/response bodies.
pub const ERR_HTTP_BODY_PARSE: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 601);
/// Error code for invalid HTTP header names or values.
pub const ERR_HTTP_INVALID_HEADER: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 602);
/// Error code for TCP listener bind failures.
pub const ERR_HTTP_BIND: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 603);
/// Error code for HTTP server transport or connection errors.
pub const ERR_HTTP_SERVER: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 604);
/// Error code for failures constructing an outgoing HTTP response.
pub const ERR_HTTP_RESPONSE_BUILD: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 605);
/// Error code for HTTP 404 Not Found responses.
pub const ERR_HTTP_NOT_FOUND: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 606);
/// Error code for HTTP 405 Method Not Allowed responses.
pub const ERR_HTTP_METHOD_NOT_ALLOWED: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 607);
/// Error code for HTTP client connection or request failures.
pub const ERR_HTTP_CLIENT: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 608);
/// Error code for invalid CORS policy configurations or rejected CORS preflight requests.
pub const ERR_HTTP_INVALID_CORS_POLICY: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 609);
/// Error code for HTTP 429 Too Many Requests rate-limit exhaustion.
pub const ERR_HTTP_RATE_LIMITED: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 610);
/// Error code for invalid rate-limit policy configuration.
pub const ERR_HTTP_INVALID_RATE_LIMIT: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 611);
/// Error code for HTTP 413 Payload Too Large body-limit rejections.
pub const ERR_HTTP_PAYLOAD_TOO_LARGE: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 612);
/// Error code for invalid or newline-injected Server-Sent Events (SSE) fields.
pub const ERR_HTTP_INVALID_SSE: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 613);
/// Error code for invalid RFC 6455 WebSocket HTTP upgrade handshakes.
pub const ERR_HTTP_WEBSOCKET_HANDSHAKE: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 614);
/// Error code for RFC 6455 WebSocket framing or protocol violations.
pub const ERR_HTTP_WEBSOCKET_PROTOCOL: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 615);
/// Error code for malformed RFC 7578 `multipart/form-data` headers or payloads.
pub const ERR_HTTP_MULTIPART_INVALID: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 616);
/// Error code for HTTP 403 Forbidden responses.
pub const ERR_HTTP_FORBIDDEN: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 617);
/// Error code for invalid or disallowed HTTP client URLs.
pub const ERR_HTTP_CLIENT_INVALID_URL: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 618);
/// Error code for HTTP client request timeout expiration.
pub const ERR_HTTP_CLIENT_TIMEOUT: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 619);
/// Error code for HTTP client responses exceeding `max_response_bytes`.
pub const ERR_HTTP_CLIENT_RESPONSE_TOO_LARGE: ErrorCode =
    ErrorCode::new(ErrorDomain::Foundation, 620);
/// Error code for invalid [`HttpClientConfig`] settings.
pub const ERR_HTTP_CLIENT_INVALID_CONFIG: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 621);
/// Error code for malformed or insecure RFC 6265 cookies / `Set-Cookie` headers.
pub const ERR_HTTP_INVALID_COOKIE: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 622);
/// Error code for malformed RFC 9112 HTTP/1.1 chunked transfer-encoding frames or limits.
pub const ERR_HTTP_CHUNKED_INVALID: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 623);
/// Error code when an `https://` or `wss://` request is attempted without a configured [`TlsConnector`].
pub const ERR_HTTP_TLS_NOT_CONFIGURED: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 624);
/// Error code for TLS handshake, peer certificate, or hostname verification failures.
pub const ERR_HTTP_TLS_HANDSHAKE_FAILED: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 625);
/// Error code for invalid or RFC 6066-violating TLS SNI hostnames.
pub const ERR_HTTP_TLS_INVALID_SNI: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 626);
/// Error code when a negotiated TLS protocol version is below the configured minimum.
pub const ERR_HTTP_TLS_VERSION_TOO_LOW: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 627);
/// Error code when an HTTP client request exceeds its configured redirect hop limit.
pub const ERR_HTTP_TOO_MANY_REDIRECTS: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 628);
/// Error code when an HTTP redirect response has a missing, empty, or malformed `Location` header.
pub const ERR_HTTP_INVALID_REDIRECT: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 629);
/// Error code when an HTTP redirect attempts an `https://` to `http://` protocol downgrade while disallowed.
pub const ERR_HTTP_HTTPS_DOWNGRADE: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 630);
/// Error code when an incoming Server-Sent Events (SSE) frame exceeds `max_event_bytes`.
pub const ERR_HTTP_SSE_EVENT_TOO_LARGE: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 631);
/// Error code when an SSE client receives a non-200 status or non-`text/event-stream` content type.
pub const ERR_HTTP_SSE_INVALID_RESPONSE: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 632);
/// Error code for a malformed RFC 9110 `Range` header syntax or unsupported range unit.
pub const ERR_HTTP_INVALID_RANGE: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 633);
/// Error code for HTTP `416 Range Not Satisfiable` responses.
pub const ERR_HTTP_RANGE_NOT_SATISFIABLE: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 634);
