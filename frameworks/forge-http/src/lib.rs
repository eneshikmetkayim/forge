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
//! - Lightweight loopback HTTP/1.1 client helper ([`client::send_http1_request`])
//!   for deterministic integration and smoke testing.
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
pub mod client;
pub mod cors;
pub mod middleware;
pub mod rate_limit;
pub mod server;
pub mod sse;
pub mod types;

use forge_foundation::{ErrorCode, ErrorDomain};

pub use body_limit::{BodyLimitMiddleware, BodyLimitService};
pub use bytes::Bytes;
pub use cors::{CorsMiddleware, CorsPolicy, CorsPolicyBuilder, CorsService};
pub use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri, header};
pub use middleware::{
    BoxHttpFuture, REQUEST_ID_HEADER, RequestIdLayer, RequestIdService, TelemetryLayer,
    TelemetryService,
};
pub use rate_limit::{
    ClientKeyExtractor, ManualRateLimitClock, RATE_LIMIT_LIMIT_HEADER, RATE_LIMIT_REMAINING_HEADER,
    RETRY_AFTER_HEADER, RateLimitClock, RateLimitDecision, RateLimitPolicy, RateLimiterMiddleware,
    RateLimiterService, SystemRateLimitClock,
};
pub use server::{HttpServer, HttpServerHandle};
pub use sse::{CONTENT_TYPE_EVENT_STREAM, SseEvent, SseResponse};
pub use types::{HttpRequest, HttpResponse, ProblemDetails, status_for_error};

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
