//! High-level Rust-native web application framework for FORGE.
//!
//! `forge-web` sits in Layer 4 (`frameworks/`) and composes [`forge_http`],
//! [`forge_di`], [`forge_config`], [`forge_logging`], [`forge_telemetry`], and
//! [`forge_hosting`] into an ergonomic web application builder:
//!
//! - [`Router`]: HTTP method + path routing (`GET`, `POST`, `PUT`, `DELETE`)
//!   with static segments, named path parameters (for example `/api/items/:id`),
//!   and structured RFC 7807 `404 Not Found` / `405 Method Not Allowed` JSON
//!   responses.
//! - [`RequestContext`]: per-request execution context backed by a fresh
//!   [`forge_di::ServiceScope`], exposing `ctx.services()`, `ctx.request_id()`,
//!   `ctx.param(...)`, `ctx.config()`, and `ctx.json::<T>()`.
//! - Built-in health endpoint support via [`HealthCheck`], [`HealthStatus`],
//!   [`HealthCheckResult`], [`HealthReport`], and
//!   [`WebAppBuilder::add_health_endpoint`].
//! - [`WebAppBuilder`], [`WebApp`], and [`RunningWebApp`] integrating layered
//!   configuration, structured logging, OpenTelemetry tracing/metrics,
//!   ephemeral-port binding (`127.0.0.1:0`), and graceful shutdown via
//!   [`forge_hosting::ShutdownToken`].
//!
//! # Examples
//!
//! ```
//! use std::net::SocketAddr;
//! use forge_http::{HttpRequest, HttpResponse, StatusCode};
//! use forge_web::{RequestContext, WebAppBuilder};
//! use serde_json::json;
//!
//! let runtime = tokio::runtime::Builder::new_current_thread()
//!     .enable_all()
//!     .build()
//!     .map_err(|err| forge_foundation::ForgeError::foundation(799, err.to_string()))?;
//!
//! runtime.block_on(async {
//!     let app = WebAppBuilder::new()
//!         .with_in_memory_telemetry()
//!         .get("/api/ping", |_ctx: RequestContext| async {
//!             HttpResponse::json(StatusCode::OK, &json!({ "pong": true }))
//!         })
//!         .build()?;
//!
//!     let running = app.bind(SocketAddr::from(([127, 0, 0, 1], 0))).await?;
//!     let resp = forge_http::client::send_http1_request(
//!         running.addr(),
//!         HttpRequest::get("/api/ping")?,
//!     )
//!     .await?;
//!     assert_eq!(resp.status(), StatusCode::OK);
//!     running.shutdown().await?;
//!     Ok::<(), forge_foundation::ForgeError>(())
//! })?;
//! # Ok::<(), forge_foundation::ForgeError>(())
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod app;
pub mod compression;
pub mod context;
pub mod csrf;
pub mod drain;
pub mod etag;
pub mod group;
pub mod health;
pub mod observability;
pub mod problem;
pub mod request_id;
pub mod router;
pub mod security_headers;
pub mod sse_response;
pub mod static_files;
pub mod validation;
pub mod ws_route;

use forge_foundation::{ErrorCode, ErrorDomain};

pub use app::{RunningWebApp, WebApp, WebAppBuilder};
/// Ergonomic alias for [`WebApp`].
pub type ForgeWebApp = WebApp;
/// Ergonomic alias for [`WebAppBuilder`].
pub type ForgeWebAppBuilder = WebAppBuilder;
pub use compression::{
    CompressionConfig, CompressionMiddleware, CompressionService, ContentEncoding,
    DEFAULT_COMPRESSION_MIN_BYTES, DEFAULT_EXCLUDED_CONTENT_TYPES, adler32, compress_response,
    crc32, deflate_compress, deflate_decompress, deflate_raw, gzip_compress, gzip_decompress,
    negotiate_encoding,
};
pub use context::RequestContext;
pub use csrf::{
    CSRF_PROBLEM_TYPE, CsrfConfig, CsrfMiddleware, CsrfService, DEFAULT_CSRF_COOKIE_NAME,
    DEFAULT_CSRF_HEADER_NAME, constant_time_eq,
};
pub use drain::{
    DEFAULT_DRAIN_RETRY_AFTER_SECS, DrainMiddleware, DrainOutcome, DrainService,
    GracefulDrainController, InFlightGuard,
};
pub use etag::{
    ETag, ETagMiddleware, ETagService, etag_matches_if_none_match, with_etag_response,
    with_explicit_etag_response,
};
pub use forge_http::{
    BodyLimitMiddleware, ClientKeyExtractor, CorsMiddleware, CorsPolicy, CorsPolicyBuilder,
    HttpRequest, HttpResponse, ManualRateLimitClock, Method, REQUEST_ID_HEADER, RateLimitClock,
    RateLimitPolicy, RateLimiterMiddleware, SseEvent, SseResponse, StatusCode,
    SystemRateLimitClock, WsConfig, WsConnection, WsFrame, WsOpcode,
};
pub use group::{GroupMiddleware, RouteGroup, normalize_group_path};
pub use health::{
    HEALTH_LIVE_PATH, HEALTH_READY_PATH, HealthCheck, HealthCheckFuture, HealthCheckResult,
    HealthRegistry, HealthReport, HealthStatus,
};
pub use observability::{
    CONTENT_TYPE_PROMETHEUS_TEXT, DEFAULT_HTTP_DURATION_MS_BUCKETS, DEFAULT_METRICS_PATH,
    METRIC_HTTP_REQUEST_DURATION_MS, METRIC_HTTP_REQUESTS_TOTAL, ObservabilityConfig,
    ObservabilityMiddleware, ObservabilityService, ObservabilityState, TRACEPARENT_HEADER,
    prometheus_metrics_response,
};
pub use problem::{
    ABOUT_BLANK_PROBLEM_TYPE, PROBLEM_TYPE_BAD_REQUEST, PROBLEM_TYPE_CONFLICT,
    PROBLEM_TYPE_FORBIDDEN, PROBLEM_TYPE_INTERNAL_ERROR, PROBLEM_TYPE_NOT_FOUND,
    PROBLEM_TYPE_SERVICE_UNAVAILABLE, PROBLEM_TYPE_TOO_MANY_REQUESTS, PROBLEM_TYPE_UNAUTHORIZED,
    PROBLEM_TYPE_UNPROCESSABLE_ENTITY, ProblemDetails, ProblemDetailsMapper, extract_trace_id,
};
pub use request_id::{
    DEFAULT_REQUEST_ID_MAX_LEN, DEFAULT_REQUEST_ID_PREFIX, RequestId, RequestIdConfig,
    RequestIdMiddleware, RequestIdService, is_allowed_request_id_byte, is_valid_request_id,
    sanitize_request_id,
};
pub use router::{BoxHandler, Router, WebFuture};
pub use security_headers::{
    ContentSecurityPolicy, DEFAULT_HSTS_MAX_AGE_SECS, DEFAULT_REFERRER_POLICY, FrameOptions,
    HstsConfig, HttpsRedirectStatus, PermissionsAllowlist, PermissionsPolicy,
    SecurityHeadersConfig, SecurityHeadersMiddleware, SecurityHeadersService,
    validate_redirect_host,
};
pub use sse_response::SseStreamResponse;
pub use static_files::{
    StaticFilesConfig, StaticFilesMiddleware, StaticFilesService, detect_mime_type,
    resolve_safe_static_path, serve_static_file,
};
pub use validation::{
    CONTENT_TYPE_PROBLEM_JSON, VALIDATION_PROBLEM_TYPE, ValidationProblemDetails,
};
pub use ws_route::{
    BoxWsHandler, ServerWsConnection, WsContext, WsFuture, WsRouteRegistry, WsStream,
};

/// Error code for an invalid route pattern (for example missing leading `/`).
pub const ERR_WEB_INVALID_ROUTE: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 700);
/// Error code for duplicate `(method, pattern)` route registration.
pub const ERR_WEB_DUPLICATE_ROUTE: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 701);
/// Error code for a missing required route path parameter.
pub const ERR_WEB_MISSING_PARAM: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 702);
/// Error code for web server startup or lifecycle failures.
pub const ERR_WEB_SERVER_START: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 703);
/// Error code for malformed RFC 9110 `ETag` syntax.
pub const ERR_WEB_INVALID_ETAG: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 704);
/// Error code for blocked static file path traversal or symlink escape attempts.
pub const ERR_WEB_PATH_TRAVERSAL: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 705);
/// Error code for static file filesystem read or canonicalization I/O failures.
pub const ERR_WEB_STATIC_IO: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 706);
/// Error code for malformed or checksum-invalid HTTP compression payloads.
pub const ERR_WEB_COMPRESSION: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 707);
/// Error code for invalid [`SecurityHeadersConfig`] header values or host allowlists.
pub const ERR_WEB_INVALID_SECURITY_HEADERS: ErrorCode =
    ErrorCode::new(ErrorDomain::Foundation, 708);
/// Error code for invalid [`CsrfConfig`] cookie/header names or origin allowlists.
pub const ERR_WEB_INVALID_CSRF_CONFIG: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 709);
