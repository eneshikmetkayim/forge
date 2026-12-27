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
pub mod context;
pub mod etag;
pub mod health;
pub mod observability;
pub mod router;
pub mod static_files;
pub mod validation;

use forge_foundation::{ErrorCode, ErrorDomain};

pub use app::{RunningWebApp, WebApp, WebAppBuilder};
pub use context::RequestContext;
pub use etag::{
    ETag, ETagMiddleware, ETagService, etag_matches_if_none_match, with_etag_response,
    with_explicit_etag_response,
};
pub use forge_http::{
    BodyLimitMiddleware, ClientKeyExtractor, CorsMiddleware, CorsPolicy, CorsPolicyBuilder,
    HttpRequest, HttpResponse, ManualRateLimitClock, Method, ProblemDetails, REQUEST_ID_HEADER,
    RateLimitClock, RateLimitPolicy, RateLimiterMiddleware, SseEvent, SseResponse, StatusCode,
    SystemRateLimitClock,
};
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
pub use router::{BoxHandler, Router, WebFuture};
pub use static_files::{
    StaticFilesConfig, StaticFilesMiddleware, StaticFilesService, detect_mime_type,
    resolve_safe_static_path, serve_static_file,
};
pub use validation::{
    CONTENT_TYPE_PROBLEM_JSON, VALIDATION_PROBLEM_TYPE, ValidationProblemDetails,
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
