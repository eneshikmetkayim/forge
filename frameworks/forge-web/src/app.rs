//! Ergonomic [`WebAppBuilder`], [`WebApp`], and [`RunningWebApp`] wiring
//! configuration, logging, OpenTelemetry, scoped DI, routing, middleware, and
//! graceful HTTP serving.

use core::fmt;
use core::future::Future;
use core::task::{Context, Poll};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use forge_config::{ConfigBuilder, ConfigRoot};
use forge_di::{ServiceCollection, ServiceProvider};
use forge_foundation::{ForgeError, Result};
use forge_hosting::{ShutdownToken, ctrl_c_trigger};
use forge_http::{
    BodyLimitMiddleware, BoxHttpFuture, CorsMiddleware, CorsPolicy, ERR_HTTP_BIND, HttpRequest,
    HttpResponse, HttpServer, HttpServerHandle, Method, RateLimitPolicy, RateLimiterMiddleware,
    RequestIdLayer, TelemetryLayer, WsConfig,
};
use forge_logging::LogConfig;
use forge_telemetry::{PrometheusRegistry, TelemetryConfig, TelemetryProvider};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tower::{Layer, Service, ServiceBuilder};

use crate::compression::{CompressionConfig, CompressionMiddleware};
use crate::context::RequestContext;
use crate::csrf::{CsrfConfig, CsrfMiddleware};
use crate::drain::{DrainMiddleware, GracefulDrainController};
use crate::etag::ETagMiddleware;
use crate::group::RouteGroup;
use crate::health::{
    HEALTH_LIVE_PATH, HEALTH_READY_PATH, HealthCheck, HealthRegistry, evaluate_health_report,
};
use crate::observability::{
    DEFAULT_METRICS_PATH, ObservabilityMiddleware, ObservabilityState, prometheus_metrics_response,
};
use crate::request_id::{RequestIdConfig, RequestIdMiddleware};
use crate::router::{
    CompiledRouter, RouteMatch, Router, method_not_allowed_response, not_found_response,
};
use crate::security_headers::{SecurityHeadersConfig, SecurityHeadersMiddleware};
use crate::static_files::{
    StaticFilesConfig, normalize_mount_prefix, serve_static_file, strip_mount_prefix,
};
use crate::ws_route::{
    CompiledWsRouter, MultiplexContext, ServerWsConnection, WsContext, WsRouteRegistry,
    spawn_ws_multiplex_listener,
};

#[derive(Debug, Clone)]
struct StaticFilesMount {
    prefix: String,
    config: StaticFilesConfig,
}

type ConfigCallback = Box<dyn FnOnce(ConfigBuilder) -> ConfigBuilder>;
type ServiceCallback = Box<dyn FnOnce(&mut ServiceCollection, &ConfigRoot) -> Result<()>>;

/// Fluent builder for constructing a FORGE Rust-native [`WebApp`].
#[derive(Default)]
pub struct WebAppBuilder {
    config_callbacks: Vec<ConfigCallback>,
    log_config: Option<LogConfig>,
    telemetry_config: Option<TelemetryConfig>,
    telemetry_provider: Option<TelemetryProvider>,
    in_memory_telemetry: bool,
    service_callbacks: Vec<ServiceCallback>,
    router: Router,
    ws_registry: WsRouteRegistry,
    health_checks: Vec<Arc<dyn HealthCheck>>,
    liveness_checks: Vec<Arc<dyn HealthCheck>>,
    health_endpoint: Option<String>,
    liveness_endpoint: Option<String>,
    readiness_endpoint: Option<String>,
    health_service_name_override: Option<String>,
    cors_middleware: Option<CorsMiddleware>,
    body_limit_middleware: Option<BodyLimitMiddleware>,
    rate_limiter_middleware: Option<RateLimiterMiddleware>,
    etag_middleware: Option<ETagMiddleware>,
    compression_middleware: Option<CompressionMiddleware>,
    request_id_middleware: Option<RequestIdMiddleware>,
    security_headers_middleware: Option<SecurityHeadersMiddleware>,
    csrf_middleware: Option<CsrfMiddleware>,
    drain_middleware: Option<DrainMiddleware>,
    observability_state: Option<ObservabilityState>,
    observability_middleware: Option<ObservabilityMiddleware>,
    prometheus_registry: Option<Arc<PrometheusRegistry>>,
    metrics_endpoint: Option<String>,
    static_mounts: Vec<StaticFilesMount>,
    request_id_prefix: Option<String>,
    drain_timeout: Option<Duration>,
}

impl WebAppBuilder {
    /// Creates a new empty [`WebAppBuilder`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a configuration source step applied to [`ConfigBuilder`] in
    /// registration order.
    #[must_use]
    pub fn configure<F>(mut self, f: F) -> Self
    where
        F: FnOnce(ConfigBuilder) -> ConfigBuilder + 'static,
    {
        self.config_callbacks.push(Box::new(f));
        self
    }

    /// Configures structured logging initialized during [`Self::build`].
    #[must_use]
    pub fn configure_logging(mut self, config: LogConfig) -> Self {
        self.log_config = Some(config);
        self
    }

    /// Sets an explicit [`TelemetryConfig`] used to construct the
    /// [`TelemetryProvider`] during [`Self::build`].
    #[must_use]
    pub fn configure_telemetry(mut self, config: TelemetryConfig) -> Self {
        self.telemetry_config = Some(config);
        self
    }

    /// Uses [`TelemetryProvider::in_memory`] when building the provider so
    /// spans and metrics can be inspected deterministically in tests.
    #[must_use]
    pub const fn with_in_memory_telemetry(mut self) -> Self {
        self.in_memory_telemetry = true;
        self
    }

    /// Supplies a pre-constructed [`TelemetryProvider`] directly.
    #[must_use]
    pub fn with_telemetry(mut self, provider: TelemetryProvider) -> Self {
        self.telemetry_provider = Some(provider);
        self
    }

    /// Registers services into the application's [`ServiceCollection`].
    #[must_use]
    pub fn configure_services<F>(mut self, f: F) -> Self
    where
        F: FnOnce(&mut ServiceCollection, &ConfigRoot) + 'static,
    {
        self.service_callbacks.push(Box::new(move |services, cfg| {
            f(services, cfg);
            Ok(())
        }));
        self
    }

    /// Fallible variant of [`Self::configure_services`] allowing configuration
    /// binding errors to propagate from [`Self::build`].
    #[must_use]
    pub fn try_configure_services<F>(mut self, f: F) -> Self
    where
        F: FnOnce(&mut ServiceCollection, &ConfigRoot) -> Result<()> + 'static,
    {
        self.service_callbacks.push(Box::new(f));
        self
    }

    /// Merges routes from an existing [`Router`] into this web application.
    #[must_use]
    pub fn with_router(mut self, router: Router) -> Self {
        self.router = self.router.merge(router);
        self
    }

    /// Mounts a scoped [`RouteGroup`] (including all nested child groups and
    /// group-scoped middleware) onto this web application.
    #[must_use]
    pub fn mount_group(mut self, group: RouteGroup) -> Self {
        self.router = self.router.mount_group(group);
        self
    }

    /// Creates, configures, and mounts a scoped [`RouteGroup`] rooted at
    /// `prefix` directly onto this web application.
    #[must_use]
    pub fn group<F>(self, prefix: impl Into<String>, configure: F) -> Self
    where
        F: FnOnce(RouteGroup) -> RouteGroup,
    {
        let group = configure(RouteGroup::new(prefix));
        self.mount_group(group)
    }

    /// Registers a route handler for `method` and `pattern`.
    #[must_use]
    pub fn route<F, Fut>(mut self, method: Method, pattern: impl Into<String>, handler: F) -> Self
    where
        F: Fn(RequestContext) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<HttpResponse>> + Send + 'static,
    {
        self.router = self.router.route(method, pattern, handler);
        self
    }

    /// Registers a `GET` route handler for `pattern`.
    #[must_use]
    pub fn get<F, Fut>(self, pattern: impl Into<String>, handler: F) -> Self
    where
        F: Fn(RequestContext) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<HttpResponse>> + Send + 'static,
    {
        self.route(Method::GET, pattern, handler)
    }

    /// Registers a `POST` route handler for `pattern`.
    #[must_use]
    pub fn post<F, Fut>(self, pattern: impl Into<String>, handler: F) -> Self
    where
        F: Fn(RequestContext) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<HttpResponse>> + Send + 'static,
    {
        self.route(Method::POST, pattern, handler)
    }

    /// Registers a `PUT` route handler for `pattern`.
    #[must_use]
    pub fn put<F, Fut>(self, pattern: impl Into<String>, handler: F) -> Self
    where
        F: Fn(RequestContext) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<HttpResponse>> + Send + 'static,
    {
        self.route(Method::PUT, pattern, handler)
    }

    /// Registers a `DELETE` route handler for `pattern`.
    #[must_use]
    pub fn delete<F, Fut>(self, pattern: impl Into<String>, handler: F) -> Self
    where
        F: Fn(RequestContext) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<HttpResponse>> + Send + 'static,
    {
        self.route(Method::DELETE, pattern, handler)
    }

    /// Registers a `HEAD` route handler for `pattern`.
    #[must_use]
    pub fn head<F, Fut>(self, pattern: impl Into<String>, handler: F) -> Self
    where
        F: Fn(RequestContext) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<HttpResponse>> + Send + 'static,
    {
        self.route(Method::HEAD, pattern, handler)
    }

    /// Registers an RFC 6455 WebSocket route handler for `pattern` (for example
    /// `"/ws/events"` or `"/ws/rooms/:id"`) using default [`WsConfig::server`]
    /// settings.
    ///
    /// Incoming HTTP/1.1 `Upgrade: websocket` requests matching `pattern` are
    /// upgraded via [`forge_http::websocket::accept_websocket`] while regular
    /// HTTP routes continue serving concurrently on the same bound listener.
    #[must_use]
    pub fn ws<F, Fut>(mut self, pattern: impl Into<String>, handler: F) -> Self
    where
        F: Fn(WsContext, ServerWsConnection) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<()>> + Send + 'static,
    {
        self.ws_registry = self.ws_registry.route(pattern, handler);
        self
    }

    /// Registers an RFC 6455 WebSocket route handler for `pattern` with an
    /// explicit [`WsConfig`].
    #[must_use]
    pub fn ws_with_config<F, Fut>(
        mut self,
        pattern: impl Into<String>,
        config: WsConfig,
        handler: F,
    ) -> Self
    where
        F: Fn(WsContext, ServerWsConnection) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<()>> + Send + 'static,
    {
        self.ws_registry = self.ws_registry.route_with_config(pattern, config, handler);
        self
    }

    /// Merges WebSocket routes from an existing [`WsRouteRegistry`].
    #[must_use]
    pub fn with_ws_registry(mut self, registry: WsRouteRegistry) -> Self {
        self.ws_registry = self.ws_registry.merge(registry);
        self
    }

    /// Registers a [`HealthCheck`] implementation evaluated by the health
    /// endpoint configured via [`Self::add_health_endpoint`] and readiness
    /// probes configured via [`Self::add_health_probes`] / [`Self::add_readiness_endpoint`].
    #[must_use]
    pub fn add_health_check<C: HealthCheck>(mut self, check: C) -> Self {
        self.health_checks.push(Arc::new(check));
        self
    }

    /// Registers a dependency readiness [`HealthCheck`] evaluated by `/health/ready`.
    #[must_use]
    pub fn add_readiness_check<C: HealthCheck>(mut self, check: C) -> Self {
        self.health_checks.push(Arc::new(check));
        self
    }

    /// Registers an explicit process liveness [`HealthCheck`] evaluated by `/health/live`.
    #[must_use]
    pub fn add_liveness_check<C: HealthCheck>(mut self, check: C) -> Self {
        self.liveness_checks.push(Arc::new(check));
        self
    }

    /// Merges checks from a pre-configured [`HealthRegistry`] into this builder.
    #[must_use]
    pub fn with_health_registry(mut self, registry: HealthRegistry) -> Self {
        let (service_name, live, ready) = registry.into_parts();
        if !service_name.is_empty() {
            self.health_service_name_override = Some(service_name);
        }
        self.liveness_checks.extend(live);
        self.health_checks.extend(ready);
        self
    }

    /// Enables a built-in `GET` health endpoint at `path` (for example `"/health"`).
    #[must_use]
    pub fn add_health_endpoint(mut self, path: impl Into<String>) -> Self {
        self.health_endpoint = Some(path.into());
        self
    }

    /// Enables a built-in `GET` liveness probe endpoint at `path`.
    #[must_use]
    pub fn add_liveness_endpoint(mut self, path: impl Into<String>) -> Self {
        self.liveness_endpoint = Some(path.into());
        self
    }

    /// Enables a built-in `GET` readiness probe endpoint at `path`.
    #[must_use]
    pub fn add_readiness_endpoint(mut self, path: impl Into<String>) -> Self {
        self.readiness_endpoint = Some(path.into());
        self
    }

    /// Enables the standard `GET /health/live` and `GET /health/ready` probe endpoints.
    #[must_use]
    pub fn add_health_probes(self) -> Self {
        self.add_liveness_endpoint(HEALTH_LIVE_PATH)
            .add_readiness_endpoint(HEALTH_READY_PATH)
    }

    /// Attaches a strict [`CorsMiddleware`] built from a validated [`CorsPolicy`].
    #[must_use]
    pub fn with_cors(mut self, policy: CorsPolicy) -> Self {
        self.cors_middleware = Some(CorsMiddleware::new(policy));
        self
    }

    /// Attaches a pre-constructed [`CorsMiddleware`].
    #[must_use]
    pub fn with_cors_middleware(mut self, middleware: CorsMiddleware) -> Self {
        self.cors_middleware = Some(middleware);
        self
    }

    /// Attaches a [`BodyLimitMiddleware`] rejecting payloads larger than `max_bytes`.
    #[must_use]
    pub const fn with_body_limit(mut self, max_bytes: usize) -> Self {
        self.body_limit_middleware = Some(BodyLimitMiddleware::new(max_bytes));
        self
    }

    /// Attaches a pre-constructed [`BodyLimitMiddleware`].
    #[must_use]
    pub const fn with_body_limit_middleware(mut self, middleware: BodyLimitMiddleware) -> Self {
        self.body_limit_middleware = Some(middleware);
        self
    }

    /// Attaches a [`RateLimiterMiddleware`] using the default system clock.
    #[must_use]
    pub fn with_rate_limit_policy(mut self, policy: RateLimitPolicy) -> Self {
        self.rate_limiter_middleware = Some(RateLimiterMiddleware::new(policy));
        self
    }

    /// Attaches a pre-constructed [`RateLimiterMiddleware`] (for example with
    /// an injectable [`forge_http::ManualRateLimitClock`]).
    #[must_use]
    pub fn with_rate_limiter(mut self, middleware: RateLimiterMiddleware) -> Self {
        self.rate_limiter_middleware = Some(middleware);
        self
    }

    /// Attaches an [`ETagMiddleware`] automatically computing strong (`weak = false`)
    /// or weak (`weak = true`) `ETag` headers and returning `304 Not Modified` on
    /// matching `GET`/`HEAD` `If-None-Match` requests.
    #[must_use]
    pub const fn with_etag(mut self, weak: bool) -> Self {
        self.etag_middleware = Some(ETagMiddleware::new(weak));
        self
    }

    /// Attaches a pre-constructed [`ETagMiddleware`].
    #[must_use]
    pub const fn with_etag_middleware(mut self, middleware: ETagMiddleware) -> Self {
        self.etag_middleware = Some(middleware);
        self
    }

    /// Attaches a pure-safe [`CompressionMiddleware`] configured by `config`
    /// supporting RFC 1952 `gzip` and RFC 1950 `deflate` negotiation.
    #[must_use]
    pub fn with_compression(mut self, config: CompressionConfig) -> Self {
        self.compression_middleware = Some(CompressionMiddleware::new(config));
        self
    }

    /// Attaches a pre-constructed [`CompressionMiddleware`].
    #[must_use]
    pub fn with_compression_middleware(mut self, middleware: CompressionMiddleware) -> Self {
        self.compression_middleware = Some(middleware);
        self
    }

    /// Attaches a sanitizing [`RequestIdMiddleware`] configured by `config`
    /// (replacing the basic [`RequestIdLayer`] with strict ASCII validation,
    /// CRLF rejection, and error-response propagation).
    #[must_use]
    pub fn with_request_id(mut self, config: RequestIdConfig) -> Self {
        self.request_id_middleware = Some(RequestIdMiddleware::new(config));
        self
    }

    /// Attaches a pre-constructed [`RequestIdMiddleware`].
    #[must_use]
    pub fn with_request_id_middleware(mut self, middleware: RequestIdMiddleware) -> Self {
        self.request_id_middleware = Some(middleware);
        self
    }

    /// Attaches a [`SecurityHeadersMiddleware`] enforcing defense-in-depth HTTP
    /// security headers, HSTS (`Strict-Transport-Security`), and optional HTTPS
    /// redirect enforcement.
    #[must_use]
    pub fn with_security_headers(mut self, config: SecurityHeadersConfig) -> Self {
        self.security_headers_middleware = Some(SecurityHeadersMiddleware::new(config));
        self
    }

    /// Attaches a pre-constructed [`SecurityHeadersMiddleware`].
    #[must_use]
    pub fn with_security_headers_middleware(
        mut self,
        middleware: SecurityHeadersMiddleware,
    ) -> Self {
        self.security_headers_middleware = Some(middleware);
        self
    }

    /// Attaches a Double-Submit Cookie [`CsrfMiddleware`] protecting state-changing
    /// HTTP methods (`POST`, `PUT`, `PATCH`, `DELETE`).
    #[must_use]
    pub fn with_csrf(mut self, config: CsrfConfig) -> Self {
        self.csrf_middleware = Some(CsrfMiddleware::new(config));
        self
    }

    /// Attaches a pre-constructed [`CsrfMiddleware`].
    #[must_use]
    pub fn with_csrf_middleware(mut self, middleware: CsrfMiddleware) -> Self {
        self.csrf_middleware = Some(middleware);
        self
    }

    /// Attaches a [`DrainMiddleware`] backed by `controller` (default
    /// `Retry-After: 5`) for graceful shutdown draining.
    #[must_use]
    pub fn with_drain_controller(mut self, controller: GracefulDrainController) -> Self {
        self.drain_middleware = Some(DrainMiddleware::new(controller));
        self
    }

    /// Attaches a pre-constructed [`DrainMiddleware`] (for example with a
    /// custom `Retry-After` delay).
    #[must_use]
    pub fn with_drain_middleware(mut self, middleware: DrainMiddleware) -> Self {
        self.drain_middleware = Some(middleware);
        self
    }

    /// Enables W3C Trace Context auto-instrumentation via
    /// [`ObservabilityMiddleware`] and mounts the Prometheus exposition endpoint
    /// at `state.config().metrics_path` (default `"/metrics"`).
    #[must_use]
    pub fn with_observability(mut self, state: ObservabilityState) -> Self {
        let default_path = state.config().metrics_path.clone();
        self.prometheus_registry = Some(Arc::clone(state.registry()));
        if self.metrics_endpoint.is_none() {
            self.metrics_endpoint = Some(default_path);
        }
        self.observability_middleware = Some(ObservabilityMiddleware::new(state.clone()));
        self.observability_state = Some(state);
        self
    }

    /// Attaches an [`ObservabilityMiddleware`] without automatically mounting
    /// the `/metrics` HTTP endpoint unless [`Self::mount_metrics_endpoint`] is
    /// also called.
    #[must_use]
    pub fn with_observability_middleware(mut self, middleware: ObservabilityMiddleware) -> Self {
        self.prometheus_registry = Some(Arc::clone(middleware.state().registry()));
        self.observability_state = Some(middleware.state().clone());
        self.observability_middleware = Some(middleware);
        self
    }

    /// Registers a [`PrometheusRegistry`] and mounts the Prometheus exposition
    /// endpoint (defaulting to `"/metrics"` unless overridden via
    /// [`Self::mount_metrics_endpoint`]).
    #[must_use]
    pub fn with_prometheus_metrics(mut self, registry: Arc<PrometheusRegistry>) -> Self {
        self.prometheus_registry = Some(registry);
        if self.metrics_endpoint.is_none() {
            self.metrics_endpoint = Some(DEFAULT_METRICS_PATH.to_owned());
        }
        self
    }

    /// Mounts the built-in `GET` Prometheus exposition endpoint at `path`
    /// (for example `"/metrics"`), returning `200 OK` with
    /// `Content-Type: text/plain; version=0.0.4; charset=utf-8`.
    #[must_use]
    pub fn mount_metrics_endpoint(mut self, path: impl Into<String>) -> Self {
        self.metrics_endpoint = Some(path.into());
        self
    }

    /// Mounts a path-traversal-hardened static file directory at `mount_prefix`
    /// (for example `"/static"` or `"/"`). Explicit API routes registered on
    /// the router always take precedence over static file mounts.
    #[must_use]
    pub fn with_static_files(
        mut self,
        mount_prefix: impl Into<String>,
        config: StaticFilesConfig,
    ) -> Self {
        self.static_mounts.push(StaticFilesMount {
            prefix: normalize_mount_prefix(&mount_prefix.into()),
            config,
        });
        self
    }

    /// Overrides the generated `x-request-id` prefix used by [`RequestIdLayer`].
    #[must_use]
    pub fn with_request_id_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.request_id_prefix = Some(prefix.into());
        self
    }

    /// Overrides the graceful connection drain timeout during server shutdown.
    #[must_use]
    pub const fn with_drain_timeout(mut self, timeout: Duration) -> Self {
        self.drain_timeout = Some(timeout);
        self
    }

    /// Builds configuration, logging, telemetry, DI services, and the compiled
    /// router into a ready-to-bind [`WebApp`].
    ///
    /// [`ConfigRoot`], [`TelemetryProvider`], and [`ShutdownToken`] are
    /// automatically registered as singletons inside the [`ServiceProvider`].
    ///
    /// # Errors
    ///
    /// Propagates configuration, logging, telemetry, DI registration, or route
    /// validation errors as structured [`ForgeError`] values.
    #[allow(clippy::too_many_lines)]
    pub fn build(mut self) -> Result<WebApp> {
        let mut cfg_builder = ConfigBuilder::new();
        for callback in self.config_callbacks {
            cfg_builder = callback(cfg_builder);
        }
        let config = Arc::new(cfg_builder.build()?);

        if let Some(log_config) = &self.log_config {
            forge_logging::init_logging(log_config)?;
        }

        let telemetry = if let Some(provider) = self.telemetry_provider {
            provider
        } else {
            let telemetry_cfg = if let Some(cfg) = self.telemetry_config {
                cfg
            } else if !config.section("telemetry").is_empty() {
                config.bind_section::<TelemetryConfig>("telemetry")?
            } else if let Some(name) = config.get_str("service:name") {
                TelemetryConfig::new(name)
            } else {
                TelemetryConfig::default()
            };

            if self.in_memory_telemetry {
                TelemetryProvider::in_memory(telemetry_cfg)?
            } else {
                TelemetryProvider::new(telemetry_cfg)?
            }
        };

        let shutdown_token = ShutdownToken::new();
        let mut service_collection = ServiceCollection::new();
        service_collection.add_singleton_instance::<ConfigRoot>(Arc::clone(&config));
        service_collection.add_singleton_instance::<TelemetryProvider>(Arc::new(telemetry.clone()));
        service_collection
            .add_singleton_instance::<ShutdownToken>(Arc::new(shutdown_token.clone()));

        let mut observability_state = self.observability_state;
        let mut observability_middleware = self.observability_middleware;

        if let Some(metrics_path) = &self.metrics_endpoint
            && let Some(state) = observability_state.as_mut()
            && state.config().metrics_path != *metrics_path
        {
            let updated = state.with_metrics_path(metrics_path.clone());
            *state = updated.clone();
            if observability_middleware.is_some() {
                observability_middleware = Some(ObservabilityMiddleware::new(updated));
            }
        }

        if let Some(state) = &observability_state {
            service_collection
                .add_singleton_instance::<ObservabilityState>(Arc::new(state.clone()));
            service_collection
                .add_singleton_instance::<PrometheusRegistry>(Arc::clone(state.registry()));
            service_collection.add_singleton_instance(Arc::clone(state.span_exporter()));
        } else if let Some(registry) = &self.prometheus_registry {
            service_collection.add_singleton_instance::<PrometheusRegistry>(Arc::clone(registry));
        }

        if let Some(ref drain_mw) = self.drain_middleware {
            service_collection.add_singleton_instance::<GracefulDrainController>(Arc::new(
                drain_mw.controller().clone(),
            ));
        }

        for callback in self.service_callbacks {
            callback(&mut service_collection, &config)?;
        }
        let services = service_collection.build();

        let health_service_name = self
            .health_service_name_override
            .unwrap_or_else(|| telemetry.config().service_name.clone());
        let readiness_checks = Arc::new(self.health_checks);
        let liveness_checks = Arc::new(self.liveness_checks);

        if let Some(health_path) = self.health_endpoint {
            let checks = Arc::clone(&readiness_checks);
            let service_name = health_service_name.clone();
            self.router = self.router.get(health_path, move |_ctx| {
                let checks = Arc::clone(&checks);
                let service_name = service_name.clone();
                async move { evaluate_health_report(&service_name, &checks).await }
            });
        }

        if let Some(live_path) = self.liveness_endpoint {
            let checks = Arc::clone(&liveness_checks);
            let service_name = health_service_name.clone();
            self.router = self.router.get(live_path, move |_ctx| {
                let checks = Arc::clone(&checks);
                let service_name = service_name.clone();
                async move {
                    if checks.is_empty() {
                        let registry = HealthRegistry::new(service_name);
                        registry.liveness_response().await
                    } else {
                        evaluate_health_report(&service_name, &checks).await
                    }
                }
            });
        }

        if let Some(ready_path) = self.readiness_endpoint {
            let checks = Arc::clone(&readiness_checks);
            let service_name = health_service_name;
            self.router = self.router.get(ready_path, move |_ctx| {
                let checks = Arc::clone(&checks);
                let service_name = service_name.clone();
                async move { evaluate_health_report(&service_name, &checks).await }
            });
        }

        if let Some(metrics_path) = self.metrics_endpoint {
            let registry = self
                .prometheus_registry
                .or_else(|| {
                    observability_state
                        .as_ref()
                        .map(|s| Arc::clone(s.registry()))
                })
                .unwrap_or_else(|| Arc::new(PrometheusRegistry::new()));
            self.router = self.router.get(metrics_path, move |_ctx| {
                let registry = Arc::clone(&registry);
                async move { Ok(prometheus_metrics_response(&registry)) }
            });
        }

        if let Some(ref security_mw) = self.security_headers_middleware {
            security_mw.config().validate()?;
        }
        if let Some(ref csrf_mw) = self.csrf_middleware {
            csrf_mw.config().validate()?;
        }

        let compiled_router = self.router.compile()?;
        let compiled_ws_router = self.ws_registry.compile()?;

        let drain_controller = self
            .drain_middleware
            .as_ref()
            .map(|mw| mw.controller().clone());

        Ok(WebApp {
            config,
            services,
            telemetry,
            shutdown_token,
            router: compiled_router,
            ws_router: compiled_ws_router,
            cors_middleware: self.cors_middleware,
            body_limit_middleware: self.body_limit_middleware,
            rate_limiter_middleware: self.rate_limiter_middleware,
            etag_middleware: self.etag_middleware,
            compression_middleware: self.compression_middleware,
            request_id_middleware: self.request_id_middleware,
            security_headers_middleware: self.security_headers_middleware,
            csrf_middleware: self.csrf_middleware,
            drain_middleware: self.drain_middleware,
            drain_controller,
            observability_state,
            observability_middleware,
            static_mounts: self.static_mounts,
            request_id_prefix: self.request_id_prefix,
            drain_timeout: self.drain_timeout,
        })
    }
}

impl fmt::Debug for WebAppBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebAppBuilder")
            .field("config_steps", &self.config_callbacks.len())
            .field("logging_configured", &self.log_config.is_some())
            .field("in_memory_telemetry", &self.in_memory_telemetry)
            .field("service_steps", &self.service_callbacks.len())
            .field("routes", &self.router.routes())
            .field("health_endpoint", &self.health_endpoint)
            .field("health_checks", &self.health_checks.len())
            .finish_non_exhaustive()
    }
}

/// Configured FORGE web application ready to bind to a TCP [`SocketAddr`].
pub struct WebApp {
    config: Arc<ConfigRoot>,
    services: ServiceProvider,
    telemetry: TelemetryProvider,
    shutdown_token: ShutdownToken,
    router: CompiledRouter,
    ws_router: CompiledWsRouter,
    cors_middleware: Option<CorsMiddleware>,
    body_limit_middleware: Option<BodyLimitMiddleware>,
    rate_limiter_middleware: Option<RateLimiterMiddleware>,
    etag_middleware: Option<ETagMiddleware>,
    compression_middleware: Option<CompressionMiddleware>,
    request_id_middleware: Option<RequestIdMiddleware>,
    security_headers_middleware: Option<SecurityHeadersMiddleware>,
    csrf_middleware: Option<CsrfMiddleware>,
    drain_middleware: Option<DrainMiddleware>,
    drain_controller: Option<GracefulDrainController>,
    observability_state: Option<ObservabilityState>,
    observability_middleware: Option<ObservabilityMiddleware>,
    static_mounts: Vec<StaticFilesMount>,
    request_id_prefix: Option<String>,
    drain_timeout: Option<Duration>,
}

impl WebApp {
    /// Returns the shared layered application [`ConfigRoot`].
    pub const fn config(&self) -> &Arc<ConfigRoot> {
        &self.config
    }

    /// Returns the root [`ServiceProvider`].
    pub const fn services(&self) -> &ServiceProvider {
        &self.services
    }

    /// Returns the [`TelemetryProvider`] attached to this web application.
    pub const fn telemetry(&self) -> &TelemetryProvider {
        &self.telemetry
    }

    /// Returns the [`ObservabilityState`] attached to this web application, if configured.
    pub const fn observability(&self) -> Option<&ObservabilityState> {
        self.observability_state.as_ref()
    }

    /// Returns the [`GracefulDrainController`] attached to this web application, if configured.
    pub const fn drain_controller(&self) -> Option<&GracefulDrainController> {
        self.drain_controller.as_ref()
    }

    /// Returns the cooperative [`ShutdownToken`] controlling this web application.
    pub const fn shutdown_token(&self) -> &ShutdownToken {
        &self.shutdown_token
    }

    /// Binds to `addr` (use `127.0.0.1:0` for collision-free ephemeral ports in
    /// tests), spawns the HTTP server on the current Tokio runtime, and returns
    /// a [`RunningWebApp`] handle.
    ///
    /// # Errors
    ///
    /// Propagates [`forge_http::ERR_HTTP_BIND`] if binding the socket fails.
    pub async fn bind(self, addr: SocketAddr) -> Result<RunningWebApp> {
        let fallback_request_id_layer = if self.request_id_middleware.is_some() {
            None
        } else {
            Some(match &self.request_id_prefix {
                Some(prefix) => RequestIdLayer::with_prefix(prefix.clone()),
                None => RequestIdLayer::new(),
            })
        };

        let router_service = RouterService {
            router: self.router.clone(),
            services: self.services.clone(),
            config: Arc::clone(&self.config),
            telemetry: self.telemetry.clone(),
            static_mounts: Arc::new(self.static_mounts),
        };

        let service = ServiceBuilder::new()
            .layer(OptionalLayer::new(self.request_id_middleware))
            .layer(OptionalLayer::new(fallback_request_id_layer))
            .layer(RoutePatternLayer {
                router: self.router,
            })
            .layer(TelemetryLayer::new(self.telemetry.clone()))
            .layer(OptionalLayer::new(self.observability_middleware))
            .layer(OptionalLayer::new(self.drain_middleware))
            .layer(OptionalLayer::new(self.security_headers_middleware))
            .layer(OptionalLayer::new(self.compression_middleware))
            .layer(OptionalLayer::new(self.cors_middleware))
            .layer(OptionalLayer::new(self.body_limit_middleware))
            .layer(OptionalLayer::new(self.rate_limiter_middleware))
            .layer(OptionalLayer::new(self.csrf_middleware))
            .layer(OptionalLayer::new(self.etag_middleware))
            .service(router_service);

        if self.ws_router.is_empty() {
            let mut server = HttpServer::bind(addr).await?;
            if let Some(timeout) = self.drain_timeout {
                server = server.with_drain_timeout(timeout);
            }
            let handle = server.spawn(service, self.shutdown_token.clone());
            let bound_addr = handle.local_addr();

            Ok(RunningWebApp {
                addr: bound_addr,
                shutdown: self.shutdown_token,
                handle,
                ws_listener_task: None,
                config: self.config,
                services: self.services,
                telemetry: self.telemetry,
                observability_state: self.observability_state,
                drain_controller: self.drain_controller,
            })
        } else {
            let public_listener = TcpListener::bind(addr).await.map_err(|err| {
                ForgeError::new(
                    ERR_HTTP_BIND,
                    format!("failed to bind WebApp listener on {addr}"),
                )
                .with_context(addr.to_string())
                .with_source(err)
            })?;
            let bound_addr = public_listener.local_addr().map_err(|err| {
                ForgeError::new(
                    ERR_HTTP_BIND,
                    "failed to query local address of bound WebApp listener",
                )
                .with_source(err)
            })?;

            let mut internal_server =
                HttpServer::bind(SocketAddr::from(([127, 0, 0, 1], 0))).await?;
            if let Some(timeout) = self.drain_timeout {
                internal_server = internal_server.with_drain_timeout(timeout);
            }
            let internal_handle = internal_server.spawn(service, self.shutdown_token.clone());
            let internal_http_addr = internal_handle.local_addr();

            let ws_task = spawn_ws_multiplex_listener(
                public_listener,
                MultiplexContext {
                    internal_http_addr,
                    ws_router: self.ws_router,
                    services: self.services.clone(),
                    config: Arc::clone(&self.config),
                    telemetry: self.telemetry.clone(),
                    shutdown: self.shutdown_token.clone(),
                    drain_timeout: self.drain_timeout.unwrap_or_else(|| Duration::from_secs(5)),
                },
            );

            Ok(RunningWebApp {
                addr: bound_addr,
                shutdown: self.shutdown_token,
                handle: internal_handle,
                ws_listener_task: Some(ws_task),
                config: self.config,
                services: self.services,
                telemetry: self.telemetry,
                observability_state: self.observability_state,
                drain_controller: self.drain_controller,
            })
        }
    }

    /// Binds to `addr` and serves requests until `Ctrl+C` or
    /// [`ShutdownToken::cancel`] is signaled, then shuts down gracefully.
    ///
    /// # Errors
    ///
    /// Propagates binding or server shutdown errors.
    pub async fn serve_until_ctrl_c(self, addr: SocketAddr) -> Result<()> {
        let running = self.bind(addr).await?;
        let token = running.shutdown_token().clone();
        tokio::select! {
            () = ctrl_c_trigger() => {}
            () = token.cancelled() => {}
        }
        running.shutdown().await
    }
}

impl fmt::Debug for WebApp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebApp")
            .field("config", &self.config)
            .field("services", &self.services)
            .field("telemetry", &self.telemetry)
            .field("shutdown_token", &self.shutdown_token)
            .finish_non_exhaustive()
    }
}

/// Active running [`WebApp`] handle exposing its bound [`SocketAddr`],
/// [`ShutdownToken`], DI container, telemetry provider, and graceful shutdown.
#[derive(Debug)]
pub struct RunningWebApp {
    addr: SocketAddr,
    shutdown: ShutdownToken,
    handle: HttpServerHandle,
    ws_listener_task: Option<JoinHandle<()>>,
    config: Arc<ConfigRoot>,
    services: ServiceProvider,
    telemetry: TelemetryProvider,
    observability_state: Option<ObservabilityState>,
    drain_controller: Option<GracefulDrainController>,
}

impl RunningWebApp {
    /// Returns the actual bound [`SocketAddr`] (including ephemeral port).
    pub const fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Returns the cooperative [`ShutdownToken`] controlling this running server.
    pub const fn shutdown_token(&self) -> &ShutdownToken {
        &self.shutdown
    }

    /// Returns the application's [`ConfigRoot`].
    pub const fn config(&self) -> &Arc<ConfigRoot> {
        &self.config
    }

    /// Returns the root [`ServiceProvider`].
    pub const fn services(&self) -> &ServiceProvider {
        &self.services
    }

    /// Returns the [`TelemetryProvider`] collecting traces and metrics.
    pub const fn telemetry(&self) -> &TelemetryProvider {
        &self.telemetry
    }

    /// Returns the [`ObservabilityState`] collecting Prometheus metrics and
    /// W3C-linked spans, if configured.
    pub const fn observability(&self) -> Option<&ObservabilityState> {
        self.observability_state.as_ref()
    }

    /// Returns the [`GracefulDrainController`] attached to this running server, if configured.
    pub const fn drain_controller(&self) -> Option<&GracefulDrainController> {
        self.drain_controller.as_ref()
    }

    /// Cancels the [`ShutdownToken`] and awaits graceful draining of all active
    /// HTTP connections.
    ///
    /// # Errors
    ///
    /// Propagates any server shutdown error from [`HttpServerHandle::shutdown`].
    pub async fn shutdown(self) -> Result<()> {
        if let Some(ref ctrl) = self.drain_controller {
            ctrl.begin_drain();
        }
        self.shutdown.cancel();
        if let Some(ws_task) = self.ws_listener_task {
            let _ = ws_task.await;
        }
        self.handle.shutdown().await
    }
}

#[derive(Clone)]
struct OptionalLayer<L> {
    inner: Option<L>,
}

impl<L> OptionalLayer<L> {
    const fn new(inner: Option<L>) -> Self {
        Self { inner }
    }
}

impl<L, S> Layer<S> for OptionalLayer<L>
where
    L: Layer<S>,
{
    type Service = OptionalService<L::Service, S>;

    fn layer(&self, inner: S) -> Self::Service {
        match &self.inner {
            Some(layer) => OptionalService::Enabled(layer.layer(inner)),
            None => OptionalService::Passthrough(inner),
        }
    }
}

#[derive(Clone)]
enum OptionalService<A, B> {
    Enabled(A),
    Passthrough(B),
}

impl<A, B> Service<HttpRequest> for OptionalService<A, B>
where
    A: Service<HttpRequest, Response = HttpResponse, Error = ForgeError> + Clone + Send + 'static,
    A::Future: Send + 'static,
    B: Service<HttpRequest, Response = HttpResponse, Error = ForgeError> + Clone + Send + 'static,
    B::Future: Send + 'static,
{
    type Response = HttpResponse;
    type Error = ForgeError;
    type Future = BoxHttpFuture;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<()>> {
        match self {
            Self::Enabled(svc) => svc.poll_ready(cx),
            Self::Passthrough(svc) => svc.poll_ready(cx),
        }
    }

    fn call(&mut self, req: HttpRequest) -> Self::Future {
        match self {
            Self::Enabled(svc) => Box::pin(svc.call(req)),
            Self::Passthrough(svc) => Box::pin(svc.call(req)),
        }
    }
}

#[derive(Clone)]
struct RoutePatternLayer {
    router: CompiledRouter,
}

impl<S> Layer<S> for RoutePatternLayer {
    type Service = RoutePatternService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        RoutePatternService {
            inner,
            router: self.router.clone(),
        }
    }
}

#[derive(Clone)]
struct RoutePatternService<S> {
    inner: S,
    router: CompiledRouter,
}

impl<S> Service<HttpRequest> for RoutePatternService<S>
where
    S: Service<HttpRequest, Response = HttpResponse, Error = ForgeError> + Clone + Send + 'static,
    S::Future: Send + 'static,
{
    type Response = HttpResponse;
    type Error = ForgeError;
    type Future = S::Future;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<()>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, mut req: HttpRequest) -> Self::Future {
        if let Some(pattern) = self.router.match_pattern(req.method(), req.path()) {
            req.set_route_pattern(pattern);
        }
        let clone = self.inner.clone();
        let mut inner = std::mem::replace(&mut self.inner, clone);
        inner.call(req)
    }
}

#[derive(Clone)]
struct RouterService {
    router: CompiledRouter,
    services: ServiceProvider,
    config: Arc<ConfigRoot>,
    telemetry: TelemetryProvider,
    static_mounts: Arc<Vec<StaticFilesMount>>,
}

impl Service<HttpRequest> for RouterService {
    type Response = HttpResponse;
    type Error = ForgeError;
    type Future = BoxHttpFuture;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, mut req: HttpRequest) -> Self::Future {
        let matched = self.router.resolve(req.method(), req.path());
        let services = self.services.clone();
        let config = Arc::clone(&self.config);
        let telemetry = self.telemetry.clone();
        let static_mounts = Arc::clone(&self.static_mounts);

        Box::pin(async move {
            match matched {
                RouteMatch::Matched {
                    pattern,
                    params,
                    handler,
                } => {
                    req.set_route_pattern(pattern);
                    req.set_params(params);
                    let scope = services.create_scope();
                    let ctx = RequestContext::new(req, scope, config, telemetry);
                    match handler(ctx).await {
                        Ok(resp) => Ok(resp),
                        Err(err) => Ok(HttpResponse::problem_json(&err)),
                    }
                }
                RouteMatch::MethodNotAllowed { allowed } => Ok(method_not_allowed_response(
                    req.method(),
                    req.path(),
                    &allowed,
                )),
                RouteMatch::NotFound => {
                    for mount in static_mounts.iter() {
                        if strip_mount_prefix(&mount.prefix, req.path()).is_some() {
                            return Ok(serve_static_file(&req, &mount.config, Some(&mount.prefix)));
                        }
                    }
                    Ok(not_found_response(req.path()))
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use forge_http::client::send_http1_request;
    use forge_http::{ProblemDetails, REQUEST_ID_HEADER, StatusCode};
    use serde::{Deserialize, Serialize};

    use crate::health::{HealthCheckFuture, HealthCheckResult, HealthReport, HealthStatus};

    use super::*;

    struct ScopeCounter(AtomicU64);

    struct ScopedRequestId {
        scope_id: u64,
    }

    struct ReadyCheck;

    impl HealthCheck for ReadyCheck {
        fn name(&self) -> &'static str {
            "ready-check"
        }

        fn check(&self) -> HealthCheckFuture<'_> {
            Box::pin(async {
                HealthCheckResult::healthy("ready-check").with_detail("all systems go")
            })
        }
    }

    #[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
    struct EchoBody {
        message: String,
    }

    #[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
    struct ItemResponse {
        id: String,
        scope_id: u64,
        same_scope: bool,
        request_id: String,
        service: String,
    }

    fn build_test_app() -> Result<WebApp> {
        WebAppBuilder::new()
            .configure(|cfg| {
                cfg.add_json_str(
                    r#"{
                        "service": { "name": "forge-web-test" },
                        "telemetry": {
                            "service_name": "forge-web-test",
                            "environment": "test"
                        }
                    }"#,
                )
            })
            .with_in_memory_telemetry()
            .configure_services(|services, _cfg| {
                services.add_singleton_instance(Arc::new(ScopeCounter(AtomicU64::new(0))));
                services.add_scoped::<ScopedRequestId, _>(|sp| {
                    let seq = sp.resolve::<ScopeCounter>()?;
                    Ok(Arc::new(ScopedRequestId {
                        scope_id: seq.0.fetch_add(1, Ordering::SeqCst) + 1,
                    }))
                });
            })
            .add_health_check(ReadyCheck)
            .add_health_endpoint("/health")
            .get("/api/items/:id", |ctx: RequestContext| async move {
                let id = ctx.required_param("id")?.to_owned();
                let first = ctx.services().resolve::<ScopedRequestId>()?;
                let second = ctx.services().resolve::<ScopedRequestId>()?;
                let payload = ItemResponse {
                    id,
                    scope_id: first.scope_id,
                    same_scope: Arc::ptr_eq(&first, &second),
                    request_id: ctx.request_id().to_owned(),
                    service: ctx
                        .config()
                        .get_str("service:name")
                        .unwrap_or("unknown")
                        .to_owned(),
                };
                HttpResponse::json(StatusCode::OK, &payload)
            })
            .post("/api/echo", |ctx: RequestContext| async move {
                let body: EchoBody = ctx.json()?;
                HttpResponse::json(StatusCode::OK, &body)
            })
            .build()
    }

    #[tokio::test]
    async fn web_app_serves_routes_scoped_di_health_errors_and_telemetry() -> Result<()> {
        let app = build_test_app()?;

        let running = app.bind(SocketAddr::from(([127, 0, 0, 1], 0))).await?;
        let addr = running.addr();

        // 1. Health endpoint
        let health_resp = send_http1_request(addr, HttpRequest::get("/health")?).await?;
        assert_eq!(health_resp.status(), StatusCode::OK);
        assert!(health_resp.header(REQUEST_ID_HEADER).is_some());
        let health: HealthReport = health_resp.json_body()?;
        assert_eq!(health.status, HealthStatus::Healthy);
        assert_eq!(health.service, "forge-web-test");
        assert_eq!(health.checks.len(), 1);
        assert_eq!(health.checks[0].name, "ready-check");

        // 2. Parameterized route + per-request scoped DI isolation
        let item_req_1 =
            HttpRequest::get("/api/items/42")?.try_with_header(REQUEST_ID_HEADER, "req-item-1")?;
        let item_resp_1 = send_http1_request(addr, item_req_1).await?;
        assert_eq!(item_resp_1.status(), StatusCode::OK);
        assert_eq!(item_resp_1.header(REQUEST_ID_HEADER), Some("req-item-1"));
        let item_1: ItemResponse = item_resp_1.json_body()?;
        assert_eq!(item_1.id, "42");
        assert!(item_1.same_scope);
        assert_eq!(item_1.request_id, "req-item-1");
        assert_eq!(item_1.service, "forge-web-test");

        let item_resp_2 = send_http1_request(addr, HttpRequest::get("/api/items/99")?).await?;
        let item_2: ItemResponse = item_resp_2.json_body()?;
        assert_eq!(item_2.id, "99");
        assert_ne!(item_1.scope_id, item_2.scope_id);

        // 3. POST JSON round-trip
        let echo_req = HttpRequest::post_json(
            "/api/echo",
            &EchoBody {
                message: "hello forge".to_owned(),
            },
        )?;
        let echo_resp = send_http1_request(addr, echo_req).await?;
        assert_eq!(echo_resp.status(), StatusCode::OK);
        assert_eq!(
            echo_resp.json_body::<EchoBody>()?,
            EchoBody {
                message: "hello forge".to_owned()
            }
        );

        // 4. 404 Not Found structured problem JSON
        let missing_resp = send_http1_request(addr, HttpRequest::get("/does-not-exist")?).await?;
        assert_eq!(missing_resp.status(), StatusCode::NOT_FOUND);
        assert!(missing_resp.header(REQUEST_ID_HEADER).is_some());
        let missing_problem: ProblemDetails = missing_resp.json_body()?;
        assert_eq!(missing_problem.status, 404);

        // 5. 405 Method Not Allowed with Allow header
        let wrong_method_req = HttpRequest::builder(Method::DELETE, "/api/echo")?;
        let wrong_method_resp = send_http1_request(addr, wrong_method_req).await?;
        assert_eq!(wrong_method_resp.status(), StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(wrong_method_resp.header("allow"), Some("POST"));
        let method_problem: ProblemDetails = wrong_method_resp.json_body()?;
        assert_eq!(method_problem.status, 405);

        let telemetry = running.telemetry().clone();
        running.shutdown().await?;

        assert_eq!(telemetry.http_request_count(), 6);
        let spans = telemetry.exported_spans()?;
        assert_eq!(spans.len(), 6);
        assert!(spans.iter().any(|s| s.name == "GET /api/items/:id"));
        assert!(spans.iter().any(|s| s.name == "POST /api/echo"));

        telemetry.shutdown()?;
        Ok(())
    }

    #[tokio::test]
    async fn web_app_handles_put_delete_invalid_json_and_handler_errors() -> Result<()> {
        let app = WebAppBuilder::new()
            .with_in_memory_telemetry()
            .put("/api/items/:id", |ctx: RequestContext| async move {
                let id = ctx.required_param("id")?.to_owned();
                let body: EchoBody = ctx.json()?;
                HttpResponse::json(
                    StatusCode::OK,
                    &serde_json::json!({ "updated": id, "message": body.message }),
                )
            })
            .delete("/api/items/:id", |ctx: RequestContext| async move {
                let id = ctx.required_param("id")?.to_owned();
                HttpResponse::json(StatusCode::OK, &serde_json::json!({ "deleted": id }))
            })
            .get("/api/fail", |_ctx: RequestContext| async {
                Err(ForgeError::foundation(750, "simulated backend fault"))
            })
            .build()?;

        let running = app.bind(SocketAddr::from(([127, 0, 0, 1], 0))).await?;
        let addr = running.addr();

        // Valid PUT
        let put_req = HttpRequest::builder(Method::PUT, "/api/items/7")?
            .with_body(r#"{"message":"updated"}"#);
        let put_resp = send_http1_request(addr, put_req).await?;
        assert_eq!(put_resp.status(), StatusCode::OK);
        let put_json: serde_json::Value = put_resp.json_body()?;
        assert_eq!(put_json["updated"], "7");
        assert_eq!(put_json["message"], "updated");

        // Invalid JSON -> 400 ProblemDetails with x-request-id
        let bad_put = HttpRequest::builder(Method::PUT, "/api/items/7")?.with_body("{broken");
        let bad_resp = send_http1_request(addr, bad_put).await?;
        assert_eq!(bad_resp.status(), StatusCode::BAD_REQUEST);
        assert!(bad_resp.header(REQUEST_ID_HEADER).is_some());
        let bad_problem: ProblemDetails = bad_resp.json_body()?;
        assert_eq!(bad_problem.status, 400);

        // DELETE
        let del_resp =
            send_http1_request(addr, HttpRequest::builder(Method::DELETE, "/api/items/7")?).await?;
        assert_eq!(del_resp.status(), StatusCode::OK);
        let del_json: serde_json::Value = del_resp.json_body()?;
        assert_eq!(del_json["deleted"], "7");

        // Handler ForgeError -> 500 ProblemDetails and error span
        let err_resp = send_http1_request(addr, HttpRequest::get("/api/fail")?).await?;
        assert_eq!(err_resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert!(err_resp.header(REQUEST_ID_HEADER).is_some());
        let err_problem: ProblemDetails = err_resp.json_body()?;
        assert_eq!(err_problem.status, 500);
        assert_eq!(err_problem.detail, "simulated backend fault");

        let telemetry = running.telemetry().clone();
        running.shutdown().await?;

        assert_eq!(telemetry.http_request_count(), 4);
        let spans = telemetry.exported_spans()?;
        assert!(
            spans
                .iter()
                .any(|s| s.name == "GET /api/fail" && s.status_error.is_some())
        );
        telemetry.shutdown()?;
        Ok(())
    }

    #[tokio::test]
    async fn web_app_serves_422_validation_problem_details_and_304_etag_caching() -> Result<()> {
        use crate::{CONTENT_TYPE_PROBLEM_JSON, ValidationProblemDetails};

        #[derive(Deserialize)]
        struct RegisterRequest {
            email: String,
            age: u32,
        }

        let app = WebAppBuilder::new()
            .with_in_memory_telemetry()
            .with_etag(false)
            .post("/api/register", |ctx: RequestContext| async move {
                let body: RegisterRequest = ctx.json()?;
                let mut problem = ValidationProblemDetails::new("Request validation failed")
                    .with_instance(ctx.path());
                if body.email.trim().is_empty() || !body.email.contains('@') {
                    problem.add_field_error("email", "must be a valid email address");
                }
                if body.age < 18 {
                    problem.add_field_error("age", "must be at least 18");
                }
                if !problem.is_empty() {
                    return problem.into_response();
                }
                HttpResponse::json(StatusCode::CREATED, &serde_json::json!({ "ok": true }))
            })
            .get("/api/catalog", |_ctx: RequestContext| async {
                let resp = HttpResponse::json(
                    StatusCode::OK,
                    &serde_json::json!({ "version": 1, "items": ["forge", "clr"] }),
                )?;
                resp.try_with_header("cache-control", "public, max-age=120")
            })
            .build()?;

        let running = app.bind(SocketAddr::from(([127, 0, 0, 1], 0))).await?;
        let addr = running.addr();

        // 1. 422 ValidationProblemDetails over real loopback HTTP
        let invalid_req = HttpRequest::post_json(
            "/api/register",
            &serde_json::json!({ "email": "", "age": 14 }),
        )?;
        let invalid_resp = send_http1_request(addr, invalid_req).await?;
        assert_eq!(invalid_resp.status(), StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(
            invalid_resp.header("content-type"),
            Some(CONTENT_TYPE_PROBLEM_JSON)
        );
        let details: ValidationProblemDetails = invalid_resp.json_body()?;
        assert_eq!(details.status, 422);
        assert_eq!(details.title, "Request validation failed");
        assert_eq!(details.instance.as_deref(), Some("/api/register"));
        assert_eq!(
            details.errors.get("email"),
            Some(&vec!["must be a valid email address".to_owned()])
        );
        assert_eq!(
            details.errors.get("age"),
            Some(&vec!["must be at least 18".to_owned()])
        );

        // 2. Unconditional GET -> 200 OK with deterministic ETag + Cache-Control
        let first_get = send_http1_request(addr, HttpRequest::get("/api/catalog")?).await?;
        assert_eq!(first_get.status(), StatusCode::OK);
        assert_eq!(
            first_get.header("cache-control"),
            Some("public, max-age=120")
        );
        let etag = first_get
            .header("etag")
            .ok_or_else(|| ForgeError::foundation(795, "missing ETag header"))?
            .to_owned();
        assert!(etag.starts_with('"') && etag.ends_with('"'));
        let payload: serde_json::Value = first_get.json_body()?;
        assert_eq!(payload["version"], 1);

        // 3. Conditional GET with matching weak ETag in comma-separated list -> 304 Not Modified
        let cond_header = format!("\"stale-tag\", W/{etag}");
        let cond_req =
            HttpRequest::get("/api/catalog")?.try_with_header("if-none-match", &cond_header)?;
        let not_mod = send_http1_request(addr, cond_req).await?;
        assert_eq!(not_mod.status(), StatusCode::NOT_MODIFIED);
        assert!(not_mod.body().is_empty());
        assert_eq!(not_mod.header("etag"), Some(etag.as_str()));
        assert_eq!(not_mod.header("cache-control"), Some("public, max-age=120"));

        // 4. Conditional GET with non-matching If-None-Match -> 200 OK with full body
        let miss_req = HttpRequest::get("/api/catalog")?
            .try_with_header("if-none-match", "\"different-etag\"")?;
        let miss_resp = send_http1_request(addr, miss_req).await?;
        assert_eq!(miss_resp.status(), StatusCode::OK);
        assert!(!miss_resp.body().is_empty());
        assert_eq!(miss_resp.header("etag"), Some(etag.as_str()));

        let telemetry = running.telemetry().clone();
        running.shutdown().await?;
        telemetry.shutdown()?;
        Ok(())
    }
}
