//! Phase 8B runnable Rust-native HTTP web application example.
//!
//! Demonstrates end-to-end composition of FORGE's Rust-native web and telemetry
//! stack:
//!
//! - [`forge_config`]: layered defaults + JSON + `FORGE_` environment overrides.
//! - [`forge_logging`]: structured logging configured from [`LogConfig`].
//! - [`forge_telemetry`]: OpenTelemetry tracing & metrics via
//!   [`forge_telemetry::TelemetryProvider`].
//! - [`forge_di`]: singleton application state alongside per-request scoped
//!   correlation services proving request-level DI scope isolation.
//! - [`forge_http`] & [`forge_web`]: typed routing (`GET /health`,
//!   `GET /api/info`, `GET /api/items/:id`, `POST /api/echo`), `x-request-id`
//!   propagation, RFC 7807 JSON errors, ephemeral-port binding (`127.0.0.1:0`),
//!   and graceful shutdown via [`forge_hosting::ShutdownToken`].

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use std::net::SocketAddr;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use forge_config::REDACTED_VALUE;
use forge_foundation::{ForgeError, Result};
use forge_http::client::send_http1_request;
use forge_http::{HttpRequest, HttpResponse, ProblemDetails, REQUEST_ID_HEADER, StatusCode};
use forge_logging::{LogConfig, LogFormat, LogLevel};
use forge_web::{
    HealthCheck, HealthCheckFuture, HealthCheckResult, HealthReport, HealthStatus, RequestContext,
    WebApp, WebAppBuilder,
};
use serde::{Deserialize, Serialize};

const DEFAULT_JSON_CONFIG: &str = r#"{
    "service": {
        "name": "forge-native-web",
        "version": "0.1.0",
        "environment": "development"
    },
    "server": {
        "bind_addr": "127.0.0.1:8080"
    },
    "telemetry": {
        "service_name": "forge-native-web",
        "service_version": "0.1.0",
        "environment": "development",
        "enable_tracing": true,
        "enable_metrics": true
    },
    "auth": {
        "api_key": "forge_web_demo_secret_key"
    }
}"#;

#[derive(Debug, Clone, Deserialize)]
struct ServiceSettings {
    name: String,
    version: String,
    environment: String,
}

#[derive(Debug, Clone, Deserialize)]
struct ServerSettings {
    bind_addr: String,
}

#[derive(Debug, Clone, Deserialize)]
struct AppSettings {
    service: ServiceSettings,
    server: ServerSettings,
}

/// Singleton application state shared across all HTTP requests.
struct AppState {
    service_name: String,
    service_version: String,
    environment: String,
    total_requests: AtomicU64,
    next_scope_id: AtomicU64,
}

impl AppState {
    fn new(settings: &ServiceSettings) -> Self {
        Self {
            service_name: settings.name.clone(),
            service_version: settings.version.clone(),
            environment: settings.environment.clone(),
            total_requests: AtomicU64::new(0),
            next_scope_id: AtomicU64::new(0),
        }
    }

    fn record_request(&self) -> u64 {
        self.total_requests.fetch_add(1, Ordering::SeqCst) + 1
    }

    fn next_scope(&self) -> u64 {
        self.next_scope_id.fetch_add(1, Ordering::SeqCst) + 1
    }
}

/// Per-request scoped correlation service proving per-request DI isolation.
struct RequestCorrelation {
    scope_id: u64,
    resolutions_in_scope: AtomicU64,
}

impl RequestCorrelation {
    const fn new(scope_id: u64) -> Self {
        Self {
            scope_id,
            resolutions_in_scope: AtomicU64::new(0),
        }
    }

    fn touch(&self) -> u64 {
        self.resolutions_in_scope.fetch_add(1, Ordering::SeqCst) + 1
    }
}

struct ConfigHealthCheck;

impl HealthCheck for ConfigHealthCheck {
    fn name(&self) -> &'static str {
        "configuration"
    }

    fn check(&self) -> HealthCheckFuture<'_> {
        Box::pin(async {
            HealthCheckResult::healthy("configuration").with_detail("layered config loaded")
        })
    }
}

struct RuntimeHealthCheck;

impl HealthCheck for RuntimeHealthCheck {
    fn name(&self) -> &'static str {
        "di-container"
    }

    fn check(&self) -> HealthCheckFuture<'_> {
        Box::pin(async {
            HealthCheckResult::healthy("di-container").with_detail("scoped DI active")
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct InfoResponse {
    service: String,
    version: String,
    environment: String,
    request_number: u64,
    scope_id: u64,
    request_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct ItemResponse {
    id: String,
    label: String,
    request_number: u64,
    scope_id: u64,
    same_scope_reused: bool,
    scope_touches: u64,
    request_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct EchoRequest {
    message: String,
    count: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct EchoResponse {
    echoed_message: String,
    count: u32,
    request_number: u64,
    scope_id: u64,
    request_id: String,
}

fn build_web_app(smoke_test: bool) -> Result<WebApp> {
    let log_level = if smoke_test {
        LogLevel::Warn
    } else {
        LogLevel::Info
    };

    let mut builder = WebAppBuilder::new()
        .configure(move |cfg| {
            let cfg = cfg
                .add_memory([
                    ("service:name", "default-web"),
                    ("service:environment", "local"),
                ])
                .add_json_str(DEFAULT_JSON_CONFIG)
                .add_env_prefix("FORGE_");

            if smoke_test {
                cfg.add_env_iter(
                    "FORGE_",
                    [
                        ("FORGE_SERVICE__ENVIRONMENT", "smoke-test"),
                        ("FORGE_TELEMETRY__ENVIRONMENT", "smoke-test"),
                    ],
                )
            } else {
                cfg
            }
        })
        .configure_logging(
            LogConfig::new()
                .with_level(log_level)
                .with_format(LogFormat::Compact),
        )
        .try_configure_services(|services, cfg| {
            let settings: AppSettings = cfg.bind()?;
            let app_state = Arc::new(AppState::new(&settings.service));
            services.add_singleton_instance(Arc::new(settings));
            services.add_singleton_instance(app_state);
            services.add_scoped::<RequestCorrelation, _>(|sp| {
                let state = sp.resolve::<AppState>()?;
                Ok(Arc::new(RequestCorrelation::new(state.next_scope())))
            });
            Ok(())
        })
        .add_health_check(ConfigHealthCheck)
        .add_health_check(RuntimeHealthCheck)
        .add_health_endpoint("/health")
        .get("/api/info", handle_info)
        .get("/api/items/:id", handle_item)
        .post("/api/echo", handle_echo);

    if smoke_test {
        builder = builder.with_in_memory_telemetry();
    }

    builder.build()
}

async fn handle_info(ctx: RequestContext) -> Result<HttpResponse> {
    let state = ctx.services().resolve::<AppState>()?;
    let corr = ctx.services().resolve::<RequestCorrelation>()?;
    let request_number = state.record_request();
    let _ = corr.touch();

    let payload = InfoResponse {
        service: state.service_name.clone(),
        version: state.service_version.clone(),
        environment: state.environment.clone(),
        request_number,
        scope_id: corr.scope_id,
        request_id: ctx.request_id().to_owned(),
    };
    HttpResponse::json(StatusCode::OK, &payload)
}

async fn handle_item(ctx: RequestContext) -> Result<HttpResponse> {
    let id = ctx.required_param("id")?.to_owned();
    let state = ctx.services().resolve::<AppState>()?;
    let first = ctx.services().resolve::<RequestCorrelation>()?;
    let second = ctx.services().resolve::<RequestCorrelation>()?;
    let request_number = state.record_request();
    let _ = first.touch();
    let touches = second.touch();

    let payload = ItemResponse {
        label: format!("forge-item-{id}"),
        id,
        request_number,
        scope_id: first.scope_id,
        same_scope_reused: Arc::ptr_eq(&first, &second),
        scope_touches: touches,
        request_id: ctx.request_id().to_owned(),
    };
    HttpResponse::json(StatusCode::OK, &payload)
}

async fn handle_echo(ctx: RequestContext) -> Result<HttpResponse> {
    let input: EchoRequest = ctx.json()?;
    let state = ctx.services().resolve::<AppState>()?;
    let corr = ctx.services().resolve::<RequestCorrelation>()?;
    let request_number = state.record_request();
    let _ = corr.touch();

    let payload = EchoResponse {
        echoed_message: input.message,
        count: input.count,
        request_number,
        scope_id: corr.scope_id,
        request_id: ctx.request_id().to_owned(),
    };
    HttpResponse::json(StatusCode::OK, &payload)
}

struct SmokeResponses {
    health_status: StatusCode,
    health_req_id: String,
    health: HealthReport,
    info_status: StatusCode,
    info_req_id: String,
    info: InfoResponse,
    item_status: StatusCode,
    item_req_id: String,
    item: ItemResponse,
    echo_status: StatusCode,
    echo_req_id: String,
    echo: EchoResponse,
    missing_status: StatusCode,
    missing_req_id: String,
    missing_problem: ProblemDetails,
}

async fn execute_smoke_requests(addr: SocketAddr) -> Result<SmokeResponses> {
    let health_resp = send_http1_request(addr, HttpRequest::get("/health")?).await?;
    let health_req_id = health_resp
        .header(REQUEST_ID_HEADER)
        .unwrap_or("")
        .to_owned();
    let health: HealthReport = health_resp.json_body()?;

    let info_req =
        HttpRequest::get("/api/info")?.try_with_header(REQUEST_ID_HEADER, "smoke-info-001")?;
    let info_resp = send_http1_request(addr, info_req).await?;
    let info_req_id = info_resp.header(REQUEST_ID_HEADER).unwrap_or("").to_owned();
    let info: InfoResponse = info_resp.json_body()?;

    let item_resp = send_http1_request(addr, HttpRequest::get("/api/items/42")?).await?;
    let item_req_id = item_resp.header(REQUEST_ID_HEADER).unwrap_or("").to_owned();
    let item: ItemResponse = item_resp.json_body()?;

    let echo_input = EchoRequest {
        message: "hello-forge-web".to_owned(),
        count: 42,
    };
    let echo_resp =
        send_http1_request(addr, HttpRequest::post_json("/api/echo", &echo_input)?).await?;
    let echo_req_id = echo_resp.header(REQUEST_ID_HEADER).unwrap_or("").to_owned();
    let echo: EchoResponse = echo_resp.json_body()?;

    let missing_resp = send_http1_request(addr, HttpRequest::get("/missing")?).await?;
    let missing_req_id = missing_resp
        .header(REQUEST_ID_HEADER)
        .unwrap_or("")
        .to_owned();
    let missing_problem: ProblemDetails = missing_resp.json_body()?;

    Ok(SmokeResponses {
        health_status: health_resp.status(),
        health_req_id,
        health,
        info_status: info_resp.status(),
        info_req_id,
        info,
        item_status: item_resp.status(),
        item_req_id,
        item,
        echo_status: echo_resp.status(),
        echo_req_id,
        echo,
        missing_status: missing_resp.status(),
        missing_req_id,
        missing_problem,
    })
}

async fn run_smoke_test(app: WebApp) -> Result<()> {
    let running = app.bind(SocketAddr::from(([127, 0, 0, 1], 0))).await?;
    let addr = running.addr();
    let res = execute_smoke_requests(addr).await?;

    let secret_redacted = running
        .config()
        .redacted_summary()
        .get("auth:api_key")
        .is_some_and(|val| val == REDACTED_VALUE);

    let telemetry = running.telemetry().clone();
    let shutdown_token = running.shutdown_token().clone();
    running.shutdown().await?;

    let request_count = telemetry.http_request_count();
    let exported_spans = telemetry.exported_spans()?;
    let exported_metrics = telemetry.exported_metrics()?;
    telemetry.shutdown()?;

    let all_request_ids_present = !res.health_req_id.is_empty()
        && res.info_req_id == "smoke-info-001"
        && res.info.request_id == "smoke-info-001"
        && !res.item_req_id.is_empty()
        && !res.echo_req_id.is_empty()
        && !res.missing_req_id.is_empty();

    let scope_isolation = res.item.same_scope_reused
        && res.item.scope_touches == 2
        && res.info.scope_id != res.item.scope_id
        && res.item.scope_id != res.echo.scope_id
        && res.info.scope_id != res.echo.scope_id;

    let checks_ok = res.health_status == StatusCode::OK
        && res.health.status == HealthStatus::Healthy
        && res.health.checks.len() == 2
        && res.info_status == StatusCode::OK
        && res.info.service == "forge-native-web"
        && res.info.environment == "smoke-test"
        && res.item_status == StatusCode::OK
        && res.item.id == "42"
        && res.echo_status == StatusCode::OK
        && res.echo.echoed_message == "hello-forge-web"
        && res.echo.count == 42
        && res.missing_status == StatusCode::NOT_FOUND
        && res.missing_problem.status == 404
        && all_request_ids_present
        && scope_isolation
        && secret_redacted
        && request_count == 5
        && exported_spans.len() == 5
        && !exported_metrics.is_empty()
        && shutdown_token.is_cancelled()
        && telemetry.is_shutdown();

    if !checks_ok {
        return Err(ForgeError::foundation(
            799,
            format!(
                "smoke-test verification failed: health={}, info={}, item={}, echo={}, missing={}, req_ids={}, scope_isolation={}, request_count={}, spans={}, metrics={}",
                res.health_status,
                res.info_status,
                res.item_status,
                res.echo_status,
                res.missing_status,
                all_request_ids_present,
                scope_isolation,
                request_count,
                exported_spans.len(),
                exported_metrics.len()
            ),
        ));
    }

    println!("FORGE Phase 8B Native Web Smoke Test: PASS");
    println!("bound_addr={addr}");
    println!("service_name={}", res.info.service);
    println!("environment={}", res.info.environment);
    println!("health_status={}", res.health.status);
    println!("health_checks={}", res.health.checks.len());
    println!("item_id={}", res.item.id);
    println!("echo_message={}", res.echo.echoed_message);
    println!("missing_status={}", res.missing_problem.status);
    println!(
        "request_id_propagated={}",
        res.info_req_id == "smoke-info-001"
    );
    println!("scope_isolation={scope_isolation}");
    println!("secret_redacted={secret_redacted}");
    println!("otel_http_requests={request_count}");
    println!("otel_exported_spans={}", exported_spans.len());
    println!("otel_exported_metric_batches={}", exported_metrics.len());
    println!("graceful_shutdown={}", shutdown_token.is_cancelled());
    Ok(())
}

async fn run_server(smoke_test: bool) -> Result<()> {
    let app = build_web_app(smoke_test)?;
    if smoke_test {
        return run_smoke_test(app).await;
    }

    let settings = app.services().resolve::<AppSettings>()?;
    let bind_addr: SocketAddr = settings.server.bind_addr.parse().map_err(|err| {
        ForgeError::foundation(
            798,
            format!("invalid server:bind_addr '{}'", settings.server.bind_addr),
        )
        .with_source(err)
    })?;

    tracing::info!(
        service = %settings.service.name,
        environment = %settings.service.environment,
        addr = %bind_addr,
        "starting forge-native-web (press Ctrl+C to stop)"
    );
    app.serve_until_ctrl_c(bind_addr).await
}

#[tokio::main]
async fn main() -> ExitCode {
    let smoke_test = std::env::args().any(|arg| arg == "--smoke-test");
    match run_server(smoke_test).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("forge-native-web error: {err}");
            ExitCode::FAILURE
        }
    }
}
