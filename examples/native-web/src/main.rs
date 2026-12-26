//! Runnable Rust-native HTTP web application example for FORGE.
//!
//! Demonstrates end-to-end composition of FORGE's Rust-native web, telemetry,
//! HS256 authentication/RBAC, and `OpenAPI` 3.1.0 stack:
//!
//! - [`forge_config`]: layered defaults + JSON + `FORGE_` environment overrides.
//! - [`forge_logging`]: structured logging configured from [`LogConfig`].
//! - [`forge_telemetry`]: OpenTelemetry tracing & metrics via
//!   [`forge_telemetry::TelemetryProvider`].
//! - [`forge_di`]: singleton application state alongside per-request scoped
//!   correlation services proving request-level DI scope isolation.
//! - [`forge_auth`]: strict HS256 JWT verification (`alg=HS256` pinned,
//!   zeroized [`forge_security::SecretBytes`] signing key, constant-time MAC
//!   verification, deterministic clock in `--smoke-test`) guarding
//!   `GET /api/admin` with `AuthPolicy::RequireRole("admin")`.
//! - [`forge_openapi`]: `OpenAPI` `3.1.0` specification served at
//!   `GET /openapi.json` with `components.securitySchemes.bearerAuth`.
//! - [`forge_http`] & [`forge_web`]: typed routing (`GET /health`,
//!   `GET /api/info`, `GET /api/items/:id`, `POST /api/echo`, `GET /api/admin`,
//!   `GET /openapi.json`), `x-request-id` propagation, RFC 7807 JSON errors,
//!   ephemeral-port binding (`127.0.0.1:0`), and graceful shutdown via
//!   [`forge_hosting::ShutdownToken`].

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use std::net::SocketAddr;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use forge_auth::{
    AuthPolicy, Claims, Hs256Auth, ManualAuthClock, TokenValidationConfig, WWW_AUTHENTICATE_BEARER,
    authorize_request, encode_base64url,
};
use forge_config::REDACTED_VALUE;
use forge_foundation::{ForgeError, Result};
use forge_http::client::send_http1_request;
use forge_http::{HttpRequest, HttpResponse, ProblemDetails, REQUEST_ID_HEADER, StatusCode};
use forge_logging::{LogConfig, LogFormat, LogLevel};
use forge_openapi::{
    OPENAPI_VERSION, OpenApiBuilder, OpenApiDocument, OperationObject, ParameterObject,
    SchemaObject, SecurityScheme,
};
use forge_security::SecretBytes;
use forge_web::{
    HealthCheck, HealthCheckFuture, HealthCheckResult, HealthReport, HealthStatus, RequestContext,
    WebApp, WebAppBuilder,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

const SMOKE_TEST_UNIX_TIME: u64 = 1_700_000_000;
const AUTH_ISSUER: &str = "forge-native-web";
const AUTH_AUDIENCE: &str = "forge-native-web-api";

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
        "api_key": "forge_web_demo_secret_key",
        "jwt_signing_key": "forge_web_demo_hs256_signing_key_32b"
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
struct AuthSettings {
    jwt_signing_key: String,
}

#[derive(Debug, Clone, Deserialize)]
struct AppSettings {
    service: ServiceSettings,
    server: ServerSettings,
    auth: AuthSettings,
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

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct AdminResponse {
    sub: String,
    roles: Vec<String>,
    request_number: u64,
    scope_id: u64,
    request_id: String,
}

fn register_openapi_schemas(builder: OpenApiBuilder) -> OpenApiBuilder {
    let problem_schema = SchemaObject::object()
        .with_property("type", SchemaObject::string(), true)
        .with_property("title", SchemaObject::string(), true)
        .with_property("status", SchemaObject::integer(), true)
        .with_property("detail", SchemaObject::string(), true)
        .with_property("code", SchemaObject::string(), true)
        .with_property("domain", SchemaObject::string(), true);

    let echo_request_schema = SchemaObject::object()
        .with_property("message", SchemaObject::string(), true)
        .with_property("count", SchemaObject::integer().with_format("uint32"), true);

    let echo_response_schema = SchemaObject::object()
        .with_property("echoed_message", SchemaObject::string(), true)
        .with_property("count", SchemaObject::integer().with_format("uint32"), true)
        .with_property(
            "request_number",
            SchemaObject::integer().with_format("uint64"),
            true,
        )
        .with_property(
            "scope_id",
            SchemaObject::integer().with_format("uint64"),
            true,
        )
        .with_property("request_id", SchemaObject::string(), true);

    let admin_response_schema = SchemaObject::object()
        .with_property("sub", SchemaObject::string(), true)
        .with_property("roles", SchemaObject::array(SchemaObject::string()), true)
        .with_property(
            "request_number",
            SchemaObject::integer().with_format("uint64"),
            true,
        )
        .with_property(
            "scope_id",
            SchemaObject::integer().with_format("uint64"),
            true,
        )
        .with_property("request_id", SchemaObject::string(), true);

    builder
        .schema("ProblemDetails", problem_schema)
        .schema("EchoRequest", echo_request_schema)
        .schema("EchoResponse", echo_response_schema)
        .schema("AdminResponse", admin_response_schema)
}

fn build_openapi_document(settings: &ServiceSettings) -> OpenApiDocument {
    let builder = OpenApiBuilder::new(&settings.name, &settings.version)
        .description("FORGE Rust-native web application with strict HS256 RBAC and OpenAPI 3.1.0.");

    register_openapi_schemas(builder)
        .add_security_scheme(
            SecurityScheme::http_bearer("bearerAuth", "JWT")
                .with_description("Strict HS256 JWT Bearer authentication"),
        )
        .get(
            "/health",
            OperationObject::new("Service health report")
                .with_operation_id("getHealth")
                .with_tag("diagnostics")
                .with_json_response("200", "Health check summary", SchemaObject::object()),
        )
        .get(
            "/api/info",
            OperationObject::new("Service runtime metadata")
                .with_operation_id("getInfo")
                .with_tag("diagnostics")
                .with_json_response("200", "Service info response", SchemaObject::object()),
        )
        .get(
            "/api/items/{id}",
            OperationObject::new("Fetch item by identifier")
                .with_operation_id("getItemById")
                .with_tag("items")
                .with_parameter(
                    ParameterObject::path("id", SchemaObject::string())
                        .with_description("Item identifier"),
                )
                .with_json_response("200", "Item details", SchemaObject::object()),
        )
        .post(
            "/api/echo",
            OperationObject::new("Echo JSON payload")
                .with_operation_id("postEcho")
                .with_tag("diagnostics")
                .with_json_request_body(
                    "Payload to echo",
                    true,
                    SchemaObject::component_ref("EchoRequest"),
                )
                .with_json_response(
                    "200",
                    "Echoed payload",
                    SchemaObject::component_ref("EchoResponse"),
                ),
        )
        .get(
            "/api/admin",
            OperationObject::new("Admin-only protected endpoint")
                .with_operation_id("getAdmin")
                .with_tag("admin")
                .require_bearer_auth("bearerAuth")
                .with_json_response(
                    "200",
                    "Authenticated admin principal details",
                    SchemaObject::component_ref("AdminResponse"),
                )
                .with_problem_response(
                    "401",
                    "Missing or invalid HS256 Bearer token",
                    SchemaObject::component_ref("ProblemDetails"),
                )
                .with_problem_response(
                    "403",
                    "Authenticated principal lacks 'admin' role",
                    SchemaObject::component_ref("ProblemDetails"),
                ),
        )
        .build()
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
        .try_configure_services(move |services, cfg| {
            let settings: AppSettings = cfg.bind()?;
            let app_state = Arc::new(AppState::new(&settings.service));
            let openapi_doc = Arc::new(build_openapi_document(&settings.service));

            let validation = TokenValidationConfig::new()
                .with_issuer(AUTH_ISSUER)
                .with_audience(AUTH_AUDIENCE);
            let mut hs256_auth =
                Hs256Auth::new(SecretBytes::new(settings.auth.jwt_signing_key.as_bytes()))?
                    .with_validation(validation);
            if smoke_test {
                let manual_clock = Arc::new(ManualAuthClock::new(SMOKE_TEST_UNIX_TIME));
                hs256_auth = hs256_auth.with_clock(Arc::clone(&manual_clock));
                services.add_singleton_instance(manual_clock);
            }

            services.add_singleton_instance(Arc::new(settings));
            services.add_singleton_instance(app_state);
            services.add_singleton_instance(Arc::new(hs256_auth));
            services.add_singleton_instance(openapi_doc);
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
        .post("/api/echo", handle_echo)
        .get("/api/admin", handle_admin)
        .get("/openapi.json", handle_openapi);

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

async fn handle_admin(ctx: RequestContext) -> Result<HttpResponse> {
    let auth = ctx.services().resolve::<Hs256Auth>()?;
    let policy = AuthPolicy::RequireRole("admin".to_owned());

    let principal = match authorize_request(&auth, ctx.request(), &policy) {
        Ok(principal) => principal,
        Err(rejection) => return Ok(rejection.into_http_response()),
    };

    let state = ctx.services().resolve::<AppState>()?;
    let corr = ctx.services().resolve::<RequestCorrelation>()?;
    let request_number = state.record_request();
    let _ = corr.touch();

    let payload = AdminResponse {
        sub: principal.sub().to_owned(),
        roles: principal.roles().to_vec(),
        request_number,
        scope_id: corr.scope_id,
        request_id: ctx.request_id().to_owned(),
    };
    HttpResponse::json(StatusCode::OK, &payload)
}

async fn handle_openapi(ctx: RequestContext) -> Result<HttpResponse> {
    let doc = ctx.services().resolve::<OpenApiDocument>()?;
    doc.to_http_response()
}

struct CoreSmokeResponses {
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

struct AuthOpenApiSmokeResponses {
    no_token_status: StatusCode,
    no_token_www_auth: String,
    no_token_problem: ProblemDetails,
    alg_none_status: StatusCode,
    tampered_status: StatusCode,
    expired_status: StatusCode,
    user_role_status: StatusCode,
    user_role_problem: ProblemDetails,
    admin_ok_status: StatusCode,
    admin_ok: AdminResponse,
    openapi_status: StatusCode,
    openapi_json: Value,
}

async fn execute_core_smoke_requests(addr: SocketAddr) -> Result<CoreSmokeResponses> {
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

    Ok(CoreSmokeResponses {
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

async fn execute_auth_and_openapi_smoke_requests(
    addr: SocketAddr,
    auth: &Hs256Auth,
) -> Result<AuthOpenApiSmokeResponses> {
    // 1. No token -> 401 + WWW-Authenticate: Bearer + RFC 7807 JSON
    let no_token_resp = send_http1_request(addr, HttpRequest::get("/api/admin")?).await?;
    let no_token_www_auth = no_token_resp
        .header("www-authenticate")
        .unwrap_or("")
        .to_owned();
    let no_token_problem: ProblemDetails = no_token_resp.json_body()?;

    // 2. alg=none forged token -> 401
    let alg_none_header = encode_base64url(br#"{"alg":"none","typ":"JWT"}"#);
    let alg_none_payload = encode_base64url(
        format!(
            r#"{{"sub":"forger","iss":"{AUTH_ISSUER}","aud":"{AUTH_AUDIENCE}","exp":{},"roles":["admin"]}}"#,
            SMOKE_TEST_UNIX_TIME + 600
        )
        .as_bytes(),
    );
    let alg_none_token = format!("{alg_none_header}.{alg_none_payload}.");
    let alg_none_req = HttpRequest::get("/api/admin")?
        .try_with_header("Authorization", &format!("Bearer {alg_none_token}"))?;
    let alg_none_resp = send_http1_request(addr, alg_none_req).await?;

    // 3. Valid HS256 token with tampered payload -> 401
    let user_claims = Claims::new("user-smoke", SMOKE_TEST_UNIX_TIME + 600)
        .with_issuer(AUTH_ISSUER)
        .with_audience(AUTH_AUDIENCE)
        .with_role("user");
    let user_token = auth.issue_token(&user_claims)?;
    let segments: Vec<&str> = user_token.split('.').collect();
    let tampered_token = if segments.len() == 3 {
        format!("{}.{}.{}", segments[0], alg_none_payload, segments[2])
    } else {
        "invalid.tampered.token".to_owned()
    };
    let tampered_req = HttpRequest::get("/api/admin")?
        .try_with_header("Authorization", &format!("Bearer {tampered_token}"))?;
    let tampered_resp = send_http1_request(addr, tampered_req).await?;

    // 4. Expired HS256 token (deterministic via ManualAuthClock, zero sleeps) -> 401
    let expired_claims = Claims::new("admin-expired", SMOKE_TEST_UNIX_TIME)
        .with_issuer(AUTH_ISSUER)
        .with_audience(AUTH_AUDIENCE)
        .with_role("admin");
    let expired_token = auth.issue_token(&expired_claims)?;
    let expired_req = HttpRequest::get("/api/admin")?
        .try_with_header("Authorization", &format!("Bearer {expired_token}"))?;
    let expired_resp = send_http1_request(addr, expired_req).await?;

    // 5. Valid HS256 token with role "user" -> 403 Forbidden
    let user_req = HttpRequest::get("/api/admin")?
        .try_with_header("Authorization", &format!("Bearer {user_token}"))?;
    let user_role_resp = send_http1_request(addr, user_req).await?;
    let user_role_problem: ProblemDetails = user_role_resp.json_body()?;

    // 6. Valid HS256 token with role "admin" -> 200 OK
    let admin_claims = Claims::new("admin-smoke", SMOKE_TEST_UNIX_TIME + 600)
        .with_issuer(AUTH_ISSUER)
        .with_audience(AUTH_AUDIENCE)
        .with_role("admin");
    let admin_token = auth.issue_token(&admin_claims)?;
    let admin_req = HttpRequest::get("/api/admin")?
        .try_with_header("Authorization", &format!("Bearer {admin_token}"))?;
    let admin_ok_resp = send_http1_request(addr, admin_req).await?;
    let admin_ok: AdminResponse = admin_ok_resp.json_body()?;

    // 7. GET /openapi.json -> 200 OK
    let openapi_resp = send_http1_request(addr, HttpRequest::get("/openapi.json")?).await?;
    let openapi_json: Value = openapi_resp.json_body()?;

    Ok(AuthOpenApiSmokeResponses {
        no_token_status: no_token_resp.status(),
        no_token_www_auth,
        no_token_problem,
        alg_none_status: alg_none_resp.status(),
        tampered_status: tampered_resp.status(),
        expired_status: expired_resp.status(),
        user_role_status: user_role_resp.status(),
        user_role_problem,
        admin_ok_status: admin_ok_resp.status(),
        admin_ok,
        openapi_status: openapi_resp.status(),
        openapi_json,
    })
}

fn verify_openapi_payload(spec: &Value) -> (bool, bool, bool) {
    let version_ok = spec["openapi"] == OPENAPI_VERSION;
    let bearer_scheme = &spec["components"]["securitySchemes"]["bearerAuth"];
    let bearer_scheme_ok = bearer_scheme["type"] == "http"
        && bearer_scheme["scheme"] == "bearer"
        && bearer_scheme["bearerFormat"] == "JWT";

    let paths = &spec["paths"];
    let all_routes_present = paths.get("/health").is_some()
        && paths.get("/api/info").is_some()
        && paths.get("/api/items/{id}").is_some()
        && paths.get("/api/echo").is_some()
        && paths.get("/api/admin").is_some();

    let admin_secured = all_routes_present
        && paths["/api/admin"]["get"]["security"]
            .as_array()
            .is_some_and(|entries| {
                entries
                    .iter()
                    .any(|entry| entry.get("bearerAuth").is_some())
            });

    (version_ok, bearer_scheme_ok, admin_secured)
}

struct OpenApiReportFlags {
    bearer_scheme: bool,
    admin_secured: bool,
}

struct CoreReportFlags {
    scope_isolation: bool,
    secret_redacted: bool,
    graceful_shutdown: bool,
}

struct SmokeReportTelemetry {
    request_count: u64,
    exported_spans_len: usize,
    exported_metrics_len: usize,
}

fn print_smoke_test_report(
    addr: SocketAddr,
    core: &CoreSmokeResponses,
    sec: &AuthOpenApiSmokeResponses,
    openapi_flags: &OpenApiReportFlags,
    core_flags: &CoreReportFlags,
    telemetry: &SmokeReportTelemetry,
) {
    println!("FORGE Phase 8B+8E Native Web Smoke Test: PASS");
    println!("bound_addr={addr}");
    println!("service_name={}", core.info.service);
    println!("environment={}", core.info.environment);
    println!("health_status={}", core.health.status);
    println!("health_checks={}", core.health.checks.len());
    println!("item_id={}", core.item.id);
    println!("echo_message={}", core.echo.echoed_message);
    println!("missing_status={}", core.missing_problem.status);
    println!("admin_no_token_status={}", sec.no_token_status.as_u16());
    println!("admin_alg_none_status={}", sec.alg_none_status.as_u16());
    println!("admin_tampered_status={}", sec.tampered_status.as_u16());
    println!("admin_expired_status={}", sec.expired_status.as_u16());
    println!("admin_user_role_status={}", sec.user_role_status.as_u16());
    println!("admin_ok_status={}", sec.admin_ok_status.as_u16());
    println!("admin_sub={}", sec.admin_ok.sub);
    println!(
        "openapi_version={}",
        sec.openapi_json["openapi"].as_str().unwrap_or("")
    );
    println!("openapi_bearer_scheme={}", openapi_flags.bearer_scheme);
    println!("openapi_admin_secured={}", openapi_flags.admin_secured);
    println!(
        "request_id_propagated={}",
        core.info_req_id == "smoke-info-001"
    );
    println!("scope_isolation={}", core_flags.scope_isolation);
    println!("secret_redacted={}", core_flags.secret_redacted);
    println!("otel_http_requests={}", telemetry.request_count);
    println!("otel_exported_spans={}", telemetry.exported_spans_len);
    println!(
        "otel_exported_metric_batches={}",
        telemetry.exported_metrics_len
    );
    println!("graceful_shutdown={}", core_flags.graceful_shutdown);
}

fn verify_auth_and_openapi_checks(
    sec: &AuthOpenApiSmokeResponses,
    openapi_version_ok: bool,
    openapi_flags: &OpenApiReportFlags,
) -> bool {
    sec.no_token_status == StatusCode::UNAUTHORIZED
        && sec.no_token_www_auth == WWW_AUTHENTICATE_BEARER
        && sec.no_token_problem.status == 401
        && sec.alg_none_status == StatusCode::UNAUTHORIZED
        && sec.tampered_status == StatusCode::UNAUTHORIZED
        && sec.expired_status == StatusCode::UNAUTHORIZED
        && sec.user_role_status == StatusCode::FORBIDDEN
        && sec.user_role_problem.status == 403
        && sec.admin_ok_status == StatusCode::OK
        && sec.admin_ok.sub == "admin-smoke"
        && sec.admin_ok.roles == vec!["admin".to_owned()]
        && sec.openapi_status == StatusCode::OK
        && openapi_version_ok
        && openapi_flags.bearer_scheme
        && openapi_flags.admin_secured
}

fn verify_core_checks(core: &CoreSmokeResponses, scope_isolation: bool) -> bool {
    let all_request_ids_present = !core.health_req_id.is_empty()
        && core.info_req_id == "smoke-info-001"
        && core.info.request_id == "smoke-info-001"
        && !core.item_req_id.is_empty()
        && !core.echo_req_id.is_empty()
        && !core.missing_req_id.is_empty();

    core.health_status == StatusCode::OK
        && core.health.status == HealthStatus::Healthy
        && core.health.checks.len() == 2
        && core.info_status == StatusCode::OK
        && core.info.service == "forge-native-web"
        && core.info.environment == "smoke-test"
        && core.item_status == StatusCode::OK
        && core.item.id == "42"
        && core.echo_status == StatusCode::OK
        && core.echo.echoed_message == "hello-forge-web"
        && core.echo.count == 42
        && core.missing_status == StatusCode::NOT_FOUND
        && core.missing_problem.status == 404
        && all_request_ids_present
        && scope_isolation
}

async fn run_smoke_test(app: WebApp) -> Result<()> {
    let auth = app.services().resolve::<Hs256Auth>()?;
    let running = app.bind(SocketAddr::from(([127, 0, 0, 1], 0))).await?;
    let addr = running.addr();

    let core = execute_core_smoke_requests(addr).await?;
    let sec = execute_auth_and_openapi_smoke_requests(addr, &auth).await?;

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

    let scope_isolation = core.item.same_scope_reused
        && core.item.scope_touches == 2
        && core.info.scope_id != core.item.scope_id
        && core.item.scope_id != core.echo.scope_id
        && core.info.scope_id != core.echo.scope_id;

    let (openapi_version_ok, bearer_scheme, admin_secured) =
        verify_openapi_payload(&sec.openapi_json);
    let openapi_flags = OpenApiReportFlags {
        bearer_scheme,
        admin_secured,
    };
    let core_flags = CoreReportFlags {
        scope_isolation,
        secret_redacted,
        graceful_shutdown: shutdown_token.is_cancelled(),
    };
    let telemetry_summary = SmokeReportTelemetry {
        request_count,
        exported_spans_len: exported_spans.len(),
        exported_metrics_len: exported_metrics.len(),
    };

    let core_checks_ok = verify_core_checks(&core, scope_isolation);
    let auth_checks_ok = verify_auth_and_openapi_checks(&sec, openapi_version_ok, &openapi_flags);
    let checks_ok = core_checks_ok
        && auth_checks_ok
        && secret_redacted
        && request_count == 12
        && exported_spans.len() == 12
        && !exported_metrics.is_empty()
        && shutdown_token.is_cancelled()
        && telemetry.is_shutdown();

    if !checks_ok {
        return Err(ForgeError::foundation(
            799,
            format!(
                "smoke-test verification failed: core_ok={core_checks_ok}, auth_ok={auth_checks_ok}, request_count={request_count}, spans={}, metrics={}",
                exported_spans.len(),
                exported_metrics.len()
            ),
        ));
    }

    print_smoke_test_report(
        addr,
        &core,
        &sec,
        &openapi_flags,
        &core_flags,
        &telemetry_summary,
    );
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
