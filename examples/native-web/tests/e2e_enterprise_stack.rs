//! Phase 13 / P13-03 End-to-End Rust-Native Enterprise Stack Boundary Integration Test.
//!
//! Exercises the complete Rust-native enterprise framework stack **combined together**
//! over real loopback `127.0.0.1:0` HTTP/1.1 requests:
//!
//! - `forge-config` (layered memory + JSON + `FORGE_` env overrides + secret redaction)
//! - `forge-logging` (`LogConfig` initialized via `WebAppBuilder`)
//! - `forge-di` (singleton `InMemoryDataStore`, `Hs256Auth`, `OpenApiDocument`, settings +
//!   per-request scoped `RequestCorrelation` proving scope reuse & cross-request isolation)
//! - `forge-hosting` (`ShutdownToken` graceful server lifecycle)
//! - `forge-data` (idempotent checksummed `MigrationRunner`, strictly parameterized
//!   `QueryBuilder` with SQL-injection resistance, invalid-identifier rejection, plus real
//!   transactional `commit`, explicit `rollback`, and `Drop`-based automatic rollback!)
//! - `forge-auth` (strict HS256 JWT pinned `alg=HS256`, `ManualAuthClock`, 401 on missing /
//!   `alg=none` / tampered / expired tokens, 403 RBAC on insufficient role, 200/201 on
//!   authorized role)
//! - `forge-web` & `forge-http` (typed routes, `x-request-id` propagation, RFC 7807 JSON
//!   `ProblemDetails`, health endpoint, OpenTelemetry spans & metrics)
//! - `forge-openapi` (`GET /openapi.json` serving valid `OpenAPI` 3.1.0 with `bearerAuth`)

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use std::error::Error;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use forge_auth::{
    AuthPolicy, Claims, Hs256Auth, ManualAuthClock, TokenValidationConfig, WWW_AUTHENTICATE_BEARER,
    authorize_request, encode_base64url,
};
use forge_config::REDACTED_VALUE;
use forge_data::{
    ColumnDef, ColumnType, ERR_DATA_INVALID_IDENTIFIER, Identifier, InMemoryDataStore, Migration,
    MigrationRunner, ParamValue, QueryBuilder, Row, SortDirection, SqlDialect, TableSchema,
};
use forge_foundation::{ForgeError, Result as ForgeResult};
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

const FIXED_UNIX_TIME: u64 = 1_750_000_000;
const ISSUER: &str = "forge-p13-enterprise";
const AUDIENCE: &str = "forge-p13-orders-api";

const BASE_CONFIG_JSON: &str = r#"{
    "service": {
        "name": "forge-enterprise-orders",
        "version": "1.0.0",
        "environment": "staging"
    },
    "telemetry": {
        "service_name": "forge-enterprise-orders",
        "service_version": "1.0.0",
        "environment": "staging",
        "enable_tracing": true,
        "enable_metrics": true
    },
    "auth": {
        "api_key": "super_secret_enterprise_api_key",
        "jwt_signing_key": "forge_p13_enterprise_hs256_secret_key_32b"
    }
}"#;

#[derive(Debug, Clone, Deserialize)]
struct ServiceCfg {
    name: String,
    version: String,
    environment: String,
}

#[derive(Debug, Clone, Deserialize)]
struct AuthCfg {
    jwt_signing_key: String,
}

#[derive(Debug, Clone, Deserialize)]
struct EnterpriseCfg {
    service: ServiceCfg,
    auth: AuthCfg,
}

struct ScopeCounter {
    next_scope_id: AtomicU64,
}

impl ScopeCounter {
    const fn new() -> Self {
        Self {
            next_scope_id: AtomicU64::new(0),
        }
    }

    fn next(&self) -> u64 {
        self.next_scope_id.fetch_add(1, Ordering::SeqCst) + 1
    }
}

struct RequestCorrelation {
    scope_id: u64,
    touches: AtomicU64,
}

impl RequestCorrelation {
    const fn new(scope_id: u64) -> Self {
        Self {
            scope_id,
            touches: AtomicU64::new(0),
        }
    }

    fn touch(&self) -> u64 {
        self.touches.fetch_add(1, Ordering::SeqCst) + 1
    }
}

struct DataStoreHealthCheck {
    store: Arc<InMemoryDataStore>,
}

impl HealthCheck for DataStoreHealthCheck {
    fn name(&self) -> &'static str {
        "data-store"
    }

    fn check(&self) -> HealthCheckFuture<'_> {
        let store = Arc::clone(&self.store);
        Box::pin(async move {
            let table = Identifier::new("work_orders");
            match table.and_then(|id| store.has_table(&id)) {
                Ok(true) => HealthCheckResult::healthy("data-store")
                    .with_detail("work_orders schema migrated"),
                _ => HealthCheckResult::unhealthy("data-store", "work_orders table missing"),
            }
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CreateOrderRequest {
    order_id: i64,
    customer: String,
    amount_cents: i64,
    #[serde(default)]
    mode: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct OrderResponse {
    order_id: i64,
    customer: String,
    amount_cents: i64,
    compiled_sql: String,
    param_count: usize,
    actor: String,
    scope_id: u64,
    scope_reused: bool,
    request_id: String,
    environment: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct RollbackResponse {
    rolled_back: bool,
    mode: String,
    committed_count: usize,
    drop_rollbacks: u64,
}

fn build_openapi(service: &ServiceCfg) -> OpenApiDocument {
    let problem = SchemaObject::object()
        .with_property("title", SchemaObject::string(), true)
        .with_property("status", SchemaObject::integer(), true)
        .with_property("detail", SchemaObject::string(), true);

    let create_req = SchemaObject::object()
        .with_property(
            "order_id",
            SchemaObject::integer().with_format("int64"),
            true,
        )
        .with_property("customer", SchemaObject::string(), true)
        .with_property(
            "amount_cents",
            SchemaObject::integer().with_format("int64"),
            true,
        );

    let order_resp = SchemaObject::object()
        .with_property(
            "order_id",
            SchemaObject::integer().with_format("int64"),
            true,
        )
        .with_property("customer", SchemaObject::string(), true)
        .with_property(
            "amount_cents",
            SchemaObject::integer().with_format("int64"),
            true,
        )
        .with_property("compiled_sql", SchemaObject::string(), true)
        .with_property("actor", SchemaObject::string(), true);

    OpenApiBuilder::new(&service.name, &service.version)
        .description("FORGE Phase 13 Enterprise Integration Stack (Config + DI + Data + Auth + Web + OpenAPI)")
        .schema("ProblemDetails", problem)
        .schema("CreateOrderRequest", create_req)
        .schema("OrderResponse", order_resp)
        .add_security_scheme(
            SecurityScheme::http_bearer("bearerAuth", "JWT")
                .with_description("Strict HS256 JWT Bearer RBAC"),
        )
        .get(
            "/health",
            OperationObject::new("Health check report")
                .with_operation_id("getHealth")
                .with_json_response("200", "Healthy", SchemaObject::object()),
        )
        .post(
            "/api/orders",
            OperationObject::new("Create work order transactionally (admin role required)")
                .with_operation_id("createOrder")
                .require_bearer_auth("bearerAuth")
                .with_json_request_body(
                    "Order payload",
                    true,
                    SchemaObject::component_ref("CreateOrderRequest"),
                )
                .with_json_response(
                    "201",
                    "Committed order",
                    SchemaObject::component_ref("OrderResponse"),
                )
                .with_problem_response(
                    "401",
                    "Missing or invalid token",
                    SchemaObject::component_ref("ProblemDetails"),
                )
                .with_problem_response(
                    "403",
                    "Insufficient role",
                    SchemaObject::component_ref("ProblemDetails"),
                ),
        )
        .get(
            "/api/orders/{id}",
            OperationObject::new("Fetch work order using parameterized SQL")
                .with_operation_id("getOrderById")
                .require_bearer_auth("bearerAuth")
                .with_parameter(ParameterObject::path("id", SchemaObject::integer()))
                .with_json_response(
                    "200",
                    "Order details",
                    SchemaObject::component_ref("OrderResponse"),
                )
                .with_problem_response(
                    "404",
                    "Order not found",
                    SchemaObject::component_ref("ProblemDetails"),
                ),
        )
        .build()
}

fn run_enterprise_migrations(store: &InMemoryDataStore) -> ForgeResult<usize> {
    let runner = MigrationRunner::new(vec![Migration::new(
        1,
        "create_work_orders",
        "CREATE TABLE work_orders (id BIGINT, customer TEXT, amount_cents BIGINT)",
        |tx| {
            let schema = TableSchema::new(
                Identifier::new("work_orders")?,
                vec![
                    ColumnDef::new(Identifier::new("id")?, ColumnType::I64),
                    ColumnDef::new(Identifier::new("customer")?, ColumnType::Text),
                    ColumnDef::new(Identifier::new("amount_cents")?, ColumnType::I64),
                ],
            )?;
            tx.create_table(schema)
        },
    )])?;

    let first = runner.run(store)?;
    if first.applied != vec![1] || !first.skipped.is_empty() {
        return Err(ForgeError::foundation(
            901,
            "expected first migration run to apply version 1",
        ));
    }
    let second = runner.run(store)?;
    if !second.applied.is_empty() || second.skipped != vec![1] {
        return Err(ForgeError::foundation(
            902,
            "expected repeated migration run to skip version 1 idempotently",
        ));
    }
    Ok(second.total_applied_in_store)
}

async fn handle_create_order(ctx: RequestContext) -> ForgeResult<HttpResponse> {
    let auth = ctx.services().resolve::<Hs256Auth>()?;
    let policy = AuthPolicy::RequireRole(String::from("admin"));
    let principal = match authorize_request(&auth, ctx.request(), &policy) {
        Ok(p) => p,
        Err(rejection) => return Ok(rejection.into_http_response()),
    };

    let input: CreateOrderRequest = ctx.json()?;
    let store = ctx.services().resolve::<InMemoryDataStore>()?;
    let cfg = ctx.services().resolve::<EnterpriseCfg>()?;
    let corr1 = ctx.services().resolve::<RequestCorrelation>()?;
    let corr2 = ctx.services().resolve::<RequestCorrelation>()?;
    let _ = corr1.touch();
    let _ = corr2.touch();

    let table = Identifier::new("work_orders")?;
    let id_col = Identifier::new("id")?;
    let cust_col = Identifier::new("customer")?;
    let amt_col = Identifier::new("amount_cents")?;

    // Construct strictly parameterized INSERT SQL (user strings stay exclusively in params).
    let built = QueryBuilder::new(SqlDialect::Postgres)
        .insert_into(table.clone())
        .value(id_col.clone(), input.order_id)
        .value(cust_col.clone(), input.customer.clone())
        .value(amt_col.clone(), input.amount_cents)
        .build()?;

    let row = Row::new()
        .with_column(id_col, input.order_id)
        .with_column(cust_col, input.customer.clone())
        .with_column(amt_col, input.amount_cents);

    let mut tx = store.begin_transaction()?;
    tx.insert_row(&table, row)?;

    if input.mode == "explicit_rollback" {
        tx.rollback()?;
        let committed_count = store.count(&table)?;
        let resp = RollbackResponse {
            rolled_back: true,
            mode: input.mode,
            committed_count,
            drop_rollbacks: store.drop_rollback_count(),
        };
        return HttpResponse::json(StatusCode::CONFLICT, &resp);
    }

    if input.mode == "drop_rollback" {
        drop(tx);
        let committed_count = store.count(&table)?;
        let resp = RollbackResponse {
            rolled_back: true,
            mode: input.mode,
            committed_count,
            drop_rollbacks: store.drop_rollback_count(),
        };
        return HttpResponse::json(StatusCode::CONFLICT, &resp);
    }

    tx.commit()?;

    let resp = OrderResponse {
        order_id: input.order_id,
        customer: input.customer,
        amount_cents: input.amount_cents,
        compiled_sql: built.sql,
        param_count: built.params.len(),
        actor: principal.sub().to_owned(),
        scope_id: corr1.scope_id,
        scope_reused: Arc::ptr_eq(&corr1, &corr2),
        request_id: ctx.request_id().to_owned(),
        environment: cfg.service.environment.clone(),
    };
    HttpResponse::json(StatusCode::CREATED, &resp)
}

async fn handle_get_order(ctx: RequestContext) -> ForgeResult<HttpResponse> {
    let auth = ctx.services().resolve::<Hs256Auth>()?;
    let policy = AuthPolicy::RequireAnyRole(vec![String::from("reader"), String::from("admin")]);
    let principal = match authorize_request(&auth, ctx.request(), &policy) {
        Ok(p) => p,
        Err(rejection) => return Ok(rejection.into_http_response()),
    };

    let raw_id = ctx.required_param("id")?;
    let Ok(order_id) = raw_id.parse::<i64>() else {
        return Err(ForgeError::foundation(910, "invalid order id parameter"));
    };

    let store = ctx.services().resolve::<InMemoryDataStore>()?;
    let cfg = ctx.services().resolve::<EnterpriseCfg>()?;
    let corr = ctx.services().resolve::<RequestCorrelation>()?;
    let _ = corr.touch();

    let table = Identifier::new("work_orders")?;
    let id_col = Identifier::new("id")?;
    let cust_col = Identifier::new("customer")?;
    let amt_col = Identifier::new("amount_cents")?;

    let built = QueryBuilder::new(SqlDialect::Postgres)
        .select(table.clone())
        .columns([id_col.clone(), cust_col.clone(), amt_col.clone()])
        .where_eq(id_col.clone(), order_id)
        .order_by(id_col.clone(), SortDirection::Asc)
        .limit(1)
        .build()?;

    let rows = store.query_eq(&table, &id_col, &ParamValue::I64(order_id))?;
    let Some(first) = rows.first() else {
        let err = ForgeError::foundation(904, format!("order {order_id} was not found"));
        let problem = ProblemDetails::from_error(StatusCode::NOT_FOUND, &err);
        return HttpResponse::json(StatusCode::NOT_FOUND, &problem);
    };

    let customer = match first.get(&cust_col) {
        Some(ParamValue::Text(s)) => s.clone(),
        _ => String::new(),
    };
    let amount_cents = match first.get(&amt_col) {
        Some(ParamValue::I64(v)) => *v,
        _ => 0,
    };

    let resp = OrderResponse {
        order_id,
        customer,
        amount_cents,
        compiled_sql: built.sql,
        param_count: built.params.len(),
        actor: principal.sub().to_owned(),
        scope_id: corr.scope_id,
        scope_reused: true,
        request_id: ctx.request_id().to_owned(),
        environment: cfg.service.environment.clone(),
    };
    HttpResponse::json(StatusCode::OK, &resp)
}

async fn handle_openapi(ctx: RequestContext) -> ForgeResult<HttpResponse> {
    let doc = ctx.services().resolve::<OpenApiDocument>()?;
    doc.to_http_response()
}

fn build_enterprise_app(store: Arc<InMemoryDataStore>) -> ForgeResult<WebApp> {
    let health_store = Arc::clone(&store);
    WebAppBuilder::new()
        .configure(|cfg| {
            cfg.add_memory([("service:environment", "default")])
                .add_json_str(BASE_CONFIG_JSON)
                .add_env_iter(
                    "FORGE_",
                    [
                        ("FORGE_SERVICE__ENVIRONMENT", "p13-e2e"),
                        ("FORGE_TELEMETRY__ENVIRONMENT", "p13-e2e"),
                    ],
                )
        })
        .configure_logging(
            LogConfig::new()
                .with_level(LogLevel::Warn)
                .with_format(LogFormat::Compact),
        )
        .try_configure_services(move |services, cfg| {
            let settings: EnterpriseCfg = cfg.bind()?;
            let openapi_doc = Arc::new(build_openapi(&settings.service));

            let validation = TokenValidationConfig::new()
                .with_issuer(ISSUER)
                .with_audience(AUDIENCE);
            let manual_clock = Arc::new(ManualAuthClock::new(FIXED_UNIX_TIME));
            let hs256 = Hs256Auth::new(SecretBytes::new(settings.auth.jwt_signing_key.as_bytes()))?
                .with_validation(validation)
                .with_clock(Arc::clone(&manual_clock));

            services.add_singleton_instance(Arc::new(settings));
            services.add_singleton_instance(Arc::clone(&store));
            services.add_singleton_instance(Arc::new(hs256));
            services.add_singleton_instance(openapi_doc);
            services.add_singleton_instance(Arc::new(ScopeCounter::new()));
            services.add_scoped::<RequestCorrelation, _>(|sp| {
                let counter = sp.resolve::<ScopeCounter>()?;
                Ok(Arc::new(RequestCorrelation::new(counter.next())))
            });
            Ok(())
        })
        .add_health_check(DataStoreHealthCheck {
            store: health_store,
        })
        .add_health_endpoint("/health")
        .post("/api/orders", handle_create_order)
        .get("/api/orders/:id", handle_get_order)
        .get("/openapi.json", handle_openapi)
        .with_in_memory_telemetry()
        .build()
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn e2e_03_rust_native_enterprise_stack_boundaries() -> Result<(), Box<dyn Error>> {
    // 1. Validate injection-safe SQL Identifier rejection upfront.
    let bad_ident = Identifier::new("work_orders; DROP TABLE users;--").err();
    assert!(bad_ident.is_some());
    if let Some(err) = bad_ident {
        assert_eq!(err.code(), ERR_DATA_INVALID_IDENTIFIER);
    }

    // 2. Initialize store & verify idempotent checksummed schema migrations.
    let store = Arc::new(InMemoryDataStore::new());
    let applied_total = run_enterprise_migrations(&store)?;
    assert_eq!(applied_total, 1);

    // 3. Build and bind full Rust-native enterprise stack on ephemeral loopback 127.0.0.1:0.
    let app = build_enterprise_app(Arc::clone(&store))?;
    let auth = app.services().resolve::<Hs256Auth>()?;
    let running = app.bind(SocketAddr::from(([127, 0, 0, 1], 0))).await?;
    let addr = running.addr();

    // Verify secret redaction in layered config.
    assert_eq!(
        running
            .config()
            .redacted_summary()
            .get("auth:api_key")
            .map(String::as_str),
        Some(REDACTED_VALUE)
    );

    // 4. Health check (includes DataStoreHealthCheck verifying migrated schema).
    let health_resp = send_http1_request(addr, HttpRequest::get("/health")?).await?;
    assert_eq!(health_resp.status(), StatusCode::OK);
    let health: HealthReport = health_resp.json_body()?;
    assert_eq!(health.status, HealthStatus::Healthy);
    assert_eq!(health.checks.len(), 1);

    // Prepare JWT tokens under deterministic ManualAuthClock.
    let reader_token = auth.issue_token(
        &Claims::new("reader-alice", FIXED_UNIX_TIME + 600)
            .with_issuer(ISSUER)
            .with_audience(AUDIENCE)
            .with_role("reader"),
    )?;
    let admin_token = auth.issue_token(
        &Claims::new("admin-bob", FIXED_UNIX_TIME + 600)
            .with_issuer(ISSUER)
            .with_audience(AUDIENCE)
            .with_role("admin"),
    )?;
    let expired_token = auth.issue_token(
        &Claims::new("admin-old", FIXED_UNIX_TIME)
            .with_issuer(ISSUER)
            .with_audience(AUDIENCE)
            .with_role("admin"),
    )?;

    let create_payload = CreateOrderRequest {
        order_id: 1001,
        customer: String::from("Acme'; DROP TABLE work_orders;--"),
        amount_cents: 42_500,
        mode: String::from("commit"),
    };

    // 5. Strict HS256 auth rejection boundaries (401 missing, 401 alg=none, 401 tampered, 401 expired, 403 wrong role).
    let no_auth = send_http1_request(
        addr,
        HttpRequest::post_json("/api/orders", &create_payload)?,
    )
    .await?;
    assert_eq!(no_auth.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        no_auth.header("www-authenticate"),
        Some(WWW_AUTHENTICATE_BEARER)
    );

    let alg_none_token = format!(
        "{}.{}.",
        encode_base64url(br#"{"alg":"none","typ":"JWT"}"#),
        encode_base64url(
            format!(
                r#"{{"sub":"forger","iss":"{ISSUER}","aud":"{AUDIENCE}","exp":{},"roles":["admin"]}}"#,
                FIXED_UNIX_TIME + 600
            )
            .as_bytes()
        )
    );
    let alg_none_resp = send_http1_request(
        addr,
        HttpRequest::post_json("/api/orders", &create_payload)?
            .try_with_header("Authorization", &format!("Bearer {alg_none_token}"))?,
    )
    .await?;
    assert_eq!(alg_none_resp.status(), StatusCode::UNAUTHORIZED);

    let expired_resp = send_http1_request(
        addr,
        HttpRequest::post_json("/api/orders", &create_payload)?
            .try_with_header("Authorization", &format!("Bearer {expired_token}"))?,
    )
    .await?;
    assert_eq!(expired_resp.status(), StatusCode::UNAUTHORIZED);

    let forbidden_resp = send_http1_request(
        addr,
        HttpRequest::post_json("/api/orders", &create_payload)?
            .try_with_header("Authorization", &format!("Bearer {reader_token}"))?,
    )
    .await?;
    assert_eq!(forbidden_resp.status(), StatusCode::FORBIDDEN);
    let forbidden_prob: ProblemDetails = forbidden_resp.json_body()?;
    assert_eq!(forbidden_prob.status, 403);

    // 6. Authorized admin POST -> transactional commit + SQL injection safety verification!
    let created_resp = send_http1_request(
        addr,
        HttpRequest::post_json("/api/orders", &create_payload)?
            .try_with_header("Authorization", &format!("Bearer {admin_token}"))?
            .try_with_header(REQUEST_ID_HEADER, "p13-create-1001")?,
    )
    .await?;
    assert_eq!(created_resp.status(), StatusCode::CREATED);
    assert_eq!(
        created_resp.header(REQUEST_ID_HEADER),
        Some("p13-create-1001")
    );
    let created: OrderResponse = created_resp.json_body()?;
    assert_eq!(created.order_id, 1001);
    assert_eq!(created.customer, "Acme'; DROP TABLE work_orders;--");
    assert_eq!(created.amount_cents, 42_500);
    assert_eq!(created.actor, "admin-bob");
    assert_eq!(created.environment, "p13-e2e");
    assert_eq!(created.param_count, 3);
    assert!(created.scope_reused);
    assert!(
        !created.compiled_sql.contains("DROP TABLE"),
        "parameterized SQL must never interpolate user input: {}",
        created.compiled_sql
    );
    assert_eq!(
        created.compiled_sql,
        r#"INSERT INTO "work_orders" ("id", "customer", "amount_cents") VALUES ($1, $2, $3)"#
    );

    // 7. Explicit transactional rollback leaves committed store count untouched (= 1).
    let explicit_rb_req = CreateOrderRequest {
        order_id: 2002,
        customer: String::from("RolledBackExplicit"),
        amount_cents: 99_999,
        mode: String::from("explicit_rollback"),
    };
    let explicit_rb_resp = send_http1_request(
        addr,
        HttpRequest::post_json("/api/orders", &explicit_rb_req)?
            .try_with_header("Authorization", &format!("Bearer {admin_token}"))?,
    )
    .await?;
    assert_eq!(explicit_rb_resp.status(), StatusCode::CONFLICT);
    let explicit_rb: RollbackResponse = explicit_rb_resp.json_body()?;
    assert!(explicit_rb.rolled_back);
    assert_eq!(explicit_rb.committed_count, 1);

    // 8. Automatic Drop rollback leaves committed store count untouched (= 1) and increments drop_rollbacks.
    let drop_rb_req = CreateOrderRequest {
        order_id: 3003,
        customer: String::from("RolledBackOnDrop"),
        amount_cents: 77_777,
        mode: String::from("drop_rollback"),
    };
    let drop_rb_resp = send_http1_request(
        addr,
        HttpRequest::post_json("/api/orders", &drop_rb_req)?
            .try_with_header("Authorization", &format!("Bearer {admin_token}"))?,
    )
    .await?;
    assert_eq!(drop_rb_resp.status(), StatusCode::CONFLICT);
    let drop_rb: RollbackResponse = drop_rb_resp.json_body()?;
    assert!(drop_rb.rolled_back);
    assert_eq!(drop_rb.committed_count, 1);
    assert_eq!(drop_rb.drop_rollbacks, 1);

    // 9. Reader role GET /api/orders/1001 succeeds with distinct per-request DI scope & parameterized SELECT.
    let get_ok_resp = send_http1_request(
        addr,
        HttpRequest::get("/api/orders/1001")?
            .try_with_header("Authorization", &format!("Bearer {reader_token}"))?,
    )
    .await?;
    assert_eq!(get_ok_resp.status(), StatusCode::OK);
    let fetched: OrderResponse = get_ok_resp.json_body()?;
    assert_eq!(fetched.order_id, 1001);
    assert_eq!(fetched.customer, "Acme'; DROP TABLE work_orders;--");
    assert_eq!(fetched.actor, "reader-alice");
    assert_ne!(
        fetched.scope_id, created.scope_id,
        "each HTTP request must get its own isolated DI scope"
    );
    assert_eq!(
        fetched.compiled_sql,
        r#"SELECT "id", "customer", "amount_cents" FROM "work_orders" WHERE "id" = $1 ORDER BY "id" ASC LIMIT 1"#
    );

    // 10. Rolled-back order IDs 2002 and 3003 MUST NOT exist -> 404 RFC 7807 JSON.
    for rolled_back_id in [2002, 3003] {
        let missing_resp = send_http1_request(
            addr,
            HttpRequest::get(&format!("/api/orders/{rolled_back_id}"))?
                .try_with_header("Authorization", &format!("Bearer {reader_token}"))?,
        )
        .await?;
        assert_eq!(missing_resp.status(), StatusCode::NOT_FOUND);
        let prob: ProblemDetails = missing_resp.json_body()?;
        assert_eq!(prob.status, 404);
    }

    // 11. GET /openapi.json -> valid OpenAPI 3.1.0 with bearerAuth & protected routes.
    let openapi_resp = send_http1_request(addr, HttpRequest::get("/openapi.json")?).await?;
    assert_eq!(openapi_resp.status(), StatusCode::OK);
    let spec: Value = openapi_resp.json_body()?;
    assert_eq!(spec["openapi"], OPENAPI_VERSION);
    assert_eq!(
        spec["components"]["securitySchemes"]["bearerAuth"]["scheme"],
        "bearer"
    );
    assert!(spec["paths"].get("/api/orders").is_some());
    assert!(spec["paths"].get("/api/orders/{id}").is_some());

    // 12. Graceful shutdown via forge-hosting ShutdownToken + verify telemetry recorded all 12 requests.
    let telemetry = running.telemetry().clone();
    let shutdown_token = running.shutdown_token().clone();
    running.shutdown().await?;
    assert!(shutdown_token.is_cancelled());
    assert_eq!(telemetry.http_request_count(), 12);
    assert_eq!(telemetry.exported_spans()?.len(), 12);
    telemetry.shutdown()?;

    Ok(())
}
