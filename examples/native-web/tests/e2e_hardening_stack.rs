//! Phase 14D End-to-End Rust-Native Web & Data Stack Hardening Loopback Tests.
//!
//! Exercises all Phase 14D production primitives wired together over real
//! `127.0.0.1:0` HTTP/1.1 loopback connections:
//!
//! - Strict [`CorsPolicy`] & [`CorsMiddleware`] (wildcard + credentials config
//!   rejection, `OPTIONS` preflight `204` / `403`, allowed & disallowed origins,
//!   `Vary: Origin`).
//! - Deterministic token-bucket [`RateLimiterMiddleware`] with injectable
//!   [`ManualRateLimitClock`] (`X-RateLimit-Limit`, `X-RateLimit-Remaining`,
//!   `429 Too Many Requests` + `Retry-After` + RFC 7807 `ProblemDetails` ->
//!   clock advance -> `200 OK` recovery).
//! - [`BodyLimitMiddleware`] rejecting oversized payloads with `413 Payload Too
//!   Large` + RFC 7807 `ProblemDetails` before route handlers run.
//! - Spec-compliant [`SseEvent`] & [`SseResponse`] (`text/event-stream; charset=utf-8`,
//!   `Cache-Control: no-cache`, `: ping\n\n`, multi-line `data:`, newline-injection
//!   hardening on `id`/`event`).
//! - Structured `/health/live` and `/health/ready` probes via [`HealthRegistry`]
//!   and [`DatabaseHealthProbe`] (`200` -> `503` on unhealthy dependency while
//!   `/health/live` stays `200` -> `200` on recovery).
//! - [`forge_data`] transactional [`BatchExecutor`] commit + rollback-on-error
//!   (zero partial writes) + validated offset & keyset [`PageRequest`]/[`PageResponse`]
//!   with parameterized `LIMIT`/`OFFSET` SQL.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use core::time::Duration;
use std::error::Error;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use forge_data::{
    BatchExecutor, ColumnDef, ColumnType, DatabaseHealthProbe, DatabaseHealthStatus,
    ERR_DATA_INVALID_PAGE, ERR_DATA_SCHEMA_VIOLATION, Identifier, InMemoryDataStore, KeysetCursor,
    PageRequest, PageResponse, ParamValue, QueryBuilder, SortDirection, SqlDialect, TableSchema,
    paginate_rows,
};
use forge_foundation::{ForgeError, Result as ForgeResult};
use forge_http::client::send_http1_request;
use forge_http::{
    CONTENT_TYPE_EVENT_STREAM, CorsPolicy, ERR_HTTP_INVALID_CORS_POLICY, ERR_HTTP_INVALID_SSE,
    ERR_HTTP_PAYLOAD_TOO_LARGE, ERR_HTTP_RATE_LIMITED, HttpRequest, HttpResponse,
    ManualRateLimitClock, Method, ProblemDetails, RATE_LIMIT_LIMIT_HEADER,
    RATE_LIMIT_REMAINING_HEADER, REQUEST_ID_HEADER, RETRY_AFTER_HEADER, RateLimitPolicy,
    RateLimiterMiddleware, SseEvent, SseResponse, StatusCode,
};
use forge_web::{
    HEALTH_LIVE_PATH, HEALTH_READY_PATH, HealthCheck, HealthCheckFuture, HealthCheckResult,
    HealthRegistry, HealthReport, HealthStatus, RequestContext, WebApp, WebAppBuilder,
};
use serde::{Deserialize, Serialize};

const ALLOWED_ORIGIN: &str = "https://console.forge.local";
const DISALLOWED_ORIGIN: &str = "https://untrusted.example";
const MAX_BODY_BYTES: usize = 256;
const MAX_PAGE_SIZE: u64 = 10;

struct DataProbeHealthCheck {
    probe: DatabaseHealthProbe<InMemoryDataStore>,
}

impl HealthCheck for DataProbeHealthCheck {
    fn name(&self) -> &str {
        self.probe.name()
    }

    fn check(&self) -> HealthCheckFuture<'_> {
        let probe = self.probe.clone();
        Box::pin(async move {
            let report = probe.check();
            match report.status {
                DatabaseHealthStatus::Healthy => HealthCheckResult::healthy(report.name)
                    .with_detail(report.detail)
                    .with_latency_ms(report.latency_ms),
                DatabaseHealthStatus::Degraded => {
                    HealthCheckResult::degraded(report.name, report.detail)
                        .with_latency_ms(report.latency_ms)
                }
                DatabaseHealthStatus::Unhealthy => {
                    HealthCheckResult::unhealthy(report.name, report.detail)
                        .with_latency_ms(report.latency_ms)
                }
            }
        })
    }
}

struct IngestCounter(AtomicUsize);

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct CatalogItem {
    id: i64,
    sku: String,
    price_cents: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BatchSeedRequest {
    items: Vec<CatalogItem>,
    inject_schema_fault: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct BatchSeedResponse {
    statements_executed: usize,
    rows_affected: usize,
    total_rows: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
struct PaginatedCatalogResponse {
    page: PageResponse<CatalogItem>,
    compiled_sql: String,
    bound_params: Vec<ParamValue>,
}

fn init_catalog_table(store: &InMemoryDataStore) -> ForgeResult<Identifier> {
    let table = Identifier::new("catalog_items")?;
    let schema = TableSchema::new(
        table.clone(),
        vec![
            ColumnDef::new(Identifier::new("id")?, ColumnType::I64),
            ColumnDef::new(Identifier::new("sku")?, ColumnType::Text),
            ColumnDef::new(Identifier::new("price_cents")?, ColumnType::I64),
        ],
    )?;
    store.create_table(schema)?;
    Ok(table)
}

async fn handle_ingest(ctx: RequestContext) -> ForgeResult<HttpResponse> {
    let counter = ctx.services().resolve::<IngestCounter>()?;
    let count = counter.0.fetch_add(1, Ordering::SeqCst) + 1;
    let body_len = ctx.request().body().len();
    HttpResponse::json(
        StatusCode::OK,
        &serde_json::json!({
            "accepted": true,
            "bytes": body_len,
            "invocations": count
        }),
    )
}

async fn handle_sse_events(_ctx: RequestContext) -> ForgeResult<HttpResponse> {
    let evt_created = SseEvent::data("order=1001\nstatus=confirmed")
        .try_with_id("evt-1")?
        .try_with_event("catalog.updated")?
        .with_retry_ms(2500);
    let evt_json = SseEvent::json(&serde_json::json!({ "ready": true, "seq": 2 }))?
        .try_with_id("evt-2")?
        .try_with_event("catalog.heartbeat")?;

    let sse = SseResponse::new()
        .with_keep_alive()
        .with_event(evt_created)
        .with_event(evt_json);
    Ok(sse.into_http_response())
}

async fn handle_batch_seed(ctx: RequestContext) -> ForgeResult<HttpResponse> {
    let req: BatchSeedRequest = ctx.json()?;
    let store = ctx.services().resolve::<InMemoryDataStore>()?;
    let table = Identifier::new("catalog_items")?;
    let id_col = Identifier::new("id")?;
    let sku_col = Identifier::new("sku")?;
    let price_col = Identifier::new("price_cents")?;

    let qb = QueryBuilder::new(SqlDialect::Postgres);
    let mut batch = BatchExecutor::new();
    for item in &req.items {
        let stmt = qb
            .insert_into(table.clone())
            .value(id_col.clone(), item.id)
            .value(sku_col.clone(), item.sku.clone())
            .value(price_col.clone(), item.price_cents)
            .build()?;
        batch = batch.push_query(stmt);
    }

    if req.inject_schema_fault {
        // Wrong column type for `price_cents` (Text instead of I64) to prove full rollback.
        let bad_stmt = qb
            .insert_into(table.clone())
            .value(id_col, 999_i64)
            .value(sku_col, "FAULT-SKU")
            .value(price_col, "not-an-integer")
            .build()?;
        batch = batch.push_query(bad_stmt);
    }

    match batch.execute(store.as_ref()) {
        Ok(report) => {
            let total_rows = store.count(&table)?;
            let resp = BatchSeedResponse {
                statements_executed: report.statements_executed,
                rows_affected: report.rows_affected,
                total_rows,
            };
            HttpResponse::json(StatusCode::CREATED, &resp)
        }
        Err(err) => Ok(HttpResponse::problem_json_with_status(
            StatusCode::BAD_REQUEST,
            &err,
        )),
    }
}

async fn handle_list_items(ctx: RequestContext) -> ForgeResult<HttpResponse> {
    let store = ctx.services().resolve::<InMemoryDataStore>()?;
    let table = Identifier::new("catalog_items")?;
    let id_col = Identifier::new("id")?;
    let sku_col = Identifier::new("sku")?;
    let price_col = Identifier::new("price_cents")?;

    let limit = ctx
        .query("limit")
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(2);

    let page_req = if let Some(after_raw) = ctx.query("after_id") {
        let after_id = after_raw.parse::<i64>().map_err(|_| {
            ForgeError::new(ERR_DATA_INVALID_PAGE, "invalid after_id query parameter")
        })?;
        PageRequest::keyset(
            limit,
            MAX_PAGE_SIZE,
            KeysetCursor::new(id_col.clone(), SortDirection::Asc).after(after_id),
        )
    } else {
        let offset = ctx
            .query("offset")
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0);
        PageRequest::offset_with_max(limit, offset, MAX_PAGE_SIZE)
    };

    let page_req = match page_req {
        Ok(req) => req,
        Err(err) => {
            return Ok(HttpResponse::problem_json_with_status(
                StatusCode::BAD_REQUEST,
                &err,
            ));
        }
    };

    let mut select = QueryBuilder::new(SqlDialect::Postgres)
        .select(table.clone())
        .columns([id_col.clone(), sku_col.clone(), price_col.clone()]);
    if !page_req.is_keyset() {
        select = select.order_by(id_col.clone(), SortDirection::Asc);
    }
    let built = select.paginate(&page_req)?.build()?;

    let row_page = paginate_rows(
        store.as_ref(),
        &table,
        &page_req,
        Some((&id_col, SortDirection::Asc)),
    )?;

    let items: Vec<CatalogItem> = row_page
        .items
        .into_iter()
        .map(|row| CatalogItem {
            id: match row.get(&id_col) {
                Some(ParamValue::I64(v)) => *v,
                _ => 0,
            },
            sku: match row.get(&sku_col) {
                Some(ParamValue::Text(s)) => s.clone(),
                _ => String::new(),
            },
            price_cents: match row.get(&price_col) {
                Some(ParamValue::I64(v)) => *v,
                _ => 0,
            },
        })
        .collect();

    let payload = PaginatedCatalogResponse {
        page: PageResponse {
            items,
            limit: row_page.limit,
            offset: row_page.offset,
            total_count: row_page.total_count,
            has_next: row_page.has_next,
            next_offset: row_page.next_offset,
            next_cursor: row_page.next_cursor,
        },
        compiled_sql: built.sql,
        bound_params: built.params,
    };
    HttpResponse::json(StatusCode::OK, &payload)
}

fn build_hardened_app(
    store: Arc<InMemoryDataStore>,
    db_probe: DatabaseHealthProbe<InMemoryDataStore>,
    clock: Arc<ManualRateLimitClock>,
    ingest_counter: Arc<IngestCounter>,
) -> ForgeResult<WebApp> {
    let cors_policy = CorsPolicy::builder()
        .allow_origin(ALLOWED_ORIGIN)
        .allow_methods([Method::GET, Method::POST])
        .allow_headers(["content-type", "x-client-id"])
        .expose_header(REQUEST_ID_HEADER)
        .max_age_secs(600)
        .allow_credentials(true)
        .build()?;

    let rate_limit_policy = RateLimitPolicy::per_second(2, 1)?.with_header_key("x-client-id");
    let rate_limiter = RateLimiterMiddleware::with_clock(rate_limit_policy, clock);

    let health_registry = HealthRegistry::new("forge-hardening-e2e")
        .with_readiness_check(DataProbeHealthCheck { probe: db_probe });

    WebAppBuilder::new()
        .with_in_memory_telemetry()
        .configure_services(move |services, _cfg| {
            services.add_singleton_instance(Arc::clone(&store));
            services.add_singleton_instance(Arc::clone(&ingest_counter));
        })
        .with_cors(cors_policy)
        .with_body_limit(MAX_BODY_BYTES)
        .with_rate_limiter(rate_limiter)
        .with_health_registry(health_registry)
        .add_health_probes()
        .post("/api/ingest", handle_ingest)
        .get("/api/events", handle_sse_events)
        .post("/api/items/batch", handle_batch_seed)
        .get("/api/items", handle_list_items)
        .build()
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn p14d_enterprise_web_and_data_hardening_loopback_e2e() -> Result<(), Box<dyn Error>> {
    // 0. Security invariants verified upfront:
    //    (a) Wildcard '*' origin + allow_credentials = true MUST be rejected.
    let bad_cors = CorsPolicy::builder()
        .allow_any_origin()
        .allow_credentials(true)
        .build();
    assert!(matches!(
        bad_cors,
        Err(ref e) if e.code() == ERR_HTTP_INVALID_CORS_POLICY
    ));
    //    (b) Newline-injected SSE control fields MUST be rejected.
    assert!(matches!(
        SseEvent::new().try_with_id("1\nevent: spoof"),
        Err(ref e) if e.code() == ERR_HTTP_INVALID_SSE
    ));
    assert!(matches!(
        SseEvent::new().try_with_event("ok\r\ndata: spoof"),
        Err(ref e) if e.code() == ERR_HTTP_INVALID_SSE
    ));

    // Set up store, database probe, deterministic clock, and loopback server.
    let store = Arc::new(InMemoryDataStore::new());
    let table = init_catalog_table(&store)?;
    let db_probe =
        DatabaseHealthProbe::new("catalog-db", Arc::clone(&store)).with_required_table(table);
    let clock = Arc::new(ManualRateLimitClock::new());
    let ingest_counter = Arc::new(IngestCounter(AtomicUsize::new(0)));

    let app = build_hardened_app(
        Arc::clone(&store),
        db_probe.clone(),
        Arc::clone(&clock),
        Arc::clone(&ingest_counter),
    )?;
    let running = app.bind(SocketAddr::from(([127, 0, 0, 1], 0))).await?;
    let addr = running.addr();

    // 1. CORS preflight (OPTIONS) + allowed origin + disallowed origin.
    let preflight_ok = send_http1_request(
        addr,
        HttpRequest::builder(Method::OPTIONS, "/api/items")?
            .try_with_header("origin", ALLOWED_ORIGIN)?
            .try_with_header("access-control-request-method", "POST")?
            .try_with_header(
                "access-control-request-headers",
                "content-type, x-client-id",
            )?,
    )
    .await?;
    assert_eq!(preflight_ok.status(), StatusCode::NO_CONTENT);
    assert_eq!(
        preflight_ok.header("access-control-allow-origin"),
        Some(ALLOWED_ORIGIN)
    );
    assert_eq!(
        preflight_ok.header("access-control-allow-credentials"),
        Some("true")
    );
    assert_eq!(
        preflight_ok.header("access-control-allow-methods"),
        Some("GET, POST")
    );
    assert_eq!(
        preflight_ok.header("access-control-allow-headers"),
        Some("content-type, x-client-id")
    );
    assert_eq!(preflight_ok.header("access-control-max-age"), Some("600"));
    assert_eq!(preflight_ok.header("vary"), Some("Origin"));
    assert!(preflight_ok.header(REQUEST_ID_HEADER).is_some());

    let preflight_denied = send_http1_request(
        addr,
        HttpRequest::builder(Method::OPTIONS, "/api/items")?
            .try_with_header("origin", DISALLOWED_ORIGIN)?
            .try_with_header("access-control-request-method", "GET")?,
    )
    .await?;
    assert_eq!(preflight_denied.status(), StatusCode::FORBIDDEN);
    assert!(
        preflight_denied
            .header("access-control-allow-origin")
            .is_none()
    );
    assert_eq!(preflight_denied.header("vary"), Some("Origin"));

    let cors_allowed_get = send_http1_request(
        addr,
        HttpRequest::get("/api/items")?
            .try_with_header("origin", ALLOWED_ORIGIN)?
            .try_with_header("x-client-id", "cors-client-1")?,
    )
    .await?;
    assert_eq!(cors_allowed_get.status(), StatusCode::OK);
    assert_eq!(
        cors_allowed_get.header("access-control-allow-origin"),
        Some(ALLOWED_ORIGIN)
    );
    assert_eq!(
        cors_allowed_get.header("access-control-expose-headers"),
        Some(REQUEST_ID_HEADER)
    );
    assert_eq!(cors_allowed_get.header("vary"), Some("Origin"));

    let cors_disallowed_get = send_http1_request(
        addr,
        HttpRequest::get("/api/items")?
            .try_with_header("origin", DISALLOWED_ORIGIN)?
            .try_with_header("x-client-id", "cors-client-2")?,
    )
    .await?;
    assert_eq!(cors_disallowed_get.status(), StatusCode::OK);
    assert!(
        cors_disallowed_get
            .header("access-control-allow-origin")
            .is_none()
    );
    assert_eq!(cors_disallowed_get.header("vary"), Some("Origin"));

    // 2. Deterministic Token-Bucket Rate Limiter: burst (2) -> 429 -> clock advance -> 200 recovery.
    let rl_1 = send_http1_request(
        addr,
        HttpRequest::get("/api/items")?.try_with_header("x-client-id", "rl-tenant-a")?,
    )
    .await?;
    assert_eq!(rl_1.status(), StatusCode::OK);
    assert_eq!(rl_1.header(RATE_LIMIT_LIMIT_HEADER), Some("2"));
    assert_eq!(rl_1.header(RATE_LIMIT_REMAINING_HEADER), Some("1"));

    let rl_2 = send_http1_request(
        addr,
        HttpRequest::get("/api/items")?.try_with_header("x-client-id", "rl-tenant-a")?,
    )
    .await?;
    assert_eq!(rl_2.status(), StatusCode::OK);
    assert_eq!(rl_2.header(RATE_LIMIT_REMAINING_HEADER), Some("0"));

    let rl_3 = send_http1_request(
        addr,
        HttpRequest::get("/api/items")?.try_with_header("x-client-id", "rl-tenant-a")?,
    )
    .await?;
    assert_eq!(rl_3.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(rl_3.header(RATE_LIMIT_LIMIT_HEADER), Some("2"));
    assert_eq!(rl_3.header(RATE_LIMIT_REMAINING_HEADER), Some("0"));
    assert_eq!(rl_3.header(RETRY_AFTER_HEADER), Some("1"));
    assert_eq!(
        rl_3.header("content-type"),
        Some("application/problem+json")
    );
    let rl_prob: ProblemDetails = rl_3.json_body()?;
    assert_eq!(rl_prob.status, 429);
    assert_eq!(rl_prob.code, ERR_HTTP_RATE_LIMITED.to_string());

    // Independent client key is unaffected.
    let rl_other = send_http1_request(
        addr,
        HttpRequest::get("/api/items")?.try_with_header("x-client-id", "rl-tenant-b")?,
    )
    .await?;
    assert_eq!(rl_other.status(), StatusCode::OK);

    // Advance deterministic clock by 1 second -> tenant-a recovers cleanly!
    clock.advance(Duration::from_secs(1));
    let rl_recovered = send_http1_request(
        addr,
        HttpRequest::get("/api/items")?.try_with_header("x-client-id", "rl-tenant-a")?,
    )
    .await?;
    assert_eq!(rl_recovered.status(), StatusCode::OK);
    assert_eq!(rl_recovered.header(RATE_LIMIT_REMAINING_HEADER), Some("0"));

    // 3. Body size limit middleware: small passes, oversized -> 413 ProblemDetails (handler skipped).
    let small_ok = send_http1_request(
        addr,
        HttpRequest::builder(Method::POST, "/api/ingest")?
            .try_with_header("x-client-id", "body-client")?
            .with_body(r#"{"ok":true}"#),
    )
    .await?;
    assert_eq!(small_ok.status(), StatusCode::OK);
    assert_eq!(ingest_counter.0.load(Ordering::SeqCst), 1);

    let oversized_payload = "x".repeat(MAX_BODY_BYTES + 64);
    let oversized_resp = send_http1_request(
        addr,
        HttpRequest::builder(Method::POST, "/api/ingest")?
            .try_with_header("x-client-id", "body-client")?
            .with_body(oversized_payload),
    )
    .await?;
    assert_eq!(oversized_resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(
        oversized_resp.header("content-type"),
        Some("application/problem+json")
    );
    let body_prob: ProblemDetails = oversized_resp.json_body()?;
    assert_eq!(body_prob.status, 413);
    assert_eq!(body_prob.code, ERR_HTTP_PAYLOAD_TOO_LARGE.to_string());
    // Handler MUST NOT have been invoked for the oversized payload!
    assert_eq!(ingest_counter.0.load(Ordering::SeqCst), 1);

    // 4. Server-Sent Events (SSE) endpoint.
    let sse_resp = send_http1_request(
        addr,
        HttpRequest::get("/api/events")?.try_with_header("x-client-id", "sse-client")?,
    )
    .await?;
    assert_eq!(sse_resp.status(), StatusCode::OK);
    assert_eq!(
        sse_resp.header("content-type"),
        Some(CONTENT_TYPE_EVENT_STREAM)
    );
    assert_eq!(sse_resp.header("cache-control"), Some("no-cache"));
    let expected_sse = concat!(
        ": ping\n\n",
        "id: evt-1\n",
        "event: catalog.updated\n",
        "retry: 2500\n",
        "data: order=1001\n",
        "data: status=confirmed\n\n",
        "id: evt-2\n",
        "event: catalog.heartbeat\n",
        "data: {\"ready\":true,\"seq\":2}\n\n",
    );
    assert_eq!(sse_resp.body_text()?, expected_sse);

    // 5. /health/live (200) and /health/ready (200 -> 503 when DB probe flips unhealthy -> 200 recovery).
    let live_1 = send_http1_request(
        addr,
        HttpRequest::get(HEALTH_LIVE_PATH)?.try_with_header("x-client-id", "probe-1")?,
    )
    .await?;
    assert_eq!(live_1.status(), StatusCode::OK);
    let live_report: HealthReport = live_1.json_body()?;
    assert_eq!(live_report.status, HealthStatus::Healthy);

    let ready_1 = send_http1_request(
        addr,
        HttpRequest::get(HEALTH_READY_PATH)?.try_with_header("x-client-id", "probe-2")?,
    )
    .await?;
    assert_eq!(ready_1.status(), StatusCode::OK);
    let ready_report: HealthReport = ready_1.json_body()?;
    assert_eq!(ready_report.status, HealthStatus::Healthy);
    assert_eq!(ready_report.checks.len(), 1);
    assert_eq!(ready_report.checks[0].name, "catalog-db");

    // Flip database health probe unhealthy -> /health/live stays 200, /health/ready becomes 503!
    db_probe.mark_unavailable("primary db failover in progress");

    let live_during_outage = send_http1_request(
        addr,
        HttpRequest::get(HEALTH_LIVE_PATH)?.try_with_header("x-client-id", "probe-3")?,
    )
    .await?;
    assert_eq!(live_during_outage.status(), StatusCode::OK);

    let ready_during_outage = send_http1_request(
        addr,
        HttpRequest::get(HEALTH_READY_PATH)?.try_with_header("x-client-id", "probe-4")?,
    )
    .await?;
    assert_eq!(
        ready_during_outage.status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    let outage_report: HealthReport = ready_during_outage.json_body()?;
    assert_eq!(outage_report.status, HealthStatus::Unhealthy);
    assert_eq!(
        outage_report.checks[0].detail.as_deref(),
        Some("primary db failover in progress")
    );

    // Recover database probe -> /health/ready returns 200 OK again.
    db_probe.mark_available();
    let ready_recovered = send_http1_request(
        addr,
        HttpRequest::get(HEALTH_READY_PATH)?.try_with_header("x-client-id", "probe-5")?,
    )
    .await?;
    assert_eq!(ready_recovered.status(), StatusCode::OK);

    // 6. forge-data transactional batch commit + rollback-on-error + validated pagination.
    let batch_ok_req = BatchSeedRequest {
        items: vec![
            CatalogItem {
                id: 1,
                sku: String::from("SKU-1"),
                price_cents: 1000,
            },
            CatalogItem {
                id: 2,
                sku: String::from("SKU-2"),
                price_cents: 2000,
            },
            CatalogItem {
                id: 3,
                sku: String::from("SKU-3"),
                price_cents: 3000,
            },
        ],
        inject_schema_fault: false,
    };
    let batch_ok_resp = send_http1_request(
        addr,
        HttpRequest::post_json("/api/items/batch", &batch_ok_req)?
            .try_with_header("x-client-id", "data-batch-1")?,
    )
    .await?;
    assert_eq!(batch_ok_resp.status(), StatusCode::CREATED);
    let seeded: BatchSeedResponse = batch_ok_resp.json_body()?;
    assert_eq!(seeded.statements_executed, 3);
    assert_eq!(seeded.rows_affected, 3);
    assert_eq!(seeded.total_rows, 3);

    // Add 2 more items atomically in a second batch (total = 5).
    let batch_ok_req_2 = BatchSeedRequest {
        items: vec![
            CatalogItem {
                id: 4,
                sku: String::from("SKU-4"),
                price_cents: 4000,
            },
            CatalogItem {
                id: 5,
                sku: String::from("SKU-5"),
                price_cents: 5000,
            },
        ],
        inject_schema_fault: false,
    };
    let batch_ok_resp_2 = send_http1_request(
        addr,
        HttpRequest::post_json("/api/items/batch", &batch_ok_req_2)?
            .try_with_header("x-client-id", "data-batch-2")?,
    )
    .await?;
    assert_eq!(batch_ok_resp_2.status(), StatusCode::CREATED);
    assert_eq!(
        batch_ok_resp_2.json_body::<BatchSeedResponse>()?.total_rows,
        5
    );

    // Failing batch (valid row #6 followed by schema violation) MUST roll back completely (still 5 rows!).
    let batch_fail_req = BatchSeedRequest {
        items: vec![CatalogItem {
            id: 6,
            sku: String::from("SKU-6-SHOULD-ROLLBACK"),
            price_cents: 6000,
        }],
        inject_schema_fault: true,
    };
    let batch_fail_resp = send_http1_request(
        addr,
        HttpRequest::post_json("/api/items/batch", &batch_fail_req)?
            .try_with_header("x-client-id", "data-batch-3")?,
    )
    .await?;
    assert_eq!(batch_fail_resp.status(), StatusCode::BAD_REQUEST);
    let batch_fail_prob: ProblemDetails = batch_fail_resp.json_body()?;
    assert_eq!(batch_fail_prob.code, ERR_DATA_SCHEMA_VIOLATION.to_string());
    assert_eq!(store.count(&Identifier::new("catalog_items")?)?, 5);

    // Validated offset pagination (page 1: limit=2, offset=0)
    let page1_resp = send_http1_request(
        addr,
        HttpRequest::get("/api/items?limit=2&offset=0")?
            .try_with_header("x-client-id", "page-client-1")?,
    )
    .await?;
    assert_eq!(page1_resp.status(), StatusCode::OK);
    let page1: PaginatedCatalogResponse = page1_resp.json_body()?;
    assert_eq!(page1.page.items.len(), 2);
    assert_eq!(page1.page.items[0].id, 1);
    assert_eq!(page1.page.items[1].id, 2);
    assert_eq!(page1.page.total_count, 5);
    assert!(page1.page.has_next);
    assert_eq!(page1.page.next_offset, Some(2));
    assert_eq!(
        page1.compiled_sql,
        r#"SELECT "id", "sku", "price_cents" FROM "catalog_items" ORDER BY "id" ASC LIMIT $1 OFFSET $2"#
    );
    assert_eq!(
        page1.bound_params,
        vec![ParamValue::I64(2), ParamValue::I64(0)]
    );

    // Final offset page (limit=2, offset=4 -> 1 item, has_next=false)
    let page3_resp = send_http1_request(
        addr,
        HttpRequest::get("/api/items?limit=2&offset=4")?
            .try_with_header("x-client-id", "page-client-2")?,
    )
    .await?;
    assert_eq!(page3_resp.status(), StatusCode::OK);
    let page3: PaginatedCatalogResponse = page3_resp.json_body()?;
    assert_eq!(page3.page.items.len(), 1);
    assert_eq!(page3.page.items[0].id, 5);
    assert!(!page3.page.has_next);
    assert_eq!(page3.page.next_offset, None);

    // Keyset pagination (limit=2, after_id=2 -> items 3 & 4, next_cursor=4)
    let keyset_resp = send_http1_request(
        addr,
        HttpRequest::get("/api/items?limit=2&after_id=2")?
            .try_with_header("x-client-id", "page-client-3")?,
    )
    .await?;
    assert_eq!(keyset_resp.status(), StatusCode::OK);
    let keyset_page: PaginatedCatalogResponse = keyset_resp.json_body()?;
    assert_eq!(keyset_page.page.items.len(), 2);
    assert_eq!(keyset_page.page.items[0].id, 3);
    assert_eq!(keyset_page.page.items[1].id, 4);
    assert!(keyset_page.page.has_next);
    assert_eq!(keyset_page.page.next_cursor, Some(ParamValue::I64(4)));
    assert_eq!(
        keyset_page.compiled_sql,
        r#"SELECT "id", "sku", "price_cents" FROM "catalog_items" WHERE "id" > $1 ORDER BY "id" ASC LIMIT $2"#
    );
    assert_eq!(
        keyset_page.bound_params,
        vec![ParamValue::I64(2), ParamValue::I64(2)]
    );

    // Invalid pagination bounds (limit=0 and limit > max_page_size) -> 400 ProblemDetails
    for bad_query in [
        "/api/items?limit=0&offset=0",
        "/api/items?limit=99&offset=0",
    ] {
        let bad_page = send_http1_request(
            addr,
            HttpRequest::get(bad_query)?.try_with_header("x-client-id", "page-client-err")?,
        )
        .await?;
        assert_eq!(bad_page.status(), StatusCode::BAD_REQUEST);
        let prob: ProblemDetails = bad_page.json_body()?;
        assert_eq!(prob.code, ERR_DATA_INVALID_PAGE.to_string());
    }

    // Graceful shutdown
    let telemetry = running.telemetry().clone();
    running.shutdown().await?;
    telemetry.shutdown()?;
    Ok(())
}
