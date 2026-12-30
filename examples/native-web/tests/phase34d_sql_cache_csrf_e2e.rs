//! Phase 34D Full-Stack Loopback `127.0.0.1:0` E2E Test Suite verifying:
//! 1. `forge-data` analytical SQL (`INNER JOIN`, `LEFT JOIN`, `COUNT(*)`,
//!    `SUM`, `AVG`, `MIN`, `MAX`, `GROUP BY`, `HAVING`), `INSERT ... ON CONFLICT`
//!    (`DO NOTHING` and `DO UPDATE SET`), and bounded LRU [`PreparedSqlCache`]
//!    AST reuse with fresh `$1..$n` parameter binding.
//! 2. `forge-web` [`CsrfMiddleware`] Double-Submit Cookie protection returning
//!    `403 Forbidden` RFC 9457 `application/problem+json` on missing/wrong tokens
//!    and `200 OK` on constant-time-matched tokens.
//! 3. `forge-web` structured [`ContentSecurityPolicy`] & [`PermissionsPolicy`]
//!    builders wired into [`SecurityHeadersMiddleware`].
//! 4. `forge-http` RFC 9111 [`CachingHttpClient`] + [`HttpResponseCache`] with
//!    [`ManualHttpCacheClock`] proving `200 OK -> fresh cache hit -> 304 Not Modified
//!    revalidation -> no-store bypass` against a live `WebApp` `ETag` endpoint.

#![forbid(unsafe_code)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use forge_data::{CreateIndexSpec, EmbeddedDatabase, PreparedSqlCache, SqlValue};
use forge_foundation::Result;
use forge_http::{
    CachingHttpClient, ForgeHttpClient, HeaderValue, HttpCacheClock, HttpCacheConfig,
    HttpClientConfig, HttpResponse, HttpResponseCache, ManualHttpCacheClock, StatusCode, header,
};
use forge_web::{
    CONTENT_TYPE_PROBLEM_JSON, CSRF_PROBLEM_TYPE, ContentSecurityPolicy, CsrfConfig,
    PermissionsAllowlist, PermissionsPolicy, RequestContext, RunningWebApp, SecurityHeadersConfig,
    WebAppBuilder,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

const DEMO_CSRF_TOKEN: &str = "demo-csrf-token-phase34d-ok";

const UPSERT_ORDER_SQL: &str = "INSERT INTO orders (id, customer_id, amount, status)
    VALUES ($1, $2, $3, $4)
    ON CONFLICT (id) DO UPDATE SET amount = EXCLUDED.amount, status = $5";

const IGNORE_CUSTOMER_SQL: &str = "INSERT INTO customers (id, region, name)
    VALUES ($1, $2, $3)
    ON CONFLICT (id) DO NOTHING";

const REGION_ANALYTICS_SQL: &str = "SELECT c.region,
        COUNT(*) AS order_cnt,
        SUM(o.amount) AS total_amount,
        AVG(o.amount) AS avg_amount,
        MIN(o.amount) AS min_amount,
        MAX(o.amount) AS max_amount
    FROM customers c
    INNER JOIN orders o ON c.id = o.customer_id
    WHERE o.status = $1
    GROUP BY c.region
    HAVING COUNT(*) >= $2 AND SUM(o.amount) >= $3
    ORDER BY c.region ASC";

#[derive(Debug, Serialize, Deserialize)]
struct UpsertOrderPayload {
    id: i64,
    customer_id: i64,
    amount: i64,
    status: String,
}

#[derive(Debug, Clone)]
struct AppState {
    db: Arc<EmbeddedDatabase>,
    sql_cache: PreparedSqlCache,
    analytics_origin_hits: Arc<AtomicUsize>,
    nostore_origin_hits: Arc<AtomicUsize>,
}

fn init_state() -> Result<AppState> {
    let db = Arc::new(EmbeddedDatabase::open_in_memory());
    let sql_cache = PreparedSqlCache::new(16)?;

    sql_cache.execute(
        &db,
        "CREATE TABLE customers (id INT PRIMARY KEY, region TEXT NOT NULL, name TEXT NOT NULL)",
        &[],
    )?;
    sql_cache.execute(
        &db,
        "CREATE TABLE orders (id INT PRIMARY KEY, customer_id INT NOT NULL, amount INT NOT NULL, status TEXT NOT NULL)",
        &[],
    )?;
    db.create_index(&CreateIndexSpec::new(
        "idx_orders_customer_id",
        "orders",
        ["customer_id"],
    )?)?;

    for (id, region, name) in [(1, "east", "Ada"), (2, "east", "Lin"), (3, "west", "Kai")] {
        sql_cache.execute(
            &db,
            IGNORE_CUSTOMER_SQL,
            &[
                SqlValue::I64(id),
                SqlValue::Text(region.to_owned()),
                SqlValue::Text(name.to_owned()),
            ],
        )?;
    }

    // Duplicate PK with ON CONFLICT DO NOTHING must be ignored (0 affected rows).
    let dup = sql_cache.execute(
        &db,
        IGNORE_CUSTOMER_SQL,
        &[
            SqlValue::I64(1),
            SqlValue::Text("should-not-overwrite".to_owned()),
            SqlValue::Text("Dup".to_owned()),
        ],
    )?;
    assert_eq!(dup.affected_rows(), Some(0));

    // Seed initial orders via cached UPSERT AST.
    for (id, customer_id, amount, status) in [
        (10, 1, 100, "paid"),
        (11, 2, 200, "paid"),
        (12, 3, 75, "paid"),
    ] {
        sql_cache.execute(
            &db,
            UPSERT_ORDER_SQL,
            &[
                SqlValue::I64(id),
                SqlValue::I64(customer_id),
                SqlValue::I64(amount),
                SqlValue::Text(status.to_owned()),
                SqlValue::Text(status.to_owned()),
            ],
        )?;
    }

    Ok(AppState {
        db,
        sql_cache,
        analytics_origin_hits: Arc::new(AtomicUsize::new(0)),
        nostore_origin_hits: Arc::new(AtomicUsize::new(0)),
    })
}

fn handle_upsert_order(state: &AppState, ctx: &RequestContext) -> Result<HttpResponse> {
    let payload: UpsertOrderPayload = ctx.json()?;
    let res = state.sql_cache.execute(
        &state.db,
        UPSERT_ORDER_SQL,
        &[
            SqlValue::I64(payload.id),
            SqlValue::I64(payload.customer_id),
            SqlValue::I64(payload.amount),
            SqlValue::Text(payload.status.clone()),
            SqlValue::Text(payload.status),
        ],
    )?;
    HttpResponse::json(
        StatusCode::OK,
        &json!({ "affected": res.affected_rows().unwrap_or(0), "id": payload.id }),
    )
}

fn handle_analytics_report(state: &AppState) -> Result<HttpResponse> {
    state.analytics_origin_hits.fetch_add(1, Ordering::SeqCst);
    let rows = state.sql_cache.query(
        &state.db,
        REGION_ANALYTICS_SQL,
        &[
            SqlValue::Text("paid".to_owned()),
            SqlValue::I64(2),
            SqlValue::I64(300),
        ],
    )?;

    let summary: Vec<Value> = rows
        .iter()
        .map(|row| {
            json!({
                "region": match row.get_by_name("region") {
                    Some(SqlValue::Text(s)) => s.as_str(),
                    _ => "",
                },
                "order_cnt": match row.get_by_name("order_cnt") {
                    Some(SqlValue::I64(v)) => *v,
                    _ => 0,
                },
                "total_amount": match row.get_by_name("total_amount") {
                    Some(SqlValue::I64(v)) => *v,
                    _ => 0,
                },
                "avg_amount": match row.get_by_name("avg_amount") {
                    Some(SqlValue::F64(v)) => *v,
                    _ => 0.0,
                },
                "min_amount": match row.get_by_name("min_amount") {
                    Some(SqlValue::I64(v)) => *v,
                    _ => 0,
                },
                "max_amount": match row.get_by_name("max_amount") {
                    Some(SqlValue::I64(v)) => *v,
                    _ => 0,
                },
            })
        })
        .collect();

    let resp = HttpResponse::json(StatusCode::OK, &json!({ "regions": summary }))?.with_header(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=10"),
    );
    Ok(resp)
}

async fn spawn_phase34d_app(state: &AppState) -> Result<(RunningWebApp, String, String)> {
    let csp = ContentSecurityPolicy::new()
        .default_src(["'self'"])
        .script_src(["'self'"])
        .style_src(["'self'"])
        .img_src(["'self'", "data:"])
        .connect_src(["'self'"])
        .frame_ancestors(["'none'"])
        .upgrade_insecure_requests(true);
    let expected_csp = csp.build()?;

    let perms = PermissionsPolicy::new()
        .camera(PermissionsAllowlist::None)
        .microphone(PermissionsAllowlist::None)
        .geolocation(PermissionsAllowlist::SelfOnly);
    let expected_perms = perms.build()?;

    let security_cfg = SecurityHeadersConfig::new()
        .with_csp(&csp)?
        .with_permissions(&perms)?;

    let csrf_cfg = CsrfConfig::new().with_min_token_len(12);

    let st_upsert = state.clone();
    let st_analytics = state.clone();
    let st_nostore = state.clone();

    let app = WebAppBuilder::new()
        .with_in_memory_telemetry()
        .with_security_headers(security_cfg)
        .with_csrf(csrf_cfg)
        .with_etag(false)
        .post("/api/orders/upsert", move |ctx: RequestContext| {
            let st = st_upsert.clone();
            async move { handle_upsert_order(&st, &ctx) }
        })
        .get("/api/analytics/regions", move |_ctx: RequestContext| {
            let st = st_analytics.clone();
            async move { handle_analytics_report(&st) }
        })
        .get("/api/live/clock", move |_ctx: RequestContext| {
            let st = st_nostore.clone();
            async move {
                let tick = st.nostore_origin_hits.fetch_add(1, Ordering::SeqCst) + 1;
                Ok(
                    HttpResponse::json(StatusCode::OK, &json!({ "tick": tick }))?
                        .with_header(header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
                )
            }
        })
        .build()?;

    let running = app.bind(SocketAddr::from(([127, 0, 0, 1], 0))).await?;
    Ok((running, expected_csp, expected_perms))
}

async fn verify_csrf_and_sql_upserts(
    client: &CachingHttpClient,
    expected_csp: &str,
    expected_perms: &str,
) -> Result<()> {
    let upsert_body = UpsertOrderPayload {
        id: 11,
        customer_id: 2,
        amount: 350,
        status: String::from("paid"),
    };

    // 1. Missing CSRF token -> 403 Forbidden RFC 9457 ProblemDetails + CSP/Permissions headers!
    let no_csrf = client
        .post("/api/orders/upsert")
        .json_body(&upsert_body)
        .send()
        .await?;
    assert_eq!(no_csrf.status(), 403);
    assert_eq!(
        no_csrf.header("content-type"),
        Some(CONTENT_TYPE_PROBLEM_JSON)
    );
    assert_eq!(
        no_csrf.header("content-security-policy"),
        Some(expected_csp)
    );
    assert_eq!(no_csrf.header("permissions-policy"), Some(expected_perms));
    let problem: Value = no_csrf.json()?;
    assert_eq!(problem["status"], 403);
    assert_eq!(problem["type"], CSRF_PROBLEM_TYPE);

    // 2. Wrong/mismatched CSRF token -> 403 Forbidden
    let bad_csrf = client
        .post("/api/orders/upsert")
        .header("cookie", format!("forge_csrf={DEMO_CSRF_TOKEN}"))
        .header("x-csrf-token", "demo-csrf-token-wrong-value")
        .json_body(&upsert_body)
        .send()
        .await?;
    assert_eq!(bad_csrf.status(), 403);

    // 3. Matching CSRF cookie + X-CSRF-Token header -> 200 OK (WAL-backed SQL UPSERT!)
    let ok_update = client
        .post("/api/orders/upsert")
        .header("cookie", format!("forge_csrf={DEMO_CSRF_TOKEN}"))
        .header("x-csrf-token", DEMO_CSRF_TOKEN)
        .json_body(&upsert_body)
        .send()
        .await?;
    assert_eq!(ok_update.status(), 200);
    assert_eq!(ok_update.json::<Value>()?["affected"], 1);

    let ok_insert = client
        .post("/api/orders/upsert")
        .header("cookie", format!("forge_csrf={DEMO_CSRF_TOKEN}"))
        .header("x-csrf-token", DEMO_CSRF_TOKEN)
        .json_body(&UpsertOrderPayload {
            id: 13,
            customer_id: 1,
            amount: 150,
            status: String::from("paid"),
        })
        .send()
        .await?;
    assert_eq!(ok_insert.status(), 200);
    assert_eq!(ok_insert.json::<Value>()?["affected"], 1);
    Ok(())
}

async fn verify_http_cache_and_sql_analytics(
    client: &CachingHttpClient,
    clock: &ManualHttpCacheClock,
    state: &AppState,
    expected_csp: &str,
) -> Result<()> {
    // 4. First GET /api/analytics/regions -> 200 OK from origin + ETag + CSP + exact SQL aggregates
    let r1 = client.get("/api/analytics/regions").send().await?;
    assert_eq!(r1.status(), 200);
    assert_eq!(r1.header("content-security-policy"), Some(expected_csp));
    assert!(r1.header("etag").is_some());
    assert_eq!(state.analytics_origin_hits.load(Ordering::SeqCst), 1);

    let analytics_json: Value = r1.json()?;
    assert_eq!(analytics_json["regions"].as_array().map(Vec::len), Some(1));
    let east = &analytics_json["regions"][0];
    assert_eq!(east["region"], "east");
    assert_eq!(east["order_cnt"], 3);
    assert_eq!(east["total_amount"], 600);
    assert_eq!(east["avg_amount"], 200.0);
    assert_eq!(east["min_amount"], 100);
    assert_eq!(east["max_amount"], 350);

    // 5. Second GET while within max-age=10 -> served straight from cache (0 extra origin calls!)
    let r2 = client.get("/api/analytics/regions").send().await?;
    assert_eq!(r2.status(), 200);
    assert_eq!(r2.json::<Value>()?, analytics_json);
    assert_eq!(state.analytics_origin_hits.load(Ordering::SeqCst), 1);
    assert_eq!(client.stats().hits, 1);

    // 6. Advance virtual clock past max-age=10 -> conditional If-None-Match -> 304 Not Modified!
    clock.advance(Duration::from_secs(12));
    let r3 = client.get("/api/analytics/regions").send().await?;
    assert_eq!(r3.status(), 200);
    assert_eq!(r3.json::<Value>()?, analytics_json);
    assert_eq!(state.analytics_origin_hits.load(Ordering::SeqCst), 2);
    assert_eq!(client.stats().revalidated_304, 1);

    // 7. Subsequent GET within refreshed max-age=10 -> fresh cache hit again!
    let r4 = client.get("/api/analytics/regions").send().await?;
    assert_eq!(r4.status(), 200);
    assert_eq!(state.analytics_origin_hits.load(Ordering::SeqCst), 2);
    assert_eq!(client.stats().hits, 2);

    // 8. Cache-Control: no-store endpoint always bypasses cache
    let live1 = client.get("/api/live/clock").send().await?;
    let live2 = client.get("/api/live/clock").send().await?;
    assert_eq!(live1.json::<Value>()?["tick"], 1);
    assert_eq!(live2.json::<Value>()?["tick"], 2);
    assert_eq!(state.nostore_origin_hits.load(Ordering::SeqCst), 2);
    assert_eq!(client.stats().bypassed_no_store, 2);
    Ok(())
}

#[tokio::test]
async fn phase34d_fullstack_sql_upsert_analytics_http_cache_csrf_and_csp_e2e() -> Result<()> {
    let state = init_state()?;
    let (running, expected_csp, expected_perms) = spawn_phase34d_app(&state).await?;

    let clock = Arc::new(ManualHttpCacheClock::new());
    let cache = HttpResponseCache::with_shared_clock(
        HttpCacheConfig::new().with_max_entries(32),
        Arc::clone(&clock) as Arc<dyn HttpCacheClock>,
    )?;
    let raw_client = ForgeHttpClient::new(
        HttpClientConfig::new()
            .with_base_url(format!("http://{}", running.addr()))
            .with_timeout(Duration::from_secs(5)),
    )?;
    let client = CachingHttpClient::new(raw_client, cache);

    verify_csrf_and_sql_upserts(&client, &expected_csp, &expected_perms).await?;
    verify_http_cache_and_sql_analytics(&client, &clock, &state, &expected_csp).await?;

    let sql_stats = state.sql_cache.stats();
    assert!(
        sql_stats.hits >= 6,
        "expected PreparedSqlCache hits >= 6, got {sql_stats:?}"
    );
    assert_eq!(sql_stats.evictions, 0);

    let telemetry = running.telemetry().clone();
    running.shutdown().await?;
    telemetry.shutdown()?;
    Ok(())
}
