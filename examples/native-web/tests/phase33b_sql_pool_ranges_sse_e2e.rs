//! Phase 33B Full-Stack Loopback `127.0.0.1:0` E2E Test Suite verifying:
//! 1. `forge-data` parameterized SQL-subset parser & executor (`execute_sql`,
//!    `query_sql`, `explain_sql`) with B-Tree `IndexSeek` through `EXPLAIN SELECT`
//!    and structural SQL injection defense.
//! 2. `forge-web` scoped & nested [`RouteGroup`] with outer/inner middleware
//!    isolation and double-slash-safe path normalization.
//! 3. `forge-web` [`StaticFilesMiddleware`] RFC 9110 `Accept-Ranges: bytes`,
//!    `206 Partial Content` (`Content-Range`, exact byte slice, accurate
//!    `Content-Length`), and `416 Range Not Satisfiable` (`Content-Range: bytes */total`).
//! 4. `forge-web` server-side [`SseStreamResponse`] consumed over live loopback
//!    HTTP by `ForgeHttpClient::get_sse` with multi-line `data:`, `event:`, `id:`,
//!    and `retry:` frames.
//! 5. `forge-http` bounded [`HttpConnectionPool`] HTTP/1.1 Keep-Alive connection
//!    reuse verified via `PoolStats::hits >= 2`.

#![forbid(unsafe_code)]

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use forge_data::{AccessPath, CreateIndexSpec, EmbeddedDatabase, Identifier, SqlValue};
use forge_foundation::{ForgeError, Result};
use forge_http::{
    ForgeHttpClient, HeaderName, HeaderValue, HttpClientConfig, HttpPoolConfig, HttpResponse,
    StatusCode,
};
use forge_web::{
    RequestContext, RouteGroup, RunningWebApp, SseStreamResponse, StaticFilesConfig, WebAppBuilder,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempStaticDir {
    path: PathBuf,
}

impl TempStaticDir {
    fn new() -> Result<Self> {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("forge-phase33b-e2e-{}-{seq}", std::process::id()));
        std::fs::create_dir_all(&dir).map_err(|err| {
            ForgeError::foundation(799, format!("failed to create temp dir: {err}"))
        })?;
        Ok(Self { path: dir })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempStaticDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct CreateItemReq {
    id: i64,
    sku: String,
    name: String,
    price: f64,
}

#[derive(Debug, Serialize, Deserialize)]
struct UpdateItemReq {
    price: f64,
}

fn init_database() -> Result<Arc<EmbeddedDatabase>> {
    let db = EmbeddedDatabase::open_in_memory();
    db.execute_sql(
        "CREATE TABLE IF NOT EXISTS items (
            id INT PRIMARY KEY,
            sku TEXT NOT NULL UNIQUE,
            name TEXT NOT NULL,
            price FLOAT NOT NULL
        )",
        &[],
    )?;
    db.create_index(&CreateIndexSpec::new("idx_items_sku", "items", ["sku"])?)?;
    Ok(Arc::new(db))
}

fn build_items_group(db: &Arc<EmbeddedDatabase>) -> RouteGroup {
    let db_create = Arc::clone(db);
    let db_get = Arc::clone(db);
    let db_list = Arc::clone(db);
    let db_update = Arc::clone(db);
    let db_delete = Arc::clone(db);
    let db_explain = Arc::clone(db);

    RouteGroup::new("/items/")
        .middleware(|ctx, next| async move {
            let mut resp = next(ctx).await?;
            resp.headers_mut().insert(
                HeaderName::from_static("x-items-scope"),
                HeaderValue::from_static("items"),
            );
            Ok(resp)
        })
        .post("/", move |ctx: RequestContext| {
            let db = Arc::clone(&db_create);
            async move { handle_create_item(&db, &ctx) }
        })
        .get("/", move |_ctx: RequestContext| {
            let db = Arc::clone(&db_list);
            async move { handle_list_items(&db) }
        })
        .get("/by-sku/:sku", move |ctx: RequestContext| {
            let db = Arc::clone(&db_get);
            async move { handle_get_by_sku(&db, &ctx) }
        })
        .get("/explain/:sku", move |ctx: RequestContext| {
            let db = Arc::clone(&db_explain);
            async move { handle_explain_sku(&db, &ctx) }
        })
        .put("/:id", move |ctx: RequestContext| {
            let db = Arc::clone(&db_update);
            async move { handle_update_item(&db, &ctx) }
        })
        .delete("/:id", move |ctx: RequestContext| {
            let db = Arc::clone(&db_delete);
            async move { handle_delete_item(&db, &ctx) }
        })
}

fn handle_create_item(db: &EmbeddedDatabase, ctx: &RequestContext) -> Result<HttpResponse> {
    let body: CreateItemReq = ctx.json()?;
    let affected = db.execute_sql(
        "INSERT INTO items (id, sku, name, price) VALUES ($1, $2, $3, $4)",
        &[
            SqlValue::I64(body.id),
            SqlValue::Text(body.sku.clone()),
            SqlValue::Text(body.name.clone()),
            SqlValue::F64(body.price),
        ],
    )?;
    HttpResponse::json(
        StatusCode::CREATED,
        &json!({
            "inserted": affected.affected_rows().unwrap_or(0),
            "id": body.id,
            "sku": body.sku,
        }),
    )
}

fn handle_list_items(db: &EmbeddedDatabase) -> Result<HttpResponse> {
    let rows = db.query_sql(
        "SELECT id, sku, name, price FROM items ORDER BY id ASC",
        &[],
    )?;
    let list: Vec<Value> = rows
        .iter()
        .map(|row| {
            json!({
                "id": match row.get_by_name("id") {
                    Some(SqlValue::I64(v)) => *v,
                    _ => 0,
                },
                "sku": match row.get_by_name("sku") {
                    Some(SqlValue::Text(s)) => s.as_str(),
                    _ => "",
                },
                "price": match row.get_by_name("price") {
                    Some(SqlValue::F64(f)) => *f,
                    _ => 0.0,
                },
            })
        })
        .collect();
    HttpResponse::json(StatusCode::OK, &json!({ "items": list }))
}

fn handle_get_by_sku(db: &EmbeddedDatabase, ctx: &RequestContext) -> Result<HttpResponse> {
    let sku = ctx.required_param("sku")?.to_owned();
    let rows = db.query_sql(
        "SELECT id, sku, name, price FROM items WHERE sku = $1",
        &[SqlValue::Text(sku)],
    )?;
    let Some(first) = rows.first() else {
        return Ok(HttpResponse::text(StatusCode::NOT_FOUND, "item not found"));
    };
    let name = match first.get_by_name("name") {
        Some(SqlValue::Text(s)) => s.clone(),
        _ => String::new(),
    };
    let price = match first.get_by_name("price") {
        Some(SqlValue::F64(f)) => *f,
        _ => 0.0,
    };
    HttpResponse::json(StatusCode::OK, &json!({ "name": name, "price": price }))
}

fn handle_explain_sku(db: &EmbeddedDatabase, ctx: &RequestContext) -> Result<HttpResponse> {
    let sku = ctx.required_param("sku")?.to_owned();
    let plan = db
        .execute_sql(
            "EXPLAIN SELECT id, name FROM items WHERE sku = $1",
            &[SqlValue::Text(sku)],
        )?
        .into_explain()?;
    HttpResponse::json(
        StatusCode::OK,
        &json!({
            "access_path": plan.access_path.to_string(),
            "uses_sku_index": matches!(
                &plan.access_path,
                AccessPath::IndexSeek { index_name, .. }
                    if index_name.as_str() == "idx_items_sku"
            ),
        }),
    )
}

fn handle_update_item(db: &EmbeddedDatabase, ctx: &RequestContext) -> Result<HttpResponse> {
    let id: i64 = ctx
        .required_param("id")?
        .parse()
        .map_err(|_| ForgeError::foundation(799, "invalid integer id"))?;
    let body: UpdateItemReq = ctx.json()?;
    let res = db.execute_sql(
        "UPDATE items SET price = $1 WHERE id = $2",
        &[SqlValue::F64(body.price), SqlValue::I64(id)],
    )?;
    HttpResponse::json(
        StatusCode::OK,
        &json!({ "updated": res.affected_rows().unwrap_or(0) }),
    )
}

fn handle_delete_item(db: &EmbeddedDatabase, ctx: &RequestContext) -> Result<HttpResponse> {
    let id: i64 = ctx
        .required_param("id")?
        .parse()
        .map_err(|_| ForgeError::foundation(799, "invalid integer id"))?;
    let res = db.execute_sql("DELETE FROM items WHERE id = $1", &[SqlValue::I64(id)])?;
    HttpResponse::json(
        StatusCode::OK,
        &json!({ "deleted": res.affected_rows().unwrap_or(0) }),
    )
}

fn build_api_v1_group(db: &Arc<EmbeddedDatabase>) -> RouteGroup {
    RouteGroup::new("/api/v1/")
        .middleware(|ctx, next| async move {
            let mut resp = next(ctx).await?;
            resp.headers_mut().insert(
                HeaderName::from_static("x-api-group"),
                HeaderValue::from_static("v1"),
            );
            Ok(resp)
        })
        .get("/events", |_ctx: RequestContext| async move {
            let stream = SseStreamResponse::new()
                .keep_alive()
                .try_event_full(
                    Some("evt-10"),
                    Some("catalog.synced"),
                    Some(2000),
                    "alpha-line\nbeta-line",
                )?
                .try_json_event(
                    Some("evt-11"),
                    Some("catalog.item"),
                    None,
                    &json!({ "sku": "SKU-100", "ready": true }),
                )?
                .into_response();
            Ok(stream)
        })
        .nest(build_items_group(db))
}

async fn spawn_phase33b_app(
    db: &Arc<EmbeddedDatabase>,
    static_root: &Path,
) -> Result<RunningWebApp> {
    let api_group = build_api_v1_group(db);
    let app = WebAppBuilder::new()
        .with_in_memory_telemetry()
        .get("/healthz", |_ctx: RequestContext| async {
            Ok(HttpResponse::text(StatusCode::OK, "ok"))
        })
        .mount_group(api_group)
        .with_static_files("/files", StaticFilesConfig::new(static_root))
        .build()?;

    app.bind(SocketAddr::from(([127, 0, 0, 1], 0))).await
}

async fn verify_sql_crud_and_explain(
    client: &ForgeHttpClient,
    db: &EmbeddedDatabase,
) -> Result<()> {
    let create_1 = client
        .post("/api/v1/items")
        .json_body(&CreateItemReq {
            id: 1,
            sku: String::from("SKU-100"),
            name: String::from("Forge Core"),
            price: 99.5,
        })
        .send()
        .await?;
    assert_eq!(create_1.status(), 201);
    assert_eq!(create_1.header("x-api-group"), Some("v1"));
    assert_eq!(create_1.header("x-items-scope"), Some("items"));

    let create_2 = client
        .post("/api/v1/items")
        .json_body(&CreateItemReq {
            id: 2,
            sku: String::from("SKU-200"),
            name: String::from("Forge Web"),
            price: 149.0,
        })
        .send()
        .await?;
    assert_eq!(create_2.status(), 201);

    let lookup = client.get("/api/v1/items/by-sku/SKU-100").send().await?;
    assert_eq!(lookup.status(), 200);
    let lookup_json: Value = lookup.json()?;
    assert_eq!(lookup_json["name"], "Forge Core");

    let explain = client.get("/api/v1/items/explain/SKU-100").send().await?;
    assert_eq!(explain.status(), 200);
    let explain_json: Value = explain.json()?;
    assert_eq!(explain_json["uses_sku_index"], true);

    let injection_probe = client
        .get("/api/v1/items/by-sku/SKU-100'%20OR%201=1;%20DROP%20TABLE%20items--")
        .send()
        .await?;
    assert_eq!(injection_probe.status(), 404);
    assert!(db.has_table(&Identifier::new("items")?)?);

    let upd = client
        .put("/api/v1/items/1")
        .json_body(&UpdateItemReq { price: 119.25 })
        .send()
        .await?;
    assert_eq!(upd.status(), 200);
    assert_eq!(upd.json::<Value>()?["updated"], 1);

    let del = client.delete("/api/v1/items/2").send().await?;
    assert_eq!(del.status(), 200);
    assert_eq!(del.json::<Value>()?["deleted"], 1);

    let list = client.get("/api/v1/items").send().await?;
    assert_eq!(list.status(), 200);
    let list_json: Value = list.json()?;
    assert_eq!(list_json["items"].as_array().map(Vec::len), Some(1));
    assert_eq!(list_json["items"][0]["price"], 119.25);
    Ok(())
}

async fn verify_static_byte_ranges_and_sse(client: &ForgeHttpClient, payload: &[u8]) -> Result<()> {
    let full_file = client.get("/files/catalog.bin").send().await?;
    assert_eq!(full_file.status(), 200);
    assert_eq!(full_file.header("accept-ranges"), Some("bytes"));
    assert_eq!(full_file.body_bytes(), payload);

    let range_head = client
        .get("/files/catalog.bin")
        .header("range", "bytes=0-9")
        .send()
        .await?;
    assert_eq!(range_head.status(), 206);
    assert_eq!(range_head.header("accept-ranges"), Some("bytes"));
    assert_eq!(range_head.header("content-range"), Some("bytes 0-9/32"));
    assert_eq!(range_head.header("content-length"), Some("10"));
    assert_eq!(range_head.body_bytes(), b"0123456789");

    let range_suffix = client
        .get("/files/catalog.bin")
        .header("range", "bytes=-6")
        .send()
        .await?;
    assert_eq!(range_suffix.status(), 206);
    assert_eq!(range_suffix.header("content-range"), Some("bytes 26-31/32"));
    assert_eq!(range_suffix.header("content-length"), Some("6"));
    assert_eq!(range_suffix.body_bytes(), b"QRSTUV");

    let range_oob = client
        .get("/files/catalog.bin")
        .header("range", "bytes=999-")
        .send()
        .await?;
    assert_eq!(range_oob.status(), 416);
    assert_eq!(range_oob.header("accept-ranges"), Some("bytes"));
    assert_eq!(range_oob.header("content-range"), Some("bytes */32"));

    let sse_events = client.get_sse("/api/v1/events").await?;
    assert_eq!(sse_events.len(), 2);
    assert_eq!(sse_events[0].id(), Some("evt-10"));
    assert_eq!(sse_events[0].event_type(), Some("catalog.synced"));
    assert_eq!(sse_events[0].retry_ms(), Some(2000));
    assert_eq!(sse_events[0].data_str(), "alpha-line\nbeta-line");
    assert_eq!(sse_events[1].id(), Some("evt-11"));
    assert_eq!(sse_events[1].event_type(), Some("catalog.item"));
    assert_eq!(
        sse_events[1].json_data::<Value>()?,
        json!({ "sku": "SKU-100", "ready": true })
    );
    Ok(())
}

#[tokio::test]
async fn phase33b_fullstack_sql_group_ranges_sse_and_keep_alive_pool_e2e() -> Result<()> {
    let db = init_database()?;
    let static_dir = TempStaticDir::new()?;
    let payload = b"0123456789ABCDEFGHIJKLMNOPQRSTUV"; // 32 bytes
    std::fs::write(static_dir.path().join("catalog.bin"), payload)
        .map_err(|err| ForgeError::foundation(799, format!("failed writing static file: {err}")))?;

    let running = spawn_phase33b_app(&db, static_dir.path()).await?;

    let pool_cfg = HttpPoolConfig::new()
        .with_max_idle_per_origin(4)
        .with_max_total_idle(16)
        .with_idle_ttl_ms(15_000);
    let client = ForgeHttpClient::new(
        HttpClientConfig::new()
            .with_base_url(format!("http://{}", running.addr()))
            .with_timeout(Duration::from_secs(5))
            .with_pool_config(pool_cfg),
    )?;

    let health = client.get("/healthz").send().await?;
    assert_eq!(health.status(), 200);
    assert_eq!(health.text()?, "ok");
    assert_eq!(health.header("x-api-group"), None);
    assert_eq!(health.header("x-items-scope"), None);

    verify_sql_crud_and_explain(&client, &db).await?;
    verify_static_byte_ranges_and_sse(&client, payload).await?;

    let stats = client.pool_stats();
    assert!(
        stats.hits >= 2,
        "expected keep-alive pool hits >= 2, got {stats:?}"
    );
    assert_eq!(stats.misses, 1);

    let telemetry = running.telemetry().clone();
    running.shutdown().await?;
    telemetry.shutdown()?;
    Ok(())
}
