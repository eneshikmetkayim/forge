//! Phase 23B Full-Stack Production Loopback E2E Suite (`127.0.0.1:0`).
//!
//! Exercises the complete FORGE Rust-native web + durable storage + real-time
//! stack strictly over local loopback with zero external dependencies and
//! `#![forbid(unsafe_code)]`:
//!
//! 1. **Persistent WAL-backed CRUD + Restart Survival:**
//!    `EmbeddedDatabase` (RAII temp directory) wired into `WebApp` REST API
//!    (`POST /api/items`, `GET /api/items`, `PUT /api/items/:id` with
//!    `RowVersion` optimistic concurrency returning `409 Conflict` on stale
//!    versions, `DELETE /api/items/:id`), exercised via `ForgeHttpClient`,
//!    gracefully shut down & dropped, reopened from disk, and verified for
//!    exact row and version survival.
//! 2. **Compression + Request-ID + W3C `TraceContext` + Prometheus `/metrics`:**
//!    Pure-safe `gzip`/`deflate` negotiation (`Accept-Encoding: gzip`, `deflate`,
//!    `gzip;q=0`), `Vary: Accept-Encoding`, RFC 9110 strong `ETag` weakening,
//!    bit-exact gunzipped JSON verification, valid `X-Request-Id` echo, invalid
//!    & oversized `X-Request-Id` sanitization, W3C `traceparent` propagation,
//!    and exact Prometheus `/metrics` counter assertions.
//! 3. **Live Co-Hosted WebSocket Route on `WebApp`:**
//!    RFC 6455 `/ws/events` registered directly on `WebAppBuilder::ws` on the
//!    same `127.0.0.1:0` listener serving HTTP CRUD, compression, health probes,
//!    and `/metrics` concurrently — verifying live event broadcast frames from
//!    HTTP mutations, bidirectional JSON text frames, `Ping`/`Pong`, and clean
//!    `Close` without blocking HTTP traffic.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use std::error::Error;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use forge_data::ddl::{ColumnDef, ColumnType};
use forge_data::{
    CreateTableSpec, ERR_DATA_CONCURRENCY_CONFLICT, EmbeddedDatabase, Identifier, ParamValue, Row,
    RowVersion,
};
use forge_foundation::{ForgeError, Result as ForgeResult};
use forge_http::{
    ForgeHttpClient, HttpClientConfig, HttpResponse, Method, ProblemDetails, REQUEST_ID_HEADER,
    StatusCode, WsConfig, WsOpcode, connect_websocket,
};
use forge_telemetry::W3cTraceParent;
use forge_web::{
    CONTENT_TYPE_PROMETHEUS_TEXT, CompressionConfig, CorsPolicy, ForgeWebApp, ForgeWebAppBuilder,
    HEALTH_LIVE_PATH, HEALTH_READY_PATH, HealthReport, HealthStatus, ObservabilityState,
    RateLimitPolicy, RequestContext, RequestIdConfig, ServerWsConnection, TRACEPARENT_HEADER,
    WsContext, deflate_decompress, gzip_decompress, is_valid_request_id,
};
use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;

static TEMP_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(label: &str) -> Result<Self, Box<dyn Error>> {
        let seq = TEMP_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "forge-p23b-fullstack-{label}-{}-{seq}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir)?;
        Ok(Self { path: dir })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

struct EventBus {
    tx: broadcast::Sender<String>,
}

impl EventBus {
    fn new() -> Self {
        let (tx, _rx) = broadcast::channel(64);
        Self { tx }
    }

    fn publish_json<T: Serialize>(&self, event: &T) {
        if let Ok(encoded) = serde_json::to_string(event) {
            let _ = self.tx.send(encoded);
        }
    }

    fn subscribe(&self) -> broadcast::Receiver<String> {
        self.tx.subscribe()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct CreateItemRequest {
    id: i64,
    name: String,
    description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct UpdateItemRequest {
    name: String,
    description: String,
    expected_version: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct ItemDto {
    id: i64,
    name: String,
    description: String,
    version: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct ItemsListResponse {
    count: usize,
    items: Vec<ItemDto>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct WsItemEvent {
    kind: String,
    item_id: i64,
    name: String,
    version: u64,
}

fn items_table_id() -> ForgeResult<Identifier> {
    Identifier::new("items")
}

fn ensure_items_schema(db: &EmbeddedDatabase) -> ForgeResult<()> {
    let spec = CreateTableSpec::new(
        "items",
        vec![
            ColumnDef::new("id", ColumnType::BigInt)?.primary_key(),
            ColumnDef::new("name", ColumnType::Text)?,
            ColumnDef::new("description", ColumnType::Text)?,
        ],
    )?
    .if_not_exists();
    db.create_table(&spec)
}

fn stored_row_to_dto(stored: &forge_data::StoredRow) -> ForgeResult<ItemDto> {
    let id_col = Identifier::new("id")?;
    let name_col = Identifier::new("name")?;
    let desc_col = Identifier::new("description")?;

    let id = match stored.row.get(&id_col) {
        Some(ParamValue::I64(v)) => *v,
        _ => return Err(ForgeError::foundation(790, "missing integer 'id' column")),
    };
    let name = match stored.row.get(&name_col) {
        Some(ParamValue::Text(s)) => s.clone(),
        _ => return Err(ForgeError::foundation(791, "missing text 'name' column")),
    };
    let description = match stored.row.get(&desc_col) {
        Some(ParamValue::Text(s)) => s.clone(),
        _ => {
            return Err(ForgeError::foundation(
                792,
                "missing text 'description' column",
            ));
        }
    };

    Ok(ItemDto {
        id,
        name,
        description,
        version: stored.version.as_u64(),
    })
}

async fn handle_create_item(ctx: RequestContext) -> ForgeResult<HttpResponse> {
    let input: CreateItemRequest = ctx.json()?;
    let db = ctx.services().resolve::<EmbeddedDatabase>()?;
    let bus = ctx.services().resolve::<EventBus>()?;
    let table = items_table_id()?;

    let mut row = Row::new();
    row.insert(Identifier::new("id")?, ParamValue::I64(input.id));
    row.insert(
        Identifier::new("name")?,
        ParamValue::Text(input.name.clone()),
    );
    row.insert(
        Identifier::new("description")?,
        ParamValue::Text(input.description.clone()),
    );

    let stored = db.insert(&table, row)?;
    let dto = stored_row_to_dto(&stored)?;
    bus.publish_json(&WsItemEvent {
        kind: String::from("item.created"),
        item_id: dto.id,
        name: dto.name.clone(),
        version: dto.version,
    });
    HttpResponse::json(StatusCode::CREATED, &dto)
}

async fn handle_list_items(ctx: RequestContext) -> ForgeResult<HttpResponse> {
    let db = ctx.services().resolve::<EmbeddedDatabase>()?;
    let table = items_table_id()?;
    let stored = db.stored_rows(&table)?;
    let mut items = Vec::with_capacity(stored.len());
    for entry in &stored {
        items.push(stored_row_to_dto(entry)?);
    }
    items.sort_by_key(|item| item.id);
    let payload = ItemsListResponse {
        count: items.len(),
        items,
    };
    HttpResponse::json(StatusCode::OK, &payload)
}

async fn handle_update_item(ctx: RequestContext) -> ForgeResult<HttpResponse> {
    let id_str = ctx.required_param("id")?;
    let id: i64 = id_str.parse().map_err(|_| {
        ForgeError::new(
            forge_http::ERR_HTTP_BAD_REQUEST,
            format!("invalid item id '{id_str}'"),
        )
    })?;
    let input: UpdateItemRequest = ctx.json()?;
    let db = ctx.services().resolve::<EmbeddedDatabase>()?;
    let bus = ctx.services().resolve::<EventBus>()?;
    let table = items_table_id()?;
    let id_col = Identifier::new("id")?;

    let expected_version = RowVersion::new(input.expected_version);

    let updates = vec![
        (
            Identifier::new("name")?,
            ParamValue::Text(input.name.clone()),
        ),
        (
            Identifier::new("description")?,
            ParamValue::Text(input.description.clone()),
        ),
    ];

    match db.update_with_version(
        &table,
        &id_col,
        &ParamValue::I64(id),
        expected_version,
        &updates,
    ) {
        Ok(next_version) => {
            let dto = ItemDto {
                id,
                name: input.name,
                description: input.description,
                version: next_version.as_u64(),
            };
            bus.publish_json(&WsItemEvent {
                kind: String::from("item.updated"),
                item_id: dto.id,
                name: dto.name.clone(),
                version: dto.version,
            });
            HttpResponse::json(StatusCode::OK, &dto)
        }
        Err(err) if err.code() == ERR_DATA_CONCURRENCY_CONFLICT => Ok(
            HttpResponse::problem_json_with_status(StatusCode::CONFLICT, &err),
        ),
        Err(err) => Err(err),
    }
}

async fn handle_delete_item(ctx: RequestContext) -> ForgeResult<HttpResponse> {
    let id_str = ctx.required_param("id")?;
    let id: i64 = id_str.parse().map_err(|_| {
        ForgeError::new(
            forge_http::ERR_HTTP_BAD_REQUEST,
            format!("invalid item id '{id_str}'"),
        )
    })?;
    let db = ctx.services().resolve::<EmbeddedDatabase>()?;
    let table = items_table_id()?;
    let deleted = db.delete(&table, &Identifier::new("id")?, &ParamValue::I64(id))?;
    if deleted == 0 {
        let not_found = ForgeError::new(
            forge_http::ERR_HTTP_NOT_FOUND,
            format!("item {id} does not exist"),
        );
        return Ok(HttpResponse::problem_json_with_status(
            StatusCode::NOT_FOUND,
            &not_found,
        ));
    }
    HttpResponse::json(
        StatusCode::OK,
        &serde_json::json!({ "deleted": id, "count": deleted }),
    )
}

async fn handle_ws_events(ctx: WsContext, mut ws: ServerWsConnection) -> ForgeResult<()> {
    let topic = ctx.query("topic").unwrap_or("all").to_owned();
    let bus = ctx.services().resolve::<EventBus>()?;
    let mut rx = bus.subscribe();
    let shutdown = ctx.shutdown_token().clone();

    ws.send_text(
        serde_json::json!({
            "kind": "welcome",
            "topic": topic,
            "path": ctx.path(),
        })
        .to_string(),
    )
    .await?;

    loop {
        tokio::select! {
            () = shutdown.cancelled() => {
                let _ = ws.send_close(Some(1001), "server-shutdown").await;
                break;
            }
            event = rx.recv() => {
                if let Ok(payload) = event {
                    ws.send_text(payload).await?;
                }
            }
            frame_res = ws.recv_frame() => {
                let Some(frame) = frame_res? else {
                    break;
                };
                match frame.opcode {
                    WsOpcode::Text => {
                        let text = frame.as_text()?;
                        ws.send_text(
                            serde_json::json!({
                                "kind": "ack",
                                "echo": text,
                            })
                            .to_string(),
                        )
                        .await?;
                    }
                    WsOpcode::Ping => {
                        ws.send_pong(frame.payload).await?;
                    }
                    WsOpcode::Close => {
                        ws.send_close(Some(1000), "server-ack").await?;
                        break;
                    }
                    _ => {}
                }
            }
        }
    }

    Ok(())
}

fn build_fullstack_app(
    db: Arc<EmbeddedDatabase>,
    bus: Arc<EventBus>,
    obs_state: ObservabilityState,
    with_ws: bool,
) -> ForgeResult<ForgeWebApp> {
    let cors = CorsPolicy::builder()
        .allow_origin("http://127.0.0.1")
        .allow_methods([Method::GET, Method::POST, Method::PUT, Method::DELETE])
        .allow_headers([
            "content-type",
            "x-request-id",
            "traceparent",
            "accept-encoding",
        ])
        .build()?;
    let rate_limit = RateLimitPolicy::new(1000, 1000, core::time::Duration::from_secs(60))?;

    let mut builder = ForgeWebAppBuilder::new()
        .with_in_memory_telemetry()
        .configure_services(move |services, _cfg| {
            services.add_singleton_instance(Arc::clone(&db));
            services.add_singleton_instance(Arc::clone(&bus));
        })
        .with_request_id(RequestIdConfig::new().with_max_len(64).with_prefix("p23b"))
        .with_observability(obs_state)
        .with_compression(CompressionConfig::new().with_min_bytes(64))
        .with_cors(cors)
        .with_rate_limit_policy(rate_limit)
        .with_etag(false)
        .add_health_probes()
        .post("/api/items", handle_create_item)
        .get("/api/items", handle_list_items)
        .put("/api/items/:id", handle_update_item)
        .delete("/api/items/:id", handle_delete_item);

    if with_ws {
        builder = builder.ws("/ws/events", handle_ws_events);
    }

    builder.build()
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn phase23b_wal_crud_optimistic_concurrency_and_restart_survival_e2e()
-> Result<(), Box<dyn Error>> {
    let db_dir = TempDirGuard::new("wal-crud")?;

    // -----------------------------------------------------------------------
    // Boot #1: Create, read, optimistic-concurrency update (200 & 409), delete
    // -----------------------------------------------------------------------
    {
        let db = Arc::new(EmbeddedDatabase::open(db_dir.path())?);
        ensure_items_schema(&db)?;
        let bus = Arc::new(EventBus::new());
        let obs = ObservabilityState::new()?;
        let app = build_fullstack_app(Arc::clone(&db), bus, obs, false)?;
        let running = app.bind(SocketAddr::from(([127, 0, 0, 1], 0))).await?;
        let base_url = format!("http://{}", running.addr());

        let client = ForgeHttpClient::new(
            HttpClientConfig::new()
                .with_base_url(&base_url)
                .with_timeout_ms(5_000),
        )?;

        // POST 3 items
        for (id, name, desc) in [
            (1, "FORGE Runtime", "Managed CLR + custom x64 JIT engine"),
            (2, "FORGE Web", "Pure-safe HTTP, gzip, WS, and telemetry"),
            (3, "Transient Draft", "Will be deleted before restart"),
        ] {
            let resp = client
                .post("/api/items")
                .json_body(&CreateItemRequest {
                    id,
                    name: name.to_owned(),
                    description: desc.to_owned(),
                })
                .send()
                .await?;
            assert_eq!(resp.status(), 201);
            let created: ItemDto = resp.json()?;
            assert_eq!(created.id, id);
            assert_eq!(created.version, 1);
        }

        // GET /api/items -> 3 committed rows
        let list_resp = client.get("/api/items").send().await?;
        assert_eq!(list_resp.status(), 200);
        let list: ItemsListResponse = list_resp.json()?;
        assert_eq!(list.count, 3);

        // PUT /api/items/1 with matching RowVersion 1 -> 200 OK, version 2
        let ok_put = client
            .put("/api/items/1")
            .json_body(&UpdateItemRequest {
                name: String::from("FORGE Runtime v2"),
                description: String::from("Durable WAL + Tier 2 JIT verified"),
                expected_version: 1,
            })
            .send()
            .await?;
        assert_eq!(ok_put.status(), 200);
        let updated: ItemDto = ok_put.json()?;
        assert_eq!(updated.version, 2);
        assert_eq!(updated.name, "FORGE Runtime v2");

        // PUT /api/items/1 with stale RowVersion 1 -> 409 Conflict ProblemDetails
        let conflict_put = client
            .put("/api/items/1")
            .json_body(&UpdateItemRequest {
                name: String::from("Stale Overwrite"),
                description: String::from("Must fail with 409"),
                expected_version: 1,
            })
            .send()
            .await?;
        assert_eq!(conflict_put.status(), 409);
        assert!(conflict_put.header(REQUEST_ID_HEADER).is_some());
        let problem: ProblemDetails = conflict_put.json()?;
        assert_eq!(problem.status, 409);
        assert_eq!(problem.code, ERR_DATA_CONCURRENCY_CONFLICT.to_string());

        // DELETE /api/items/3 -> 200 OK; repeating returns 404 Not Found
        let del_ok = client.delete("/api/items/3").send().await?;
        assert_eq!(del_ok.status(), 200);
        let del_missing = client.delete("/api/items/3").send().await?;
        assert_eq!(del_missing.status(), 404);

        let telemetry = running.telemetry().clone();
        running.shutdown().await?;
        telemetry.shutdown()?;
        // Drop db at end of scope so WAL files are completely closed on disk.
        drop(db);
    }

    // -----------------------------------------------------------------------
    // Boot #2: Reopen EmbeddedDatabase from same disk dir & verify survival
    // -----------------------------------------------------------------------
    {
        let reopened_db = Arc::new(EmbeddedDatabase::open(db_dir.path())?);
        ensure_items_schema(&reopened_db)?;
        assert!(reopened_db.recovery_stats().committed_txs >= 5);

        let bus = Arc::new(EventBus::new());
        let obs = ObservabilityState::new()?;
        let app = build_fullstack_app(Arc::clone(&reopened_db), bus, obs, false)?;
        let running = app.bind(SocketAddr::from(([127, 0, 0, 1], 0))).await?;
        let base_url = format!("http://{}", running.addr());

        let client = ForgeHttpClient::new(
            HttpClientConfig::new()
                .with_base_url(&base_url)
                .with_timeout_ms(5_000),
        )?;

        let after_restart = client.get("/api/items").send().await?;
        assert_eq!(after_restart.status(), 200);
        let recovered: ItemsListResponse = after_restart.json()?;
        assert_eq!(recovered.count, 2);
        assert_eq!(
            recovered.items,
            vec![
                ItemDto {
                    id: 1,
                    name: String::from("FORGE Runtime v2"),
                    description: String::from("Durable WAL + Tier 2 JIT verified"),
                    version: 2,
                },
                ItemDto {
                    id: 2,
                    name: String::from("FORGE Web"),
                    description: String::from("Pure-safe HTTP, gzip, WS, and telemetry"),
                    version: 1,
                },
            ]
        );

        // Optimistic concurrency still enforces the recovered RowVersion (2 -> 3, 1 -> 409).
        let stale_after_restart = client
            .put("/api/items/1")
            .json_body(&UpdateItemRequest {
                name: String::from("Stale Again"),
                description: String::from("Old version"),
                expected_version: 1,
            })
            .send()
            .await?;
        assert_eq!(stale_after_restart.status(), 409);

        let fresh_after_restart = client
            .put("/api/items/1")
            .json_body(&UpdateItemRequest {
                name: String::from("FORGE Runtime v3"),
                description: String::from("Post-restart commit"),
                expected_version: 2,
            })
            .send()
            .await?;
        assert_eq!(fresh_after_restart.status(), 200);
        let v3: ItemDto = fresh_after_restart.json()?;
        assert_eq!(v3.version, 3);

        let telemetry = running.telemetry().clone();
        running.shutdown().await?;
        telemetry.shutdown()?;
    }

    Ok(())
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn phase23b_compression_request_id_tracecontext_and_prometheus_metrics_e2e()
-> Result<(), Box<dyn Error>> {
    let db_dir = TempDirGuard::new("obs-gzip")?;
    let db = Arc::new(EmbeddedDatabase::open(db_dir.path())?);
    ensure_items_schema(&db)?;
    let bus = Arc::new(EventBus::new());
    let obs = ObservabilityState::new()?;

    let app = build_fullstack_app(Arc::clone(&db), bus, obs, false)?;
    let running = app.bind(SocketAddr::from(([127, 0, 0, 1], 0))).await?;
    let base_url = format!("http://{}", running.addr());

    let client = ForgeHttpClient::new(
        HttpClientConfig::new()
            .with_base_url(&base_url)
            .with_timeout_ms(5_000),
    )?;

    // Seed 6 items so GET /api/items produces a rich compressible JSON payload (> 64 bytes).
    for id in 1..=6_i64 {
        let resp = client
            .post("/api/items")
            .json_body(&CreateItemRequest {
                id,
                name: format!("Catalog Entry #{id:02}"),
                description: String::from(
                    "Production FORGE full-stack item payload with repeated JSON structure for gzip verification",
                ),
            })
            .send()
            .await?;
        assert_eq!(resp.status(), 201);
    }

    // 1. Gzip + valid X-Request-Id + W3C traceparent
    let incoming_trace_id = "4bf92f3577b34da6a3ce929d0e0e4736";
    let incoming_parent_id = "00f067aa0ba902b7";
    let traceparent = format!("00-{incoming_trace_id}-{incoming_parent_id}-01");

    let gz_resp = client
        .get("/api/items")
        .header("accept-encoding", "gzip;q=0.9, deflate;q=0.5")
        .header(REQUEST_ID_HEADER, "p23b-corr_001.ok")
        .header(TRACEPARENT_HEADER, &traceparent)
        .send()
        .await?;
    assert_eq!(gz_resp.status(), 200);
    assert_eq!(gz_resp.header("content-encoding"), Some("gzip"));
    let vary = gz_resp
        .header("vary")
        .ok_or("expected Vary header on gzipped response")?;
    assert!(
        vary.split(',')
            .any(|tok| tok.trim().eq_ignore_ascii_case("accept-encoding")),
        "Vary header missing Accept-Encoding: {vary}"
    );
    // Strong ETag produced by ETagMiddleware MUST be weakened per RFC 9110 §8.8.3.3.
    let etag = gz_resp
        .header("etag")
        .ok_or("expected weakened ETag header on gzipped response")?;
    assert!(etag.starts_with("W/\""), "expected weak ETag, got: {etag}");
    assert_eq!(gz_resp.header(REQUEST_ID_HEADER), Some("p23b-corr_001.ok"));

    let resp_tp_raw = gz_resp
        .header(TRACEPARENT_HEADER)
        .ok_or("expected traceparent response header")?;
    let resp_tp = W3cTraceParent::parse(resp_tp_raw)?;
    assert_eq!(resp_tp.trace_id(), incoming_trace_id);
    assert_ne!(resp_tp.parent_id(), incoming_parent_id);

    let gunzipped = gzip_decompress(gz_resp.body_bytes())?;
    assert!(gz_resp.body_bytes().len() < gunzipped.len());
    let decoded_items: ItemsListResponse = serde_json::from_slice(&gunzipped)?;
    assert_eq!(decoded_items.count, 6);

    // 2. Deflate negotiation + bit-exact zlib decompression
    let deflate_resp = client
        .get("/api/items")
        .header("accept-encoding", "gzip;q=0, deflate;q=0.8")
        .send()
        .await?;
    assert_eq!(deflate_resp.status(), 200);
    assert_eq!(deflate_resp.header("content-encoding"), Some("deflate"));
    let inflated = deflate_decompress(deflate_resp.body_bytes())?;
    assert_eq!(inflated, gunzipped);

    // 3. Explicit gzip;q=0 -> uncompressed JSON body
    let plain_resp = client
        .get("/api/items")
        .header("accept-encoding", "gzip;q=0")
        .send()
        .await?;
    assert_eq!(plain_resp.status(), 200);
    assert_eq!(plain_resp.header("content-encoding"), None);
    assert_eq!(plain_resp.body_bytes(), gunzipped.as_slice());

    // 4. Invalid / oversized X-Request-Id sanitization (never echoed!)
    let invalid_ids = [
        String::from("bad id; inject=1"),
        String::from("../escape/header"),
        "A".repeat(96),
    ];
    for bad_id in &invalid_ids {
        let resp = client
            .get("/api/items")
            .header(REQUEST_ID_HEADER, bad_id)
            .send()
            .await?;
        assert_eq!(resp.status(), 200);
        let returned = resp
            .header(REQUEST_ID_HEADER)
            .ok_or("expected sanitized X-Request-Id on response")?;
        assert_ne!(returned, bad_id.as_str());
        assert!(
            is_valid_request_id(returned, 64),
            "generated replacement X-Request-Id failed validation: {returned}"
        );
    }

    // 5. Error response (404) echoes valid X-Request-Id cleanly
    let not_found_resp = client
        .get("/api/nonexistent")
        .header(REQUEST_ID_HEADER, "p23b-err-404")
        .send()
        .await?;
    assert_eq!(not_found_resp.status(), 404);
    assert_eq!(
        not_found_resp.header(REQUEST_ID_HEADER),
        Some("p23b-err-404")
    );

    // 6. GET /metrics -> Prometheus 0.0.4 counters match exact HTTP traffic:
    //    6x POST 201, 6x GET 200 (gz + deflate + plain + 3 sanitized), 1x GET 404.
    let metrics_resp = client.get("/metrics").send().await?;
    assert_eq!(metrics_resp.status(), 200);
    assert_eq!(
        metrics_resp.header("content-type"),
        Some(CONTENT_TYPE_PROMETHEUS_TEXT)
    );
    let prom_text = metrics_resp.text()?;
    assert!(
        prom_text.contains(r#"forge_http_requests_total{method="POST",status="201"} 6"#),
        "missing expected POST 201 counter in:\n{prom_text}"
    );
    assert!(
        prom_text.contains(r#"forge_http_requests_total{method="GET",status="200"} 6"#),
        "missing expected GET 200 counter in:\n{prom_text}"
    );
    assert!(
        prom_text.contains(r#"forge_http_requests_total{method="GET",status="404"} 1"#),
        "missing expected GET 404 counter in:\n{prom_text}"
    );

    let telemetry = running.telemetry().clone();
    running.shutdown().await?;
    telemetry.shutdown()?;
    Ok(())
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn phase23b_cohosted_websocket_route_and_concurrent_http_fullstack_e2e()
-> Result<(), Box<dyn Error>> {
    let db_dir = TempDirGuard::new("cohosted-ws")?;
    let db = Arc::new(EmbeddedDatabase::open(db_dir.path())?);
    ensure_items_schema(&db)?;
    let bus = Arc::new(EventBus::new());
    let obs = ObservabilityState::new()?;

    let app = build_fullstack_app(Arc::clone(&db), bus, obs, true)?;
    let running = app.bind(SocketAddr::from(([127, 0, 0, 1], 0))).await?;
    let addr = running.addr();
    let base_url = format!("http://{addr}");

    let client = ForgeHttpClient::new(
        HttpClientConfig::new()
            .with_base_url(&base_url)
            .with_timeout_ms(5_000),
    )?;

    // 1. Connect RFC 6455 WebSocket client to /ws/events on the exact same listener.
    let mut ws = connect_websocket(addr, "/ws/events?topic=items", WsConfig::client()).await?;
    let welcome_frame = ws
        .recv_frame()
        .await?
        .ok_or("expected welcome Text frame from /ws/events")?;
    assert_eq!(welcome_frame.opcode, WsOpcode::Text);
    let welcome_json: serde_json::Value = serde_json::from_str(welcome_frame.as_text()?)?;
    assert_eq!(welcome_json["kind"], "welcome");
    assert_eq!(welcome_json["topic"], "items");
    assert_eq!(welcome_json["path"], "/ws/events");

    // 2. While /ws/events is open, drive concurrent HTTP CRUD, health, gzip, and /metrics!
    for (id, name) in [
        (101_i64, "Live Broadcast Item Alpha"),
        (102_i64, "Live Broadcast Item Beta"),
    ] {
        let req_id = format!("ws-live-create-{id}");
        let create_resp = client
            .post("/api/items")
            .header(REQUEST_ID_HEADER, &req_id)
            .json_body(&CreateItemRequest {
                id,
                name: name.to_owned(),
                description: String::from(
                    "Created via HTTP while WebSocket subscriber listens on the same listener with repeated payload metadata for gzip verification",
                ),
            })
            .send()
            .await?;
        assert_eq!(create_resp.status(), 201);
        assert_eq!(create_resp.header(REQUEST_ID_HEADER), Some(req_id.as_str()));

        // WebSocket immediately receives the real-time JSON event broadcast from POST /api/items!
        let event_frame = ws
            .recv_frame()
            .await?
            .ok_or("expected broadcast item.created event frame")?;
        assert_eq!(event_frame.opcode, WsOpcode::Text);
        let event: WsItemEvent = serde_json::from_str(event_frame.as_text()?)?;
        assert_eq!(
            event,
            WsItemEvent {
                kind: String::from("item.created"),
                item_id: id,
                name: name.to_owned(),
                version: 1,
            }
        );
    }

    // Verify health probes, gzipped GET, and /metrics remain completely unblocked while WS is live.
    let live_resp = client.get(HEALTH_LIVE_PATH).send().await?;
    assert_eq!(live_resp.status(), 200);
    let live_health: HealthReport = live_resp.json()?;
    assert_eq!(live_health.status, HealthStatus::Healthy);

    let ready_resp = client.get(HEALTH_READY_PATH).send().await?;
    assert_eq!(ready_resp.status(), 200);

    let gz_list = client
        .get("/api/items")
        .header("accept-encoding", "gzip")
        .send()
        .await?;
    assert_eq!(gz_list.status(), 200);
    assert_eq!(gz_list.header("content-encoding"), Some("gzip"));
    let decoded: ItemsListResponse =
        serde_json::from_slice(&gzip_decompress(gz_list.body_bytes())?)?;
    assert_eq!(decoded.count, 2);
    assert_eq!(decoded.items[0].id, 101);
    assert_eq!(decoded.items[1].id, 102);

    let metrics_resp = client.get("/metrics").send().await?;
    assert_eq!(metrics_resp.status(), 200);
    let metrics_text = metrics_resp.text()?;
    assert!(metrics_text.contains(r#"forge_http_requests_total{method="POST",status="201"} 2"#));

    // 3. Bidirectional client JSON text frame -> server ack frame
    ws.send_text("ping-from-client").await?;
    let ack_frame = ws
        .recv_frame()
        .await?
        .ok_or("expected ack Text frame from /ws/events")?;
    assert_eq!(ack_frame.opcode, WsOpcode::Text);
    let ack_json: serde_json::Value = serde_json::from_str(ack_frame.as_text()?)?;
    assert_eq!(ack_json["kind"], "ack");
    assert_eq!(ack_json["echo"], "ping-from-client");

    // 4. Ping -> Pong control frame round-trip
    ws.send_ping(b"p23b-heartbeat".to_vec()).await?;
    let pong_frame = ws
        .recv_frame()
        .await?
        .ok_or("expected Pong control frame")?;
    assert_eq!(pong_frame.opcode, WsOpcode::Pong);
    assert_eq!(pong_frame.payload, b"p23b-heartbeat");

    // 5. Graceful RFC 6455 Close handshake
    ws.send_close(Some(1000), "client-done").await?;
    let close_frame = ws
        .recv_frame()
        .await?
        .ok_or("expected Close control frame")?;
    assert_eq!(close_frame.opcode, WsOpcode::Close);
    assert_eq!(close_frame.close_info()?, Some((1000, "server-ack")));
    drop(ws);

    let telemetry = running.telemetry().clone();
    running.shutdown().await?;
    telemetry.shutdown()?;
    Ok(())
}
