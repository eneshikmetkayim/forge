//! Phase 21B End-to-End Loopback Integration Tests for `forge-web`
//! Observability (`ObservabilityMiddleware` + `GET /metrics` + W3C `traceparent`
//! + `InMemorySpanExporter` JSON) and `forge-data` Multi-Dialect DDL Builder.
//!
//! Spins up a real [`WebApp`] on ephemeral `127.0.0.1:0` driven by
//! [`ForgeHttpClient`] strictly over local loopback:
//!
//! - `GET /api/ping` with an incoming valid W3C `traceparent` -> `200 OK`
//!   echoing a `traceparent` with the same `trace_id` and a new child `span_id`
//! - `GET /api/missing` without `traceparent` -> `404 Not Found` with a freshly
//!   generated valid non-zero `W3cTraceParent`
//! - `GET /api/boom` with invalid `traceparent` -> `500 Internal Server Error`
//!   recording an `ERROR` span
//! - `GET /metrics` -> `200 OK`, `Content-Type: text/plain; version=0.0.4; charset=utf-8`,
//!   exact Prometheus `forge_http_requests_total` counter lines for `200`, `404`,
//!   and `500` plus `forge_http_request_duration_ms_count` and `+Inf` bucket
//! - `InMemorySpanExporter::export_json()` -> valid RFC 8259 JSON containing all
//!   recorded spans with matching `trace_id`, `span_id`, and `parent_span_id`
//! - `forge-data` DDL builder (`CreateTableBuilder`, `CreateIndexBuilder`,
//!   `ForeignKeyDef`, `AlterTableAddColumn`, `DropTableBuilder`) across all 4
//!   SQL dialects plus SQL injection and invalid schema rejection

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use std::error::Error;
use std::net::SocketAddr;

use forge_data::ddl::{
    AlterTableAddColumn, ColumnDef, ColumnType, CreateIndexBuilder, CreateTableBuilder,
    DefaultValue, DropTableBuilder, ForeignKeyDef, ReferentialAction,
};
use forge_data::{ERR_DATA_INVALID_DDL, ERR_DATA_INVALID_IDENTIFIER, SqlDialect};
use forge_foundation::{ForgeError, Result as ForgeResult};
use forge_http::{ForgeHttpClient, HttpClientConfig, HttpResponse, StatusCode};
use forge_telemetry::W3cTraceParent;
use forge_web::{
    CONTENT_TYPE_PROMETHEUS_TEXT, ObservabilityState, RequestContext, TRACEPARENT_HEADER,
    WebAppBuilder,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct PingPayload {
    pong: bool,
    seen_traceparent: Option<String>,
}

async fn handle_ping(ctx: RequestContext) -> ForgeResult<HttpResponse> {
    let payload = PingPayload {
        pong: true,
        seen_traceparent: ctx.header(TRACEPARENT_HEADER).map(ToOwned::to_owned),
    };
    HttpResponse::json(StatusCode::OK, &payload)
}

async fn handle_boom(_ctx: RequestContext) -> ForgeResult<HttpResponse> {
    Err(ForgeError::foundation(799, "simulated server failure"))
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn p21b_observability_middleware_w3c_traceparent_metrics_and_spans_e2e()
-> Result<(), Box<dyn Error>> {
    let obs_state = ObservabilityState::new()?;

    let app = WebAppBuilder::new()
        .with_in_memory_telemetry()
        .with_observability(obs_state.clone())
        .get("/api/ping", handle_ping)
        .get("/api/boom", handle_boom)
        .build()?;

    let running = app.bind(SocketAddr::from(([127, 0, 0, 1], 0))).await?;
    let base_url = format!("http://{}", running.addr());

    let client = ForgeHttpClient::new(
        HttpClientConfig::new()
            .with_base_url(&base_url)
            .with_timeout_ms(5_000),
    )?;

    // 1. GET /api/ping with incoming valid W3C traceparent -> 200 OK with same trace_id & new child span_id.
    let incoming_trace_id = "4bf92f3577b34da6a3ce929d0e0e4736";
    let incoming_parent_id = "00f067aa0ba902b7";
    let incoming_traceparent = format!("00-{incoming_trace_id}-{incoming_parent_id}-01");

    let ping_resp = client
        .get("/api/ping")
        .header(TRACEPARENT_HEADER, &incoming_traceparent)
        .send()
        .await?;
    assert_eq!(ping_resp.status(), 200);
    let ping_tp_raw = ping_resp
        .header(TRACEPARENT_HEADER)
        .map(ToOwned::to_owned)
        .ok_or("expected traceparent header on /api/ping response")?;
    let ping_tp = W3cTraceParent::parse(&ping_tp_raw)?;
    assert_eq!(ping_tp.trace_id(), incoming_trace_id);
    assert_ne!(ping_tp.parent_id(), incoming_parent_id);
    assert!(ping_tp.is_sampled());

    let ping_body: PingPayload = ping_resp.json()?;
    assert!(ping_body.pong);
    assert_eq!(
        ping_body.seen_traceparent.as_deref(),
        Some(ping_tp_raw.as_str())
    );

    // 2. GET /api/missing without traceparent -> 404 Not Found with fresh valid non-zero traceparent.
    let missing_resp = client.get("/api/missing").send().await?;
    assert_eq!(missing_resp.status(), 404);
    let missing_tp_raw = missing_resp
        .header(TRACEPARENT_HEADER)
        .map(ToOwned::to_owned)
        .ok_or("expected generated traceparent header on 404 response")?;
    let missing_tp = W3cTraceParent::parse(&missing_tp_raw)?;
    assert_ne!(missing_tp.trace_id(), incoming_trace_id);

    // 3. GET /api/boom with invalid traceparent -> 500 Internal Server Error with fresh root traceparent & ERROR span.
    let boom_resp = client
        .get("/api/boom")
        .header(
            TRACEPARENT_HEADER,
            "ff-00000000000000000000000000000000-0000000000000000-01",
        )
        .send()
        .await?;
    assert_eq!(boom_resp.status(), 500);
    let boom_tp_raw = boom_resp
        .header(TRACEPARENT_HEADER)
        .map(ToOwned::to_owned)
        .ok_or("expected fallback traceparent header on 500 response")?;
    let boom_tp = W3cTraceParent::parse(&boom_tp_raw)?;
    assert_ne!(boom_tp.trace_id(), incoming_trace_id);
    assert_ne!(boom_tp.trace_id(), missing_tp.trace_id());

    // 4. GET /metrics -> 200 OK with Prometheus 0.0.4 Content-Type and exact counter & histogram series.
    let metrics_resp = client.get("/metrics").send().await?;
    assert_eq!(metrics_resp.status(), 200);
    assert_eq!(
        metrics_resp.header("content-type"),
        Some(CONTENT_TYPE_PROMETHEUS_TEXT)
    );
    let prom_body = metrics_resp.text()?;
    assert!(prom_body.contains("# TYPE forge_http_requests_total counter\n"));
    assert!(prom_body.contains("# TYPE forge_http_request_duration_ms histogram\n"));
    assert!(prom_body.contains("forge_http_requests_total{method=\"GET\",status=\"200\"} 1\n"));
    assert!(prom_body.contains("forge_http_requests_total{method=\"GET\",status=\"404\"} 1\n"));
    assert!(prom_body.contains("forge_http_requests_total{method=\"GET\",status=\"500\"} 1\n"));
    assert!(prom_body.contains("forge_http_request_duration_ms_count{method=\"GET\"} 3\n"));
    assert!(
        prom_body.contains("forge_http_request_duration_ms_bucket{method=\"GET\",le=\"+Inf\"} 3\n")
    );

    // 5. Export InMemorySpanExporter::export_json() and verify valid W3C-linked JSON spans.
    let json_text = obs_state.span_exporter().export_json();
    let parsed: Value = serde_json::from_str(&json_text)?;
    assert_eq!(parsed["schema"], "forge.trace.v1");
    assert_eq!(parsed["span_count"], 3);

    let spans = parsed["spans"]
        .as_array()
        .ok_or("expected spans array in exported JSON")?;
    assert_eq!(spans.len(), 3);

    // Span 0: GET /api/ping linked to incoming trace_id and parent_span_id.
    assert_eq!(spans[0]["name"], "GET /api/ping");
    assert_eq!(spans[0]["trace_id"], incoming_trace_id);
    assert_eq!(spans[0]["span_id"], ping_tp.parent_id());
    assert_eq!(spans[0]["parent_span_id"], incoming_parent_id);
    assert_eq!(spans[0]["status"]["code"], "OK");
    assert_eq!(spans[0]["attributes"]["http.request.method"], "GET");
    assert_eq!(spans[0]["attributes"]["url.path"], "/api/ping");
    assert_eq!(spans[0]["attributes"]["http.response.status_code"], "200");

    // Span 1: GET /api/missing root span (no parent_span_id).
    assert_eq!(spans[1]["name"], "GET /api/missing");
    assert_eq!(spans[1]["trace_id"], missing_tp.trace_id());
    assert_eq!(spans[1]["span_id"], missing_tp.parent_id());
    assert_eq!(spans[1]["parent_span_id"], Value::Null);
    assert_eq!(spans[1]["status"]["code"], "OK");
    assert_eq!(spans[1]["attributes"]["http.response.status_code"], "404");

    // Span 2: GET /api/boom 500 error span.
    assert_eq!(spans[2]["name"], "GET /api/boom");
    assert_eq!(spans[2]["trace_id"], boom_tp.trace_id());
    assert_eq!(spans[2]["span_id"], boom_tp.parent_id());
    assert_eq!(spans[2]["parent_span_id"], Value::Null);
    assert_eq!(spans[2]["status"]["code"], "ERROR");
    assert_eq!(spans[2]["status"]["message"], "HTTP 500");
    assert_eq!(spans[2]["attributes"]["http.response.status_code"], "500");

    let telemetry = running.telemetry().clone();
    running.shutdown().await?;
    telemetry.shutdown()?;
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn p21b_forge_data_multi_dialect_ddl_and_injection_rejection() -> Result<(), Box<dyn Error>> {
    for dialect in [
        SqlDialect::Ansi,
        SqlDialect::Postgres,
        SqlDialect::SqlServer,
        SqlDialect::Sqlite,
    ] {
        let create_sql = CreateTableBuilder::new(dialect, "invoices")?
            .if_not_exists()
            .column(ColumnDef::new("id", ColumnType::BigInt)?.primary_key())
            .column(ColumnDef::new("account_id", ColumnType::BigInt)?)
            .column(ColumnDef::new("invoice_number", ColumnType::VarChar(48))?.unique())
            .column(ColumnDef::new("memo", ColumnType::Text)?.nullable())
            .column(ColumnDef::new("paid", ColumnType::Boolean)?.default(DefaultValue::Bool(false)))
            .column(ColumnDef::new("exchange_rate", ColumnType::Double)?)
            .column(ColumnDef::new(
                "amount",
                ColumnType::Decimal {
                    precision: 18,
                    scale: 4,
                },
            )?)
            .column(ColumnDef::new("attachment", ColumnType::Blob)?.nullable())
            .column(
                ColumnDef::new("issued_at", ColumnType::TimestampUtc)?
                    .default(DefaultValue::CurrentTimestamp),
            )
            .foreign_key(
                ForeignKeyDef::new("account_id", "accounts", "id")?
                    .with_constraint_name("fk_invoices_account")?
                    .on_delete(ReferentialAction::Restrict)
                    .on_update(ReferentialAction::Cascade),
            )
            .build()?;

        let index_sql = CreateIndexBuilder::new(dialect, "idx_invoices_account_num", "invoices")?
            .unique()
            .if_not_exists()
            .columns(["account_id", "invoice_number"])?
            .build()?;

        let alter_sql = AlterTableAddColumn::new(
            dialect,
            "invoices",
            ColumnDef::new("currency", ColumnType::VarChar(3))?
                .default(DefaultValue::Text(String::from("USD"))),
        )?
        .build()?;

        let drop_sql = DropTableBuilder::new(dialect, "invoices")?
            .if_exists()
            .build()?;

        match dialect {
            SqlDialect::Ansi => {
                assert!(create_sql.starts_with("CREATE TABLE IF NOT EXISTS \"invoices\" ("));
                assert!(create_sql.contains("\"attachment\" BLOB"));
                assert!(create_sql.contains("\"issued_at\" TIMESTAMP NOT NULL"));
                assert!(create_sql.contains("\"paid\" BOOLEAN NOT NULL DEFAULT FALSE"));
                assert!(index_sql.contains(
                    "CREATE UNIQUE INDEX IF NOT EXISTS \"idx_invoices_account_num\" ON \"invoices\""
                ));
                assert_eq!(
                    alter_sql,
                    "ALTER TABLE \"invoices\" ADD COLUMN \"currency\" VARCHAR(3) NOT NULL DEFAULT 'USD'"
                );
                assert_eq!(drop_sql, "DROP TABLE IF EXISTS \"invoices\"");
            }
            SqlDialect::Postgres => {
                assert!(create_sql.starts_with("CREATE TABLE IF NOT EXISTS \"invoices\" ("));
                assert!(create_sql.contains("\"attachment\" BYTEA"));
                assert!(create_sql.contains("\"issued_at\" TIMESTAMPTZ NOT NULL"));
                assert!(create_sql.contains("CONSTRAINT \"fk_invoices_account\" FOREIGN KEY (\"account_id\") REFERENCES \"accounts\" (\"id\") ON DELETE RESTRICT ON UPDATE CASCADE"));
                assert!(index_sql.contains("\"idx_invoices_account_num\" ON \"invoices\" (\"account_id\", \"invoice_number\")"));
                assert_eq!(
                    alter_sql,
                    "ALTER TABLE \"invoices\" ADD COLUMN \"currency\" VARCHAR(3) NOT NULL DEFAULT 'USD'"
                );
                assert_eq!(drop_sql, "DROP TABLE IF EXISTS \"invoices\"");
            }
            SqlDialect::SqlServer => {
                assert!(create_sql.starts_with(
                    "IF OBJECT_ID(N'[invoices]', N'U') IS NULL CREATE TABLE [invoices] ("
                ));
                assert!(create_sql.contains("[invoice_number] NVARCHAR(48) NOT NULL UNIQUE"));
                assert!(create_sql.contains("[memo] NVARCHAR(MAX)"));
                assert!(create_sql.contains("[paid] BIT NOT NULL DEFAULT 0"));
                assert!(create_sql.contains("[attachment] VARBINARY(MAX)"));
                assert!(
                    create_sql.contains("[issued_at] DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME()")
                );
                assert!(create_sql.contains("CONSTRAINT [fk_invoices_account] FOREIGN KEY ([account_id]) REFERENCES [accounts] ([id])"));
                assert!(index_sql.contains("CREATE UNIQUE INDEX [idx_invoices_account_num] ON [invoices] ([account_id], [invoice_number])"));
                assert_eq!(
                    alter_sql,
                    "ALTER TABLE [invoices] ADD [currency] NVARCHAR(3) NOT NULL DEFAULT N'USD'"
                );
                assert_eq!(drop_sql, "DROP TABLE IF EXISTS [invoices]");
            }
            SqlDialect::Sqlite => {
                assert!(create_sql.starts_with("CREATE TABLE IF NOT EXISTS \"invoices\" ("));
                assert!(create_sql.contains("\"paid\" INTEGER NOT NULL DEFAULT 0"));
                assert!(create_sql.contains("\"exchange_rate\" REAL NOT NULL"));
                assert!(create_sql.contains("\"attachment\" BLOB"));
                assert!(
                    create_sql.contains("\"issued_at\" TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP")
                );
                assert_eq!(
                    alter_sql,
                    "ALTER TABLE \"invoices\" ADD COLUMN \"currency\" VARCHAR(3) NOT NULL DEFAULT 'USD'"
                );
                assert_eq!(drop_sql, "DROP TABLE IF EXISTS \"invoices\"");
            }
        }
    }

    // Strict SQL injection & invalid schema rejections across DDL builders.
    assert_eq!(
        CreateTableBuilder::new(SqlDialect::Postgres, "invoices; DROP TABLE users--")
            .err()
            .map(|e| e.code()),
        Some(ERR_DATA_INVALID_IDENTIFIER)
    );
    assert_eq!(
        ColumnDef::new("bad col", ColumnType::Text)
            .err()
            .map(|e| e.code()),
        Some(ERR_DATA_INVALID_IDENTIFIER)
    );
    assert_eq!(
        CreateIndexBuilder::new(SqlDialect::SqlServer, "idx] ; DROP TABLE x--", "invoices")
            .err()
            .map(|e| e.code()),
        Some(ERR_DATA_INVALID_IDENTIFIER)
    );
    assert_eq!(
        ColumnDef::new("zero_len", ColumnType::VarChar(0))
            .err()
            .map(|e| e.code()),
        Some(ERR_DATA_INVALID_DDL)
    );
    assert_eq!(
        ColumnDef::new(
            "bad_dec",
            ColumnType::Decimal {
                precision: 6,
                scale: 9
            }
        )
        .err()
        .map(|e| e.code()),
        Some(ERR_DATA_INVALID_DDL)
    );
    assert_eq!(
        CreateTableBuilder::new(SqlDialect::Postgres, "dup_cols")?
            .column(ColumnDef::new("id", ColumnType::BigInt)?)
            .column(ColumnDef::new("id", ColumnType::BigInt)?)
            .build()
            .err()
            .map(|e| e.code()),
        Some(ERR_DATA_INVALID_DDL)
    );

    Ok(())
}
