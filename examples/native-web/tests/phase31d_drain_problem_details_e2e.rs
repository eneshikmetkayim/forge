//! Phase 31D Full-Stack Loopback `127.0.0.1:0` E2E Test Suite for
//! `frameworks/forge-web` Graceful Shutdown Drain & RFC 9457 `ProblemDetails`.
//!
//! Spawns a live `127.0.0.1:0` [`WebApp`] wired with:
//! - [`DrainMiddleware`] + [`GracefulDrainController`]
//! - [`ObservabilityMiddleware`] + [`ObservabilityState`] (W3C `traceparent`,
//!   Prometheus metrics, and in-memory span export)
//! - RFC 9457 [`ProblemDetails`] + [`ProblemDetailsMapper`] routes
//!
//! Verifies:
//! 1. An in-flight slow request completes cleanly with `200 OK` after
//!    `begin_drain()` is invoked.
//! 2. While that request is in flight during drain, a concurrent new request
//!    immediately receives `503 Service Unavailable`, `Connection: close`,
//!    `Retry-After`, and `Content-Type: application/problem+json` whose
//!    `traceId` matches the W3C `traceparent` trace ID propagated by
//!    `ObservabilityMiddleware` and recorded in Prometheus/spans.
//! 3. `wait_for_drain` accurately reports `TimedOut { remaining_in_flight: 1 }`
//!    while the slow request holds its guard and `DrainedCleanly` as soon as
//!    the slow request completes.
//! 4. RFC 9457 `ProblemDetails` routes emit canonical status/type/extensions +
//!    `traceId` correlation and sanitize internal Rust debug/panic strings.

#![forbid(unsafe_code)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use forge_foundation::{ForgeError, Result};
use forge_http::{ForgeHttpClient, HttpClientConfig, HttpResponse, StatusCode};
use forge_telemetry::W3cTraceParent;
use forge_web::{
    CONTENT_TYPE_PROBLEM_JSON, DrainMiddleware, DrainOutcome, GracefulDrainController,
    ObservabilityState, PROBLEM_TYPE_CONFLICT, PROBLEM_TYPE_INTERNAL_ERROR, PROBLEM_TYPE_NOT_FOUND,
    PROBLEM_TYPE_SERVICE_UNAVAILABLE, ProblemDetails, ProblemDetailsMapper, RequestContext,
    RunningWebApp, TRACEPARENT_HEADER, WebAppBuilder,
};
use serde_json::{Value, json};
use tokio::sync::Notify;

async fn spawn_phase31d_app(
    drain_controller: GracefulDrainController,
    observability: ObservabilityState,
    slow_started: Arc<Notify>,
    slow_release: Arc<Notify>,
) -> Result<RunningWebApp> {
    let app = WebAppBuilder::new()
        .with_in_memory_telemetry()
        .with_observability(observability)
        .with_drain_middleware(DrainMiddleware::new(drain_controller).with_retry_after_secs(15))
        .get("/api/slow", move |ctx: RequestContext| {
            let started = Arc::clone(&slow_started);
            let release = Arc::clone(&slow_release);
            async move {
                started.notify_one();
                release.notified().await;
                HttpResponse::json(
                    StatusCode::OK,
                    &json!({
                        "status": "completed",
                        "path": ctx.path(),
                    }),
                )
            }
        })
        .get("/api/orders/:id", |ctx: RequestContext| async move {
            let id = ctx.required_param("id")?.to_owned();
            ProblemDetails::not_found(format!("Order '{id}' does not exist."))
                .with_trace_from_context(&ctx)
                .with_extension("orderId", json!(id))
                .into_response()
        })
        .post("/api/orders", |ctx: RequestContext| async move {
            ProblemDetails::conflict("Order with identical idempotency key already exists.")
                .with_trace_from_context(&ctx)
                .with_extension("retryable", json!(false))
                .into_response()
        })
        .get("/api/internal-fault", |ctx: RequestContext| async move {
            let raw_fault = ForgeError::foundation(
                799,
                "thread 'worker' panicked at src/storage/engine.rs:88: PoisonError",
            );
            let mapper = ProblemDetailsMapper::new();
            mapper
                .map_error_for_request(&raw_fault, ctx.request())
                .into_response()
        })
        .build()?;

    app.bind(SocketAddr::from(([127, 0, 0, 1], 0))).await
}

async fn verify_problem_details_routes(client: &ForgeHttpClient) -> Result<()> {
    let incoming_trace_id = "4bf92f3577b34da6a3ce929d0e0e4736";
    let incoming_tp = format!("00-{incoming_trace_id}-00f067aa0ba902b7-01");

    let not_found_resp = client
        .get("/api/orders/ord-900")
        .header(TRACEPARENT_HEADER, &incoming_tp)
        .send()
        .await?;
    assert_eq!(not_found_resp.status(), 404);
    assert_eq!(
        not_found_resp.header("content-type"),
        Some(CONTENT_TYPE_PROBLEM_JSON)
    );
    let nf_problem: ProblemDetails = not_found_resp.json()?;
    assert_eq!(nf_problem.type_uri, PROBLEM_TYPE_NOT_FOUND);
    assert_eq!(nf_problem.status, 404);
    assert_eq!(nf_problem.instance.as_deref(), Some("/api/orders/ord-900"));
    assert_eq!(nf_problem.trace_id.as_deref(), Some(incoming_trace_id));
    assert_eq!(
        nf_problem.extensions.get("orderId"),
        Some(&json!("ord-900"))
    );

    let conflict_resp = client
        .post("/api/orders")
        .header(TRACEPARENT_HEADER, &incoming_tp)
        .send()
        .await?;
    assert_eq!(conflict_resp.status(), 409);
    let conflict_problem: ProblemDetails = conflict_resp.json()?;
    assert_eq!(conflict_problem.type_uri, PROBLEM_TYPE_CONFLICT);
    assert_eq!(
        conflict_problem.extensions.get("retryable"),
        Some(&json!(false))
    );

    let fault_resp = client
        .get("/api/internal-fault")
        .header(TRACEPARENT_HEADER, &incoming_tp)
        .send()
        .await?;
    assert_eq!(fault_resp.status(), 500);
    assert_eq!(
        fault_resp.header("content-type"),
        Some(CONTENT_TYPE_PROBLEM_JSON)
    );
    let fault_problem: ProblemDetails = fault_resp.json()?;
    assert_eq!(fault_problem.type_uri, PROBLEM_TYPE_INTERNAL_ERROR);
    assert_eq!(fault_problem.trace_id.as_deref(), Some(incoming_trace_id));
    let detail_text = fault_problem.detail.as_deref().unwrap_or("");
    assert!(!detail_text.contains("panicked"));
    assert!(!detail_text.contains("engine.rs"));
    assert!(!detail_text.contains("PoisonError"));
    Ok(())
}

#[tokio::test]
async fn live_webapp_drains_in_flight_requests_cleanly_while_rejecting_new_ones_with_503_problem_details()
-> Result<()> {
    let drain_controller = GracefulDrainController::new();
    let observability = ObservabilityState::new()?;
    let slow_started = Arc::new(Notify::new());
    let slow_release = Arc::new(Notify::new());

    let running = spawn_phase31d_app(
        drain_controller.clone(),
        observability.clone(),
        Arc::clone(&slow_started),
        Arc::clone(&slow_release),
    )
    .await?;

    let client = ForgeHttpClient::new(
        HttpClientConfig::new()
            .with_base_url(format!("http://{}", running.addr()))
            .with_timeout(Duration::from_secs(5)),
    )?;

    verify_problem_details_routes(&client).await?;

    // 2. Launch a slow in-flight request and wait until it is executing inside the handler.
    let slow_client = client.clone();
    let slow_task = tokio::spawn(async move { slow_client.get("/api/slow").send().await });
    slow_started.notified().await;
    assert_eq!(drain_controller.in_flight(), 1);

    // 3. Begin graceful drain while the slow request is in flight!
    drain_controller.begin_drain();
    assert!(drain_controller.is_draining());

    // 4. A concurrent new request immediately receives 503 + Connection: close + Retry-After
    //    + RFC 9457 application/problem+json with correlated W3C traceId!
    let drain_trace_id = "abcdef0123456789abcdef0123456789";
    let drain_tp = format!("00-{drain_trace_id}-1122334455667788-01");
    let rejected_resp = client
        .get("/api/orders/ord-while-draining")
        .header(TRACEPARENT_HEADER, &drain_tp)
        .send()
        .await?;

    assert_eq!(rejected_resp.status(), 503);
    assert_eq!(
        rejected_resp.header("content-type"),
        Some(CONTENT_TYPE_PROBLEM_JSON)
    );
    assert_eq!(rejected_resp.header("connection"), Some("close"));
    assert_eq!(rejected_resp.header("retry-after"), Some("15"));

    let resp_tp_raw = rejected_resp
        .header(TRACEPARENT_HEADER)
        .ok_or_else(|| ForgeError::foundation(799, "missing traceparent on 503 response"))?;
    let resp_tp = W3cTraceParent::parse(resp_tp_raw)?;
    assert_eq!(resp_tp.trace_id(), drain_trace_id);

    let drain_problem: ProblemDetails = rejected_resp.json()?;
    assert_eq!(drain_problem.type_uri, PROBLEM_TYPE_SERVICE_UNAVAILABLE);
    assert_eq!(drain_problem.status, 503);
    assert_eq!(
        drain_problem.instance.as_deref(),
        Some("/api/orders/ord-while-draining")
    );
    assert_eq!(drain_problem.trace_id.as_deref(), Some(drain_trace_id));
    assert_eq!(drain_problem.extensions.get("draining"), Some(&json!(true)));

    // 5. Waiting briefly while the slow request is still blocked returns TimedOut { remaining_in_flight: 1 }.
    let short_wait = drain_controller
        .wait_for_drain(Duration::from_millis(30))
        .await;
    assert_eq!(
        short_wait,
        DrainOutcome::TimedOut {
            remaining_in_flight: 1
        }
    );

    // 6. Release the slow in-flight request -> it finishes 200 OK AND wait_for_drain reports DrainedCleanly!
    slow_release.notify_one();
    let drain_outcome = drain_controller
        .wait_for_drain(Duration::from_secs(2))
        .await;
    assert_eq!(drain_outcome, DrainOutcome::DrainedCleanly);
    assert_eq!(drain_controller.in_flight(), 0);

    let slow_resp = slow_task
        .await
        .map_err(|err| ForgeError::foundation(799, format!("slow task join error: {err}")))??;
    assert_eq!(slow_resp.status(), 200);
    let slow_body: Value = slow_resp.json()?;
    assert_eq!(slow_body["status"], "completed");
    assert_eq!(slow_body["path"], "/api/slow");

    // 7. Verify ObservabilityState recorded the 503 metric and correlated W3C span!
    let prom_text = observability.export_prometheus_text();
    assert!(prom_text.contains(r#"forge_http_requests_total{method="GET",status="503"} 1"#));
    assert!(prom_text.contains(r#"forge_http_requests_total{method="GET",status="200"} 1"#));

    let spans_json: Value = serde_json::from_str(&observability.export_spans_json())
        .map_err(|err| ForgeError::foundation(799, format!("invalid spans json: {err}")))?;
    let spans = spans_json["spans"]
        .as_array()
        .ok_or_else(|| ForgeError::foundation(799, "missing spans array"))?;
    assert!(spans.iter().any(|s| {
        s["trace_id"] == drain_trace_id && s["attributes"]["http.response.status_code"] == "503"
    }));

    let telemetry = running.telemetry().clone();
    running.shutdown().await?;
    telemetry.shutdown()?;
    Ok(())
}
