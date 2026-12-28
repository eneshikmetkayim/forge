//! Phase 32D integration tests: cardinality-guarded metrics, bounded latency percentiles,
//! and sensitive attribute redaction across `InMemorySpanExporter` and OTLP/JSON v1.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use forge_foundation::{ForgeError, Result};
use forge_telemetry::{
    CardinalityGuard, DEFAULT_REDACTED_VALUE, ERR_INVALID_CARDINALITY_CONFIG,
    ERR_INVALID_LATENCY_SUMMARY, ERR_INVALID_PROMETHEUS_NAME, ERR_INVALID_PROMETHEUS_OPERATION,
    ERR_TELEMETRY_EXPORT, InMemorySpanExporter, LatencySummary, OtlpResource, PrometheusRegistry,
    SpanRecord, SpanStatus, TelemetryRedactor, export_redacted_otlp_traces_json,
    redact_span_attributes,
};
use serde_json::Value;

#[test]
fn cardinality_guard_bounds_unbounded_attacker_labels_into_single_overflow_bucket() -> Result<()> {
    let mut guard = CardinalityGuard::new(3, "route_bucket", "overflow")?;
    let registry = PrometheusRegistry::new();
    let counter = registry.register_counter("http_requests_total", "Total HTTP requests")?;

    // Admit 3 legitimate routes (fills capacity).
    for route in ["/health", "/api/v1/items", "/metrics"] {
        let overflowed = guard.inc_counter(&counter, &[("route", route)], 1)?;
        assert!(!overflowed);
    }
    assert_eq!(guard.admitted_series(), 3);
    assert_eq!(guard.overflow_events(), 0);
    assert!(guard.is_at_capacity());

    // Re-observing an already-admitted route must NOT overflow.
    assert!(!guard.inc_counter(&counter, &[("route", "/health")], 4)?);
    assert_eq!(guard.overflow_events(), 0);
    assert_eq!(counter.value(&[("route", "/health")])?, Some(5.0));

    // Simulate an attacker spraying 2,000 random UUID paths.
    for i in 0..2_000_u32 {
        let hostile_route = format!("/users/{i:08x}-dead-beef-cafe-{i:012x}");
        let overflowed = guard.inc_counter(&counter, &[("route", &hostile_route)], 1)?;
        assert!(overflowed);
    }

    assert_eq!(guard.admitted_series(), 3);
    assert_eq!(guard.overflow_events(), 2_000);
    assert_eq!(
        counter.value(&[("route_bucket", "overflow")])?,
        Some(2_000.0)
    );

    let prom_text = registry.export_prometheus_text();
    assert!(prom_text.contains("http_requests_total{route=\"/health\"} 5\n"));
    assert!(prom_text.contains("http_requests_total{route_bucket=\"overflow\"} 2000\n"));

    // Total series lines in Prometheus output must be strictly bounded to max_series + 1 = 4.
    let series_lines = prom_text
        .lines()
        .filter(|line| line.starts_with("http_requests_total{"))
        .count();
    assert_eq!(series_lines, 4);

    // Invalid guard configs fail cleanly.
    assert_eq!(
        CardinalityGuard::with_default_overflow(0)
            .err()
            .map(|e| e.code()),
        Some(ERR_INVALID_CARDINALITY_CONFIG)
    );
    assert_eq!(
        CardinalityGuard::new(4, "__reserved", "x")
            .err()
            .map(|e| e.code()),
        Some(ERR_INVALID_PROMETHEUS_NAME)
    );
    assert_eq!(
        CardinalityGuard::new(4, "bucket", "")
            .err()
            .map(|e| e.code()),
        Some(ERR_INVALID_CARDINALITY_CONFIG)
    );
    Ok(())
}

#[test]
fn latency_summary_computes_exact_percentiles_bounds_memory_and_renders_prom_and_json() -> Result<()>
{
    assert_eq!(
        LatencySummary::new(0).err().map(|e| e.code()),
        Some(ERR_INVALID_LATENCY_SUMMARY)
    );

    let mut summary = LatencySummary::new(100)?;
    let empty_snap = summary.snapshot();
    assert_eq!(empty_snap.count, 0);
    assert_eq!(empty_snap.p99_us, 0);

    // Record 1..=100 in reverse order to verify sorting determinism.
    for v in (1..=100_u64).rev() {
        summary.observe_us(v);
    }

    let snap = summary.snapshot();
    assert_eq!(snap.count, 100);
    assert_eq!(snap.sum_us, 5_050);
    assert_eq!(snap.min_us, 1);
    assert_eq!(snap.max_us, 100);
    assert!((snap.mean_us - 50.5).abs() < 1e-9);
    assert_eq!(snap.p50_us, 50);
    assert_eq!(snap.p90_us, 90);
    assert_eq!(snap.p95_us, 95);
    assert_eq!(snap.p99_us, 99);

    // Prometheus summary exposition format.
    let prom = summary.render_prometheus(
        "forge_request_duration_us",
        "Request latency in microseconds",
        &[("service", "gateway")],
    )?;
    assert!(prom.contains("# HELP forge_request_duration_us Request latency in microseconds\n"));
    assert!(prom.contains("# TYPE forge_request_duration_us summary\n"));
    assert!(prom.contains("forge_request_duration_us{service=\"gateway\",quantile=\"0.5\"} 50\n"));
    assert!(prom.contains("forge_request_duration_us{service=\"gateway\",quantile=\"0.9\"} 90\n"));
    assert!(prom.contains("forge_request_duration_us{service=\"gateway\",quantile=\"0.95\"} 95\n"));
    assert!(prom.contains("forge_request_duration_us{service=\"gateway\",quantile=\"0.99\"} 99\n"));
    assert!(prom.contains("forge_request_duration_us_sum{service=\"gateway\"} 5050\n"));
    assert!(prom.contains("forge_request_duration_us_count{service=\"gateway\"} 100\n"));

    // Reserved `quantile` label rejected.
    assert_eq!(
        summary
            .render_prometheus("forge_req_us", "help", &[("quantile", "0.5")])
            .err()
            .map(|e| e.code()),
        Some(ERR_INVALID_PROMETHEUS_OPERATION)
    );

    // JSON rendering round-trips cleanly.
    let json_text = summary.render_json();
    let parsed: Value = serde_json::from_str(&json_text)
        .map_err(|err| ForgeError::new(ERR_TELEMETRY_EXPORT, err.to_string()))?;
    assert_eq!(parsed["count"], 100);
    assert_eq!(parsed["sum_us"], 5_050);
    assert_eq!(parsed["min_us"], 1);
    assert_eq!(parsed["max_us"], 100);
    assert_eq!(parsed["p50_us"], 50);
    assert_eq!(parsed["p90_us"], 90);
    assert_eq!(parsed["p95_us"], 95);
    assert_eq!(parsed["p99_us"], 99);

    // Bounded ring window stays capped at max_samples under high volume.
    let mut bounded = LatencySummary::new(64)?;
    for i in 1..=5_000_u64 {
        bounded.observe_us(i * 10);
    }
    assert_eq!(bounded.retained_samples(), 64);
    assert_eq!(bounded.count(), 5_000);
    let bsnap = bounded.snapshot();
    assert!(bsnap.min_us <= bsnap.p50_us);
    assert!(bsnap.p50_us <= bsnap.p90_us);
    assert!(bsnap.p90_us <= bsnap.p95_us);
    assert!(bsnap.p95_us <= bsnap.p99_us);
    assert!(bsnap.p99_us <= bsnap.max_us);
    assert_eq!(bsnap.max_us, 50_000);
    Ok(())
}

#[test]
fn redactor_scrubs_all_sensitive_keys_before_in_memory_and_otlp_export() -> Result<()> {
    let mut attrs = BTreeMap::new();
    let sensitive_entries = [
        ("db.Password", "hunter2-secret-pw"),
        ("aws.client_SECRET", "top-secret-aws-val"),
        ("auth.RefreshToken", "jwt-refresh-tok-999"),
        ("http.header.Authorization", "Bearer eyJhbGciOiJub25lIn0"),
        ("http.header.Cookie", "session=abcd1234"),
        ("service.api_key", "ak_live_123456"),
        ("X-ApiKey-Header", "ak_header_789"),
        ("vault.Credential.Id", "cred_super_private"),
        ("tls.Private_Key.Pem", "-----BEGIN PRIVATE KEY-----"),
    ];
    for (k, v) in sensitive_entries {
        attrs.insert(k.to_owned(), v.to_owned());
    }
    attrs.insert("http.method".to_owned(), "POST".to_owned());
    attrs.insert("http.route".to_owned(), "/v1/login".to_owned());

    // Direct helper check.
    let scrubbed = redact_span_attributes(&attrs);
    for (k, raw_secret) in sensitive_entries {
        assert_eq!(
            scrubbed.get(k).map(String::as_str),
            Some(DEFAULT_REDACTED_VALUE),
            "key `{k}` must be redacted"
        );
        assert_ne!(scrubbed.get(k).map(String::as_str), Some(raw_secret));
    }
    assert_eq!(
        scrubbed.get("http.method").map(String::as_str),
        Some("POST")
    );
    assert_eq!(
        scrubbed.get("http.route").map(String::as_str),
        Some("/v1/login")
    );

    // End-to-end InMemorySpanExporter + OTLP/JSON v1 export with custom pattern too.
    let redactor = TelemetryRedactor::new().with_pattern("ssn");
    let mut span = SpanRecord::new(
        "4bf92f3577b34da6a3ce929d0e0e4736",
        "00f067aa0ba902b7",
        None,
        "POST /v1/login",
        1_700_000_000_000_000_000,
        2_500_000,
    )?
    .with_status(SpanStatus::Ok)
    .with_attributes(attrs.clone())
    .with_attribute("user.ssn", "123-45-6789");

    // 1. Export via InMemorySpanExporter::export_redacted_json.
    let exporter = InMemorySpanExporter::new(16)?;
    exporter.record(span.clone());
    let mem_json = exporter.export_redacted_json(&redactor);
    let mem_parsed: Value = serde_json::from_str(&mem_json)
        .map_err(|err| ForgeError::new(ERR_TELEMETRY_EXPORT, err.to_string()))?;
    assert_eq!(
        mem_parsed["spans"][0]["attributes"]["http.header.Authorization"],
        DEFAULT_REDACTED_VALUE
    );
    assert_eq!(
        mem_parsed["spans"][0]["attributes"]["user.ssn"],
        DEFAULT_REDACTED_VALUE
    );
    assert_eq!(mem_parsed["spans"][0]["attributes"]["http.method"], "POST");
    for (_, raw_secret) in sensitive_entries {
        assert!(
            !mem_json.contains(raw_secret),
            "in-memory redacted JSON must not leak `{raw_secret}`"
        );
    }
    assert!(!mem_json.contains("123-45-6789"));

    // 2. Record already-redacted span directly.
    let exporter2 = InMemorySpanExporter::new(16)?;
    exporter2.record_redacted(span.clone(), &redactor);
    let snap = exporter2.snapshot();
    assert_eq!(
        snap[0].attributes.get("db.Password").map(String::as_str),
        Some(DEFAULT_REDACTED_VALUE)
    );

    // 3. Export via OTLP/JSON v1 redacting helper.
    let resource = OtlpResource::new("forge-auth", "0.1.0");
    let otlp_json =
        export_redacted_otlp_traces_json(&resource, "forge-telemetry", &[span.clone()], &redactor);
    let otlp_parsed: Value = serde_json::from_str(&otlp_json)
        .map_err(|err| ForgeError::new(ERR_TELEMETRY_EXPORT, err.to_string()))?;
    assert!(otlp_parsed["resourceSpans"].is_array());
    for (_, raw_secret) in sensitive_entries {
        assert!(
            !otlp_json.contains(raw_secret),
            "OTLP/JSON v1 redacted export must not leak `{raw_secret}`"
        );
    }
    assert!(!otlp_json.contains("123-45-6789"));
    assert!(otlp_json.contains(DEFAULT_REDACTED_VALUE));

    // In-place count matches all 10 sensitive attributes (9 default + 1 custom `ssn`).
    let redacted_count = redactor.redact_attributes_in_place(&mut span.attributes);
    assert_eq!(redacted_count, 10);
    Ok(())
}
