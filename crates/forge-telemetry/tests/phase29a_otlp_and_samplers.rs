//! Phase 29A integration tests for `crates/forge-telemetry`:
//! - Pure-safe OpenTelemetry OTLP/JSON v1 trace (`resourceSpans`) & metric (`resourceMetrics`) exporters
//! - Deterministic `TraceIdRatioSampler` consistency & ratio accuracy across 1,000 trace IDs
//! - `ParentBasedSampler` W3C `traceparent` sampled-flag adherence

use forge_foundation::{ForgeError, Result};
use forge_telemetry::{
    AlwaysOffSampler, AlwaysOnSampler, ERR_TELEMETRY_CONFIG, ERR_TELEMETRY_EXPORT, OtlpAnyValue,
    OtlpResource, ParentBasedSampler, PrometheusRegistry, SamplingDecision, SpanRecord, SpanStatus,
    TelemetryConfig, TraceIdRatioSampler, TraceSampler, W3cTraceParent, export_otlp_metrics_json,
    export_otlp_traces_json,
};
use serde_json::Value;

fn parse_json(raw: &str) -> Result<Value> {
    serde_json::from_str(raw)
        .map_err(|err| ForgeError::new(ERR_TELEMETRY_EXPORT, format!("invalid OTLP JSON: {err}")))
}

#[test]
#[allow(clippy::too_many_lines)]
fn export_otlp_traces_json_emits_valid_resource_spans_with_rfc8259_escaping() -> Result<()> {
    let cfg = TelemetryConfig::new("forge-orders")
        .with_service_version("2.9.0")
        .with_environment("production");
    let resource = OtlpResource::from_config(&cfg).with_attribute("cloud.region", "us-east-1");

    let root_ctx =
        W3cTraceParent::parse("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")?;
    let root_span = SpanRecord::from_trace_parent(
        &root_ctx,
        None,
        "HTTP GET /orders",
        1_700_000_000_000_000_000,
        2_500_000,
    )?
    .with_status(SpanStatus::Ok)
    .with_attribute("http.request.method", "GET")
    .with_attribute("http.route", "/orders");

    let child_span = SpanRecord::new_child_of(
        &root_ctx,
        "b7ad6b7169203331",
        "db.query \"orders\" \\ select",
        1_700_000_000_000_500_000,
        1_250_000,
    )?
    .with_status(SpanStatus::Error(
        "deadlock\nline2\t\"quoted\"\\path\x07bell".to_owned(),
    ))
    .with_attribute("db.system", "forge-data")
    .with_attribute("db.statement", "SELECT * FROM \"orders\"\nWHERE id = $1");

    let unset_span = SpanRecord::new_child_of(
        &root_ctx,
        "1111222233334444",
        "cache.lookup",
        1_700_000_000_001_900_000,
        100_000,
    )?
    .with_status(SpanStatus::Unset);

    let payload = export_otlp_traces_json(
        &resource,
        "forge-telemetry.otlp",
        &[root_span, child_span, unset_span],
    );
    let parsed = parse_json(&payload)?;

    let res_spans = parsed["resourceSpans"]
        .as_array()
        .ok_or_else(|| ForgeError::new(ERR_TELEMETRY_EXPORT, "missing resourceSpans array"))?;
    assert_eq!(res_spans.len(), 1);

    // Verify sorted resource attributes include service.name, service.version, env, and custom attr.
    let res_attrs = res_spans[0]["resource"]["attributes"]
        .as_array()
        .ok_or_else(|| ForgeError::new(ERR_TELEMETRY_EXPORT, "missing resource attributes"))?;
    assert_eq!(res_attrs.len(), 4);
    assert_eq!(res_attrs[0]["key"], "cloud.region");
    assert_eq!(res_attrs[0]["value"]["stringValue"], "us-east-1");
    assert_eq!(res_attrs[1]["key"], "deployment.environment.name");
    assert_eq!(res_attrs[1]["value"]["stringValue"], "production");
    assert_eq!(res_attrs[2]["key"], "service.name");
    assert_eq!(res_attrs[2]["value"]["stringValue"], "forge-orders");
    assert_eq!(res_attrs[3]["key"], "service.version");
    assert_eq!(res_attrs[3]["value"]["stringValue"], "2.9.0");

    let scope_spans = res_spans[0]["scopeSpans"]
        .as_array()
        .ok_or_else(|| ForgeError::new(ERR_TELEMETRY_EXPORT, "missing scopeSpans"))?;
    assert_eq!(scope_spans.len(), 1);
    assert_eq!(scope_spans[0]["scope"]["name"], "forge-telemetry.otlp");

    let spans = scope_spans[0]["spans"]
        .as_array()
        .ok_or_else(|| ForgeError::new(ERR_TELEMETRY_EXPORT, "missing spans array"))?;
    assert_eq!(spans.len(), 3);

    // Span 0: root span (no parentSpanId, status OK == 1).
    assert_eq!(spans[0]["traceId"], "4bf92f3577b34da6a3ce929d0e0e4736");
    assert_eq!(spans[0]["spanId"], "00f067aa0ba902b7");
    assert!(spans[0].get("parentSpanId").is_none());
    assert_eq!(spans[0]["startTimeUnixNano"], "1700000000000000000");
    assert_eq!(spans[0]["endTimeUnixNano"], "1700000000002500000");
    assert_eq!(spans[0]["status"]["code"], 1);
    assert!(spans[0]["status"].get("message").is_none());

    // Span 1: child span with parentSpanId, RFC 8259 escaped error message, status ERROR == 2.
    assert_eq!(spans[1]["traceId"], "4bf92f3577b34da6a3ce929d0e0e4736");
    assert_eq!(spans[1]["spanId"], "b7ad6b7169203331");
    assert_eq!(spans[1]["parentSpanId"], "00f067aa0ba902b7");
    assert_eq!(spans[1]["name"], "db.query \"orders\" \\ select");
    assert_eq!(spans[1]["status"]["code"], 2);
    assert_eq!(
        spans[1]["status"]["message"],
        "deadlock\nline2\t\"quoted\"\\path\x07bell"
    );
    assert_eq!(spans[1]["attributes"][0]["key"], "db.statement");
    assert_eq!(
        spans[1]["attributes"][0]["value"]["stringValue"],
        "SELECT * FROM \"orders\"\nWHERE id = $1"
    );

    // Span 2: UNSET status == 0.
    assert_eq!(spans[2]["status"]["code"], 0);
    assert!(spans[2]["status"].get("message").is_none());

    // Verify typed AnyValue variants too.
    assert_eq!(
        parse_json(&OtlpAnyValue::Bool(false).to_json())?["boolValue"],
        false
    );
    assert_eq!(
        parse_json(&OtlpAnyValue::Int(42).to_json())?["intValue"],
        "42"
    );
    assert_eq!(
        parse_json(&OtlpAnyValue::Double(1.5).to_json())?["doubleValue"],
        1.5
    );
    Ok(())
}

#[test]
fn export_otlp_metrics_json_exports_counters_gauges_and_histograms() -> Result<()> {
    let registry = PrometheusRegistry::new();

    let reqs = registry.register_counter("http_requests_total", "Total handled HTTP requests")?;
    let bytes_counter = registry.register_counter("network_bytes_total", "Total network bytes")?;
    let active = registry.register_gauge("active_connections", "Active client connections")?;
    let latency = registry.register_histogram(
        "request_duration_seconds",
        "Request latency distribution",
        &[0.1, 0.25, 0.5],
    )?;

    reqs.inc_by_u64_labeled(&[("method", "GET"), ("status", "200")], 7)?;
    bytes_counter.inc_by_f64_labeled(&[("dir", "tx")], 12.5)?;
    active.set_labeled(&[("pool", "http")], 42.0)?;

    // Observations: 0.05 (<=0.1), 0.20 (<=0.25), 0.25 (<=0.25), 0.80 (>0.5)
    // Cumulative Prometheus counts: [1, 3, 3], total=4
    // Per-bucket OTLP counts:      ["1", "2", "0", "1"] (sum = 4)
    latency.observe_labeled(&[("route", "/api")], 0.05)?;
    latency.observe_labeled(&[("route", "/api")], 0.20)?;
    latency.observe_labeled(&[("route", "/api")], 0.25)?;
    latency.observe_labeled(&[("route", "/api")], 0.80)?;

    let resource = OtlpResource::new("forge-api", "1.0.0").with_attribute("host.arch", "amd64");
    let ts = 1_700_000_005_000_000_000_u64;
    let payload = export_otlp_metrics_json(&resource, "forge-telemetry.metrics", &registry, ts);
    let parsed = parse_json(&payload)?;

    let rm = parsed["resourceMetrics"]
        .as_array()
        .ok_or_else(|| ForgeError::new(ERR_TELEMETRY_EXPORT, "missing resourceMetrics"))?;
    assert_eq!(rm.len(), 1);
    let sm = rm[0]["scopeMetrics"]
        .as_array()
        .ok_or_else(|| ForgeError::new(ERR_TELEMETRY_EXPORT, "missing scopeMetrics"))?;
    assert_eq!(sm.len(), 1);
    assert_eq!(sm[0]["scope"]["name"], "forge-telemetry.metrics");

    let metrics = sm[0]["metrics"]
        .as_array()
        .ok_or_else(|| ForgeError::new(ERR_TELEMETRY_EXPORT, "missing metrics array"))?;
    assert_eq!(metrics.len(), 4);

    // Metrics are sorted lexicographically by metric name:
    // 0: active_connections (gauge)
    assert_eq!(metrics[0]["name"], "active_connections");
    assert_eq!(metrics[0]["gauge"]["dataPoints"][0]["asDouble"], 42.0);
    assert_eq!(
        metrics[0]["gauge"]["dataPoints"][0]["timeUnixNano"],
        "1700000005000000000"
    );
    assert_eq!(
        metrics[0]["gauge"]["dataPoints"][0]["attributes"][0]["key"],
        "pool"
    );
    assert_eq!(
        metrics[0]["gauge"]["dataPoints"][0]["attributes"][0]["value"]["stringValue"],
        "http"
    );

    // 1: http_requests_total (integer monotonic cumulative sum)
    assert_eq!(metrics[1]["name"], "http_requests_total");
    assert_eq!(metrics[1]["sum"]["isMonotonic"], true);
    assert_eq!(metrics[1]["sum"]["aggregationTemporality"], 2);
    assert_eq!(metrics[1]["sum"]["dataPoints"][0]["asInt"], "7");

    // 2: network_bytes_total (float monotonic cumulative sum)
    assert_eq!(metrics[2]["name"], "network_bytes_total");
    assert_eq!(metrics[2]["sum"]["isMonotonic"], true);
    assert_eq!(metrics[2]["sum"]["dataPoints"][0]["asDouble"], 12.5);

    // 3: request_duration_seconds (histogram with explicitBounds & non-cumulative bucketCounts)
    assert_eq!(metrics[3]["name"], "request_duration_seconds");
    assert_eq!(metrics[3]["histogram"]["aggregationTemporality"], 2);
    let hdp = &metrics[3]["histogram"]["dataPoints"][0];
    assert_eq!(hdp["count"], "4");
    let sum = hdp["sum"]
        .as_f64()
        .ok_or_else(|| ForgeError::new(ERR_TELEMETRY_EXPORT, "missing histogram sum"))?;
    assert!((sum - 1.30).abs() < 1e-9);
    assert_eq!(hdp["explicitBounds"], serde_json::json!([0.1, 0.25, 0.5]));
    assert_eq!(hdp["bucketCounts"], serde_json::json!(["1", "2", "0", "1"]));
    Ok(())
}

#[test]
fn trace_id_ratio_sampler_is_deterministic_and_accurate_across_1000_trace_ids() -> Result<()> {
    // Validate out-of-range ratios are rejected cleanly.
    assert_eq!(
        TraceIdRatioSampler::new(-0.1).err().map(|e| e.code()),
        Some(ERR_TELEMETRY_CONFIG)
    );
    assert_eq!(
        TraceIdRatioSampler::new(1.5).err().map(|e| e.code()),
        Some(ERR_TELEMETRY_CONFIG)
    );

    // Generate 1,000 deterministic, well-mixed 128-bit W3C trace IDs via SplitMix64.
    let mut trace_ids = Vec::with_capacity(1000);
    let mut state = 0x29A0_CAFE_BABE_1234_u64;
    for i in 0_u64..1000 {
        state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        let lo = (z ^ (z >> 31)).max(1);
        let hi = i.wrapping_add(1);
        trace_ids.push(format!("{hi:016x}{lo:016x}"));
    }

    let sampler_a = TraceIdRatioSampler::new(0.25)?;
    let sampler_b = TraceIdRatioSampler::new(0.25)?;
    let sampler_half = TraceIdRatioSampler::new(0.50)?;
    let sampler_zero = TraceIdRatioSampler::new(0.0)?;
    let sampler_one = TraceIdRatioSampler::new(1.0)?;

    let mut quarter_hits = 0_usize;
    let mut half_hits = 0_usize;
    let mut zero_hits = 0_usize;
    let mut full_hits = 0_usize;

    for trace_id in &trace_ids {
        let dec_a = sampler_a.should_sample(None, trace_id);
        let dec_b = sampler_b.should_sample(None, trace_id);
        // Distributed consistency: two independent services make the exact same decision.
        assert_eq!(dec_a, dec_b);

        if dec_a == SamplingDecision::RecordAndSample {
            quarter_hits += 1;
            // Monotonicity: any trace sampled at 0.25 MUST also be sampled at 0.50.
            assert_eq!(
                sampler_half.should_sample(None, trace_id),
                SamplingDecision::RecordAndSample
            );
        }
        if sampler_half.should_sample(None, trace_id) == SamplingDecision::RecordAndSample {
            half_hits += 1;
        }
        if sampler_zero.should_sample(None, trace_id) == SamplingDecision::RecordAndSample {
            zero_hits += 1;
        }
        if sampler_one.should_sample(None, trace_id) == SamplingDecision::RecordAndSample {
            full_hits += 1;
        }
    }

    assert_eq!(zero_hits, 0);
    assert_eq!(full_hits, 1000);
    // 1,000 samples at p=0.25 (std dev ~13.7): allow generous +/-5% band (200..=300).
    assert!(
        (200..=300).contains(&quarter_hits),
        "expected ~250 sampled out of 1000 at ratio 0.25, got {quarter_hits}"
    );
    // 1,000 samples at p=0.50 (std dev ~15.8): allow +/-5% band (450..=550).
    assert!(
        (450..=550).contains(&half_hits),
        "expected ~500 sampled out of 1000 at ratio 0.50, got {half_hits}"
    );
    Ok(())
}

#[test]
fn parent_based_sampler_honors_w3c_traceparent_and_delegates_root_spans() -> Result<()> {
    let sampled_parent =
        W3cTraceParent::parse("00-4bf92f3577b34da6ffffffffffffffff-00f067aa0ba902b7-01")?;
    let unsampled_parent =
        W3cTraceParent::parse("00-4bf92f3577b34da60000000000000001-00f067aa0ba902b7-00")?;

    // Root sampler is AlwaysOff, yet incoming sampled parent MUST produce RecordAndSample.
    let parent_off_root = ParentBasedSampler::new(AlwaysOffSampler);
    assert_eq!(
        parent_off_root.should_sample(Some(&sampled_parent), sampled_parent.trace_id()),
        SamplingDecision::RecordAndSample
    );
    assert_eq!(
        parent_off_root.should_sample(None, sampled_parent.trace_id()),
        SamplingDecision::Drop
    );

    // Root sampler is AlwaysOn, yet incoming unsampled parent MUST produce Drop.
    let parent_on_root = ParentBasedSampler::new(AlwaysOnSampler);
    assert_eq!(
        parent_on_root.should_sample(Some(&unsampled_parent), unsampled_parent.trace_id()),
        SamplingDecision::Drop
    );
    assert_eq!(
        parent_on_root.should_sample(None, unsampled_parent.trace_id()),
        SamplingDecision::RecordAndSample
    );

    // Root sampler is TraceIdRatioSampler(0.5):
    // - low trace_id root -> RecordAndSample
    // - high trace_id root -> Drop
    // - with parent -> follows W3C traceparent flag regardless of trace_id bits!
    let ratio_parent_based = ParentBasedSampler::new(TraceIdRatioSampler::new(0.5)?);
    assert_eq!(
        ratio_parent_based.should_sample(None, "4bf92f3577b34da60000000000000001"),
        SamplingDecision::RecordAndSample
    );
    assert_eq!(
        ratio_parent_based.should_sample(None, "4bf92f3577b34da6ffffffffffffffff"),
        SamplingDecision::Drop
    );
    assert_eq!(
        ratio_parent_based.should_sample(Some(&sampled_parent), sampled_parent.trace_id()),
        SamplingDecision::RecordAndSample
    );
    assert_eq!(
        ratio_parent_based.should_sample(Some(&unsampled_parent), unsampled_parent.trace_id()),
        SamplingDecision::Drop
    );

    // Custom RecordOnly override for unsampled parents.
    let record_only_parent = ParentBasedSampler::new(AlwaysOffSampler)
        .with_parent_not_sampled(SamplingDecision::RecordOnly);
    let dec =
        record_only_parent.should_sample(Some(&unsampled_parent), unsampled_parent.trace_id());
    assert_eq!(dec, SamplingDecision::RecordOnly);
    assert!(dec.is_recording());
    assert!(!dec.is_sampled());
    Ok(())
}
