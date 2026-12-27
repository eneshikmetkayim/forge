//! Pure-safe OpenTelemetry OTLP/JSON v1 trace & metric payload exporter and
//! deterministic W3C Trace-ID samplers.
//!
//! Provides:
//! - [`OtlpResource`] & [`OtlpAnyValue`]: OpenTelemetry resource and typed
//!   `AnyValue` attribute representations.
//! - [`export_otlp_traces_json`]: serializes [`SpanRecord`] slices into valid
//!   OTLP/JSON v1 `resourceSpans` payloads with RFC 8259 string escaping,
//!   W3C `traceId` / `spanId` / `parentSpanId`, nanosecond string timestamps,
//!   typed `AnyValue` attributes, and OTLP status codes.
//! - [`export_otlp_metrics_json`]: serializes a [`PrometheusRegistry`] into
//!   valid OTLP/JSON v1 `resourceMetrics` payloads covering monotonic
//!   cumulative counters (`sum`), gauges (`gauge`), and histograms (`histogram`
//!   with `explicitBounds` and non-cumulative per-bucket `bucketCounts`).
//! - Deterministic distributed samplers: [`SamplingDecision`], [`TraceSampler`],
//!   [`AlwaysOnSampler`], [`AlwaysOffSampler`], [`TraceIdRatioSampler`], and
//!   [`ParentBasedSampler`].

use core::fmt::{self, Write as _};
use std::collections::BTreeMap;

use forge_foundation::{ForgeError, Result};
use serde::{Deserialize, Serialize};

use crate::prometheus::{PrometheusCounterSnapshot, PrometheusFamilySnapshot, PrometheusRegistry};
use crate::span_export::{SpanRecord, SpanStatus};
use crate::w3c::W3cTraceParent;
use crate::{ERR_TELEMETRY_CONFIG, TelemetryConfig};

/// OpenTelemetry `AGGREGATION_TEMPORALITY_CUMULATIVE` enum numeric value (`2`).
const AGGREGATION_TEMPORALITY_CUMULATIVE: u8 = 2;

/// OpenTelemetry `SPAN_KIND_INTERNAL` enum numeric value (`1`).
const SPAN_KIND_INTERNAL: u8 = 1;

/// OpenTelemetry `STATUS_CODE_UNSET` (`0`), `STATUS_CODE_OK` (`1`), and
/// `STATUS_CODE_ERROR` (`2`).
const fn otlp_status_code(status: &SpanStatus) -> u8 {
    match status {
        SpanStatus::Unset => 0,
        SpanStatus::Ok => 1,
        SpanStatus::Error(_) => 2,
    }
}

/// Typed OpenTelemetry OTLP `AnyValue` attribute representation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum OtlpAnyValue {
    /// UTF-8 string (`{"stringValue": "..."}`).
    String(String),
    /// Boolean (`{"boolValue": true|false}`).
    Bool(bool),
    /// Signed 64-bit integer encoded as a JSON decimal string per OTLP/JSON
    /// Proto3 mapping (`{"intValue": "..."}`).
    Int(i64),
    /// Finite 64-bit IEEE-754 floating-point number (`{"doubleValue": ...}`).
    Double(f64),
}

impl OtlpAnyValue {
    /// Serializes this typed value as an OTLP/JSON `AnyValue` object.
    pub fn write_json(&self, out: &mut String) {
        match self {
            Self::String(s) => {
                out.push_str("{\"stringValue\":");
                push_json_string(s, out);
                out.push('}');
            }
            Self::Bool(b) => {
                out.push_str("{\"boolValue\":");
                out.push_str(if *b { "true" } else { "false" });
                out.push('}');
            }
            Self::Int(i) => {
                let _ = write!(out, "{{\"intValue\":\"{i}\"}}");
            }
            Self::Double(d) => {
                out.push_str("{\"doubleValue\":");
                write_json_f64(*d, out);
                out.push('}');
            }
        }
    }

    /// Renders this typed value to an OTLP/JSON `AnyValue` string.
    pub fn to_json(&self) -> String {
        let mut out = String::new();
        self.write_json(&mut out);
        out
    }
}

/// OpenTelemetry resource descriptor emitted in OTLP/JSON `resourceSpans` and
/// `resourceMetrics` envelopes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OtlpResource {
    /// Logical service name serialized as `service.name`.
    pub service_name: String,
    /// Service semantic version serialized as `service.version`.
    pub service_version: String,
    /// Additional deterministic sorted resource attributes.
    pub attributes: BTreeMap<String, String>,
}

impl OtlpResource {
    /// Constructs an [`OtlpResource`] with `service_name` and `service_version`.
    pub fn new(service_name: impl Into<String>, service_version: impl Into<String>) -> Self {
        Self {
            service_name: service_name.into(),
            service_version: service_version.into(),
            attributes: BTreeMap::new(),
        }
    }

    /// Builds an [`OtlpResource`] from an existing [`TelemetryConfig`],
    /// including `deployment.environment.name`.
    pub fn from_config(config: &TelemetryConfig) -> Self {
        Self::new(config.service_name.clone(), config.service_version.clone())
            .with_attribute("deployment.environment.name", config.environment.clone())
    }

    /// Inserts a resource attribute key-value pair.
    #[must_use]
    pub fn with_attribute(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.attributes.insert(key.into(), value.into());
        self
    }

    /// Inserts multiple resource attribute key-value pairs.
    #[must_use]
    pub fn with_attributes<K, V>(mut self, attrs: impl IntoIterator<Item = (K, V)>) -> Self
    where
        K: Into<String>,
        V: Into<String>,
    {
        for (k, v) in attrs {
            self.attributes.insert(k.into(), v.into());
        }
        self
    }

    fn merged_attributes(&self) -> BTreeMap<String, String> {
        let mut merged = self.attributes.clone();
        merged.insert("service.name".to_owned(), self.service_name.clone());
        merged.insert("service.version".to_owned(), self.service_version.clone());
        merged
    }
}

/// Serializes `spans` into a deterministic, RFC 8259 compliant OpenTelemetry
/// OTLP/JSON v1 `resourceSpans` payload.
///
/// Emits `resource.attributes` (`service.name`, `service.version`, and any
/// custom resource attributes in sorted order), `scopeSpans[0].scope.name`,
/// and each span's W3C `traceId`, `spanId`, optional `parentSpanId`,
/// nanosecond string timestamps (`startTimeUnixNano`, `endTimeUnixNano`),
/// typed `AnyValue` attributes, and OTLP `status`.
pub fn export_otlp_traces_json(
    resource: &OtlpResource,
    scope_name: &str,
    spans: &[SpanRecord],
) -> String {
    let mut out = String::new();
    out.push_str("{\"resourceSpans\":[{\"resource\":{\"attributes\":");
    write_string_attributes_json(&resource.merged_attributes(), &mut out);
    out.push_str("},\"scopeSpans\":[{\"scope\":{\"name\":");
    push_json_string(scope_name, &mut out);
    out.push_str("},\"spans\":[");

    for (idx, span) in spans.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_otlp_span_json(span, &mut out);
    }

    out.push_str("]}]}]}");
    out
}

/// Serializes all registered metrics in `registry` into a deterministic,
/// RFC 8259 compliant OpenTelemetry OTLP/JSON v1 `resourceMetrics` payload.
///
/// - Counters are exported as cumulative monotonic `sum` metrics.
/// - Gauges are exported as `gauge` metrics (`asDouble`).
/// - Histograms are exported as cumulative `histogram` metrics with sorted
///   `explicitBounds` and non-cumulative per-bucket `bucketCounts` (length
///   `explicitBounds.len() + 1`) whose sum equals `count`.
pub fn export_otlp_metrics_json(
    resource: &OtlpResource,
    scope_name: &str,
    registry: &PrometheusRegistry,
    timestamp_unix_ns: u64,
) -> String {
    let families = registry.snapshot_families();
    let mut out = String::new();
    out.push_str("{\"resourceMetrics\":[{\"resource\":{\"attributes\":");
    write_string_attributes_json(&resource.merged_attributes(), &mut out);
    out.push_str("},\"scopeMetrics\":[{\"scope\":{\"name\":");
    push_json_string(scope_name, &mut out);
    out.push_str("},\"metrics\":[");

    for (idx, family) in families.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_otlp_metric_family_json(family, timestamp_unix_ns, &mut out);
    }

    out.push_str("]}]}]}");
    out
}

fn write_otlp_metric_family_json(
    family: &crate::prometheus::PrometheusMetricSnapshot,
    timestamp_unix_ns: u64,
    out: &mut String,
) {
    out.push_str("{\"name\":");
    push_json_string(&family.name, out);
    out.push_str(",\"description\":");
    push_json_string(&family.help, out);

    match &family.data {
        PrometheusFamilySnapshot::Counter(series) => {
            out.push_str(",\"sum\":{\"dataPoints\":[");
            for (dp_idx, (labels, value)) in series.iter().enumerate() {
                if dp_idx > 0 {
                    out.push(',');
                }
                out.push_str("{\"attributes\":");
                write_string_attributes_json(labels, out);
                let _ = write!(out, ",\"timeUnixNano\":\"{timestamp_unix_ns}\"");
                match *value {
                    PrometheusCounterSnapshot::Int(v) => {
                        let _ = write!(out, ",\"asInt\":\"{v}\"");
                    }
                    PrometheusCounterSnapshot::Float(v) => {
                        out.push_str(",\"asDouble\":");
                        write_json_f64(v, out);
                    }
                }
                out.push('}');
            }
            let _ = write!(
                out,
                "],\"aggregationTemporality\":{AGGREGATION_TEMPORALITY_CUMULATIVE},\"isMonotonic\":true}}"
            );
        }
        PrometheusFamilySnapshot::Gauge(series) => {
            out.push_str(",\"gauge\":{\"dataPoints\":[");
            for (dp_idx, (labels, value)) in series.iter().enumerate() {
                if dp_idx > 0 {
                    out.push(',');
                }
                out.push_str("{\"attributes\":");
                write_string_attributes_json(labels, out);
                let _ = write!(
                    out,
                    ",\"timeUnixNano\":\"{timestamp_unix_ns}\",\"asDouble\":"
                );
                write_json_f64(*value, out);
                out.push('}');
            }
            out.push_str("]}");
        }
        PrometheusFamilySnapshot::Histogram { buckets, series } => {
            out.push_str(",\"histogram\":{\"dataPoints\":[");
            for (dp_idx, (labels, hist)) in series.iter().enumerate() {
                if dp_idx > 0 {
                    out.push(',');
                }
                write_otlp_histogram_dp_json(labels, buckets, hist, timestamp_unix_ns, out);
            }
            let _ = write!(
                out,
                "],\"aggregationTemporality\":{AGGREGATION_TEMPORALITY_CUMULATIVE}}}"
            );
        }
    }
    out.push('}');
}

fn write_otlp_histogram_dp_json(
    labels: &BTreeMap<String, String>,
    buckets: &[f64],
    hist: &crate::prometheus::PrometheusHistogramSnapshot,
    timestamp_unix_ns: u64,
    out: &mut String,
) {
    out.push_str("{\"attributes\":");
    write_string_attributes_json(labels, out);
    let _ = write!(
        out,
        ",\"timeUnixNano\":\"{timestamp_unix_ns}\",\"count\":\"{}\",\"sum\":",
        hist.count
    );
    write_json_f64(hist.sum, out);

    // Convert Prometheus cumulative buckets into OTLP per-bucket
    // counts (`explicitBounds.len() + 1` entries).
    out.push_str(",\"bucketCounts\":[");
    let mut prev_cum = 0_u64;
    for (b_idx, &cum) in hist.cumulative_buckets.iter().enumerate() {
        if b_idx > 0 {
            out.push(',');
        }
        let bucket_delta = cum.saturating_sub(prev_cum);
        let _ = write!(out, "\"{bucket_delta}\"");
        prev_cum = cum;
    }
    if !hist.cumulative_buckets.is_empty() {
        out.push(',');
    }
    let overflow_count = hist.count.saturating_sub(prev_cum);
    let _ = write!(out, "\"{overflow_count}\"]");

    out.push_str(",\"explicitBounds\":[");
    for (b_idx, &bound) in buckets.iter().enumerate() {
        if b_idx > 0 {
            out.push(',');
        }
        write_json_f64(bound, out);
    }
    out.push_str("]}");
}

fn write_otlp_span_json(span: &SpanRecord, out: &mut String) {
    out.push_str("{\"traceId\":");
    push_json_string(&span.trace_id, out);
    out.push_str(",\"spanId\":");
    push_json_string(&span.span_id, out);
    if let Some(parent_id) = &span.parent_span_id {
        out.push_str(",\"parentSpanId\":");
        push_json_string(parent_id, out);
    }
    out.push_str(",\"name\":");
    push_json_string(&span.name, out);
    let _ = write!(
        out,
        ",\"kind\":{SPAN_KIND_INTERNAL},\"startTimeUnixNano\":\"{}\",\"endTimeUnixNano\":\"{}\"",
        span.start_unix_ns,
        span.end_unix_ns()
    );
    out.push_str(",\"attributes\":");
    write_string_attributes_json(&span.attributes, out);
    out.push_str(",\"status\":{\"code\":");
    let _ = write!(out, "{}", otlp_status_code(&span.status));
    if let Some(msg) = span.status.message() {
        out.push_str(",\"message\":");
        push_json_string(msg, out);
    }
    out.push_str("}}");
}

fn write_string_attributes_json(attrs: &BTreeMap<String, String>, out: &mut String) {
    out.push('[');
    for (idx, (key, value)) in attrs.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str("{\"key\":");
        push_json_string(key, out);
        out.push_str(",\"value\":");
        OtlpAnyValue::String(value.clone()).write_json(out);
        out.push('}');
    }
    out.push(']');
}

fn write_json_f64(value: f64, out: &mut String) {
    if !value.is_finite() || value == 0.0 {
        out.push('0');
    } else {
        let _ = write!(out, "{value}");
    }
}

fn push_json_string(input: &str, out: &mut String) {
    out.push('"');
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            other => out.push(other),
        }
    }
    out.push('"');
}

// ============================================================================
// Deterministic Trace-ID Samplers
// ============================================================================

/// OpenTelemetry sampling decision returned by a [`TraceSampler`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SamplingDecision {
    /// Drop the span completely (neither recorded nor exported).
    Drop,
    /// Record the span locally without setting the W3C `sampled` flag or
    /// exporting it.
    RecordOnly,
    /// Record and export the span with the W3C `sampled` trace flag enabled.
    RecordAndSample,
}

impl SamplingDecision {
    /// Returns `true` when the span should be exported and propagated with the
    /// W3C `sampled` flag set.
    pub const fn is_sampled(self) -> bool {
        matches!(self, Self::RecordAndSample)
    }

    /// Returns `true` when the span should be recorded locally (`RecordOnly` or
    /// `RecordAndSample`).
    pub const fn is_recording(self) -> bool {
        !matches!(self, Self::Drop)
    }
}

/// Deterministic OpenTelemetry trace sampler contract.
pub trait TraceSampler: fmt::Debug + Send + Sync {
    /// Computes the [`SamplingDecision`] for a span with W3C `trace_id` and
    /// optional incoming W3C `parent` context.
    fn should_sample(&self, parent: Option<&W3cTraceParent>, trace_id: &str) -> SamplingDecision;

    /// Returns a human-readable OpenTelemetry sampler description.
    fn description(&self) -> String;
}

/// Sampler that always returns [`SamplingDecision::RecordAndSample`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AlwaysOnSampler;

impl AlwaysOnSampler {
    /// Evaluates the sampling decision (always [`SamplingDecision::RecordAndSample`]).
    pub const fn sample(&self) -> SamplingDecision {
        SamplingDecision::RecordAndSample
    }
}

impl TraceSampler for AlwaysOnSampler {
    fn should_sample(&self, _parent: Option<&W3cTraceParent>, _trace_id: &str) -> SamplingDecision {
        SamplingDecision::RecordAndSample
    }

    fn description(&self) -> String {
        "AlwaysOnSampler".to_owned()
    }
}

/// Sampler that always returns [`SamplingDecision::Drop`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AlwaysOffSampler;

impl AlwaysOffSampler {
    /// Evaluates the sampling decision (always [`SamplingDecision::Drop`]).
    pub const fn sample(&self) -> SamplingDecision {
        SamplingDecision::Drop
    }
}

impl TraceSampler for AlwaysOffSampler {
    fn should_sample(&self, _parent: Option<&W3cTraceParent>, _trace_id: &str) -> SamplingDecision {
        SamplingDecision::Drop
    }

    fn description(&self) -> String {
        "AlwaysOffSampler".to_owned()
    }
}

/// Deterministic ratio-based sampler evaluating the lower 64 bits of a W3C
/// 128-bit `trace_id` against a precomputed `u64` threshold.
///
/// Because the decision depends solely on `ratio` and the trace ID's lower 64
/// bits, every service in a distributed trace reaches the exact same decision
/// independently without coordination.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct TraceIdRatioSampler {
    ratio: f64,
    threshold: u64,
}

impl TraceIdRatioSampler {
    /// Creates a [`TraceIdRatioSampler`] with sampling probability `ratio` in
    /// `0.0..=1.0`.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_TELEMETRY_CONFIG`] if `ratio` is `NaN`, infinite, `< 0.0`,
    /// or `> 1.0`.
    pub fn new(ratio: f64) -> Result<Self> {
        if !ratio.is_finite() || !(0.0..=1.0).contains(&ratio) {
            return Err(ForgeError::new(
                ERR_TELEMETRY_CONFIG,
                format!(
                    "TraceIdRatioSampler ratio must be finite and within 0.0..=1.0, got {ratio}"
                ),
            ));
        }

        let threshold = if ratio <= 0.0 {
            0
        } else if ratio >= 1.0 {
            u64::MAX
        } else {
            // Scale ratio onto the 53-bit exact IEEE-754 integer grid and shift
            // into full 64-bit unsigned space for unbiased threshold checks.
            const SCALE_53: f64 = 9_007_199_254_740_992.0; // 2^53
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            let scaled = (ratio * SCALE_53).round() as u64;
            if scaled >= (1_u64 << 53) {
                u64::MAX
            } else {
                scaled << 11
            }
        };

        Ok(Self { ratio, threshold })
    }

    /// Returns the configured sampling ratio in `0.0..=1.0`.
    pub const fn ratio(&self) -> f64 {
        self.ratio
    }

    /// Returns the deterministic 64-bit threshold used against the lower 64 bits
    /// of each W3C `trace_id`.
    pub const fn threshold(&self) -> u64 {
        self.threshold
    }

    /// Deterministically samples `trace_id` using its lower 64 bits.
    ///
    /// Invalid or all-zero trace IDs return [`SamplingDecision::Drop`].
    pub fn sample_trace_id(&self, trace_id: &str) -> SamplingDecision {
        let Some(lower_u64) = parse_w3c_trace_id_lower64(trace_id) else {
            return SamplingDecision::Drop;
        };
        if self.ratio <= 0.0 {
            return SamplingDecision::Drop;
        }
        if self.ratio >= 1.0 {
            return SamplingDecision::RecordAndSample;
        }
        if lower_u64 < self.threshold {
            SamplingDecision::RecordAndSample
        } else {
            SamplingDecision::Drop
        }
    }
}

impl TraceSampler for TraceIdRatioSampler {
    fn should_sample(&self, _parent: Option<&W3cTraceParent>, trace_id: &str) -> SamplingDecision {
        self.sample_trace_id(trace_id)
    }

    fn description(&self) -> String {
        format!("TraceIdRatioBased{{{}}}", self.ratio)
    }
}

/// Composite sampler that honors an incoming W3C `traceparent` `sampled` flag
/// when a parent context is present, and delegates root spans (no parent) to
/// its configured `root` sampler.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParentBasedSampler<R: TraceSampler> {
    root: R,
    parent_sampled: SamplingDecision,
    parent_not_sampled: SamplingDecision,
}

impl<R: TraceSampler> ParentBasedSampler<R> {
    /// Creates a [`ParentBasedSampler`] using `root` for root spans,
    /// [`SamplingDecision::RecordAndSample`] when the parent is sampled, and
    /// [`SamplingDecision::Drop`] when the parent is not sampled.
    pub const fn new(root: R) -> Self {
        Self {
            root,
            parent_sampled: SamplingDecision::RecordAndSample,
            parent_not_sampled: SamplingDecision::Drop,
        }
    }

    /// Returns a reference to the root sampler used when no parent is present.
    pub const fn root(&self) -> &R {
        &self.root
    }

    /// Overrides the decision applied when an incoming parent has `sampled = true`.
    #[must_use]
    pub const fn with_parent_sampled(mut self, decision: SamplingDecision) -> Self {
        self.parent_sampled = decision;
        self
    }

    /// Overrides the decision applied when an incoming parent has `sampled = false`.
    #[must_use]
    pub const fn with_parent_not_sampled(mut self, decision: SamplingDecision) -> Self {
        self.parent_not_sampled = decision;
        self
    }

    /// Evaluates the sampling decision for `trace_id` given an optional
    /// incoming W3C `parent` context.
    pub fn sample(&self, parent: Option<&W3cTraceParent>, trace_id: &str) -> SamplingDecision {
        match parent {
            Some(ctx) => {
                if ctx.is_sampled() {
                    self.parent_sampled
                } else {
                    self.parent_not_sampled
                }
            }
            None => self.root.should_sample(None, trace_id),
        }
    }
}

impl<R: TraceSampler> TraceSampler for ParentBasedSampler<R> {
    fn should_sample(&self, parent: Option<&W3cTraceParent>, trace_id: &str) -> SamplingDecision {
        self.sample(parent, trace_id)
    }

    fn description(&self) -> String {
        format!("ParentBased{{root:{}}}", self.root.description())
    }
}

fn parse_w3c_trace_id_lower64(trace_id: &str) -> Option<u64> {
    let bytes = trace_id.as_bytes();
    if bytes.len() != 32 {
        return None;
    }
    if !bytes
        .iter()
        .all(|&b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
    {
        return None;
    }
    if bytes.iter().all(|&b| b == b'0') {
        return None;
    }
    u64::from_str_radix(&trace_id[16..32], 16).ok()
}

#[cfg(test)]
mod tests {
    use serde_json::Value;

    use super::*;
    use crate::ERR_TELEMETRY_EXPORT;

    #[test]
    fn otlp_any_value_variants_serialize_valid_json() -> Result<()> {
        let cases = [
            (OtlpAnyValue::String("a\"b\\c\nd".to_owned()), "stringValue"),
            (OtlpAnyValue::Bool(true), "boolValue"),
            (OtlpAnyValue::Int(-42), "intValue"),
            (OtlpAnyValue::Double(3.25), "doubleValue"),
        ];
        for (val, expected_field) in cases {
            let parsed: Value = serde_json::from_str(&val.to_json())
                .map_err(|e| ForgeError::new(ERR_TELEMETRY_EXPORT, e.to_string()))?;
            assert!(parsed.get(expected_field).is_some());
        }
        Ok(())
    }

    #[test]
    fn trace_id_ratio_sampler_validates_bounds_and_is_deterministic() -> Result<()> {
        for bad in [-0.01, 1.01, f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            let err = TraceIdRatioSampler::new(bad).err();
            assert_eq!(err.map(|e| e.code()), Some(ERR_TELEMETRY_CONFIG));
        }

        let off = TraceIdRatioSampler::new(0.0)?;
        let on = TraceIdRatioSampler::new(1.0)?;
        let half = TraceIdRatioSampler::new(0.5)?;
        let trace_lo = "4bf92f3577b34da60000000000000001";
        let trace_hi = "4bf92f3577b34da6ffffffffffffffff";

        assert_eq!(off.sample_trace_id(trace_lo), SamplingDecision::Drop);
        assert_eq!(
            on.sample_trace_id(trace_hi),
            SamplingDecision::RecordAndSample
        );
        assert_eq!(
            half.sample_trace_id(trace_lo),
            SamplingDecision::RecordAndSample
        );
        assert_eq!(half.sample_trace_id(trace_hi), SamplingDecision::Drop);
        // Invalid/all-zero trace_id always drops safely.
        assert_eq!(
            on.sample_trace_id("00000000000000000000000000000000"),
            SamplingDecision::Drop
        );
        Ok(())
    }
}
