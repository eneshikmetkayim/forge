//! OpenTelemetry-backed tracing and metrics diagnostics facade for FORGE.
//!
//! `forge-telemetry` sits in Layer 1 (`crates/`) of the FORGE dependency graph
//! and depends only on [`forge_foundation`], [`opentelemetry`],
//! [`opentelemetry_sdk`], and [`serde`]. It provides:
//!
//! - [`TelemetryConfig`]: serde-deserializable telemetry configuration that binds
//!   directly from `forge-config` sections.
//! - [`TelemetryProvider`]: thread-safe, cloneable manager for OpenTelemetry
//!   [`SdkTracerProvider`] and [`SdkMeterProvider`] instances with clean idempotent
//!   [`TelemetryProvider::shutdown`] and deterministic
//!   [`TelemetryProvider::in_memory`] support for tests without an external OTLP
//!   collector.
//! - Structured operation instrumentation helpers ([`TelemetryProvider::start_span`]
//!   and [`TelemetryProvider::record_http_request`]) alongside snapshot inspection
//!   ([`TelemetryProvider::exported_spans`], [`TelemetryProvider::exported_metrics`],
//!   and [`TelemetryProvider::http_request_count`]).
//! - [`prometheus::PrometheusRegistry`]: Prometheus 0.0.4 text exposition
//!   registry with labeled counters, gauges, and cumulative histograms.
//! - [`span_export::InMemorySpanExporter`]: bounded W3C Trace Context linked
//!   span ring-buffer and deterministic JSON trace exporter.
//! - [`otlp`]: pure-safe OpenTelemetry OTLP/JSON v1 trace (`resourceSpans`) &
//!   metric (`resourceMetrics`) exporters and deterministic distributed samplers
//!   ([`otlp::TraceIdRatioSampler`], [`otlp::ParentBasedSampler`]).
//!
//! # Examples
//!
//! ```
//! use forge_telemetry::{KeyValue, TelemetryConfig, TelemetryProvider};
//!
//! let config = TelemetryConfig::new("forge-demo")
//!     .with_service_version("0.1.0")
//!     .with_environment("test");
//! let telemetry = TelemetryProvider::in_memory(config)?;
//!
//! {
//!     let mut span = telemetry.start_span(
//!         "GET /health",
//!         [KeyValue::new("http.request.method", "GET")],
//!     );
//!     span.set_status_ok();
//! }
//!
//! telemetry.record_http_request("GET", "/health", 200, 1.25);
//!
//! assert_eq!(telemetry.http_request_count(), 1);
//! let spans = telemetry.exported_spans()?;
//! assert_eq!(spans.len(), 1);
//! assert_eq!(spans[0].name, "GET /health");
//!
//! telemetry.shutdown()?;
//! # Ok::<(), forge_foundation::ForgeError>(())
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs)]

/// Deterministic virtual-clock alert rule evaluation engine with hysteresis and cooldown.
pub mod alerts;
/// Bounded, thread-safe, redacting batch span processor with atomic metrics.
pub mod batch_processor;
/// Cardinality-guarded metric label admission preventing unbounded series growth.
pub mod cardinality;
/// Pure-safe OpenTelemetry OTLP/JSON v1 trace & metric exporter and
/// deterministic W3C Trace-ID samplers.
pub mod otlp;
/// Bounded-memory latency percentile summaries with Prometheus & JSON rendering.
pub mod percentiles;
/// Prometheus 0.0.4 metrics registry and deterministic text exposition.
pub mod prometheus;
/// Sensitive attribute redaction for span and OTLP/JSON v1 exports.
pub mod redaction;
/// W3C Trace Context linked span ring-buffer and JSON trace exporter.
pub mod span_export;
/// W3C Trace Context Level 1 (`traceparent` and `tracestate`) support.
pub mod w3c;

use core::fmt;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use forge_foundation::{ErrorCode, ErrorDomain, ForgeError, Result};
pub use opentelemetry::KeyValue;
use opentelemetry::metrics::{Counter, Histogram, MeterProvider as _};
use opentelemetry::trace::{Span as _, SpanKind, Status, Tracer as _, TracerProvider as _};
use opentelemetry_sdk::Resource;
use opentelemetry_sdk::metrics::data::ResourceMetrics;
use opentelemetry_sdk::metrics::{InMemoryMetricExporter, PeriodicReader, SdkMeterProvider};
use opentelemetry_sdk::trace::{
    InMemorySpanExporter as OtelInMemorySpanExporter, SdkTracer, SdkTracerProvider, Span, SpanData,
};
use serde::{Deserialize, Serialize};

pub use crate::alerts::{
    AlertEvent, AlertEventKind, AlertRule, AlertRuleEngine, AlertSeverity, AlertState, Comparator,
    ERR_INVALID_ALERT_RULE,
};
pub use crate::batch_processor::{
    BatchProcessorConfig, BatchProcessorMetrics, BatchSpanProcessor, DropPolicy,
    ERR_INVALID_BATCH_PROCESSOR,
};
pub use crate::cardinality::{
    AdmittedLabels, CardinalityGuard, DEFAULT_OVERFLOW_LABEL_KEY, DEFAULT_OVERFLOW_LABEL_VALUE,
    ERR_INVALID_CARDINALITY_CONFIG,
};
pub use crate::otlp::{
    AlwaysOffSampler, AlwaysOnSampler, OtlpAnyValue, OtlpResource, ParentBasedSampler,
    SamplingDecision, TraceIdRatioSampler, TraceSampler, export_otlp_metrics_json,
    export_otlp_traces_json,
};
pub use crate::percentiles::{ERR_INVALID_LATENCY_SUMMARY, LatencySummary, SummarySnapshot};
pub use crate::prometheus::{
    DEFAULT_LATENCY_BUCKETS, ERR_INVALID_PROMETHEUS_NAME, ERR_INVALID_PROMETHEUS_OPERATION,
    MetricType, PrometheusCounter, PrometheusGauge, PrometheusHistogram, PrometheusRegistry,
    validate_label_name, validate_metric_name,
};
pub use crate::redaction::{
    DEFAULT_REDACTED_VALUE, DEFAULT_SENSITIVE_KEY_PATTERNS, TelemetryRedactor,
    export_redacted_otlp_traces_json, redact_span_attributes,
};
pub use crate::span_export::{
    DEFAULT_MAX_SPANS, ERR_INVALID_SPAN_EXPORT, InMemorySpanExporter, SpanRecord, SpanStatus,
};
pub use crate::w3c::{ERR_INVALID_TRACE_CONTEXT, W3cTraceParent, W3cTraceState};

/// Error code for invalid telemetry configuration.
pub const ERR_TELEMETRY_CONFIG: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 500);
/// Error code for failures exporting or flushing telemetry snapshots.
pub const ERR_TELEMETRY_EXPORT: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 501);
/// Error code for failures shutting down telemetry providers.
pub const ERR_TELEMETRY_SHUTDOWN: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 502);

const INSTRUMENTATION_SCOPE: &str = "forge-telemetry";

const fn default_true() -> bool {
    true
}

fn default_service_name() -> String {
    "forge-service".to_owned()
}

fn default_service_version() -> String {
    env!("CARGO_PKG_VERSION").to_owned()
}

fn default_environment() -> String {
    "development".to_owned()
}

/// Declarative telemetry configuration for FORGE applications.
///
/// All fields have sensible defaults and support serde deserialization directly
/// from `forge-config` sections.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TelemetryConfig {
    /// Logical service name reported as OpenTelemetry `service.name`.
    #[serde(default = "default_service_name")]
    pub service_name: String,
    /// Service semantic version reported as OpenTelemetry `service.version`.
    #[serde(default = "default_service_version")]
    pub service_version: String,
    /// Deployment environment reported as `deployment.environment.name`.
    #[serde(default = "default_environment")]
    pub environment: String,
    /// Whether OpenTelemetry tracing spans are recorded.
    #[serde(default = "default_true")]
    pub enable_tracing: bool,
    /// Whether OpenTelemetry metrics are recorded.
    #[serde(default = "default_true")]
    pub enable_metrics: bool,
}

impl Default for TelemetryConfig {
    fn default() -> Self {
        Self {
            service_name: default_service_name(),
            service_version: default_service_version(),
            environment: default_environment(),
            enable_tracing: true,
            enable_metrics: true,
        }
    }
}

impl TelemetryConfig {
    /// Creates a [`TelemetryConfig`] with the given service name and default settings.
    pub fn new(service_name: impl Into<String>) -> Self {
        Self {
            service_name: service_name.into(),
            ..Self::default()
        }
    }

    /// Sets the reported service version.
    #[must_use]
    pub fn with_service_version(mut self, service_version: impl Into<String>) -> Self {
        self.service_version = service_version.into();
        self
    }

    /// Sets the reported deployment environment name.
    #[must_use]
    pub fn with_environment(mut self, environment: impl Into<String>) -> Self {
        self.environment = environment.into();
        self
    }

    /// Enables or disables span recording.
    #[must_use]
    pub const fn with_tracing(mut self, enabled: bool) -> Self {
        self.enable_tracing = enabled;
        self
    }

    /// Enables or disables metric recording.
    #[must_use]
    pub const fn with_metrics(mut self, enabled: bool) -> Self {
        self.enable_metrics = enabled;
        self
    }

    /// Validates that required configuration fields are non-empty.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_TELEMETRY_CONFIG`] if `service_name` is blank.
    pub fn validate(&self) -> Result<()> {
        if self.service_name.trim().is_empty() {
            return Err(ForgeError::new(
                ERR_TELEMETRY_CONFIG,
                "telemetry service_name must not be empty",
            )
            .with_context("telemetry:service_name"));
        }
        Ok(())
    }

    fn build_resource(&self) -> Resource {
        Resource::builder_empty()
            .with_service_name(self.service_name.clone())
            .with_attributes([
                KeyValue::new("service.version", self.service_version.clone()),
                KeyValue::new("deployment.environment.name", self.environment.clone()),
            ])
            .build()
    }
}

/// Owned, serde-friendly snapshot of a finished OpenTelemetry span.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportedSpan {
    /// Span operation name.
    pub name: String,
    /// Hex-encoded 128-bit OpenTelemetry trace identifier.
    pub trace_id: String,
    /// Hex-encoded 64-bit OpenTelemetry span identifier.
    pub span_id: String,
    /// Stringified key-value attributes recorded on the span.
    pub attributes: BTreeMap<String, String>,
    /// Error status description if the span ended in an error state.
    pub status_error: Option<String>,
    /// Names of events attached to the span in emission order.
    pub events: Vec<String>,
}

impl ExportedSpan {
    fn from_span_data(span: &SpanData) -> Self {
        let attributes = span
            .attributes
            .iter()
            .map(|kv| (kv.key.as_str().to_owned(), kv.value.as_str().into_owned()))
            .collect();
        let status_error = match &span.status {
            Status::Error { description } => Some(description.as_ref().to_owned()),
            Status::Unset | Status::Ok => None,
        };
        let events = span
            .events
            .iter()
            .map(|event| event.name.as_ref().to_owned())
            .collect();

        Self {
            name: span.name.as_ref().to_owned(),
            trace_id: span.span_context.trace_id().to_string(),
            span_id: span.span_context.span_id().to_string(),
            attributes,
            status_error,
            events,
        }
    }
}

/// RAII guard for an active OpenTelemetry span created via
/// [`TelemetryProvider::start_span`].
///
/// The underlying span is automatically ended when this guard is dropped unless
/// [`Self::end`] was already called.
pub struct SpanGuard {
    span: Option<Span>,
}

impl SpanGuard {
    const fn noop() -> Self {
        Self { span: None }
    }

    const fn active(span: Span) -> Self {
        Self { span: Some(span) }
    }

    /// Returns `true` if this guard wraps a live recording OpenTelemetry span.
    pub const fn is_active(&self) -> bool {
        self.span.is_some()
    }

    /// Attaches an attribute to the active span, if tracing is enabled.
    pub fn set_attribute(&mut self, kv: KeyValue) {
        if let Some(span) = self.span.as_mut() {
            span.set_attribute(kv);
        }
    }

    /// Appends a timestamped event to the active span, if tracing is enabled.
    pub fn add_event(&mut self, name: impl Into<String>, attributes: Vec<KeyValue>) {
        if let Some(span) = self.span.as_mut() {
            span.add_event(name.into(), attributes);
        }
    }

    /// Marks the span status as `Ok`.
    pub fn set_status_ok(&mut self) {
        if let Some(span) = self.span.as_mut() {
            span.set_status(Status::Ok);
        }
    }

    /// Marks the span status as `Error` with a diagnostic description.
    pub fn set_status_error(&mut self, description: impl Into<String>) {
        if let Some(span) = self.span.as_mut() {
            span.set_status(Status::error(description.into()));
        }
    }

    /// Explicitly finishes and exports the underlying span.
    pub fn end(mut self) {
        if let Some(mut span) = self.span.take() {
            span.end();
        }
    }
}

impl Drop for SpanGuard {
    fn drop(&mut self) {
        if let Some(mut span) = self.span.take() {
            span.end();
        }
    }
}

impl fmt::Debug for SpanGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SpanGuard")
            .field("active", &self.span.is_some())
            .finish()
    }
}

struct InMemoryBackends {
    span_exporter: OtelInMemorySpanExporter,
    metric_exporter: InMemoryMetricExporter,
    // `OtelInMemorySpanExporter` clears its buffer when `SdkTracerProvider::shutdown`
    // runs; capturing a snapshot right before shutdown preserves inspectability.
    shutdown_span_snapshot: Mutex<Option<Vec<ExportedSpan>>>,
}

struct TelemetryInner {
    config: TelemetryConfig,
    tracer_provider: SdkTracerProvider,
    meter_provider: SdkMeterProvider,
    tracer: SdkTracer,
    http_request_counter: Counter<u64>,
    http_request_duration_ms: Histogram<f64>,
    http_request_count: AtomicU64,
    in_memory: Option<InMemoryBackends>,
    is_shutdown: AtomicBool,
}

/// Thread-safe, cloneable OpenTelemetry provider managing tracing and metrics
/// pipelines for a FORGE application.
#[derive(Clone)]
pub struct TelemetryProvider {
    inner: Arc<TelemetryInner>,
}

impl TelemetryProvider {
    /// Creates a [`TelemetryProvider`] configured with OpenTelemetry SDK tracer
    /// and meter providers using `config`.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_TELEMETRY_CONFIG`] if `config` fails validation.
    pub fn new(config: TelemetryConfig) -> Result<Self> {
        config.validate()?;
        let resource = config.build_resource();

        let tracer_provider = SdkTracerProvider::builder()
            .with_resource(resource.clone())
            .build();
        let meter_provider = SdkMeterProvider::builder().with_resource(resource).build();

        Ok(Self::from_parts(
            config,
            tracer_provider,
            meter_provider,
            None,
        ))
    }

    /// Creates a [`TelemetryProvider`] backed by OpenTelemetry
    /// in-memory span and metric exporters for deterministic unit and
    /// integration testing without an external OTLP collector.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_TELEMETRY_CONFIG`] if `config` fails validation.
    pub fn in_memory(config: TelemetryConfig) -> Result<Self> {
        config.validate()?;
        let resource = config.build_resource();

        let span_exporter = OtelInMemorySpanExporter::default();
        let metric_exporter = InMemoryMetricExporter::default();

        let tracer_provider = SdkTracerProvider::builder()
            .with_resource(resource.clone())
            .with_simple_exporter(span_exporter.clone())
            .build();

        let reader = PeriodicReader::builder(metric_exporter.clone()).build();
        let meter_provider = SdkMeterProvider::builder()
            .with_resource(resource)
            .with_reader(reader)
            .build();

        let backends = InMemoryBackends {
            span_exporter,
            metric_exporter,
            shutdown_span_snapshot: Mutex::new(None),
        };

        Ok(Self::from_parts(
            config,
            tracer_provider,
            meter_provider,
            Some(backends),
        ))
    }

    fn from_parts(
        config: TelemetryConfig,
        tracer_provider: SdkTracerProvider,
        meter_provider: SdkMeterProvider,
        in_memory: Option<InMemoryBackends>,
    ) -> Self {
        let tracer = tracer_provider.tracer(INSTRUMENTATION_SCOPE);
        let meter = meter_provider.meter(INSTRUMENTATION_SCOPE);

        let http_request_counter = meter
            .u64_counter("http.server.request.count")
            .with_description("Total number of handled HTTP server requests")
            .build();
        let http_request_duration_ms = meter
            .f64_histogram("http.server.request.duration")
            .with_unit("ms")
            .with_description("Duration of handled HTTP server requests in milliseconds")
            .build();

        Self {
            inner: Arc::new(TelemetryInner {
                config,
                tracer_provider,
                meter_provider,
                tracer,
                http_request_counter,
                http_request_duration_ms,
                http_request_count: AtomicU64::new(0),
                in_memory,
                is_shutdown: AtomicBool::new(false),
            }),
        }
    }

    /// Returns the [`TelemetryConfig`] used to construct this provider.
    pub fn config(&self) -> &TelemetryConfig {
        &self.inner.config
    }

    /// Returns the underlying OpenTelemetry [`SdkTracerProvider`].
    pub fn tracer_provider(&self) -> &SdkTracerProvider {
        &self.inner.tracer_provider
    }

    /// Returns the underlying OpenTelemetry [`SdkMeterProvider`].
    pub fn meter_provider(&self) -> &SdkMeterProvider {
        &self.inner.meter_provider
    }

    /// Returns `true` if [`Self::shutdown`] has already been called.
    pub fn is_shutdown(&self) -> bool {
        self.inner.is_shutdown.load(Ordering::Acquire)
    }

    /// Starts a new OpenTelemetry span with `name` and initial `attributes`.
    ///
    /// Returns a no-op [`SpanGuard`] when tracing is disabled in
    /// [`TelemetryConfig`] or after [`Self::shutdown`] has been invoked.
    pub fn start_span(
        &self,
        name: impl Into<String>,
        attributes: impl IntoIterator<Item = KeyValue>,
    ) -> SpanGuard {
        if !self.inner.config.enable_tracing || self.is_shutdown() {
            return SpanGuard::noop();
        }

        let attrs: Vec<KeyValue> = attributes.into_iter().collect();
        let span = self
            .inner
            .tracer
            .span_builder(name.into())
            .with_kind(SpanKind::Server)
            .with_attributes(attrs)
            .start(&self.inner.tracer);
        SpanGuard::active(span)
    }

    /// Records HTTP server request count and latency duration metrics.
    ///
    /// When metrics are disabled in [`TelemetryConfig`] or after
    /// [`Self::shutdown`], this call is a no-op.
    pub fn record_http_request(
        &self,
        method: &str,
        route: &str,
        status_code: u16,
        duration_ms: f64,
    ) {
        if !self.inner.config.enable_metrics || self.is_shutdown() {
            return;
        }

        let attributes = [
            KeyValue::new("http.request.method", method.to_owned()),
            KeyValue::new("http.route", route.to_owned()),
            KeyValue::new("http.response.status_code", i64::from(status_code)),
        ];

        self.inner.http_request_counter.add(1, &attributes);
        self.inner
            .http_request_duration_ms
            .record(duration_ms.max(0.0), &attributes);
        self.inner.http_request_count.fetch_add(1, Ordering::AcqRel);
    }

    /// Returns the total number of HTTP requests recorded via
    /// [`Self::record_http_request`].
    pub fn http_request_count(&self) -> u64 {
        self.inner.http_request_count.load(Ordering::Acquire)
    }

    /// Flushes pending trace spans and metrics to configured exporters.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_TELEMETRY_EXPORT`] if flushing either SDK provider fails.
    pub fn force_flush(&self) -> Result<()> {
        if self.is_shutdown() {
            return Ok(());
        }

        self.inner.tracer_provider.force_flush().map_err(|err| {
            ForgeError::new(
                ERR_TELEMETRY_EXPORT,
                format!("failed to flush OpenTelemetry tracer provider: {err}"),
            )
            .with_context(&self.inner.config.service_name)
        })?;

        self.inner.meter_provider.force_flush().map_err(|err| {
            ForgeError::new(
                ERR_TELEMETRY_EXPORT,
                format!("failed to flush OpenTelemetry meter provider: {err}"),
            )
            .with_context(&self.inner.config.service_name)
        })?;

        Ok(())
    }

    /// Returns a snapshot of all spans captured by the in-memory exporter.
    ///
    /// Returns an empty vector if this provider was not created with
    /// [`Self::in_memory`].
    ///
    /// # Errors
    ///
    /// Returns [`ERR_TELEMETRY_EXPORT`] if flushing or reading captured spans fails.
    pub fn exported_spans(&self) -> Result<Vec<ExportedSpan>> {
        let Some(backends) = &self.inner.in_memory else {
            return Ok(Vec::new());
        };

        if let Some(snapshot) = backends
            .shutdown_span_snapshot
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
        {
            return Ok(snapshot.clone());
        }

        self.inner.tracer_provider.force_flush().map_err(|err| {
            ForgeError::new(
                ERR_TELEMETRY_EXPORT,
                format!("failed to flush OpenTelemetry spans: {err}"),
            )
        })?;

        let spans = backends.span_exporter.get_finished_spans().map_err(|err| {
            ForgeError::new(
                ERR_TELEMETRY_EXPORT,
                format!("failed to read in-memory exported spans: {err}"),
            )
        })?;

        Ok(spans.iter().map(ExportedSpan::from_span_data).collect())
    }

    /// Returns a snapshot of all [`ResourceMetrics`] captured by the in-memory
    /// metric exporter.
    ///
    /// Returns an empty vector if this provider was not created with
    /// [`Self::in_memory`].
    ///
    /// # Errors
    ///
    /// Returns [`ERR_TELEMETRY_EXPORT`] if flushing or reading captured metrics fails.
    pub fn exported_metrics(&self) -> Result<Vec<ResourceMetrics>> {
        let Some(backends) = &self.inner.in_memory else {
            return Ok(Vec::new());
        };

        if !self.is_shutdown() {
            self.inner.meter_provider.force_flush().map_err(|err| {
                ForgeError::new(
                    ERR_TELEMETRY_EXPORT,
                    format!("failed to flush OpenTelemetry metrics: {err}"),
                )
            })?;
        }

        backends
            .metric_exporter
            .get_finished_metrics()
            .map_err(|err| {
                ForgeError::new(
                    ERR_TELEMETRY_EXPORT,
                    format!("failed to read in-memory exported metrics: {err}"),
                )
            })
    }

    /// Flushes and shuts down both the OpenTelemetry tracer and meter providers.
    ///
    /// Calling `shutdown` more than once is idempotent and returns `Ok(())`.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_TELEMETRY_SHUTDOWN`] if either underlying SDK provider fails
    /// to shut down cleanly.
    pub fn shutdown(&self) -> Result<()> {
        if self.inner.is_shutdown.swap(true, Ordering::AcqRel) {
            return Ok(());
        }

        // Preserve in-memory spans before `SdkTracerProvider::shutdown` resets
        // `InMemorySpanExporter`.
        if let Some(backends) = &self.inner.in_memory {
            let _ = self.inner.tracer_provider.force_flush();
            if let Ok(finished) = backends.span_exporter.get_finished_spans() {
                let snapshot: Vec<ExportedSpan> =
                    finished.iter().map(ExportedSpan::from_span_data).collect();
                *backends
                    .shutdown_span_snapshot
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner) = Some(snapshot);
            }
        }

        let tracer_res = self.inner.tracer_provider.shutdown();
        let meter_res = self.inner.meter_provider.shutdown();

        if let Err(err) = tracer_res {
            return Err(ForgeError::new(
                ERR_TELEMETRY_SHUTDOWN,
                format!("failed to shut down OpenTelemetry tracer provider: {err}"),
            )
            .with_context(&self.inner.config.service_name));
        }

        if let Err(err) = meter_res {
            return Err(ForgeError::new(
                ERR_TELEMETRY_SHUTDOWN,
                format!("failed to shut down OpenTelemetry meter provider: {err}"),
            )
            .with_context(&self.inner.config.service_name));
        }

        Ok(())
    }
}

impl fmt::Debug for TelemetryProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TelemetryProvider")
            .field("config", &self.inner.config)
            .field("in_memory", &self.inner.in_memory.is_some())
            .field("http_request_count", &self.http_request_count())
            .field("is_shutdown", &self.is_shutdown())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use forge_config::ConfigBuilder;

    use super::*;

    #[test]
    fn telemetry_config_binds_from_forge_config() -> Result<()> {
        let cfg = ConfigBuilder::new()
            .add_json_str(
                r#"{
                    "telemetry": {
                        "service_name": "forge-orders",
                        "service_version": "1.2.3",
                        "environment": "staging",
                        "enable_tracing": true,
                        "enable_metrics": false
                    }
                }"#,
            )
            .build()?;

        let telemetry_cfg: TelemetryConfig = cfg.bind_section("telemetry")?;
        assert_eq!(telemetry_cfg.service_name, "forge-orders");
        assert_eq!(telemetry_cfg.service_version, "1.2.3");
        assert_eq!(telemetry_cfg.environment, "staging");
        assert!(telemetry_cfg.enable_tracing);
        assert!(!telemetry_cfg.enable_metrics);
        Ok(())
    }

    #[test]
    fn blank_service_name_returns_structured_config_error() {
        let cfg = TelemetryConfig::new("   ");
        let err = TelemetryProvider::in_memory(cfg).err();
        assert!(err.is_some());
        if let Some(err) = err {
            assert_eq!(err.domain(), ErrorDomain::Foundation);
            assert_eq!(err.code(), ERR_TELEMETRY_CONFIG);
        }
    }

    #[test]
    fn in_memory_provider_captures_spans_metrics_and_shuts_down_idempotently() -> Result<()> {
        let provider = TelemetryProvider::in_memory(
            TelemetryConfig::new("forge-api")
                .with_service_version("2.0.0")
                .with_environment("ci"),
        )?;

        {
            let mut span = provider.start_span(
                "GET /api/items/:id",
                [
                    KeyValue::new("http.request.method", "GET"),
                    KeyValue::new("http.route", "/api/items/:id"),
                ],
            );
            assert!(span.is_active());
            span.set_attribute(KeyValue::new("http.response.status_code", 200_i64));
            span.add_event("handler.complete", vec![KeyValue::new("item.id", "42")]);
            span.set_status_ok();
        }

        {
            let mut err_span = provider.start_span("GET /boom", []);
            err_span.set_status_error("internal error");
            err_span.end();
        }

        provider.record_http_request("GET", "/api/items/:id", 200, 4.5);
        provider.record_http_request("GET", "/boom", 500, 1.2);

        assert_eq!(provider.http_request_count(), 2);

        let spans = provider.exported_spans()?;
        assert_eq!(spans.len(), 2);
        assert_eq!(spans[0].name, "GET /api/items/:id");
        assert_eq!(
            spans[0]
                .attributes
                .get("http.request.method")
                .map(String::as_str),
            Some("GET")
        );
        assert_eq!(
            spans[0]
                .attributes
                .get("http.response.status_code")
                .map(String::as_str),
            Some("200")
        );
        assert_eq!(spans[0].events, vec!["handler.complete".to_owned()]);
        assert_eq!(spans[0].status_error, None);

        assert_eq!(spans[1].name, "GET /boom");
        assert_eq!(spans[1].status_error.as_deref(), Some("internal error"));

        let metrics = provider.exported_metrics()?;
        assert!(!metrics.is_empty());

        provider.shutdown()?;
        assert!(provider.is_shutdown());
        // Shutdown is idempotent and preserves previously captured spans.
        provider.shutdown()?;
        assert_eq!(provider.exported_spans()?.len(), 2);

        // Post-shutdown recording is safely ignored.
        let noop_span = provider.start_span("after-shutdown", []);
        assert!(!noop_span.is_active());
        provider.record_http_request("GET", "/ignored", 200, 0.5);
        assert_eq!(provider.http_request_count(), 2);
        Ok(())
    }

    #[test]
    fn disabled_tracing_and_metrics_act_as_noops() -> Result<()> {
        let provider = TelemetryProvider::in_memory(
            TelemetryConfig::new("disabled-demo")
                .with_tracing(false)
                .with_metrics(false),
        )?;

        let span = provider.start_span("ignored-span", []);
        assert!(!span.is_active());
        drop(span);

        provider.record_http_request("POST", "/noop", 201, 2.0);

        assert_eq!(provider.http_request_count(), 0);
        assert_eq!(provider.exported_spans()?.len(), 0);

        provider.shutdown()?;
        Ok(())
    }

    #[test]
    fn w3c_traceparent_parses_formats_and_creates_child_spans() -> Result<()> {
        let raw = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
        let parent = W3cTraceParent::parse(raw)?;
        assert_eq!(parent.version(), 0x00);
        assert_eq!(parent.trace_id(), "4bf92f3577b34da6a3ce929d0e0e4736");
        assert_eq!(parent.parent_id(), "00f067aa0ba902b7");
        assert_eq!(parent.trace_flags(), 0x01);
        assert!(parent.is_sampled());
        assert_eq!(parent.to_header_value(), raw);
        assert_eq!(parent.to_string(), raw);

        // Child span preserves trace_id and sampled flag while replacing parent_id.
        let child = parent.new_child_span("b7ad6b7169203331")?;
        assert_eq!(child.trace_id(), parent.trace_id());
        assert_eq!(child.parent_id(), "b7ad6b7169203331");
        assert!(child.is_sampled());
        assert_eq!(
            child.to_header_value(),
            "00-4bf92f3577b34da6a3ce929d0e0e4736-b7ad6b7169203331-01"
        );

        // Unsampled flag is also preserved on child spans.
        let unsampled = W3cTraceParent::new(
            "4bf92f3577b34da6a3ce929d0e0e4736",
            "00f067aa0ba902b7",
            false,
        )?;
        assert!(!unsampled.is_sampled());
        let unsampled_child = unsampled.new_child_span("1111222233334444")?;
        assert!(!unsampled_child.is_sampled());
        assert_eq!(unsampled_child.trace_flags(), 0x00);
        Ok(())
    }

    #[test]
    fn w3c_traceparent_strictly_rejects_invalid_inputs() {
        let invalid_cases = [
            // Invalid version ff
            "ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
            // Version 00 with extra trailing field
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-extra",
            // Too short
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7",
            // Uppercase hex in trace_id
            "00-4BF92F3577B34DA6A3CE929D0E0E4736-00f067aa0ba902b7-01",
            // Uppercase hex in parent_id
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00F067AA0BA902B7-01",
            // Uppercase hex in flags
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-0A",
            // Non-hex characters
            "00-4bf92f3577b34da6a3ce929d0e0e473g-00f067aa0ba902b7-01",
            // All-zero trace_id
            "00-00000000000000000000000000000000-00f067aa0ba902b7-01",
            // All-zero parent_id
            "00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01",
            // Wrong delimiter
            "00_4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
            // Future version without '-' after byte 55
            "01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01extra",
        ];

        for case in invalid_cases {
            let err = W3cTraceParent::parse(case).err();
            assert!(err.is_some(), "expected rejection for traceparent '{case}'");
            if let Some(err) = err {
                assert_eq!(err.domain(), ErrorDomain::Foundation);
                assert_eq!(err.code(), ERR_INVALID_TRACE_CONTEXT);
            }
        }

        // All-zero child span id is rejected.
        let valid =
            W3cTraceParent::parse("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01");
        assert!(valid.is_ok());
        if let Ok(parent) = valid {
            assert_eq!(
                parent
                    .new_child_span("0000000000000000")
                    .err()
                    .map(|e| e.code()),
                Some(ERR_INVALID_TRACE_CONTEXT)
            );
        }
    }

    #[test]
    fn w3c_tracestate_parses_validates_keys_and_enforces_32_entry_limit() -> Result<()> {
        let mut state =
            W3cTraceState::parse("rojo=00f067aa0ba902b7, , congo=t61rcWkgMzE , tenant1@forge=v1")?;
        assert_eq!(state.len(), 3);
        assert_eq!(state.get("rojo"), Some("00f067aa0ba902b7"));
        assert_eq!(state.get("congo"), Some("t61rcWkgMzE"));
        assert_eq!(state.get("tenant1@forge"), Some("v1"));
        assert_eq!(
            state.to_header_value(),
            "rojo=00f067aa0ba902b7,congo=t61rcWkgMzE,tenant1@forge=v1"
        );

        // Updating an existing key moves it to the front per W3C Trace Context §3.3.1.2.
        state.set("congo", "updated")?;
        assert_eq!(
            state.to_header_value(),
            "congo=updated,rojo=00f067aa0ba902b7,tenant1@forge=v1"
        );
        assert_eq!(state.remove("rojo").as_deref(), Some("00f067aa0ba902b7"));
        assert_eq!(state.len(), 2);

        // Invalid keys and values are strictly rejected.
        for bad in [
            "Uppercase=1",
            "1simple=1",
            "bad key=1",
            "a@b@c=1",
            "@sys=1",
            "tenant@1sys=1",
            "vendor=",
            "vendor=bad\tval",
            "vendor=bad\x01val",
            "vendor=a=b",
            "dup=1,dup=2",
            "noequals",
        ] {
            let err = W3cTraceState::parse(bad).err();
            assert!(err.is_some(), "expected rejection for tracestate '{bad}'");
            if let Some(err) = err {
                assert_eq!(err.code(), ERR_INVALID_TRACE_CONTEXT);
            }
        }

        // Programmatic `set` rejects trailing space in values as well.
        assert_eq!(
            state.set("vendor", "trailing ").err().map(|e| e.code()),
            Some(ERR_INVALID_TRACE_CONTEXT)
        );

        // Enforce 32-entry limit on both `parse` and `set`.
        let mut full = W3cTraceState::new();
        for i in 0..W3cTraceState::MAX_ENTRIES {
            full.set(format!("v{i}"), format!("val{i}"))?;
        }
        assert_eq!(full.len(), 32);
        assert_eq!(
            full.set("v32", "overflow").err().map(|e| e.code()),
            Some(ERR_INVALID_TRACE_CONTEXT)
        );

        let too_many: String = (0..33)
            .map(|i| format!("k{i}=v{i}"))
            .collect::<Vec<_>>()
            .join(",");
        assert_eq!(
            W3cTraceState::parse(&too_many).err().map(|e| e.code()),
            Some(ERR_INVALID_TRACE_CONTEXT)
        );
        Ok(())
    }
}
