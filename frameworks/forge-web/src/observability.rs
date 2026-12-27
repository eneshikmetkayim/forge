//! W3C Trace Context auto-instrumentation middleware and Prometheus `/metrics`
//! exposition support for `forge-web`.
//!
//! Provides:
//!
//! - [`ObservabilityConfig`]: declarative settings for the Prometheus metrics
//!   endpoint path, histogram latency buckets, default sampling flag, and span
//!   ring-buffer capacity.
//! - [`ObservabilityState`]: shared thread-safe container wrapping
//!   `Arc<PrometheusRegistry>` and `Arc<InMemorySpanExporter>` with pre-registered
//!   `forge_http_requests_total` counter and `forge_http_request_duration_ms`
//!   histogram handles.
//! - [`ObservabilityMiddleware`] / [`ObservabilityService`]: composable Tower
//!   middleware that parses incoming W3C `traceparent` headers (or generates a
//!   fresh non-zero root [`W3cTraceParent`]), derives a deterministic child span,
//!   propagates `traceparent` onto the outgoing [`HttpResponse`], updates
//!   Prometheus counters/histograms, and records completed [`SpanRecord`]s into
//!   [`InMemorySpanExporter`].
//! - [`prometheus_metrics_response`]: formats a `200 OK` HTTP response with
//!   `Content-Type: text/plain; version=0.0.4; charset=utf-8` carrying
//!   [`PrometheusRegistry::export_prometheus_text`].

use core::fmt;
use core::task::{Context, Poll};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use forge_foundation::{ForgeError, Result};
use forge_http::{
    BoxHttpFuture, HeaderName, HeaderValue, HttpRequest, HttpResponse, StatusCode, header,
    status_for_error,
};
use forge_telemetry::{
    DEFAULT_MAX_SPANS, InMemorySpanExporter, PrometheusCounter, PrometheusHistogram,
    PrometheusRegistry, SpanRecord, SpanStatus, W3cTraceParent,
};
use tower::{Layer, Service};

/// Canonical lowercase W3C Trace Context Level 1 `traceparent` header name.
pub const TRACEPARENT_HEADER: &str = "traceparent";

/// Default path at which the Prometheus exposition endpoint is mounted.
pub const DEFAULT_METRICS_PATH: &str = "/metrics";

/// Prometheus text exposition format `0.0.4` `Content-Type` header value.
pub const CONTENT_TYPE_PROMETHEUS_TEXT: &str = "text/plain; version=0.0.4; charset=utf-8";

/// Prometheus counter metric name tracking total handled HTTP requests.
pub const METRIC_HTTP_REQUESTS_TOTAL: &str = "forge_http_requests_total";

/// Prometheus histogram metric name tracking HTTP request duration in milliseconds.
pub const METRIC_HTTP_REQUEST_DURATION_MS: &str = "forge_http_request_duration_ms";

/// Default HTTP request latency histogram bucket upper boundaries in milliseconds.
pub const DEFAULT_HTTP_DURATION_MS_BUCKETS: &[f64] = &[
    0.5, 1.0, 2.5, 5.0, 10.0, 25.0, 50.0, 100.0, 250.0, 500.0, 1000.0, 2500.0, 5000.0, 10000.0,
];

/// Configuration for [`ObservabilityState`] and [`ObservabilityMiddleware`].
#[derive(Debug, Clone, PartialEq)]
pub struct ObservabilityConfig {
    /// Route path used when mounting the Prometheus exposition endpoint
    /// (default `"/metrics"`).
    pub metrics_path: String,
    /// Whether requests targeting `metrics_path` itself should be recorded in
    /// `forge_http_requests_total`, `forge_http_request_duration_ms`, and
    /// [`InMemorySpanExporter`] (default `false` so scrape traffic does not
    /// skew application metrics or traces).
    pub record_metrics_endpoint: bool,
    /// Finite upper bucket boundaries (in milliseconds) for the
    /// `forge_http_request_duration_ms` Prometheus histogram.
    pub duration_ms_buckets: Vec<f64>,
    /// W3C `sampled` flag (`01` when `true`, `00` when `false`) applied to
    /// freshly generated root trace contexts when no valid `traceparent` header
    /// was supplied by the caller (default `true`).
    pub default_sampled: bool,
    /// Maximum number of finished spans retained when creating a default
    /// [`InMemorySpanExporter`] (default [`DEFAULT_MAX_SPANS`]).
    pub max_spans: usize,
}

impl Default for ObservabilityConfig {
    fn default() -> Self {
        Self {
            metrics_path: DEFAULT_METRICS_PATH.to_owned(),
            record_metrics_endpoint: false,
            duration_ms_buckets: DEFAULT_HTTP_DURATION_MS_BUCKETS.to_vec(),
            default_sampled: true,
            max_spans: DEFAULT_MAX_SPANS,
        }
    }
}

impl ObservabilityConfig {
    /// Creates an [`ObservabilityConfig`] with default settings.
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the mounted Prometheus metrics endpoint path.
    #[must_use]
    pub fn with_metrics_path(mut self, path: impl Into<String>) -> Self {
        self.metrics_path = path.into();
        self
    }

    /// Configures whether scrapes to `metrics_path` are recorded in metrics and
    /// exported spans.
    #[must_use]
    pub const fn with_record_metrics_endpoint(mut self, record: bool) -> Self {
        self.record_metrics_endpoint = record;
        self
    }

    /// Overrides the millisecond histogram bucket boundaries for
    /// `forge_http_request_duration_ms`.
    #[must_use]
    pub fn with_duration_ms_buckets(mut self, buckets: impl Into<Vec<f64>>) -> Self {
        self.duration_ms_buckets = buckets.into();
        self
    }

    /// Sets the W3C `sampled` flag used for freshly generated root traces.
    #[must_use]
    pub const fn with_default_sampled(mut self, sampled: bool) -> Self {
        self.default_sampled = sampled;
        self
    }

    /// Sets the bounded ring-buffer capacity for a default
    /// [`InMemorySpanExporter`].
    #[must_use]
    pub const fn with_max_spans(mut self, max_spans: usize) -> Self {
        self.max_spans = max_spans;
        self
    }
}

/// Shared observability state combining a [`PrometheusRegistry`],
/// [`InMemorySpanExporter`], pre-registered HTTP metrics handles, and
/// deterministic non-zero W3C trace/span ID generators.
#[derive(Clone)]
pub struct ObservabilityState {
    registry: Arc<PrometheusRegistry>,
    span_exporter: Arc<InMemorySpanExporter>,
    config: ObservabilityConfig,
    requests_total: PrometheusCounter,
    request_duration_ms: PrometheusHistogram,
    trace_seq: Arc<AtomicU64>,
    span_seq: Arc<AtomicU64>,
}

impl ObservabilityState {
    /// Creates an [`ObservabilityState`] with default [`ObservabilityConfig`],
    /// a fresh [`PrometheusRegistry`], and a fresh [`InMemorySpanExporter`].
    ///
    /// # Errors
    ///
    /// Propagates any Prometheus metric registration or span exporter
    /// initialization error.
    pub fn new() -> Result<Self> {
        Self::with_config(ObservabilityConfig::default())
    }

    /// Creates an [`ObservabilityState`] using `config`, a fresh
    /// [`PrometheusRegistry`], and a bounded [`InMemorySpanExporter`] sized to
    /// `config.max_spans`.
    ///
    /// # Errors
    ///
    /// Propagates any [`forge_telemetry::ERR_INVALID_SPAN_EXPORT`] or
    /// Prometheus registration error (for example if `max_spans == 0` or a
    /// histogram bucket boundary is non-finite).
    pub fn with_config(config: ObservabilityConfig) -> Result<Self> {
        let registry = Arc::new(PrometheusRegistry::new());
        let span_exporter = Arc::new(InMemorySpanExporter::new(config.max_spans)?);
        Self::from_parts(registry, span_exporter, config)
    }

    /// Constructs an [`ObservabilityState`] from caller-owned
    /// `Arc<PrometheusRegistry>` and `Arc<InMemorySpanExporter>` instances.
    ///
    /// If `forge_http_requests_total` or `forge_http_request_duration_ms` is
    /// already registered on `registry`, the existing metric handle is reused;
    /// otherwise each metric family is registered automatically.
    ///
    /// # Errors
    ///
    /// Propagates any Prometheus metric registration error (for example a type
    /// conflict with an existing metric name or non-finite histogram buckets).
    pub fn from_parts(
        registry: Arc<PrometheusRegistry>,
        span_exporter: Arc<InMemorySpanExporter>,
        config: ObservabilityConfig,
    ) -> Result<Self> {
        let requests_total = match registry.counter(METRIC_HTTP_REQUESTS_TOTAL) {
            Some(existing) => existing,
            None => registry.register_counter(
                METRIC_HTTP_REQUESTS_TOTAL,
                "Total number of HTTP requests handled by forge-web",
            )?,
        };

        let request_duration_ms = match registry.histogram(METRIC_HTTP_REQUEST_DURATION_MS) {
            Some(existing) => existing,
            None => registry.register_histogram(
                METRIC_HTTP_REQUEST_DURATION_MS,
                "HTTP request handling duration in milliseconds",
                &config.duration_ms_buckets,
            )?,
        };

        Ok(Self {
            registry,
            span_exporter,
            config,
            requests_total,
            request_duration_ms,
            trace_seq: Arc::new(AtomicU64::new(0)),
            span_seq: Arc::new(AtomicU64::new(0)),
        })
    }

    /// Returns the underlying shared [`PrometheusRegistry`].
    pub const fn registry(&self) -> &Arc<PrometheusRegistry> {
        &self.registry
    }

    /// Returns the underlying shared [`InMemorySpanExporter`].
    pub const fn span_exporter(&self) -> &Arc<InMemorySpanExporter> {
        &self.span_exporter
    }

    /// Returns the active [`ObservabilityConfig`].
    pub const fn config(&self) -> &ObservabilityConfig {
        &self.config
    }

    /// Returns the `forge_http_requests_total` [`PrometheusCounter`] handle.
    pub const fn requests_total(&self) -> &PrometheusCounter {
        &self.requests_total
    }

    /// Returns the `forge_http_request_duration_ms` [`PrometheusHistogram`] handle.
    pub const fn request_duration_ms(&self) -> &PrometheusHistogram {
        &self.request_duration_ms
    }

    /// Renders all metrics from [`Self::registry`] in Prometheus 0.0.4 text format.
    pub fn export_prometheus_text(&self) -> String {
        self.registry.export_prometheus_text()
    }

    /// Exports all buffered spans from [`Self::span_exporter`] as deterministic JSON.
    pub fn export_spans_json(&self) -> String {
        self.span_exporter.export_json()
    }

    /// Builds a `200 OK` Prometheus `/metrics` [`HttpResponse`] with
    /// `Content-Type: text/plain; version=0.0.4; charset=utf-8`.
    pub fn metrics_response(&self) -> HttpResponse {
        prometheus_metrics_response(&self.registry)
    }

    /// Returns a cloned [`ObservabilityState`] with an updated `metrics_path`
    /// while sharing the same underlying registry, span exporter, and ID
    /// sequence counters.
    #[must_use]
    pub fn with_metrics_path(&self, path: impl Into<String>) -> Self {
        let mut cloned = self.clone();
        cloned.config.metrics_path = path.into();
        cloned
    }

    fn next_span_id(&self, avoid: Option<&str>) -> String {
        loop {
            let seq = self
                .span_seq
                .fetch_add(1, Ordering::Relaxed)
                .wrapping_add(1);
            let mut mixed = splitmix64(seq ^ 0x9E37_79B9_7F4A_7C15);
            if mixed == 0 {
                mixed = 1;
            }
            let candidate = format!("{mixed:016x}");
            if avoid != Some(candidate.as_str()) {
                return candidate;
            }
        }
    }

    fn next_trace_id(&self) -> String {
        let seq = self
            .trace_seq
            .fetch_add(1, Ordering::Relaxed)
            .wrapping_add(1);
        let hi = splitmix64(seq ^ 0xA076_1D64_78BD_642F);
        let mut lo = splitmix64(seq.wrapping_mul(0xE703_7ED1_A0B4_28DB) ^ 0xD1B5_4A32_D192_ED03);
        if hi == 0 && lo == 0 {
            lo = 1;
        }
        format!("{hi:016x}{lo:016x}")
    }

    fn derive_request_trace(
        &self,
        incoming_header: Option<&str>,
    ) -> Result<(W3cTraceParent, Option<String>)> {
        if let Some(raw) = incoming_header
            && let Ok(parent) = W3cTraceParent::parse(raw.trim())
        {
            let parent_id = parent.parent_id().to_owned();
            let child_span_id = self.next_span_id(Some(&parent_id));
            if let Ok(child) = parent.new_child_span(child_span_id) {
                return Ok((child, Some(parent_id)));
            }
        }

        let trace_id = self.next_trace_id();
        let span_id = self.next_span_id(None);
        let root = W3cTraceParent::new(trace_id, span_id, self.config.default_sampled)?;
        Ok((root, None))
    }

    fn should_record_path(&self, path: &str) -> bool {
        self.config.record_metrics_endpoint || path != self.config.metrics_path
    }

    fn record_request_observability(&self, rec: RecordedRequest<'_>) {
        let elapsed_nanos = u64::try_from(rec.elapsed.as_nanos()).unwrap_or(u64::MAX);
        let elapsed_millis = rec.elapsed.as_secs_f64() * 1000.0;
        let status_str = rec.status_code.to_string();

        let _ = self
            .requests_total
            .inc_labeled(&[("method", rec.method), ("status", &status_str)]);
        let _ = self
            .request_duration_ms
            .observe_labeled(&[("method", rec.method)], elapsed_millis);

        if let Ok((active_trace, parent_span_id)) = rec.trace_ctx
            && let Ok(mut span) = SpanRecord::from_trace_parent(
                active_trace,
                parent_span_id.as_deref(),
                format!("{} {}", rec.method, rec.route),
                rec.start_unix_ns,
                elapsed_nanos,
            )
        {
            span = span
                .with_status(rec.span_status)
                .with_attribute("http.request.method", rec.method)
                .with_attribute("url.path", rec.path)
                .with_attribute("http.route", rec.route)
                .with_attribute("http.response.status_code", status_str);
            if !rec.request_id.is_empty() {
                span = span.with_attribute("http.request.id", rec.request_id);
            }
            self.span_exporter.record(span);
        }
    }
}

struct RecordedRequest<'a> {
    trace_ctx: &'a Result<(W3cTraceParent, Option<String>)>,
    method: &'a str,
    path: &'a str,
    route: &'a str,
    request_id: &'a str,
    status_code: u16,
    span_status: SpanStatus,
    start_unix_ns: u64,
    elapsed: core::time::Duration,
}

impl fmt::Debug for ObservabilityState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ObservabilityState")
            .field("config", &self.config)
            .field("registry", &self.registry)
            .field("span_exporter", &self.span_exporter)
            .finish_non_exhaustive()
    }
}

/// Builds a `200 OK` HTTP response containing `registry.export_prometheus_text()`
/// with `Content-Type: text/plain; version=0.0.4; charset=utf-8`.
pub fn prometheus_metrics_response(registry: &PrometheusRegistry) -> HttpResponse {
    let mut resp = HttpResponse::new(StatusCode::OK).with_body(registry.export_prometheus_text());
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(CONTENT_TYPE_PROMETHEUS_TEXT),
    );
    resp
}

/// Composable Tower [`Layer`] providing W3C Trace Context (`traceparent`)
/// propagation, Prometheus HTTP counter/histogram metrics, and W3C-linked
/// [`SpanRecord`] capture in [`InMemorySpanExporter`].
#[derive(Debug, Clone)]
pub struct ObservabilityMiddleware {
    state: ObservabilityState,
}

impl ObservabilityMiddleware {
    /// Creates an [`ObservabilityMiddleware`] backed by `state`.
    pub const fn new(state: ObservabilityState) -> Self {
        Self { state }
    }

    /// Returns a reference to the underlying [`ObservabilityState`].
    pub const fn state(&self) -> &ObservabilityState {
        &self.state
    }
}

impl<S> Layer<S> for ObservabilityMiddleware {
    type Service = ObservabilityService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        ObservabilityService {
            inner,
            state: self.state.clone(),
        }
    }
}

/// Tower [`Service`] produced by [`ObservabilityMiddleware`].
#[derive(Debug, Clone)]
pub struct ObservabilityService<S> {
    inner: S,
    state: ObservabilityState,
}

impl<S> Service<HttpRequest> for ObservabilityService<S>
where
    S: Service<HttpRequest, Response = HttpResponse, Error = ForgeError> + Clone + Send + 'static,
    S::Future: Send + 'static,
{
    type Response = HttpResponse;
    type Error = ForgeError;
    type Future = BoxHttpFuture;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<()>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, mut req: HttpRequest) -> Self::Future {
        let method = req.method().as_str().to_owned();
        let path = req.path().to_owned();
        let route = req
            .route_pattern()
            .map_or_else(|| path.clone(), ToOwned::to_owned);
        let request_id = req.request_id().unwrap_or("").to_owned();
        let state = self.state.clone();

        let trace_ctx = state.derive_request_trace(req.header(TRACEPARENT_HEADER));
        let traceparent_value = trace_ctx
            .as_ref()
            .ok()
            .map(|(active, _)| active.to_header_value());

        let header_name = HeaderName::from_static(TRACEPARENT_HEADER);
        if let Some(tp_val) = &traceparent_value
            && let Ok(header_val) = HeaderValue::from_str(tp_val)
        {
            req.headers_mut().insert(header_name.clone(), header_val);
        }

        let should_record = state.should_record_path(&path);
        let start_unix_ns = current_unix_nanos();
        let started = Instant::now();

        let clone = self.inner.clone();
        let mut inner = std::mem::replace(&mut self.inner, clone);

        Box::pin(async move {
            let outcome = inner.call(req).await;
            let elapsed = started.elapsed();

            match outcome {
                Ok(mut resp) => {
                    if let Some(tp_val) = &traceparent_value
                        && let Ok(header_val) = HeaderValue::from_str(tp_val)
                    {
                        resp.headers_mut().insert(header_name, header_val);
                    }

                    if should_record {
                        let status_code = resp.status().as_u16();
                        let span_status = if status_code >= 500 {
                            SpanStatus::Error(format!("HTTP {status_code}"))
                        } else {
                            SpanStatus::Ok
                        };
                        state.record_request_observability(RecordedRequest {
                            trace_ctx: &trace_ctx,
                            method: &method,
                            path: &path,
                            route: &route,
                            request_id: &request_id,
                            status_code,
                            span_status,
                            start_unix_ns,
                            elapsed,
                        });
                    }

                    Ok(resp)
                }
                Err(err) => {
                    if should_record {
                        let status_code = status_for_error(&err).as_u16();
                        state.record_request_observability(RecordedRequest {
                            trace_ctx: &trace_ctx,
                            method: &method,
                            path: &path,
                            route: &route,
                            request_id: &request_id,
                            status_code,
                            span_status: SpanStatus::Error(err.message().to_owned()),
                            start_unix_ns,
                            elapsed,
                        });
                    }
                    Err(err)
                }
            }
        })
    }
}

const fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ (x >> 31)
}

fn current_unix_nanos() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| u64::try_from(d.as_nanos()).ok())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use serde_json::Value;
    use tower::{ServiceBuilder, ServiceExt, service_fn};

    use super::*;

    #[tokio::test]
    async fn middleware_propagates_w3c_child_span_records_metrics_and_exports_spans() -> Result<()>
    {
        let state = ObservabilityState::new()?;
        let base_svc = service_fn(|req: HttpRequest| async move {
            match req.path() {
                "/api/ping" => {
                    let inbound_tp = req.header(TRACEPARENT_HEADER).unwrap_or("").to_owned();
                    Ok::<HttpResponse, ForgeError>(HttpResponse::text(StatusCode::OK, inbound_tp))
                }
                "/api/fail" => Ok(HttpResponse::text(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal boom",
                )),
                _ => Ok(HttpResponse::text(StatusCode::NOT_FOUND, "not found")),
            }
        });

        let mut stack = ServiceBuilder::new()
            .layer(ObservabilityMiddleware::new(state.clone()))
            .service(base_svc);

        // 1. Valid incoming traceparent -> same trace_id, new child span_id, sampled flag preserved.
        let incoming_tp = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
        let req1 =
            HttpRequest::get("/api/ping")?.try_with_header(TRACEPARENT_HEADER, incoming_tp)?;
        let resp1 = stack.ready().await?.call(req1).await?;
        assert_eq!(resp1.status(), StatusCode::OK);
        let ping_tp_raw = resp1
            .header(TRACEPARENT_HEADER)
            .ok_or_else(|| ForgeError::foundation(790, "missing response traceparent"))?;
        let ping_trace = W3cTraceParent::parse(ping_tp_raw)?;
        assert_eq!(ping_trace.trace_id(), "4bf92f3577b34da6a3ce929d0e0e4736");
        assert_ne!(ping_trace.parent_id(), "00f067aa0ba902b7");
        assert!(ping_trace.is_sampled());
        // Downstream handler also received the active child traceparent.
        assert_eq!(resp1.body_text()?, ping_tp_raw);

        // 2. Missing traceparent -> generates fresh valid non-zero traceparent.
        let req2 = HttpRequest::get("/api/missing")?;
        let resp2 = stack.ready().await?.call(req2).await?;
        assert_eq!(resp2.status(), StatusCode::NOT_FOUND);
        let missing_trace = W3cTraceParent::parse(
            resp2
                .header(TRACEPARENT_HEADER)
                .ok_or_else(|| ForgeError::foundation(791, "missing generated traceparent"))?,
        )?;
        assert_ne!(missing_trace.trace_id(), "4bf92f3577b34da6a3ce929d0e0e4736");

        // 3. Invalid incoming traceparent + 500 error -> fresh root traceparent & ERROR span status.
        let req3 = HttpRequest::get("/api/fail")?.try_with_header(
            TRACEPARENT_HEADER,
            "ff-00000000000000000000000000000000-bad-00",
        )?;
        let resp3 = stack.ready().await?.call(req3).await?;
        assert_eq!(resp3.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let error_trace = W3cTraceParent::parse(
            resp3
                .header(TRACEPARENT_HEADER)
                .ok_or_else(|| ForgeError::foundation(792, "missing fallback traceparent"))?,
        )?;
        assert_ne!(error_trace.trace_id(), missing_trace.trace_id());

        // Verify Prometheus metrics exposition.
        let prom_text = state.export_prometheus_text();
        assert!(prom_text.contains(r#"forge_http_requests_total{method="GET",status="200"} 1"#));
        assert!(prom_text.contains(r#"forge_http_requests_total{method="GET",status="404"} 1"#));
        assert!(prom_text.contains(r#"forge_http_requests_total{method="GET",status="500"} 1"#));
        assert!(prom_text.contains(r#"forge_http_request_duration_ms_count{method="GET"} 3"#));
        assert!(
            prom_text
                .contains(r#"forge_http_request_duration_ms_bucket{method="GET",le="+Inf"} 3"#)
        );

        // Verify Prometheus HTTP response helper.
        let metrics_resp = state.metrics_response();
        assert_eq!(metrics_resp.status(), StatusCode::OK);
        assert_eq!(
            metrics_resp.header("content-type"),
            Some(CONTENT_TYPE_PROMETHEUS_TEXT)
        );
        assert_eq!(metrics_resp.body_text()?, prom_text);

        // Verify exported span JSON.
        let spans_json = state.export_spans_json();
        let parsed: Value = serde_json::from_str(&spans_json)
            .map_err(|err| ForgeError::foundation(793, err.to_string()))?;
        assert_eq!(parsed["span_count"], 3);
        assert_eq!(
            parsed["spans"][0]["trace_id"],
            "4bf92f3577b34da6a3ce929d0e0e4736"
        );
        assert_eq!(parsed["spans"][0]["span_id"], ping_trace.parent_id());
        assert_eq!(parsed["spans"][0]["parent_span_id"], "00f067aa0ba902b7");
        assert_eq!(parsed["spans"][0]["status"]["code"], "OK");
        assert_eq!(parsed["spans"][1]["parent_span_id"], Value::Null);
        assert_eq!(parsed["spans"][1]["status"]["code"], "OK");
        assert_eq!(parsed["spans"][2]["status"]["code"], "ERROR");
        assert_eq!(parsed["spans"][2]["status"]["message"], "HTTP 500");

        Ok(())
    }

    #[tokio::test]
    async fn from_parts_reuses_metrics_and_custom_metrics_path_works() -> Result<()> {
        use std::net::SocketAddr;

        use forge_http::client::send_http1_request;

        use crate::WebAppBuilder;

        let registry = Arc::new(PrometheusRegistry::new());
        let custom_counter = registry.register_counter("custom_jobs_total", "Custom jobs")?;
        custom_counter.inc_by_u64(7)?;

        let exporter = Arc::new(InMemorySpanExporter::new(16)?);
        let config = ObservabilityConfig::new().with_metrics_path("/internal/metrics");
        let state_a = ObservabilityState::from_parts(
            Arc::clone(&registry),
            Arc::clone(&exporter),
            config.clone(),
        )?;
        // Re-constructing from the same registry reuses already-registered HTTP metric families.
        let state_b = ObservabilityState::from_parts(registry, exporter, config)?;
        assert_eq!(
            state_a.requests_total().name(),
            state_b.requests_total().name()
        );

        let app = WebAppBuilder::new()
            .with_in_memory_telemetry()
            .with_observability(state_b.clone())
            .get("/hello", |_ctx| async {
                Ok(HttpResponse::text(StatusCode::OK, "hi"))
            })
            .build()?;

        let running = app.bind(SocketAddr::from(([127, 0, 0, 1], 0))).await?;
        let addr = running.addr();

        let hello_resp = send_http1_request(addr, HttpRequest::get("/hello")?).await?;
        assert_eq!(hello_resp.status(), StatusCode::OK);
        assert!(hello_resp.header(TRACEPARENT_HEADER).is_some());

        let metrics_resp = send_http1_request(addr, HttpRequest::get("/internal/metrics")?).await?;
        assert_eq!(metrics_resp.status(), StatusCode::OK);
        assert_eq!(
            metrics_resp.header("content-type"),
            Some(CONTENT_TYPE_PROMETHEUS_TEXT)
        );
        let body = metrics_resp.body_text()?;
        assert!(body.contains("custom_jobs_total 7\n"));
        assert!(body.contains("forge_http_requests_total{method=\"GET\",status=\"200\"} 1\n"));
        // Metrics endpoint scrape is excluded by default so only `/hello` is recorded.
        assert_eq!(state_b.span_exporter().len(), 1);

        let telemetry = running.telemetry().clone();
        running.shutdown().await?;
        telemetry.shutdown()?;
        Ok(())
    }
}
