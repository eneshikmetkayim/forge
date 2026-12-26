//! Composable Tower 0.5 middleware layers for request ID propagation and
//! OpenTelemetry/tracing observability.

use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use forge_foundation::{ForgeError, Result};
use forge_telemetry::{KeyValue, TelemetryProvider};
use http::{HeaderName, HeaderValue};
use tower::{Layer, Service};

use crate::types::{HttpRequest, HttpResponse, status_for_error};

/// Canonical lowercase HTTP header name used for correlation request IDs.
pub const REQUEST_ID_HEADER: &str = "x-request-id";

/// Heap-allocated future returned by `forge-http` Tower services.
pub type BoxHttpFuture = Pin<Box<dyn Future<Output = Result<HttpResponse>> + Send + 'static>>;

/// Tower [`Layer`] that propagates an incoming `x-request-id` header or
/// generates a unique monotonic request ID and mirrors it onto the outgoing
/// [`HttpResponse`].
#[derive(Debug, Clone)]
pub struct RequestIdLayer {
    prefix: Arc<str>,
    sequence: Arc<AtomicU64>,
}

impl Default for RequestIdLayer {
    fn default() -> Self {
        Self::new()
    }
}

impl RequestIdLayer {
    /// Creates a [`RequestIdLayer`] with the default `"forge-req"` prefix.
    pub fn new() -> Self {
        Self::with_prefix("forge-req")
    }

    /// Creates a [`RequestIdLayer`] with a custom generated ID prefix.
    pub fn with_prefix(prefix: impl Into<String>) -> Self {
        Self {
            prefix: Arc::from(prefix.into()),
            sequence: Arc::new(AtomicU64::new(0)),
        }
    }
}

impl<S> Layer<S> for RequestIdLayer {
    type Service = RequestIdService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        RequestIdService {
            inner,
            prefix: Arc::clone(&self.prefix),
            sequence: Arc::clone(&self.sequence),
        }
    }
}

/// Tower [`Service`] produced by [`RequestIdLayer`].
#[derive(Debug, Clone)]
pub struct RequestIdService<S> {
    inner: S,
    prefix: Arc<str>,
    sequence: Arc<AtomicU64>,
}

impl<S> RequestIdService<S> {
    fn next_request_id(&self) -> String {
        let seq = self.sequence.fetch_add(1, Ordering::Relaxed) + 1;
        format!("{}-{seq:08x}", self.prefix)
    }
}

impl<S> Service<HttpRequest> for RequestIdService<S>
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
        let request_id = req
            .request_id()
            .filter(|id| !id.trim().is_empty())
            .map_or_else(|| self.next_request_id(), ToOwned::to_owned);

        let header_name = HeaderName::from_static(REQUEST_ID_HEADER);
        if let Ok(header_val) = HeaderValue::from_str(&request_id) {
            req.headers_mut().insert(header_name.clone(), header_val);
        }

        let clone = self.inner.clone();
        let mut inner = std::mem::replace(&mut self.inner, clone);

        Box::pin(async move {
            let mut resp = inner.call(req).await?;
            if let Ok(header_val) = HeaderValue::from_str(&request_id) {
                resp.headers_mut().insert(header_name, header_val);
            }
            Ok(resp)
        })
    }
}

/// Tower [`Layer`] that instruments every HTTP request with an OpenTelemetry
/// span, HTTP request count and duration metrics via [`TelemetryProvider`], and
/// structured [`tracing`] log events compatible with `forge-logging`.
#[derive(Debug, Clone)]
pub struct TelemetryLayer {
    telemetry: TelemetryProvider,
}

impl TelemetryLayer {
    /// Creates a new [`TelemetryLayer`] backed by `telemetry`.
    pub const fn new(telemetry: TelemetryProvider) -> Self {
        Self { telemetry }
    }
}

impl<S> Layer<S> for TelemetryLayer {
    type Service = TelemetryService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        TelemetryService {
            inner,
            telemetry: self.telemetry.clone(),
        }
    }
}

/// Tower [`Service`] produced by [`TelemetryLayer`].
#[derive(Debug, Clone)]
pub struct TelemetryService<S> {
    inner: S,
    telemetry: TelemetryProvider,
}

impl<S> Service<HttpRequest> for TelemetryService<S>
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

    fn call(&mut self, req: HttpRequest) -> Self::Future {
        let method = req.method().as_str().to_owned();
        let path = req.path().to_owned();
        let route = req
            .route_pattern()
            .map_or_else(|| path.clone(), ToOwned::to_owned);
        let request_id = req.request_id().unwrap_or("").to_owned();
        let telemetry = self.telemetry.clone();

        let clone = self.inner.clone();
        let mut inner = std::mem::replace(&mut self.inner, clone);

        Box::pin(async move {
            let started = Instant::now();
            let span_name = format!("{method} {route}");
            let mut span = telemetry.start_span(
                span_name,
                [
                    KeyValue::new("http.request.method", method.clone()),
                    KeyValue::new("url.path", path.clone()),
                    KeyValue::new("http.route", route.clone()),
                    KeyValue::new("http.request.id", request_id.clone()),
                ],
            );

            let outcome = inner.call(req).await;
            let duration_ms = started.elapsed().as_secs_f64() * 1000.0;

            match &outcome {
                Ok(resp) => {
                    let status_code = resp.status().as_u16();
                    span.set_attribute(KeyValue::new(
                        "http.response.status_code",
                        i64::from(status_code),
                    ));
                    if status_code >= 500 {
                        span.set_status_error(format!("HTTP {status_code}"));
                    } else {
                        span.set_status_ok();
                    }

                    telemetry.record_http_request(&method, &route, status_code, duration_ms);

                    if status_code >= 500 {
                        tracing::error!(
                            method = %method,
                            path = %path,
                            status = status_code,
                            duration_ms,
                            request_id = %request_id,
                            "HTTP request completed with server error"
                        );
                    } else if status_code >= 400 {
                        tracing::warn!(
                            method = %method,
                            path = %path,
                            status = status_code,
                            duration_ms,
                            request_id = %request_id,
                            "HTTP request completed with client error"
                        );
                    } else {
                        tracing::info!(
                            method = %method,
                            path = %path,
                            status = status_code,
                            duration_ms,
                            request_id = %request_id,
                            "HTTP request completed"
                        );
                    }
                }
                Err(err) => {
                    let status_code = status_for_error(err).as_u16();
                    span.set_attribute(KeyValue::new(
                        "http.response.status_code",
                        i64::from(status_code),
                    ));
                    span.set_status_error(err.message().to_owned());
                    telemetry.record_http_request(&method, &route, status_code, duration_ms);

                    tracing::error!(
                        method = %method,
                        path = %path,
                        status = status_code,
                        duration_ms,
                        request_id = %request_id,
                        error = %err,
                        "HTTP request service failed"
                    );
                }
            }

            span.end();
            outcome
        })
    }
}

#[cfg(test)]
mod tests {
    use forge_logging::{LogCaptureLayer, LogLevel};
    use forge_telemetry::TelemetryConfig;
    use http::StatusCode;
    use tower::{ServiceBuilder, ServiceExt, service_fn};
    use tracing_subscriber::layer::SubscriberExt;

    use super::*;

    #[tokio::test]
    async fn request_id_and_telemetry_layers_propagate_headers_and_record_observability()
    -> Result<()> {
        let telemetry = TelemetryProvider::in_memory(TelemetryConfig::new("http-middleware-test"))?;
        let base_svc = service_fn(|req: HttpRequest| async move {
            let rid = req.request_id().unwrap_or("missing").to_owned();
            Ok::<HttpResponse, ForgeError>(HttpResponse::text(StatusCode::OK, rid))
        });

        let mut stack = ServiceBuilder::new()
            .layer(RequestIdLayer::with_prefix("test-req"))
            .layer(TelemetryLayer::new(telemetry.clone()))
            .service(base_svc);

        let (log_layer, log_buffer) = LogCaptureLayer::with_min_level(LogLevel::Info);
        let subscriber = tracing_subscriber::registry().with(log_layer);
        let _guard = tracing::subscriber::set_default(subscriber);

        // Generated request ID when caller omits header.
        let req1 = HttpRequest::get("/ping")?;
        let resp1 = stack.ready().await?.call(req1).await?;
        let generated_id = resp1.header(REQUEST_ID_HEADER).unwrap_or("").to_owned();
        assert!(generated_id.starts_with("test-req-"));
        assert_eq!(resp1.body_text()?, generated_id);

        // Propagated request ID when caller supplies header.
        let req2 =
            HttpRequest::get("/pong")?.try_with_header(REQUEST_ID_HEADER, "client-abc-123")?;
        let resp2 = stack.ready().await?.call(req2).await?;
        assert_eq!(resp2.header(REQUEST_ID_HEADER), Some("client-abc-123"));
        assert_eq!(resp2.body_text()?, "client-abc-123");

        assert_eq!(telemetry.http_request_count(), 2);
        let spans = telemetry.exported_spans()?;
        assert_eq!(spans.len(), 2);
        assert_eq!(spans[0].name, "GET /ping");
        assert_eq!(spans[1].name, "GET /pong");
        assert_eq!(
            spans[1]
                .attributes
                .get("http.request.id")
                .map(String::as_str),
            Some("client-abc-123")
        );

        let logs = log_buffer.entries();
        assert_eq!(logs.len(), 2);
        assert_eq!(
            logs[1].fields.get("request_id").map(String::as_str),
            Some("client-abc-123")
        );

        telemetry.shutdown()?;
        Ok(())
    }
}
