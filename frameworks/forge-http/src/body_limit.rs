//! Request body size limit Tower middleware for `forge-http`.
//!
//! Rejects incoming [`HttpRequest`] payloads exceeding the configured byte
//! limit with `413 Payload Too Large` and an RFC 7807 `application/problem+json`
//! body before inner route handlers run.

use core::task::{Context, Poll};

use forge_foundation::{ForgeError, Result};
use http::{StatusCode, header};
use tower::{Layer, Service};

use crate::ERR_HTTP_PAYLOAD_TOO_LARGE;
use crate::middleware::BoxHttpFuture;
use crate::types::{HttpRequest, HttpResponse};

/// Tower [`Layer`] enforcing a maximum request body size in bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BodyLimitMiddleware {
    max_bytes: usize,
}

impl BodyLimitMiddleware {
    /// Creates a [`BodyLimitMiddleware`] rejecting request bodies larger than `max_bytes`.
    pub const fn new(max_bytes: usize) -> Self {
        Self { max_bytes }
    }

    /// Returns the configured maximum body size in bytes.
    pub const fn max_bytes(&self) -> usize {
        self.max_bytes
    }
}

impl<S> Layer<S> for BodyLimitMiddleware {
    type Service = BodyLimitService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        BodyLimitService {
            inner,
            max_bytes: self.max_bytes,
        }
    }
}

/// Tower [`Service`] produced by [`BodyLimitMiddleware`].
#[derive(Debug, Clone)]
pub struct BodyLimitService<S> {
    inner: S,
    max_bytes: usize,
}

impl<S> Service<HttpRequest> for BodyLimitService<S>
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
        let declared_len = req
            .header(header::CONTENT_LENGTH.as_str())
            .and_then(|val| val.trim().parse::<usize>().ok());
        let actual_len = req.body().len();
        let observed_len = declared_len.map_or(actual_len, |declared| declared.max(actual_len));

        if observed_len > self.max_bytes {
            let max_bytes = self.max_bytes;
            let err = ForgeError::new(
                ERR_HTTP_PAYLOAD_TOO_LARGE,
                format!(
                    "request body size ({observed_len} bytes) exceeds maximum allowed limit of {max_bytes} bytes"
                ),
            )
            .with_context(format!("max_bytes={max_bytes}, observed_bytes={observed_len}"));
            let resp = HttpResponse::problem_json_with_status(StatusCode::PAYLOAD_TOO_LARGE, &err);
            return Box::pin(async move { Ok(resp) });
        }

        let clone = self.inner.clone();
        let mut inner = std::mem::replace(&mut self.inner, clone);
        Box::pin(async move { inner.call(req).await })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use tower::{ServiceBuilder, ServiceExt, service_fn};

    use crate::types::ProblemDetails;

    use super::*;

    #[tokio::test]
    async fn rejects_oversized_payload_before_inner_handler_executes() -> Result<()> {
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_ref = Arc::clone(&calls);

        let base = service_fn(move |req: HttpRequest| {
            let calls = Arc::clone(&calls_ref);
            async move {
                calls.fetch_add(1, Ordering::SeqCst);
                Ok::<HttpResponse, ForgeError>(HttpResponse::text(
                    StatusCode::OK,
                    format!("accepted {}", req.body().len()),
                ))
            }
        });

        let mut svc = ServiceBuilder::new()
            .layer(BodyLimitMiddleware::new(16))
            .service(base);

        // Exact boundary (16 bytes) passes
        let ok_req =
            HttpRequest::builder(http::Method::POST, "/upload")?.with_body("0123456789abcdef");
        let ok_resp = svc.ready().await?.call(ok_req).await?;
        assert_eq!(ok_resp.status(), StatusCode::OK);
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // 17 bytes -> 413 Payload Too Large with ProblemDetails, inner NOT invoked
        let big_req =
            HttpRequest::builder(http::Method::POST, "/upload")?.with_body("0123456789abcdefX");
        let big_resp = svc.ready().await?.call(big_req).await?;
        assert_eq!(big_resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(
            big_resp.header("content-type"),
            Some("application/problem+json")
        );
        let prob: ProblemDetails = big_resp.json_body()?;
        assert_eq!(prob.status, 413);
        assert_eq!(prob.code, ERR_HTTP_PAYLOAD_TOO_LARGE.to_string());
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        Ok(())
    }
}
