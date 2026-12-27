//! Async Hyper HTTP/1.1 + HTTP/2 server runtime with cooperative shutdown via
//! [`forge_hosting::ShutdownToken`].

use core::convert::Infallible;
use core::fmt;
use std::net::SocketAddr;
use std::time::Duration;

use bytes::Bytes;
use forge_foundation::{ForgeError, Result};
use forge_hosting::ShutdownToken;
use http::HeaderName;
use http::HeaderValue;
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoConnBuilder;
use hyper_util::server::graceful::GracefulShutdown;
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tower::{Service, ServiceExt};

use crate::middleware::REQUEST_ID_HEADER;
use crate::types::{HttpRequest, HttpResponse};
use crate::{ERR_HTTP_BIND, ERR_HTTP_SERVER};

const DEFAULT_GRACEFUL_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

/// Bound TCP HTTP server capable of serving a [`tower::Service`] over HTTP/1.1
/// and HTTP/2 with graceful shutdown driven by [`ShutdownToken`].
pub struct HttpServer {
    listener: TcpListener,
    local_addr: SocketAddr,
    drain_timeout: Duration,
}

impl HttpServer {
    /// Binds a [`TcpListener`] to `addr`.
    ///
    /// Pass `127.0.0.1:0` (or `SocketAddr::from(([127, 0, 0, 1], 0))`) to let
    /// the OS assign a collision-free ephemeral port, then query
    /// [`Self::local_addr`].
    ///
    /// # Errors
    ///
    /// Returns [`ERR_HTTP_BIND`] if binding the socket or querying its local
    /// address fails.
    pub async fn bind(addr: SocketAddr) -> Result<Self> {
        let listener = TcpListener::bind(addr).await.map_err(|err| {
            ForgeError::new(
                ERR_HTTP_BIND,
                format!("failed to bind HTTP listener on {addr}"),
            )
            .with_context(addr.to_string())
            .with_source(err)
        })?;
        let local_addr = listener.local_addr().map_err(|err| {
            ForgeError::new(
                ERR_HTTP_BIND,
                "failed to query local address of bound HTTP listener",
            )
            .with_source(err)
        })?;

        Ok(Self {
            listener,
            local_addr,
            drain_timeout: DEFAULT_GRACEFUL_DRAIN_TIMEOUT,
        })
    }

    /// Overrides the maximum time spent draining in-flight connections after
    /// [`ShutdownToken::cancel`] is signaled.
    #[must_use]
    pub const fn with_drain_timeout(mut self, timeout: Duration) -> Self {
        self.drain_timeout = timeout;
        self
    }

    /// Returns the actual bound [`SocketAddr`] (including the assigned ephemeral
    /// port when bound to port `0`).
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Serves incoming connections until `shutdown` is cancelled, then drains
    /// active connections gracefully.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_HTTP_SERVER`] if an unrecoverable server error occurs.
    pub async fn serve<S>(self, service: S, shutdown: ShutdownToken) -> Result<()>
    where
        S: Service<HttpRequest, Response = HttpResponse, Error = ForgeError>
            + Clone
            + Send
            + Sync
            + 'static,
        S::Future: Send + 'static,
    {
        let graceful = GracefulShutdown::new();
        let drain_timeout = self.drain_timeout;
        let local_addr = self.local_addr;

        tracing::info!(addr = %local_addr, "HTTP server listening");

        loop {
            tokio::select! {
                () = shutdown.cancelled() => {
                    tracing::info!(addr = %local_addr, "HTTP server received shutdown signal");
                    break;
                }
                accept_res = self.listener.accept() => {
                    let (stream, peer_addr) = match accept_res {
                        Ok(pair) => pair,
                        Err(err) => {
                            tracing::warn!(
                                addr = %local_addr,
                                error = %err,
                                "failed to accept incoming TCP connection"
                            );
                            continue;
                        }
                    };

                    let conn_service = service.clone();
                    let io = TokioIo::new(stream);
                    let hyper_service = service_fn(move |raw_req: hyper::Request<Incoming>| {
                        let svc = conn_service.clone();
                        async move {
                            let response = dispatch_request(svc, raw_req, Some(peer_addr)).await;
                            let hyper_resp = response.into_hyper().unwrap_or_else(|err| {
                                let fallback = HttpResponse::problem_json(&err);
                                hyper::Response::builder()
                                    .status(fallback.status())
                                    .body(Full::new(fallback.body().clone()))
                                    .unwrap_or_else(|_| hyper::Response::new(Full::new(Bytes::new())))
                            });
                            Ok::<hyper::Response<Full<Bytes>>, Infallible>(hyper_resp)
                        }
                    });

                    let builder = AutoConnBuilder::new(TokioExecutor::new());
                    let conn = builder.serve_connection(io, hyper_service).into_owned();
                    let watched = graceful.watch(conn);

                    tokio::spawn(async move {
                        if let Err(err) = watched.await {
                            tracing::debug!(
                                peer = %peer_addr,
                                error = %err,
                                "HTTP connection terminated with error"
                            );
                        }
                    });
                }
            }
        }

        if tokio::time::timeout(drain_timeout, graceful.shutdown())
            .await
            .is_err()
        {
            tracing::warn!(
                addr = %local_addr,
                timeout_ms = drain_timeout.as_millis(),
                "timed out draining active HTTP connections"
            );
        }

        tracing::info!(addr = %local_addr, "HTTP server stopped cleanly");
        Ok(())
    }

    /// Spawns [`Self::serve`] on the current Tokio runtime and returns an
    /// [`HttpServerHandle`] for inspecting [`Self::local_addr`] and triggering
    /// graceful shutdown.
    pub fn spawn<S>(self, service: S, shutdown: ShutdownToken) -> HttpServerHandle
    where
        S: Service<HttpRequest, Response = HttpResponse, Error = ForgeError>
            + Clone
            + Send
            + Sync
            + 'static,
        S::Future: Send + 'static,
    {
        let local_addr = self.local_addr;
        let server_shutdown = shutdown.clone();
        let join_handle = tokio::spawn(async move { self.serve(service, server_shutdown).await });
        HttpServerHandle {
            local_addr,
            shutdown,
            join_handle,
        }
    }
}

impl fmt::Debug for HttpServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpServer")
            .field("local_addr", &self.local_addr)
            .field("drain_timeout", &self.drain_timeout)
            .finish_non_exhaustive()
    }
}

/// Handle to a background [`HttpServer`] task created via [`HttpServer::spawn`].
#[derive(Debug)]
pub struct HttpServerHandle {
    local_addr: SocketAddr,
    shutdown: ShutdownToken,
    join_handle: JoinHandle<Result<()>>,
}

impl HttpServerHandle {
    /// Returns the bound [`SocketAddr`] of the running HTTP server.
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Returns the cooperative [`ShutdownToken`] controlling this server.
    pub const fn shutdown_token(&self) -> &ShutdownToken {
        &self.shutdown
    }

    /// Signals graceful shutdown and awaits the server task until exit.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_HTTP_SERVER`] if the server task panics/aborts, or
    /// propagates any [`ForgeError`] returned by [`HttpServer::serve`].
    pub async fn shutdown(self) -> Result<()> {
        self.shutdown.cancel();
        self.join_handle.await.map_err(|err| {
            ForgeError::new(
                ERR_HTTP_SERVER,
                "HTTP server task terminated unexpectedly during shutdown",
            )
            .with_context(self.local_addr.to_string())
            .with_source(err)
        })?
    }
}

async fn dispatch_request<S>(
    mut service: S,
    raw_req: hyper::Request<Incoming>,
    peer_addr: Option<SocketAddr>,
) -> HttpResponse
where
    S: Service<HttpRequest, Response = HttpResponse, Error = ForgeError>,
{
    let mut req = match HttpRequest::from_hyper(raw_req).await {
        Ok(req) => req,
        Err(err) => return HttpResponse::problem_json(&err),
    };
    if let Some(addr) = peer_addr {
        req.set_peer_addr(addr);
    }

    let incoming_req_id = req.request_id().map(ToOwned::to_owned);

    let ready_svc = match service.ready().await {
        Ok(svc) => svc,
        Err(err) => return attach_request_id(HttpResponse::problem_json(&err), incoming_req_id),
    };

    match ready_svc.call(req).await {
        Ok(resp) => resp,
        Err(err) => attach_request_id(HttpResponse::problem_json(&err), incoming_req_id),
    }
}

fn attach_request_id(mut resp: HttpResponse, request_id: Option<String>) -> HttpResponse {
    if resp.header(REQUEST_ID_HEADER).is_none()
        && let Some(id) = request_id
        && let Ok(val) = HeaderValue::from_str(&id)
    {
        resp.headers_mut()
            .insert(HeaderName::from_static(REQUEST_ID_HEADER), val);
    }
    resp
}

#[cfg(test)]
mod tests {
    use forge_telemetry::{TelemetryConfig, TelemetryProvider};
    use http::StatusCode;
    use tower::{ServiceBuilder, service_fn};

    use crate::client::send_http1_request;
    use crate::middleware::{RequestIdLayer, TelemetryLayer};

    use super::*;

    #[tokio::test]
    async fn server_binds_ephemeral_port_serves_requests_and_shuts_down_gracefully() -> Result<()> {
        let telemetry = TelemetryProvider::in_memory(TelemetryConfig::new("http-server-test"))?;
        let base_svc = service_fn(|req: HttpRequest| async move {
            let body = format!("{} {}", req.method(), req.path());
            Ok::<HttpResponse, ForgeError>(HttpResponse::text(StatusCode::OK, body))
        });

        let service = ServiceBuilder::new()
            .layer(RequestIdLayer::new())
            .layer(TelemetryLayer::new(telemetry.clone()))
            .service(base_svc);

        let shutdown = ShutdownToken::new();
        let server = HttpServer::bind(SocketAddr::from(([127, 0, 0, 1], 0))).await?;
        let addr = server.local_addr();
        assert_ne!(addr.port(), 0);

        let handle = server.spawn(service, shutdown);

        let req = HttpRequest::get("/hello")?.try_with_header(REQUEST_ID_HEADER, "srv-req-1")?;
        let resp = send_http1_request(addr, req).await?;

        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.body_text()?, "GET /hello");
        assert_eq!(resp.header(REQUEST_ID_HEADER), Some("srv-req-1"));

        handle.shutdown().await?;

        assert_eq!(telemetry.http_request_count(), 1);
        assert_eq!(telemetry.exported_spans()?.len(), 1);
        telemetry.shutdown()?;
        Ok(())
    }
}
