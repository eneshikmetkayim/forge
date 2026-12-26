//! Lightweight HTTP/1.1 client helper built directly on [`hyper`] for
//! loopback integration tests and smoke-test verification.

use std::net::SocketAddr;

use bytes::Bytes;
use forge_foundation::{ForgeError, Result};
use http::header;
use http_body_util::Full;
use hyper_util::rt::TokioIo;
use tokio::net::TcpStream;

use crate::ERR_HTTP_CLIENT;
use crate::types::{HttpRequest, HttpResponse};

/// Sends a single HTTP/1.1 request to `addr` over TCP and returns the
/// collected [`HttpResponse`].
///
/// # Errors
///
/// Returns [`ERR_HTTP_CLIENT`] if connecting, performing the HTTP/1.1
/// handshake, sending the request, or reading the response fails.
pub async fn send_http1_request(addr: SocketAddr, request: HttpRequest) -> Result<HttpResponse> {
    let stream = TcpStream::connect(addr).await.map_err(|err| {
        ForgeError::new(
            ERR_HTTP_CLIENT,
            format!("failed to connect HTTP/1.1 client to {addr}"),
        )
        .with_context(addr.to_string())
        .with_source(err)
    })?;

    let io = TokioIo::new(stream);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
        .await
        .map_err(|err| {
            ForgeError::new(ERR_HTTP_CLIENT, "HTTP/1.1 client handshake failed")
                .with_context(addr.to_string())
                .with_source(err)
        })?;

    let conn_task = tokio::spawn(async move {
        if let Err(err) = conn.await {
            tracing::debug!(error = %err, "HTTP/1.1 client connection closed with error");
        }
    });

    let mut builder = hyper::Request::builder()
        .method(request.method().clone())
        .uri(request.uri().clone());

    if let Some(headers) = builder.headers_mut() {
        *headers = request.headers().clone();
        if !headers.contains_key(header::HOST)
            && let Ok(host_val) = http::HeaderValue::from_str(&addr.to_string())
        {
            headers.insert(header::HOST, host_val);
        }
    }

    let hyper_req = builder
        .body(Full::new(Bytes::clone(request.body())))
        .map_err(|err| {
            ForgeError::new(
                ERR_HTTP_CLIENT,
                "failed to construct HTTP/1.1 client request",
            )
            .with_source(err)
        })?;

    let hyper_resp = sender.send_request(hyper_req).await.map_err(|err| {
        ForgeError::new(ERR_HTTP_CLIENT, "failed to send HTTP/1.1 request")
            .with_context(addr.to_string())
            .with_source(err)
    })?;

    let response = HttpResponse::from_hyper(hyper_resp).await?;
    drop(sender);
    let _ = conn_task.await;
    Ok(response)
}
