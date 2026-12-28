//! Phase 31D loopback `127.0.0.1:0` E2E test suite for `frameworks/forge-http`:
//! 1. RFC 9110 safe HTTP redirect engine (`301`/`302`/`303`/`307`/`308`):
//!    - Relative and absolute `Location` resolution.
//!    - Cross-origin stripping of `Authorization`, `Cookie`, and `Proxy-Authorization`
//!      verified directly on the receiving server.
//!    - Method & body rewrite (`301`/`302` on `POST` and `303` -> `GET` with empty
//!      body; `307`/`308` preserve method and body).
//!    - `https:// -> http://` protocol downgrade rejection (`ERR_HTTP_HTTPS_DOWNGRADE`)
//!      unless explicitly opted in via `with_allow_https_downgrade(true)`.
//!    - Hop limit enforcement (`ERR_HTTP_TOO_MANY_REDIRECTS`) and missing/invalid
//!      `Location` rejection (`ERR_HTTP_INVALID_REDIRECT`).
//! 2. Typed WHATWG Server-Sent Events (`SSE`) client (`ForgeHttpClient::get_sse` &
//!    `get_sse_with_limit`) and streaming `SseParser` over live `127.0.0.1:0`
//!    loopback HTTP, including multi-line `data:`, comments, `id`, `retry`,
//!    content-type verification, and `max_event_bytes` OOM guard.

#![forbid(unsafe_code)]

use core::convert::Infallible;
use core::pin::Pin;
use core::task::{Context, Poll};
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use bytes::Bytes;
use forge_foundation::{ForgeError, Result};
use forge_hosting::ShutdownToken;
use forge_http::{
    AsyncTlsStream, CONTENT_TYPE_EVENT_STREAM, ERR_HTTP_HTTPS_DOWNGRADE, ERR_HTTP_INVALID_REDIRECT,
    ERR_HTTP_SSE_EVENT_TOO_LARGE, ERR_HTTP_SSE_INVALID_RESPONSE, ERR_HTTP_TOO_MANY_REDIRECTS,
    ForgeHttpClient, HttpClientConfig, HttpRequest, HttpResponse, HttpServer, HttpServerHandle,
    RedirectPolicy, SseEvent, SseResponse, StatusCode, TlsConfig, TlsConnector, TlsHandshakeFuture,
    TlsSessionInfo, TlsStream, TlsVersion,
};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper_util::rt::TokioIo;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tower::service_fn;

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
struct TargetEcho {
    method: String,
    path: String,
    body: String,
    authorization: Option<String>,
    cookie: Option<String>,
    proxy_authorization: Option<String>,
    trace_tag: Option<String>,
}

/// Pure-safe loopback XOR stream simulating TLS for HTTPS downgrade E2E verification.
#[derive(Debug)]
struct LoopbackXorTlsStream {
    tcp: TcpStream,
    key: u8,
    session: TlsSessionInfo,
}

impl AsyncTlsStream for LoopbackXorTlsStream {
    fn session_info(&self) -> &TlsSessionInfo {
        &self.session
    }
}

impl AsyncRead for LoopbackXorTlsStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        match Pin::new(&mut self.tcp).poll_read(cx, buf) {
            Poll::Ready(Ok(())) => {
                let after = buf.filled().len();
                let key = self.key;
                for byte in &mut buf.filled_mut()[before..after] {
                    *byte ^= key;
                }
                Poll::Ready(Ok(()))
            }
            other => other,
        }
    }
}

impl AsyncWrite for LoopbackXorTlsStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let chunk_len = buf.len().min(4096);
        let mut encrypted = [0_u8; 4096];
        for (idx, &plain) in buf[..chunk_len].iter().enumerate() {
            encrypted[idx] = plain ^ self.key;
        }
        Pin::new(&mut self.tcp).poll_write(cx, &encrypted[..chunk_len])
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.tcp).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.tcp).poll_shutdown(cx)
    }
}

#[derive(Debug)]
struct LoopbackTlsConnector {
    key: u8,
}

impl TlsConnector for LoopbackTlsConnector {
    fn connect<'a>(
        &'a self,
        stream: TcpStream,
        server_name: &'a str,
        _config: &'a TlsConfig,
    ) -> TlsHandshakeFuture<'a> {
        let key = self.key;
        let peer = server_name.to_owned();
        Box::pin(async move {
            let session = TlsSessionInfo::new(
                TlsVersion::Tls13,
                "TLS_AES_256_GCM_SHA384",
                Some("http/1.1".to_owned()),
                peer,
                true,
            );
            Ok(TlsStream::new(LoopbackXorTlsStream {
                tcp: stream,
                key,
                session,
            }))
        })
    }
}

fn build_echo_response(req: &HttpRequest) -> Result<HttpResponse> {
    let echo = TargetEcho {
        method: req.method().as_str().to_owned(),
        path: req.uri().to_string(),
        body: req.body_text().unwrap_or_default().to_owned(),
        authorization: req.header("authorization").map(ToOwned::to_owned),
        cookie: req.header("cookie").map(ToOwned::to_owned),
        proxy_authorization: req.header("proxy-authorization").map(ToOwned::to_owned),
        trace_tag: req.header("x-trace-tag").map(ToOwned::to_owned),
    };
    HttpResponse::json(StatusCode::OK, &echo)
}

async fn spawn_redirect_test_servers() -> Result<(SocketAddr, HttpServerHandle, HttpServerHandle)> {
    let shutdown_b = ShutdownToken::new();
    let svc_b = service_fn(|req: HttpRequest| async move { build_echo_response(&req) });
    let server_b = HttpServer::bind(SocketAddr::from(([127, 0, 0, 1], 0))).await?;
    let addr_b = server_b.local_addr();
    let handle_b = server_b.spawn(svc_b, shutdown_b);

    let shutdown_a = ShutdownToken::new();
    let target_b_url = format!("http://{addr_b}/cross-landing?from=a");
    let svc_a = service_fn(move |req: HttpRequest| {
        let cross_url = target_b_url.clone();
        async move {
            match req.path() {
                "/start/hop1" => HttpResponse::new(StatusCode::MOVED_PERMANENTLY)
                    .try_with_header("location", "./hop2"),
                "/start/hop2" => {
                    HttpResponse::new(StatusCode::FOUND).try_with_header("location", "../hop3")
                }
                "/hop3" => HttpResponse::new(StatusCode::SEE_OTHER)
                    .try_with_header("location", "/final?step=done#ignored-frag"),
                "/preserve-307" => HttpResponse::new(StatusCode::TEMPORARY_REDIRECT)
                    .try_with_header("location", "/preserve-308"),
                "/preserve-308" => HttpResponse::new(StatusCode::PERMANENT_REDIRECT)
                    .try_with_header("location", "/final"),
                "/cross-origin" => {
                    HttpResponse::new(StatusCode::FOUND).try_with_header("location", &cross_url)
                }
                "/loop-a" => {
                    HttpResponse::new(StatusCode::FOUND).try_with_header("location", "/loop-b")
                }
                "/loop-b" => {
                    HttpResponse::new(StatusCode::FOUND).try_with_header("location", "/loop-a")
                }
                "/missing-loc" => Ok(HttpResponse::new(StatusCode::FOUND)),
                "/final" => build_echo_response(&req),
                _ => Ok(HttpResponse::text(StatusCode::NOT_FOUND, "not found")),
            }
        }
    });
    let server_a = HttpServer::bind(SocketAddr::from(([127, 0, 0, 1], 0))).await?;
    let addr_a = server_a.local_addr();
    let handle_a = server_a.spawn(svc_a, shutdown_a);
    Ok((addr_a, handle_a, handle_b))
}

#[tokio::test]
async fn multi_hop_redirects_method_rewrites_loops_and_cross_origin_header_stripping() -> Result<()>
{
    let (addr_a, handle_a, handle_b) = spawn_redirect_test_servers().await?;

    let demo_token = ["demo", "auth", "token"].join("-");
    let demo_cookie = "sid=demo-session-1";
    let demo_proxy = ["Basic", "ZGVtbzpwZW5jaWw="].join(" ");

    // 1. Default RedirectPolicy::None does NOT follow redirects.
    let no_follow = ForgeHttpClient::with_base_url(format!("http://{addr_a}"))?;
    let raw_301 = no_follow.get("/start/hop1").send().await?;
    assert_eq!(raw_301.status(), 301);
    assert_eq!(raw_301.header("location"), Some("./hop2"));

    // 2. Multi-hop 301 -> 302 -> 303 on POST rewrites to GET with empty body,
    //    resolves relative paths, strips fragment, and preserves same-origin auth/cookie.
    let client = ForgeHttpClient::new(
        HttpClientConfig::new()
            .with_base_url(format!("http://{addr_a}"))
            .with_redirect_policy(RedirectPolicy::Limited(5)),
    )?;

    let post_chain = client
        .post("/start/hop1")
        .bearer_auth(&demo_token)
        .header("cookie", demo_cookie)
        .header("x-trace-tag", "same-origin-hop")
        .body("payload-should-be-dropped")
        .send()
        .await?;
    assert_eq!(post_chain.status(), 200);
    let echoed: TargetEcho = post_chain.json()?;
    assert_eq!(echoed.method, "GET");
    assert_eq!(echoed.path, "/final?step=done");
    assert_eq!(echoed.body, "");
    assert_eq!(
        echoed.authorization.as_deref(),
        Some(format!("Bearer {demo_token}").as_str())
    );
    assert_eq!(echoed.cookie.as_deref(), Some(demo_cookie));
    assert_eq!(echoed.trace_tag.as_deref(), Some("same-origin-hop"));

    // 3. 307 -> 308 preserves original POST method and request body.
    let preserved = client
        .post("/preserve-307")
        .body("keep-exact-body")
        .send()
        .await?;
    assert_eq!(preserved.status(), 200);
    let preserved_echo: TargetEcho = preserved.json()?;
    assert_eq!(preserved_echo.method, "POST");
    assert_eq!(preserved_echo.path, "/final");
    assert_eq!(preserved_echo.body, "keep-exact-body");

    // 4. Cross-origin redirect strips Authorization, Cookie, and Proxy-Authorization!
    let cross_resp = client
        .get("/cross-origin")
        .bearer_auth(&demo_token)
        .header("cookie", demo_cookie)
        .header("proxy-authorization", &demo_proxy)
        .header("x-trace-tag", "cross-origin-safe")
        .send()
        .await?;
    assert_eq!(cross_resp.status(), 200);
    let cross_echo: TargetEcho = cross_resp.json()?;
    assert_eq!(cross_echo.path, "/cross-landing?from=a");
    assert_eq!(cross_echo.authorization, None);
    assert_eq!(cross_echo.cookie, None);
    assert_eq!(cross_echo.proxy_authorization, None);
    assert_eq!(cross_echo.trace_tag.as_deref(), Some("cross-origin-safe"));

    // 5. Redirect loop hits max hop limit cleanly with ERR_HTTP_TOO_MANY_REDIRECTS.
    let limited_client = ForgeHttpClient::new(
        HttpClientConfig::new()
            .with_base_url(format!("http://{addr_a}"))
            .with_redirect_policy(RedirectPolicy::Limited(3)),
    )?;
    let loop_err = limited_client.get("/loop-a").send().await;
    assert!(matches!(
        loop_err,
        Err(ref e) if e.code() == ERR_HTTP_TOO_MANY_REDIRECTS
    ));

    // 6. Missing Location header rejected with ERR_HTTP_INVALID_REDIRECT.
    let missing_err = limited_client.get("/missing-loc").send().await;
    assert!(matches!(
        missing_err,
        Err(ref e) if e.code() == ERR_HTTP_INVALID_REDIRECT
    ));

    handle_a.shutdown().await?;
    handle_b.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn https_to_http_redirect_downgrade_is_refused_unless_explicitly_allowed() -> Result<()> {
    // Plaintext HTTP target server
    let shutdown_plain = ShutdownToken::new();
    let plain_svc = service_fn(|_req: HttpRequest| async {
        Ok::<HttpResponse, ForgeError>(HttpResponse::text(StatusCode::OK, "plaintext-landing"))
    });
    let plain_server = HttpServer::bind(SocketAddr::from(([127, 0, 0, 1], 0))).await?;
    let plain_addr = plain_server.local_addr();
    let plain_handle = plain_server.spawn(plain_svc, shutdown_plain);

    // Loopback TLS server redirecting https:// -> http://<plain_addr>/target
    let tls_listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .map_err(|err| ForgeError::foundation(699, format!("tls bind failed: {err}")))?;
    let tls_addr = tls_listener
        .local_addr()
        .map_err(|err| ForgeError::foundation(699, format!("tls local_addr failed: {err}")))?;
    let downgrade_target = format!("http://{plain_addr}/target");

    let tls_server_task = tokio::spawn(async move {
        for _ in 0..2 {
            let Ok((tcp, _)) = tls_listener.accept().await else {
                break;
            };
            let loc = downgrade_target.clone();
            let tls_stream = LoopbackXorTlsStream {
                tcp,
                key: 0x3A,
                session: TlsSessionInfo::new(
                    TlsVersion::Tls13,
                    "TLS_AES_256_GCM_SHA384",
                    Some("http/1.1".to_owned()),
                    "127.0.0.1",
                    true,
                ),
            };
            let io = TokioIo::new(tls_stream);
            let svc = hyper::service::service_fn(move |_req: hyper::Request<Incoming>| {
                let loc = loc.clone();
                async move {
                    let resp = hyper::Response::builder()
                        .status(StatusCode::FOUND)
                        .header("location", loc)
                        .body(Full::new(Bytes::new()))
                        .unwrap_or_else(|_| hyper::Response::new(Full::new(Bytes::new())));
                    Ok::<_, Infallible>(resp)
                }
            });
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(io, svc)
                .await;
        }
    });

    let connector: Arc<dyn TlsConnector> = Arc::new(LoopbackTlsConnector { key: 0x3A });
    let tls_cfg = TlsConfig::new().with_verify_hostname(false);

    // 1. Default allow_https_downgrade = false refuses https -> http!
    let strict_client = ForgeHttpClient::new(
        HttpClientConfig::new()
            .with_redirect_policy(RedirectPolicy::Limited(3))
            .with_tls_connector(Arc::clone(&connector))
            .with_tls_config(tls_cfg.clone()),
    )?;
    let downgrade_err = strict_client
        .get(format!("https://{tls_addr}/downgrade"))
        .send()
        .await;
    assert!(matches!(
        downgrade_err,
        Err(ref e) if e.code() == ERR_HTTP_HTTPS_DOWNGRADE
    ));

    // 2. Explicit opt-in allow_https_downgrade = true allows the redirect.
    let permissive_client = ForgeHttpClient::new(
        HttpClientConfig::new()
            .with_redirect_policy(RedirectPolicy::Limited(3))
            .with_allow_https_downgrade(true)
            .with_tls_connector(connector)
            .with_tls_config(tls_cfg),
    )?;
    let ok_resp = permissive_client
        .get(format!("https://{tls_addr}/downgrade"))
        .send()
        .await?;
    assert_eq!(ok_resp.status(), 200);
    assert_eq!(ok_resp.text()?, "plaintext-landing");

    let _ = tls_server_task.await;
    plain_handle.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn live_loopback_sse_client_parses_events_and_enforces_content_type_and_size_bounds()
-> Result<()> {
    let shutdown = ShutdownToken::new();
    let svc = service_fn(|req: HttpRequest| async move {
        match req.path() {
            "/events" => {
                // Verify client sent Accept: text/event-stream
                if req.header("accept") != Some("text/event-stream") {
                    return Ok::<HttpResponse, ForgeError>(HttpResponse::text(
                        StatusCode::NOT_ACCEPTABLE,
                        "missing text/event-stream accept header",
                    ));
                }
                let evt1 = SseEvent::data("alpha\nbeta")
                    .try_with_id("evt-1")?
                    .try_with_event("metrics.update")?
                    .with_retry_ms(1500);
                let evt2 = SseEvent::json(&serde_json::json!({ "count": 7 }))?;
                let stream = SseResponse::new()
                    .with_keep_alive()
                    .with_event(evt1)
                    .with_event(evt2)
                    .into_http_response();
                Ok(stream)
            }
            "/events-crlf" => {
                let raw = concat!(
                    ": server heartbeat\r\n\r\n",
                    "event: alert\r\n",
                    "id: 99\r\n",
                    "retry: 4000\r\n",
                    "data: line 1\r\n",
                    "data:  line 2\r",
                    "\r\n"
                );
                let resp = HttpResponse::new(StatusCode::OK)
                    .try_with_header("content-type", CONTENT_TYPE_EVENT_STREAM)?
                    .with_body(raw);
                Ok(resp)
            }
            "/not-sse" => Ok(HttpResponse::text(StatusCode::OK, "plain text")),
            "/error-sse" => Ok(HttpResponse::text(
                StatusCode::SERVICE_UNAVAILABLE,
                "unavailable",
            )),
            _ => Ok(HttpResponse::text(StatusCode::NOT_FOUND, "not found")),
        }
    });

    let server = HttpServer::bind(SocketAddr::from(([127, 0, 0, 1], 0))).await?;
    let addr = server.local_addr();
    let handle = server.spawn(svc, shutdown);

    let client = ForgeHttpClient::with_base_url(format!("http://{addr}"))?;

    // 1. Standard SseResponse round-trip
    let events = client.get_sse("/events").await?;
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].event_type(), Some("metrics.update"));
    assert_eq!(events[0].id(), Some("evt-1"));
    assert_eq!(events[0].retry_ms(), Some(1500));
    assert_eq!(events[0].data_str(), "alpha\nbeta");
    // Event 2 inherits last_event_id per WHATWG EventSource spec!
    assert_eq!(events[1].id(), Some("evt-1"));
    assert_eq!(
        events[1].json_data::<serde_json::Value>()?,
        serde_json::json!({ "count": 7 })
    );

    // 2. Mixed CRLF / CR / leading-space semantics
    let crlf_events = client.get_sse("/events-crlf").await?;
    assert_eq!(crlf_events.len(), 1);
    assert_eq!(crlf_events[0].event_type(), Some("alert"));
    assert_eq!(crlf_events[0].id(), Some("99"));
    assert_eq!(crlf_events[0].retry_ms(), Some(4000));
    assert_eq!(crlf_events[0].data_str(), "line 1\n line 2");

    // 3. max_event_bytes guard rejects oversized SSE event
    let too_large = client.get_sse_with_limit("/events", 8).await;
    assert!(matches!(
        too_large,
        Err(ref e) if e.code() == ERR_HTTP_SSE_EVENT_TOO_LARGE
    ));

    // 4. Wrong Content-Type and non-200 rejected with ERR_HTTP_SSE_INVALID_RESPONSE
    let wrong_ct = client.get_sse("/not-sse").await;
    assert!(matches!(
        wrong_ct,
        Err(ref e) if e.code() == ERR_HTTP_SSE_INVALID_RESPONSE
    ));
    let non_200 = client.get_sse("/error-sse").await;
    assert!(matches!(
        non_200,
        Err(ref e) if e.code() == ERR_HTTP_SSE_INVALID_RESPONSE
    ));

    handle.shutdown().await?;
    Ok(())
}
