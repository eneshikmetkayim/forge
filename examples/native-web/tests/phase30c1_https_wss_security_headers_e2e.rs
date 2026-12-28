//! Phase 30C-1 End-to-End Loopback Tests for `https://`, `wss://`, and
//! [`SecurityHeadersMiddleware`] on [`WebApp`].
//!
//! Spins up a real [`WebApp`] on ephemeral `127.0.0.1:0` with
//! [`SecurityHeadersMiddleware`] (HSTS, `X-Content-Type-Options: nosniff`,
//! `X-Frame-Options: DENY`, `Referrer-Policy`, `Content-Security-Policy`,
//! `Permissions-Policy`, `Cross-Origin-Opener-Policy`, `308` HTTPS redirect
//! exempting `/health/live`, and malformed/CRLF `Host` header rejection), plus
//! a pure-safe loopback TLS terminator (`TestTlsAcceptor` / `TestTlsConnector`)
//! validating full `https://` and `wss://` end-to-end flows over real loopback
//! TCP sockets.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use core::future::poll_fn;
use core::pin::Pin;
use core::task::{Context, Poll};
use std::error::Error;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use forge_foundation::{ForgeError, Result as ForgeResult};
use forge_http::{
    AsyncTlsStream, ERR_HTTP_BAD_REQUEST, ERR_HTTP_CLIENT, ERR_HTTP_TLS_HANDSHAKE_FAILED,
    ERR_HTTP_TLS_NOT_CONFIGURED, ERR_HTTP_TLS_VERSION_TOO_LOW, ForgeHttpClient, HttpClientConfig,
    HttpResponse, ProblemDetails, StatusCode, TlsAcceptor, TlsConfig, TlsConnector,
    TlsHandshakeFuture, TlsSessionInfo, TlsStream, TlsVersion, WsConfig, WsOpcode,
    accept_websocket_tls, connect_websocket_with_tls,
};
use forge_web::{
    FrameOptions, HEALTH_LIVE_PATH, HealthReport, HealthStatus, HstsConfig, RequestContext,
    SecurityHeadersConfig, WebAppBuilder, validate_redirect_host,
};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};

const HANDSHAKE_MAGIC: &[u8; 4] = b"FTLS";
static NONCE_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug)]
struct LoopbackTlsStream {
    tcp: TcpStream,
    tx_key: [u8; 8],
    rx_key: [u8; 8],
    tx_offset: u64,
    rx_offset: u64,
    session: TlsSessionInfo,
}

impl LoopbackTlsStream {
    const fn new(
        tcp: TcpStream,
        tx_key: [u8; 8],
        rx_key: [u8; 8],
        session: TlsSessionInfo,
    ) -> Self {
        Self {
            tcp,
            tx_key,
            rx_key,
            tx_offset: 0,
            rx_offset: 0,
            session,
        }
    }

    fn keystream_byte(key: [u8; 8], offset: u64) -> u8 {
        let lane = usize::try_from(offset & 7).unwrap_or(0);
        let mix = u8::try_from((offset >> 3).wrapping_mul(17) & 0xFF).unwrap_or(0);
        key[lane] ^ mix ^ 0x5A
    }
}

impl AsyncTlsStream for LoopbackTlsStream {
    fn session_info(&self) -> &TlsSessionInfo {
        &self.session
    }
}

impl AsyncRead for LoopbackTlsStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        match Pin::new(&mut self.tcp).poll_read(cx, buf) {
            Poll::Ready(Ok(())) => {
                let after = buf.filled().len();
                let rx_key = self.rx_key;
                let mut offset = self.rx_offset;
                for byte in &mut buf.filled_mut()[before..after] {
                    *byte ^= Self::keystream_byte(rx_key, offset);
                    offset = offset.wrapping_add(1);
                }
                self.rx_offset = offset;
                Poll::Ready(Ok(()))
            }
            other => other,
        }
    }
}

impl AsyncWrite for LoopbackTlsStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let chunk_len = buf.len().min(8192);
        let mut encrypted = [0_u8; 8192];
        let tx_key = self.tx_key;
        let base_offset = self.tx_offset;
        for (idx, &plain) in buf[..chunk_len].iter().enumerate() {
            let off = base_offset.wrapping_add(u64::try_from(idx).unwrap_or(0));
            encrypted[idx] = plain ^ Self::keystream_byte(tx_key, off);
        }
        match Pin::new(&mut self.tcp).poll_write(cx, &encrypted[..chunk_len]) {
            Poll::Ready(Ok(written)) => {
                self.tx_offset = self
                    .tx_offset
                    .wrapping_add(u64::try_from(written).unwrap_or(0));
                Poll::Ready(Ok(written))
            }
            other => other,
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.tcp).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.tcp).poll_shutdown(cx)
    }
}

async fn write_all_async<S: AsyncWrite + Unpin>(
    stream: &mut S,
    mut data: &[u8],
) -> ForgeResult<()> {
    while !data.is_empty() {
        let n = poll_fn(|cx| Pin::new(&mut *stream).poll_write(cx, data))
            .await
            .map_err(|err| {
                ForgeError::new(ERR_HTTP_CLIENT, "stream write failed").with_source(err)
            })?;
        if n == 0 {
            return Err(ForgeError::new(
                ERR_HTTP_CLIENT,
                "stream write returned zero bytes",
            ));
        }
        data = &data[n..];
    }
    poll_fn(|cx| Pin::new(&mut *stream).poll_flush(cx))
        .await
        .map_err(|err| ForgeError::new(ERR_HTTP_CLIENT, "stream flush failed").with_source(err))
}

async fn read_exact_async<S: AsyncRead + Unpin>(stream: &mut S, out: &mut [u8]) -> ForgeResult<()> {
    let mut filled = 0;
    while filled < out.len() {
        let n = poll_fn(|cx| {
            let mut rb = ReadBuf::new(&mut out[filled..]);
            match Pin::new(&mut *stream).poll_read(cx, &mut rb) {
                Poll::Ready(Ok(())) => Poll::Ready(Ok(rb.filled().len())),
                Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
                Poll::Pending => Poll::Pending,
            }
        })
        .await
        .map_err(|err| ForgeError::new(ERR_HTTP_CLIENT, "stream read failed").with_source(err))?;
        if n == 0 {
            return Err(ForgeError::new(
                ERR_HTTP_TLS_HANDSHAKE_FAILED,
                "unexpected EOF during loopback TLS handshake",
            ));
        }
        filled += n;
    }
    Ok(())
}

async fn read_str_prefixed(stream: &mut TcpStream) -> ForgeResult<String> {
    let mut len_bytes = [0_u8; 2];
    read_exact_async(stream, &mut len_bytes).await?;
    let len = usize::from(u16::from_be_bytes(len_bytes));
    let mut raw = vec![0_u8; len];
    if len > 0 {
        read_exact_async(stream, &mut raw).await?;
    }
    String::from_utf8(raw).map_err(|err| {
        ForgeError::new(ERR_HTTP_TLS_HANDSHAKE_FAILED, "invalid handshake UTF-8").with_source(err)
    })
}

fn push_str_prefixed(out: &mut Vec<u8>, s: &str) -> ForgeResult<()> {
    let len = u16::try_from(s.len())
        .map_err(|_| ForgeError::new(ERR_HTTP_TLS_HANDSHAKE_FAILED, "handshake string too long"))?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(s.as_bytes());
    Ok(())
}

fn derive_keys(c: [u8; 8], s: [u8; 8]) -> ([u8; 8], [u8; 8]) {
    let mut c2s = [0_u8; 8];
    let mut s2c = [0_u8; 8];
    for idx in 0..8 {
        c2s[idx] = c[idx] ^ s[idx].rotate_left(2) ^ 0x77;
        s2c[idx] = s[idx] ^ c[idx].rotate_left(5) ^ 0xEE;
    }
    (c2s, s2c)
}

#[derive(Debug, Clone)]
struct E2eTlsConnector;

impl TlsConnector for E2eTlsConnector {
    fn connect<'a>(
        &'a self,
        mut stream: TcpStream,
        server_name: &'a str,
        config: &'a TlsConfig,
    ) -> TlsHandshakeFuture<'a> {
        let server_name = server_name.to_owned();
        let config = config.clone();
        Box::pin(async move {
            let seq = NONCE_SEQ.fetch_add(1, Ordering::Relaxed);
            let client_nonce = seq.wrapping_mul(0x9E37_79B9_7F4A_7C15).to_be_bytes();
            let mut hello = Vec::with_capacity(64);
            hello.extend_from_slice(HANDSHAKE_MAGIC);
            hello.push(match config.min_version {
                TlsVersion::Tls12 => 12,
                TlsVersion::Tls13 => 13,
            });
            hello.extend_from_slice(&client_nonce);
            push_str_prefixed(&mut hello, &server_name)?;
            push_str_prefixed(&mut hello, &config.alpn_protocols.join(","))?;
            write_all_async(&mut stream, &hello).await?;

            let mut hdr = [0_u8; 14];
            read_exact_async(&mut stream, &mut hdr).await?;
            if &hdr[0..4] != HANDSHAKE_MAGIC {
                return Err(ForgeError::new(
                    ERR_HTTP_TLS_HANDSHAKE_FAILED,
                    "bad ServerHello magic",
                ));
            }
            let version = match hdr[4] {
                12 => TlsVersion::Tls12,
                13 => TlsVersion::Tls13,
                _ => {
                    return Err(ForgeError::new(
                        ERR_HTTP_TLS_HANDSHAKE_FAILED,
                        "unknown TLS version",
                    ));
                }
            };
            let peer_verified = hdr[5] != 0;
            let mut server_nonce = [0_u8; 8];
            server_nonce.copy_from_slice(&hdr[6..14]);

            let negotiated_name = read_str_prefixed(&mut stream).await?;
            let alpn = read_str_prefixed(&mut stream).await?;
            let cipher = read_str_prefixed(&mut stream).await?;

            let (c2s, s2c) = derive_keys(client_nonce, server_nonce);
            let session = TlsSessionInfo::new(
                version,
                cipher,
                if alpn.is_empty() { None } else { Some(alpn) },
                negotiated_name,
                peer_verified,
            );
            Ok(TlsStream::new(LoopbackTlsStream::new(
                stream, c2s, s2c, session,
            )))
        })
    }
}

#[derive(Debug, Clone)]
struct E2eTlsAcceptor {
    version: TlsVersion,
    peer_verified: bool,
}

impl E2eTlsAcceptor {
    const fn new(version: TlsVersion, peer_verified: bool) -> Self {
        Self {
            version,
            peer_verified,
        }
    }
}

impl TlsAcceptor for E2eTlsAcceptor {
    fn accept<'a>(
        &'a self,
        mut stream: TcpStream,
        _config: &'a TlsConfig,
    ) -> TlsHandshakeFuture<'a> {
        let version = self.version;
        let peer_verified = self.peer_verified;
        Box::pin(async move {
            let mut hdr = [0_u8; 13];
            read_exact_async(&mut stream, &mut hdr).await?;
            if &hdr[0..4] != HANDSHAKE_MAGIC {
                return Err(ForgeError::new(
                    ERR_HTTP_TLS_HANDSHAKE_FAILED,
                    "bad ClientHello magic",
                ));
            }
            let mut client_nonce = [0_u8; 8];
            client_nonce.copy_from_slice(&hdr[5..13]);
            let sni = read_str_prefixed(&mut stream).await?;
            let alpn_list = read_str_prefixed(&mut stream).await?;
            let negotiated_alpn = alpn_list
                .split(',')
                .find(|p| *p == "http/1.1")
                .map(ToOwned::to_owned);
            let cipher = match version {
                TlsVersion::Tls13 => String::from("TLS_AES_256_GCM_SHA384"),
                TlsVersion::Tls12 => String::from("TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"),
            };

            let seq = NONCE_SEQ.fetch_add(1, Ordering::Relaxed);
            let server_nonce = seq.wrapping_mul(0xBF58_476D_1CE4_E5B9).to_be_bytes();
            let mut resp = Vec::with_capacity(64);
            resp.extend_from_slice(HANDSHAKE_MAGIC);
            resp.push(match version {
                TlsVersion::Tls12 => 12,
                TlsVersion::Tls13 => 13,
            });
            resp.push(u8::from(peer_verified));
            resp.extend_from_slice(&server_nonce);
            push_str_prefixed(&mut resp, &sni)?;
            push_str_prefixed(&mut resp, negotiated_alpn.as_deref().unwrap_or(""))?;
            push_str_prefixed(&mut resp, &cipher)?;
            write_all_async(&mut stream, &resp).await?;

            let (c2s, s2c) = derive_keys(client_nonce, server_nonce);
            let session = TlsSessionInfo::new(version, cipher, negotiated_alpn, sni, peer_verified);
            Ok(TlsStream::new(LoopbackTlsStream::new(
                stream, s2c, c2s, session,
            )))
        })
    }
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
struct SecureApiPayload {
    message: String,
    forwarded_proto: Option<String>,
}

async fn read_http_request_head(stream: &mut TlsStream) -> ForgeResult<String> {
    let mut buf = Vec::with_capacity(512);
    let mut scratch = [0_u8; 512];
    loop {
        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
        let n = poll_fn(|cx| {
            let mut rb = ReadBuf::new(&mut scratch);
            match Pin::new(&mut *stream).poll_read(cx, &mut rb) {
                Poll::Ready(Ok(())) => Poll::Ready(Ok(rb.filled().len())),
                Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
                Poll::Pending => Poll::Pending,
            }
        })
        .await
        .map_err(|err| {
            ForgeError::new(ERR_HTTP_CLIENT, "TLS proxy read failed").with_source(err)
        })?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&scratch[..n]);
    }
    String::from_utf8(buf)
        .map_err(|err| ForgeError::new(ERR_HTTP_CLIENT, "non-UTF8 HTTP request").with_source(err))
}

async fn spawn_tls_reverse_proxy_once(
    backend_addr: SocketAddr,
    acceptor: E2eTlsAcceptor,
) -> ForgeResult<(SocketAddr, tokio::task::JoinHandle<()>)> {
    let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .map_err(|err| {
            ForgeError::new(ERR_HTTP_CLIENT, "bind TLS proxy failed").with_source(err)
        })?;
    let proxy_addr = listener.local_addr().map_err(|err| {
        ForgeError::new(ERR_HTTP_CLIENT, "TLS proxy local_addr failed").with_source(err)
    })?;

    let handle = tokio::spawn(async move {
        if let Ok((tcp, _)) = listener.accept().await
            && let Ok(mut tls_stream) = acceptor.accept(tcp, &TlsConfig::default()).await
            && let Ok(raw_req) = read_http_request_head(&mut tls_stream).await
            && !raw_req.is_empty()
        {
            // Forward the HTTP/1.1 request to the real WebApp backend injecting X-Forwarded-Proto: https.
            let injected = raw_req.replacen(
                "\r\n\r\n",
                "\r\nX-Forwarded-Proto: https\r\nConnection: close\r\n\r\n",
                1,
            );
            if let Ok(mut backend) = TcpStream::connect(backend_addr).await
                && write_all_async(&mut backend, injected.as_bytes())
                    .await
                    .is_ok()
            {
                let mut raw_resp = Vec::new();
                let mut chunk = [0_u8; 2048];
                loop {
                    let read_res = poll_fn(|cx| {
                        let mut rb = ReadBuf::new(&mut chunk);
                        match Pin::new(&mut backend).poll_read(cx, &mut rb) {
                            Poll::Ready(Ok(())) => Poll::Ready(Ok(rb.filled().len())),
                            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
                            Poll::Pending => Poll::Pending,
                        }
                    })
                    .await;
                    match read_res {
                        Ok(0) | Err(_) => break,
                        Ok(n) => raw_resp.extend_from_slice(&chunk[..n]),
                    }
                }
                let _ = write_all_async(&mut tls_stream, &raw_resp).await;
            }
        }
    });

    Ok((proxy_addr, handle))
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn p30c1_security_headers_hsts_redirect_and_https_wss_end_to_end()
-> Result<(), Box<dyn Error>> {
    let security_cfg = SecurityHeadersConfig::new()
        .with_hsts(
            HstsConfig::new()
                .with_max_age_secs(31_536_000)
                .with_include_sub_domains(true)
                .with_preload(true),
        )
        .with_trust_forwarded_proto(true)
        .with_frame_options(FrameOptions::Deny)
        .with_content_security_policy("default-src 'self'; frame-ancestors 'none'")
        .with_permissions_policy("camera=(), microphone=()")
        .with_cross_origin_opener_policy("same-origin")
        .with_enforce_https_redirect(true);

    let app = WebAppBuilder::new()
        .with_in_memory_telemetry()
        .with_security_headers(security_cfg)
        .add_health_probes()
        .get("/api/secure", |ctx: RequestContext| async move {
            let payload = SecureApiPayload {
                message: String::from("forge-tls-ok"),
                forwarded_proto: ctx
                    .request()
                    .header("x-forwarded-proto")
                    .map(ToOwned::to_owned),
            };
            HttpResponse::json(StatusCode::OK, &payload)
        })
        .build()?;

    let running = app.bind(SocketAddr::from(([127, 0, 0, 1], 0))).await?;
    let app_addr = running.addr();
    let plain_client =
        ForgeHttpClient::new(HttpClientConfig::new().with_base_url(format!("http://{app_addr}")))?;

    // 1. Plaintext request to /api/secure -> 308 Permanent Redirect to https://<host>/api/secure?v=1
    //    (HSTS omitted on plaintext redirect, defense-in-depth headers present).
    let redirect_resp = plain_client.get("/api/secure?v=1").send().await?;
    assert_eq!(redirect_resp.status(), 308);
    assert_eq!(
        redirect_resp.header("location"),
        Some(format!("https://{app_addr}/api/secure?v=1").as_str())
    );
    assert!(redirect_resp.header("strict-transport-security").is_none());
    assert_eq!(
        redirect_resp.header("x-content-type-options"),
        Some("nosniff")
    );
    assert_eq!(redirect_resp.header("x-frame-options"), Some("DENY"));
    assert_eq!(
        redirect_resp.header("referrer-policy"),
        Some("strict-origin-when-cross-origin")
    );
    assert_eq!(
        redirect_resp.header("content-security-policy"),
        Some("default-src 'self'; frame-ancestors 'none'")
    );

    // 2. Exempt probe path /health/live succeeds over plaintext without redirecting.
    let live_resp = plain_client.get(HEALTH_LIVE_PATH).send().await?;
    assert_eq!(live_resp.status(), 200);
    assert!(live_resp.header("location").is_none());
    assert!(live_resp.header("strict-transport-security").is_none());
    assert_eq!(live_resp.header("x-content-type-options"), Some("nosniff"));
    let health: HealthReport = live_resp.json()?;
    assert_eq!(health.status, HealthStatus::Healthy);

    // 3. Trusted HTTPS request (via X-Forwarded-Proto: https) emits full HSTS + security headers.
    let trusted_https_resp = plain_client
        .get("/api/secure")
        .header("x-forwarded-proto", "https")
        .send()
        .await?;
    assert_eq!(trusted_https_resp.status(), 200);
    assert_eq!(
        trusted_https_resp.header("strict-transport-security"),
        Some("max-age=31536000; includeSubDomains; preload")
    );
    assert_eq!(
        trusted_https_resp.header("x-content-type-options"),
        Some("nosniff")
    );
    assert_eq!(trusted_https_resp.header("x-frame-options"), Some("DENY"));
    assert_eq!(
        trusted_https_resp.header("referrer-policy"),
        Some("strict-origin-when-cross-origin")
    );
    assert_eq!(
        trusted_https_resp.header("content-security-policy"),
        Some("default-src 'self'; frame-ancestors 'none'")
    );
    assert_eq!(
        trusted_https_resp.header("permissions-policy"),
        Some("camera=(), microphone=()")
    );
    assert_eq!(
        trusted_https_resp.header("cross-origin-opener-policy"),
        Some("same-origin")
    );
    let body: SecureApiPayload = trusted_https_resp.json()?;
    assert_eq!(body.message, "forge-tls-ok");
    assert_eq!(body.forwarded_proto.as_deref(), Some("https"));

    // 4. Malformed Host header (open-redirect / userinfo injection) rejected with 400 Bad Request over real loopback TCP.
    let evil_host_resp = plain_client
        .get("/api/secure")
        .header("host", "trusted.forge.local@evil.example")
        .send()
        .await?;
    assert_eq!(evil_host_resp.status(), 400);
    assert!(evil_host_resp.header("location").is_none());
    let problem: ProblemDetails = evil_host_resp.json()?;
    assert_eq!(problem.status, 400);

    // Also verify CRLF / header-injection Host header is rejected by validate_redirect_host directly.
    assert!(matches!(
        validate_redirect_host("good.forge.local\r\nX-Injected: 1"),
        Err(ref e) if e.code() == ERR_HTTP_BAD_REQUEST
    ));
    assert!(matches!(
        validate_redirect_host("good.forge.local/open-redirect"),
        Err(ref e) if e.code() == ERR_HTTP_BAD_REQUEST
    ));

    // Raw TCP CRLF/whitespace-malformed Host header against the live WebApp returns 400 Bad Request.
    {
        let mut raw_tcp = TcpStream::connect(app_addr).await?;
        write_all_async(
            &mut raw_tcp,
            b"GET /api/secure HTTP/1.1\r\nHost: bad host\r\nConnection: close\r\n\r\n",
        )
        .await?;
        let mut resp_bytes = vec![0_u8; 256];
        let n = poll_fn(|cx| {
            let mut rb = ReadBuf::new(&mut resp_bytes);
            match Pin::new(&mut raw_tcp).poll_read(cx, &mut rb) {
                Poll::Ready(Ok(())) => Poll::Ready(Ok(rb.filled().len())),
                Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
                Poll::Pending => Poll::Pending,
            }
        })
        .await?;
        let head = core::str::from_utf8(&resp_bytes[..n])?;
        assert!(
            head.starts_with("HTTP/1.1 400"),
            "expected HTTP/1.1 400 for malformed Host, got: {head}"
        );
    }

    // 5. End-to-end https:// request from ForgeHttpClient -> Loopback TLS Terminator -> WebApp!
    let (proxy_addr, proxy_task) =
        spawn_tls_reverse_proxy_once(app_addr, E2eTlsAcceptor::new(TlsVersion::Tls13, true))
            .await?;

    // Without TlsConnector -> fail closed with ERR_HTTP_TLS_NOT_CONFIGURED.
    let unconfigured_err = ForgeHttpClient::with_defaults()
        .get(format!("https://{proxy_addr}/api/secure"))
        .send()
        .await;
    assert!(matches!(
        unconfigured_err,
        Err(ref e) if e.code() == ERR_HTTP_TLS_NOT_CONFIGURED
    ));

    // With TlsConnector -> succeeds, receives HSTS + security headers + TlsSessionInfo!
    let tls_client = ForgeHttpClient::new(
        HttpClientConfig::new()
            .with_tls_connector(Arc::new(E2eTlsConnector))
            .with_tls_config(TlsConfig::new().with_min_version(TlsVersion::Tls13)),
    )?;
    let https_resp = tls_client
        .get(format!("https://{proxy_addr}/api/secure"))
        .send()
        .await?;
    assert_eq!(https_resp.status(), 200);
    assert_eq!(
        https_resp.header("strict-transport-security"),
        Some("max-age=31536000; includeSubDomains; preload")
    );
    assert_eq!(https_resp.header("x-content-type-options"), Some("nosniff"));
    assert_eq!(https_resp.header("x-frame-options"), Some("DENY"));
    let tls_session = https_resp
        .tls_session()
        .ok_or("expected TlsSessionInfo on https response")?;
    assert_eq!(tls_session.protocol_version, TlsVersion::Tls13);
    assert!(tls_session.peer_verified);
    let secure_body: SecureApiPayload = https_resp.json()?;
    assert_eq!(secure_body.message, "forge-tls-ok");
    let _ = proxy_task.await;

    // 6. Fail-closed TLS downgrade rejection when server offers TLS 1.2 against TLS 1.3 minimum.
    let (downgrade_addr, downgrade_task) =
        spawn_tls_reverse_proxy_once(app_addr, E2eTlsAcceptor::new(TlsVersion::Tls12, true))
            .await?;
    let downgrade_err = tls_client
        .get(format!("https://{downgrade_addr}/api/secure"))
        .send()
        .await;
    assert!(matches!(
        downgrade_err,
        Err(ref e) if e.code() == ERR_HTTP_TLS_VERSION_TOO_LOW
    ));
    let _ = downgrade_task.await;

    // 7. End-to-end wss:// WebSocket over Loopback TLS + fail-closed without TLS.
    let wss_no_tls = connect_websocket_with_tls(
        "wss://127.0.0.1:443/ws/live",
        WsConfig::client(),
        None,
        None,
    )
    .await;
    assert!(matches!(
        wss_no_tls,
        Err(ref e) if e.code() == ERR_HTTP_TLS_NOT_CONFIGURED
    ));

    let ws_listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0))).await?;
    let ws_addr = ws_listener.local_addr()?;
    let ws_server = tokio::spawn(async move {
        if let Ok((tcp, _)) = ws_listener.accept().await {
            let acceptor = E2eTlsAcceptor::new(TlsVersion::Tls13, true);
            if let Ok((_req, mut conn)) =
                accept_websocket_tls(tcp, &acceptor, &TlsConfig::default(), WsConfig::server())
                    .await
                && let Ok(Some(frame)) = conn.recv_frame().await
                && frame.opcode == WsOpcode::Text
            {
                let msg = frame.as_text().unwrap_or("");
                let _ = conn.send_text(format!("wss-ack:{msg}")).await;
                let _ = conn.send_close(Some(1000), "ok").await;
            }
        }
    });

    let connector = E2eTlsConnector;
    let tls_cfg = TlsConfig::new().with_min_version(TlsVersion::Tls13);
    let mut ws_client = connect_websocket_with_tls(
        &format!("wss://{ws_addr}/ws/live"),
        WsConfig::client(),
        Some(&connector),
        Some(&tls_cfg),
    )
    .await?;
    let ws_session = ws_client
        .tls_session()
        .ok_or("expected TlsSessionInfo on wss connection")?;
    assert_eq!(ws_session.protocol_version, TlsVersion::Tls13);
    assert!(ws_session.peer_verified);

    ws_client.send_text("ping-p30c1").await?;
    let reply = ws_client
        .recv_frame()
        .await?
        .ok_or("expected wss text reply")?;
    assert_eq!(reply.as_text()?, "wss-ack:ping-p30c1");
    let close = ws_client
        .recv_frame()
        .await?
        .ok_or("expected wss close frame")?;
    assert_eq!(close.opcode, WsOpcode::Close);
    let _ = ws_server.await;

    let telemetry = running.telemetry().clone();
    running.shutdown().await?;
    telemetry.shutdown()?;
    Ok(())
}
