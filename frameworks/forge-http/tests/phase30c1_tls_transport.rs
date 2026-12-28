//! Phase 30C-1 Loopback Integration Tests for Pluggable TLS 1.2/1.3 Transport
//! (`https://` in [`ForgeHttpClient`] and `wss://` in WebSocket connections).
//!
//! Uses a pure-safe in-test XOR-encrypted, handshake-authenticated loopback
//! [`TestTlsConnector`] / [`TestTlsAcceptor`] over real ephemeral `127.0.0.1:0`
//! TCP sockets to verify:
//! 1. Fail-closed rejection (`ERR_HTTP_TLS_NOT_CONFIGURED`) when requesting
//!    `https://` or `wss://` without a configured [`TlsConnector`].
//! 2. Successful `https://` round-trips via [`ForgeHttpClient`] with SNI,
//!    ALPN, `Tls12`/`Tls13` negotiation, and [`TlsSessionInfo`] inspection.
//! 3. Fail-closed rejection when the peer reports `peer_verified = false`
//!    (while `verify_certificates = true`), when negotiated `TlsVersion` is
//!    below `min_version` (`ERR_HTTP_TLS_VERSION_TOO_LOW`), or on hostname
//!    mismatch (`ERR_HTTP_TLS_HANDSHAKE_FAILED`).
//! 4. Full `wss://` RFC 6455 handshake + text/binary/ping/pong/close frame
//!    round-trip over [`TlsConnector`] / [`TlsAcceptor`] and fail-closed
//!    rejection without TLS.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use core::convert::Infallible;
use core::future::poll_fn;
use core::pin::Pin;
use core::task::{Context, Poll};
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use bytes::Bytes;
use forge_foundation::{ForgeError, Result};
use forge_http::{
    AsyncTlsStream, ERR_HTTP_CLIENT, ERR_HTTP_TLS_HANDSHAKE_FAILED, ERR_HTTP_TLS_INVALID_SNI,
    ERR_HTTP_TLS_NOT_CONFIGURED, ERR_HTTP_TLS_VERSION_TOO_LOW, ForgeHttpClient, HttpClientConfig,
    HttpResponse, StatusCode, TlsAcceptor, TlsConfig, TlsConnector, TlsHandshakeFuture,
    TlsSessionInfo, TlsStream, TlsVersion, WsConfig, WsOpcode, accept_websocket_tls,
    connect_websocket_tls, connect_websocket_with_tls, is_ip_literal, sni_extension_hostname,
    validate_sni_hostname,
};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};

const HANDSHAKE_MAGIC: &[u8; 4] = b"FTLS";
static HANDSHAKE_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug)]
struct XorCipherStream {
    tcp: TcpStream,
    tx_key: [u8; 8],
    rx_key: [u8; 8],
    tx_offset: u64,
    rx_offset: u64,
    session: TlsSessionInfo,
}

impl XorCipherStream {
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
        let mix = u8::try_from((offset >> 3).wrapping_mul(31) & 0xFF).unwrap_or(0);
        key[lane] ^ mix ^ 0xA5
    }
}

impl AsyncTlsStream for XorCipherStream {
    fn session_info(&self) -> &TlsSessionInfo {
        &self.session
    }
}

impl AsyncRead for XorCipherStream {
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

impl AsyncWrite for XorCipherStream {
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

fn encode_version(v: TlsVersion) -> u8 {
    match v {
        TlsVersion::Tls12 => 12,
        TlsVersion::Tls13 => 13,
    }
}

fn decode_version(raw: u8) -> Result<TlsVersion> {
    match raw {
        12 => Ok(TlsVersion::Tls12),
        13 => Ok(TlsVersion::Tls13),
        other => Err(ForgeError::new(
            ERR_HTTP_TLS_HANDSHAKE_FAILED,
            format!("unsupported wire TLS version byte {other}"),
        )),
    }
}

fn derive_keys(client_nonce: [u8; 8], server_nonce: [u8; 8]) -> ([u8; 8], [u8; 8]) {
    let mut c2s = [0_u8; 8];
    let mut s2c = [0_u8; 8];
    for idx in 0..8 {
        c2s[idx] = client_nonce[idx] ^ server_nonce[idx].rotate_left(1) ^ 0x3C;
        s2c[idx] = server_nonce[idx] ^ client_nonce[idx].rotate_left(3) ^ 0xC3;
    }
    (c2s, s2c)
}

async fn write_all_raw(stream: &mut TcpStream, mut data: &[u8]) -> Result<()> {
    while !data.is_empty() {
        let n = poll_fn(|cx| Pin::new(&mut *stream).poll_write(cx, data))
            .await
            .map_err(|err| {
                ForgeError::new(ERR_HTTP_TLS_HANDSHAKE_FAILED, "TLS handshake write failed")
                    .with_source(err)
            })?;
        if n == 0 {
            return Err(ForgeError::new(
                ERR_HTTP_TLS_HANDSHAKE_FAILED,
                "TLS handshake write returned zero bytes",
            ));
        }
        data = &data[n..];
    }
    poll_fn(|cx| Pin::new(&mut *stream).poll_flush(cx))
        .await
        .map_err(|err| {
            ForgeError::new(ERR_HTTP_TLS_HANDSHAKE_FAILED, "TLS handshake flush failed")
                .with_source(err)
        })
}

async fn read_exact_raw(stream: &mut TcpStream, out: &mut [u8]) -> Result<()> {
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
        .map_err(|err| {
            ForgeError::new(ERR_HTTP_TLS_HANDSHAKE_FAILED, "TLS handshake read failed")
                .with_source(err)
        })?;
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

async fn read_len_prefixed_string(stream: &mut TcpStream) -> Result<String> {
    let mut len_bytes = [0_u8; 2];
    read_exact_raw(stream, &mut len_bytes).await?;
    let len = usize::from(u16::from_be_bytes(len_bytes));
    let mut raw = vec![0_u8; len];
    if len > 0 {
        read_exact_raw(stream, &mut raw).await?;
    }
    String::from_utf8(raw).map_err(|err| {
        ForgeError::new(
            ERR_HTTP_TLS_HANDSHAKE_FAILED,
            "invalid UTF-8 in loopback TLS handshake field",
        )
        .with_source(err)
    })
}

fn push_len_prefixed(out: &mut Vec<u8>, value: &str) -> Result<()> {
    let len = u16::try_from(value.len()).map_err(|_| {
        ForgeError::new(
            ERR_HTTP_TLS_HANDSHAKE_FAILED,
            "loopback TLS handshake field exceeds u16 length",
        )
    })?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(value.as_bytes());
    Ok(())
}

#[derive(Debug, Clone)]
struct TestTlsConnector;

impl TlsConnector for TestTlsConnector {
    fn connect<'a>(
        &'a self,
        mut stream: TcpStream,
        server_name: &'a str,
        config: &'a TlsConfig,
    ) -> TlsHandshakeFuture<'a> {
        let server_name = server_name.to_owned();
        let config = config.clone();
        Box::pin(async move {
            let seq = HANDSHAKE_SEQ.fetch_add(1, Ordering::Relaxed);
            let client_nonce = seq.wrapping_mul(0x9E37_79B9_7F4A_7C15).to_be_bytes();
            let alpn_joined = config.alpn_protocols.join(",");

            let mut hello = Vec::with_capacity(64);
            hello.extend_from_slice(HANDSHAKE_MAGIC);
            hello.push(encode_version(config.min_version));
            hello.extend_from_slice(&client_nonce);
            push_len_prefixed(&mut hello, &server_name)?;
            push_len_prefixed(&mut hello, &alpn_joined)?;
            write_all_raw(&mut stream, &hello).await?;

            let mut header = [0_u8; 14];
            read_exact_raw(&mut stream, &mut header).await?;
            if &header[0..4] != HANDSHAKE_MAGIC {
                return Err(ForgeError::new(
                    ERR_HTTP_TLS_HANDSHAKE_FAILED,
                    "invalid loopback TLS ServerHello magic",
                ));
            }
            let negotiated_version = decode_version(header[4])?;
            let peer_verified = header[5] != 0;
            let mut server_nonce = [0_u8; 8];
            server_nonce.copy_from_slice(&header[6..14]);

            let negotiated_server_name = read_len_prefixed_string(&mut stream).await?;
            let alpn_str = read_len_prefixed_string(&mut stream).await?;
            let cipher_suite = read_len_prefixed_string(&mut stream).await?;

            let negotiated_alpn = if alpn_str.is_empty() {
                None
            } else {
                Some(alpn_str)
            };

            let (c2s, s2c) = derive_keys(client_nonce, server_nonce);
            let session = TlsSessionInfo::new(
                negotiated_version,
                cipher_suite,
                negotiated_alpn,
                negotiated_server_name,
                peer_verified,
            );

            Ok(TlsStream::new(XorCipherStream::new(
                stream, c2s, s2c, session,
            )))
        })
    }
}

#[derive(Debug, Clone)]
struct TestTlsAcceptor {
    offered_version: TlsVersion,
    peer_verified: bool,
    supported_alpn: Vec<String>,
    server_name_override: Option<String>,
}

impl TestTlsAcceptor {
    fn tls13_verified() -> Self {
        Self {
            offered_version: TlsVersion::Tls13,
            peer_verified: true,
            supported_alpn: vec![String::from("http/1.1")],
            server_name_override: None,
        }
    }

    const fn with_offered_version(mut self, version: TlsVersion) -> Self {
        self.offered_version = version;
        self
    }

    const fn with_peer_verified(mut self, verified: bool) -> Self {
        self.peer_verified = verified;
        self
    }

    fn with_server_name_override(mut self, name: impl Into<String>) -> Self {
        self.server_name_override = Some(name.into());
        self
    }
}

impl TlsAcceptor for TestTlsAcceptor {
    fn accept<'a>(
        &'a self,
        mut stream: TcpStream,
        _config: &'a TlsConfig,
    ) -> TlsHandshakeFuture<'a> {
        let acceptor = self.clone();
        Box::pin(async move {
            let mut header = [0_u8; 13];
            read_exact_raw(&mut stream, &mut header).await?;
            if &header[0..4] != HANDSHAKE_MAGIC {
                return Err(ForgeError::new(
                    ERR_HTTP_TLS_HANDSHAKE_FAILED,
                    "invalid loopback TLS ClientHello magic",
                ));
            }
            let _client_min = decode_version(header[4])?;
            let mut client_nonce = [0_u8; 8];
            client_nonce.copy_from_slice(&header[5..13]);

            let client_sni = read_len_prefixed_string(&mut stream).await?;
            let client_alpn_raw = read_len_prefixed_string(&mut stream).await?;

            let negotiated_alpn = client_alpn_raw
                .split(',')
                .filter(|s| !s.is_empty())
                .find(|proto| acceptor.supported_alpn.iter().any(|s| s == proto))
                .map(ToOwned::to_owned);

            let negotiated_name = acceptor.server_name_override.clone().unwrap_or(client_sni);

            let cipher_suite = match acceptor.offered_version {
                TlsVersion::Tls13 => String::from("TLS_AES_256_GCM_SHA384"),
                TlsVersion::Tls12 => String::from("TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"),
            };

            let seq = HANDSHAKE_SEQ.fetch_add(1, Ordering::Relaxed);
            let server_nonce = seq.wrapping_mul(0xBF58_476D_1CE4_E5B9).to_be_bytes();

            let mut resp = Vec::with_capacity(64);
            resp.extend_from_slice(HANDSHAKE_MAGIC);
            resp.push(encode_version(acceptor.offered_version));
            resp.push(u8::from(acceptor.peer_verified));
            resp.extend_from_slice(&server_nonce);
            push_len_prefixed(&mut resp, &negotiated_name)?;
            push_len_prefixed(&mut resp, negotiated_alpn.as_deref().unwrap_or(""))?;
            push_len_prefixed(&mut resp, &cipher_suite)?;
            write_all_raw(&mut stream, &resp).await?;

            let (c2s, s2c) = derive_keys(client_nonce, server_nonce);
            let session = TlsSessionInfo::new(
                acceptor.offered_version,
                cipher_suite,
                negotiated_alpn,
                negotiated_name,
                acceptor.peer_verified,
            );

            Ok(TlsStream::new(XorCipherStream::new(
                stream, s2c, c2s, session,
            )))
        })
    }
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
struct SecureEcho {
    path: String,
    tls_version: String,
    server_name: String,
    alpn: Option<String>,
    body: String,
}

async fn spawn_https_loopback_once(
    acceptor: TestTlsAcceptor,
) -> Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
    let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .map_err(|err| {
            ForgeError::new(ERR_HTTP_CLIENT, "failed to bind TLS listener").with_source(err)
        })?;
    let addr = listener.local_addr().map_err(|err| {
        ForgeError::new(ERR_HTTP_CLIENT, "failed to query TLS listener addr").with_source(err)
    })?;

    let handle = tokio::spawn(async move {
        if let Ok((tcp, _)) = listener.accept().await {
            let server_tls_cfg = TlsConfig::default();
            if let Ok(tls_stream) = acceptor.accept(tcp, &server_tls_cfg).await {
                let session = tls_stream.session_info().clone();
                let io = TokioIo::new(tls_stream);
                let svc = service_fn(move |req: hyper::Request<Incoming>| {
                    let session = session.clone();
                    async move {
                        let req = match forge_http::HttpRequest::from_hyper(req).await {
                            Ok(r) => r,
                            Err(err) => {
                                let resp = HttpResponse::problem_json(&err);
                                return Ok::<hyper::Response<Full<Bytes>>, Infallible>(
                                    resp.into_hyper().unwrap_or_else(|_| {
                                        hyper::Response::new(Full::new(Bytes::new()))
                                    }),
                                );
                            }
                        };
                        let payload = SecureEcho {
                            path: req.uri().to_string(),
                            tls_version: session.protocol_version.to_string(),
                            server_name: session.server_name.clone(),
                            alpn: session.negotiated_alpn.clone(),
                            body: req.body_text().unwrap_or_default().to_owned(),
                        };
                        let resp = HttpResponse::json(StatusCode::OK, &payload)
                            .unwrap_or_else(|e| HttpResponse::problem_json(&e));
                        let hyper_resp = resp
                            .into_hyper()
                            .unwrap_or_else(|_| hyper::Response::new(Full::new(Bytes::new())));
                        Ok::<hyper::Response<Full<Bytes>>, Infallible>(hyper_resp)
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(io, svc)
                    .await;
            }
        }
    });

    Ok((addr, handle))
}

#[tokio::test]
async fn https_without_tls_connector_fails_closed_without_plaintext_downgrade() -> Result<()> {
    let client = ForgeHttpClient::with_defaults();
    let err = client.get("https://127.0.0.1:443/api/secrets").send().await;
    assert!(matches!(
        err,
        Err(ref e) if e.code() == ERR_HTTP_TLS_NOT_CONFIGURED
    ));
    Ok(())
}

#[tokio::test]
async fn https_with_tls_connector_succeeds_and_surfaces_session_info_over_loopback() -> Result<()> {
    let (addr, server_task) = spawn_https_loopback_once(TestTlsAcceptor::tls13_verified()).await?;

    let connector: Arc<dyn TlsConnector> = Arc::new(TestTlsConnector);
    let client = ForgeHttpClient::new(
        HttpClientConfig::new()
            .with_tls_connector(connector)
            .with_tls_config(TlsConfig::new().with_min_version(TlsVersion::Tls12)),
    )?;

    let resp = client
        .post(format!("https://{addr}/api/tls-check?ok=1"))
        .body("encrypted-payload")
        .send()
        .await?;

    assert_eq!(resp.status(), 200);
    let session = resp.tls_session().ok_or_else(|| {
        ForgeError::foundation(690, "expected Some(TlsSessionInfo) on https response")
    })?;
    assert_eq!(session.protocol_version, TlsVersion::Tls13);
    assert_eq!(session.cipher_suite, "TLS_AES_256_GCM_SHA384");
    assert_eq!(session.negotiated_alpn.as_deref(), Some("http/1.1"));
    assert_eq!(session.server_name, "127.0.0.1");
    assert!(session.peer_verified);

    let echo: SecureEcho = resp.json()?;
    assert_eq!(echo.path, "/api/tls-check?ok=1");
    assert_eq!(echo.tls_version, "TLSv1.3");
    assert_eq!(echo.server_name, "127.0.0.1");
    assert_eq!(echo.alpn.as_deref(), Some("http/1.1"));
    assert_eq!(echo.body, "encrypted-payload");

    let _ = server_task.await;
    Ok(())
}

#[tokio::test]
async fn https_fails_closed_on_unverified_peer_low_tls_version_and_hostname_mismatch() -> Result<()>
{
    let connector: Arc<dyn TlsConnector> = Arc::new(TestTlsConnector);

    // 1. peer_verified = false while verify_certificates = true -> ERR_HTTP_TLS_HANDSHAKE_FAILED
    let (unverified_addr, task1) =
        spawn_https_loopback_once(TestTlsAcceptor::tls13_verified().with_peer_verified(false))
            .await?;
    let strict_client = ForgeHttpClient::with_defaults().with_tls_connector(Arc::clone(&connector));
    let err1 = strict_client
        .get(format!("https://{unverified_addr}/untrusted"))
        .send()
        .await;
    assert!(matches!(
        err1,
        Err(ref e) if e.code() == ERR_HTTP_TLS_HANDSHAKE_FAILED
    ));
    let _ = task1.await;

    // 2. Peer negotiates TLS 1.2 while client requires min_version = TLS 1.3 -> ERR_HTTP_TLS_VERSION_TOO_LOW
    let (tls12_addr, task2) = spawn_https_loopback_once(
        TestTlsAcceptor::tls13_verified().with_offered_version(TlsVersion::Tls12),
    )
    .await?;
    let tls13_only = ForgeHttpClient::with_defaults()
        .with_tls_connector(Arc::clone(&connector))
        .with_tls_config(TlsConfig::new().with_min_version(TlsVersion::Tls13));
    let err2 = tls13_only
        .get(format!("https://{tls12_addr}/tls13-only"))
        .send()
        .await;
    assert!(matches!(
        err2,
        Err(ref e) if e.code() == ERR_HTTP_TLS_VERSION_TOO_LOW
    ));
    let _ = task2.await;

    // 3. Peer returns mismatched server_name while verify_hostname = true -> ERR_HTTP_TLS_HANDSHAKE_FAILED
    let (mismatch_addr, task3) = spawn_https_loopback_once(
        TestTlsAcceptor::tls13_verified().with_server_name_override("evil.example"),
    )
    .await?;
    let err3 = strict_client
        .get(format!("https://{mismatch_addr}/mismatch"))
        .send()
        .await;
    assert!(matches!(
        err3,
        Err(ref e) if e.code() == ERR_HTTP_TLS_HANDSHAKE_FAILED
    ));
    let _ = task3.await;

    Ok(())
}

#[tokio::test]
async fn wss_websocket_roundtrip_over_tls_and_fail_closed_without_tls() -> Result<()> {
    // 1. Calling wss:// without a TlsConnector fails closed immediately.
    let unconfigured = connect_websocket_with_tls(
        "wss://127.0.0.1:443/ws/chat",
        WsConfig::client(),
        None,
        None,
    )
    .await;
    assert!(matches!(
        unconfigured,
        Err(ref e) if e.code() == ERR_HTTP_TLS_NOT_CONFIGURED
    ));

    // 2. Full wss:// RFC 6455 handshake + text/binary/ping/pong/close round-trip over 127.0.0.1:0.
    let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .map_err(|err| {
            ForgeError::new(ERR_HTTP_CLIENT, "bind wss listener failed").with_source(err)
        })?;
    let addr = listener.local_addr().map_err(|err| {
        ForgeError::new(ERR_HTTP_CLIENT, "wss local_addr failed").with_source(err)
    })?;

    let acceptor = TestTlsAcceptor::tls13_verified();
    let server_task = tokio::spawn(async move {
        if let Ok((tcp, _)) = listener.accept().await
            && let Ok((req, mut ws)) =
                accept_websocket_tls(tcp, &acceptor, &TlsConfig::default(), WsConfig::server())
                    .await
        {
            assert_eq!(req.path(), "/ws/secure");
            while let Ok(Some(frame)) = ws.recv_frame().await {
                match frame.opcode {
                    WsOpcode::Text => {
                        let text = frame.as_text().unwrap_or("");
                        let _ = ws.send_text(format!("tls-echo:{text}")).await;
                    }
                    WsOpcode::Binary => {
                        let mut echoed = frame.payload;
                        echoed.reverse();
                        let _ = ws.send_binary(echoed).await;
                    }
                    WsOpcode::Ping => {
                        let _ = ws.send_pong(frame.payload).await;
                    }
                    WsOpcode::Close => {
                        let _ = ws.send_close(Some(1000), "tls-bye").await;
                        break;
                    }
                    WsOpcode::Pong | WsOpcode::Continuation => {}
                }
            }
        }
    });

    let connector = TestTlsConnector;
    let url = format!("wss://{addr}/ws/secure");
    let mut client = connect_websocket_tls(
        &url,
        WsConfig::client(),
        &connector,
        &TlsConfig::new().with_min_version(TlsVersion::Tls13),
    )
    .await?;

    assert_eq!(client.tls_session().protocol_version, TlsVersion::Tls13);
    assert!(client.tls_session().peer_verified);
    assert_eq!(
        client.tls_session().negotiated_alpn.as_deref(),
        Some("http/1.1")
    );

    // Text frame
    client.send_text("hello-wss").await?;
    let text_reply = client
        .recv_frame()
        .await?
        .ok_or_else(|| ForgeError::foundation(691, "expected text echo frame"))?;
    assert_eq!(text_reply.opcode, WsOpcode::Text);
    assert_eq!(text_reply.as_text()?, "tls-echo:hello-wss");

    // Binary frame
    client.send_binary(vec![1_u8, 2, 3, 4]).await?;
    let bin_reply = client
        .recv_frame()
        .await?
        .ok_or_else(|| ForgeError::foundation(692, "expected binary echo frame"))?;
    assert_eq!(bin_reply.opcode, WsOpcode::Binary);
    assert_eq!(bin_reply.payload, vec![4_u8, 3, 2, 1]);

    // Ping -> Pong
    client.send_ping(b"heartbeat".to_vec()).await?;
    let pong_reply = client
        .recv_frame()
        .await?
        .ok_or_else(|| ForgeError::foundation(693, "expected pong frame"))?;
    assert_eq!(pong_reply.opcode, WsOpcode::Pong);
    assert_eq!(pong_reply.payload, b"heartbeat");

    // Close handshake
    client.send_close(Some(1000), "done").await?;
    let close_reply = client
        .recv_frame()
        .await?
        .ok_or_else(|| ForgeError::foundation(694, "expected close frame"))?;
    assert_eq!(close_reply.opcode, WsOpcode::Close);
    assert_eq!(close_reply.close_info()?, Some((1000, "tls-bye")));

    let _ = server_task.await;
    Ok(())
}

#[test]
fn sni_validation_handles_dns_ip_literals_and_rejects_malformed_inputs() -> Result<()> {
    assert_eq!(
        validate_sni_hostname("Service.Forge.Local")?,
        "service.forge.local"
    );
    assert_eq!(validate_sni_hostname("127.0.0.1")?, "127.0.0.1");
    assert_eq!(validate_sni_hostname("[::1]")?, "::1");
    assert!(is_ip_literal("127.0.0.1"));
    assert_eq!(sni_extension_hostname("127.0.0.1")?, None);
    assert_eq!(
        sni_extension_hostname("Service.Forge.Local")?,
        Some(String::from("service.forge.local"))
    );

    for invalid in ["", "bad\r\nhost", "has space", "-bad.local", "a..b"] {
        assert!(matches!(
            validate_sni_hostname(invalid),
            Err(ref e) if e.code() == ERR_HTTP_TLS_INVALID_SNI
        ));
    }
    Ok(())
}
