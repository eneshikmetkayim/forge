//! Phase 18B End-to-End Loopback Integration Tests (`127.0.0.1:0`).
//!
//! Exercises over real local TCP and HTTP/1.1 loopback connections:
//! 1. Pure-safe RFC 6455 WebSocket server + client handshake (`101 Switching
//!    Protocols` + RFC 6455 Section 1.3 key derivation), masked `Text` echo,
//!    16-bit `Binary` round-trip, `Ping` -> `Pong`, strict server-side
//!    rejection of unmasked client frames, and graceful `Close`.
//! 2. Real HTTP `POST /upload` with RFC 7578 `multipart/form-data` (text
//!    metadata fields + verbatim binary file upload + limit-exceeded and
//!    missing-closing-boundary rejections).
//! 3. Real HTTP `GET` and `HEAD` path-traversal-hardened static file serving
//!    from an isolated temp directory (cleaned up on drop): `200 OK` with
//!    exact MIME + `ETag` + `Cache-Control`, `If-None-Match` -> `304 Not
//!    Modified`, directory `index.html` resolution, and strict rejection of
//!    `/../../etc/passwd`, `/%2e%2e/secret.txt`, `/..%5csecret.txt`, and raw
//!    `/\..` backslash traversal payloads.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use core::future::poll_fn;
use core::pin::Pin;
use core::task::Poll;
use std::error::Error;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use forge_foundation::{ForgeError, Result as ForgeResult};
use forge_http::client::send_http1_request;
use forge_http::{
    ERR_HTTP_MULTIPART_INVALID, ERR_HTTP_PAYLOAD_TOO_LARGE, ERR_HTTP_WEBSOCKET_PROTOCOL,
    HttpRequest, HttpResponse, Method, MultipartLimits, ProblemDetails, StatusCode, WsConfig,
    WsFrame, WsOpcode, accept_websocket, compute_accept_key, connect_websocket,
    parse_multipart_request,
};
use forge_web::{
    ERR_WEB_PATH_TRAVERSAL, RequestContext, StaticFilesConfig, WebAppBuilder,
    resolve_safe_static_path,
};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};

static TEMP_DIR_COUNTER: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(label: &str) -> Result<Self, Box<dyn Error>> {
        let seq = TEMP_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "forge-p18b-e2e-{label}-{}-{seq}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir)?;
        Ok(Self { path: dir })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct UploadPartSummary {
    name: String,
    filename: Option<String>,
    content_type: Option<String>,
    byte_len: usize,
    text: Option<String>,
    bytes: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct UploadResponse {
    part_count: usize,
    parts: Vec<UploadPartSummary>,
}

async fn handle_multipart_upload(ctx: RequestContext) -> ForgeResult<HttpResponse> {
    let limits = MultipartLimits::new(3, 4096, 64);
    let parsed = parse_multipart_request(ctx.request(), &limits)?;
    let parts = parsed
        .into_iter()
        .map(|part| {
            let text = if part.filename.is_none() {
                core::str::from_utf8(&part.body).ok().map(ToOwned::to_owned)
            } else {
                None
            };
            UploadPartSummary {
                name: part.name,
                filename: part.filename,
                content_type: part.content_type,
                byte_len: part.body.len(),
                text,
                bytes: part.body,
            }
        })
        .collect::<Vec<_>>();

    let payload = UploadResponse {
        part_count: parts.len(),
        parts,
    };
    HttpResponse::json(StatusCode::CREATED, &payload)
}

async fn send_raw_tcp_http(addr: SocketAddr, raw_request: &[u8]) -> Result<String, Box<dyn Error>> {
    let mut stream = TcpStream::connect(addr).await?;
    let mut remaining = raw_request;
    while !remaining.is_empty() {
        let written = poll_fn(|cx| Pin::new(&mut stream).poll_write(cx, remaining)).await?;
        remaining = &remaining[written..];
    }
    poll_fn(|cx| Pin::new(&mut stream).poll_flush(cx)).await?;

    let mut response = Vec::new();
    let mut buf = [0_u8; 2048];
    loop {
        let read = poll_fn(|cx| {
            let mut read_buf = ReadBuf::new(&mut buf);
            match Pin::new(&mut stream).poll_read(cx, &mut read_buf) {
                Poll::Ready(Ok(())) => Poll::Ready(Ok(read_buf.filled().len())),
                Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
                Poll::Pending => Poll::Pending,
            }
        })
        .await?;
        if read == 0 {
            break;
        }
        response.extend_from_slice(&buf[..read]);
        if response.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    Ok(String::from_utf8_lossy(&response).into_owned())
}

#[tokio::test]
async fn e2e_rfc6455_websocket_loopback_handshake_echo_ping_unmasked_reject_and_close()
-> Result<(), Box<dyn Error>> {
    // Official RFC 6455 Section 1.3 handshake test vector
    assert_eq!(
        compute_accept_key("dGhlIHNhbXBsZSBub25jZQ=="),
        "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
    );

    let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0))).await?;
    let addr = listener.local_addr()?;

    // Server handles 2 sequential loopback WebSocket connections:
    //  - Conn 1: masked Text echo, Binary round-trip, Ping -> Pong, graceful Close
    //  - Conn 2: strictly rejects an unmasked client frame with ERR_HTTP_WEBSOCKET_PROTOCOL
    let server_task = tokio::spawn(async move {
        // Connection 1: normal bidirectional session
        let (stream_1, _) = listener
            .accept()
            .await
            .map_err(|err| ForgeError::foundation(790, err.to_string()))?;
        let (upgrade_req, mut ws_1) = accept_websocket(stream_1, WsConfig::server()).await?;
        assert_eq!(upgrade_req.path(), "/ws/echo");

        while let Some(frame) = ws_1.recv_frame().await? {
            match frame.opcode {
                WsOpcode::Text => {
                    let msg = frame.as_text()?;
                    ws_1.send_text(format!("echo:{msg}")).await?;
                }
                WsOpcode::Binary => {
                    let mut reversed = frame.payload;
                    reversed.reverse();
                    ws_1.send_binary(reversed).await?;
                }
                WsOpcode::Ping => {
                    ws_1.send_pong(frame.payload).await?;
                }
                WsOpcode::Close => {
                    let info = frame.close_info()?;
                    assert_eq!(info, Some((1000, "client-done")));
                    ws_1.send_close(Some(1000), "server-ack").await?;
                    break;
                }
                _ => {}
            }
        }

        // Connection 2: unmasked client frame MUST be rejected per RFC 6455 Section 5.1
        let (stream_2, _) = listener
            .accept()
            .await
            .map_err(|err| ForgeError::foundation(791, err.to_string()))?;
        let (_req_2, mut ws_2) = accept_websocket(stream_2, WsConfig::server()).await?;
        let unmasked_result = ws_2.recv_frame().await;
        let err = unmasked_result.err().ok_or_else(|| {
            ForgeError::foundation(792, "expected server to reject unmasked client frame")
        })?;
        assert_eq!(err.code(), ERR_HTTP_WEBSOCKET_PROTOCOL);

        Ok::<(), ForgeError>(())
    });

    // Client connection 1
    let mut client_1 = connect_websocket(addr, "/ws/echo", WsConfig::client()).await?;

    // Masked Text echo
    client_1.send_text("hello-forge-18b").await?;
    let text_reply = client_1
        .recv_frame()
        .await?
        .ok_or("expected echoed Text frame")?;
    assert_eq!(text_reply.opcode, WsOpcode::Text);
    assert_eq!(text_reply.as_text()?, "echo:hello-forge-18b");

    // 16-bit Binary round-trip (512 bytes covering all 0x00..=0xFF values twice)
    let binary_in: Vec<u8> = (0..512_usize)
        .map(|i| u8::try_from(i & 0xFF).unwrap_or(0))
        .collect();
    let mut expected_out = binary_in.clone();
    expected_out.reverse();
    client_1.send_binary(binary_in).await?;
    let bin_reply = client_1
        .recv_frame()
        .await?
        .ok_or("expected echoed Binary frame")?;
    assert_eq!(bin_reply.opcode, WsOpcode::Binary);
    assert_eq!(bin_reply.payload, expected_out);

    // Ping -> Pong
    client_1.send_ping(b"forge-heartbeat-42".to_vec()).await?;
    let pong_reply = client_1
        .recv_frame()
        .await?
        .ok_or("expected Pong control frame")?;
    assert_eq!(pong_reply.opcode, WsOpcode::Pong);
    assert_eq!(pong_reply.payload, b"forge-heartbeat-42");

    // Graceful Close handshake
    client_1.send_close(Some(1000), "client-done").await?;
    let close_reply = client_1
        .recv_frame()
        .await?
        .ok_or("expected Close control frame")?;
    assert_eq!(close_reply.opcode, WsOpcode::Close);
    assert_eq!(close_reply.close_info()?, Some((1000, "server-ack")));
    drop(client_1);

    // Client connection 2: intentionally send an unmasked client frame
    let mut client_2 = connect_websocket(addr, "/ws/echo", WsConfig::client()).await?;
    client_2
        .send_raw_frame(&WsFrame::text("unmasked-violation"), None)
        .await?;
    drop(client_2);

    server_task.await??;
    Ok(())
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn e2e_multipart_upload_and_static_file_serving_with_etag_and_traversal_defense()
-> Result<(), Box<dyn Error>> {
    // Isolated temporary directory tree cleaned up automatically on drop.
    let sandbox = TempDirGuard::new("web")?;
    let public_dir = sandbox.path().join("public");
    let assets_dir = public_dir.join("assets");
    std::fs::create_dir_all(&assets_dir)?;

    // Secret file placed OUTSIDE `public/` to verify containment!
    std::fs::write(sandbox.path().join("secret.txt"), b"SENSITIVE-OUTSIDE-ROOT")?;

    let index_html = b"<!doctype html><h1>FORGE Static</h1>";
    let app_js = b"export const version = '18B';\n";
    let styles_css = b"body { font-family: sans-serif; }\n";
    std::fs::write(public_dir.join("index.html"), index_html)?;
    std::fs::write(assets_dir.join("app.js"), app_js)?;
    std::fs::write(assets_dir.join("styles.css"), styles_css)?;

    let static_cfg = StaticFilesConfig::new(&public_dir)
        .with_cache_control("public, max-age=300")
        .with_etag(true);

    let app = WebAppBuilder::new()
        .with_in_memory_telemetry()
        .post("/upload", handle_multipart_upload)
        .with_static_files("/", static_cfg)
        .build()?;

    let running = app.bind(SocketAddr::from(([127, 0, 0, 1], 0))).await?;
    let addr = running.addr();

    // -----------------------------------------------------------------------
    // Part A: Real HTTP POST /upload with RFC 7578 multipart/form-data
    // -----------------------------------------------------------------------
    let boundary = "----ForgeP18BBoundary";
    let binary_png: Vec<u8> = vec![
        0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x01, 0xFE, 0xFF, b'-', b'-',
    ];
    let mut upload_body = Vec::new();
    upload_body.extend_from_slice(
        format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"author\"\r\n\r\nFORGE Engineer\r\n"
        )
        .as_bytes(),
    );
    upload_body.extend_from_slice(
        format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"attachment\"; filename=\"badge.png\"\r\nContent-Type: image/png\r\n\r\n"
        )
        .as_bytes(),
    );
    upload_body.extend_from_slice(&binary_png);
    upload_body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());

    let upload_req = HttpRequest::builder(Method::POST, "/upload")?
        .try_with_header(
            "content-type",
            &format!("multipart/form-data; boundary=\"{boundary}\""),
        )?
        .with_body(upload_body);
    let upload_resp = send_http1_request(addr, upload_req).await?;
    assert_eq!(upload_resp.status(), StatusCode::CREATED);
    let parsed_upload: UploadResponse = upload_resp.json_body()?;
    assert_eq!(parsed_upload.part_count, 2);
    assert_eq!(parsed_upload.parts[0].name, "author");
    assert_eq!(
        parsed_upload.parts[0].text.as_deref(),
        Some("FORGE Engineer")
    );
    assert_eq!(parsed_upload.parts[1].name, "attachment");
    assert_eq!(
        parsed_upload.parts[1].filename.as_deref(),
        Some("badge.png")
    );
    assert_eq!(
        parsed_upload.parts[1].content_type.as_deref(),
        Some("image/png")
    );
    assert_eq!(parsed_upload.parts[1].bytes, binary_png);

    // Multipart limit exceeded (4 parts > max_parts=3) -> 413 Payload Too Large
    let mut excess_parts_body = Vec::new();
    for i in 1..=4 {
        excess_parts_body.extend_from_slice(
            format!(
                "--{boundary}\r\nContent-Disposition: form-data; name=\"f{i}\"\r\n\r\nv{i}\r\n"
            )
            .as_bytes(),
        );
    }
    excess_parts_body.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
    let excess_resp = send_http1_request(
        addr,
        HttpRequest::builder(Method::POST, "/upload")?
            .try_with_header(
                "content-type",
                &format!("multipart/form-data; boundary={boundary}"),
            )?
            .with_body(excess_parts_body),
    )
    .await?;
    assert_eq!(excess_resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
    let excess_prob: ProblemDetails = excess_resp.json_body()?;
    assert_eq!(excess_prob.code, ERR_HTTP_PAYLOAD_TOO_LARGE.to_string());

    // Oversized multipart body (> 4096 bytes) -> 413 Payload Too Large
    let big_field = "A".repeat(4200);
    let oversized_body = format!(
        "--{boundary}\r\nContent-Disposition: form-data; name=\"blob\"\r\n\r\n{big_field}\r\n--{boundary}--\r\n"
    );
    let oversized_resp = send_http1_request(
        addr,
        HttpRequest::builder(Method::POST, "/upload")?
            .try_with_header(
                "content-type",
                &format!("multipart/form-data; boundary={boundary}"),
            )?
            .with_body(oversized_body),
    )
    .await?;
    assert_eq!(oversized_resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
    let oversized_prob: ProblemDetails = oversized_resp.json_body()?;
    assert_eq!(oversized_prob.code, ERR_HTTP_PAYLOAD_TOO_LARGE.to_string());

    // Missing closing `--boundary--` -> 400 Bad Request
    let broken_body = format!(
        "--{boundary}\r\nContent-Disposition: form-data; name=\"broken\"\r\n\r\nmissing-close\r\n"
    );
    let broken_resp = send_http1_request(
        addr,
        HttpRequest::builder(Method::POST, "/upload")?
            .try_with_header(
                "content-type",
                &format!("multipart/form-data; boundary={boundary}"),
            )?
            .with_body(broken_body),
    )
    .await?;
    assert_eq!(broken_resp.status(), StatusCode::BAD_REQUEST);
    let broken_prob: ProblemDetails = broken_resp.json_body()?;
    assert_eq!(broken_prob.code, ERR_HTTP_MULTIPART_INVALID.to_string());

    // -----------------------------------------------------------------------
    // Part B: Real HTTP GET / HEAD static file serving + ETag/304 + Traversal Defense
    // -----------------------------------------------------------------------

    // Directory index resolution (`GET /` -> `index.html`)
    let index_resp = send_http1_request(addr, HttpRequest::get("/")?).await?;
    assert_eq!(index_resp.status(), StatusCode::OK);
    assert_eq!(
        index_resp.header("content-type"),
        Some("text/html; charset=utf-8")
    );
    assert_eq!(
        index_resp.header("cache-control"),
        Some("public, max-age=300")
    );
    assert_eq!(index_resp.body().as_ref(), index_html);
    assert!(index_resp.header("etag").is_some());

    // Static asset GET with exact MIME + ETag
    let js_resp = send_http1_request(addr, HttpRequest::get("/assets/app.js")?).await?;
    assert_eq!(js_resp.status(), StatusCode::OK);
    assert_eq!(
        js_resp.header("content-type"),
        Some("text/javascript; charset=utf-8")
    );
    assert_eq!(js_resp.body().as_ref(), app_js);
    let js_etag = js_resp
        .header("etag")
        .ok_or("missing ETag header on static JS response")?
        .to_owned();

    // HEAD request returns exact headers & ETag with empty body
    let head_resp =
        send_http1_request(addr, HttpRequest::builder(Method::HEAD, "/assets/app.js")?).await?;
    assert_eq!(head_resp.status(), StatusCode::OK);
    assert_eq!(
        head_resp.header("content-type"),
        Some("text/javascript; charset=utf-8")
    );
    assert_eq!(head_resp.header("etag"), Some(js_etag.as_str()));
    assert_eq!(
        head_resp.header("content-length"),
        Some(app_js.len().to_string().as_str())
    );
    assert_eq!(head_resp.body().as_ref(), b"");

    // Repeat GET with matching If-None-Match -> 304 Not Modified (empty body)
    let cond_get = send_http1_request(
        addr,
        HttpRequest::get("/assets/app.js")?.try_with_header("if-none-match", &js_etag)?,
    )
    .await?;
    assert_eq!(cond_get.status(), StatusCode::NOT_MODIFIED);
    assert_eq!(cond_get.header("etag"), Some(js_etag.as_str()));
    assert_eq!(
        cond_get.header("cache-control"),
        Some("public, max-age=300")
    );
    assert_eq!(cond_get.body().as_ref(), b"");

    // Repeat HEAD with matching weak If-None-Match -> 304 Not Modified
    let cond_head = send_http1_request(
        addr,
        HttpRequest::builder(Method::HEAD, "/assets/app.js")?
            .try_with_header("if-none-match", &format!("W/{js_etag}"))?,
    )
    .await?;
    assert_eq!(cond_head.status(), StatusCode::NOT_MODIFIED);
    assert_eq!(cond_head.body().as_ref(), b"");

    // CSS MIME check
    let css_resp = send_http1_request(addr, HttpRequest::get("/assets/styles.css")?).await?;
    assert_eq!(css_resp.status(), StatusCode::OK);
    assert_eq!(
        css_resp.header("content-type"),
        Some("text/css; charset=utf-8")
    );
    assert_eq!(css_resp.body().as_ref(), styles_css);

    // Path traversal attacks over real HTTP/1.1 strictly rejected with 403 Forbidden!
    for attack in [
        "/../../etc/passwd",
        "/%2e%2e/secret.txt",
        "/..%5csecret.txt",
        "/assets/..%2f..%2fsecret.txt",
    ] {
        let resp = send_http1_request(addr, HttpRequest::get(attack)?).await?;
        assert_eq!(
            resp.status(),
            StatusCode::FORBIDDEN,
            "expected 403 Forbidden for traversal attack '{attack}'"
        );
        let prob: ProblemDetails = resp.json_body()?;
        assert_eq!(prob.code, ERR_WEB_PATH_TRAVERSAL.to_string());
        assert!(!resp.body_text()?.contains("SENSITIVE-OUTSIDE-ROOT"));
    }

    // Literal backslash traversal `/..\secret.txt` verified both at resolver AND over raw TCP wire
    assert_eq!(
        resolve_safe_static_path(&public_dir, "/..\\secret.txt", Some("index.html"))
            .err()
            .map(|e| e.code()),
        Some(ERR_WEB_PATH_TRAVERSAL)
    );
    let raw_backslash_resp = send_raw_tcp_http(
        addr,
        format!("GET /..\\secret.txt HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n")
            .as_bytes(),
    )
    .await?;
    assert!(
        raw_backslash_resp.starts_with("HTTP/1.1 400")
            || raw_backslash_resp.starts_with("HTTP/1.1 403"),
        "expected 400 or 403 on raw backslash traversal, got: {raw_backslash_resp}"
    );
    assert!(!raw_backslash_resp.contains("SENSITIVE-OUTSIDE-ROOT"));

    let telemetry = running.telemetry().clone();
    running.shutdown().await?;
    telemetry.shutdown()?;
    Ok(())
}
