//! Phase 31D loopback `127.0.0.1:0` E2E test suite for PostgreSQL Wire Protocol
//! v3.0 production extensions in `frameworks/forge-data`:
//! 1. `SSLRequest` (`80877103` / `0x04D2162F`) TLS upgrade (`'S'` via pluggable
//!    pure-safe [`PgTlsUpgrader`]), fail-closed `'N'` under [`PgSslMode::Require`],
//!    plaintext fallback `'N'` under [`PgSslMode::Prefer`], and invalid reply rejection.
//! 2. `COPY IN` (`CopyInResponse`/`CopyData`/`CopyDone`/`CopyFail`) and bounded
//!    `COPY OUT` (`CopyOutResponse`/`CopyData`/`CopyDone`) streaming including
//!    `CopyFail` clean abort and `max_copy_bytes` OOM rejection.
//! 3. `LISTEN` / `NOTIFY` asynchronous `NotificationResponse` (`'A'`) delivery
//!    both interleaved during queries (`drain_notifications`) and idle polling
//!    (`poll_notification`).

#![forbid(unsafe_code)]

use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use forge_data::{
    ERR_DATA_PG_COPY_FAILED, ERR_DATA_PG_COPY_LIMIT_EXCEEDED, ERR_DATA_PG_PROTOCOL,
    ERR_DATA_PG_TLS_REQUIRED, OID_TEXT, PG_PROTOCOL_VERSION_3_0, PG_SSL_REQUEST_CODE, PgConfig,
    PgConnection, PgIoStream, PgNotification, PgSslMode, PgTlsUpgrader, SqlValue,
};
use forge_foundation::{ErrorCode, ErrorDomain, ForgeError, Result};

const TEST_ERR: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 1998);
const TEST_FIXTURE_PW: &str = "pencil";
const XOR_MASK_KEY: u8 = 0x5A;

fn test_err(msg: impl Into<String>) -> ForgeError {
    ForgeError::new(TEST_ERR, msg)
}

/// Pure-safe symmetric XOR transport simulating a negotiated TLS stream over TCP.
struct MockTlsStream {
    tcp: TcpStream,
    key: u8,
}

impl MockTlsStream {
    const fn new(tcp: TcpStream, key: u8) -> Self {
        Self { tcp, key }
    }
}

impl Read for MockTlsStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.tcp.read(buf)?;
        for byte in &mut buf[..n] {
            *byte ^= self.key;
        }
        Ok(n)
    }
}

impl Write for MockTlsStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let mut encrypted = vec![0_u8; buf.len()];
        for (dst, &src) in encrypted.iter_mut().zip(buf.iter()) {
            *dst = src ^ self.key;
        }
        self.tcp.write(&encrypted)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.tcp.flush()
    }
}

impl PgIoStream for MockTlsStream {
    fn set_read_timeout(&self, dur: Option<Duration>) -> io::Result<()> {
        self.tcp.set_read_timeout(dur)
    }

    fn shutdown_stream(&self) -> io::Result<()> {
        self.tcp.shutdown(Shutdown::Both)
    }
}

struct MockPgTlsUpgrader {
    observed_hosts: Mutex<Vec<String>>,
    upgrades: AtomicUsize,
}

impl MockPgTlsUpgrader {
    fn new() -> Self {
        Self {
            observed_hosts: Mutex::new(Vec::new()),
            upgrades: AtomicUsize::new(0),
        }
    }

    fn upgrades(&self) -> usize {
        self.upgrades.load(Ordering::SeqCst)
    }

    fn hosts(&self) -> Vec<String> {
        self.observed_hosts.lock().map_or_default(|g| g.clone())
    }
}

impl PgTlsUpgrader for MockPgTlsUpgrader {
    fn upgrade(&self, stream: TcpStream, host: &str) -> Result<Box<dyn PgIoStream>> {
        self.upgrades.fetch_add(1, Ordering::SeqCst);
        if let Ok(mut guard) = self.observed_hosts.lock() {
            guard.push(host.to_owned());
        }
        Ok(Box::new(MockTlsStream::new(stream, XOR_MASK_KEY)))
    }
}

#[derive(Clone, Copy)]
enum SslServerBehavior {
    NoSslExpected,
    AcceptTls,
    RejectTls,
    InvalidReply(u8),
}

#[derive(Clone)]
struct ServerBehavior {
    ssl: SslServerBehavior,
    copy_out_chunks: Vec<Vec<u8>>,
    interleaved_notification: Option<PgNotification>,
    async_notification_after_listen: Option<(Duration, PgNotification)>,
}

impl Default for ServerBehavior {
    fn default() -> Self {
        Self {
            ssl: SslServerBehavior::NoSslExpected,
            copy_out_chunks: vec![b"1\talpha\n".to_vec(), b"2\tbeta\n".to_vec()],
            interleaved_notification: None,
            async_notification_after_listen: None,
        }
    }
}

#[derive(Default)]
struct ServerAudit {
    ssl_requests_seen: AtomicUsize,
    copy_in_payload: Mutex<Vec<u8>>,
    copy_fail_reasons: Mutex<Vec<String>>,
}

struct LoopbackPgServer {
    port: u16,
    shutdown: Arc<AtomicBool>,
    audit: Arc<ServerAudit>,
    handle: Option<JoinHandle<()>>,
}

impl LoopbackPgServer {
    fn start(behavior: ServerBehavior) -> Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0")
            .map_err(|err| test_err(format!("bind failed: {err}")))?;
        let port = listener
            .local_addr()
            .map_err(|err| test_err(format!("local_addr failed: {err}")))?
            .port();
        listener
            .set_nonblocking(true)
            .map_err(|err| test_err(format!("set_nonblocking failed: {err}")))?;

        let shutdown = Arc::new(AtomicBool::new(false));
        let audit = Arc::new(ServerAudit::default());
        let bg_shutdown = Arc::clone(&shutdown);
        let bg_audit = Arc::clone(&audit);

        let handle = thread::spawn(move || {
            let mut workers = Vec::new();
            while !bg_shutdown.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let b = behavior.clone();
                        let a = Arc::clone(&bg_audit);
                        workers.push(thread::spawn(move || {
                            let _ = serve_connection(stream, &b, &a);
                        }));
                    }
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
            for worker in workers {
                let _ = worker.join();
            }
        });

        Ok(Self {
            port,
            shutdown,
            audit,
            handle: Some(handle),
        })
    }
}

impl Drop for LoopbackPgServer {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(("127.0.0.1", self.port));
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn write_frame<W: Write + ?Sized>(stream: &mut W, tag: u8, payload: &[u8]) -> Result<()> {
    let total_len = i32::try_from(payload.len() + 4).map_err(|_| test_err("frame overflow"))?;
    let mut frame = Vec::with_capacity(payload.len() + 5);
    frame.push(tag);
    frame.extend_from_slice(&total_len.to_be_bytes());
    frame.extend_from_slice(payload);
    stream
        .write_all(&frame)
        .and_then(|()| stream.flush())
        .map_err(|err| test_err(format!("write_frame failed: {err}")))
}

fn read_frontend_frame<R: Read + ?Sized>(stream: &mut R) -> Result<(u8, Vec<u8>)> {
    let mut hdr = [0_u8; 5];
    stream
        .read_exact(&mut hdr)
        .map_err(|err| test_err(format!("read frontend header failed: {err}")))?;
    let len = usize::try_from(i32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]))
        .map_err(|_| test_err("negative frontend len"))?;
    if len < 4 {
        return Err(test_err("frontend len < 4"));
    }
    let mut payload = vec![0_u8; len - 4];
    if !payload.is_empty() {
        stream
            .read_exact(&mut payload)
            .map_err(|err| test_err(format!("read frontend payload failed: {err}")))?;
    }
    Ok((hdr[0], payload))
}

fn read_startup_packet<R: Read + ?Sized>(stream: &mut R) -> Result<i32> {
    let mut len_buf = [0_u8; 4];
    stream
        .read_exact(&mut len_buf)
        .map_err(|err| test_err(format!("read startup len failed: {err}")))?;
    let len = usize::try_from(i32::from_be_bytes(len_buf))
        .map_err(|_| test_err("negative startup len"))?;
    if len < 8 {
        return Err(test_err("startup packet too short"));
    }
    let mut body = vec![0_u8; len - 4];
    stream
        .read_exact(&mut body)
        .map_err(|err| test_err(format!("read startup body failed: {err}")))?;
    Ok(i32::from_be_bytes([body[0], body[1], body[2], body[3]]))
}

fn send_notification<W: Write + ?Sized>(stream: &mut W, n: &PgNotification) -> Result<()> {
    let mut payload = Vec::new();
    payload.extend_from_slice(&n.process_id.to_be_bytes());
    payload.extend_from_slice(n.channel.as_bytes());
    payload.push(0);
    payload.extend_from_slice(n.payload.as_bytes());
    payload.push(0);
    write_frame(stream, b'A', &payload)
}

fn send_error<W: Write + ?Sized>(stream: &mut W, sqlstate: &str, message: &str) -> Result<()> {
    let mut payload = Vec::new();
    payload.push(b'S');
    payload.extend_from_slice(b"ERROR\0");
    payload.push(b'C');
    payload.extend_from_slice(sqlstate.as_bytes());
    payload.push(0);
    payload.push(b'M');
    payload.extend_from_slice(message.as_bytes());
    payload.push(0);
    payload.push(0);
    write_frame(stream, b'E', &payload)
}

fn send_single_text_row<W: Write + ?Sized>(stream: &mut W, col: &str, value: &str) -> Result<()> {
    let mut row_desc = Vec::new();
    row_desc.extend_from_slice(&1_i16.to_be_bytes());
    row_desc.extend_from_slice(col.as_bytes());
    row_desc.push(0);
    row_desc.extend_from_slice(&0_u32.to_be_bytes());
    row_desc.extend_from_slice(&0_i16.to_be_bytes());
    row_desc.extend_from_slice(&OID_TEXT.to_be_bytes());
    row_desc.extend_from_slice(&(-1_i16).to_be_bytes());
    row_desc.extend_from_slice(&(-1_i32).to_be_bytes());
    row_desc.extend_from_slice(&0_i16.to_be_bytes());
    write_frame(stream, b'T', &row_desc)?;

    let mut data_row = Vec::new();
    data_row.extend_from_slice(&1_i16.to_be_bytes());
    let val_len = i32::try_from(value.len()).map_err(|_| test_err("value too large"))?;
    data_row.extend_from_slice(&val_len.to_be_bytes());
    data_row.extend_from_slice(value.as_bytes());
    write_frame(stream, b'D', &data_row)?;

    write_frame(stream, b'C', b"SELECT 1\0")?;
    write_frame(stream, b'Z', b"I")
}

fn handle_copy_in<S: PgIoStream + ?Sized>(stream: &mut S, audit: &ServerAudit) -> Result<()> {
    write_frame(stream, b'G', &[0, 0, 2, 0, 0, 0, 0])?;
    let mut collected = Vec::new();
    let mut failed_reason: Option<String> = None;
    loop {
        let (ctag, cpayload) = read_frontend_frame(stream)?;
        match ctag {
            b'd' => collected.extend_from_slice(&cpayload),
            b'c' => break,
            b'f' => {
                let reason = core::str::from_utf8(cpayload.strip_suffix(&[0]).unwrap_or(&cpayload))
                    .unwrap_or("")
                    .to_owned();
                failed_reason = Some(reason);
                break;
            }
            other => {
                return Err(test_err(format!("unexpected COPY IN tag {other}")));
            }
        }
    }

    if let Some(reason) = failed_reason {
        if let Ok(mut guard) = audit.copy_fail_reasons.lock() {
            guard.push(reason.clone());
        }
        send_error(stream, "57014", &format!("COPY failed: {reason}"))?;
        write_frame(stream, b'Z', b"I")
    } else {
        let line_count = collected
            .iter()
            .fold(0_usize, |acc, &b| acc + usize::from(b == b'\n'));
        if let Ok(mut guard) = audit.copy_in_payload.lock() {
            *guard = collected;
        }
        let tag = format!("COPY {line_count}\0");
        write_frame(stream, b'C', tag.as_bytes())?;
        write_frame(stream, b'Z', b"I")
    }
}

fn serve_connection(
    mut tcp: TcpStream,
    behavior: &ServerBehavior,
    audit: &ServerAudit,
) -> Result<()> {
    let _ = tcp.set_nonblocking(false);
    let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = tcp.set_write_timeout(Some(Duration::from_secs(5)));

    let first_code = read_startup_packet(&mut tcp)?;
    let mut io_stream: Box<dyn PgIoStream> = if first_code == PG_SSL_REQUEST_CODE {
        audit.ssl_requests_seen.fetch_add(1, Ordering::SeqCst);
        match behavior.ssl {
            SslServerBehavior::AcceptTls => {
                tcp.write_all(b"S")
                    .and_then(|()| tcp.flush())
                    .map_err(|err| test_err(format!("write S failed: {err}")))?;
                let mut tls = Box::new(MockTlsStream::new(tcp, XOR_MASK_KEY));
                let next_code = read_startup_packet(&mut *tls)?;
                if next_code != PG_PROTOCOL_VERSION_3_0 {
                    return Err(test_err("expected StartupMessage v3.0 after TLS upgrade"));
                }
                tls
            }
            SslServerBehavior::RejectTls => {
                tcp.write_all(b"N")
                    .and_then(|()| tcp.flush())
                    .map_err(|err| test_err(format!("write N failed: {err}")))?;
                let next_code = read_startup_packet(&mut tcp)?;
                if next_code != PG_PROTOCOL_VERSION_3_0 {
                    return Err(test_err("expected StartupMessage v3.0 after SSL N"));
                }
                Box::new(tcp)
            }
            SslServerBehavior::InvalidReply(byte) => {
                let _ = tcp.write_all(&[byte]).and_then(|()| tcp.flush());
                return Ok(());
            }
            SslServerBehavior::NoSslExpected => {
                return Err(test_err("unexpected SSLRequest"));
            }
        }
    } else if first_code == PG_PROTOCOL_VERSION_3_0 {
        Box::new(tcp)
    } else {
        return Err(test_err(format!("unexpected startup code {first_code}")));
    };

    write_frame(&mut *io_stream, b'R', &0_i32.to_be_bytes())?;
    let mut bkd = Vec::new();
    bkd.extend_from_slice(&777_i32.to_be_bytes());
    bkd.extend_from_slice(&999_i32.to_be_bytes());
    write_frame(&mut *io_stream, b'K', &bkd)?;
    write_frame(&mut *io_stream, b'Z', b"I")?;

    let mut sent_interleaved = false;

    loop {
        let Ok((tag, payload)) = read_frontend_frame(&mut *io_stream) else {
            break;
        };
        match tag {
            b'X' => break,
            b'Q' => {
                let sql_bytes = payload.strip_suffix(&[0]).unwrap_or(&payload);
                let sql =
                    core::str::from_utf8(sql_bytes).map_err(|_| test_err("invalid UTF-8 query"))?;

                if let Some(ref notif) = behavior.interleaved_notification
                    && !sent_interleaved
                    && sql.contains("SELECT")
                {
                    sent_interleaved = true;
                    send_notification(&mut *io_stream, notif)?;
                }

                if sql.starts_with("COPY ") && sql.contains("FROM STDIN") {
                    handle_copy_in(&mut *io_stream, audit)?;
                } else if sql.starts_with("COPY ") && sql.contains("TO STDOUT") {
                    write_frame(&mut *io_stream, b'H', &[0, 0, 2, 0, 0, 0, 0])?;
                    for chunk in &behavior.copy_out_chunks {
                        write_frame(&mut *io_stream, b'd', chunk)?;
                    }
                    write_frame(&mut *io_stream, b'c', &[])?;
                    let tag = format!("COPY {}\0", behavior.copy_out_chunks.len());
                    write_frame(&mut *io_stream, b'C', tag.as_bytes())?;
                    write_frame(&mut *io_stream, b'Z', b"I")?;
                } else if sql.starts_with("LISTEN ") {
                    write_frame(&mut *io_stream, b'C', b"LISTEN\0")?;
                    write_frame(&mut *io_stream, b'Z', b"I")?;
                    if let Some((delay, ref notif)) = behavior.async_notification_after_listen {
                        thread::sleep(delay);
                        send_notification(&mut *io_stream, notif)?;
                    }
                } else {
                    send_single_text_row(&mut *io_stream, "status", "ok")?;
                }
            }
            _ => {
                return Err(test_err(format!("unexpected frontend tag 0x{tag:02x}")));
            }
        }
    }

    Ok(())
}

#[test]
fn ssl_request_upgrades_via_pluggable_upgrader_and_enforces_require_vs_prefer() -> Result<()> {
    // 1. Server replies 'S' -> PgTlsUpgrader upgrades stream and encrypted queries succeed.
    let tls_server = LoopbackPgServer::start(ServerBehavior {
        ssl: SslServerBehavior::AcceptTls,
        ..ServerBehavior::default()
    })?;
    let upgrader = Arc::new(MockPgTlsUpgrader::new());

    let cfg = PgConfig::new("127.0.0.1", "forge_user", "forge_db")
        .with_port(tls_server.port)
        .with_password(TEST_FIXTURE_PW)
        .with_ssl_mode(PgSslMode::Require)
        .with_tls_upgrader(Arc::clone(&upgrader) as Arc<dyn PgTlsUpgrader>);

    let mut conn = PgConnection::connect(cfg)?;
    assert!(conn.is_tls());
    assert_eq!(upgrader.upgrades(), 1);
    assert_eq!(upgrader.hosts(), vec!["127.0.0.1".to_owned()]);
    assert_eq!(tls_server.audit.ssl_requests_seen.load(Ordering::SeqCst), 1);

    let res = conn.simple_query("SELECT 'encrypted'")?;
    assert_eq!(res.len(), 1);
    assert_eq!(
        res[0].rows()[0].get_by_name("status"),
        Some(&SqlValue::Text("ok".to_owned()))
    );
    conn.close()?;

    // 2. Server replies 'S' but client has no PgTlsUpgrader -> fails closed with ERR_DATA_PG_TLS_REQUIRED.
    let missing_upgrader_cfg = PgConfig::new("127.0.0.1", "forge_user", "forge_db")
        .with_port(tls_server.port)
        .with_ssl_mode(PgSslMode::Require);
    let err = PgConnection::connect(missing_upgrader_cfg).err();
    assert!(matches!(err, Some(e) if e.code() == ERR_DATA_PG_TLS_REQUIRED));

    // 3. Server replies 'N' -> fails closed under Require, falls back to plaintext under Prefer.
    let no_tls_server = LoopbackPgServer::start(ServerBehavior {
        ssl: SslServerBehavior::RejectTls,
        ..ServerBehavior::default()
    })?;

    let req_cfg = PgConfig::new("127.0.0.1", "forge_user", "forge_db")
        .with_port(no_tls_server.port)
        .with_ssl_mode(PgSslMode::Require)
        .with_tls_upgrader(Arc::clone(&upgrader) as Arc<dyn PgTlsUpgrader>);
    let req_err = PgConnection::connect(req_cfg).err();
    assert!(matches!(req_err, Some(e) if e.code() == ERR_DATA_PG_TLS_REQUIRED));

    let prefer_cfg = PgConfig::new("127.0.0.1", "forge_user", "forge_db")
        .with_port(no_tls_server.port)
        .with_ssl_mode(PgSslMode::Prefer)
        .with_tls_upgrader(upgrader as Arc<dyn PgTlsUpgrader>);
    let mut plain_conn = PgConnection::connect(prefer_cfg)?;
    assert!(!plain_conn.is_tls());
    plain_conn.ping()?;
    plain_conn.close()?;

    // 4. Server replies garbage byte -> fails with ERR_DATA_PG_PROTOCOL.
    let bad_ssl_server = LoopbackPgServer::start(ServerBehavior {
        ssl: SslServerBehavior::InvalidReply(b'Z'),
        ..ServerBehavior::default()
    })?;
    let bad_cfg = PgConfig::new("127.0.0.1", "forge_user", "forge_db")
        .with_port(bad_ssl_server.port)
        .with_ssl_mode(PgSslMode::Prefer);
    let bad_err = PgConnection::connect(bad_cfg).err();
    assert!(matches!(bad_err, Some(e) if e.code() == ERR_DATA_PG_PROTOCOL));

    Ok(())
}

#[test]
fn copy_in_copy_out_copy_fail_and_max_copy_bytes_enforcement() -> Result<()> {
    let server = LoopbackPgServer::start(ServerBehavior {
        copy_out_chunks: vec![
            b"1\talpha\n".to_vec(),
            b"2\tbeta\n".to_vec(),
            b"3\tgamma\n".to_vec(),
        ],
        ..ServerBehavior::default()
    })?;

    let cfg = PgConfig::new("127.0.0.1", "forge_user", "forge_db")
        .with_port(server.port)
        .with_max_copy_bytes(1024);
    let mut conn = PgConnection::connect(cfg)?;

    // 1. COPY IN round-trip
    let rows = conn.copy_in(
        "COPY items (id, name) FROM STDIN",
        &[b"1\tfirst\n", b"2\tsecond\n", b"3\tthird\n"],
    )?;
    assert_eq!(rows, 3);
    let stored = server
        .audit
        .copy_in_payload
        .lock()
        .map_or_default(|g| g.clone());
    assert_eq!(stored, b"1\tfirst\n2\tsecond\n3\tthird\n");

    // 2. COPY IN abort via CopyFail on caller error leaves connection healthy
    let failing_chunks: Vec<Result<&[u8]>> = vec![
        Ok(b"10\tpartial\n".as_slice()),
        Err(ForgeError::new(
            ERR_DATA_PG_COPY_FAILED,
            "simulated source stream failure",
        )),
    ];
    let abort_err = conn
        .copy_in_iter("COPY items (id, name) FROM STDIN", failing_chunks)
        .err();
    assert!(matches!(abort_err, Some(e) if e.code() == ERR_DATA_PG_COPY_FAILED));
    let fail_reasons = server
        .audit
        .copy_fail_reasons
        .lock()
        .map_or_default(|g| g.clone());
    assert_eq!(fail_reasons, vec!["simulated source stream failure"]);
    // Connection remains synchronized after CopyFail!
    conn.ping()?;

    // 3. COPY OUT round-trip
    let exported = conn.copy_out("COPY items (id, name) TO STDOUT")?;
    assert_eq!(
        exported,
        vec![
            b"1\talpha\n".to_vec(),
            b"2\tbeta\n".to_vec(),
            b"3\tgamma\n".to_vec()
        ]
    );
    conn.close()?;

    // 4. COPY OUT exceeding max_copy_bytes fails with ERR_DATA_PG_COPY_LIMIT_EXCEEDED
    //    and keeps the connection synchronized.
    let bounded_cfg = PgConfig::new("127.0.0.1", "forge_user", "forge_db")
        .with_port(server.port)
        .with_max_copy_bytes(10);
    let mut bounded_conn = PgConnection::connect(bounded_cfg)?;
    let limit_err = bounded_conn
        .copy_out("COPY items (id, name) TO STDOUT")
        .err();
    assert!(matches!(limit_err, Some(e) if e.code() == ERR_DATA_PG_COPY_LIMIT_EXCEEDED));
    bounded_conn.ping()?;
    bounded_conn.close()?;

    Ok(())
}

#[test]
fn listen_notify_buffers_interleaved_and_polls_async_notifications() -> Result<()> {
    let interleaved = PgNotification {
        process_id: 1001,
        channel: "orders".to_owned(),
        payload: "order:42:created".to_owned(),
    };
    let async_pushed = PgNotification {
        process_id: 2002,
        channel: "orders".to_owned(),
        payload: "order:43:shipped".to_owned(),
    };

    let server = LoopbackPgServer::start(ServerBehavior {
        interleaved_notification: Some(interleaved.clone()),
        async_notification_after_listen: Some((Duration::from_millis(30), async_pushed.clone())),
        ..ServerBehavior::default()
    })?;

    let cfg = PgConfig::new("127.0.0.1", "forge_user", "forge_db").with_port(server.port);
    let mut conn = PgConnection::connect(cfg)?;

    // Interleaved notification arrives during SELECT and is buffered without breaking query decoding.
    let res = conn.simple_query("SELECT 1")?;
    assert_eq!(res.len(), 1);
    assert_eq!(conn.pending_notification_count(), 1);
    let drained = conn.drain_notifications();
    assert_eq!(drained, vec![interleaved]);
    assert_eq!(conn.pending_notification_count(), 0);

    // LISTEN triggers asynchronous server push after 30 ms; poll_notification receives it cleanly.
    let _ = conn.simple_query("LISTEN orders")?;
    let polled = conn.poll_notification(Duration::from_secs(2))?;
    assert_eq!(polled, Some(async_pushed));

    // Polling when idle times out cleanly with Ok(None) without marking connection broken.
    let none = conn.poll_notification(Duration::from_millis(40))?;
    assert_eq!(none, None);
    assert!(!conn.is_broken());
    conn.ping()?;
    conn.close()?;

    Ok(())
}
