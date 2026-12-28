//! Phase 30B wire-level `127.0.0.1:0` loopback TCP E2E test suite for
//! `frameworks/forge-data::pgwire`.
//!
//! Spawns authentic PostgreSQL Wire Protocol v3.0 TCP responders over loopback
//! sockets (`127.0.0.1:0`) and verifies:
//! 1. Full RFC 5802 / RFC 7677 `SCRAM-SHA-256` handshake, tampered server
//!    signature rejection, and default rejection of `AuthenticationCleartextPassword`
//!    (plus opt-in allow).
//! 2. `AuthenticationMD5Password` challenge-response verification.
//! 3. Extended Query parameterized `query()` / `execute()` (`Parse`/`Bind`/
//!    `Describe`/`Execute`/`Sync`) round-tripping `Null`, `Bool`, `I64`, `F64`,
//!    `Text`, `Bytes` (`\xdeadbeef`), `SelectBuilder`, and `CreateTableBuilder`.
//! 4. Structured `ErrorResponse` (`SQLSTATE 23505` + detail + hint) leaving the
//!    connection synchronized at `ReadyForQuery` for subsequent queries.
//! 5. `PgTx` `commit()`, `savepoint()`/`rollback_to_savepoint()`/`release_savepoint()`,
//!    and automatic `ROLLBACK` on `Drop`.
//! 6. Multi-threaded `PgPool` concurrency (`max_connections = 2`, 4 threads),
//!    broken-connection eviction, `Debug` password redaction, and oversized
//!    frame rejection (`> max_frame_bytes`) BEFORE allocation.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use forge_data::pgwire::{compute_pg_md5_password, decode_base64, encode_base64};
use forge_data::{
    CreateTableBuilder, DatabaseHealthStatus, DdlColumnDef, DdlColumnType,
    ERR_DATA_INVALID_IDENTIFIER, ERR_DATA_PG_AUTH, ERR_DATA_PG_FRAME_TOO_LARGE,
    ERR_DATA_PG_POOL_TIMEOUT, ERR_DATA_PG_SERVER_ERROR, Identifier, OID_BOOL, OID_BYTEA,
    OID_FLOAT4, OID_FLOAT8, OID_INT2, OID_INT4, OID_INT8, OID_TEXT, OID_VARCHAR,
    PG_PROTOCOL_VERSION_3_0, PgClientConfig, PgConnection, PgPool, PgPoolConfig,
    PgTransactionStatus, QueryBuilder, SortDirection, SqlDialect, SqlValue,
};
use forge_foundation::{ErrorCode, ErrorDomain, ForgeError, Result};
use forge_security::{
    REDACTED_PLACEHOLDER, SecretString, ct_eq_bytes, hmac_sha256, pbkdf2_hmac_sha256, sha256,
};

const TEST_ERR: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 1999);
const TEST_FIXTURE_PW: &str = "pencil";

fn test_err(msg: impl Into<String>) -> ForgeError {
    ForgeError::new(TEST_ERR, msg)
}

#[derive(Clone, Copy)]
enum AuthMode {
    ScramSha256 { tamper_server_sig: bool },
    Md5 { salt: [u8; 4] },
    Cleartext,
    Trust,
}

#[derive(Clone)]
struct MockServerConfig {
    auth_mode: AuthMode,
    expected_user: String,
    expected_password: String,
    oversized_frame_on_query: bool,
    break_on_sql_contains: Option<String>,
    query_delay: Duration,
}

impl Default for MockServerConfig {
    fn default() -> Self {
        Self {
            auth_mode: AuthMode::ScramSha256 {
                tamper_server_sig: false,
            },
            expected_user: "forge_user".to_owned(),
            expected_password: TEST_FIXTURE_PW.to_owned(),
            oversized_frame_on_query: false,
            break_on_sql_contains: None,
            query_delay: Duration::ZERO,
        }
    }
}

type RecordedExtendedQuery = (String, Vec<Option<Vec<u8>>>);

#[derive(Default)]
struct ServerAuditLog {
    startup_params: Mutex<Vec<Vec<(String, String)>>>,
    simple_queries: Mutex<Vec<String>>,
    extended_queries: Mutex<Vec<RecordedExtendedQuery>>,
    connections_accepted: AtomicUsize,
    terminates_received: AtomicUsize,
}

struct MockPgServer {
    port: u16,
    shutdown: Arc<AtomicBool>,
    audit: Arc<ServerAuditLog>,
    handle: Option<JoinHandle<()>>,
}

impl MockPgServer {
    fn start(config: MockServerConfig) -> Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0")
            .map_err(|err| test_err(format!("failed binding loopback listener: {err}")))?;
        let port = listener
            .local_addr()
            .map_err(|err| test_err(format!("failed reading local_addr: {err}")))?
            .port();
        listener
            .set_nonblocking(true)
            .map_err(|err| test_err(format!("failed setting nonblocking: {err}")))?;

        let shutdown = Arc::new(AtomicBool::new(false));
        let audit = Arc::new(ServerAuditLog::default());

        let bg_shutdown = Arc::clone(&shutdown);
        let bg_audit = Arc::clone(&audit);
        let handle = thread::spawn(move || {
            let mut workers: Vec<JoinHandle<()>> = Vec::new();
            while !bg_shutdown.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let conn_id = bg_audit.connections_accepted.fetch_add(1, Ordering::SeqCst);
                        let cfg = config.clone();
                        let audit_ref = Arc::clone(&bg_audit);
                        let worker = thread::spawn(move || {
                            let _ = handle_client(stream, conn_id, &cfg, &audit_ref);
                        });
                        workers.push(worker);
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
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

impl Drop for MockPgServer {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(("127.0.0.1", self.port));
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn write_backend_frame(stream: &mut TcpStream, tag: u8, payload: &[u8]) -> Result<()> {
    let total_len =
        i32::try_from(payload.len() + 4).map_err(|_| test_err("mock backend frame too large"))?;
    let mut frame = Vec::with_capacity(payload.len() + 5);
    frame.push(tag);
    frame.extend_from_slice(&total_len.to_be_bytes());
    frame.extend_from_slice(payload);
    stream
        .write_all(&frame)
        .and_then(|()| stream.flush())
        .map_err(|err| test_err(format!("mock write failed: {err}")))
}

fn send_ready_for_query(stream: &mut TcpStream, tx_state: u8) -> Result<()> {
    write_backend_frame(stream, b'Z', &[tx_state])
}

fn send_error_response(
    stream: &mut TcpStream,
    severity: &str,
    sqlstate: &str,
    message: &str,
    detail: Option<&str>,
    hint: Option<&str>,
) -> Result<()> {
    let mut payload = Vec::new();
    payload.push(b'S');
    payload.extend_from_slice(severity.as_bytes());
    payload.push(0);
    payload.push(b'C');
    payload.extend_from_slice(sqlstate.as_bytes());
    payload.push(0);
    payload.push(b'M');
    payload.extend_from_slice(message.as_bytes());
    payload.push(0);
    if let Some(d) = detail {
        payload.push(b'D');
        payload.extend_from_slice(d.as_bytes());
        payload.push(0);
    }
    if let Some(h) = hint {
        payload.push(b'H');
        payload.extend_from_slice(h.as_bytes());
        payload.push(0);
    }
    payload.push(0);
    write_backend_frame(stream, b'E', &payload)
}

fn send_command_complete(stream: &mut TcpStream, tag: &str) -> Result<()> {
    let mut payload = tag.as_bytes().to_vec();
    payload.push(0);
    write_backend_frame(stream, b'C', &payload)
}

fn send_row_description(stream: &mut TcpStream, cols: &[(&str, u32)]) -> Result<()> {
    let mut payload = Vec::new();
    let count = i16::try_from(cols.len()).map_err(|_| test_err("too many cols"))?;
    payload.extend_from_slice(&count.to_be_bytes());
    for (name, oid) in cols {
        payload.extend_from_slice(name.as_bytes());
        payload.push(0);
        payload.extend_from_slice(&0_u32.to_be_bytes()); // table_oid
        payload.extend_from_slice(&0_i16.to_be_bytes()); // attr_num
        payload.extend_from_slice(&oid.to_be_bytes()); // type_oid
        payload.extend_from_slice(&(-1_i16).to_be_bytes()); // type_size
        payload.extend_from_slice(&(-1_i32).to_be_bytes()); // type_modifier
        payload.extend_from_slice(&0_i16.to_be_bytes()); // format = text
    }
    write_backend_frame(stream, b'T', &payload)
}

fn send_data_row(stream: &mut TcpStream, fields: &[Option<&[u8]>]) -> Result<()> {
    let mut payload = Vec::new();
    let count = i16::try_from(fields.len()).map_err(|_| test_err("too many fields"))?;
    payload.extend_from_slice(&count.to_be_bytes());
    for field in fields {
        match field {
            None => payload.extend_from_slice(&(-1_i32).to_be_bytes()),
            Some(bytes) => {
                let len = i32::try_from(bytes.len()).map_err(|_| test_err("field too large"))?;
                payload.extend_from_slice(&len.to_be_bytes());
                payload.extend_from_slice(bytes);
            }
        }
    }
    write_backend_frame(stream, b'D', &payload)
}

fn read_frontend_frame(stream: &mut TcpStream) -> Result<(u8, Vec<u8>)> {
    let mut header = [0_u8; 5];
    stream
        .read_exact(&mut header)
        .map_err(|err| test_err(format!("mock read header failed: {err}")))?;
    let tag = header[0];
    let len = i32::from_be_bytes([header[1], header[2], header[3], header[4]]);
    let payload_len = usize::try_from(len - 4).map_err(|_| test_err("bad frontend length"))?;
    let mut payload = vec![0_u8; payload_len];
    stream
        .read_exact(&mut payload)
        .map_err(|err| test_err(format!("mock read payload failed: {err}")))?;
    Ok((tag, payload))
}

fn read_cstr(slice: &[u8], pos: &mut usize) -> Result<String> {
    let rest = &slice[*pos..];
    let nul = rest
        .iter()
        .position(|&b| b == 0)
        .ok_or_else(|| test_err("unterminated cstr"))?;
    let s = core::str::from_utf8(&rest[..nul])
        .map_err(|err| test_err(format!("bad utf8: {err}")))?
        .to_owned();
    *pos += nul + 1;
    Ok(s)
}

fn handle_client(
    mut stream: TcpStream,
    conn_id: usize,
    cfg: &MockServerConfig,
    audit: &ServerAuditLog,
) -> Result<()> {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

    read_startup_message(&mut stream, audit)?;
    if !authenticate_client(&mut stream, conn_id, cfg)? {
        return Ok(());
    }
    send_startup_metadata(&mut stream, conn_id)?;
    run_query_loop(&mut stream, cfg, audit)
}

fn read_startup_message(stream: &mut TcpStream, audit: &ServerAuditLog) -> Result<()> {
    let mut len_buf = [0_u8; 4];
    stream
        .read_exact(&mut len_buf)
        .map_err(|err| test_err(format!("startup len read: {err}")))?;
    let startup_len = usize::try_from(i32::from_be_bytes(len_buf))
        .map_err(|_| test_err("invalid startup len"))?;
    let mut startup_body = vec![0_u8; startup_len.saturating_sub(4)];
    stream
        .read_exact(&mut startup_body)
        .map_err(|err| test_err(format!("startup body read: {err}")))?;

    let proto = i32::from_be_bytes([
        startup_body[0],
        startup_body[1],
        startup_body[2],
        startup_body[3],
    ]);
    if proto != PG_PROTOCOL_VERSION_3_0 {
        return Err(test_err(format!("unexpected protocol version: {proto}")));
    }

    let mut offset = 4_usize;
    let mut params = Vec::new();
    while offset < startup_body.len() && startup_body[offset] != 0 {
        let key = read_cstr(&startup_body, &mut offset)?;
        let val = read_cstr(&startup_body, &mut offset)?;
        params.push((key, val));
    }
    if let Ok(mut guard) = audit.startup_params.lock() {
        guard.push(params);
    }
    Ok(())
}

fn authenticate_client(
    stream: &mut TcpStream,
    conn_id: usize,
    cfg: &MockServerConfig,
) -> Result<bool> {
    match cfg.auth_mode {
        AuthMode::Trust => {
            write_backend_frame(stream, b'R', &0_i32.to_be_bytes())?;
            Ok(true)
        }
        AuthMode::Cleartext => {
            write_backend_frame(stream, b'R', &3_i32.to_be_bytes())?;
            let (tag, payload) = read_frontend_frame(stream)?;
            if tag != b'p' {
                return Err(test_err("expected PasswordMessage"));
            }
            let mut cursor = 0;
            let sent_pw = read_cstr(&payload, &mut cursor)?;
            if sent_pw != cfg.expected_password {
                send_error_response(
                    stream,
                    "FATAL",
                    "28P01",
                    "password authentication failed",
                    None,
                    None,
                )?;
                return Ok(false);
            }
            write_backend_frame(stream, b'R', &0_i32.to_be_bytes())?;
            Ok(true)
        }
        AuthMode::Md5 { salt } => {
            let mut payload = Vec::with_capacity(8);
            payload.extend_from_slice(&5_i32.to_be_bytes());
            payload.extend_from_slice(&salt);
            write_backend_frame(stream, b'R', &payload)?;

            let (tag, resp) = read_frontend_frame(stream)?;
            if tag != b'p' {
                return Err(test_err("expected MD5 PasswordMessage"));
            }
            let mut cursor = 0;
            let sent_hash = read_cstr(&resp, &mut cursor)?;
            let expected_hash = compute_pg_md5_password(
                &cfg.expected_user,
                &SecretString::new(cfg.expected_password.clone()),
                salt,
            );
            if sent_hash != expected_hash {
                send_error_response(
                    stream,
                    "FATAL",
                    "28P01",
                    "MD5 password authentication failed",
                    None,
                    None,
                )?;
                return Ok(false);
            }
            write_backend_frame(stream, b'R', &0_i32.to_be_bytes())?;
            Ok(true)
        }
        AuthMode::ScramSha256 { tamper_server_sig } => {
            authenticate_scram(stream, conn_id, &cfg.expected_password, tamper_server_sig)
        }
    }
}

fn authenticate_scram(
    stream: &mut TcpStream,
    conn_id: usize,
    expected_password: &str,
    tamper_server_sig: bool,
) -> Result<bool> {
    let mut sasl_init = Vec::new();
    sasl_init.extend_from_slice(&10_i32.to_be_bytes());
    sasl_init.extend_from_slice(b"SCRAM-SHA-256\0\0");
    write_backend_frame(stream, b'R', &sasl_init)?;

    let (tag, init_payload) = read_frontend_frame(stream)?;
    if tag != b'p' {
        return Err(test_err("expected SASLInitialResponse"));
    }
    let mut cursor = 0;
    let mech = read_cstr(&init_payload, &mut cursor)?;
    if mech != "SCRAM-SHA-256" {
        return Err(test_err(format!("unexpected SASL mechanism: {mech}")));
    }
    let init_len = i32::from_be_bytes([
        init_payload[cursor],
        init_payload[cursor + 1],
        init_payload[cursor + 2],
        init_payload[cursor + 3],
    ]);
    cursor += 4;
    let init_len_usize = usize::try_from(init_len).map_err(|_| test_err("bad sasl initial len"))?;
    let client_first = core::str::from_utf8(&init_payload[cursor..cursor + init_len_usize])
        .map_err(|_| test_err("invalid utf8 in client_first"))?;
    let client_first_bare = client_first
        .strip_prefix("n,,")
        .ok_or_else(|| test_err("missing gs2 header n,,"))?;
    let client_nonce = client_first_bare
        .split(',')
        .find_map(|p| p.strip_prefix("r="))
        .ok_or_else(|| test_err("missing client nonce"))?;

    let salt = b"test-salt-000000";
    let salt_b64 = encode_base64(salt);
    let iterations = 4096_u32;
    let combined_nonce = format!("{client_nonce}ServerEntropy{conn_id}");
    let server_first = format!("r={combined_nonce},s={salt_b64},i={iterations}");

    let mut cont_payload = Vec::new();
    cont_payload.extend_from_slice(&11_i32.to_be_bytes());
    cont_payload.extend_from_slice(server_first.as_bytes());
    write_backend_frame(stream, b'R', &cont_payload)?;

    let (tag, final_payload) = read_frontend_frame(stream)?;
    if tag != b'p' {
        return Err(test_err("expected SASLResponse"));
    }
    let client_final =
        core::str::from_utf8(&final_payload).map_err(|_| test_err("bad utf8 in client_final"))?;
    let (client_final_wo_proof, proof_b64) = client_final
        .rsplit_once(",p=")
        .ok_or_else(|| test_err("missing ,p= in client_final"))?;
    let client_proof = decode_base64(proof_b64)?;

    let salted_pw = pbkdf2_hmac_sha256(expected_password.as_bytes(), salt, iterations, 32)?;
    let client_key = hmac_sha256(salted_pw.as_slice(), b"Client Key")?;
    let stored_key = sha256(&client_key);
    let server_key = hmac_sha256(salted_pw.as_slice(), b"Server Key")?;

    let auth_message = format!("{client_first_bare},{server_first},{client_final_wo_proof}");
    let client_sig = hmac_sha256(&stored_key, auth_message.as_bytes())?;
    if client_proof.len() != 32 {
        return Err(test_err("invalid client proof length"));
    }
    let mut recovered_client_key = [0_u8; 32];
    for idx in 0..32 {
        recovered_client_key[idx] = client_proof[idx] ^ client_sig[idx];
    }
    let recovered_stored = sha256(&recovered_client_key);
    if !ct_eq_bytes(&recovered_stored, &stored_key) {
        send_error_response(
            stream,
            "FATAL",
            "28P01",
            "SCRAM-SHA-256 authentication failed",
            None,
            None,
        )?;
        return Ok(false);
    }

    let mut server_sig = hmac_sha256(&server_key, auth_message.as_bytes())?;
    if tamper_server_sig {
        server_sig[0] ^= 0xff;
    }
    let server_final = format!("v={}", encode_base64(&server_sig));
    let mut final_frame = Vec::new();
    final_frame.extend_from_slice(&12_i32.to_be_bytes());
    final_frame.extend_from_slice(server_final.as_bytes());
    write_backend_frame(stream, b'R', &final_frame)?;
    write_backend_frame(stream, b'R', &0_i32.to_be_bytes())?;
    Ok(true)
}

fn send_startup_metadata(stream: &mut TcpStream, conn_id: usize) -> Result<()> {
    for (k, v) in [
        ("server_version", "16.4 (FORGE-Mock)"),
        ("client_encoding", "UTF8"),
        ("server_encoding", "UTF8"),
    ] {
        let mut ps = Vec::new();
        ps.extend_from_slice(k.as_bytes());
        ps.push(0);
        ps.extend_from_slice(v.as_bytes());
        ps.push(0);
        write_backend_frame(stream, b'S', &ps)?;
    }

    let mut bkd = Vec::with_capacity(8);
    let pid = i32::try_from(10_000 + conn_id).unwrap_or(10_000);
    bkd.extend_from_slice(&pid.to_be_bytes());
    bkd.extend_from_slice(&0x5a5a_1234_i32.to_be_bytes());
    write_backend_frame(stream, b'K', &bkd)?;
    send_ready_for_query(stream, b'I')
}

fn run_query_loop(
    stream: &mut TcpStream,
    cfg: &MockServerConfig,
    audit: &ServerAuditLog,
) -> Result<()> {
    let mut tx_state: u8 = b'I';
    let mut parsed_sql = String::new();
    let mut bound_params: Vec<Option<Vec<u8>>> = Vec::new();

    loop {
        let Ok((tag, payload)) = read_frontend_frame(stream) else {
            break;
        };
        match tag {
            b'X' => {
                audit.terminates_received.fetch_add(1, Ordering::SeqCst);
                break;
            }
            b'Q' => {
                if !handle_simple_query(stream, &payload, &mut tx_state, cfg, audit)? {
                    break;
                }
            }
            b'P' => {
                let mut cursor = 0;
                let _stmt = read_cstr(&payload, &mut cursor)?;
                parsed_sql = read_cstr(&payload, &mut cursor)?;
                write_backend_frame(stream, b'1', &[])?;
            }
            b'B' => {
                bound_params = parse_bind_params(&payload)?;
                write_backend_frame(stream, b'2', &[])?;
            }
            b'D' => handle_describe_message(stream, &parsed_sql)?,
            b'E' => {
                if !handle_execute_message(stream, &parsed_sql, &bound_params, cfg, audit)? {
                    break;
                }
            }
            b'S' => send_ready_for_query(stream, tx_state)?,
            _ => {}
        }
    }

    Ok(())
}

fn handle_simple_query(
    stream: &mut TcpStream,
    payload: &[u8],
    tx_state: &mut u8,
    cfg: &MockServerConfig,
    audit: &ServerAuditLog,
) -> Result<bool> {
    let mut cursor = 0;
    let sql = read_cstr(payload, &mut cursor)?;
    if let Ok(mut guard) = audit.simple_queries.lock() {
        guard.push(sql.clone());
    }
    if !cfg.query_delay.is_zero() {
        thread::sleep(cfg.query_delay);
    }
    if cfg.oversized_frame_on_query {
        let huge = 100_000_000_i32.to_be_bytes();
        let _ = stream.write_all(&[b'D', huge[0], huge[1], huge[2], huge[3]]);
        let _ = stream.flush();
        return Ok(false);
    }
    if let Some(needle) = &cfg.break_on_sql_contains
        && sql.contains(needle)
    {
        return Ok(false);
    }

    let trimmed = sql.trim();
    if trimmed.eq_ignore_ascii_case("BEGIN") {
        *tx_state = b'T';
        send_command_complete(stream, "BEGIN")?;
    } else if trimmed.eq_ignore_ascii_case("COMMIT") {
        *tx_state = b'I';
        send_command_complete(stream, "COMMIT")?;
    } else if trimmed.eq_ignore_ascii_case("ROLLBACK") {
        *tx_state = b'I';
        send_command_complete(stream, "ROLLBACK")?;
    } else if trimmed.to_ascii_uppercase().starts_with("SAVEPOINT ") {
        send_command_complete(stream, "SAVEPOINT")?;
    } else if trimmed
        .to_ascii_uppercase()
        .starts_with("ROLLBACK TO SAVEPOINT ")
    {
        send_command_complete(stream, "ROLLBACK")?;
    } else if trimmed
        .to_ascii_uppercase()
        .starts_with("RELEASE SAVEPOINT ")
    {
        send_command_complete(stream, "RELEASE")?;
    } else if trimmed.eq_ignore_ascii_case("SELECT 1") {
        send_row_description(stream, &[("?column?", OID_INT4)])?;
        send_data_row(stream, &[Some(b"1")])?;
        send_command_complete(stream, "SELECT 1")?;
    } else {
        send_command_complete(stream, "SELECT 0")?;
    }
    send_ready_for_query(stream, *tx_state)?;
    Ok(true)
}

fn parse_bind_params(payload: &[u8]) -> Result<Vec<Option<Vec<u8>>>> {
    let mut cursor = 0;
    let _portal = read_cstr(payload, &mut cursor)?;
    let _stmt = read_cstr(payload, &mut cursor)?;
    let fmt_cnt =
        usize::try_from(i16::from_be_bytes([payload[cursor], payload[cursor + 1]])).unwrap_or(0);
    cursor += 2 + fmt_cnt * 2;
    let param_cnt =
        usize::try_from(i16::from_be_bytes([payload[cursor], payload[cursor + 1]])).unwrap_or(0);
    cursor += 2;
    let mut params = Vec::with_capacity(param_cnt);
    for _ in 0..param_cnt {
        let plen = i32::from_be_bytes([
            payload[cursor],
            payload[cursor + 1],
            payload[cursor + 2],
            payload[cursor + 3],
        ]);
        cursor += 4;
        if plen == -1 {
            params.push(None);
        } else {
            let ulen = usize::try_from(plen).unwrap_or(0);
            params.push(Some(payload[cursor..cursor + ulen].to_vec()));
            cursor += ulen;
        }
    }
    Ok(params)
}

fn handle_describe_message(stream: &mut TcpStream, parsed_sql: &str) -> Result<()> {
    if parsed_sql.contains("DUPLICATE_EMAIL") {
        write_backend_frame(stream, b'n', &[])
    } else if parsed_sql.starts_with("SELECT ALL_TYPES") {
        send_row_description(
            stream,
            &[
                ("v_null", OID_TEXT),
                ("v_bool", OID_BOOL),
                ("v_int2", OID_INT2),
                ("v_int4", OID_INT4),
                ("v_int8", OID_INT8),
                ("v_float4", OID_FLOAT4),
                ("v_float8", OID_FLOAT8),
                ("v_text", OID_VARCHAR),
                ("v_blob", OID_BYTEA),
            ],
        )
    } else if parsed_sql.starts_with("SELECT \"id\", \"email\" FROM \"users\"") {
        send_row_description(stream, &[("id", OID_INT8), ("email", OID_TEXT)])
    } else if parsed_sql.starts_with("SELECT ") {
        send_row_description(stream, &[("value", OID_INT8)])
    } else {
        write_backend_frame(stream, b'n', &[])
    }
}

fn handle_execute_message(
    stream: &mut TcpStream,
    parsed_sql: &str,
    bound_params: &[Option<Vec<u8>>],
    cfg: &MockServerConfig,
    audit: &ServerAuditLog,
) -> Result<bool> {
    if let Ok(mut guard) = audit.extended_queries.lock() {
        guard.push((parsed_sql.to_owned(), bound_params.to_vec()));
    }
    if !cfg.query_delay.is_zero() {
        thread::sleep(cfg.query_delay);
    }
    if let Some(needle) = &cfg.break_on_sql_contains
        && parsed_sql.contains(needle)
    {
        return Ok(false);
    }

    if parsed_sql.contains("DUPLICATE_EMAIL") {
        send_error_response(
            stream,
            "ERROR",
            "23505",
            "duplicate key value violates unique constraint \"users_email_key\"",
            Some("Key (email)=(alice@forge.dev) already exists."),
            Some("Use ON CONFLICT DO UPDATE to upsert existing records."),
        )?;
    } else if parsed_sql.starts_with("SELECT ALL_TYPES") {
        let p = |idx: usize| bound_params.get(idx).and_then(|o| o.as_deref());
        send_data_row(
            stream,
            &[
                p(0),
                p(1),
                Some(b"12"),
                Some(b"3456"),
                p(2),
                Some(b"1.5"),
                p(3),
                p(4),
                p(5),
            ],
        )?;
        send_command_complete(stream, "SELECT 1")?;
    } else if parsed_sql.starts_with("SELECT \"id\", \"email\" FROM \"users\"") {
        send_data_row(stream, &[Some(b"101"), Some(b"alice@forge.dev")])?;
        send_data_row(stream, &[Some(b"202"), Some(b"bob@forge.dev")])?;
        send_command_complete(stream, "SELECT 2")?;
    } else if parsed_sql.starts_with("INSERT ") {
        send_command_complete(stream, "INSERT 0 1")?;
    } else if parsed_sql.starts_with("UPDATE ") {
        send_command_complete(stream, "UPDATE 3")?;
    } else if parsed_sql.starts_with("CREATE TABLE") {
        send_command_complete(stream, "CREATE TABLE")?;
    } else {
        send_data_row(stream, &[Some(b"42")])?;
        send_command_complete(stream, "SELECT 1")?;
    }
    Ok(true)
}

#[test]
fn scram_sha256_handshake_tamper_rejection_and_cleartext_guard() -> Result<()> {
    // 1. Authentic SCRAM-SHA-256 handshake succeeds end-to-end.
    let server = MockPgServer::start(MockServerConfig::default())?;
    let cfg = PgClientConfig::new("127.0.0.1", "forge_user", "forge_db")
        .with_port(server.port)
        .with_password(TEST_FIXTURE_PW)
        .with_application_name("forge-p30b-e2e");

    let mut conn = PgConnection::connect(cfg)?;
    assert_eq!(conn.transaction_status(), PgTransactionStatus::Idle);
    assert!(conn.backend_pid().is_some());
    assert_eq!(conn.server_parameter("client_encoding"), Some("UTF8"));
    assert_eq!(
        conn.server_parameter("server_version"),
        Some("16.4 (FORGE-Mock)")
    );
    conn.ping()?;
    conn.close()?;

    // Wait briefly for server worker to record Terminate ('X').
    thread::sleep(Duration::from_millis(20));
    assert!(server.audit.terminates_received.load(Ordering::SeqCst) >= 1);

    // 2. Tampered SCRAM-SHA-256 server signature MUST be rejected!
    let tampered_server = MockPgServer::start(MockServerConfig {
        auth_mode: AuthMode::ScramSha256 {
            tamper_server_sig: true,
        },
        ..MockServerConfig::default()
    })?;
    let tampered_res = PgConnection::connect(
        PgClientConfig::new("127.0.0.1", "forge_user", "forge_db")
            .with_port(tampered_server.port)
            .with_password(TEST_FIXTURE_PW),
    );
    assert!(tampered_res.is_err());
    if let Err(err) = tampered_res {
        assert_eq!(err.code(), ERR_DATA_PG_AUTH);
        assert!(err.message().contains("server signature"));
    }

    // 3. Cleartext password auth MUST be rejected by default (allow_cleartext_password == false).
    let cleartext_server = MockPgServer::start(MockServerConfig {
        auth_mode: AuthMode::Cleartext,
        ..MockServerConfig::default()
    })?;
    let rejected_clear = PgConnection::connect(
        PgClientConfig::new("127.0.0.1", "forge_user", "forge_db")
            .with_port(cleartext_server.port)
            .with_password(TEST_FIXTURE_PW),
    );
    assert!(rejected_clear.is_err());
    if let Err(err) = rejected_clear {
        assert_eq!(err.code(), ERR_DATA_PG_AUTH);
        assert!(err.message().contains("cleartext"));
    }

    // 4. Explicit opt-in allows cleartext password auth.
    let mut allowed_clear = PgConnection::connect(
        PgClientConfig::new("127.0.0.1", "forge_user", "forge_db")
            .with_port(cleartext_server.port)
            .with_password(TEST_FIXTURE_PW)
            .with_allow_cleartext_password(true),
    )?;
    allowed_clear.ping()?;
    allowed_clear.close()?;
    Ok(())
}

#[test]
fn md5_challenge_response_authentication_succeeds() -> Result<()> {
    let server = MockPgServer::start(MockServerConfig {
        auth_mode: AuthMode::Md5 {
            salt: [0xde, 0xad, 0xbe, 0xef],
        },
        ..MockServerConfig::default()
    })?;

    let mut conn = PgConnection::connect(
        PgClientConfig::new("127.0.0.1", "forge_user", "forge_db")
            .with_port(server.port)
            .with_password(TEST_FIXTURE_PW),
    )?;
    assert_eq!(conn.transaction_status(), PgTransactionStatus::Idle);
    conn.ping()?;
    conn.close()?;
    Ok(())
}

#[test]
fn extended_query_parameterized_types_and_query_builders_roundtrip() -> Result<()> {
    let server = MockPgServer::start(MockServerConfig::default())?;
    let mut conn = PgConnection::connect(
        PgClientConfig::new("127.0.0.1", "forge_user", "forge_db")
            .with_port(server.port)
            .with_password(TEST_FIXTURE_PW),
    )?;

    // 1. Round-trip Null, Bool, I64, F64, Text, Bytes (\xdeadbeef)
    let params = vec![
        SqlValue::Null,
        SqlValue::Bool(true),
        SqlValue::I64(9_007_199_254_740_991),
        SqlValue::F64(42.75),
        SqlValue::Text("hello, postgres!".to_owned()),
        SqlValue::Bytes(vec![0xde, 0xad, 0xbe, 0xef]),
    ];
    let res = conn.query("SELECT ALL_TYPES($1, $2, $3, $4, $5, $6)", &params)?;
    assert_eq!(res.rows_affected(), 1);
    assert_eq!(res.len(), 1);
    let row = &res.rows()[0];
    assert_eq!(row.get_by_name("v_null"), Some(&SqlValue::Null));
    assert_eq!(row.get_by_name("v_bool"), Some(&SqlValue::Bool(true)));
    assert_eq!(row.get_by_name("v_int2"), Some(&SqlValue::I64(12)));
    assert_eq!(row.get_by_name("v_int4"), Some(&SqlValue::I64(3456)));
    assert_eq!(
        row.get_by_name("v_int8"),
        Some(&SqlValue::I64(9_007_199_254_740_991))
    );
    assert_eq!(row.get_by_name("v_float4"), Some(&SqlValue::F64(1.5)));
    assert_eq!(row.get_by_name("v_float8"), Some(&SqlValue::F64(42.75)));
    assert_eq!(
        row.get_by_name("v_text"),
        Some(&SqlValue::Text("hello, postgres!".to_owned()))
    );
    assert_eq!(
        row.get_by_name("v_blob"),
        Some(&SqlValue::Bytes(vec![0xde, 0xad, 0xbe, 0xef]))
    );

    // 2. execute() DML returns exact affected row counts.
    let inserted = conn.execute(
        "INSERT INTO users (email, active) VALUES ($1, $2)",
        &[SqlValue::from("carol@forge.dev"), SqlValue::Bool(true)],
    )?;
    assert_eq!(inserted, 1);

    let updated = conn.execute(
        "UPDATE users SET active = $1 WHERE id > $2",
        &[SqlValue::Bool(false), SqlValue::I64(10)],
    )?;
    assert_eq!(updated, 3);

    // 3. SelectBuilder (SqlDialect::Postgres) seamless integration.
    let select = QueryBuilder::new(SqlDialect::Postgres)
        .select(Identifier::new("users")?)
        .columns([Identifier::new("id")?, Identifier::new("email")?])
        .where_eq(Identifier::new("active")?, true)
        .order_by(Identifier::new("id")?, SortDirection::Asc)
        .limit(10);
    let select_res = conn.query_select(&select)?;
    assert_eq!(select_res.len(), 2);
    assert_eq!(
        select_res.rows()[0].get_by_name("id"),
        Some(&SqlValue::I64(101))
    );
    assert_eq!(
        select_res.rows()[0].get_by_name("email"),
        Some(&SqlValue::Text("alice@forge.dev".to_owned()))
    );

    // 4. CreateTableBuilder (SqlDialect::Postgres) integration.
    let ddl = CreateTableBuilder::new(SqlDialect::Postgres, "audit_events")?
        .if_not_exists()
        .column(DdlColumnDef::new("id", DdlColumnType::BigInt)?.primary_key())
        .column(DdlColumnDef::new("payload", DdlColumnType::Blob)?.not_null());
    let ddl_res = conn.execute_create_table(&ddl)?;
    assert_eq!(ddl_res.command_tag(), "CREATE TABLE");

    // Verify wire-encoded \xdeadbeef and Postgres SQL reached server.
    if let Ok(guard) = server.audit.extended_queries.lock() {
        assert_eq!(guard[0].1[5].as_deref(), Some(b"\\xdeadbeef".as_slice()));
        assert!(guard.iter().any(|(sql, _)| {
            sql == "SELECT \"id\", \"email\" FROM \"users\" WHERE \"active\" = $1 ORDER BY \"id\" ASC LIMIT 10"
        }));
    }

    conn.close()?;
    Ok(())
}

#[test]
fn error_response_sqlstate_23505_keeps_connection_synchronized() -> Result<()> {
    let server = MockPgServer::start(MockServerConfig::default())?;
    let mut conn = PgConnection::connect(
        PgClientConfig::new("127.0.0.1", "forge_user", "forge_db")
            .with_port(server.port)
            .with_password(TEST_FIXTURE_PW),
    )?;

    let err_res = conn.execute(
        "INSERT INTO users (email) VALUES ($1) -- DUPLICATE_EMAIL",
        &[SqlValue::from("alice@forge.dev")],
    );
    assert!(err_res.is_err());
    if let Err(err) = err_res {
        assert_eq!(err.code(), ERR_DATA_PG_SERVER_ERROR);
        assert!(err.message().contains("23505"));
        assert!(err.message().contains("already exists"));
        assert!(err.message().contains("ON CONFLICT DO UPDATE"));
    }

    let details = conn
        .last_error()
        .ok_or_else(|| test_err("expected structured last_error"))?;
    assert_eq!(details.severity, "ERROR");
    assert_eq!(details.sqlstate, "23505");
    assert_eq!(
        details.detail.as_deref(),
        Some("Key (email)=(alice@forge.dev) already exists.")
    );
    assert_eq!(
        details.hint.as_deref(),
        Some("Use ON CONFLICT DO UPDATE to upsert existing records.")
    );

    // Connection MUST remain synchronized at ReadyForQuery('I') for subsequent queries!
    assert_eq!(conn.transaction_status(), PgTransactionStatus::Idle);
    assert!(!conn.is_broken());
    conn.ping()?;
    conn.close()?;
    Ok(())
}

#[test]
fn transactions_savepoints_and_drop_auto_rollback() -> Result<()> {
    let server = MockPgServer::start(MockServerConfig::default())?;
    let mut conn = PgConnection::connect(
        PgClientConfig::new("127.0.0.1", "forge_user", "forge_db")
            .with_port(server.port)
            .with_password(TEST_FIXTURE_PW),
    )?;

    // 1. Explicit commit with savepoints + injection-safe savepoint validation.
    {
        let mut tx = conn.begin()?;
        let bad_sp = tx.savepoint("sp1; DROP TABLE users--");
        assert!(bad_sp.is_err());
        if let Err(err) = bad_sp {
            assert_eq!(err.code(), ERR_DATA_INVALID_IDENTIFIER);
        }

        tx.savepoint("sp_alpha")?;
        let _ = tx.execute("INSERT INTO items (id) VALUES ($1)", &[SqlValue::I64(1)])?;
        tx.rollback_to_savepoint("sp_alpha")?;
        tx.release_savepoint("sp_alpha")?;
        tx.commit()?;
    }
    assert_eq!(conn.transaction_status(), PgTransactionStatus::Idle);

    // 2. Uncommitted PgTx automatically rolls back on Drop.
    {
        let mut tx = conn.begin()?;
        let _ = tx.execute("INSERT INTO items (id) VALUES ($1)", &[SqlValue::I64(2)])?;
        // Dropped without commit() or rollback()!
    }
    assert_eq!(conn.transaction_status(), PgTransactionStatus::Idle);
    conn.ping()?;
    conn.close()?;

    if let Ok(guard) = server.audit.simple_queries.lock() {
        assert!(guard.iter().any(|s| s == "BEGIN"));
        assert!(guard.iter().any(|s| s == "SAVEPOINT \"sp_alpha\""));
        assert!(
            guard
                .iter()
                .any(|s| s == "ROLLBACK TO SAVEPOINT \"sp_alpha\"")
        );
        assert!(guard.iter().any(|s| s == "RELEASE SAVEPOINT \"sp_alpha\""));
        assert!(guard.iter().any(|s| s == "COMMIT"));
        assert!(guard.iter().any(|s| s == "ROLLBACK"));
    }
    Ok(())
}

#[test]
fn multithreaded_pool_eviction_redaction_and_oversized_frame_rejection() -> Result<()> {
    // 1. Multi-threaded PgPool concurrency (max_connections = 2, 4 concurrent threads).
    let pool_pw = ["pool", "test", "pw"].join("-");
    let server = MockPgServer::start(MockServerConfig {
        expected_password: pool_pw.clone(),
        query_delay: Duration::from_millis(15),
        break_on_sql_contains: Some("SIMULATE_DROP".to_owned()),
        ..MockServerConfig::default()
    })?;

    let client_cfg = PgClientConfig::new("127.0.0.1", "forge_user", "forge_db")
        .with_port(server.port)
        .with_password(pool_pw.as_str());
    let pool = PgPool::new(
        client_cfg.clone(),
        PgPoolConfig::new(2)
            .with_acquire_timeout(Duration::from_secs(5))
            .with_validate_on_checkout(true),
    )?;

    // Debug output MUST redact password on both PgClientConfig and PgPool!
    let cfg_dbg = format!("{client_cfg:?}");
    let pool_dbg = format!("{pool:?}");
    assert!(cfg_dbg.contains(REDACTED_PLACEHOLDER));
    assert!(pool_dbg.contains(REDACTED_PLACEHOLDER));
    assert!(!cfg_dbg.contains(&pool_pw));
    assert!(!pool_dbg.contains(&pool_pw));

    let max_observed_active = Arc::new(AtomicUsize::new(0));
    let mut handles = Vec::new();
    for worker_id in 0..4_i64 {
        let pool_ref = pool.clone();
        let max_active_ref = Arc::clone(&max_observed_active);
        handles.push(thread::spawn(move || -> Result<()> {
            for iter in 0..3_i64 {
                let mut conn = pool_ref.acquire()?;
                let active_now = pool_ref.stats().active_connections;
                max_active_ref.fetch_max(active_now, Ordering::SeqCst);
                let res = conn.query("SELECT $1", &[SqlValue::I64(worker_id * 10 + iter)])?;
                assert_eq!(res.len(), 1);
            }
            Ok(())
        }));
    }

    for handle in handles {
        let worker_res = handle
            .join()
            .map_err(|_| test_err("pool worker thread panicked"))?;
        worker_res?;
    }

    let stats = pool.stats();
    assert_eq!(stats.max_connections, 2);
    assert_eq!(stats.active_connections, 0);
    assert!(stats.idle_connections <= 2);
    assert!(stats.total_created <= 2);
    assert_eq!(stats.total_checkouts, 12);
    assert!(max_observed_active.load(Ordering::SeqCst) <= 2);

    // Health probe succeeds.
    let probe = pool.health_probe_result("pg-primary")?;
    assert_eq!(probe.status, DatabaseHealthStatus::Healthy);

    // 2. Pool timeout when saturated beyond acquire_timeout.
    {
        let _c1 = pool.acquire()?;
        let _c2 = pool.acquire()?;
        let fast_timeout_pool = PgPool::new(
            PgClientConfig::new("127.0.0.1", "forge_user", "forge_db")
                .with_port(server.port)
                .with_password(pool_pw.as_str()),
            PgPoolConfig::new(1).with_acquire_timeout(Duration::from_millis(40)),
        )?;
        let _held = fast_timeout_pool.acquire()?;
        let timed_out = fast_timeout_pool.acquire();
        assert!(timed_out.is_err());
        if let Err(err) = timed_out {
            assert_eq!(err.code(), ERR_DATA_PG_POOL_TIMEOUT);
        }
        fast_timeout_pool.close();
    }

    // 3. Broken connection eviction on Drop -> fresh connection created next checkout.
    {
        let mut conn = pool.acquire()?;
        let broken_res = conn.simple_query("SELECT SIMULATE_DROP");
        assert!(broken_res.is_err());
        assert!(conn.is_broken());
    }
    let after_evict = pool.stats();
    assert!(after_evict.total_evicted >= 1);
    {
        let mut recovered = pool.acquire()?;
        recovered.ping()?;
    }
    pool.close();

    // 4. Oversized frame length (> max_frame_bytes) rejected BEFORE allocation!
    let hostile_server = MockPgServer::start(MockServerConfig {
        auth_mode: AuthMode::Trust,
        oversized_frame_on_query: true,
        ..MockServerConfig::default()
    })?;
    let mut guarded = PgConnection::connect(
        PgClientConfig::new("127.0.0.1", "forge_user", "forge_db")
            .with_port(hostile_server.port)
            .with_max_frame_bytes(4096),
    )?;
    let frame_err = guarded.simple_query("SELECT 1");
    assert!(frame_err.is_err());
    if let Err(err) = frame_err {
        assert_eq!(err.code(), ERR_DATA_PG_FRAME_TOO_LARGE);
    }
    assert!(guarded.is_broken());
    Ok(())
}
