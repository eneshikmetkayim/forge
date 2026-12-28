//! PostgreSQL Wire Protocol v3.0 TCP client (`PgClientConfig`, `PgConnection`,
//! `PgTx`, `PgQueryResult`, and `PgRow`).
//!
//! Supports authentic `SCRAM-SHA-256` (with OS CSPRNG nonces), legacy MD5,
//! opt-in cleartext password authentication, Simple Query (`'Q'`), pipelined
//! Extended Query (`Parse` -> `Bind` -> `Describe` -> `Execute` -> `Sync`),
//! `SelectBuilder` / `CreateTableBuilder` integration, structured `ErrorResponse`
//! recovery, and RAII transactions with savepoints and auto-rollback on `Drop`.

use core::fmt;
use std::collections::{BTreeMap, VecDeque};
use std::io::{self, BufReader, Read, Write};
use std::net::{Shutdown, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::{Duration, Instant};

use forge_foundation::{ForgeError, Result};
use forge_security::{REDACTED_PLACEHOLDER, SecretString};

use crate::ddl::{CreateTableBuilder, IntoIdentifier};
use crate::pgwire::auth::{
    SCRAM_SHA_256_MECHANISM, ScramClient, auth_error, compute_pg_md5_password,
};
use crate::pgwire::codec::{
    BackendMessage, DEFAULT_MAX_FRAME_BYTES, FrontendMessage, MIN_PG_FRAME_BYTES,
    PgColumnDescription, PgErrorDetails, PgFieldFormat, PgNotification, PgTargetKind,
    PgTransactionStatus, decode_pg_value, encode_frontend_message, encode_sql_value_text,
    parse_command_complete_rows, protocol_error, read_backend_message,
    read_backend_message_after_tag, sql_value_type_oid,
};
use crate::query::{SelectBuilder, SqlDialect, SqlValue};
use crate::{
    ERR_DATA_INVALID_DDL, ERR_DATA_INVALID_QUERY, ERR_DATA_PG_CONNECTION,
    ERR_DATA_PG_COPY_LIMIT_EXCEEDED, ERR_DATA_PG_TLS_REQUIRED,
};

/// Default PostgreSQL server TCP port (`5432`).
pub const DEFAULT_PG_PORT: u16 = 5432;

/// Default TCP connect timeout for [`PgClientConfig`] (`10` seconds).
pub const DEFAULT_PG_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Default socket read/write timeout for [`PgClientConfig`] (`30` seconds).
pub const DEFAULT_PG_IO_TIMEOUT: Duration = Duration::from_secs(30);

/// Default `application_name` advertised in PostgreSQL `StartupMessage`.
pub const DEFAULT_PG_APPLICATION_NAME: &str = "forge-data";

/// Default maximum total payload bytes buffered by [`PgConnection::copy_out`] (`16 MiB`).
pub const DEFAULT_MAX_COPY_BYTES: usize = 16 * 1024 * 1024;

/// Default maximum number of buffered asynchronous `LISTEN`/`NOTIFY` messages
/// retained on a [`PgConnection`].
pub const DEFAULT_MAX_NOTIFICATIONS: usize = 1024;

/// TLS negotiation mode for PostgreSQL Wire Protocol v3.0 `SSLRequest` handshakes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum PgSslMode {
    /// Do not issue `SSLRequest`; connect directly in plaintext (default).
    #[default]
    Disable,
    /// Send `SSLRequest`; upgrade via [`PgTlsUpgrader`] if the server replies `'S'`,
    /// or continue in plaintext if the server replies `'N'`.
    Prefer,
    /// Send `SSLRequest`; upgrade via [`PgTlsUpgrader`] on `'S'`, and fail closed
    /// with [`ERR_DATA_PG_TLS_REQUIRED`] if the server replies `'N'` or no upgrader
    /// is configured.
    Require,
}

/// Transport stream abstraction backing [`PgConnection`].
///
/// Implemented automatically for [`TcpStream`] and any pure-safe custom TLS
/// stream returned by [`PgTlsUpgrader::upgrade`].
pub trait PgIoStream: Read + Write + Send {
    /// Updates the read timeout on the underlying transport, if supported.
    ///
    /// # Errors
    ///
    /// Returns any underlying I/O error reported by the transport.
    fn set_read_timeout(&self, dur: Option<Duration>) -> io::Result<()> {
        let _ = dur;
        Ok(())
    }

    /// Gracefully shuts down both directions of the underlying transport, if supported.
    ///
    /// # Errors
    ///
    /// Returns any underlying I/O error reported by the transport.
    fn shutdown_stream(&self) -> io::Result<()> {
        Ok(())
    }
}

impl PgIoStream for TcpStream {
    fn set_read_timeout(&self, dur: Option<Duration>) -> io::Result<()> {
        Self::set_read_timeout(self, dur)
    }

    fn shutdown_stream(&self) -> io::Result<()> {
        Self::shutdown(self, Shutdown::Both)
    }
}

/// Pure-safe pluggable TLS upgrader invoked when a PostgreSQL server responds
/// `'S'` to an `SSLRequest` prelude.
pub trait PgTlsUpgrader: Send + Sync {
    /// Upgrades an established [`TcpStream`] to a TLS-protected [`PgIoStream`]
    /// for target `host`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if TLS negotiation or peer verification fails.
    fn upgrade(&self, stream: TcpStream, host: &str) -> Result<Box<dyn PgIoStream>>;
}

/// Ergonomic alias for [`PgClientConfig`].
pub type PgConfig = PgClientConfig;

/// Connection configuration for [`PgConnection`] and [`crate::pgwire::PgPool`].
///
/// Passwords are stored in a zeroizing [`SecretString`] and are unconditionally
/// redacted (`"[REDACTED]"`) in [`fmt::Debug`] output. Cleartext password
/// authentication is disabled by default (`allow_cleartext_password = false`).
#[derive(Clone)]
pub struct PgClientConfig {
    host: String,
    port: u16,
    user: String,
    password: Option<SecretString>,
    database: String,
    application_name: String,
    connect_timeout: Duration,
    io_timeout: Duration,
    max_frame_bytes: usize,
    max_copy_bytes: usize,
    max_notifications: usize,
    allow_cleartext_password: bool,
    ssl_mode: PgSslMode,
    tls_upgrader: Option<Arc<dyn PgTlsUpgrader>>,
}

impl PgClientConfig {
    /// Creates a new [`PgClientConfig`] with secure defaults (`port = 5432`,
    /// `max_frame_bytes = 16 MiB`, `allow_cleartext_password = false`,
    /// `ssl_mode = PgSslMode::Disable`).
    pub fn new(
        host: impl Into<String>,
        user: impl Into<String>,
        database: impl Into<String>,
    ) -> Self {
        Self {
            host: host.into(),
            port: DEFAULT_PG_PORT,
            user: user.into(),
            password: None,
            database: database.into(),
            application_name: DEFAULT_PG_APPLICATION_NAME.to_owned(),
            connect_timeout: DEFAULT_PG_CONNECT_TIMEOUT,
            io_timeout: DEFAULT_PG_IO_TIMEOUT,
            max_frame_bytes: DEFAULT_MAX_FRAME_BYTES,
            max_copy_bytes: DEFAULT_MAX_COPY_BYTES,
            max_notifications: DEFAULT_MAX_NOTIFICATIONS,
            allow_cleartext_password: false,
            ssl_mode: PgSslMode::Disable,
            tls_upgrader: None,
        }
    }

    /// Sets the target TCP port (default `5432`).
    #[must_use]
    pub const fn with_port(mut self, port: u16) -> Self {
        self.port = port;
        self
    }

    /// Sets the authentication password (stored in a zeroizing, redacted [`SecretString`]).
    #[must_use]
    pub fn with_password(mut self, password: impl Into<SecretString>) -> Self {
        self.password = Some(password.into());
        self
    }

    /// Sets the `application_name` startup parameter.
    #[must_use]
    pub fn with_application_name(mut self, application_name: impl Into<String>) -> Self {
        self.application_name = application_name.into();
        self
    }

    /// Sets the TCP connection establishment timeout.
    #[must_use]
    pub const fn with_connect_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = timeout;
        self
    }

    /// Sets the TCP read/write I/O timeout.
    #[must_use]
    pub const fn with_io_timeout(mut self, timeout: Duration) -> Self {
        self.io_timeout = timeout;
        self
    }

    /// Sets the maximum permitted incoming PostgreSQL backend wire frame size in bytes.
    #[must_use]
    pub const fn with_max_frame_bytes(mut self, max_frame_bytes: usize) -> Self {
        self.max_frame_bytes = max_frame_bytes;
        self
    }

    /// Sets the maximum cumulative payload bytes permitted during [`PgConnection::copy_out`].
    #[must_use]
    pub const fn with_max_copy_bytes(mut self, max_copy_bytes: usize) -> Self {
        self.max_copy_bytes = max_copy_bytes;
        self
    }

    /// Sets the bounded queue capacity for buffered asynchronous `LISTEN`/`NOTIFY`
    /// notifications on a [`PgConnection`].
    #[must_use]
    pub const fn with_max_notifications(mut self, max_notifications: usize) -> Self {
        self.max_notifications = max_notifications;
        self
    }

    /// Explicitly opts into (or out of) `AuthenticationCleartextPassword` support
    /// (default `false` for security).
    #[must_use]
    pub const fn with_allow_cleartext_password(mut self, allow: bool) -> Self {
        self.allow_cleartext_password = allow;
        self
    }

    /// Configures the PostgreSQL `SSLRequest` negotiation policy (default [`PgSslMode::Disable`]).
    #[must_use]
    pub const fn with_ssl_mode(mut self, ssl_mode: PgSslMode) -> Self {
        self.ssl_mode = ssl_mode;
        self
    }

    /// Attaches a pluggable [`PgTlsUpgrader`] used when the server accepts `SSLRequest` (`'S'`).
    #[must_use]
    pub fn with_tls_upgrader(mut self, upgrader: Arc<dyn PgTlsUpgrader>) -> Self {
        self.tls_upgrader = Some(upgrader);
        self
    }

    /// Returns the configured host name or IP address.
    pub fn host(&self) -> &str {
        &self.host
    }

    /// Returns the configured TCP port.
    pub const fn port(&self) -> u16 {
        self.port
    }

    /// Returns the configured PostgreSQL username.
    pub fn user(&self) -> &str {
        &self.user
    }

    /// Returns `true` if a password has been configured.
    pub const fn has_password(&self) -> bool {
        self.password.is_some()
    }

    /// Returns the configured database name.
    pub fn database(&self) -> &str {
        &self.database
    }

    /// Returns the configured `application_name`.
    pub fn application_name(&self) -> &str {
        &self.application_name
    }

    /// Returns the configured TCP connect timeout.
    pub const fn connect_timeout(&self) -> Duration {
        self.connect_timeout
    }

    /// Returns the configured socket I/O timeout.
    pub const fn io_timeout(&self) -> Duration {
        self.io_timeout
    }

    /// Returns the maximum permitted backend wire frame size in bytes.
    pub const fn max_frame_bytes(&self) -> usize {
        self.max_frame_bytes
    }

    /// Returns the maximum permitted cumulative bytes buffered during `COPY OUT`.
    pub const fn max_copy_bytes(&self) -> usize {
        self.max_copy_bytes
    }

    /// Returns the bounded capacity of the asynchronous notification queue.
    pub const fn max_notifications(&self) -> usize {
        self.max_notifications
    }

    /// Returns whether `AuthenticationCleartextPassword` is permitted.
    pub const fn allow_cleartext_password(&self) -> bool {
        self.allow_cleartext_password
    }

    /// Returns the configured [`PgSslMode`].
    pub const fn ssl_mode(&self) -> PgSslMode {
        self.ssl_mode
    }

    /// Returns `true` if a [`PgTlsUpgrader`] has been configured.
    pub fn has_tls_upgrader(&self) -> bool {
        self.tls_upgrader.is_some()
    }
}

impl fmt::Debug for PgClientConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redacted_password = self.password.as_ref().map(|_| REDACTED_PLACEHOLDER);
        f.debug_struct("PgClientConfig")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("user", &self.user)
            .field("password", &redacted_password)
            .field("database", &self.database)
            .field("application_name", &self.application_name)
            .field("connect_timeout", &self.connect_timeout)
            .field("io_timeout", &self.io_timeout)
            .field("max_frame_bytes", &self.max_frame_bytes)
            .field("max_copy_bytes", &self.max_copy_bytes)
            .field("max_notifications", &self.max_notifications)
            .field("allow_cleartext_password", &self.allow_cleartext_password)
            .field("ssl_mode", &self.ssl_mode)
            .field("tls_upgrader_configured", &self.tls_upgrader.is_some())
            .finish()
    }
}

/// A single decoded row returned by a PostgreSQL query.
#[derive(Debug, Clone, PartialEq)]
pub struct PgRow {
    columns: Arc<[PgColumnDescription]>,
    values: Vec<SqlValue>,
}

impl PgRow {
    /// Returns the decoded column values in positional order.
    pub fn values(&self) -> &[SqlValue] {
        &self.values
    }

    /// Returns the column descriptors shared by this row.
    pub fn columns(&self) -> &[PgColumnDescription] {
        &self.columns
    }

    /// Returns the value at 0-based column `index`, if present.
    pub fn get(&self, index: usize) -> Option<&SqlValue> {
        self.values.get(index)
    }

    /// Returns the first column value matching `name`, if present.
    pub fn get_by_name(&self, name: &str) -> Option<&SqlValue> {
        self.columns
            .iter()
            .position(|col| col.name == name)
            .and_then(|idx| self.values.get(idx))
    }

    /// Returns the number of columns in this row.
    pub fn len(&self) -> usize {
        self.values.len()
    }

    /// Returns `true` if this row has zero columns.
    pub fn is_empty(&self) -> bool {
        self.values.is_empty()
    }
}

/// Result of a single PostgreSQL SQL statement execution.
#[derive(Debug, Clone, PartialEq)]
pub struct PgQueryResult {
    /// Column metadata returned by `RowDescription` (empty for commands without result rows).
    pub columns: Vec<PgColumnDescription>,
    /// Decoded result rows.
    pub rows: Vec<PgRow>,
    /// Server `CommandComplete` tag (for example `"SELECT 2"` or `"INSERT 0 1"`).
    pub command_tag: String,
    /// Affected or returned row count parsed from `command_tag`.
    pub rows_affected: u64,
    /// Non-fatal `NoticeResponse` messages received during statement execution.
    pub notices: Vec<PgErrorDetails>,
}

impl PgQueryResult {
    fn empty() -> Self {
        Self {
            columns: Vec::new(),
            rows: Vec::new(),
            command_tag: String::new(),
            rows_affected: 0,
            notices: Vec::new(),
        }
    }

    /// Returns the column descriptors for this result set.
    pub fn columns(&self) -> &[PgColumnDescription] {
        &self.columns
    }

    /// Returns the decoded rows in this result set.
    pub fn rows(&self) -> &[PgRow] {
        &self.rows
    }

    /// Returns the `CommandComplete` tag reported by the server.
    pub fn command_tag(&self) -> &str {
        &self.command_tag
    }

    /// Returns the parsed row count affected or returned by the command.
    pub const fn rows_affected(&self) -> u64 {
        self.rows_affected
    }

    /// Returns any `NoticeResponse` diagnostics emitted during execution.
    pub fn notices(&self) -> &[PgErrorDetails] {
        &self.notices
    }

    /// Returns the number of rows returned.
    pub fn len(&self) -> usize {
        self.rows.len()
    }

    /// Returns `true` if zero rows were returned.
    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }
}

/// Live PostgreSQL Wire Protocol v3.0 client connection over TCP or a
/// pluggable [`PgIoStream`] TLS transport.
pub struct PgConnection {
    stream: Option<BufReader<Box<dyn PgIoStream>>>,
    io_timeout: Duration,
    is_tls: bool,
    max_frame_bytes: usize,
    max_copy_bytes: usize,
    max_notifications: usize,
    notifications: VecDeque<PgNotification>,
    transaction_status: PgTransactionStatus,
    backend_pid: Option<i32>,
    backend_secret_key: Option<i32>,
    server_parameters: BTreeMap<String, String>,
    last_error: Option<PgErrorDetails>,
    broken: bool,
    closed: bool,
}

impl fmt::Debug for PgConnection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PgConnection")
            .field("is_tls", &self.is_tls)
            .field("transaction_status", &self.transaction_status)
            .field("backend_pid", &self.backend_pid)
            .field("max_frame_bytes", &self.max_frame_bytes)
            .field("max_copy_bytes", &self.max_copy_bytes)
            .field("pending_notifications", &self.notifications.len())
            .field("broken", &self.broken)
            .field("closed", &self.closed)
            .finish_non_exhaustive()
    }
}

impl PgConnection {
    /// Connects to a PostgreSQL v3.0 server, optionally performs the `SSLRequest`
    /// (`80877103`) TLS upgrade per [`PgClientConfig::ssl_mode`], completes
    /// startup & authentication (`SCRAM-SHA-256`, legacy `MD5`, or opt-in
    /// cleartext), and waits for the initial `ReadyForQuery`.
    ///
    /// # Errors
    ///
    /// Returns:
    /// - [`ERR_DATA_PG_CONNECTION`] if TCP resolution, connect, or socket I/O fails.
    /// - [`ERR_DATA_PG_TLS_REQUIRED`] if [`PgSslMode::Require`] is active and the
    ///   server rejects SSL (`'N'`) or no [`PgTlsUpgrader`] is configured.
    /// - [`crate::ERR_DATA_PG_AUTH`] if authentication fails or the server requests
    ///   cleartext passwords while `allow_cleartext_password == false`.
    /// - [`crate::ERR_DATA_PG_SERVER_ERROR`] if the server returns `ErrorResponse`.
    /// - [`crate::ERR_DATA_PG_PROTOCOL`] / [`crate::ERR_DATA_PG_FRAME_TOO_LARGE`]
    ///   if the server sends malformed or oversized wire frames.
    pub fn connect(config: PgClientConfig) -> Result<Self> {
        if config.host.is_empty() {
            return Err(conn_error("PostgreSQL host must not be empty"));
        }
        if config.user.is_empty() {
            return Err(conn_error("PostgreSQL user must not be empty"));
        }
        if config.max_frame_bytes < MIN_PG_FRAME_BYTES {
            return Err(protocol_error(format!(
                "max_frame_bytes ({}) must be at least {MIN_PG_FRAME_BYTES}",
                config.max_frame_bytes
            )));
        }

        let tcp_stream = connect_tcp(&config)?;
        let (io_stream, is_tls) = negotiate_ssl(tcp_stream, &config)?;
        let mut conn = Self {
            stream: Some(BufReader::new(io_stream)),
            io_timeout: config.io_timeout,
            is_tls,
            max_frame_bytes: config.max_frame_bytes,
            max_copy_bytes: config.max_copy_bytes,
            max_notifications: config.max_notifications,
            notifications: VecDeque::new(),
            transaction_status: PgTransactionStatus::Idle,
            backend_pid: None,
            backend_secret_key: None,
            server_parameters: BTreeMap::new(),
            last_error: None,
            broken: false,
            closed: false,
        };

        conn.perform_startup_handshake(config)?;
        Ok(conn)
    }

    pub(crate) const fn detached() -> Self {
        Self {
            stream: None,
            io_timeout: DEFAULT_PG_IO_TIMEOUT,
            is_tls: false,
            max_frame_bytes: DEFAULT_MAX_FRAME_BYTES,
            max_copy_bytes: DEFAULT_MAX_COPY_BYTES,
            max_notifications: DEFAULT_MAX_NOTIFICATIONS,
            notifications: VecDeque::new(),
            transaction_status: PgTransactionStatus::Idle,
            backend_pid: None,
            backend_secret_key: None,
            server_parameters: BTreeMap::new(),
            last_error: None,
            broken: false,
            closed: true,
        }
    }

    /// Executes one or more SQL statements using the PostgreSQL Simple Query (`'Q'`) protocol.
    ///
    /// # Errors
    ///
    /// Returns [`crate::ERR_DATA_PG_SERVER_ERROR`] on a server `ErrorResponse`
    /// (after draining until `ReadyForQuery` so the connection remains usable),
    /// or a connection/protocol error on transport failure.
    pub fn simple_query(&mut self, sql: &str) -> Result<Vec<PgQueryResult>> {
        self.ensure_open()?;
        self.last_error = None;
        self.send_messages(&[FrontendMessage::Query(sql.to_owned())])?;

        let mut results = Vec::new();
        let mut current = PgQueryResult::empty();
        let mut current_cols_arc: Arc<[PgColumnDescription]> = Arc::from([]);
        let mut pending_error: Option<PgErrorDetails> = None;

        loop {
            let msg = self.recv_message()?;
            match msg {
                BackendMessage::RowDescription(cols) => {
                    current_cols_arc = Arc::from(cols.as_slice());
                    current.columns = cols;
                }
                BackendMessage::DataRow(raw_fields) => {
                    let row = decode_row(&current_cols_arc, &raw_fields)?;
                    current.rows.push(row);
                }
                BackendMessage::CommandComplete(tag) => {
                    current.rows_affected = parse_command_complete_rows(&tag);
                    current.command_tag = tag;
                    results.push(current);
                    current = PgQueryResult::empty();
                    current_cols_arc = Arc::from([]);
                }
                BackendMessage::EmptyQueryResponse => {
                    results.push(current);
                    current = PgQueryResult::empty();
                    current_cols_arc = Arc::from([]);
                }
                BackendMessage::NoticeResponse(notice) => {
                    current.notices.push(notice);
                }
                BackendMessage::NotificationResponse(notification) => {
                    self.push_notification(notification);
                }
                BackendMessage::ParameterStatus { name, value } => {
                    self.server_parameters.insert(name, value);
                }
                BackendMessage::ErrorResponse(details) => {
                    if pending_error.is_none() {
                        pending_error = Some(details);
                    }
                }
                BackendMessage::ReadyForQuery(status) => {
                    self.transaction_status = status;
                    if let Some(err) = pending_error {
                        let ferr = err.to_forge_error();
                        self.last_error = Some(err);
                        return Err(ferr);
                    }
                    return Ok(results);
                }
                other => {
                    self.broken = true;
                    return Err(protocol_error(format!(
                        "unexpected PostgreSQL backend message during Simple Query: {other:?}"
                    )));
                }
            }
        }
    }

    /// Executes a strictly parameterized SQL query using the PostgreSQL Extended
    /// Query protocol (`Parse` -> `Bind` -> `Describe(Portal)` -> `Execute` -> `Sync`).
    ///
    /// # Errors
    ///
    /// Returns [`crate::ERR_DATA_PG_SERVER_ERROR`] on a server `ErrorResponse`
    /// (leaving the connection synchronized at `ReadyForQuery` for subsequent
    /// queries), or a connection/protocol error on transport or decoding failure.
    pub fn query(&mut self, sql: &str, params: &[SqlValue]) -> Result<PgQueryResult> {
        self.ensure_open()?;
        self.last_error = None;

        let param_types: Vec<u32> = params.iter().map(sql_value_type_oid).collect();
        let encoded_params: Vec<Option<Vec<u8>>> =
            params.iter().map(encode_sql_value_text).collect();

        let pipeline = [
            FrontendMessage::Parse {
                statement: String::new(),
                query: sql.to_owned(),
                param_types,
            },
            FrontendMessage::Bind {
                portal: String::new(),
                statement: String::new(),
                param_formats: vec![PgFieldFormat::Text],
                params: encoded_params,
                result_formats: vec![PgFieldFormat::Text],
            },
            FrontendMessage::Describe {
                target: PgTargetKind::Portal,
                name: String::new(),
            },
            FrontendMessage::Execute {
                portal: String::new(),
                max_rows: 0,
            },
            FrontendMessage::Sync,
        ];
        self.send_messages(&pipeline)?;

        let mut result = PgQueryResult::empty();
        let mut cols_arc: Arc<[PgColumnDescription]> = Arc::from([]);
        let mut pending_error: Option<PgErrorDetails> = None;

        loop {
            let msg = self.recv_message()?;
            match msg {
                BackendMessage::ParseComplete
                | BackendMessage::BindComplete
                | BackendMessage::CloseComplete
                | BackendMessage::NoData
                | BackendMessage::ParameterDescription(_)
                | BackendMessage::EmptyQueryResponse => {}
                BackendMessage::RowDescription(cols) => {
                    cols_arc = Arc::from(cols.as_slice());
                    result.columns = cols;
                }
                BackendMessage::DataRow(raw_fields) => {
                    let row = decode_row(&cols_arc, &raw_fields)?;
                    result.rows.push(row);
                }
                BackendMessage::CommandComplete(tag) => {
                    result.rows_affected = parse_command_complete_rows(&tag);
                    result.command_tag = tag;
                }
                BackendMessage::NoticeResponse(notice) => {
                    result.notices.push(notice);
                }
                BackendMessage::NotificationResponse(notification) => {
                    self.push_notification(notification);
                }
                BackendMessage::ParameterStatus { name, value } => {
                    self.server_parameters.insert(name, value);
                }
                BackendMessage::ErrorResponse(details) => {
                    if pending_error.is_none() {
                        pending_error = Some(details);
                    }
                }
                BackendMessage::ReadyForQuery(status) => {
                    self.transaction_status = status;
                    if let Some(err) = pending_error {
                        let ferr = err.to_forge_error();
                        self.last_error = Some(err);
                        return Err(ferr);
                    }
                    return Ok(result);
                }
                other => {
                    self.broken = true;
                    return Err(protocol_error(format!(
                        "unexpected PostgreSQL backend message during Extended Query: {other:?}"
                    )));
                }
            }
        }
    }

    /// Executes a parameterized DML/DDL statement using the Extended Query
    /// protocol and returns the number of affected rows reported in `CommandComplete`.
    ///
    /// # Errors
    ///
    /// Returns any server, protocol, or transport error reported by [`Self::query`].
    pub fn execute(&mut self, sql: &str, params: &[SqlValue]) -> Result<u64> {
        let res = self.query(sql, params)?;
        Ok(res.rows_affected)
    }

    /// Compiles and executes a [`SelectBuilder`] configured for [`SqlDialect::Postgres`]
    /// over the Extended Query protocol.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_INVALID_QUERY`] if `builder` does not target
    /// [`SqlDialect::Postgres`] or fails validation, or any error from [`Self::query`].
    pub fn query_select(&mut self, builder: &SelectBuilder) -> Result<PgQueryResult> {
        if builder.dialect() != SqlDialect::Postgres {
            return Err(ForgeError::new(
                ERR_DATA_INVALID_QUERY,
                format!(
                    "PgConnection::query_select requires SqlDialect::Postgres, got {:?}",
                    builder.dialect()
                ),
            ));
        }
        let built = builder.clone().build()?;
        self.query(&built.sql, &built.params)
    }

    /// Compiles and executes a [`CreateTableBuilder`] configured for [`SqlDialect::Postgres`].
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_INVALID_DDL`] if `builder` does not target
    /// [`SqlDialect::Postgres`] or fails validation, or any error from [`Self::query`].
    pub fn execute_create_table(&mut self, builder: &CreateTableBuilder) -> Result<PgQueryResult> {
        if builder.dialect() != SqlDialect::Postgres {
            return Err(ForgeError::new(
                ERR_DATA_INVALID_DDL,
                format!(
                    "PgConnection::execute_create_table requires SqlDialect::Postgres, got {:?}",
                    builder.dialect()
                ),
            ));
        }
        let ddl = builder.build()?;
        self.query(&ddl, &[])
    }

    /// Begins a SQL transaction (`BEGIN`) and returns an RAII [`PgTx`] guard that
    /// automatically issues `ROLLBACK` on `Drop` unless explicitly committed or rolled back.
    ///
    /// # Errors
    ///
    /// Returns any error emitted while executing `BEGIN`.
    pub fn begin(&mut self) -> Result<PgTx<'_>> {
        let _ = self.simple_query("BEGIN")?;
        Ok(PgTx {
            conn: self,
            finished: false,
        })
    }

    /// Verifies live connectivity by executing `SELECT 1`.
    ///
    /// # Errors
    ///
    /// Returns an error if the connection is closed/broken or `SELECT 1` fails.
    pub fn ping(&mut self) -> Result<()> {
        let _ = self.simple_query("SELECT 1")?;
        Ok(())
    }

    /// Executes a PostgreSQL `COPY ... FROM STDIN` statement, streaming every
    /// byte slice in `chunks` as `CopyData` (`'d'`) frames followed by
    /// `CopyDone` (`'c'`), and returns the row count reported in
    /// `CommandComplete`.
    ///
    /// For fallible chunk producers that may abort with `CopyFail` (`'f'`), see
    /// [`Self::copy_in_iter`].
    ///
    /// # Errors
    ///
    /// Returns a server, protocol, or connection error if the server rejects
    /// the statement or fails during `COPY IN`.
    pub fn copy_in(&mut self, sql: &str, chunks: &[&[u8]]) -> Result<u64> {
        self.copy_in_iter(sql, chunks.iter().copied().map(Ok))
    }

    /// Executes a PostgreSQL `COPY ... FROM STDIN` statement from a fallible
    /// chunk iterator.
    ///
    /// If the iterator yields `Err(err)`, this method sends a PostgreSQL
    /// `CopyFail` (`'f'`) message carrying a NUL-sanitized reason, drains the
    /// server's `ErrorResponse` and `ReadyForQuery` frames so the connection
    /// remains synchronized, and returns `Err(err)`.
    ///
    /// # Errors
    ///
    /// Propagates the caller error after sending `CopyFail`, or returns any
    /// PostgreSQL server, protocol, or transport error.
    pub fn copy_in_iter<I, B>(&mut self, sql: &str, chunks: I) -> Result<u64>
    where
        I: IntoIterator<Item = Result<B>>,
        B: AsRef<[u8]>,
    {
        self.ensure_open()?;
        self.last_error = None;
        self.send_messages(&[FrontendMessage::Query(sql.to_owned())])?;

        // Phase 1: wait for CopyInResponse ('G').
        let mut pending_error: Option<PgErrorDetails> = None;
        loop {
            match self.recv_message()? {
                BackendMessage::CopyInResponse(_) => break,
                BackendMessage::NotificationResponse(notification) => {
                    self.push_notification(notification);
                }
                BackendMessage::NoticeResponse(_) => {}
                BackendMessage::ParameterStatus { name, value } => {
                    self.server_parameters.insert(name, value);
                }
                BackendMessage::ErrorResponse(details) => {
                    if pending_error.is_none() {
                        pending_error = Some(details);
                    }
                }
                BackendMessage::ReadyForQuery(status) => {
                    self.transaction_status = status;
                    if let Some(err) = pending_error {
                        let ferr = err.to_forge_error();
                        self.last_error = Some(err);
                        return Err(ferr);
                    }
                    return Err(protocol_error(
                        "PostgreSQL server returned ReadyForQuery without entering COPY IN mode",
                    ));
                }
                other => {
                    self.broken = true;
                    return Err(protocol_error(format!(
                        "unexpected PostgreSQL backend message while entering COPY IN: {other:?}"
                    )));
                }
            }
        }

        // Phase 2: stream CopyData chunks or abort cleanly with CopyFail.
        let mut caller_abort: Option<ForgeError> = None;
        for chunk_res in chunks {
            match chunk_res {
                Ok(chunk) => {
                    let bytes = chunk.as_ref();
                    self.send_messages(&[FrontendMessage::CopyData(bytes.to_vec())])?;
                }
                Err(err) => {
                    let reason = err.message().replace('\0', " ");
                    self.send_messages(&[FrontendMessage::CopyFail(reason)])?;
                    caller_abort = Some(err);
                    break;
                }
            }
        }

        if caller_abort.is_none() {
            self.send_messages(&[FrontendMessage::CopyDone])?;
        }

        // Phase 3: drain CommandComplete / ErrorResponse until ReadyForQuery.
        let mut rows_affected = 0_u64;
        loop {
            match self.recv_message()? {
                BackendMessage::CommandComplete(tag) => {
                    rows_affected = parse_command_complete_rows(&tag);
                }
                BackendMessage::NotificationResponse(notification) => {
                    self.push_notification(notification);
                }
                BackendMessage::NoticeResponse(_) => {}
                BackendMessage::ParameterStatus { name, value } => {
                    self.server_parameters.insert(name, value);
                }
                BackendMessage::ErrorResponse(details) => {
                    if pending_error.is_none() {
                        pending_error = Some(details);
                    }
                }
                BackendMessage::ReadyForQuery(status) => {
                    self.transaction_status = status;
                    if let Some(err) = pending_error {
                        let ferr = err.to_forge_error();
                        self.last_error = Some(err);
                        if let Some(abort_err) = caller_abort {
                            return Err(abort_err);
                        }
                        return Err(ferr);
                    }
                    if let Some(abort_err) = caller_abort {
                        return Err(abort_err);
                    }
                    return Ok(rows_affected);
                }
                other => {
                    self.broken = true;
                    return Err(protocol_error(format!(
                        "unexpected PostgreSQL backend message while finishing COPY IN: {other:?}"
                    )));
                }
            }
        }
    }

    /// Executes a PostgreSQL `COPY ... TO STDOUT` statement, returning each
    /// `CopyData` (`'d'`) chunk received from the server while enforcing the
    /// connection's `max_copy_bytes` bound to prevent unbounded memory growth.
    ///
    /// # Errors
    ///
    /// - Returns [`ERR_DATA_PG_COPY_LIMIT_EXCEEDED`] if cumulative `CopyData`
    ///   bytes exceed `max_copy_bytes` (discarding excess bytes while cleanly
    ///   draining the stream to `ReadyForQuery`).
    /// - Returns [`crate::ERR_DATA_PG_SERVER_ERROR`], [`crate::ERR_DATA_PG_PROTOCOL`],
    ///   or [`ERR_DATA_PG_CONNECTION`] on server or transport errors.
    pub fn copy_out(&mut self, sql: &str) -> Result<Vec<Vec<u8>>> {
        self.ensure_open()?;
        self.last_error = None;
        self.send_messages(&[FrontendMessage::Query(sql.to_owned())])?;

        self.wait_for_copy_out_response()?;
        let collected = self.read_copy_out_chunks()?;
        self.finish_copy_out(collected)
    }

    fn wait_for_copy_out_response(&mut self) -> Result<()> {
        let mut pending_error: Option<PgErrorDetails> = None;
        loop {
            match self.recv_message()? {
                BackendMessage::CopyOutResponse(_) => return Ok(()),
                BackendMessage::NotificationResponse(notification) => {
                    self.push_notification(notification);
                }
                BackendMessage::NoticeResponse(_) => {}
                BackendMessage::ParameterStatus { name, value } => {
                    self.server_parameters.insert(name, value);
                }
                BackendMessage::ErrorResponse(details) => {
                    if pending_error.is_none() {
                        pending_error = Some(details);
                    }
                }
                BackendMessage::ReadyForQuery(status) => {
                    self.transaction_status = status;
                    if let Some(err) = pending_error {
                        let ferr = err.to_forge_error();
                        self.last_error = Some(err);
                        return Err(ferr);
                    }
                    return Err(protocol_error(
                        "PostgreSQL server returned ReadyForQuery without entering COPY OUT mode",
                    ));
                }
                other => {
                    self.broken = true;
                    return Err(protocol_error(format!(
                        "unexpected PostgreSQL backend message while entering COPY OUT: {other:?}"
                    )));
                }
            }
        }
    }

    fn read_copy_out_chunks(&mut self) -> Result<CopyOutCollection> {
        let mut chunks = Vec::new();
        let mut total_bytes = 0_usize;
        let mut limit_exceeded: Option<usize> = None;
        let mut pending_error: Option<PgErrorDetails> = None;

        loop {
            match self.recv_message()? {
                BackendMessage::CopyData(data) => {
                    let next_total = total_bytes.saturating_add(data.len());
                    if next_total > self.max_copy_bytes {
                        if limit_exceeded.is_none() {
                            limit_exceeded = Some(next_total);
                            chunks.clear();
                        }
                        total_bytes = next_total;
                    } else if limit_exceeded.is_none() {
                        total_bytes = next_total;
                        chunks.push(data);
                    }
                }
                BackendMessage::CopyDone => {
                    return Ok(CopyOutCollection {
                        chunks,
                        limit_exceeded,
                        pending_error,
                    });
                }
                BackendMessage::NotificationResponse(notification) => {
                    self.push_notification(notification);
                }
                BackendMessage::NoticeResponse(_) => {}
                BackendMessage::ParameterStatus { name, value } => {
                    self.server_parameters.insert(name, value);
                }
                BackendMessage::ErrorResponse(details) => {
                    if pending_error.is_none() {
                        pending_error = Some(details);
                    }
                }
                BackendMessage::ReadyForQuery(status) => {
                    self.transaction_status = status;
                    if let Some(err) = pending_error {
                        let ferr = err.to_forge_error();
                        self.last_error = Some(err);
                        return Err(ferr);
                    }
                    if let Some(attempted) = limit_exceeded {
                        return Err(ForgeError::new(
                            ERR_DATA_PG_COPY_LIMIT_EXCEEDED,
                            format!(
                                "PostgreSQL COPY OUT exceeded max_copy_bytes limit ({attempted} > {})",
                                self.max_copy_bytes
                            ),
                        ));
                    }
                    return Err(protocol_error(
                        "PostgreSQL COPY OUT ended with ReadyForQuery before CopyDone",
                    ));
                }
                other => {
                    self.broken = true;
                    return Err(protocol_error(format!(
                        "unexpected PostgreSQL backend message during COPY OUT: {other:?}"
                    )));
                }
            }
        }
    }

    fn finish_copy_out(&mut self, collected: CopyOutCollection) -> Result<Vec<Vec<u8>>> {
        let CopyOutCollection {
            chunks,
            limit_exceeded,
            mut pending_error,
        } = collected;
        loop {
            match self.recv_message()? {
                BackendMessage::CommandComplete(_) | BackendMessage::NoticeResponse(_) => {}
                BackendMessage::NotificationResponse(notification) => {
                    self.push_notification(notification);
                }
                BackendMessage::ParameterStatus { name, value } => {
                    self.server_parameters.insert(name, value);
                }
                BackendMessage::ErrorResponse(details) => {
                    if pending_error.is_none() {
                        pending_error = Some(details);
                    }
                }
                BackendMessage::ReadyForQuery(status) => {
                    self.transaction_status = status;
                    if let Some(err) = pending_error {
                        let ferr = err.to_forge_error();
                        self.last_error = Some(err);
                        return Err(ferr);
                    }
                    if let Some(attempted) = limit_exceeded {
                        return Err(ForgeError::new(
                            ERR_DATA_PG_COPY_LIMIT_EXCEEDED,
                            format!(
                                "PostgreSQL COPY OUT exceeded max_copy_bytes limit ({attempted} > {})",
                                self.max_copy_bytes
                            ),
                        ));
                    }
                    return Ok(chunks);
                }
                other => {
                    self.broken = true;
                    return Err(protocol_error(format!(
                        "unexpected PostgreSQL backend message after CopyDone: {other:?}"
                    )));
                }
            }
        }
    }

    /// Drains and returns all buffered asynchronous `LISTEN`/`NOTIFY`
    /// notifications received on this connection in FIFO order.
    pub fn drain_notifications(&mut self) -> Vec<PgNotification> {
        self.notifications.drain(..).collect()
    }

    /// Returns the number of currently buffered asynchronous notifications.
    pub fn pending_notification_count(&self) -> usize {
        self.notifications.len()
    }

    /// Returns the next asynchronous [`PgNotification`] immediately if already
    /// buffered, or waits up to `timeout` for a `NotificationResponse` (`'A'`)
    /// frame to arrive from the server.
    ///
    /// Returns `Ok(None)` without marking the connection broken if `timeout`
    /// elapses before any notification arrives.
    ///
    /// # Errors
    ///
    /// Returns a connection, protocol, frame-limit, or server error if the
    /// stream closes or emits an invalid/error frame.
    pub fn poll_notification(&mut self, timeout: Duration) -> Result<Option<PgNotification>> {
        if let Some(notification) = self.notifications.pop_front() {
            return Ok(Some(notification));
        }
        self.ensure_open()?;

        let deadline = Instant::now() + timeout;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            let read_window = remaining.max(Duration::from_millis(1));
            let maybe_msg = self.try_recv_async_message(read_window)?;
            let Some(msg) = maybe_msg else {
                return Ok(None);
            };
            match msg {
                BackendMessage::NotificationResponse(notification) => {
                    return Ok(Some(notification));
                }
                BackendMessage::NoticeResponse(_) => {}
                BackendMessage::ParameterStatus { name, value } => {
                    self.server_parameters.insert(name, value);
                }
                BackendMessage::ErrorResponse(details) => {
                    let ferr = details.to_forge_error();
                    self.last_error = Some(details);
                    return Err(ferr);
                }
                other => {
                    self.broken = true;
                    return Err(protocol_error(format!(
                        "unexpected asynchronous PostgreSQL backend message while polling notifications: {other:?}"
                    )));
                }
            }
            if Instant::now() >= deadline {
                return Ok(None);
            }
        }
    }

    /// Returns `true` if this connection upgraded to TLS via `SSLRequest`.
    pub const fn is_tls(&self) -> bool {
        self.is_tls
    }

    /// Returns the most recent `ReadyForQuery` transaction status.
    pub const fn transaction_status(&self) -> PgTransactionStatus {
        self.transaction_status
    }

    /// Returns the backend process ID advertised in `BackendKeyData`, if received.
    pub const fn backend_pid(&self) -> Option<i32> {
        self.backend_pid
    }

    /// Returns the backend cancellation secret key advertised in `BackendKeyData`, if received.
    pub const fn backend_secret_key(&self) -> Option<i32> {
        self.backend_secret_key
    }

    /// Returns the map of server run-time parameters advertised via `ParameterStatus`.
    pub const fn server_parameters(&self) -> &BTreeMap<String, String> {
        &self.server_parameters
    }

    /// Looks up a single server run-time parameter by name.
    pub fn server_parameter(&self, name: &str) -> Option<&str> {
        self.server_parameters.get(name).map(String::as_str)
    }

    /// Returns the structured [`PgErrorDetails`] from the most recent failed statement, if any.
    pub const fn last_error(&self) -> Option<&PgErrorDetails> {
        self.last_error.as_ref()
    }

    /// Returns `true` if the connection experienced an unrecoverable transport or framing error.
    pub const fn is_broken(&self) -> bool {
        self.broken
    }

    /// Returns `true` if the connection has been closed.
    pub const fn is_closed(&self) -> bool {
        self.closed || self.stream.is_none()
    }

    pub(crate) const fn is_healthy_for_pool(&self) -> bool {
        !self.broken
            && !self.closed
            && self.stream.is_some()
            && matches!(self.transaction_status, PgTransactionStatus::Idle)
    }

    /// Gracefully terminates the session by sending a PostgreSQL `Terminate` (`'X'`)
    /// message and shutting down the underlying TCP socket.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_PG_CONNECTION`] if flushing the `Terminate` frame fails.
    pub fn close(mut self) -> Result<()> {
        if self.closed {
            return Ok(());
        }
        let send_res = if !self.broken && self.stream.is_some() {
            self.send_messages(&[FrontendMessage::Terminate])
        } else {
            Ok(())
        };
        if let Some(reader) = self.stream.take() {
            let _ = reader.get_ref().shutdown_stream();
        }
        self.closed = true;
        send_res
    }

    fn perform_startup_handshake(&mut self, config: PgClientConfig) -> Result<()> {
        let mut startup_params = vec![
            ("user".to_owned(), config.user.clone()),
            ("database".to_owned(), config.database),
            ("client_encoding".to_owned(), "UTF8".to_owned()),
        ];
        if !config.application_name.is_empty() {
            startup_params.push(("application_name".to_owned(), config.application_name));
        }
        self.send_messages(&[FrontendMessage::Startup {
            parameters: startup_params,
        }])?;

        let auth_ctx = StartupAuthContext {
            user: config.user,
            password: config.password,
            allow_cleartext_password: config.allow_cleartext_password,
        };
        let mut authenticated = false;
        let mut scram_state: Option<ScramClient> = None;

        loop {
            let msg = self.recv_message()?;
            match msg {
                BackendMessage::AuthenticationOk
                | BackendMessage::AuthenticationCleartextPassword
                | BackendMessage::AuthenticationMd5Password(_)
                | BackendMessage::AuthenticationSasl(_)
                | BackendMessage::AuthenticationSaslContinue(_)
                | BackendMessage::AuthenticationSaslFinal(_)
                | BackendMessage::AuthenticationUnknown(_) => {
                    if self.handle_auth_message(msg, &auth_ctx, &mut scram_state)? {
                        authenticated = true;
                    }
                }
                BackendMessage::ParameterStatus { name, value } => {
                    self.server_parameters.insert(name, value);
                }
                BackendMessage::BackendKeyData {
                    process_id,
                    secret_key,
                } => {
                    self.backend_pid = Some(process_id);
                    self.backend_secret_key = Some(secret_key);
                }
                BackendMessage::NoticeResponse(_) => {}
                BackendMessage::NotificationResponse(notification) => {
                    self.push_notification(notification);
                }
                BackendMessage::ErrorResponse(details) => {
                    self.broken = true;
                    let ferr = details.to_forge_error();
                    self.last_error = Some(details);
                    return Err(ferr);
                }
                BackendMessage::ReadyForQuery(status) => {
                    if !authenticated {
                        self.broken = true;
                        return Err(auth_error(
                            "server sent ReadyForQuery before AuthenticationOk",
                        ));
                    }
                    self.transaction_status = status;
                    return Ok(());
                }
                other => {
                    self.broken = true;
                    return Err(protocol_error(format!(
                        "unexpected PostgreSQL backend message during startup handshake: {other:?}"
                    )));
                }
            }
        }
    }

    fn handle_auth_message(
        &mut self,
        msg: BackendMessage,
        auth_ctx: &StartupAuthContext,
        scram_state: &mut Option<ScramClient>,
    ) -> Result<bool> {
        match msg {
            BackendMessage::AuthenticationOk => {
                if let Some(scram) = scram_state.as_ref()
                    && !scram.is_completed()
                {
                    self.broken = true;
                    return Err(auth_error(
                        "server sent AuthenticationOk before completing SCRAM-SHA-256 final verification",
                    ));
                }
                Ok(true)
            }
            BackendMessage::AuthenticationCleartextPassword => {
                if !auth_ctx.allow_cleartext_password {
                    self.broken = true;
                    return Err(auth_error(
                        "server requested cleartext password authentication, which is disabled by PgClientConfig::allow_cleartext_password",
                    ));
                }
                let password = require_password(auth_ctx.password.as_ref(), "cleartext password")?;
                self.send_messages(&[FrontendMessage::Password(
                    password.expose_secret().to_owned(),
                )])?;
                Ok(false)
            }
            BackendMessage::AuthenticationMd5Password(salt) => {
                let password = require_password(auth_ctx.password.as_ref(), "MD5")?;
                let md5_response = compute_pg_md5_password(&auth_ctx.user, password, salt);
                self.send_messages(&[FrontendMessage::Password(md5_response)])?;
                Ok(false)
            }
            BackendMessage::AuthenticationSasl(mechanisms) => {
                if !mechanisms.iter().any(|m| m == SCRAM_SHA_256_MECHANISM) {
                    self.broken = true;
                    return Err(auth_error(format!(
                        "server advertised unsupported SASL mechanisms {mechanisms:?}; expected {SCRAM_SHA_256_MECHANISM}"
                    )));
                }
                let password =
                    require_password(auth_ctx.password.as_ref(), SCRAM_SHA_256_MECHANISM)?.clone();
                let client = ScramClient::new(password)?;
                let client_first = client.client_first_message();
                *scram_state = Some(client);
                self.send_messages(&[FrontendMessage::SaslInitialResponse {
                    mechanism: SCRAM_SHA_256_MECHANISM.to_owned(),
                    initial_response: Some(client_first.into_bytes()),
                }])?;
                Ok(false)
            }
            BackendMessage::AuthenticationSaslContinue(server_first) => {
                let Some(client) = scram_state.as_mut() else {
                    self.broken = true;
                    return Err(auth_error(
                        "received AuthenticationSASLContinue without active SCRAM handshake",
                    ));
                };
                let client_final = client.handle_server_first(&server_first)?;
                self.send_messages(&[FrontendMessage::SaslResponse(client_final.into_bytes())])?;
                Ok(false)
            }
            BackendMessage::AuthenticationSaslFinal(server_final) => {
                let Some(client) = scram_state.as_mut() else {
                    self.broken = true;
                    return Err(auth_error(
                        "received AuthenticationSASLFinal without active SCRAM handshake",
                    ));
                };
                client.verify_server_final(&server_final)?;
                Ok(false)
            }
            BackendMessage::AuthenticationUnknown(code) => {
                self.broken = true;
                Err(auth_error(format!(
                    "unsupported PostgreSQL authentication method code: {code}"
                )))
            }
            other => {
                self.broken = true;
                Err(protocol_error(format!(
                    "unexpected authentication message: {other:?}"
                )))
            }
        }
    }

    fn ensure_open(&self) -> Result<()> {
        if self.closed || self.stream.is_none() {
            return Err(conn_error("PostgreSQL connection is already closed"));
        }
        if self.broken {
            return Err(conn_error(
                "PostgreSQL connection is broken and must be re-established",
            ));
        }
        Ok(())
    }

    fn send_messages(&mut self, messages: &[FrontendMessage]) -> Result<()> {
        let mut wire_buf = Vec::new();
        for msg in messages {
            let encoded = encode_frontend_message(msg)?;
            wire_buf.extend_from_slice(&encoded);
        }

        let Some(reader) = self.stream.as_mut() else {
            return Err(conn_error("PostgreSQL connection stream is unavailable"));
        };
        let writer = reader.get_mut();
        if let Err(err) = writer.write_all(&wire_buf).and_then(|()| writer.flush()) {
            self.broken = true;
            return Err(conn_error(format!(
                "failed to write PostgreSQL wire frame(s): {err}"
            )));
        }
        Ok(())
    }

    fn push_notification(&mut self, notification: PgNotification) {
        if self.max_notifications == 0 {
            return;
        }
        while self.notifications.len() >= self.max_notifications {
            let _ = self.notifications.pop_front();
        }
        self.notifications.push_back(notification);
    }

    fn try_recv_async_message(&mut self, timeout: Duration) -> Result<Option<BackendMessage>> {
        let io_timeout = self.io_timeout;
        let max_frame_bytes = self.max_frame_bytes;
        let Some(reader) = self.stream.as_mut() else {
            return Err(conn_error("PostgreSQL connection stream is unavailable"));
        };

        let mut tag_buf = [0_u8; 1];
        if reader.buffer().is_empty() {
            let _ = reader.get_ref().set_read_timeout(Some(timeout));
        }

        let first_read = reader.read(&mut tag_buf);
        let _ = reader.get_ref().set_read_timeout(Some(io_timeout));

        match first_read {
            Ok(0) => {
                self.broken = true;
                Err(conn_error(
                    "PostgreSQL server closed connection while waiting for notification",
                ))
            }
            Ok(_) => match read_backend_message_after_tag(reader, tag_buf[0], max_frame_bytes) {
                Ok(msg) => Ok(Some(msg)),
                Err(err) => {
                    self.broken = true;
                    Err(err)
                }
            },
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                Ok(None)
            }
            Err(err) => {
                self.broken = true;
                Err(conn_error(format!(
                    "failed to poll PostgreSQL notification: {err}"
                )))
            }
        }
    }

    fn recv_message(&mut self) -> Result<BackendMessage> {
        let Some(reader) = self.stream.as_mut() else {
            return Err(conn_error("PostgreSQL connection stream is unavailable"));
        };
        match read_backend_message(reader, self.max_frame_bytes) {
            Ok(msg) => Ok(msg),
            Err(err) => {
                self.broken = true;
                Err(err)
            }
        }
    }
}

impl Drop for PgConnection {
    fn drop(&mut self) {
        if !self.closed && !self.broken && self.stream.is_some() {
            let _ = self.send_messages(&[FrontendMessage::Terminate]);
        }
        if let Some(reader) = self.stream.take() {
            let _ = reader.get_ref().shutdown_stream();
        }
        self.closed = true;
    }
}

/// RAII transaction guard over a [`PgConnection`].
///
/// Supports `COMMIT`, explicit `ROLLBACK`, injection-safe `SAVEPOINT` /
/// `ROLLBACK TO SAVEPOINT` / `RELEASE SAVEPOINT` (validated through [`crate::Identifier`]),
/// and automatic `ROLLBACK` on `Drop` if left uncommitted.
#[derive(Debug)]
pub struct PgTx<'a> {
    conn: &'a mut PgConnection,
    finished: bool,
}

impl PgTx<'_> {
    /// Executes one or more SQL statements inside this transaction via Simple Query (`'Q'`).
    ///
    /// # Errors
    ///
    /// Returns any error reported by [`PgConnection::simple_query`].
    pub fn simple_query(&mut self, sql: &str) -> Result<Vec<PgQueryResult>> {
        self.conn.simple_query(sql)
    }

    /// Executes a parameterized SQL query inside this transaction via Extended Query.
    ///
    /// # Errors
    ///
    /// Returns any error reported by [`PgConnection::query`].
    pub fn query(&mut self, sql: &str, params: &[SqlValue]) -> Result<PgQueryResult> {
        self.conn.query(sql, params)
    }

    /// Executes a parameterized DML/DDL statement inside this transaction and
    /// returns the affected row count.
    ///
    /// # Errors
    ///
    /// Returns any error reported by [`PgConnection::execute`].
    pub fn execute(&mut self, sql: &str, params: &[SqlValue]) -> Result<u64> {
        self.conn.execute(sql, params)
    }

    /// Executes a PostgreSQL [`SelectBuilder`] inside this transaction.
    ///
    /// # Errors
    ///
    /// Returns any error reported by [`PgConnection::query_select`].
    pub fn query_select(&mut self, builder: &SelectBuilder) -> Result<PgQueryResult> {
        self.conn.query_select(builder)
    }

    /// Executes a PostgreSQL [`CreateTableBuilder`] inside this transaction.
    ///
    /// # Errors
    ///
    /// Returns any error reported by [`PgConnection::execute_create_table`].
    pub fn execute_create_table(&mut self, builder: &CreateTableBuilder) -> Result<PgQueryResult> {
        self.conn.execute_create_table(builder)
    }

    /// Creates a named savepoint (`SAVEPOINT "<name>"`), strictly validating
    /// `name` as an injection-safe SQL [`crate::Identifier`].
    ///
    /// # Errors
    ///
    /// Returns [`crate::ERR_DATA_INVALID_IDENTIFIER`] if `name` is invalid, or
    /// any server/connection error while executing `SAVEPOINT`.
    pub fn savepoint(&mut self, name: impl IntoIdentifier) -> Result<()> {
        let ident = name.into_identifier()?;
        let sql = format!("SAVEPOINT {}", ident.quote(SqlDialect::Postgres));
        let _ = self.conn.simple_query(&sql)?;
        Ok(())
    }

    /// Rolls back to a previously created savepoint (`ROLLBACK TO SAVEPOINT "<name>"`).
    ///
    /// # Errors
    ///
    /// Returns [`crate::ERR_DATA_INVALID_IDENTIFIER`] if `name` is invalid, or
    /// any server/connection error while executing `ROLLBACK TO SAVEPOINT`.
    pub fn rollback_to_savepoint(&mut self, name: impl IntoIdentifier) -> Result<()> {
        let ident = name.into_identifier()?;
        let sql = format!(
            "ROLLBACK TO SAVEPOINT {}",
            ident.quote(SqlDialect::Postgres)
        );
        let _ = self.conn.simple_query(&sql)?;
        Ok(())
    }

    /// Releases a previously created savepoint (`RELEASE SAVEPOINT "<name>"`).
    ///
    /// # Errors
    ///
    /// Returns [`crate::ERR_DATA_INVALID_IDENTIFIER`] if `name` is invalid, or
    /// any server/connection error while executing `RELEASE SAVEPOINT`.
    pub fn release_savepoint(&mut self, name: impl IntoIdentifier) -> Result<()> {
        let ident = name.into_identifier()?;
        let sql = format!("RELEASE SAVEPOINT {}", ident.quote(SqlDialect::Postgres));
        let _ = self.conn.simple_query(&sql)?;
        Ok(())
    }

    /// Commits this transaction (`COMMIT`).
    ///
    /// # Errors
    ///
    /// Returns any server or connection error emitted during `COMMIT`.
    pub fn commit(mut self) -> Result<()> {
        self.finished = true;
        let _ = self.conn.simple_query("COMMIT")?;
        Ok(())
    }

    /// Explicitly rolls back this transaction (`ROLLBACK`).
    ///
    /// # Errors
    ///
    /// Returns any server or connection error emitted during `ROLLBACK`.
    pub fn rollback(mut self) -> Result<()> {
        self.finished = true;
        let _ = self.conn.simple_query("ROLLBACK")?;
        Ok(())
    }
}

impl Drop for PgTx<'_> {
    fn drop(&mut self) {
        if !self.finished && !self.conn.is_broken() && !self.conn.is_closed() {
            if self.conn.simple_query("ROLLBACK").is_err() {
                self.conn.broken = true;
            }
            self.finished = true;
        }
    }
}

fn connect_tcp(config: &PgClientConfig) -> Result<TcpStream> {
    let addrs: Vec<_> = (config.host.as_str(), config.port)
        .to_socket_addrs()
        .map_err(|err| {
            conn_error(format!(
                "failed to resolve PostgreSQL endpoint '{}:{}': {err}",
                config.host, config.port
            ))
        })?
        .collect();

    if addrs.is_empty() {
        return Err(conn_error(format!(
            "PostgreSQL endpoint '{}:{}' resolved to zero socket addresses",
            config.host, config.port
        )));
    }

    let mut last_err = None;
    let mut connected = None;
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, config.connect_timeout) {
            Ok(stream) => {
                connected = Some(stream);
                break;
            }
            Err(err) => {
                last_err = Some(err);
            }
        }
    }

    let Some(stream) = connected else {
        let detail = last_err.map_or_else(|| "unknown error".to_owned(), |e| e.to_string());
        return Err(conn_error(format!(
            "failed to connect to PostgreSQL endpoint '{}:{}': {detail}",
            config.host, config.port
        )));
    };

    stream
        .set_read_timeout(Some(config.io_timeout))
        .map_err(|err| conn_error(format!("failed to set socket read timeout: {err}")))?;
    stream
        .set_write_timeout(Some(config.io_timeout))
        .map_err(|err| conn_error(format!("failed to set socket write timeout: {err}")))?;
    stream
        .set_nodelay(true)
        .map_err(|err| conn_error(format!("failed to set TCP_NODELAY: {err}")))?;

    Ok(stream)
}

fn negotiate_ssl(
    mut stream: TcpStream,
    config: &PgClientConfig,
) -> Result<(Box<dyn PgIoStream>, bool)> {
    match config.ssl_mode {
        PgSslMode::Disable => Ok((Box::new(stream), false)),
        PgSslMode::Prefer | PgSslMode::Require => {
            let ssl_req = encode_frontend_message(&FrontendMessage::SslRequest)?;
            stream
                .write_all(&ssl_req)
                .and_then(|()| stream.flush())
                .map_err(|err| {
                    conn_error(format!("failed to write PostgreSQL SSLRequest: {err}"))
                })?;

            let mut reply = [0_u8; 1];
            stream.read_exact(&mut reply).map_err(|err| {
                conn_error(format!(
                    "failed to read PostgreSQL SSLRequest response byte: {err}"
                ))
            })?;

            match reply[0] {
                b'S' => {
                    let Some(upgrader) = config.tls_upgrader.as_ref() else {
                        return Err(ForgeError::new(
                            ERR_DATA_PG_TLS_REQUIRED,
                            "PostgreSQL server accepted SSLRequest ('S'), but no PgTlsUpgrader was configured",
                        ));
                    };
                    let tls_stream = upgrader.upgrade(stream, &config.host)?;
                    Ok((tls_stream, true))
                }
                b'N' => {
                    if config.ssl_mode == PgSslMode::Require {
                        Err(ForgeError::new(
                            ERR_DATA_PG_TLS_REQUIRED,
                            "PostgreSQL server refused SSLRequest ('N') while PgSslMode::Require is enabled",
                        ))
                    } else {
                        Ok((Box::new(stream), false))
                    }
                }
                other => Err(protocol_error(format!(
                    "unexpected PostgreSQL SSLRequest response byte: 0x{other:02x}"
                ))),
            }
        }
    }
}

struct CopyOutCollection {
    chunks: Vec<Vec<u8>>,
    limit_exceeded: Option<usize>,
    pending_error: Option<PgErrorDetails>,
}

struct StartupAuthContext {
    user: String,
    password: Option<SecretString>,
    allow_cleartext_password: bool,
}

fn require_password<'a>(
    password: Option<&'a SecretString>,
    method: &str,
) -> Result<&'a SecretString> {
    password.ok_or_else(|| {
        auth_error(format!(
            "PostgreSQL server requested {method} authentication, but no password was configured"
        ))
    })
}

fn decode_row(
    columns: &Arc<[PgColumnDescription]>,
    raw_fields: &[Option<Vec<u8>>],
) -> Result<PgRow> {
    if raw_fields.len() != columns.len() {
        return Err(protocol_error(format!(
            "DataRow column count ({}) does not match RowDescription count ({})",
            raw_fields.len(),
            columns.len()
        )));
    }
    let mut values = Vec::with_capacity(raw_fields.len());
    for (raw, col) in raw_fields.iter().zip(columns.iter()) {
        values.push(decode_pg_value(raw.as_deref(), col)?);
    }
    Ok(PgRow {
        columns: Arc::clone(columns),
        values,
    })
}

pub(crate) fn conn_error(message: impl Into<String>) -> ForgeError {
    ForgeError::new(ERR_DATA_PG_CONNECTION, message)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_config_redacts_password_in_debug_output() {
        let test_pw = ["redaction", "check", "value"].join("-");
        let cfg = PgClientConfig::new("127.0.0.1", "alice", "forge_db")
            .with_port(5433)
            .with_password(test_pw.as_str());

        let debug_str = format!("{cfg:?}");
        assert!(debug_str.contains(REDACTED_PLACEHOLDER));
        assert!(!debug_str.contains(&test_pw));
        assert!(!cfg.allow_cleartext_password());
        assert_eq!(cfg.max_frame_bytes(), DEFAULT_MAX_FRAME_BYTES);
    }
}
