//! PostgreSQL Wire Protocol v3.0 message framing, encoding, bounded decoding,
//! and typed [`SqlValue`] parameter/column conversion.
//!
//! All framing strictly enforces big-endian network byte order per the
//! PostgreSQL Frontend/Backend Protocol v3.0 specification (`196608` =
//! `0x0003_0000`) and validates every incoming backend frame length against
//! `max_frame_bytes` using [`Vec::try_reserve_exact`] **before** allocating
//! payload buffers so a corrupted or hostile server cannot trigger OOM.

use core::fmt;
use std::io::{Read, Write};

use forge_foundation::{ForgeError, Result};
use forge_security::{decode_hex, encode_hex_lower};

use crate::query::SqlValue;
use crate::{ERR_DATA_PG_FRAME_TOO_LARGE, ERR_DATA_PG_PROTOCOL, ERR_DATA_PG_SERVER_ERROR};

/// PostgreSQL Wire Protocol v3.0 version number (`3 << 16 | 0 = 196608`).
pub const PG_PROTOCOL_VERSION_3_0: i32 = 196_608;

/// PostgreSQL Wire Protocol v3.0 `SSLRequest` magic code (`80877103` = `0x04D2162F`).
pub const PG_SSL_REQUEST_CODE: i32 = 80_877_103;

/// Default maximum permitted backend wire frame size (`16 MiB`).
pub const DEFAULT_MAX_FRAME_BYTES: usize = 16 * 1024 * 1024;

/// Minimum valid PostgreSQL wire frame length field (the 4-byte length prefix itself).
pub const MIN_PG_FRAME_BYTES: usize = 4;

/// PostgreSQL built-in type OID for `BOOL`.
pub const OID_BOOL: u32 = 16;
/// PostgreSQL built-in type OID for `BYTEA`.
pub const OID_BYTEA: u32 = 17;
/// PostgreSQL built-in type OID for `INT8` (`BIGINT`).
pub const OID_INT8: u32 = 20;
/// PostgreSQL built-in type OID for `INT2` (`SMALLINT`).
pub const OID_INT2: u32 = 21;
/// PostgreSQL built-in type OID for `INT4` (`INTEGER`).
pub const OID_INT4: u32 = 23;
/// PostgreSQL built-in type OID for `TEXT`.
pub const OID_TEXT: u32 = 25;
/// PostgreSQL built-in type OID for `FLOAT4` (`REAL`).
pub const OID_FLOAT4: u32 = 700;
/// PostgreSQL built-in type OID for `FLOAT8` (`DOUBLE PRECISION`).
pub const OID_FLOAT8: u32 = 701;
/// PostgreSQL built-in type OID for `BPCHAR` (`CHAR(n)`).
pub const OID_BPCHAR: u32 = 1042;
/// PostgreSQL built-in type OID for `VARCHAR`.
pub const OID_VARCHAR: u32 = 1043;

/// Wire encoding format for PostgreSQL parameters and result columns.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PgFieldFormat {
    /// Text format (`0`).
    Text,
    /// Binary format (`1`).
    Binary,
}

impl PgFieldFormat {
    /// Converts this format to its wire `Int16` code (`0` for text, `1` for binary).
    pub const fn code(self) -> i16 {
        match self {
            Self::Text => 0,
            Self::Binary => 1,
        }
    }

    /// Decodes a wire `Int16` format code into a [`PgFieldFormat`].
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_PG_PROTOCOL`] if `code` is neither `0` nor `1`.
    pub fn from_code(code: i16) -> Result<Self> {
        match code {
            0 => Ok(Self::Text),
            1 => Ok(Self::Binary),
            other => Err(protocol_error(format!(
                "unsupported PostgreSQL field format code: {other}"
            ))),
        }
    }
}

/// Target kind for PostgreSQL `Describe` (`'D'`) and `Close` (`'C'`) messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PgTargetKind {
    /// Prepared statement (`'S'`).
    Statement,
    /// Bound portal (`'P'`).
    Portal,
}

impl PgTargetKind {
    /// Returns the wire discriminator byte (`b'S'` or `b'P'`).
    pub const fn tag_byte(self) -> u8 {
        match self {
            Self::Statement => b'S',
            Self::Portal => b'P',
        }
    }
}

/// Transaction indicator reported in PostgreSQL `ReadyForQuery` (`'Z'`) frames.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PgTransactionStatus {
    /// Idle (not in a transaction block, `'I'`).
    Idle,
    /// Active transaction block (`'T'`).
    InTransaction,
    /// Failed transaction block (`'E'`); queries are rejected until `ROLLBACK`.
    FailedTransaction,
}

impl PgTransactionStatus {
    /// Decodes the wire status byte from a `ReadyForQuery` (`'Z'`) frame.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_PG_PROTOCOL`] for any status byte other than `b'I'`, `b'T'`, or `b'E'`.
    pub fn from_byte(byte: u8) -> Result<Self> {
        match byte {
            b'I' => Ok(Self::Idle),
            b'T' => Ok(Self::InTransaction),
            b'E' => Ok(Self::FailedTransaction),
            other => Err(protocol_error(format!(
                "invalid ReadyForQuery transaction status byte: 0x{other:02x}"
            ))),
        }
    }

    /// Returns the wire status byte (`b'I'`, `b'T'`, or `b'E'`).
    pub const fn as_byte(self) -> u8 {
        match self {
            Self::Idle => b'I',
            Self::InTransaction => b'T',
            Self::FailedTransaction => b'E',
        }
    }
}

/// Structured fields parsed from a PostgreSQL `ErrorResponse` (`'E'`) or
/// `NoticeResponse` (`'N'`) backend message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PgErrorDetails {
    /// Localized severity (`'S'`, e.g. `"ERROR"`, `"FATAL"`, `"WARNING"`).
    pub severity: String,
    /// Non-localized severity (`'V'`), if provided by the server.
    pub severity_non_localized: Option<String>,
    /// Five-character SQLSTATE code (`'C'`, e.g. `"23505"`).
    pub sqlstate: String,
    /// Primary human-readable error message (`'M'`).
    pub message: String,
    /// Optional secondary detail message (`'D'`).
    pub detail: Option<String>,
    /// Optional hint for resolving the issue (`'H'`).
    pub hint: Option<String>,
    /// Optional statement cursor position (`'P'`).
    pub position: Option<String>,
    /// Optional schema name (`'s'`).
    pub schema: Option<String>,
    /// Optional table name (`'t'`).
    pub table: Option<String>,
    /// Optional column name (`'c'`).
    pub column: Option<String>,
    /// Optional constraint name (`'n'`).
    pub constraint: Option<String>,
}

impl PgErrorDetails {
    /// Converts this structured PostgreSQL error into a [`ForgeError`] carrying
    /// [`ERR_DATA_PG_SERVER_ERROR`], SQLSTATE, severity, message, detail, and hint.
    pub fn to_forge_error(&self) -> ForgeError {
        let mut msg = format!(
            "PostgreSQL {} [{}]: {}",
            if self.severity.is_empty() {
                "ERROR"
            } else {
                &self.severity
            },
            self.sqlstate,
            self.message
        );
        if let Some(detail) = &self.detail {
            msg.push_str(" | detail: ");
            msg.push_str(detail);
        }
        if let Some(hint) = &self.hint {
            msg.push_str(" | hint: ");
            msg.push_str(hint);
        }
        let mut err = ForgeError::new(ERR_DATA_PG_SERVER_ERROR, msg);
        if !self.sqlstate.is_empty() {
            err = err.with_context(format!("SQLSTATE {}", self.sqlstate));
        }
        err
    }
}

impl fmt::Display for PgErrorDetails {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} [{}]: {}", self.severity, self.sqlstate, self.message)?;
        if let Some(detail) = &self.detail {
            write!(f, " (detail: {detail})")?;
        }
        if let Some(hint) = &self.hint {
            write!(f, " (hint: {hint})")?;
        }
        Ok(())
    }
}

/// Column metadata parsed from a PostgreSQL `RowDescription` (`'T'`) message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PgColumnDescription {
    /// Column name.
    pub name: String,
    /// Table OID (or `0` if the column is not attributable to a specific table).
    pub table_oid: u32,
    /// Attribute number within the table (or `0`).
    pub column_attr_num: i16,
    /// PostgreSQL data type OID (e.g. [`OID_INT8`], [`OID_TEXT`], [`OID_BYTEA`]).
    pub type_oid: u32,
    /// Data type size (`pg_type.typlen`; negative values denote variable-width types).
    pub type_size: i16,
    /// Type-specific modifier (`pg_attribute.atttypmod`).
    pub type_modifier: i32,
    /// Wire encoding format ([`PgFieldFormat::Text`] or [`PgFieldFormat::Binary`]).
    pub format: PgFieldFormat,
}

/// Overall wire format reported by PostgreSQL `CopyInResponse` (`'G'`) and
/// `CopyOutResponse` (`'H'`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PgCopyFormat {
    /// Textual or CSV copy stream (`0`).
    Text,
    /// Binary copy stream (`1`).
    Binary,
}

impl PgCopyFormat {
    /// Converts this copy format to its 1-byte wire discriminator (`0` or `1`).
    pub const fn as_byte(self) -> u8 {
        match self {
            Self::Text => 0,
            Self::Binary => 1,
        }
    }

    /// Decodes a 1-byte wire discriminator (`0` = text, `1` = binary).
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_PG_PROTOCOL`] for any byte other than `0` or `1`.
    pub fn from_byte(byte: u8) -> Result<Self> {
        match byte {
            0 => Ok(Self::Text),
            1 => Ok(Self::Binary),
            other => Err(protocol_error(format!(
                "unsupported PostgreSQL COPY overall format byte: 0x{other:02x}"
            ))),
        }
    }
}

/// Metadata parsed from a PostgreSQL `CopyInResponse` (`'G'`) or
/// `CopyOutResponse` (`'H'`) backend message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PgCopyResponse {
    /// Overall format of the copy operation (`Text` or `Binary`).
    pub overall_format: PgCopyFormat,
    /// Per-column wire format codes.
    pub column_formats: Vec<PgFieldFormat>,
}

/// Asynchronous notification decoded from a PostgreSQL `NotificationResponse`
/// (`'A'`) backend message (`LISTEN` / `NOTIFY`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PgNotification {
    /// Process ID of the notifying PostgreSQL backend session.
    pub process_id: i32,
    /// Notification channel name.
    pub channel: String,
    /// Notification payload string (empty string when no payload was supplied).
    pub payload: String,
}

/// PostgreSQL Wire Protocol v3.0 frontend (client-to-server) message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FrontendMessage {
    /// 8-byte TLS negotiation prelude `SSLRequest` (`len=8`, `code=80877103`).
    SslRequest,
    /// Initial connection `StartupMessage` carrying protocol version `3.0` and
    /// key/value startup parameters (`user`, `database`, `application_name`,
    /// `client_encoding`, etc.).
    Startup {
        /// Ordered startup parameter `(name, value)` pairs.
        parameters: Vec<(String, String)>,
    },
    /// `PasswordMessage` (`'p'`) carrying a NUL-terminated cleartext or MD5 password.
    Password(String),
    /// `SASLInitialResponse` (`'p'`) selecting a SASL mechanism and optional initial payload.
    SaslInitialResponse {
        /// SASL mechanism name (for example `"SCRAM-SHA-256"`).
        mechanism: String,
        /// Optional initial client SASL response bytes.
        initial_response: Option<Vec<u8>>,
    },
    /// `SASLResponse` (`'p'`) carrying a subsequent SASL exchange payload.
    SaslResponse(Vec<u8>),
    /// Simple Query (`'Q'`) message.
    Query(String),
    /// Extended Query `Parse` (`'P'`) message.
    Parse {
        /// Destination prepared statement name (`""` for unnamed statement).
        statement: String,
        /// SQL query text.
        query: String,
        /// Optional parameter type OIDs (`0` instructs the server to infer the type).
        param_types: Vec<u32>,
    },
    /// Extended Query `Bind` (`'B'`) message.
    Bind {
        /// Destination portal name (`""` for unnamed portal).
        portal: String,
        /// Source prepared statement name (`""` for unnamed statement).
        statement: String,
        /// Parameter format codes (empty = all text, length 1 = uniform, or per-parameter).
        param_formats: Vec<PgFieldFormat>,
        /// Bound parameter values (`None` encodes SQL `NULL` as `-1`).
        params: Vec<Option<Vec<u8>>>,
        /// Result column format codes (empty = all text, length 1 = uniform, or per-column).
        result_formats: Vec<PgFieldFormat>,
    },
    /// Extended Query `Describe` (`'D'`) message.
    Describe {
        /// Whether describing a prepared statement or bound portal.
        target: PgTargetKind,
        /// Target name (`""` for unnamed).
        name: String,
    },
    /// Extended Query `Execute` (`'E'`) message.
    Execute {
        /// Portal name (`""` for unnamed portal).
        portal: String,
        /// Maximum number of rows to return (`0` = no limit).
        max_rows: i32,
    },
    /// Extended Query `Close` (`'C'`) message.
    Close {
        /// Whether closing a prepared statement or bound portal.
        target: PgTargetKind,
        /// Target name (`""` for unnamed).
        name: String,
    },
    /// Extended Query `Sync` (`'S'`) message.
    Sync,
    /// `CopyData` (`'d'`) chunk sent during `COPY ... FROM STDIN`.
    CopyData(Vec<u8>),
    /// `CopyDone` (`'c'`) terminator completing a `COPY IN` stream.
    CopyDone,
    /// `CopyFail` (`'f'`) abort carrying a client-provided error reason.
    CopyFail(String),
    /// Graceful connection termination `Terminate` (`'X'`) message.
    Terminate,
}

/// PostgreSQL Wire Protocol v3.0 backend (server-to-client) message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BackendMessage {
    /// `AuthenticationOk` (`'R'`, code `0`).
    AuthenticationOk,
    /// `AuthenticationCleartextPassword` (`'R'`, code `3`).
    AuthenticationCleartextPassword,
    /// `AuthenticationMD5Password` (`'R'`, code `5`) with 4-byte salt.
    AuthenticationMd5Password([u8; 4]),
    /// `AuthenticationSASL` (`'R'`, code `10`) advertising supported SASL mechanisms.
    AuthenticationSasl(Vec<String>),
    /// `AuthenticationSASLContinue` (`'R'`, code `11`) carrying server SASL challenge bytes.
    AuthenticationSaslContinue(Vec<u8>),
    /// `AuthenticationSASLFinal` (`'R'`, code `12`) carrying final server SASL verification bytes.
    AuthenticationSaslFinal(Vec<u8>),
    /// Unrecognized authentication request code (`'R'`).
    AuthenticationUnknown(i32),
    /// `ParameterStatus` (`'S'`) reporting a run-time server parameter.
    ParameterStatus {
        /// Parameter name (e.g. `"server_version"`, `"client_encoding"`).
        name: String,
        /// Parameter value.
        value: String,
    },
    /// `BackendKeyData` (`'K'`) providing cancellation credentials.
    BackendKeyData {
        /// Backend process ID.
        process_id: i32,
        /// Backend secret key.
        secret_key: i32,
    },
    /// `ReadyForQuery` (`'Z'`) indicating readiness and current transaction status.
    ReadyForQuery(PgTransactionStatus),
    /// `RowDescription` (`'T'`) describing columns of subsequent [`Self::DataRow`] frames.
    RowDescription(Vec<PgColumnDescription>),
    /// `DataRow` (`'D'`) carrying raw column byte buffers (`None` = SQL `NULL`).
    DataRow(Vec<Option<Vec<u8>>>),
    /// `CommandComplete` (`'C'`) carrying the command completion tag (e.g. `"SELECT 1"`).
    CommandComplete(String),
    /// `ParseComplete` (`'1'`).
    ParseComplete,
    /// `BindComplete` (`'2'`).
    BindComplete,
    /// `CloseComplete` (`'3'`).
    CloseComplete,
    /// `EmptyQueryResponse` (`'I'`).
    EmptyQueryResponse,
    /// `NoData` (`'n'`).
    NoData,
    /// `ParameterDescription` (`'t'`) carrying parameter type OIDs.
    ParameterDescription(Vec<u32>),
    /// `CopyInResponse` (`'G'`) signaling readiness to receive `CopyData` frames.
    CopyInResponse(PgCopyResponse),
    /// `CopyOutResponse` (`'H'`) signaling start of backend `CopyData` frames.
    CopyOutResponse(PgCopyResponse),
    /// `CopyData` (`'d'`) chunk delivered during `COPY ... TO STDOUT`.
    CopyData(Vec<u8>),
    /// `CopyDone` (`'c'`) signaling completion of backend `CopyData` frames.
    CopyDone,
    /// `NotificationResponse` (`'A'`) carrying an asynchronous `LISTEN`/`NOTIFY` event.
    NotificationResponse(PgNotification),
    /// `NoticeResponse` (`'N'`).
    NoticeResponse(PgErrorDetails),
    /// `ErrorResponse` (`'E'`).
    ErrorResponse(PgErrorDetails),
}

/// Encodes a [`FrontendMessage`] into its exact big-endian PostgreSQL v3.0 wire bytes.
///
/// # Errors
///
/// Returns [`ERR_DATA_PG_PROTOCOL`] if any C-string field contains an embedded
/// NUL byte (`\0`) or if a frame length exceeds `i32::MAX`.
pub fn encode_frontend_message(msg: &FrontendMessage) -> Result<Vec<u8>> {
    match msg {
        FrontendMessage::SslRequest => frame_without_tag(&PG_SSL_REQUEST_CODE.to_be_bytes()),
        FrontendMessage::Startup { parameters } => {
            let mut body = Vec::new();
            body.extend_from_slice(&PG_PROTOCOL_VERSION_3_0.to_be_bytes());
            for (key, value) in parameters {
                push_cstr(&mut body, key, "startup parameter name")?;
                push_cstr(&mut body, value, "startup parameter value")?;
            }
            body.push(0);
            frame_without_tag(&body)
        }
        FrontendMessage::Password(secret) => {
            let mut body = Vec::with_capacity(secret.len() + 1);
            push_cstr(&mut body, secret, "password message")?;
            frame_with_tag(b'p', &body)
        }
        FrontendMessage::SaslInitialResponse {
            mechanism,
            initial_response,
        } => {
            let mut body = Vec::new();
            push_cstr(&mut body, mechanism, "SASL mechanism")?;
            match initial_response {
                None => body.extend_from_slice(&(-1_i32).to_be_bytes()),
                Some(bytes) => {
                    let len = i32_len(bytes.len(), "SASL initial response")?;
                    body.extend_from_slice(&len.to_be_bytes());
                    body.extend_from_slice(bytes);
                }
            }
            frame_with_tag(b'p', &body)
        }
        FrontendMessage::SaslResponse(bytes) => frame_with_tag(b'p', bytes),
        FrontendMessage::Query(sql) => {
            let mut body = Vec::with_capacity(sql.len() + 1);
            push_cstr(&mut body, sql, "query SQL")?;
            frame_with_tag(b'Q', &body)
        }
        FrontendMessage::Parse {
            statement,
            query,
            param_types,
        } => {
            let mut body = Vec::new();
            push_cstr(&mut body, statement, "Parse statement name")?;
            push_cstr(&mut body, query, "Parse query SQL")?;
            let count = i16_len(param_types.len(), "Parse parameter types")?;
            body.extend_from_slice(&count.to_be_bytes());
            for oid in param_types {
                body.extend_from_slice(&oid.to_be_bytes());
            }
            frame_with_tag(b'P', &body)
        }
        FrontendMessage::Bind {
            portal,
            statement,
            param_formats,
            params,
            result_formats,
        } => encode_bind_message(portal, statement, param_formats, params, result_formats),
        FrontendMessage::Describe { target, name } => {
            let mut body = Vec::with_capacity(name.len() + 2);
            body.push(target.tag_byte());
            push_cstr(&mut body, name, "Describe target name")?;
            frame_with_tag(b'D', &body)
        }
        FrontendMessage::Execute { portal, max_rows } => {
            let mut body = Vec::with_capacity(portal.len() + 5);
            push_cstr(&mut body, portal, "Execute portal name")?;
            body.extend_from_slice(&max_rows.to_be_bytes());
            frame_with_tag(b'E', &body)
        }
        FrontendMessage::Close { target, name } => {
            let mut body = Vec::with_capacity(name.len() + 2);
            body.push(target.tag_byte());
            push_cstr(&mut body, name, "Close target name")?;
            frame_with_tag(b'C', &body)
        }
        FrontendMessage::Sync => frame_with_tag(b'S', &[]),
        FrontendMessage::CopyData(data) => frame_with_tag(b'd', data),
        FrontendMessage::CopyDone => frame_with_tag(b'c', &[]),
        FrontendMessage::CopyFail(reason) => {
            let mut body = Vec::with_capacity(reason.len() + 1);
            push_cstr(&mut body, reason, "CopyFail error message")?;
            frame_with_tag(b'f', &body)
        }
        FrontendMessage::Terminate => frame_with_tag(b'X', &[]),
    }
}

fn encode_bind_message(
    portal: &str,
    statement: &str,
    param_formats: &[PgFieldFormat],
    params: &[Option<Vec<u8>>],
    result_formats: &[PgFieldFormat],
) -> Result<Vec<u8>> {
    let mut body = Vec::new();
    push_cstr(&mut body, portal, "Bind portal name")?;
    push_cstr(&mut body, statement, "Bind statement name")?;

    let fmt_count = i16_len(param_formats.len(), "Bind parameter format codes")?;
    body.extend_from_slice(&fmt_count.to_be_bytes());
    for fmt_code in param_formats {
        body.extend_from_slice(&fmt_code.code().to_be_bytes());
    }

    let param_count = i16_len(params.len(), "Bind parameter count")?;
    body.extend_from_slice(&param_count.to_be_bytes());
    for param in params {
        match param {
            None => body.extend_from_slice(&(-1_i32).to_be_bytes()),
            Some(bytes) => {
                let len = i32_len(bytes.len(), "Bind parameter value")?;
                body.extend_from_slice(&len.to_be_bytes());
                body.extend_from_slice(bytes);
            }
        }
    }

    let res_fmt_count = i16_len(result_formats.len(), "Bind result format codes")?;
    body.extend_from_slice(&res_fmt_count.to_be_bytes());
    for fmt_code in result_formats {
        body.extend_from_slice(&fmt_code.code().to_be_bytes());
    }
    frame_with_tag(b'B', &body)
}

/// Writes an encoded [`FrontendMessage`] to `writer`.
///
/// # Errors
///
/// Returns [`ERR_DATA_PG_PROTOCOL`] on encoding failure or [`crate::ERR_DATA_PG_CONNECTION`]
/// on an underlying I/O error.
pub fn write_frontend_message<W: Write>(writer: &mut W, msg: &FrontendMessage) -> Result<()> {
    let encoded = encode_frontend_message(msg)?;
    writer.write_all(&encoded).map_err(|err| {
        ForgeError::new(
            crate::ERR_DATA_PG_CONNECTION,
            format!("failed to write PostgreSQL frontend message: {err}"),
        )
    })
}

/// Reads and decodes a single [`BackendMessage`] from `reader`, strictly
/// enforcing `MIN_PG_FRAME_BYTES <= frame_len <= max_frame_bytes` with
/// [`Vec::try_reserve_exact`] **before** allocating the payload buffer.
///
/// # Errors
///
/// - Returns [`ERR_DATA_PG_FRAME_TOO_LARGE`] if the frame length exceeds
///   `max_frame_bytes` or memory reservation fails.
/// - Returns [`ERR_DATA_PG_PROTOCOL`] if the frame length is `< 4` or the
///   message payload violates the PostgreSQL v3.0 wire format.
/// - Returns [`crate::ERR_DATA_PG_CONNECTION`] if reading from the underlying
///   stream fails or encounters unexpected EOF.
pub fn read_backend_message<R: Read>(
    reader: &mut R,
    max_frame_bytes: usize,
) -> Result<BackendMessage> {
    let mut tag_buf = [0_u8; 1];
    reader.read_exact(&mut tag_buf).map_err(|err| {
        ForgeError::new(
            crate::ERR_DATA_PG_CONNECTION,
            format!("failed to read PostgreSQL backend frame header: {err}"),
        )
    })?;
    read_backend_message_after_tag(reader, tag_buf[0], max_frame_bytes)
}

/// Reads the 4-byte length prefix and payload of a [`BackendMessage`] whose
/// 1-byte `tag` has already been read, strictly enforcing `max_frame_bytes`
/// with [`Vec::try_reserve_exact`] before allocating payload memory.
///
/// # Errors
///
/// - Returns [`ERR_DATA_PG_FRAME_TOO_LARGE`] if the frame length exceeds
///   `max_frame_bytes` or memory reservation fails.
/// - Returns [`ERR_DATA_PG_PROTOCOL`] if the frame length is `< 4` or the
///   message payload violates the PostgreSQL v3.0 wire format.
/// - Returns [`crate::ERR_DATA_PG_CONNECTION`] if reading from the underlying
///   stream fails or encounters unexpected EOF.
pub fn read_backend_message_after_tag<R: Read>(
    reader: &mut R,
    tag: u8,
    max_frame_bytes: usize,
) -> Result<BackendMessage> {
    let mut len_buf = [0_u8; 4];
    reader.read_exact(&mut len_buf).map_err(|err| {
        ForgeError::new(
            crate::ERR_DATA_PG_CONNECTION,
            format!("failed to read PostgreSQL backend frame length: {err}"),
        )
    })?;

    let raw_len = i32::from_be_bytes(len_buf);
    let frame_len = validate_frame_length(raw_len, max_frame_bytes)?;
    let payload_len = frame_len - MIN_PG_FRAME_BYTES;

    let mut payload = Vec::new();
    payload.try_reserve_exact(payload_len).map_err(|_| {
        ForgeError::new(
            ERR_DATA_PG_FRAME_TOO_LARGE,
            format!("failed to allocate {payload_len} bytes for PostgreSQL backend frame"),
        )
    })?;
    payload.resize(payload_len, 0);

    if payload_len > 0 {
        reader.read_exact(&mut payload).map_err(|err| {
            ForgeError::new(
                crate::ERR_DATA_PG_CONNECTION,
                format!("failed to read PostgreSQL backend frame payload: {err}"),
            )
        })?;
    }

    decode_backend_payload(tag, &payload)
}

/// Validates a raw big-endian PostgreSQL frame length field before allocation.
///
/// # Errors
///
/// - Returns [`ERR_DATA_PG_PROTOCOL`] if `raw_len < 4`.
/// - Returns [`ERR_DATA_PG_FRAME_TOO_LARGE`] if `raw_len > max_frame_bytes`.
pub fn validate_frame_length(raw_len: i32, max_frame_bytes: usize) -> Result<usize> {
    if raw_len < 4 {
        return Err(protocol_error(format!(
            "PostgreSQL backend frame length {raw_len} is smaller than minimum 4 bytes"
        )));
    }
    let frame_len = usize::try_from(raw_len).map_err(|_| {
        ForgeError::new(
            ERR_DATA_PG_FRAME_TOO_LARGE,
            format!("PostgreSQL backend frame length {raw_len} overflows platform usize"),
        )
    })?;
    if frame_len > max_frame_bytes {
        return Err(ForgeError::new(
            ERR_DATA_PG_FRAME_TOO_LARGE,
            format!(
                "PostgreSQL backend frame length {frame_len} exceeds configured limit of {max_frame_bytes} bytes"
            ),
        ));
    }
    Ok(frame_len)
}

/// Decodes a backend message body given its 1-byte `tag` and `payload` slice.
///
/// # Errors
///
/// Returns [`ERR_DATA_PG_PROTOCOL`] if the payload is truncated, malformed, or
/// carries an unrecognized backend message tag.
pub fn decode_backend_payload(tag: u8, payload: &[u8]) -> Result<BackendMessage> {
    let mut cursor = PayloadCursor::new(payload);
    match tag {
        b'R' => decode_auth_message(&mut cursor),
        b'S' => {
            let name = cursor.read_cstring()?;
            let value = cursor.read_cstring()?;
            cursor.ensure_exhausted("ParameterStatus")?;
            Ok(BackendMessage::ParameterStatus { name, value })
        }
        b'K' => {
            let process_id = cursor.read_i32()?;
            let secret_key = cursor.read_i32()?;
            cursor.ensure_exhausted("BackendKeyData")?;
            Ok(BackendMessage::BackendKeyData {
                process_id,
                secret_key,
            })
        }
        b'Z' => {
            let status_byte = cursor.read_u8()?;
            cursor.ensure_exhausted("ReadyForQuery")?;
            Ok(BackendMessage::ReadyForQuery(
                PgTransactionStatus::from_byte(status_byte)?,
            ))
        }
        b'T' => decode_row_description(&mut cursor),
        b'D' => decode_data_row(&mut cursor),
        b'C' => {
            let cmd_tag = cursor.read_cstring()?;
            cursor.ensure_exhausted("CommandComplete")?;
            Ok(BackendMessage::CommandComplete(cmd_tag))
        }
        b'1' => {
            cursor.ensure_exhausted("ParseComplete")?;
            Ok(BackendMessage::ParseComplete)
        }
        b'2' => {
            cursor.ensure_exhausted("BindComplete")?;
            Ok(BackendMessage::BindComplete)
        }
        b'3' => {
            cursor.ensure_exhausted("CloseComplete")?;
            Ok(BackendMessage::CloseComplete)
        }
        b'I' => {
            cursor.ensure_exhausted("EmptyQueryResponse")?;
            Ok(BackendMessage::EmptyQueryResponse)
        }
        b'n' => {
            cursor.ensure_exhausted("NoData")?;
            Ok(BackendMessage::NoData)
        }
        b't' => {
            let count = cursor.read_non_negative_i16("ParameterDescription count")?;
            let mut oids = Vec::with_capacity(count);
            for _ in 0..count {
                oids.push(cursor.read_u32()?);
            }
            cursor.ensure_exhausted("ParameterDescription")?;
            Ok(BackendMessage::ParameterDescription(oids))
        }
        b'G' => Ok(BackendMessage::CopyInResponse(decode_copy_response(
            &mut cursor,
            "CopyInResponse",
        )?)),
        b'H' => Ok(BackendMessage::CopyOutResponse(decode_copy_response(
            &mut cursor,
            "CopyOutResponse",
        )?)),
        b'd' => decode_copy_data(&mut cursor),
        b'c' => {
            cursor.ensure_exhausted("CopyDone")?;
            Ok(BackendMessage::CopyDone)
        }
        b'A' => decode_notification(&mut cursor),
        b'N' => Ok(BackendMessage::NoticeResponse(decode_error_fields(
            &mut cursor,
        )?)),
        b'E' => Ok(BackendMessage::ErrorResponse(decode_error_fields(
            &mut cursor,
        )?)),
        other => Err(protocol_error(format!(
            "unsupported PostgreSQL backend message tag: 0x{other:02x}"
        ))),
    }
}

fn decode_copy_data(cursor: &mut PayloadCursor<'_>) -> Result<BackendMessage> {
    let raw = cursor.read_remaining();
    let mut data = Vec::new();
    data.try_reserve_exact(raw.len()).map_err(|_| {
        ForgeError::new(
            ERR_DATA_PG_FRAME_TOO_LARGE,
            format!("failed to allocate {} bytes for CopyData frame", raw.len()),
        )
    })?;
    data.extend_from_slice(raw);
    Ok(BackendMessage::CopyData(data))
}

fn decode_notification(cursor: &mut PayloadCursor<'_>) -> Result<BackendMessage> {
    let process_id = cursor.read_i32()?;
    let channel = cursor.read_cstring()?;
    let payload_text = cursor.read_cstring()?;
    cursor.ensure_exhausted("NotificationResponse")?;
    Ok(BackendMessage::NotificationResponse(PgNotification {
        process_id,
        channel,
        payload: payload_text,
    }))
}

fn decode_copy_response(
    cursor: &mut PayloadCursor<'_>,
    message_name: &str,
) -> Result<PgCopyResponse> {
    let overall_format = PgCopyFormat::from_byte(cursor.read_u8()?)?;
    let col_count = cursor.read_non_negative_i16("COPY column count")?;
    let mut column_formats = Vec::new();
    column_formats.try_reserve_exact(col_count).map_err(|_| {
        ForgeError::new(
            ERR_DATA_PG_FRAME_TOO_LARGE,
            format!("failed to allocate {col_count} column format entries for {message_name}"),
        )
    })?;
    for _ in 0..col_count {
        column_formats.push(PgFieldFormat::from_code(cursor.read_i16()?)?);
    }
    cursor.ensure_exhausted(message_name)?;
    Ok(PgCopyResponse {
        overall_format,
        column_formats,
    })
}

fn decode_auth_message(cursor: &mut PayloadCursor<'_>) -> Result<BackendMessage> {
    let auth_code = cursor.read_i32()?;
    match auth_code {
        0 => {
            cursor.ensure_exhausted("AuthenticationOk")?;
            Ok(BackendMessage::AuthenticationOk)
        }
        3 => {
            cursor.ensure_exhausted("AuthenticationCleartextPassword")?;
            Ok(BackendMessage::AuthenticationCleartextPassword)
        }
        5 => {
            let salt_slice = cursor.read_bytes(4)?;
            cursor.ensure_exhausted("AuthenticationMD5Password")?;
            let mut salt = [0_u8; 4];
            salt.copy_from_slice(salt_slice);
            Ok(BackendMessage::AuthenticationMd5Password(salt))
        }
        10 => {
            let mut mechanisms = Vec::new();
            loop {
                let mech = cursor.read_cstring()?;
                if mech.is_empty() {
                    break;
                }
                mechanisms.push(mech);
            }
            cursor.ensure_exhausted("AuthenticationSASL")?;
            Ok(BackendMessage::AuthenticationSasl(mechanisms))
        }
        11 => Ok(BackendMessage::AuthenticationSaslContinue(
            cursor.read_remaining().to_vec(),
        )),
        12 => Ok(BackendMessage::AuthenticationSaslFinal(
            cursor.read_remaining().to_vec(),
        )),
        other => Ok(BackendMessage::AuthenticationUnknown(other)),
    }
}

fn decode_row_description(cursor: &mut PayloadCursor<'_>) -> Result<BackendMessage> {
    let field_count = cursor.read_non_negative_i16("RowDescription field count")?;
    let mut columns = Vec::with_capacity(field_count);
    for _ in 0..field_count {
        let name = cursor.read_cstring()?;
        let table_oid = cursor.read_u32()?;
        let column_attr_num = cursor.read_i16()?;
        let type_oid = cursor.read_u32()?;
        let type_size = cursor.read_i16()?;
        let type_modifier = cursor.read_i32()?;
        let format = PgFieldFormat::from_code(cursor.read_i16()?)?;
        columns.push(PgColumnDescription {
            name,
            table_oid,
            column_attr_num,
            type_oid,
            type_size,
            type_modifier,
            format,
        });
    }
    cursor.ensure_exhausted("RowDescription")?;
    Ok(BackendMessage::RowDescription(columns))
}

fn decode_data_row(cursor: &mut PayloadCursor<'_>) -> Result<BackendMessage> {
    let col_count = cursor.read_non_negative_i16("DataRow column count")?;
    let mut values = Vec::with_capacity(col_count);
    for _ in 0..col_count {
        let raw_len = cursor.read_i32()?;
        match raw_len.cmp(&-1) {
            core::cmp::Ordering::Equal => values.push(None),
            core::cmp::Ordering::Less => {
                return Err(protocol_error(format!(
                    "invalid negative DataRow field length: {raw_len}"
                )));
            }
            core::cmp::Ordering::Greater => {
                let len = usize::try_from(raw_len).map_err(|_| {
                    protocol_error(format!("DataRow field length {raw_len} overflows usize"))
                })?;
                let bytes = cursor.read_bytes(len)?;
                values.push(Some(bytes.to_vec()));
            }
        }
    }
    cursor.ensure_exhausted("DataRow")?;
    Ok(BackendMessage::DataRow(values))
}

fn decode_error_fields(cursor: &mut PayloadCursor<'_>) -> Result<PgErrorDetails> {
    let mut details = PgErrorDetails {
        severity: String::new(),
        severity_non_localized: None,
        sqlstate: String::new(),
        message: String::new(),
        detail: None,
        hint: None,
        position: None,
        schema: None,
        table: None,
        column: None,
        constraint: None,
    };

    loop {
        let field_type = cursor.read_u8()?;
        if field_type == 0 {
            break;
        }
        let value = cursor.read_cstring()?;
        match field_type {
            b'S' => details.severity = value,
            b'V' => {
                if details.severity.is_empty() {
                    details.severity.clone_from(&value);
                }
                details.severity_non_localized = Some(value);
            }
            b'C' => details.sqlstate = value,
            b'M' => details.message = value,
            b'D' => details.detail = Some(value),
            b'H' => details.hint = Some(value),
            b'P' => details.position = Some(value),
            b's' => details.schema = Some(value),
            b't' => details.table = Some(value),
            b'c' => details.column = Some(value),
            b'n' => details.constraint = Some(value),
            _ => {}
        }
    }
    cursor.ensure_exhausted("ErrorResponse/NoticeResponse")?;
    Ok(details)
}

/// Returns the PostgreSQL parameter type OID associated with a [`SqlValue`].
pub const fn sql_value_type_oid(value: &SqlValue) -> u32 {
    match value {
        SqlValue::Null => 0,
        SqlValue::Bool(_) => OID_BOOL,
        SqlValue::I64(_) => OID_INT8,
        SqlValue::F64(_) => OID_FLOAT8,
        SqlValue::Text(_) => OID_TEXT,
        SqlValue::Bytes(_) => OID_BYTEA,
    }
}

/// Encodes a [`SqlValue`] into PostgreSQL wire text-format parameter bytes
/// (`None` for SQL `NULL`, `\x...` hex format for `BYTEA`).
pub fn encode_sql_value_text(value: &SqlValue) -> Option<Vec<u8>> {
    match value {
        SqlValue::Null => None,
        SqlValue::Bool(v) => Some(if *v { b"t".to_vec() } else { b"f".to_vec() }),
        SqlValue::I64(v) => Some(v.to_string().into_bytes()),
        SqlValue::F64(v) => {
            if v.is_nan() {
                Some(b"NaN".to_vec())
            } else if v.is_infinite() {
                if v.is_sign_positive() {
                    Some(b"Infinity".to_vec())
                } else {
                    Some(b"-Infinity".to_vec())
                }
            } else {
                Some(v.to_string().into_bytes())
            }
        }
        SqlValue::Text(s) => Some(s.as_bytes().to_vec()),
        SqlValue::Bytes(bytes) => Some(format!("\\x{}", encode_hex_lower(bytes)).into_bytes()),
    }
}

/// Decodes a single raw PostgreSQL `DataRow` column value using its
/// [`PgColumnDescription`] (`type_oid` and `format`) into a typed [`SqlValue`].
///
/// # Errors
///
/// Returns [`ERR_DATA_PG_PROTOCOL`] if the wire bytes are invalid for the
/// advertised PostgreSQL type OID or format code.
pub fn decode_pg_value(raw: Option<&[u8]>, col: &PgColumnDescription) -> Result<SqlValue> {
    let Some(bytes) = raw else {
        return Ok(SqlValue::Null);
    };
    match col.format {
        PgFieldFormat::Text => decode_pg_text_value(bytes, col.type_oid, &col.name),
        PgFieldFormat::Binary => decode_pg_binary_value(bytes, col.type_oid, &col.name),
    }
}

fn decode_pg_text_value(bytes: &[u8], type_oid: u32, col_name: &str) -> Result<SqlValue> {
    let text = core::str::from_utf8(bytes).map_err(|err| {
        protocol_error(format!(
            "column '{col_name}' (OID {type_oid}) contains invalid UTF-8: {err}"
        ))
    })?;
    match type_oid {
        OID_BOOL => match text {
            "t" | "true" | "TRUE" | "1" | "y" | "yes" | "on" => Ok(SqlValue::Bool(true)),
            "f" | "false" | "FALSE" | "0" | "n" | "no" | "off" => Ok(SqlValue::Bool(false)),
            other => Err(protocol_error(format!(
                "invalid PostgreSQL BOOL text value for column '{col_name}': '{other}'"
            ))),
        },
        OID_BYTEA => decode_pg_bytea_text(text, col_name).map(SqlValue::Bytes),
        OID_INT2 | OID_INT4 | OID_INT8 => {
            text.trim()
                .parse::<i64>()
                .map(SqlValue::I64)
                .map_err(|err| {
                    protocol_error(format!(
                        "invalid PostgreSQL integer value '{text}' for column '{col_name}': {err}"
                    ))
                })
        }
        OID_FLOAT4 | OID_FLOAT8 => parse_pg_float(text, col_name).map(SqlValue::F64),
        // TEXT (25), VARCHAR (1043), BPCHAR (1042), and other textual types decode as Text.
        _ => Ok(SqlValue::Text(text.to_owned())),
    }
}

fn decode_pg_binary_value(bytes: &[u8], type_oid: u32, col_name: &str) -> Result<SqlValue> {
    match type_oid {
        OID_BOOL => {
            if bytes.len() != 1 {
                return Err(protocol_error(format!(
                    "invalid binary BOOL length {} for column '{col_name}'",
                    bytes.len()
                )));
            }
            match bytes[0] {
                0 => Ok(SqlValue::Bool(false)),
                1 => Ok(SqlValue::Bool(true)),
                other => Err(protocol_error(format!(
                    "invalid binary BOOL byte 0x{other:02x} for column '{col_name}'"
                ))),
            }
        }
        OID_INT2 => {
            let arr: [u8; 2] = bytes.try_into().map_err(|_| {
                protocol_error(format!(
                    "invalid binary INT2 length {} for column '{col_name}'",
                    bytes.len()
                ))
            })?;
            Ok(SqlValue::I64(i64::from(i16::from_be_bytes(arr))))
        }
        OID_INT4 => {
            let arr: [u8; 4] = bytes.try_into().map_err(|_| {
                protocol_error(format!(
                    "invalid binary INT4 length {} for column '{col_name}'",
                    bytes.len()
                ))
            })?;
            Ok(SqlValue::I64(i64::from(i32::from_be_bytes(arr))))
        }
        OID_INT8 => {
            let arr: [u8; 8] = bytes.try_into().map_err(|_| {
                protocol_error(format!(
                    "invalid binary INT8 length {} for column '{col_name}'",
                    bytes.len()
                ))
            })?;
            Ok(SqlValue::I64(i64::from_be_bytes(arr)))
        }
        OID_FLOAT4 => {
            let arr: [u8; 4] = bytes.try_into().map_err(|_| {
                protocol_error(format!(
                    "invalid binary FLOAT4 length {} for column '{col_name}'",
                    bytes.len()
                ))
            })?;
            Ok(SqlValue::F64(f64::from(f32::from_be_bytes(arr))))
        }
        OID_FLOAT8 => {
            let arr: [u8; 8] = bytes.try_into().map_err(|_| {
                protocol_error(format!(
                    "invalid binary FLOAT8 length {} for column '{col_name}'",
                    bytes.len()
                ))
            })?;
            Ok(SqlValue::F64(f64::from_be_bytes(arr)))
        }
        OID_TEXT | OID_VARCHAR | OID_BPCHAR => {
            let text = core::str::from_utf8(bytes).map_err(|err| {
                protocol_error(format!(
                    "invalid binary UTF-8 text for column '{col_name}': {err}"
                ))
            })?;
            Ok(SqlValue::Text(text.to_owned()))
        }
        // OID_BYTEA (17) and other opaque binary types decode directly as raw Bytes.
        _ => Ok(SqlValue::Bytes(bytes.to_vec())),
    }
}

fn parse_pg_float(text: &str, col_name: &str) -> Result<f64> {
    let trimmed = text.trim();
    if trimmed.eq_ignore_ascii_case("nan") {
        return Ok(f64::NAN);
    }
    if trimmed.eq_ignore_ascii_case("infinity") || trimmed.eq_ignore_ascii_case("+infinity") {
        return Ok(f64::INFINITY);
    }
    if trimmed.eq_ignore_ascii_case("-infinity") {
        return Ok(f64::NEG_INFINITY);
    }
    trimmed.parse::<f64>().map_err(|err| {
        protocol_error(format!(
            "invalid PostgreSQL float value '{text}' for column '{col_name}': {err}"
        ))
    })
}

fn decode_pg_bytea_text(text: &str, col_name: &str) -> Result<Vec<u8>> {
    if let Some(hex_body) = text
        .strip_prefix("\\x")
        .or_else(|| text.strip_prefix("\\X"))
    {
        return decode_hex(hex_body).map_err(|err| {
            protocol_error(format!(
                "invalid PostgreSQL hex BYTEA value for column '{col_name}': {err}"
            ))
        });
    }

    // PostgreSQL legacy escape format fallback (`\\` or `\ooo` 3-digit octal).
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut idx = 0_usize;
    while idx < bytes.len() {
        if bytes[idx] == b'\\' {
            if idx + 1 >= bytes.len() {
                return Err(protocol_error(format!(
                    "truncated BYTEA escape sequence in column '{col_name}'"
                )));
            }
            if bytes[idx + 1] == b'\\' {
                out.push(b'\\');
                idx += 2;
            } else if idx + 3 < bytes.len()
                && (b'0'..=b'3').contains(&bytes[idx + 1])
                && (b'0'..=b'7').contains(&bytes[idx + 2])
                && (b'0'..=b'7').contains(&bytes[idx + 3])
            {
                let val = ((bytes[idx + 1] - b'0') << 6)
                    | ((bytes[idx + 2] - b'0') << 3)
                    | (bytes[idx + 3] - b'0');
                out.push(val);
                idx += 4;
            } else {
                return Err(protocol_error(format!(
                    "invalid BYTEA escape sequence in column '{col_name}'"
                )));
            }
        } else {
            out.push(bytes[idx]);
            idx += 1;
        }
    }
    Ok(out)
}

/// Extracts the affected/returned row count from a PostgreSQL `CommandComplete`
/// tag (for example `"INSERT 0 1"` -> `1`, `"UPDATE 3"` -> `3`, `"SELECT 5"` -> `5`,
/// `"CREATE TABLE"` -> `0`).
pub fn parse_command_complete_rows(tag: &str) -> u64 {
    let mut parts = tag.split_whitespace();
    let Some(verb) = parts.next() else {
        return 0;
    };
    match verb {
        "INSERT" => parts
            .nth(1)
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0),
        "DELETE" | "UPDATE" | "SELECT" | "MOVE" | "FETCH" | "COPY" | "MERGE" => parts
            .next()
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0),
        _ => 0,
    }
}

fn push_cstr(buf: &mut Vec<u8>, value: &str, label: &str) -> Result<()> {
    if value.as_bytes().contains(&0) {
        return Err(protocol_error(format!(
            "{label} must not contain embedded NUL bytes"
        )));
    }
    buf.extend_from_slice(value.as_bytes());
    buf.push(0);
    Ok(())
}

fn i32_len(len: usize, label: &str) -> Result<i32> {
    i32::try_from(len).map_err(|_| {
        protocol_error(format!(
            "{label} length {len} exceeds PostgreSQL Int32 wire limit"
        ))
    })
}

fn i16_len(len: usize, label: &str) -> Result<i16> {
    i16::try_from(len).map_err(|_| {
        protocol_error(format!(
            "{label} count {len} exceeds PostgreSQL Int16 wire limit"
        ))
    })
}

fn frame_without_tag(body: &[u8]) -> Result<Vec<u8>> {
    let total_len = body
        .len()
        .checked_add(4)
        .ok_or_else(|| protocol_error("PostgreSQL startup frame length overflow"))?;
    let wire_len = i32_len(total_len, "StartupMessage")?;
    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(&wire_len.to_be_bytes());
    out.extend_from_slice(body);
    Ok(out)
}

fn frame_with_tag(tag: u8, body: &[u8]) -> Result<Vec<u8>> {
    let total_len = body
        .len()
        .checked_add(4)
        .ok_or_else(|| protocol_error("PostgreSQL frontend frame length overflow"))?;
    let wire_len = i32_len(total_len, "FrontendMessage")?;
    let mut out = Vec::with_capacity(total_len + 1);
    out.push(tag);
    out.extend_from_slice(&wire_len.to_be_bytes());
    out.extend_from_slice(body);
    Ok(out)
}

pub(crate) fn protocol_error(message: impl Into<String>) -> ForgeError {
    ForgeError::new(ERR_DATA_PG_PROTOCOL, message)
}

struct PayloadCursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> PayloadCursor<'a> {
    const fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    fn read_u8(&mut self) -> Result<u8> {
        let byte = *self
            .buf
            .get(self.pos)
            .ok_or_else(|| protocol_error("unexpected end of PostgreSQL backend payload"))?;
        self.pos += 1;
        Ok(byte)
    }

    fn read_bytes(&mut self, len: usize) -> Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| protocol_error("PostgreSQL payload offset overflow"))?;
        if end > self.buf.len() {
            return Err(protocol_error(format!(
                "truncated PostgreSQL backend payload: needed {len} bytes, only {} remaining",
                self.remaining()
            )));
        }
        let slice = &self.buf[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn read_remaining(&mut self) -> &'a [u8] {
        let slice = &self.buf[self.pos..];
        self.pos = self.buf.len();
        slice
    }

    fn read_i16(&mut self) -> Result<i16> {
        let bytes = self.read_bytes(2)?;
        Ok(i16::from_be_bytes([bytes[0], bytes[1]]))
    }

    fn read_non_negative_i16(&mut self, label: &str) -> Result<usize> {
        let val = self.read_i16()?;
        usize::try_from(val)
            .map_err(|_| protocol_error(format!("negative {label} in PostgreSQL payload: {val}")))
    }

    fn read_i32(&mut self) -> Result<i32> {
        let bytes = self.read_bytes(4)?;
        Ok(i32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn read_u32(&mut self) -> Result<u32> {
        let bytes = self.read_bytes(4)?;
        Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn read_cstring(&mut self) -> Result<String> {
        let rest = &self.buf[self.pos..];
        let nul_offset = rest
            .iter()
            .position(|&b| b == 0)
            .ok_or_else(|| protocol_error("unterminated C-string in PostgreSQL backend payload"))?;
        let str_bytes = &rest[..nul_offset];
        let text = core::str::from_utf8(str_bytes)
            .map_err(|err| protocol_error(format!("invalid UTF-8 in PostgreSQL C-string: {err}")))?
            .to_owned();
        self.pos += nul_offset + 1;
        Ok(text)
    }

    fn ensure_exhausted(&self, message_name: &str) -> Result<()> {
        if self.pos != self.buf.len() {
            return Err(protocol_error(format!(
                "trailing {} unexpected byte(s) in PostgreSQL {message_name} payload",
                self.remaining()
            )));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    #[test]
    fn encodes_startup_and_extended_query_messages_big_endian() -> Result<()> {
        let startup = encode_frontend_message(&FrontendMessage::Startup {
            parameters: vec![
                ("user".to_owned(), "postgres".to_owned()),
                ("database".to_owned(), "app".to_owned()),
            ],
        })?;
        // 4 (len) + 4 (version) + 5 ("user\0") + 9 ("postgres\0") + 9 ("database\0") + 4 ("app\0") + 1 ("\0") = 36
        assert_eq!(startup.len(), 36);
        assert_eq!(
            i32::from_be_bytes([startup[0], startup[1], startup[2], startup[3]]),
            36
        );
        assert_eq!(
            i32::from_be_bytes([startup[4], startup[5], startup[6], startup[7]]),
            PG_PROTOCOL_VERSION_3_0
        );
        assert_eq!(startup.last(), Some(&0));

        let sync = encode_frontend_message(&FrontendMessage::Sync)?;
        assert_eq!(sync, b"S\x00\x00\x00\x04");

        let term = encode_frontend_message(&FrontendMessage::Terminate)?;
        assert_eq!(term, b"X\x00\x00\x00\x04");
        Ok(())
    }

    #[test]
    fn rejects_invalid_and_oversized_backend_frame_lengths_before_allocation() {
        // Length < 4 rejected as protocol error.
        let mut short_frame = Cursor::new([b'Z', 0, 0, 0, 3]);
        let err = read_backend_message(&mut short_frame, DEFAULT_MAX_FRAME_BYTES).err();
        assert!(err.is_some());
        if let Some(e) = err {
            assert_eq!(e.code(), ERR_DATA_PG_PROTOCOL);
        }

        // Huge length (1 GiB) against 1 KiB limit rejected BEFORE allocating!
        let huge_len = (1_i32 << 30).to_be_bytes();
        let mut oversized_frame =
            Cursor::new([b'D', huge_len[0], huge_len[1], huge_len[2], huge_len[3]]);
        let err = read_backend_message(&mut oversized_frame, 1024).err();
        assert!(err.is_some());
        if let Some(e) = err {
            assert_eq!(e.code(), ERR_DATA_PG_FRAME_TOO_LARGE);
        }
    }

    #[test]
    fn decodes_error_response_and_all_supported_pg_oids() -> Result<()> {
        let mut err_payload = Vec::new();
        err_payload.push(b'S');
        err_payload.extend_from_slice(b"ERROR\0");
        err_payload.push(b'C');
        err_payload.extend_from_slice(b"23505\0");
        err_payload.push(b'M');
        err_payload.extend_from_slice(b"duplicate key value violates unique constraint\0");
        err_payload.push(b'D');
        err_payload.extend_from_slice(b"Key (email)=(a@b.com) already exists.\0");
        err_payload.push(b'H');
        err_payload.extend_from_slice(b"Use ON CONFLICT DO UPDATE.\0");
        err_payload.push(0);

        let decoded = decode_backend_payload(b'E', &err_payload)?;
        match decoded {
            BackendMessage::ErrorResponse(details) => {
                assert_eq!(details.severity, "ERROR");
                assert_eq!(details.sqlstate, "23505");
                assert_eq!(
                    details.detail.as_deref(),
                    Some("Key (email)=(a@b.com) already exists.")
                );
                assert_eq!(details.hint.as_deref(), Some("Use ON CONFLICT DO UPDATE."));
                let ferr = details.to_forge_error();
                assert_eq!(ferr.code(), ERR_DATA_PG_SERVER_ERROR);
                assert!(ferr.message().contains("23505"));
            }
            other => {
                return Err(protocol_error(format!(
                    "expected ErrorResponse, got {other:?}"
                )));
            }
        }

        let mk_col = |oid: u32| PgColumnDescription {
            name: "c".to_owned(),
            table_oid: 0,
            column_attr_num: 0,
            type_oid: oid,
            type_size: -1,
            type_modifier: -1,
            format: PgFieldFormat::Text,
        };

        assert_eq!(decode_pg_value(None, &mk_col(OID_TEXT))?, SqlValue::Null);
        assert_eq!(
            decode_pg_value(Some(b"t"), &mk_col(OID_BOOL))?,
            SqlValue::Bool(true)
        );
        assert_eq!(
            decode_pg_value(Some(b"42"), &mk_col(OID_INT4))?,
            SqlValue::I64(42)
        );
        assert_eq!(
            decode_pg_value(Some(b"-9999999999"), &mk_col(OID_INT8))?,
            SqlValue::I64(-9_999_999_999)
        );
        assert_eq!(
            decode_pg_value(Some(b"3.25"), &mk_col(OID_FLOAT8))?,
            SqlValue::F64(3.25)
        );
        assert_eq!(
            decode_pg_value(Some(b"hello"), &mk_col(OID_VARCHAR))?,
            SqlValue::Text("hello".to_owned())
        );
        assert_eq!(
            decode_pg_value(Some(b"\\xdeadbeef"), &mk_col(OID_BYTEA))?,
            SqlValue::Bytes(vec![0xde, 0xad, 0xbe, 0xef])
        );

        assert_eq!(parse_command_complete_rows("INSERT 0 3"), 3);
        assert_eq!(parse_command_complete_rows("UPDATE 7"), 7);
        assert_eq!(parse_command_complete_rows("DELETE 2"), 2);
        assert_eq!(parse_command_complete_rows("SELECT 5"), 5);
        assert_eq!(parse_command_complete_rows("COPY 42"), 42);
        assert_eq!(parse_command_complete_rows("CREATE TABLE"), 0);
        Ok(())
    }

    #[test]
    fn encodes_and_decodes_ssl_request_copy_and_notification_frames() -> Result<()> {
        let ssl_req = encode_frontend_message(&FrontendMessage::SslRequest)?;
        assert_eq!(ssl_req, [0, 0, 0, 8, 0x04, 0xD2, 0x16, 0x2F]);

        let copy_data = encode_frontend_message(&FrontendMessage::CopyData(b"1\ta\n".to_vec()))?;
        assert_eq!(copy_data, b"d\x00\x00\x00\x081\ta\n");

        let copy_done = encode_frontend_message(&FrontendMessage::CopyDone)?;
        assert_eq!(copy_done, b"c\x00\x00\x00\x04");

        let copy_fail =
            encode_frontend_message(&FrontendMessage::CopyFail("aborted by client".to_owned()))?;
        assert_eq!(copy_fail[0], b'f');
        assert_eq!(copy_fail.last(), Some(&0));

        // CopyInResponse ('G'): text overall (0), 2 columns (text, binary)
        let copy_in_payload = [0_u8, 0, 2, 0, 0, 0, 1];
        assert_eq!(
            decode_backend_payload(b'G', &copy_in_payload)?,
            BackendMessage::CopyInResponse(PgCopyResponse {
                overall_format: PgCopyFormat::Text,
                column_formats: vec![PgFieldFormat::Text, PgFieldFormat::Binary],
            })
        );

        // CopyOutResponse ('H'): binary overall (1), 1 binary column
        let copy_out_payload = [1_u8, 0, 1, 0, 1];
        assert_eq!(
            decode_backend_payload(b'H', &copy_out_payload)?,
            BackendMessage::CopyOutResponse(PgCopyResponse {
                overall_format: PgCopyFormat::Binary,
                column_formats: vec![PgFieldFormat::Binary],
            })
        );

        assert_eq!(
            decode_backend_payload(b'd', b"row-bytes")?,
            BackendMessage::CopyData(b"row-bytes".to_vec())
        );
        assert_eq!(decode_backend_payload(b'c', &[])?, BackendMessage::CopyDone);

        // NotificationResponse ('A'): pid=4242, channel="events", payload="order:9"
        let mut notify_payload = Vec::new();
        notify_payload.extend_from_slice(&4242_i32.to_be_bytes());
        notify_payload.extend_from_slice(b"events\0order:9\0");
        assert_eq!(
            decode_backend_payload(b'A', &notify_payload)?,
            BackendMessage::NotificationResponse(PgNotification {
                process_id: 4242,
                channel: "events".to_owned(),
                payload: "order:9".to_owned(),
            })
        );

        // Oversized CopyData frame rejected before allocation.
        let huge = (64_i32 * 1024).to_be_bytes();
        let mut frame = Cursor::new([b'd', huge[0], huge[1], huge[2], huge[3]]);
        let err = read_backend_message(&mut frame, 1024).err();
        assert!(matches!(err, Some(e) if e.code() == ERR_DATA_PG_FRAME_TOO_LARGE));
        Ok(())
    }
}
