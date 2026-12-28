//! Pure-safe RFC 6455 WebSocket upgrade handshake, frame codec, and async
//! stream connection helper for `forge-http`.
//!
//! Implements:
//! - RFC 6455 Section 1.3 handshake key derivation using an internal pure-safe
//!   RFC 3174 SHA-1 and Base64 implementation (zero external crypto crates).
//! - Strict upgrade request validation (`GET`, `Upgrade: websocket`,
//!   `Connection: Upgrade`, `Sec-WebSocket-Version: 13`, 16-byte Base64
//!   `Sec-WebSocket-Key`) producing `101 Switching Protocols`.
//! - RFC 6455 binary framing (`Text`, `Binary`, `Ping`, `Pong`, `Close`,
//!   `Continuation`) across 7-bit, 16-bit, and 64-bit payload lengths with
//!   4-byte XOR masking, RSV bit rejection, UTF-8 validation, and configurable
//!   `max_payload_bytes` denial-of-service limits.
//! - Async [`WsConnection`] over any `tokio::io::AsyncRead + AsyncWrite`
//!   transport, plus [`accept_websocket`] and [`connect_websocket`] loopback
//!   helpers.

use core::future::poll_fn;
use core::pin::Pin;
use core::task::{Context, Poll};
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use forge_foundation::{ForgeError, Result};
use http::header::{self, HeaderName, HeaderValue};
use http::{HeaderMap, Method, StatusCode, Uri};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

use crate::tls::{
    TlsAcceptor, TlsConfig, TlsConnector, TlsSessionInfo, TlsStream, validate_sni_hostname,
    verify_tls_session,
};
use crate::types::{HttpRequest, HttpResponse};
use crate::{
    ERR_HTTP_CLIENT, ERR_HTTP_CLIENT_INVALID_URL, ERR_HTTP_PAYLOAD_TOO_LARGE,
    ERR_HTTP_TLS_NOT_CONFIGURED, ERR_HTTP_TLS_VERSION_TOO_LOW, ERR_HTTP_WEBSOCKET_HANDSHAKE,
    ERR_HTTP_WEBSOCKET_PROTOCOL,
};

/// RFC 6455 Section 1.3 globally unique WebSocket handshake GUID.
pub const WEBSOCKET_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// RFC 6455 supported protocol version (`13`).
pub const WEBSOCKET_VERSION: &str = "13";

/// Default maximum WebSocket frame payload size (16 MiB).
pub const DEFAULT_MAX_PAYLOAD_BYTES: usize = 16 * 1024 * 1024;

/// Maximum bytes read when parsing an HTTP/1.1 WebSocket upgrade header block.
const MAX_HANDSHAKE_HEADER_BYTES: usize = 16 * 1024;

/// Maximum payload length allowed for RFC 6455 Section 5.5 control frames.
const MAX_CONTROL_PAYLOAD_BYTES: usize = 125;

/// Standard Base64 alphabet (RFC 4648 Section 4).
const BASE64_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Process-local monotonic counter mixed into client nonce/mask derivation.
static NONCE_COUNTER: AtomicU64 = AtomicU64::new(1);

/// RFC 6455 Section 5.2 WebSocket frame opcodes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum WsOpcode {
    /// `0x0`: Continuation frame for a fragmented message.
    Continuation = 0x0,
    /// `0x1`: UTF-8 text data frame.
    Text = 0x1,
    /// `0x2`: Binary data frame.
    Binary = 0x2,
    /// `0x8`: Connection close control frame.
    Close = 0x8,
    /// `0x9`: Ping control frame.
    Ping = 0x9,
    /// `0xA`: Pong control frame.
    Pong = 0xA,
}

impl WsOpcode {
    /// Decodes a 4-bit RFC 6455 opcode byte.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_HTTP_WEBSOCKET_PROTOCOL`] if `raw` is a reserved or unknown opcode.
    pub fn from_u8(raw: u8) -> Result<Self> {
        match raw {
            0x0 => Ok(Self::Continuation),
            0x1 => Ok(Self::Text),
            0x2 => Ok(Self::Binary),
            0x8 => Ok(Self::Close),
            0x9 => Ok(Self::Ping),
            0xA => Ok(Self::Pong),
            other => Err(ForgeError::new(
                ERR_HTTP_WEBSOCKET_PROTOCOL,
                format!("unsupported or reserved WebSocket opcode 0x{other:x}"),
            )),
        }
    }

    /// Returns the 4-bit wire value of this opcode.
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Returns `true` if this opcode is a control frame (`Close`, `Ping`, `Pong`).
    pub const fn is_control(self) -> bool {
        (self.as_u8() & 0x08) != 0
    }
}

/// Configuration governing RFC 6455 WebSocket frame validation and denial-of-service limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WsConfig {
    /// Maximum allowed payload size in bytes for any single incoming frame.
    pub max_payload_bytes: usize,
    /// When `true`, incoming frames MUST have the RFC 6455 `MASK` bit set
    /// (required for server-side decoding of client frames per RFC 6455 Section 5.1).
    pub require_masked: bool,
    /// When `true`, incoming frames MUST NOT have the RFC 6455 `MASK` bit set
    /// (required for client-side decoding of server frames per RFC 6455 Section 5.1).
    pub reject_masked: bool,
}

impl WsConfig {
    /// Creates a server-side [`WsConfig`] enforcing masked client frames and
    /// [`DEFAULT_MAX_PAYLOAD_BYTES`].
    pub const fn server() -> Self {
        Self {
            max_payload_bytes: DEFAULT_MAX_PAYLOAD_BYTES,
            require_masked: true,
            reject_masked: false,
        }
    }

    /// Creates a client-side [`WsConfig`] enforcing unmasked server frames and
    /// [`DEFAULT_MAX_PAYLOAD_BYTES`].
    pub const fn client() -> Self {
        Self {
            max_payload_bytes: DEFAULT_MAX_PAYLOAD_BYTES,
            require_masked: false,
            reject_masked: true,
        }
    }

    /// Overrides the maximum allowed frame payload size in bytes.
    #[must_use]
    pub const fn with_max_payload_bytes(mut self, max_payload_bytes: usize) -> Self {
        self.max_payload_bytes = max_payload_bytes;
        self
    }

    /// Overrides whether incoming frames are required to be masked.
    #[must_use]
    pub const fn with_require_masked(mut self, require_masked: bool) -> Self {
        self.require_masked = require_masked;
        self
    }

    /// Overrides whether incoming masked frames are rejected.
    #[must_use]
    pub const fn with_reject_masked(mut self, reject_masked: bool) -> Self {
        self.reject_masked = reject_masked;
        self
    }
}

impl Default for WsConfig {
    fn default() -> Self {
        Self::server()
    }
}

/// Decoded or outgoing RFC 6455 WebSocket frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WsFrame {
    /// Final fragment flag (`FIN` bit).
    pub fin: bool,
    /// Frame opcode (`Text`, `Binary`, `Ping`, `Pong`, `Close`, or `Continuation`).
    pub opcode: WsOpcode,
    /// Unmasked application or control payload bytes.
    pub payload: Vec<u8>,
}

impl WsFrame {
    /// Creates a final UTF-8 `Text` frame.
    pub fn text(text: impl Into<String>) -> Self {
        Self {
            fin: true,
            opcode: WsOpcode::Text,
            payload: text.into().into_bytes(),
        }
    }

    /// Creates a final `Binary` frame.
    pub fn binary(data: impl Into<Vec<u8>>) -> Self {
        Self {
            fin: true,
            opcode: WsOpcode::Binary,
            payload: data.into(),
        }
    }

    /// Creates a `Ping` control frame.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_HTTP_WEBSOCKET_PROTOCOL`] if `data` exceeds 125 bytes.
    pub fn ping(data: impl Into<Vec<u8>>) -> Result<Self> {
        let payload = data.into();
        if payload.len() > MAX_CONTROL_PAYLOAD_BYTES {
            return Err(ForgeError::new(
                ERR_HTTP_WEBSOCKET_PROTOCOL,
                format!(
                    "WebSocket Ping payload length ({}) exceeds 125-byte RFC 6455 limit",
                    payload.len()
                ),
            ));
        }
        Ok(Self {
            fin: true,
            opcode: WsOpcode::Ping,
            payload,
        })
    }

    /// Creates a `Pong` control frame.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_HTTP_WEBSOCKET_PROTOCOL`] if `data` exceeds 125 bytes.
    pub fn pong(data: impl Into<Vec<u8>>) -> Result<Self> {
        let payload = data.into();
        if payload.len() > MAX_CONTROL_PAYLOAD_BYTES {
            return Err(ForgeError::new(
                ERR_HTTP_WEBSOCKET_PROTOCOL,
                format!(
                    "WebSocket Pong payload length ({}) exceeds 125-byte RFC 6455 limit",
                    payload.len()
                ),
            ));
        }
        Ok(Self {
            fin: true,
            opcode: WsOpcode::Pong,
            payload,
        })
    }

    /// Creates a `Close` control frame with an optional RFC 6455 status code
    /// and UTF-8 close reason.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_HTTP_WEBSOCKET_PROTOCOL`] if `reason` is non-empty without
    /// a `code`, if `code` is reserved/invalid on the wire, or if the encoded
    /// close payload exceeds 125 bytes.
    pub fn close(code: Option<u16>, reason: &str) -> Result<Self> {
        let mut payload = Vec::new();
        match code {
            Some(status) => {
                validate_wire_close_code(status)?;
                if 2 + reason.len() > MAX_CONTROL_PAYLOAD_BYTES {
                    return Err(ForgeError::new(
                        ERR_HTTP_WEBSOCKET_PROTOCOL,
                        "WebSocket Close payload exceeds 125-byte RFC 6455 limit",
                    ));
                }
                payload.extend_from_slice(&status.to_be_bytes());
                payload.extend_from_slice(reason.as_bytes());
            }
            None => {
                if !reason.is_empty() {
                    return Err(ForgeError::new(
                        ERR_HTTP_WEBSOCKET_PROTOCOL,
                        "WebSocket Close frame cannot carry a reason without a status code",
                    ));
                }
            }
        }
        Ok(Self {
            fin: true,
            opcode: WsOpcode::Close,
            payload,
        })
    }

    /// Creates a `Continuation` frame with explicit `fin` bit.
    pub fn continuation(fin: bool, data: impl Into<Vec<u8>>) -> Self {
        Self {
            fin,
            opcode: WsOpcode::Continuation,
            payload: data.into(),
        }
    }

    /// Interprets this frame's payload as UTF-8 text.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_HTTP_WEBSOCKET_PROTOCOL`] if the payload is not valid UTF-8.
    pub fn as_text(&self) -> Result<&str> {
        core::str::from_utf8(&self.payload).map_err(|err| {
            ForgeError::new(
                ERR_HTTP_WEBSOCKET_PROTOCOL,
                "WebSocket text payload is not valid UTF-8",
            )
            .with_source(err)
        })
    }

    /// Parses the RFC 6455 Section 5.5.1 close status code and UTF-8 reason
    /// from a [`WsOpcode::Close`] frame.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_HTTP_WEBSOCKET_PROTOCOL`] if this frame is not a `Close`
    /// frame or if the close payload is malformed.
    pub fn close_info(&self) -> Result<Option<(u16, &str)>> {
        if self.opcode != WsOpcode::Close {
            return Err(ForgeError::new(
                ERR_HTTP_WEBSOCKET_PROTOCOL,
                "close_info() called on a non-Close WebSocket frame",
            ));
        }
        parse_close_payload(&self.payload)
    }
}

/// Computes the RFC 6455 Section 1.3 `Sec-WebSocket-Accept` response header
/// value: `Base64(SHA1(sec_websocket_key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))`.
pub fn compute_accept_key(sec_websocket_key: &str) -> String {
    let mut material = Vec::with_capacity(sec_websocket_key.len() + WEBSOCKET_GUID.len());
    material.extend_from_slice(sec_websocket_key.trim().as_bytes());
    material.extend_from_slice(WEBSOCKET_GUID.as_bytes());
    let digest = sha1(&material);
    base64_encode(&digest)
}

/// Validates that `key` is a canonical Base64 encoding of exactly 16 random
/// bytes as required by RFC 6455 Section 4.1.
///
/// # Errors
///
/// Returns [`ERR_HTTP_WEBSOCKET_HANDSHAKE`] if `key` is malformed or does not
/// decode to exactly 16 bytes.
pub fn validate_sec_websocket_key(key: &str) -> Result<[u8; 16]> {
    let trimmed = key.trim();
    if trimmed.len() != 24 {
        return Err(ForgeError::new(
            ERR_HTTP_WEBSOCKET_HANDSHAKE,
            "Sec-WebSocket-Key must be a 24-character Base64-encoded 16-byte nonce",
        ));
    }
    let decoded = base64_decode_strict(trimmed).map_err(|err| {
        ForgeError::new(
            ERR_HTTP_WEBSOCKET_HANDSHAKE,
            "Sec-WebSocket-Key is not valid Base64",
        )
        .with_source(err)
    })?;
    let bytes: [u8; 16] = decoded.try_into().map_err(|_| {
        ForgeError::new(
            ERR_HTTP_WEBSOCKET_HANDSHAKE,
            "Sec-WebSocket-Key must decode to exactly 16 bytes",
        )
    })?;
    Ok(bytes)
}

/// Validates an incoming HTTP/1.1 WebSocket upgrade [`HttpRequest`] per RFC 6455
/// Section 4.2.1 and builds the corresponding `101 Switching Protocols`
/// [`HttpResponse`].
///
/// Enforces:
/// - HTTP method is `GET`.
/// - `Upgrade` header contains the `websocket` token (case-insensitive).
/// - `Connection` header contains the `Upgrade` token (case-insensitive).
/// - `Sec-WebSocket-Version` is `"13"`.
/// - `Sec-WebSocket-Key` is a valid 16-byte Base64 nonce.
///
/// # Errors
///
/// Returns [`ERR_HTTP_WEBSOCKET_HANDSHAKE`] if any handshake invariant fails.
pub fn validate_upgrade_request(request: &HttpRequest) -> Result<HttpResponse> {
    if *request.method() != Method::GET {
        return Err(ForgeError::new(
            ERR_HTTP_WEBSOCKET_HANDSHAKE,
            format!(
                "WebSocket upgrade requires GET method, received {}",
                request.method()
            ),
        ));
    }

    if !header_contains_token(request.headers(), &header::UPGRADE, "websocket") {
        return Err(ForgeError::new(
            ERR_HTTP_WEBSOCKET_HANDSHAKE,
            "missing or invalid 'Upgrade: websocket' header",
        ));
    }

    if !header_contains_token(request.headers(), &header::CONNECTION, "upgrade") {
        return Err(ForgeError::new(
            ERR_HTTP_WEBSOCKET_HANDSHAKE,
            "missing or invalid 'Connection: Upgrade' header",
        ));
    }

    let version = request
        .header("sec-websocket-version")
        .map(str::trim)
        .ok_or_else(|| {
            ForgeError::new(
                ERR_HTTP_WEBSOCKET_HANDSHAKE,
                "missing 'Sec-WebSocket-Version' header",
            )
        })?;
    if version != WEBSOCKET_VERSION {
        return Err(ForgeError::new(
            ERR_HTTP_WEBSOCKET_HANDSHAKE,
            format!("unsupported Sec-WebSocket-Version '{version}' (expected '13')"),
        ));
    }

    let key = request.header("sec-websocket-key").ok_or_else(|| {
        ForgeError::new(
            ERR_HTTP_WEBSOCKET_HANDSHAKE,
            "missing 'Sec-WebSocket-Key' header",
        )
    })?;
    let _nonce = validate_sec_websocket_key(key)?;
    let accept = compute_accept_key(key);
    let accept_val = HeaderValue::from_str(&accept).map_err(|err| {
        ForgeError::new(
            ERR_HTTP_WEBSOCKET_HANDSHAKE,
            "failed to format Sec-WebSocket-Accept header",
        )
        .with_source(err)
    })?;

    Ok(HttpResponse::new(StatusCode::SWITCHING_PROTOCOLS)
        .with_header(header::UPGRADE, HeaderValue::from_static("websocket"))
        .with_header(header::CONNECTION, HeaderValue::from_static("Upgrade"))
        .with_header(HeaderName::from_static("sec-websocket-accept"), accept_val))
}

/// Encodes a [`WsFrame`] into RFC 6455 wire bytes, optionally applying a 4-byte
/// XOR masking key (`Some(mask)` for client-to-server frames, `None` for
/// server-to-client frames).
///
/// # Errors
///
/// Returns [`ERR_HTTP_WEBSOCKET_PROTOCOL`] if the frame violates RFC 6455
/// invariants (fragmented or oversized control frame, invalid UTF-8 on final
/// `Text`, or malformed `Close` payload).
pub fn encode_frame(frame: &WsFrame, mask_key: Option<[u8; 4]>) -> Result<Vec<u8>> {
    if frame.opcode.is_control() {
        if !frame.fin {
            return Err(ForgeError::new(
                ERR_HTTP_WEBSOCKET_PROTOCOL,
                "RFC 6455 control frames MUST NOT be fragmented (FIN must be true)",
            ));
        }
        if frame.payload.len() > MAX_CONTROL_PAYLOAD_BYTES {
            return Err(ForgeError::new(
                ERR_HTTP_WEBSOCKET_PROTOCOL,
                format!(
                    "RFC 6455 control frame payload ({} bytes) exceeds 125-byte maximum",
                    frame.payload.len()
                ),
            ));
        }
    }

    if frame.opcode == WsOpcode::Text && frame.fin {
        let _ = frame.as_text()?;
    }
    if frame.opcode == WsOpcode::Close {
        let _ = parse_close_payload(&frame.payload)?;
    }

    let payload_len = frame.payload.len();
    let header_extra = if payload_len <= 125 {
        0
    } else if u16::try_from(payload_len).is_ok() {
        2
    } else {
        8
    };
    let mask_extra = if mask_key.is_some() { 4 } else { 0 };

    let mut out = Vec::with_capacity(2 + header_extra + mask_extra + payload_len);
    let first_byte = (if frame.fin { 0x80 } else { 0x00 }) | frame.opcode.as_u8();
    out.push(first_byte);

    let mask_bit = if mask_key.is_some() { 0x80 } else { 0x00 };
    if let Ok(short_len) = u8::try_from(payload_len)
        && short_len <= 125
    {
        out.push(mask_bit | short_len);
    } else if let Ok(medium_len) = u16::try_from(payload_len) {
        out.push(mask_bit | 0x7E);
        out.extend_from_slice(&medium_len.to_be_bytes());
    } else {
        let long_len = u64::try_from(payload_len).map_err(|_| {
            ForgeError::new(
                ERR_HTTP_WEBSOCKET_PROTOCOL,
                "WebSocket payload length exceeds 64-bit wire range",
            )
        })?;
        if (long_len & (1_u64 << 63)) != 0 {
            return Err(ForgeError::new(
                ERR_HTTP_WEBSOCKET_PROTOCOL,
                "WebSocket 64-bit payload length MSB must be zero",
            ));
        }
        out.push(mask_bit | 0x7F);
        out.extend_from_slice(&long_len.to_be_bytes());
    }

    if let Some(mask) = mask_key {
        out.extend_from_slice(&mask);
        for (idx, &byte) in frame.payload.iter().enumerate() {
            out.push(byte ^ mask[idx & 3]);
        }
    } else {
        out.extend_from_slice(&frame.payload);
    }

    Ok(out)
}

/// Decodes a single RFC 6455 frame from the front of `buf` according to `config`.
///
/// Returns:
/// - `Ok(Some((frame, consumed)))` when a complete valid frame is present.
/// - `Ok(None)` when more bytes are needed from the underlying stream.
///
/// # Errors
///
/// - [`ERR_HTTP_PAYLOAD_TOO_LARGE`] if the declared payload length exceeds
///   `config.max_payload_bytes` (checked before buffering the payload).
/// - [`ERR_HTTP_WEBSOCKET_PROTOCOL`] if reserved bits (`RSV1..3`) are set, the
///   opcode is unknown, masking policy is violated (e.g. unmasked client frame),
///   a control frame is fragmented or > 125 bytes, or UTF-8/`Close` payload
///   validation fails.
pub fn decode_frame(buf: &[u8], config: &WsConfig) -> Result<Option<(WsFrame, usize)>> {
    if buf.len() < 2 {
        return Ok(None);
    }

    let b0 = buf[0];
    let b1 = buf[1];

    if (b0 & 0x70) != 0 {
        return Err(ForgeError::new(
            ERR_HTTP_WEBSOCKET_PROTOCOL,
            format!(
                "RFC 6455 reserved bits RSV1..3 must be zero (got 0x{:x})",
                (b0 & 0x70) >> 4
            ),
        ));
    }

    let fin = (b0 & 0x80) != 0;
    let opcode = WsOpcode::from_u8(b0 & 0x0F)?;
    let masked = (b1 & 0x80) != 0;

    if config.require_masked && !masked {
        return Err(ForgeError::new(
            ERR_HTTP_WEBSOCKET_PROTOCOL,
            "RFC 6455 Section 5.1 violation: client WebSocket frame MUST be masked",
        ));
    }
    if config.reject_masked && masked {
        return Err(ForgeError::new(
            ERR_HTTP_WEBSOCKET_PROTOCOL,
            "RFC 6455 Section 5.1 violation: server WebSocket frame MUST NOT be masked",
        ));
    }

    if opcode.is_control() && !fin {
        return Err(ForgeError::new(
            ERR_HTTP_WEBSOCKET_PROTOCOL,
            "RFC 6455 Section 5.5 violation: control frames MUST NOT be fragmented",
        ));
    }

    let Some((payload_len_u64, mut cursor)) = decode_payload_length(buf, b1 & 0x7F)? else {
        return Ok(None);
    };

    if opcode.is_control() && payload_len_u64 > MAX_CONTROL_PAYLOAD_BYTES as u64 {
        return Err(ForgeError::new(
            ERR_HTTP_WEBSOCKET_PROTOCOL,
            format!(
                "RFC 6455 control frame payload ({payload_len_u64} bytes) exceeds 125-byte maximum"
            ),
        ));
    }

    let payload_len = usize::try_from(payload_len_u64).map_err(|_| {
        ForgeError::new(
            ERR_HTTP_PAYLOAD_TOO_LARGE,
            format!(
                "WebSocket payload length ({payload_len_u64} bytes) exceeds maximum allowed limit of {} bytes",
                config.max_payload_bytes
            ),
        )
    })?;

    if payload_len > config.max_payload_bytes {
        return Err(ForgeError::new(
            ERR_HTTP_PAYLOAD_TOO_LARGE,
            format!(
                "WebSocket payload length ({payload_len} bytes) exceeds maximum allowed limit of {} bytes",
                config.max_payload_bytes
            ),
        ));
    }

    let mask_key = if masked {
        if buf.len() < cursor + 4 {
            return Ok(None);
        }
        let key = [
            buf[cursor],
            buf[cursor + 1],
            buf[cursor + 2],
            buf[cursor + 3],
        ];
        cursor += 4;
        Some(key)
    } else {
        None
    };

    let total_frame_len = cursor.checked_add(payload_len).ok_or_else(|| {
        ForgeError::new(
            ERR_HTTP_PAYLOAD_TOO_LARGE,
            "WebSocket frame length overflow",
        )
    })?;

    if buf.len() < total_frame_len {
        return Ok(None);
    }

    let payload =
        unmask_and_validate_payload(&buf[cursor..total_frame_len], mask_key, opcode, fin)?;

    Ok(Some((
        WsFrame {
            fin,
            opcode,
            payload,
        },
        total_frame_len,
    )))
}

fn unmask_and_validate_payload(
    raw_payload: &[u8],
    mask_key: Option<[u8; 4]>,
    opcode: WsOpcode,
    fin: bool,
) -> Result<Vec<u8>> {
    let mut payload = raw_payload.to_vec();
    if let Some(mask) = mask_key {
        for (idx, byte) in payload.iter_mut().enumerate() {
            *byte ^= mask[idx & 3];
        }
    }

    if opcode == WsOpcode::Text && fin {
        core::str::from_utf8(&payload).map_err(|err| {
            ForgeError::new(
                ERR_HTTP_WEBSOCKET_PROTOCOL,
                "WebSocket Text frame payload is not valid UTF-8",
            )
            .with_source(err)
        })?;
    }

    if opcode == WsOpcode::Close {
        let _ = parse_close_payload(&payload)?;
    }

    Ok(payload)
}

fn decode_payload_length(buf: &[u8], len_indicator: u8) -> Result<Option<(u64, usize)>> {
    match len_indicator {
        0..=125 => Ok(Some((u64::from(len_indicator), 2))),
        126 => {
            if buf.len() < 4 {
                return Ok(None);
            }
            let raw = u16::from_be_bytes([buf[2], buf[3]]);
            Ok(Some((u64::from(raw), 4)))
        }
        127 => {
            if buf.len() < 10 {
                return Ok(None);
            }
            let raw = u64::from_be_bytes([
                buf[2], buf[3], buf[4], buf[5], buf[6], buf[7], buf[8], buf[9],
            ]);
            if (raw & (1_u64 << 63)) != 0 {
                return Err(ForgeError::new(
                    ERR_HTTP_WEBSOCKET_PROTOCOL,
                    "RFC 6455 64-bit payload length MSB must be zero",
                ));
            }
            Ok(Some((raw, 10)))
        }
        _ => unreachable!(),
    }
}

/// Async RFC 6455 WebSocket connection wrapper over any
/// [`tokio::io::AsyncRead`] + [`tokio::io::AsyncWrite`] stream.
#[derive(Debug)]
pub struct WsConnection<S> {
    stream: S,
    read_buf: Vec<u8>,
    config: WsConfig,
    is_client: bool,
}

impl<S> WsConnection<S> {
    /// Wraps an already-upgraded transport stream into a [`WsConnection`].
    pub const fn new(stream: S, config: WsConfig, is_client: bool) -> Self {
        Self {
            stream,
            read_buf: Vec::new(),
            config,
            is_client,
        }
    }

    /// Wraps an upgraded transport stream along with any unread bytes buffered
    /// during the HTTP/1.1 handshake.
    pub const fn from_parts(
        stream: S,
        read_buf: Vec<u8>,
        config: WsConfig,
        is_client: bool,
    ) -> Self {
        Self {
            stream,
            read_buf,
            config,
            is_client,
        }
    }

    /// Returns the active [`WsConfig`] governing frame validation.
    pub const fn config(&self) -> &WsConfig {
        &self.config
    }

    /// Returns a shared reference to the underlying transport stream.
    pub const fn stream(&self) -> &S {
        &self.stream
    }

    /// Returns a mutable reference to the underlying transport stream.
    pub const fn stream_mut(&mut self) -> &mut S {
        &mut self.stream
    }

    /// Consumes this connection and returns the underlying stream.
    pub fn into_inner(self) -> S {
        self.stream
    }
}

impl WsConnection<TlsStream> {
    /// Returns the negotiated [`TlsSessionInfo`] for this `wss://` connection.
    pub fn tls_session(&self) -> &TlsSessionInfo {
        self.stream.session_info()
    }
}

/// Client WebSocket transport stream covering both plaintext `ws://` and
/// TLS-encrypted `wss://` connections.
#[derive(Debug)]
pub enum WsTransportStream {
    /// Plaintext TCP transport (`ws://`).
    Plain(TcpStream),
    /// TLS-encrypted transport (`wss://`).
    Tls(TlsStream),
}

impl WsTransportStream {
    /// Returns negotiated [`TlsSessionInfo`] when connected over `wss://`, or
    /// `None` for plaintext `ws://`.
    pub fn tls_session(&self) -> Option<&TlsSessionInfo> {
        match self {
            Self::Plain(_) => None,
            Self::Tls(tls) => Some(tls.session_info()),
        }
    }
}

impl AsyncRead for WsTransportStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Plain(tcp) => Pin::new(tcp).poll_read(cx, buf),
            Self::Tls(tls) => Pin::new(tls).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for WsTransportStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match &mut *self {
            Self::Plain(tcp) => Pin::new(tcp).poll_write(cx, buf),
            Self::Tls(tls) => Pin::new(tls).poll_write(cx, buf),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Plain(tcp) => Pin::new(tcp).poll_flush(cx),
            Self::Tls(tls) => Pin::new(tls).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Plain(tcp) => Pin::new(tcp).poll_shutdown(cx),
            Self::Tls(tls) => Pin::new(tls).poll_shutdown(cx),
        }
    }
}

impl WsConnection<WsTransportStream> {
    /// Returns negotiated [`TlsSessionInfo`] when this connection uses `wss://`,
    /// or `None` for plaintext `ws://`.
    pub fn tls_session(&self) -> Option<&TlsSessionInfo> {
        self.stream.tls_session()
    }
}

impl<S> WsConnection<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    /// Encodes and writes a [`WsFrame`], automatically applying a 4-byte XOR
    /// mask when operating as a client and sending unmasked frames as a server.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_HTTP_WEBSOCKET_PROTOCOL`] on invalid frames or
    /// [`ERR_HTTP_CLIENT`] on underlying I/O failure.
    pub async fn send_frame(&mut self, frame: &WsFrame) -> Result<()> {
        let mask_key = if self.is_client {
            Some(next_mask_key())
        } else {
            None
        };
        self.send_raw_frame(frame, mask_key).await
    }

    /// Encodes and writes a [`WsFrame`] with an explicit optional `mask_key`.
    ///
    /// Useful in protocol conformance tests (for example verifying that a
    /// server strictly rejects unmasked client frames).
    ///
    /// # Errors
    ///
    /// Returns [`ERR_HTTP_WEBSOCKET_PROTOCOL`] on invalid frames or
    /// [`ERR_HTTP_CLIENT`] on underlying I/O failure.
    pub async fn send_raw_frame(
        &mut self,
        frame: &WsFrame,
        mask_key: Option<[u8; 4]>,
    ) -> Result<()> {
        let encoded = encode_frame(frame, mask_key)?;
        io_write_all(&mut self.stream, &encoded).await?;
        io_flush(&mut self.stream).await
    }

    /// Sends a final UTF-8 `Text` frame.
    ///
    /// # Errors
    ///
    /// Propagates framing or transport I/O errors.
    pub async fn send_text(&mut self, text: impl Into<String>) -> Result<()> {
        self.send_frame(&WsFrame::text(text)).await
    }

    /// Sends a final `Binary` frame.
    ///
    /// # Errors
    ///
    /// Propagates framing or transport I/O errors.
    pub async fn send_binary(&mut self, data: impl Into<Vec<u8>>) -> Result<()> {
        self.send_frame(&WsFrame::binary(data)).await
    }

    /// Sends a `Ping` control frame.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_HTTP_WEBSOCKET_PROTOCOL`] if `data` exceeds 125 bytes, or
    /// propagates transport I/O errors.
    pub async fn send_ping(&mut self, data: impl Into<Vec<u8>>) -> Result<()> {
        let frame = WsFrame::ping(data)?;
        self.send_frame(&frame).await
    }

    /// Sends a `Pong` control frame.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_HTTP_WEBSOCKET_PROTOCOL`] if `data` exceeds 125 bytes, or
    /// propagates transport I/O errors.
    pub async fn send_pong(&mut self, data: impl Into<Vec<u8>>) -> Result<()> {
        let frame = WsFrame::pong(data)?;
        self.send_frame(&frame).await
    }

    /// Sends a `Close` control frame with an optional status code and reason.
    ///
    /// # Errors
    ///
    /// Propagates close-frame validation or transport I/O errors.
    pub async fn send_close(&mut self, code: Option<u16>, reason: &str) -> Result<()> {
        let frame = WsFrame::close(code, reason)?;
        self.send_frame(&frame).await
    }

    /// Reads and decodes the next RFC 6455 [`WsFrame`] from the stream.
    ///
    /// Returns `Ok(None)` on a clean EOF when no partial frame is pending.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_HTTP_PAYLOAD_TOO_LARGE`] if an incoming frame exceeds
    /// [`WsConfig::max_payload_bytes`], [`ERR_HTTP_WEBSOCKET_PROTOCOL`] on any
    /// RFC 6455 protocol violation or truncated frame at EOF, or
    /// [`ERR_HTTP_CLIENT`] on transport I/O failure.
    pub async fn recv_frame(&mut self) -> Result<Option<WsFrame>> {
        let mut scratch = [0_u8; 4096];
        loop {
            if let Some((frame, consumed)) = decode_frame(&self.read_buf, &self.config)? {
                self.read_buf.drain(..consumed);
                return Ok(Some(frame));
            }

            let read = io_read(&mut self.stream, &mut scratch).await?;
            if read == 0 {
                if self.read_buf.is_empty() {
                    return Ok(None);
                }
                return Err(ForgeError::new(
                    ERR_HTTP_WEBSOCKET_PROTOCOL,
                    "unexpected EOF in the middle of a WebSocket frame",
                ));
            }
            self.read_buf.extend_from_slice(&scratch[..read]);
        }
    }
}

/// Performs a server-side RFC 6455 HTTP/1.1 WebSocket upgrade handshake on
/// `stream`, returning the parsed upgrade [`HttpRequest`] and upgraded
/// [`WsConnection`].
///
/// On an invalid upgrade request, writes a `400 Bad Request` HTTP/1.1 response
/// before returning the error.
///
/// # Errors
///
/// Returns [`ERR_HTTP_WEBSOCKET_HANDSHAKE`] if the incoming HTTP request fails
/// RFC 6455 Section 4.2.1 validation, or [`ERR_HTTP_CLIENT`] on I/O failure.
pub async fn accept_websocket<S>(
    mut stream: S,
    config: WsConfig,
) -> Result<(HttpRequest, WsConnection<S>)>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (header_bytes, leftover) = read_http_header_block(&mut stream).await?;
    let request = match parse_http1_request_headers(&header_bytes) {
        Ok(req) => req,
        Err(err) => {
            let _ = write_http1_error(&mut stream, StatusCode::BAD_REQUEST, err.message()).await;
            return Err(err);
        }
    };

    let response = match validate_upgrade_request(&request) {
        Ok(resp) => resp,
        Err(err) => {
            let _ = write_http1_error(&mut stream, StatusCode::BAD_REQUEST, err.message()).await;
            return Err(err);
        }
    };

    let accept = response.header("sec-websocket-accept").ok_or_else(|| {
        ForgeError::new(
            ERR_HTTP_WEBSOCKET_HANDSHAKE,
            "upgrade response missing Sec-WebSocket-Accept header",
        )
    })?;
    let raw_response = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
    );
    io_write_all(&mut stream, raw_response.as_bytes()).await?;
    io_flush(&mut stream).await?;

    Ok((
        request,
        WsConnection::from_parts(stream, leftover, config, false),
    ))
}

/// Accepts a server-side `wss://` WebSocket connection by performing a TLS
/// handshake via `acceptor` under `tls_config`, verifying the negotiated TLS
/// minimum version, and executing the RFC 6455 HTTP/1.1 upgrade handshake.
///
/// # Errors
///
/// - [`crate::ERR_HTTP_CLIENT_INVALID_CONFIG`] if `tls_config` is invalid.
/// - [`crate::ERR_HTTP_TLS_VERSION_TOO_LOW`] if the negotiated TLS protocol
///   version is below `tls_config.min_version`.
/// - [`crate::ERR_HTTP_TLS_HANDSHAKE_FAILED`] or other TLS errors from `acceptor`.
/// - [`ERR_HTTP_WEBSOCKET_HANDSHAKE`] or [`ERR_HTTP_CLIENT`] on upgrade/I/O failures.
pub async fn accept_websocket_tls(
    stream: TcpStream,
    acceptor: &dyn TlsAcceptor,
    tls_config: &TlsConfig,
    ws_config: WsConfig,
) -> Result<(HttpRequest, WsConnection<TlsStream>)> {
    tls_config.validate()?;
    let tls_stream = acceptor.accept(stream, tls_config).await?;
    let session = tls_stream.session_info();
    if session.protocol_version < tls_config.min_version {
        return Err(ForgeError::new(
            ERR_HTTP_TLS_VERSION_TOO_LOW,
            format!(
                "accepted WebSocket TLS version {} is below configured minimum {}",
                session.protocol_version, tls_config.min_version
            ),
        ));
    }
    accept_websocket(tls_stream, ws_config).await
}

/// Connects to a WebSocket server at `addr` (for example loopback `127.0.0.1:0`
/// ephemeral listener), performs the RFC 6455 HTTP/1.1 upgrade handshake for
/// `path`, verifies `101 Switching Protocols` and `Sec-WebSocket-Accept`, and
/// returns a client [`WsConnection<TcpStream>`].
///
/// # Errors
///
/// Returns [`ERR_HTTP_CLIENT`] on TCP/I/O failures or
/// [`ERR_HTTP_WEBSOCKET_HANDSHAKE`] if the server rejects or fails RFC 6455
/// handshake validation.
pub async fn connect_websocket(
    addr: SocketAddr,
    path: &str,
    config: WsConfig,
) -> Result<WsConnection<TcpStream>> {
    if !path.starts_with('/') || path.contains(['\r', '\n', ' ']) {
        return Err(ForgeError::new(
            ERR_HTTP_WEBSOCKET_HANDSHAKE,
            format!("invalid WebSocket request path '{path}'"),
        ));
    }

    let stream = TcpStream::connect(addr).await.map_err(|err| {
        ForgeError::new(
            ERR_HTTP_CLIENT,
            format!("failed to connect WebSocket client to {addr}"),
        )
        .with_context(addr.to_string())
        .with_source(err)
    })?;

    perform_client_handshake(stream, &addr.to_string(), path, config).await
}

/// Connects to a `wss://` WebSocket server using `connector` and `tls_config`,
/// validating the URL, SNI hostname, TLS minimum version, and peer verification
/// before performing the RFC 6455 upgrade handshake.
///
/// # Errors
///
/// - [`ERR_HTTP_CLIENT_INVALID_URL`] if `url` is malformed or does not use the
///   `wss://` scheme.
/// - [`crate::ERR_HTTP_CLIENT_INVALID_CONFIG`] if `tls_config` is invalid.
/// - [`crate::ERR_HTTP_TLS_INVALID_SNI`], [`ERR_HTTP_TLS_VERSION_TOO_LOW`], or
///   [`crate::ERR_HTTP_TLS_HANDSHAKE_FAILED`] on TLS validation/handshake failure.
/// - [`ERR_HTTP_CLIENT`] or [`ERR_HTTP_WEBSOCKET_HANDSHAKE`] on TCP/upgrade failure.
pub async fn connect_websocket_tls(
    url: &str,
    config: WsConfig,
    connector: &dyn TlsConnector,
    tls_config: &TlsConfig,
) -> Result<WsConnection<TlsStream>> {
    let parsed = parse_ws_url(url)?;
    if !parsed.is_tls {
        return Err(ForgeError::new(
            ERR_HTTP_CLIENT_INVALID_URL,
            format!("connect_websocket_tls requires a 'wss://' URL (got '{url}')"),
        )
        .with_context(url));
    }

    tls_config.validate()?;
    let server_name = validate_sni_hostname(&parsed.host)?;

    let tcp = TcpStream::connect((parsed.host.as_str(), parsed.port))
        .await
        .map_err(|err| {
            ForgeError::new(
                ERR_HTTP_CLIENT,
                format!(
                    "failed to connect wss:// WebSocket client to {}",
                    parsed.display_target()
                ),
            )
            .with_context(parsed.display_target())
            .with_source(err)
        })?;

    let tls_stream = connector.connect(tcp, &server_name, tls_config).await?;
    verify_tls_session(tls_stream.session_info(), tls_config, &server_name)?;

    perform_client_handshake(
        tls_stream,
        &parsed.host_header,
        &parsed.path_and_query,
        config,
    )
    .await
}

/// Connects to a `ws://` or `wss://` WebSocket URL with an optional
/// [`TlsConnector`] and [`TlsConfig`].
///
/// **Fail-closed security:** calling this function with a `wss://` URL when
/// `connector` is `None` immediately returns [`ERR_HTTP_TLS_NOT_CONFIGURED`]
/// without opening a TCP socket or downgrading to plaintext `ws://`.
///
/// # Errors
///
/// - [`ERR_HTTP_CLIENT_INVALID_URL`] if `url` is malformed or not `ws://`/`wss://`.
/// - [`ERR_HTTP_TLS_NOT_CONFIGURED`] if `url` is `wss://` and `connector` is `None`.
/// - [`crate::ERR_HTTP_TLS_INVALID_SNI`], [`ERR_HTTP_TLS_VERSION_TOO_LOW`], or
///   [`crate::ERR_HTTP_TLS_HANDSHAKE_FAILED`] on TLS policy/handshake failure.
/// - [`ERR_HTTP_CLIENT`] or [`ERR_HTTP_WEBSOCKET_HANDSHAKE`] on TCP/upgrade failure.
pub async fn connect_websocket_with_tls(
    url: &str,
    config: WsConfig,
    connector: Option<&dyn TlsConnector>,
    tls_config: Option<&TlsConfig>,
) -> Result<WsConnection<WsTransportStream>> {
    let parsed = parse_ws_url(url)?;

    if parsed.is_tls {
        let tls_connector = connector.ok_or_else(|| {
            ForgeError::new(
                ERR_HTTP_TLS_NOT_CONFIGURED,
                format!(
                    "cannot connect to wss:// target '{}' without a configured TlsConnector",
                    parsed.display_target()
                ),
            )
            .with_context(parsed.display_target())
        })?;
        let effective_tls = tls_config.cloned().unwrap_or_default();
        let conn = connect_websocket_tls(url, config, tls_connector, &effective_tls).await?;
        let read_buf = conn.read_buf;
        let stream = WsTransportStream::Tls(conn.stream);
        return Ok(WsConnection::from_parts(stream, read_buf, config, true));
    }

    let tcp = TcpStream::connect((parsed.host.as_str(), parsed.port))
        .await
        .map_err(|err| {
            ForgeError::new(
                ERR_HTTP_CLIENT,
                format!(
                    "failed to connect ws:// WebSocket client to {}",
                    parsed.display_target()
                ),
            )
            .with_context(parsed.display_target())
            .with_source(err)
        })?;

    perform_client_handshake(
        WsTransportStream::Plain(tcp),
        &parsed.host_header,
        &parsed.path_and_query,
        config,
    )
    .await
}

async fn perform_client_handshake<S>(
    mut stream: S,
    host_header: &str,
    path: &str,
    config: WsConfig,
) -> Result<WsConnection<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let nonce = generate_client_nonce();
    let key = base64_encode(&nonce);
    let expected_accept = compute_accept_key(&key);

    let request_wire = format!(
        "GET {path} HTTP/1.1\r\nHost: {host_header}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: {WEBSOCKET_VERSION}\r\n\r\n"
    );
    io_write_all(&mut stream, request_wire.as_bytes()).await?;
    io_flush(&mut stream).await?;

    let (header_bytes, leftover) = read_http_header_block(&mut stream).await?;
    let (status_code, headers) = parse_http1_response_headers(&header_bytes)?;

    if status_code != StatusCode::SWITCHING_PROTOCOLS.as_u16() {
        return Err(ForgeError::new(
            ERR_HTTP_WEBSOCKET_HANDSHAKE,
            format!("WebSocket server rejected upgrade with HTTP status {status_code}"),
        ));
    }
    if !header_contains_token(&headers, &header::UPGRADE, "websocket") {
        return Err(ForgeError::new(
            ERR_HTTP_WEBSOCKET_HANDSHAKE,
            "WebSocket 101 response missing 'Upgrade: websocket'",
        ));
    }
    if !header_contains_token(&headers, &header::CONNECTION, "upgrade") {
        return Err(ForgeError::new(
            ERR_HTTP_WEBSOCKET_HANDSHAKE,
            "WebSocket 101 response missing 'Connection: Upgrade'",
        ));
    }
    let server_accept = headers
        .get("sec-websocket-accept")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .ok_or_else(|| {
            ForgeError::new(
                ERR_HTTP_WEBSOCKET_HANDSHAKE,
                "WebSocket 101 response missing 'Sec-WebSocket-Accept'",
            )
        })?;
    if server_accept != expected_accept {
        return Err(ForgeError::new(
            ERR_HTTP_WEBSOCKET_HANDSHAKE,
            "WebSocket 101 response Sec-WebSocket-Accept digest mismatch",
        ));
    }

    Ok(WsConnection::from_parts(stream, leftover, config, true))
}

#[derive(Debug, Clone)]
struct ParsedWsUrl {
    is_tls: bool,
    host: String,
    port: u16,
    is_ipv6: bool,
    host_header: String,
    path_and_query: String,
}

impl ParsedWsUrl {
    fn display_target(&self) -> String {
        if self.is_ipv6 {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

fn parse_ws_url(raw: &str) -> Result<ParsedWsUrl> {
    if raw.is_empty()
        || raw
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7F || b == b'\r' || b == b'\n')
    {
        return Err(ForgeError::new(
            ERR_HTTP_CLIENT_INVALID_URL,
            "WebSocket URL is empty or contains forbidden control/whitespace characters",
        ));
    }
    if raw.contains('#') {
        return Err(ForgeError::new(
            ERR_HTTP_CLIENT_INVALID_URL,
            "WebSocket URL must not contain a fragment ('#')",
        )
        .with_context(raw));
    }

    let Some((scheme, rest)) = raw.split_once("://") else {
        return Err(ForgeError::new(
            ERR_HTTP_CLIENT_INVALID_URL,
            format!("invalid WebSocket URL '{raw}': missing 'ws://' or 'wss://' scheme"),
        )
        .with_context(raw));
    };

    let (is_tls, default_port) = if scheme.eq_ignore_ascii_case("ws") {
        (false, 80_u16)
    } else if scheme.eq_ignore_ascii_case("wss") {
        (true, 443_u16)
    } else {
        return Err(ForgeError::new(
            ERR_HTTP_CLIENT_INVALID_URL,
            format!("unsupported WebSocket URL scheme '{scheme}'; expected 'ws://' or 'wss://'"),
        )
        .with_context(scheme));
    };

    let authority_end = rest.find(['/', '?']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    let remainder = &rest[authority_end..];

    if authority.is_empty() || authority.contains('@') {
        return Err(ForgeError::new(
            ERR_HTTP_CLIENT_INVALID_URL,
            format!("invalid WebSocket URL authority in '{raw}'"),
        )
        .with_context(raw));
    }

    let (host, port, is_ipv6) = parse_ws_authority(authority, default_port, raw)?;

    let path_and_query = if remainder.is_empty() {
        String::from("/")
    } else if remainder.starts_with('?') {
        format!("/{remainder}")
    } else {
        remainder.to_owned()
    };

    let _validated_uri: Uri = path_and_query.parse().map_err(|err| {
        ForgeError::new(
            ERR_HTTP_CLIENT_INVALID_URL,
            format!("invalid WebSocket request target '{path_and_query}'"),
        )
        .with_context(raw)
        .with_source(err)
    })?;

    let host_header = if is_ipv6 {
        if port == default_port {
            format!("[{host}]")
        } else {
            format!("[{host}]:{port}")
        }
    } else if port == default_port {
        host.clone()
    } else {
        format!("{host}:{port}")
    };

    Ok(ParsedWsUrl {
        is_tls,
        host,
        port,
        is_ipv6,
        host_header,
        path_and_query,
    })
}

fn parse_ws_authority(
    authority: &str,
    default_port: u16,
    raw_url: &str,
) -> Result<(String, u16, bool)> {
    if let Some(after_open) = authority.strip_prefix('[') {
        let Some((ipv6_host, after_close)) = after_open.split_once(']') else {
            return Err(ForgeError::new(
                ERR_HTTP_CLIENT_INVALID_URL,
                format!("invalid WebSocket URL '{raw_url}': unclosed IPv6 host bracket"),
            )
            .with_context(raw_url));
        };
        if ipv6_host.is_empty()
            || !ipv6_host
                .bytes()
                .all(|b| b.is_ascii_hexdigit() || b == b':' || b == b'.')
        {
            return Err(ForgeError::new(
                ERR_HTTP_CLIENT_INVALID_URL,
                format!("invalid WebSocket URL '{raw_url}': invalid IPv6 host"),
            )
            .with_context(raw_url));
        }
        let port = if after_close.is_empty() {
            default_port
        } else if let Some(port_str) = after_close.strip_prefix(':') {
            parse_ws_port(port_str, raw_url)?
        } else {
            return Err(ForgeError::new(
                ERR_HTTP_CLIENT_INVALID_URL,
                format!("invalid WebSocket URL '{raw_url}': unexpected characters after IPv6 host"),
            )
            .with_context(raw_url));
        };
        return Ok((ipv6_host.to_owned(), port, true));
    }

    let (host, port) = match authority.split_once(':') {
        Some((h, port_str)) => (h, parse_ws_port(port_str, raw_url)?),
        None => (authority, default_port),
    };

    if host.is_empty()
        || host.starts_with('.')
        || host.ends_with('.')
        || host.contains("..")
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    {
        return Err(ForgeError::new(
            ERR_HTTP_CLIENT_INVALID_URL,
            format!("invalid WebSocket URL '{raw_url}': invalid host '{host}'"),
        )
        .with_context(raw_url));
    }

    Ok((host.to_owned(), port, false))
}

fn parse_ws_port(port_str: &str, raw_url: &str) -> Result<u16> {
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ForgeError::new(
            ERR_HTTP_CLIENT_INVALID_URL,
            format!("invalid WebSocket URL '{raw_url}': invalid port '{port_str}'"),
        )
        .with_context(raw_url));
    }
    let port = port_str.parse::<u16>().map_err(|err| {
        ForgeError::new(
            ERR_HTTP_CLIENT_INVALID_URL,
            format!("invalid WebSocket URL '{raw_url}': port out of range"),
        )
        .with_context(raw_url)
        .with_source(err)
    })?;
    if port == 0 {
        return Err(ForgeError::new(
            ERR_HTTP_CLIENT_INVALID_URL,
            format!("invalid WebSocket URL '{raw_url}': port 0 is not allowed"),
        )
        .with_context(raw_url));
    }
    Ok(port)
}

// ---------------------------------------------------------------------------
// Internal helpers: RFC 3174 SHA-1, strict Base64, close validation, async IO
// ---------------------------------------------------------------------------

fn validate_wire_close_code(code: u16) -> Result<()> {
    let valid = matches!(
        code,
        1000..=1003 | 1007..=1014 | 3000..=4999
    );
    if !valid {
        return Err(ForgeError::new(
            ERR_HTTP_WEBSOCKET_PROTOCOL,
            format!("invalid or reserved RFC 6455 Close status code {code}"),
        ));
    }
    Ok(())
}

fn parse_close_payload(payload: &[u8]) -> Result<Option<(u16, &str)>> {
    if payload.is_empty() {
        return Ok(None);
    }
    if payload.len() == 1 {
        return Err(ForgeError::new(
            ERR_HTTP_WEBSOCKET_PROTOCOL,
            "RFC 6455 Close payload cannot be 1 byte long",
        ));
    }
    let code = u16::from_be_bytes([payload[0], payload[1]]);
    validate_wire_close_code(code)?;
    let reason = core::str::from_utf8(&payload[2..]).map_err(|err| {
        ForgeError::new(
            ERR_HTTP_WEBSOCKET_PROTOCOL,
            "RFC 6455 Close reason is not valid UTF-8",
        )
        .with_source(err)
    })?;
    Ok(Some((code, reason)))
}

fn header_contains_token(headers: &HeaderMap, name: &HeaderName, expected_lower: &str) -> bool {
    headers
        .get_all(name)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|raw| raw.split(','))
        .any(|token| token.trim().eq_ignore_ascii_case(expected_lower))
}

fn generate_client_nonce() -> [u8; 16] {
    let seq = NONCE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0_u128, |d| d.as_nanos());
    let mut seed = [0_u8; 24];
    seed[0..8].copy_from_slice(&seq.to_le_bytes());
    seed[8..24].copy_from_slice(&nanos.to_le_bytes());
    let hash = sha1(&seed);
    let mut nonce = [0_u8; 16];
    nonce.copy_from_slice(&hash[0..16]);
    nonce
}

fn next_mask_key() -> [u8; 4] {
    let seq = NONCE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0_u128, |d| d.as_nanos());
    let mut seed = [0_u8; 24];
    seed[0..8].copy_from_slice(&seq.to_be_bytes());
    seed[8..24].copy_from_slice(&nanos.to_be_bytes());
    let hash = sha1(&seed);
    [hash[0], hash[1], hash[2], hash[3]]
}

async fn read_http_header_block<S: AsyncRead + Unpin>(
    stream: &mut S,
) -> Result<(Vec<u8>, Vec<u8>)> {
    let mut buf = Vec::with_capacity(512);
    let mut scratch = [0_u8; 1024];

    loop {
        if let Some(pos) = find_crlf_crlf(&buf) {
            let header_end = pos + 4;
            let leftover = buf.split_off(header_end);
            return Ok((buf, leftover));
        }

        if buf.len() >= MAX_HANDSHAKE_HEADER_BYTES {
            return Err(ForgeError::new(
                ERR_HTTP_WEBSOCKET_HANDSHAKE,
                "WebSocket HTTP upgrade header block exceeds maximum size",
            ));
        }

        let read = io_read(stream, &mut scratch).await?;
        if read == 0 {
            return Err(ForgeError::new(
                ERR_HTTP_WEBSOCKET_HANDSHAKE,
                "unexpected EOF while reading WebSocket HTTP upgrade headers",
            ));
        }
        buf.extend_from_slice(&scratch[..read]);
    }
}

fn find_crlf_crlf(bytes: &[u8]) -> Option<usize> {
    bytes.windows(4).position(|w| w == b"\r\n\r\n")
}

fn parse_http1_request_headers(raw: &[u8]) -> Result<HttpRequest> {
    let text = core::str::from_utf8(raw).map_err(|err| {
        ForgeError::new(
            ERR_HTTP_WEBSOCKET_HANDSHAKE,
            "WebSocket HTTP upgrade request is not valid UTF-8",
        )
        .with_source(err)
    })?;
    let mut lines = text.split("\r\n");
    let request_line = lines.next().ok_or_else(|| {
        ForgeError::new(
            ERR_HTTP_WEBSOCKET_HANDSHAKE,
            "missing HTTP/1.1 request line during WebSocket upgrade",
        )
    })?;

    let mut parts = request_line.split_ascii_whitespace();
    let method_str = parts.next().ok_or_else(|| {
        ForgeError::new(ERR_HTTP_WEBSOCKET_HANDSHAKE, "missing HTTP request method")
    })?;
    let target_str = parts.next().ok_or_else(|| {
        ForgeError::new(ERR_HTTP_WEBSOCKET_HANDSHAKE, "missing HTTP request target")
    })?;
    let version_str = parts
        .next()
        .ok_or_else(|| ForgeError::new(ERR_HTTP_WEBSOCKET_HANDSHAKE, "missing HTTP version"))?;
    if parts.next().is_some() || version_str != "HTTP/1.1" {
        return Err(ForgeError::new(
            ERR_HTTP_WEBSOCKET_HANDSHAKE,
            format!("WebSocket upgrade requires HTTP/1.1 (got '{request_line}')"),
        ));
    }

    let method = Method::from_bytes(method_str.as_bytes()).map_err(|err| {
        ForgeError::new(ERR_HTTP_WEBSOCKET_HANDSHAKE, "invalid HTTP method").with_source(err)
    })?;
    let uri: Uri = target_str.parse().map_err(|err| {
        ForgeError::new(ERR_HTTP_WEBSOCKET_HANDSHAKE, "invalid HTTP request URI").with_source(err)
    })?;

    let mut headers = HeaderMap::new();
    for line in lines {
        if line.is_empty() {
            break;
        }
        let (name_raw, value_raw) = line.split_once(':').ok_or_else(|| {
            ForgeError::new(
                ERR_HTTP_WEBSOCKET_HANDSHAKE,
                format!("malformed HTTP header line '{line}'"),
            )
        })?;
        let name = HeaderName::from_bytes(name_raw.trim().as_bytes()).map_err(|err| {
            ForgeError::new(ERR_HTTP_WEBSOCKET_HANDSHAKE, "invalid HTTP header name")
                .with_source(err)
        })?;
        let value = HeaderValue::from_str(value_raw.trim()).map_err(|err| {
            ForgeError::new(ERR_HTTP_WEBSOCKET_HANDSHAKE, "invalid HTTP header value")
                .with_source(err)
        })?;
        headers.append(name, value);
    }

    Ok(HttpRequest::new(method, uri, headers, bytes::Bytes::new()))
}

fn parse_http1_response_headers(raw: &[u8]) -> Result<(u16, HeaderMap)> {
    let text = core::str::from_utf8(raw).map_err(|err| {
        ForgeError::new(
            ERR_HTTP_WEBSOCKET_HANDSHAKE,
            "WebSocket HTTP upgrade response is not valid UTF-8",
        )
        .with_source(err)
    })?;
    let mut lines = text.split("\r\n");
    let status_line = lines.next().ok_or_else(|| {
        ForgeError::new(
            ERR_HTTP_WEBSOCKET_HANDSHAKE,
            "missing HTTP/1.1 status line in WebSocket upgrade response",
        )
    })?;
    let mut parts = status_line.split_ascii_whitespace();
    let version = parts.next().unwrap_or("");
    let code_str = parts.next().unwrap_or("");
    if !version.starts_with("HTTP/1.") {
        return Err(ForgeError::new(
            ERR_HTTP_WEBSOCKET_HANDSHAKE,
            format!("invalid HTTP status line '{status_line}'"),
        ));
    }
    let code = code_str.parse::<u16>().map_err(|err| {
        ForgeError::new(
            ERR_HTTP_WEBSOCKET_HANDSHAKE,
            format!("invalid HTTP status code '{code_str}'"),
        )
        .with_source(err)
    })?;

    let mut headers = HeaderMap::new();
    for line in lines {
        if line.is_empty() {
            break;
        }
        let (name_raw, value_raw) = line.split_once(':').ok_or_else(|| {
            ForgeError::new(
                ERR_HTTP_WEBSOCKET_HANDSHAKE,
                format!("malformed HTTP response header line '{line}'"),
            )
        })?;
        let name = HeaderName::from_bytes(name_raw.trim().as_bytes()).map_err(|err| {
            ForgeError::new(
                ERR_HTTP_WEBSOCKET_HANDSHAKE,
                "invalid HTTP response header name",
            )
            .with_source(err)
        })?;
        let value = HeaderValue::from_str(value_raw.trim()).map_err(|err| {
            ForgeError::new(
                ERR_HTTP_WEBSOCKET_HANDSHAKE,
                "invalid HTTP response header value",
            )
            .with_source(err)
        })?;
        headers.append(name, value);
    }

    Ok((code, headers))
}

async fn write_http1_error<S: AsyncWrite + Unpin>(
    stream: &mut S,
    status: StatusCode,
    message: &str,
) -> Result<()> {
    let reason = status.canonical_reason().unwrap_or("Error");
    let raw = format!(
        "HTTP/1.1 {} {reason}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{message}",
        status.as_u16(),
        message.len()
    );
    io_write_all(stream, raw.as_bytes()).await?;
    io_flush(stream).await
}

async fn io_read<S: AsyncRead + Unpin>(stream: &mut S, buf: &mut [u8]) -> Result<usize> {
    poll_fn(|cx| {
        let mut read_buf = ReadBuf::new(buf);
        match Pin::new(&mut *stream).poll_read(cx, &mut read_buf) {
            Poll::Ready(Ok(())) => Poll::Ready(Ok(read_buf.filled().len())),
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
            Poll::Pending => Poll::Pending,
        }
    })
    .await
    .map_err(|err| {
        ForgeError::new(ERR_HTTP_CLIENT, "WebSocket transport read failed").with_source(err)
    })
}

async fn io_write_all<S: AsyncWrite + Unpin>(stream: &mut S, mut data: &[u8]) -> Result<()> {
    while !data.is_empty() {
        let written = poll_fn(|cx| Pin::new(&mut *stream).poll_write(cx, data))
            .await
            .map_err(|err| {
                ForgeError::new(ERR_HTTP_CLIENT, "WebSocket transport write failed")
                    .with_source(err)
            })?;
        if written == 0 {
            return Err(ForgeError::new(
                ERR_HTTP_CLIENT,
                "WebSocket transport write returned zero bytes",
            ));
        }
        data = &data[written..];
    }
    Ok(())
}

async fn io_flush<S: AsyncWrite + Unpin>(stream: &mut S) -> Result<()> {
    poll_fn(|cx| Pin::new(&mut *stream).poll_flush(cx))
        .await
        .map_err(|err| {
            ForgeError::new(ERR_HTTP_CLIENT, "WebSocket transport flush failed").with_source(err)
        })
}

/// Pure-safe RFC 3174 SHA-1 message digest used exclusively for RFC 6455
/// Section 1.3 `Sec-WebSocket-Accept` handshake derivation.
fn sha1(input: &[u8]) -> [u8; 20] {
    let mut h0: u32 = 0x6745_2301;
    let mut h1: u32 = 0xEFCD_AB89;
    let mut h2: u32 = 0x98BA_DCFE;
    let mut h3: u32 = 0x1032_5476;
    let mut h4: u32 = 0xC3D2_E1F0;

    let bit_len = (input.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(input.len() + 72);
    padded.extend_from_slice(input);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0x00);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for block in padded.as_chunks::<64>().0 {
        let mut schedule = [0_u32; 80];
        for (idx, word_bytes) in block.as_chunks::<4>().0.iter().enumerate() {
            schedule[idx] = u32::from_be_bytes(*word_bytes);
        }
        for step in 16..80 {
            schedule[step] = (schedule[step - 3]
                ^ schedule[step - 8]
                ^ schedule[step - 14]
                ^ schedule[step - 16])
                .rotate_left(1);
        }

        let mut state_a = h0;
        let mut state_b = h1;
        let mut state_c = h2;
        let mut state_d = h3;
        let mut state_e = h4;

        for (round, &word) in schedule.iter().enumerate() {
            let (round_fn, round_const) = match round {
                0..=19 => (
                    (state_b & state_c) | ((!state_b) & state_d),
                    0x5A82_7999_u32,
                ),
                20..=39 => (state_b ^ state_c ^ state_d, 0x6ED9_EBA1_u32),
                40..=59 => (
                    (state_b & state_c) | (state_b & state_d) | (state_c & state_d),
                    0x8F1B_BCDC_u32,
                ),
                _ => (state_b ^ state_c ^ state_d, 0xCA62_C1D6_u32),
            };
            let temp = state_a
                .rotate_left(5)
                .wrapping_add(round_fn)
                .wrapping_add(state_e)
                .wrapping_add(round_const)
                .wrapping_add(word);
            state_e = state_d;
            state_d = state_c;
            state_c = state_b.rotate_left(30);
            state_b = state_a;
            state_a = temp;
        }

        h0 = h0.wrapping_add(state_a);
        h1 = h1.wrapping_add(state_b);
        h2 = h2.wrapping_add(state_c);
        h3 = h3.wrapping_add(state_d);
        h4 = h4.wrapping_add(state_e);
    }

    let mut out = [0_u8; 20];
    out[0..4].copy_from_slice(&h0.to_be_bytes());
    out[4..8].copy_from_slice(&h1.to_be_bytes());
    out[8..12].copy_from_slice(&h2.to_be_bytes());
    out[12..16].copy_from_slice(&h3.to_be_bytes());
    out[16..20].copy_from_slice(&h4.to_be_bytes());
    out
}

/// Pure-safe RFC 4648 standard Base64 encoder with `=` padding.
fn base64_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 {
            u32::from(chunk[1])
        } else {
            0
        };
        let b2 = if chunk.len() > 2 {
            u32::from(chunk[2])
        } else {
            0
        };
        let triple = (b0 << 16) | (b1 << 8) | b2;

        out.push(char::from(
            BASE64_ALPHABET[((triple >> 18) & 0x3F) as usize],
        ));
        out.push(char::from(
            BASE64_ALPHABET[((triple >> 12) & 0x3F) as usize],
        ));
        if chunk.len() > 1 {
            out.push(char::from(BASE64_ALPHABET[((triple >> 6) & 0x3F) as usize]));
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(char::from(BASE64_ALPHABET[(triple & 0x3F) as usize]));
        } else {
            out.push('=');
        }
    }
    out
}

/// Strict RFC 4648 standard Base64 decoder (rejects non-canonical padding bits
/// and invalid characters).
fn base64_decode_strict(input: &str) -> Result<Vec<u8>> {
    let bytes = input.as_bytes();
    if !bytes.len().is_multiple_of(4) {
        return Err(ForgeError::new(
            ERR_HTTP_WEBSOCKET_HANDSHAKE,
            "Base64 input length must be a multiple of 4",
        ));
    }

    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    let total_chunks = bytes.len() / 4;

    for (chunk_idx, chunk) in bytes.as_chunks::<4>().0.iter().enumerate() {
        let is_last = chunk_idx + 1 == total_chunks;
        let v0 = decode_b64_char(chunk[0])?;
        let v1 = decode_b64_char(chunk[1])?;

        if chunk[2] == b'=' {
            if !is_last || chunk[3] != b'=' || (v1 & 0x0F) != 0 {
                return Err(ForgeError::new(
                    ERR_HTTP_WEBSOCKET_HANDSHAKE,
                    "invalid Base64 padding",
                ));
            }
            out.push((v0 << 2) | (v1 >> 4));
        } else if chunk[3] == b'=' {
            if !is_last {
                return Err(ForgeError::new(
                    ERR_HTTP_WEBSOCKET_HANDSHAKE,
                    "Base64 padding is only valid in the final quartet",
                ));
            }
            let v2 = decode_b64_char(chunk[2])?;
            if (v2 & 0x03) != 0 {
                return Err(ForgeError::new(
                    ERR_HTTP_WEBSOCKET_HANDSHAKE,
                    "non-zero trailing Base64 padding bits",
                ));
            }
            out.push((v0 << 2) | (v1 >> 4));
            out.push((v1 << 4) | (v2 >> 2));
        } else {
            let v2 = decode_b64_char(chunk[2])?;
            let v3 = decode_b64_char(chunk[3])?;
            out.push((v0 << 2) | (v1 >> 4));
            out.push((v1 << 4) | (v2 >> 2));
            out.push((v2 << 6) | v3);
        }
    }

    Ok(out)
}

fn decode_b64_char(byte: u8) -> Result<u8> {
    match byte {
        b'A'..=b'Z' => Ok(byte - b'A'),
        b'a'..=b'z' => Ok(byte - b'a' + 26),
        b'0'..=b'9' => Ok(byte - b'0' + 52),
        b'+' => Ok(62),
        b'/' => Ok(63),
        _ => Err(ForgeError::new(
            ERR_HTTP_WEBSOCKET_HANDSHAKE,
            format!("invalid Base64 byte 0x{byte:02x}"),
        )),
    }
}

#[cfg(test)]
mod tests {
    use tokio::net::TcpListener;

    use super::*;

    fn to_hex(bytes: &[u8]) -> String {
        let mut out = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            use core::fmt::Write as _;
            let _ = write!(out, "{b:02x}");
        }
        out
    }

    #[test]
    fn sha1_matches_rfc3174_and_rfc6455_section_1_3_official_vector() {
        assert_eq!(
            to_hex(&sha1(b"")),
            "da39a3ee5e6b4b0d3255bfef95601890afd80709"
        );
        assert_eq!(
            to_hex(&sha1(b"abc")),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        assert_eq!(
            to_hex(&sha1(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "84983e441c3bd26ebaae4aa1f95129e5e54670f1"
        );

        // RFC 6455 Section 1.3 official test vector:
        assert_eq!(
            compute_accept_key("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }

    #[test]
    fn validate_upgrade_request_accepts_valid_and_rejects_invalid_headers() -> Result<()> {
        let valid_req = HttpRequest::get("/ws")?
            .try_with_header("upgrade", "WebSocket")?
            .try_with_header("connection", "keep-alive, Upgrade")?
            .try_with_header("sec-websocket-version", "13")?
            .try_with_header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")?;

        let resp = validate_upgrade_request(&valid_req)?;
        assert_eq!(resp.status(), StatusCode::SWITCHING_PROTOCOLS);
        assert_eq!(resp.header("upgrade"), Some("websocket"));
        assert_eq!(resp.header("connection"), Some("Upgrade"));
        assert_eq!(
            resp.header("sec-websocket-accept"),
            Some("s3pPLMBiTxaQ9kYGzzhZRbK+xOo=")
        );

        // Wrong HTTP method (POST instead of GET)
        let bad_method = HttpRequest::builder(Method::POST, "/ws")?
            .try_with_header("upgrade", "websocket")?
            .try_with_header("connection", "Upgrade")?
            .try_with_header("sec-websocket-version", "13")?
            .try_with_header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")?;
        assert_eq!(
            validate_upgrade_request(&bad_method)
                .err()
                .map(|e| e.code()),
            Some(ERR_HTTP_WEBSOCKET_HANDSHAKE)
        );

        // Wrong version
        let bad_ver = HttpRequest::get("/ws")?
            .try_with_header("upgrade", "websocket")?
            .try_with_header("connection", "Upgrade")?
            .try_with_header("sec-websocket-version", "8")?
            .try_with_header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")?;
        assert_eq!(
            validate_upgrade_request(&bad_ver).err().map(|e| e.code()),
            Some(ERR_HTTP_WEBSOCKET_HANDSHAKE)
        );

        // Invalid Sec-WebSocket-Key (not 16 bytes)
        let bad_key = HttpRequest::get("/ws")?
            .try_with_header("upgrade", "websocket")?
            .try_with_header("connection", "Upgrade")?
            .try_with_header("sec-websocket-version", "13")?
            .try_with_header("sec-websocket-key", "c2hvcnQ=")?;
        assert_eq!(
            validate_upgrade_request(&bad_key).err().map(|e| e.code()),
            Some(ERR_HTTP_WEBSOCKET_HANDSHAKE)
        );
        Ok(())
    }

    #[test]
    fn encodes_and_decodes_7bit_16bit_and_64bit_frames_with_masking() -> Result<()> {
        let server_cfg = WsConfig::server();
        let client_cfg = WsConfig::client();
        let mask = [0x37, 0xFA, 0x21, 0x3D];

        // 7-bit text frame (<= 125)
        let text_frame = WsFrame::text("Hello FORGE WebSocket!");
        let wire_text = encode_frame(&text_frame, Some(mask))?;
        let (decoded_text, consumed) = decode_frame(&wire_text, &server_cfg)?
            .ok_or_else(|| ForgeError::foundation(690, "expected complete 7-bit frame"))?;
        assert_eq!(consumed, wire_text.len());
        assert_eq!(decoded_text, text_frame);
        assert_eq!(decoded_text.as_text()?, "Hello FORGE WebSocket!");

        // 16-bit binary frame (126..=65535)
        let medium_payload = vec![0xAB; 300];
        let medium_frame = WsFrame::binary(medium_payload);
        let wire_med = encode_frame(&medium_frame, None)?;
        assert_eq!(wire_med[1] & 0x7F, 126);
        let (decoded_med, consumed_med) = decode_frame(&wire_med, &client_cfg)?
            .ok_or_else(|| ForgeError::foundation(691, "expected complete 16-bit frame"))?;
        assert_eq!(consumed_med, wire_med.len());
        assert_eq!(decoded_med, medium_frame);

        // 64-bit binary frame (> 65535)
        let large_payload: Vec<u8> = (0..70_000_usize)
            .map(|i| u8::try_from(i & 0xFF).unwrap_or(0))
            .collect();
        let large_frame = WsFrame::binary(large_payload);
        let wire_large = encode_frame(&large_frame, Some(mask))?;
        assert_eq!(wire_large[1] & 0x7F, 127);
        let (decoded_large, consumed_large) = decode_frame(&wire_large, &server_cfg)?
            .ok_or_else(|| ForgeError::foundation(692, "expected complete 64-bit frame"))?;
        assert_eq!(consumed_large, wire_large.len());
        assert_eq!(decoded_large, large_frame);

        // Close frame round-trip with code + reason
        let close_frame = WsFrame::close(Some(1000), "normal shutdown")?;
        let wire_close = encode_frame(&close_frame, Some(mask))?;
        let (decoded_close, _) = decode_frame(&wire_close, &server_cfg)?
            .ok_or_else(|| ForgeError::foundation(693, "expected complete close frame"))?;
        assert_eq!(decoded_close.close_info()?, Some((1000, "normal shutdown")));
        Ok(())
    }

    #[test]
    fn enforces_strict_rfc6455_security_and_protocol_rejections() -> Result<()> {
        let server_cfg = WsConfig::server().with_max_payload_bytes(64);
        let mask = [0x11, 0x22, 0x33, 0x44];

        // Unmasked client frame rejected on server
        let unmasked = encode_frame(&WsFrame::text("unmasked"), None)?;
        assert_eq!(
            decode_frame(&unmasked, &server_cfg).err().map(|e| e.code()),
            Some(ERR_HTTP_WEBSOCKET_PROTOCOL)
        );

        // Reserved RSV1 bit set -> rejected
        let mut rsv_bad = encode_frame(&WsFrame::text("ok"), Some(mask))?;
        rsv_bad[0] |= 0x40;
        assert_eq!(
            decode_frame(&rsv_bad, &server_cfg).err().map(|e| e.code()),
            Some(ERR_HTTP_WEBSOCKET_PROTOCOL)
        );

        // Invalid UTF-8 in Text frame -> rejected
        let mut bad_utf8 = vec![0x81, 0x82, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFE];
        assert_eq!(
            decode_frame(&bad_utf8, &server_cfg).err().map(|e| e.code()),
            Some(ERR_HTTP_WEBSOCKET_PROTOCOL)
        );

        // Invalid UTF-8 in Close reason -> rejected
        bad_utf8[0] = 0x88; // Close
        bad_utf8[1] = 0x84; // masked, len=4
        bad_utf8[6] = 0x03; // 1000 hi
        bad_utf8[7] = 0xE8; // 1000 lo
        bad_utf8.extend_from_slice(&[0xFF, 0xFE]);
        assert_eq!(
            decode_frame(&bad_utf8, &server_cfg).err().map(|e| e.code()),
            Some(ERR_HTTP_WEBSOCKET_PROTOCOL)
        );

        // Payload exceeding max_payload_bytes -> ERR_HTTP_PAYLOAD_TOO_LARGE
        let oversized = encode_frame(&WsFrame::binary(vec![7_u8; 65]), Some(mask))?;
        assert_eq!(
            decode_frame(&oversized, &server_cfg)
                .err()
                .map(|e| e.code()),
            Some(ERR_HTTP_PAYLOAD_TOO_LARGE)
        );
        Ok(())
    }

    #[tokio::test]
    async fn loopback_websocket_handshake_and_bidirectional_frames() -> Result<()> {
        let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .map_err(|err| ForgeError::new(ERR_HTTP_CLIENT, err.to_string()))?;
        let addr = listener
            .local_addr()
            .map_err(|err| ForgeError::new(ERR_HTTP_CLIENT, err.to_string()))?;

        let server_task = tokio::spawn(async move {
            let (stream, _) = listener
                .accept()
                .await
                .map_err(|err| ForgeError::new(ERR_HTTP_CLIENT, err.to_string()))?;
            let (req, mut ws) = accept_websocket(stream, WsConfig::server()).await?;
            assert_eq!(req.path(), "/ws/chat");

            while let Some(frame) = ws.recv_frame().await? {
                match frame.opcode {
                    WsOpcode::Text => ws.send_text(format!("echo:{}", frame.as_text()?)).await?,
                    WsOpcode::Ping => ws.send_pong(frame.payload).await?,
                    WsOpcode::Close => {
                        ws.send_close(Some(1000), "bye").await?;
                        break;
                    }
                    _ => {}
                }
            }
            Ok::<(), ForgeError>(())
        });

        let mut client = connect_websocket(addr, "/ws/chat", WsConfig::client()).await?;
        client.send_text("hello").await?;
        let echoed = client
            .recv_frame()
            .await?
            .ok_or_else(|| ForgeError::foundation(694, "expected echoed text frame"))?;
        assert_eq!(echoed.as_text()?, "echo:hello");

        client.send_ping(b"hb".to_vec()).await?;
        let pong = client
            .recv_frame()
            .await?
            .ok_or_else(|| ForgeError::foundation(695, "expected pong frame"))?;
        assert_eq!(pong.opcode, WsOpcode::Pong);
        assert_eq!(pong.payload, b"hb");

        client.send_close(Some(1000), "done").await?;
        let server_close = client
            .recv_frame()
            .await?
            .ok_or_else(|| ForgeError::foundation(696, "expected server close frame"))?;
        assert_eq!(server_close.close_info()?, Some((1000, "bye")));

        server_task
            .await
            .map_err(|err| ForgeError::foundation(697, err.to_string()))??;
        Ok(())
    }
}
