//! Pure-safe RFC 6455 loopback `System.Net.WebSockets.ClientWebSocket` protocol engine
//! and managed BCL helpers (`#![forbid(unsafe_code)]`, zero external crates).

use core::hash::{BuildHasher, Hasher};
use core::sync::atomic::{AtomicU64, Ordering};
use std::collections::hash_map::RandomState;
use std::io::{Read as _, Write as _};
use std::net::{IpAddr, Shutdown, TcpStream};
use std::time::{SystemTime, UNIX_EPOCH};

use forge_eh::BuiltInExceptionKind;
use forge_foundation::{ForgeError, Result};
use forge_gc::{HeapObject, ManagedValue, TypeId};
use forge_metadata::MethodSig;

use crate::{CoreLibContext, CoreLibOutcome, CoreValue, collect_roots};

/// RFC 6455 §1.3 globally unique WebSocket handshake GUID.
pub const RFC6455_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// `WebSocketState` enum constants matching `.NET 10`.
pub const WS_STATE_NONE: i32 = 0;
/// `WebSocketState.Connecting`.
pub const WS_STATE_CONNECTING: i32 = 1;
/// `WebSocketState.Open`.
pub const WS_STATE_OPEN: i32 = 2;
/// `WebSocketState.CloseSent`.
pub const WS_STATE_CLOSE_SENT: i32 = 3;
/// `WebSocketState.CloseReceived`.
pub const WS_STATE_CLOSE_RECEIVED: i32 = 4;
/// `WebSocketState.Closed`.
pub const WS_STATE_CLOSED: i32 = 5;
/// `WebSocketState.Aborted`.
pub const WS_STATE_ABORTED: i32 = 6;

/// `WebSocketMessageType.Text`.
pub const WS_MSG_TEXT: i32 = 0;
/// `WebSocketMessageType.Binary`.
pub const WS_MSG_BINARY: i32 = 1;
/// `WebSocketMessageType.Close`.
pub const WS_MSG_CLOSE: i32 = 2;

const OPCODE_CONTINUATION: u8 = 0x0;
const OPCODE_TEXT: u8 = 0x1;
const OPCODE_BINARY: u8 = 0x2;
const OPCODE_CLOSE: u8 = 0x8;
const OPCODE_PING: u8 = 0x9;
const OPCODE_PONG: u8 = 0xA;

static MASK_COUNTER: AtomicU64 = AtomicU64::new(1);

// ============================================================================
// Pure-Safe FIPS 180-4 SHA-1 & RFC 4648 Base64 (RFC 6455 §1.3)
// ============================================================================

/// Computes a pure-safe FIPS 180-4 SHA-1 digest over `data` (used strictly for the
/// RFC 6455 `Sec-WebSocket-Accept` handshake computation).
pub fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [
        0x6745_2301,
        0xEFCD_AB89,
        0x98BA_DCFE,
        0x1032_5476,
        0xC3D2_E1F0,
    ];

    let full_blocks = data.len() / 64;
    for b in 0..full_blocks {
        sha1_compress(&mut h, &data[b * 64..(b + 1) * 64]);
    }

    let rem = &data[full_blocks * 64..];
    let mut tail = [0u8; 128];
    tail[..rem.len()].copy_from_slice(rem);
    tail[rem.len()] = 0x80;
    let total_len = if rem.len() < 56 { 64 } else { 128 };
    let bit_len = (data.len() as u64).wrapping_mul(8);
    tail[total_len - 8..total_len].copy_from_slice(&bit_len.to_be_bytes());

    sha1_compress(&mut h, &tail[..64]);
    if total_len == 128 {
        sha1_compress(&mut h, &tail[64..128]);
    }

    let mut out = [0u8; 20];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

#[allow(clippy::many_single_char_names)]
fn sha1_compress(state: &mut [u32; 5], block: &[u8]) {
    let mut words = [0u32; 80];
    for i in 0..16 {
        words[i] = u32::from_be_bytes([
            block[i * 4],
            block[i * 4 + 1],
            block[i * 4 + 2],
            block[i * 4 + 3],
        ]);
    }
    for i in 16..80 {
        words[i] = (words[i - 3] ^ words[i - 8] ^ words[i - 14] ^ words[i - 16]).rotate_left(1);
    }

    let [mut a, mut b, mut c, mut d, mut e] = *state;
    for (i, &wi) in words.iter().enumerate() {
        let (f, k) = match i {
            0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
            20..=39 => (b ^ c ^ d, 0x6ED9_EBA1u32),
            40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC_u32),
            _ => (b ^ c ^ d, 0xCA62_C1D6u32),
        };
        let temp = a
            .rotate_left(5)
            .wrapping_add(f)
            .wrapping_add(e)
            .wrapping_add(k)
            .wrapping_add(wi);
        e = d;
        d = c;
        c = b.rotate_left(30);
        b = a;
        a = temp;
    }

    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
}

/// Pure-safe RFC 4648 standard Base64 encoder with `=` padding.
pub fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = chunk.get(1).copied().map_or(0u32, u32::from);
        let b2 = chunk.get(2).copied().map_or(0u32, u32::from);
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

/// Computes the RFC 6455 §1.3 `Sec-WebSocket-Accept` header value for `client_key`.
pub fn compute_sec_websocket_accept(client_key: &str) -> String {
    let mut combined = String::with_capacity(client_key.len() + RFC6455_GUID.len());
    combined.push_str(client_key.trim());
    combined.push_str(RFC6455_GUID);
    let digest = sha1(combined.as_bytes());
    base64_encode(&digest)
}

fn next_mask_bytes<const N: usize>() -> [u8; N] {
    let mut out = [0u8; N];
    let mut pos = 0usize;
    while pos < N {
        let seq = MASK_COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0u64, |d| {
                d.as_secs().rotate_left(17) ^ u64::from(d.subsec_nanos())
            });
        let mut hasher = RandomState::new().build_hasher();
        hasher.write_u64(seq);
        hasher.write_u64(nanos);
        let bytes = hasher.finish().to_le_bytes();
        let take = (N - pos).min(bytes.len());
        out[pos..pos + take].copy_from_slice(&bytes[..take]);
        pos += take;
    }
    out
}

/// Validates that `scheme` is `"ws"` and `host` is a safe loopback host (`127.0.0.1`,
/// `localhost`, `::1`, or any loopback IP literal).
pub fn is_safe_loopback_host(host: &str) -> bool {
    let trimmed = host.trim().trim_start_matches('[').trim_end_matches(']');
    if trimmed.eq_ignore_ascii_case("localhost") {
        return true;
    }
    trimmed.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

// ============================================================================
// RFC 6455 Client Frame Encoding & Pure-Safe Loopback Connection
// ============================================================================

/// Encodes a masked RFC 6455 client frame (RFC 6455 §5.2–5.3).
pub fn encode_client_frame(opcode: u8, fin: bool, payload: &[u8]) -> Vec<u8> {
    let mask_key = next_mask_bytes::<4>();
    encode_client_frame_with_mask(opcode, fin, payload, mask_key)
}

/// Encodes a masked RFC 6455 client frame with a caller-supplied 4-byte `mask_key`
/// (deterministic for unit tests).
pub fn encode_client_frame_with_mask(
    opcode: u8,
    fin: bool,
    payload: &[u8],
    mask_key: [u8; 4],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 14);
    let b0 = (if fin { 0x80 } else { 0x00 }) | (opcode & 0x0F);
    out.push(b0);
    let len = payload.len();
    if let Ok(len_u8) = u8::try_from(len)
        && len_u8 <= 125
    {
        out.push(0x80 | len_u8);
    } else if let Ok(len_u16) = u16::try_from(len) {
        out.push(0x80 | 0x7E);
        out.extend_from_slice(&len_u16.to_be_bytes());
    } else {
        out.push(0x80 | 0x7F);
        out.extend_from_slice(&(len as u64).to_be_bytes());
    }
    out.extend_from_slice(&mask_key);
    for (i, &byte) in payload.iter().enumerate() {
        out.push(byte ^ mask_key[i & 3]);
    }
    out
}

/// Result of receiving a single message slice over [`WsClientConnection`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WsReceiveOutcome {
    /// Bytes written to the caller's slice (empty for Close).
    pub payload: Vec<u8>,
    /// Whether this chunk ends the current WebSocket message.
    pub end_of_message: bool,
    /// `WebSocketMessageType` (`0=Text`, `1=Binary`, `2=Close`).
    pub message_type: i32,
    /// Close status code when `message_type == WS_MSG_CLOSE`.
    pub close_status: Option<i32>,
    /// Close status description when `message_type == WS_MSG_CLOSE`.
    pub close_status_description: Option<String>,
}

/// Pure-safe loopback RFC 6455 client connection wrapping a `std::net::TcpStream` with
/// buffered HTTP-response leftover bytes and partial-frame delivery state.
#[derive(Debug)]
pub struct WsClientConnection {
    stream: TcpStream,
    /// Leftover raw TCP bytes read past the HTTP upgrade header.
    raw_unread: Vec<u8>,
    raw_offset: usize,
    /// Undelivered payload bytes when a received frame exceeded the caller's buffer size.
    pending_payload: Vec<u8>,
    pending_offset: usize,
    pending_msg_type: i32,
    pending_end_of_message: bool,
    /// Tracks message type across fragmented RFC 6455 continuation frames.
    fragment_msg_type: i32,
    /// Tracks whether the previous client data frame had `end_of_message == false`.
    sending_continuation: bool,
}

impl WsClientConnection {
    /// Connects to a safe loopback `ws://` endpoint and completes the RFC 6455 HTTP/1.1
    /// `101 Switching Protocols` + `Sec-WebSocket-Accept` handshake.
    ///
    /// # Errors
    ///
    /// Returns a descriptive error string on TCP failure or RFC 6455 handshake violation.
    pub fn connect_loopback(
        host: &str,
        port: u16,
        path_and_query: &str,
    ) -> core::result::Result<Self, String> {
        if !is_safe_loopback_host(host) {
            return Err(format!(
                "ClientWebSocket is restricted to safe loopback hosts; rejected `{host}`"
            ));
        }
        let connect_host = host.trim().trim_start_matches('[').trim_end_matches(']');
        let mut stream = TcpStream::connect((connect_host, port))
            .map_err(|e| format!("WebSocket TCP connect failed: {e}"))?;
        let _ = stream.set_nodelay(true);

        let nonce = next_mask_bytes::<16>();
        let sec_key = base64_encode(&nonce);
        let expected_accept = compute_sec_websocket_accept(&sec_key);

        let target = if path_and_query.is_empty() {
            "/"
        } else {
            path_and_query
        };
        let host_header = if port == 80 {
            host.to_owned()
        } else {
            format!("{host}:{port}")
        };
        let req = format!(
            "GET {target} HTTP/1.1\r\n\
             Host: {host_header}\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Key: {sec_key}\r\n\
             Sec-WebSocket-Version: 13\r\n\r\n"
        );
        stream
            .write_all(req.as_bytes())
            .map_err(|e| format!("WebSocket handshake write failed: {e}"))?;
        stream
            .flush()
            .map_err(|e| format!("WebSocket handshake flush failed: {e}"))?;

        // Read HTTP/1.1 response headers up to `\r\n\r\n`.
        let mut resp_buf = Vec::with_capacity(512);
        let mut tmp = [0u8; 512];
        let header_end = loop {
            let n = match stream.read(&mut tmp) {
                Ok(0) => return Err(String::from("WebSocket server closed during handshake")),
                Ok(n) => n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(format!("WebSocket handshake read failed: {e}")),
            };
            resp_buf.extend_from_slice(&tmp[..n]);
            if let Some(pos) = find_crlf_crlf(&resp_buf) {
                break pos;
            }
            if resp_buf.len() > 16_384 {
                return Err(String::from(
                    "WebSocket handshake response headers too large",
                ));
            }
        };

        let header_bytes = &resp_buf[..header_end];
        let header_str = String::from_utf8_lossy(header_bytes);
        let mut lines = header_str.split("\r\n");
        let status_line = lines.next().unwrap_or("");
        if !status_line.starts_with("HTTP/1.1 101") && !status_line.starts_with("HTTP/1.0 101") {
            return Err(format!(
                "WebSocket server did not return 101 Switching Protocols: `{status_line}`"
            ));
        }

        let mut accept_header: Option<String> = None;
        for line in lines {
            if let Some((k, v)) = line.split_once(':')
                && k.trim().eq_ignore_ascii_case("sec-websocket-accept")
            {
                accept_header = Some(v.trim().to_owned());
            }
        }
        if accept_header.as_deref() != Some(expected_accept.as_str()) {
            return Err(format!(
                "Invalid Sec-WebSocket-Accept header: expected `{expected_accept}`, got `{accept_header:?}`"
            ));
        }

        let leftover = resp_buf[header_end + 4..].to_vec();
        Ok(Self {
            stream,
            raw_unread: leftover,
            raw_offset: 0,
            pending_payload: Vec::new(),
            pending_offset: 0,
            pending_msg_type: WS_MSG_TEXT,
            pending_end_of_message: true,
            fragment_msg_type: WS_MSG_TEXT,
            sending_continuation: false,
        })
    }

    /// Sends a masked RFC 6455 client data frame (`Text` or `Binary`).
    ///
    /// # Errors
    ///
    /// Returns a descriptive error string on write failure.
    pub fn send_data(
        &mut self,
        payload: &[u8],
        message_type: i32,
        end_of_message: bool,
    ) -> core::result::Result<(), String> {
        let opcode = if self.sending_continuation {
            OPCODE_CONTINUATION
        } else if message_type == WS_MSG_BINARY {
            OPCODE_BINARY
        } else {
            OPCODE_TEXT
        };
        self.sending_continuation = !end_of_message;
        let frame = encode_client_frame(opcode, end_of_message, payload);
        self.stream
            .write_all(&frame)
            .map_err(|e| format!("WebSocket send failed: {e}"))?;
        self.stream
            .flush()
            .map_err(|e| format!("WebSocket flush failed: {e}"))
    }

    /// Sends a masked RFC 6455 Close control frame with `close_status` and optional
    /// UTF-8 `description`.
    ///
    /// # Errors
    ///
    /// Returns a descriptive error string on write failure.
    pub fn send_close(
        &mut self,
        close_status: i32,
        description: Option<&str>,
    ) -> core::result::Result<(), String> {
        let mut payload = Vec::new();
        if close_status != 1005 {
            // 1005 (Empty) sends an empty close frame per RFC 6455 §7.4.1.
            let code = u16::try_from(close_status).unwrap_or(1000);
            payload.extend_from_slice(&code.to_be_bytes());
            if let Some(desc) = description {
                let bytes = desc.as_bytes();
                let take = bytes.len().min(123);
                payload.extend_from_slice(&bytes[..take]);
            }
        }
        let frame = encode_client_frame(OPCODE_CLOSE, true, &payload);
        self.stream
            .write_all(&frame)
            .map_err(|e| format!("WebSocket close send failed: {e}"))?;
        self.stream
            .flush()
            .map_err(|e| format!("WebSocket close flush failed: {e}"))
    }

    /// Receives up to `max_bytes` into a returned [`WsReceiveOutcome`], automatically
    /// answering RFC 6455 Ping frames with masked Pong frames and skipping unsolicited Pong
    /// frames.
    ///
    /// # Errors
    ///
    /// Returns a descriptive error string on I/O failure or malformed frame.
    #[allow(clippy::too_many_lines)]
    pub fn receive(&mut self, max_bytes: usize) -> core::result::Result<WsReceiveOutcome, String> {
        if self.pending_offset < self.pending_payload.len() {
            let remaining = self.pending_payload.len() - self.pending_offset;
            let take = remaining.min(max_bytes);
            let slice =
                self.pending_payload[self.pending_offset..self.pending_offset + take].to_vec();
            self.pending_offset += take;
            let finished_buf = self.pending_offset >= self.pending_payload.len();
            if finished_buf {
                self.pending_payload.clear();
                self.pending_offset = 0;
            }
            return Ok(WsReceiveOutcome {
                payload: slice,
                end_of_message: finished_buf && self.pending_end_of_message,
                message_type: self.pending_msg_type,
                close_status: None,
                close_status_description: None,
            });
        }

        loop {
            let mut hdr = [0u8; 2];
            self.read_exact_raw(&mut hdr)?;
            let fin = (hdr[0] & 0x80) != 0;
            let opcode = hdr[0] & 0x0F;
            let masked = (hdr[1] & 0x80) != 0;
            let len7 = hdr[1] & 0x7F;

            let payload_len: usize = match len7 {
                0..=125 => usize::from(len7),
                126 => {
                    let mut ext = [0u8; 2];
                    self.read_exact_raw(&mut ext)?;
                    usize::from(u16::from_be_bytes(ext))
                }
                127 => {
                    let mut ext = [0u8; 8];
                    self.read_exact_raw(&mut ext)?;
                    let v = u64::from_be_bytes(ext);
                    usize::try_from(v).map_err(|_| String::from("WebSocket frame too large"))?
                }
                _ => unreachable!(),
            };
            if payload_len > 16 * 1024 * 1024 {
                return Err(String::from("WebSocket frame exceeds 16 MiB safety limit"));
            }

            let mask_key = if masked {
                let mut mk = [0u8; 4];
                self.read_exact_raw(&mut mk)?;
                Some(mk)
            } else {
                None
            };

            let mut payload = vec![0u8; payload_len];
            if payload_len > 0 {
                self.read_exact_raw(&mut payload)?;
            }
            if let Some(mk) = mask_key {
                for (i, b) in payload.iter_mut().enumerate() {
                    *b ^= mk[i & 3];
                }
            }

            match opcode {
                OPCODE_PING => {
                    let pong = encode_client_frame(OPCODE_PONG, true, &payload);
                    self.stream
                        .write_all(&pong)
                        .map_err(|e| format!("WebSocket pong write failed: {e}"))?;
                    let _ = self.stream.flush();
                }
                OPCODE_PONG => {}
                OPCODE_CLOSE => {
                    let (status, desc) = if payload.len() >= 2 {
                        let code = i32::from(u16::from_be_bytes([payload[0], payload[1]]));
                        let text = if payload.len() > 2 {
                            String::from_utf8_lossy(&payload[2..]).into_owned()
                        } else {
                            String::new()
                        };
                        (Some(code), Some(text))
                    } else {
                        (Some(1005), Some(String::new()))
                    };
                    return Ok(WsReceiveOutcome {
                        payload: Vec::new(),
                        end_of_message: true,
                        message_type: WS_MSG_CLOSE,
                        close_status: status,
                        close_status_description: desc,
                    });
                }
                OPCODE_TEXT | OPCODE_BINARY | OPCODE_CONTINUATION => {
                    let msg_type = match opcode {
                        OPCODE_TEXT => {
                            self.fragment_msg_type = WS_MSG_TEXT;
                            WS_MSG_TEXT
                        }
                        OPCODE_BINARY => {
                            self.fragment_msg_type = WS_MSG_BINARY;
                            WS_MSG_BINARY
                        }
                        _ => self.fragment_msg_type,
                    };
                    if payload.len() <= max_bytes {
                        return Ok(WsReceiveOutcome {
                            payload,
                            end_of_message: fin,
                            message_type: msg_type,
                            close_status: None,
                            close_status_description: None,
                        });
                    }
                    let head = payload[..max_bytes].to_vec();
                    self.pending_payload = payload;
                    self.pending_offset = max_bytes;
                    self.pending_msg_type = msg_type;
                    self.pending_end_of_message = fin;
                    return Ok(WsReceiveOutcome {
                        payload: head,
                        end_of_message: false,
                        message_type: msg_type,
                        close_status: None,
                        close_status_description: None,
                    });
                }
                other => {
                    return Err(format!("Unsupported RFC 6455 opcode: 0x{other:X}"));
                }
            }
        }
    }

    /// Shuts down the underlying TCP socket cleanly.
    pub fn shutdown(&self) {
        let _ = self.stream.shutdown(Shutdown::Both);
    }

    fn read_exact_raw(&mut self, buf: &mut [u8]) -> core::result::Result<(), String> {
        let mut filled = 0usize;
        if self.raw_offset < self.raw_unread.len() {
            let avail = self.raw_unread.len() - self.raw_offset;
            let take = avail.min(buf.len());
            buf[..take].copy_from_slice(&self.raw_unread[self.raw_offset..self.raw_offset + take]);
            self.raw_offset += take;
            filled += take;
            if self.raw_offset >= self.raw_unread.len() {
                self.raw_unread.clear();
                self.raw_offset = 0;
            }
        }
        while filled < buf.len() {
            match self.stream.read(&mut buf[filled..]) {
                Ok(0) => {
                    return Err(String::from(
                        "WebSocket peer closed connection unexpectedly",
                    ));
                }
                Ok(n) => filled += n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => return Err(format!("WebSocket read failed: {e}")),
            }
        }
        Ok(())
    }
}

fn find_crlf_crlf(data: &[u8]) -> Option<usize> {
    data.windows(4).position(|w| w == b"\r\n\r\n")
}

// ============================================================================
// Managed BCL Property & Constructor Dispatch (Non-Blocking)
// ============================================================================

/// Dispatches `newobj` for `System.Net.WebSockets.ClientWebSocket`.
pub(crate) fn dispatch_client_web_socket_newobj(
    ctx: &mut CoreLibContext<'_>,
    sig: &MethodSig,
) -> Result<CoreLibOutcome> {
    if !sig.params.is_empty() {
        return Ok(CoreLibOutcome::NotHandled);
    }
    ctx.maybe_gc(&[])?;
    let ws = ctx.heap.alloc_client_web_socket()?;
    Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(ws))))
}

/// Dispatches synchronous property getters on `System.Net.WebSockets.ClientWebSocket` /
/// `System.Net.WebSockets.WebSocket`.
pub(crate) fn dispatch_client_web_socket_instance(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    receiver: CoreValue,
) -> Result<CoreLibOutcome> {
    let CoreValue::ObjectRef(ws_ref) = receiver else {
        if receiver == CoreValue::Null {
            return Ok(CoreLibOutcome::throw(
                BuiltInExceptionKind::NullReferenceException,
            ));
        }
        return Err(ForgeError::runtime(
            509,
            format!("ClientWebSocket::{method_name} requires object receiver, found {receiver}"),
        ));
    };
    let roots = collect_roots(Some(receiver), &[]);
    match (method_name, sig.params.len()) {
        ("get_State", 0) => {
            let state = match ctx.heap.get(ws_ref)? {
                HeapObject::ClientWebSocket { state, .. } => *state,
                _ => return Err(ForgeError::runtime(506, "expected ClientWebSocket")),
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(state))))
        }
        ("get_CloseStatus", 0) => {
            let status = match ctx.heap.get(ws_ref)? {
                HeapObject::ClientWebSocket { close_status, .. } => *close_status,
                _ => return Err(ForgeError::runtime(506, "expected ClientWebSocket")),
            };
            ctx.maybe_gc(&roots)?;
            let n_ref = match status {
                Some(code) => {
                    ctx.heap
                        .alloc_nullable(TypeId::NULLABLE_OF_T, true, ManagedValue::I32(code))?
                }
                None => {
                    ctx.heap
                        .alloc_nullable(TypeId::NULLABLE_OF_T, false, ManagedValue::I32(0))?
                }
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(n_ref))))
        }
        ("get_CloseStatusDescription", 0) => {
            let desc = match ctx.heap.get(ws_ref)? {
                HeapObject::ClientWebSocket {
                    close_status_description,
                    ..
                } => close_status_description.clone(),
                _ => return Err(ForgeError::runtime(506, "expected ClientWebSocket")),
            };
            if let Some(s) = desc {
                ctx.maybe_gc(&roots)?;
                let sr = ctx.heap.alloc_string(s)?;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(sr))))
            } else {
                Ok(CoreLibOutcome::Returned(Some(CoreValue::Null)))
            }
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

/// Dispatches synchronous property getters on `System.Net.WebSockets.WebSocketReceiveResult`.
pub(crate) fn dispatch_web_socket_receive_result_instance(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    receiver: CoreValue,
) -> Result<CoreLibOutcome> {
    let CoreValue::ObjectRef(res_ref) = receiver else {
        if receiver == CoreValue::Null {
            return Ok(CoreLibOutcome::throw(
                BuiltInExceptionKind::NullReferenceException,
            ));
        }
        return Err(ForgeError::runtime(
            509,
            format!(
                "WebSocketReceiveResult::{method_name} requires object receiver, found {receiver}"
            ),
        ));
    };
    let roots = collect_roots(Some(receiver), &[]);
    let (count, end_of_message, message_type, close_status, close_desc) =
        match ctx.heap.get(res_ref)? {
            HeapObject::WebSocketReceiveResult {
                count,
                end_of_message,
                message_type,
                close_status,
                close_status_description,
            } => (
                *count,
                *end_of_message,
                *message_type,
                *close_status,
                close_status_description.clone(),
            ),
            _ => return Err(ForgeError::runtime(506, "expected WebSocketReceiveResult")),
        };
    match (method_name, sig.params.len()) {
        ("get_Count", 0) => Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(count)))),
        ("get_EndOfMessage", 0) => Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
            end_of_message,
        ))))),
        ("get_MessageType", 0) => Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(message_type)))),
        ("get_CloseStatus", 0) => {
            ctx.maybe_gc(&roots)?;
            let n_ref = match close_status {
                Some(code) => {
                    ctx.heap
                        .alloc_nullable(TypeId::NULLABLE_OF_T, true, ManagedValue::I32(code))?
                }
                None => {
                    ctx.heap
                        .alloc_nullable(TypeId::NULLABLE_OF_T, false, ManagedValue::I32(0))?
                }
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(n_ref))))
        }
        ("get_CloseStatusDescription", 0) => {
            if let Some(s) = close_desc {
                ctx.maybe_gc(&roots)?;
                let sr = ctx.heap.alloc_string(s)?;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(sr))))
            } else {
                Ok(CoreLibOutcome::Returned(Some(CoreValue::Null)))
            }
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}
