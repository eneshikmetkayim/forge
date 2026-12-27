//! RFC 9112 HTTP/1.1 `Transfer-Encoding: chunked` pure-safe encoder and bounded decoder.

use core::fmt::Write as _;

use forge_foundation::{ForgeError, Result};

use crate::{ERR_HTTP_CHUNKED_INVALID, ERR_HTTP_PAYLOAD_TOO_LARGE};

const MAX_TRAILER_LINES: usize = 64;
const MAX_TRAILER_BYTES: usize = 16 * 1024;
const MAX_HEX_SIZE_DIGITS: usize = 16;

/// Encodes `body` into RFC 9112 HTTP/1.1 `chunked` transfer-encoding wire bytes
/// using chunks of up to `chunk_size` bytes.
///
/// If `body` is non-empty and `chunk_size == 0`, the full `body` is emitted as a
/// single chunk followed by the terminal `0\r\n\r\n` marker.
pub fn encode_chunked(body: &[u8], chunk_size: usize) -> Vec<u8> {
    if body.is_empty() {
        return b"0\r\n\r\n".to_vec();
    }

    let step = if chunk_size == 0 {
        body.len()
    } else {
        chunk_size
    };
    let mut out = Vec::with_capacity(body.len() + 16);
    let mut header_buf = String::with_capacity(20);

    for chunk in body.chunks(step) {
        header_buf.clear();
        let _ = write!(header_buf, "{:x}\r\n", chunk.len());
        out.extend_from_slice(header_buf.as_bytes());
        out.extend_from_slice(chunk);
        out.extend_from_slice(b"\r\n");
    }

    out.extend_from_slice(b"0\r\n\r\n");
    out
}

/// Decodes an RFC 9112 HTTP/1.1 `chunked` payload while strictly enforcing
/// `max_body_bytes` and `max_chunks` denial-of-service limits.
///
/// Supports optional chunk extensions (`;ext=val`) and trailer headers terminated
/// by `\r\n`.
///
/// # Errors
///
/// Returns [`ERR_HTTP_PAYLOAD_TOO_LARGE`] if the decoded payload exceeds
/// `max_body_bytes`, or [`ERR_HTTP_CHUNKED_INVALID`] if `max_chunks` is exceeded
/// or the wire format is malformed (invalid hex size, missing `CRLF`, truncated
/// chunk data, invalid trailer header, or trailing bytes).
pub fn decode_chunked(raw: &[u8], max_body_bytes: usize, max_chunks: usize) -> Result<Vec<u8>> {
    let mut pos = 0_usize;
    let mut chunk_count = 0_usize;
    let mut decoded = Vec::new();

    loop {
        let line_end = find_crlf(raw, pos).ok_or_else(|| {
            ForgeError::new(
                ERR_HTTP_CHUNKED_INVALID,
                "missing CRLF delimiter after chunk-size line",
            )
        })?;

        let size_line = &raw[pos..line_end];
        let chunk_size = parse_chunk_size_line(size_line)?;
        pos = line_end + 2;

        if chunk_size == 0 {
            pos = consume_trailers(raw, pos)?;
            if pos != raw.len() {
                return Err(ForgeError::new(
                    ERR_HTTP_CHUNKED_INVALID,
                    "unexpected trailing bytes after terminal chunked CRLF",
                ));
            }
            return Ok(decoded);
        }

        chunk_count = chunk_count.saturating_add(1);
        if chunk_count > max_chunks {
            return Err(ForgeError::new(
                ERR_HTTP_CHUNKED_INVALID,
                format!("chunked body exceeded max_chunks limit ({max_chunks})"),
            ));
        }

        let new_len = decoded.len().checked_add(chunk_size).ok_or_else(|| {
            ForgeError::new(
                ERR_HTTP_PAYLOAD_TOO_LARGE,
                "chunked body size overflowed addressable memory",
            )
        })?;
        if new_len > max_body_bytes {
            return Err(ForgeError::new(
                ERR_HTTP_PAYLOAD_TOO_LARGE,
                format!("chunked body exceeded max_body_bytes limit ({max_body_bytes})"),
            ));
        }

        let remaining = raw.len().saturating_sub(pos);
        if remaining < chunk_size.saturating_add(2) {
            return Err(ForgeError::new(
                ERR_HTTP_CHUNKED_INVALID,
                "truncated chunk data or missing trailing CRLF",
            ));
        }

        decoded.extend_from_slice(&raw[pos..pos + chunk_size]);
        pos += chunk_size;

        if &raw[pos..pos + 2] != b"\r\n" {
            return Err(ForgeError::new(
                ERR_HTTP_CHUNKED_INVALID,
                "missing CRLF delimiter after chunk payload",
            ));
        }
        pos += 2;
    }
}

fn find_crlf(buf: &[u8], start: usize) -> Option<usize> {
    if start + 1 >= buf.len() {
        return None;
    }
    buf[start..]
        .windows(2)
        .position(|w| w == b"\r\n")
        .map(|offset| start + offset)
}

fn parse_chunk_size_line(line: &[u8]) -> Result<usize> {
    if line.is_empty() {
        return Err(ForgeError::new(
            ERR_HTTP_CHUNKED_INVALID,
            "empty chunk-size line",
        ));
    }
    if line.contains(&b'\r') || line.contains(&b'\n') || line.contains(&0) {
        return Err(ForgeError::new(
            ERR_HTTP_CHUNKED_INVALID,
            "bare CR, LF, or NUL byte in chunk-size line",
        ));
    }

    let (raw_size, ext_opt) = match line.iter().position(|&b| b == b';') {
        Some(semi_idx) => (&line[..semi_idx], Some(&line[semi_idx + 1..])),
        None => (line, None),
    };

    if let Some(ext) = ext_opt {
        validate_chunk_extension(ext)?;
    }

    // RFC 9112 §7.1.1 permits BWS (SP / HTAB) only immediately before `;` chunk-ext.
    let hex_bytes = if ext_opt.is_some() {
        trim_trailing_ows(raw_size)
    } else {
        raw_size
    };

    if hex_bytes.is_empty() || hex_bytes.len() > MAX_HEX_SIZE_DIGITS {
        return Err(ForgeError::new(
            ERR_HTTP_CHUNKED_INVALID,
            "malformed or empty hexadecimal chunk size",
        ));
    }
    if !hex_bytes.iter().all(u8::is_ascii_hexdigit) {
        return Err(ForgeError::new(
            ERR_HTTP_CHUNKED_INVALID,
            "non-hexadecimal character in chunk size",
        ));
    }

    let hex_str = core::str::from_utf8(hex_bytes).map_err(|err| {
        ForgeError::new(ERR_HTTP_CHUNKED_INVALID, "invalid UTF-8 in chunk size").with_source(err)
    })?;
    usize::from_str_radix(hex_str, 16).map_err(|err| {
        ForgeError::new(
            ERR_HTTP_CHUNKED_INVALID,
            format!("chunk size '{hex_str}' overflowed usize"),
        )
        .with_source(err)
    })
}

fn validate_chunk_extension(ext: &[u8]) -> Result<()> {
    for &b in ext {
        if (b < 0x20 && b != b'\t') || b == 0x7F {
            return Err(ForgeError::new(
                ERR_HTTP_CHUNKED_INVALID,
                format!("disallowed control character 0x{b:02x} in chunk extension"),
            ));
        }
    }
    Ok(())
}

fn consume_trailers(raw: &[u8], mut pos: usize) -> Result<usize> {
    let mut trailer_lines = 0_usize;
    let mut trailer_bytes = 0_usize;

    loop {
        let line_end = find_crlf(raw, pos).ok_or_else(|| {
            ForgeError::new(
                ERR_HTTP_CHUNKED_INVALID,
                "unterminated chunked trailer section (missing final CRLF)",
            )
        })?;
        let line = &raw[pos..line_end];
        pos = line_end + 2;

        if line.is_empty() {
            return Ok(pos);
        }

        trailer_lines += 1;
        trailer_bytes = trailer_bytes.saturating_add(line.len());
        if trailer_lines > MAX_TRAILER_LINES || trailer_bytes > MAX_TRAILER_BYTES {
            return Err(ForgeError::new(
                ERR_HTTP_CHUNKED_INVALID,
                "chunked trailer section exceeded safety limits",
            ));
        }

        validate_trailer_header_line(line)?;
    }
}

fn validate_trailer_header_line(line: &[u8]) -> Result<()> {
    let Some(colon_idx) = line.iter().position(|&b| b == b':') else {
        return Err(ForgeError::new(
            ERR_HTTP_CHUNKED_INVALID,
            "malformed trailer header line: missing ':'",
        ));
    };
    let name = &line[..colon_idx];
    let value = &line[colon_idx + 1..];
    if name.is_empty() || !name.iter().all(|&b| is_header_name_char(b)) {
        return Err(ForgeError::new(
            ERR_HTTP_CHUNKED_INVALID,
            "invalid trailer header field name",
        ));
    }
    for &b in value {
        if (b < 0x20 && b != b'\t') || b == 0x7F {
            return Err(ForgeError::new(
                ERR_HTTP_CHUNKED_INVALID,
                "invalid control character in trailer header value",
            ));
        }
    }
    Ok(())
}

fn trim_trailing_ows(mut bytes: &[u8]) -> &[u8] {
    while let Some(&last) = bytes.last() {
        if last == b' ' || last == b'\t' {
            bytes = &bytes[..bytes.len() - 1];
        } else {
            break;
        }
    }
    bytes
}

const fn is_header_name_char(b: u8) -> bool {
    matches!(
        b,
        b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.'
            | b'0'..=b'9'
            | b'A'..=b'Z'
            | b'^' | b'_' | b'`'
            | b'a'..=b'z'
            | b'|' | b'~'
    )
}
