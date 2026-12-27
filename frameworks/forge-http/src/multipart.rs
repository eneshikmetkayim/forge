//! Pure-safe RFC 7578 `multipart/form-data` parser with bounded resource
//! limits (`max_parts`, `max_total_bytes`, `max_field_name_bytes`) for
//! `forge-http`.
//!
//! Supports both CRLF and LF line endings, quoted and unquoted boundary and
//! `Content-Disposition` parameters, binary file uploads preserved verbatim,
//! empty parts, and strict rejection of missing closing `--boundary--`, excess
//! parts, and oversized payloads mapped to structured [`ForgeError`] codes
//! (`400 Bad Request` / `413 Payload Too Large`).

use std::collections::BTreeMap;

use forge_foundation::{ForgeError, Result};
use http::header;

use crate::types::HttpRequest;
use crate::{ERR_HTTP_BODY_PARSE, ERR_HTTP_MULTIPART_INVALID, ERR_HTTP_PAYLOAD_TOO_LARGE};

/// Default maximum number of parts accepted in a single multipart payload.
pub const DEFAULT_MAX_MULTIPART_PARTS: usize = 64;

/// Default maximum total byte size of a multipart payload (10 MiB).
pub const DEFAULT_MAX_MULTIPART_TOTAL_BYTES: usize = 10 * 1024 * 1024;

/// Default maximum field name byte length in `Content-Disposition`.
pub const DEFAULT_MAX_MULTIPART_FIELD_NAME_BYTES: usize = 256;

/// RFC 2046 Section 5.1.1 maximum boundary length (70 characters).
const MAX_BOUNDARY_LEN: usize = 70;

/// Resource limits preventing memory-exhaustion denial-of-service while parsing
/// `multipart/form-data` payloads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MultipartLimits {
    /// Maximum number of parts allowed in the multipart message.
    pub max_parts: usize,
    /// Maximum total byte length of the raw multipart request body.
    pub max_total_bytes: usize,
    /// Maximum byte length allowed for a part's `name` parameter.
    pub max_field_name_bytes: usize,
}

impl MultipartLimits {
    /// Creates a [`MultipartLimits`] with explicit bounds.
    pub const fn new(
        max_parts: usize,
        max_total_bytes: usize,
        max_field_name_bytes: usize,
    ) -> Self {
        Self {
            max_parts,
            max_total_bytes,
            max_field_name_bytes,
        }
    }

    /// Overrides the maximum allowed number of parts.
    #[must_use]
    pub const fn with_max_parts(mut self, max_parts: usize) -> Self {
        self.max_parts = max_parts;
        self
    }

    /// Overrides the maximum allowed total payload size in bytes.
    #[must_use]
    pub const fn with_max_total_bytes(mut self, max_total_bytes: usize) -> Self {
        self.max_total_bytes = max_total_bytes;
        self
    }

    /// Overrides the maximum allowed field name size in bytes.
    #[must_use]
    pub const fn with_max_field_name_bytes(mut self, max_field_name_bytes: usize) -> Self {
        self.max_field_name_bytes = max_field_name_bytes;
        self
    }
}

impl Default for MultipartLimits {
    fn default() -> Self {
        Self {
            max_parts: DEFAULT_MAX_MULTIPART_PARTS,
            max_total_bytes: DEFAULT_MAX_MULTIPART_TOTAL_BYTES,
            max_field_name_bytes: DEFAULT_MAX_MULTIPART_FIELD_NAME_BYTES,
        }
    }
}

/// Single parsed part from an RFC 7578 `multipart/form-data` body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MultipartPart {
    /// Form field name extracted from `Content-Disposition; name=...`.
    pub name: String,
    /// Optional filename extracted from `Content-Disposition; filename=...`.
    pub filename: Option<String>,
    /// Optional MIME media type from the part's `Content-Type` header.
    pub content_type: Option<String>,
    /// All part headers stored with lowercase ASCII header names.
    pub headers: BTreeMap<String, String>,
    /// Raw part payload bytes preserved verbatim.
    pub body: Vec<u8>,
}

impl MultipartPart {
    /// Decodes the part body as UTF-8 text.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_HTTP_BODY_PARSE`] if `self.body` is not valid UTF-8.
    pub fn body_text(&self) -> Result<&str> {
        core::str::from_utf8(&self.body).map_err(|err| {
            ForgeError::new(
                ERR_HTTP_BODY_PARSE,
                format!("multipart field '{}' body is not valid UTF-8", self.name),
            )
            .with_context(self.name.clone())
            .with_source(err)
        })
    }
}

/// Extracts and validates the `boundary` parameter from an HTTP `Content-Type`
/// header value (`multipart/form-data; boundary=...`).
///
/// Supports both quoted and unquoted boundary values and case-insensitive
/// media-type / parameter names.
///
/// # Errors
///
/// Returns [`ERR_HTTP_MULTIPART_INVALID`] if the media type is not
/// `multipart/form-data`, the `boundary` parameter is missing, duplicated,
/// empty, malformed, or exceeds RFC 2046's 70-character boundary limit.
pub fn parse_multipart_boundary(content_type: &str) -> Result<String> {
    let (media_type, params) = parse_header_params(content_type)?;
    if !media_type.eq_ignore_ascii_case("multipart/form-data") {
        return Err(ForgeError::new(
            ERR_HTTP_MULTIPART_INVALID,
            format!("expected 'multipart/form-data' Content-Type, got '{media_type}'"),
        ));
    }

    let mut found: Option<String> = None;
    for (key, value) in params {
        if key.eq_ignore_ascii_case("boundary") {
            if found.is_some() {
                return Err(ForgeError::new(
                    ERR_HTTP_MULTIPART_INVALID,
                    "duplicate 'boundary' parameter in Content-Type header",
                ));
            }
            found = Some(value);
        }
    }

    let boundary = found.ok_or_else(|| {
        ForgeError::new(
            ERR_HTTP_MULTIPART_INVALID,
            "missing 'boundary' parameter in multipart/form-data Content-Type header",
        )
    })?;

    if boundary.is_empty() || boundary.len() > MAX_BOUNDARY_LEN {
        return Err(ForgeError::new(
            ERR_HTTP_MULTIPART_INVALID,
            format!(
                "multipart boundary length ({}) must be between 1 and {MAX_BOUNDARY_LEN} bytes",
                boundary.len()
            ),
        ));
    }
    if boundary.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
        return Err(ForgeError::new(
            ERR_HTTP_MULTIPART_INVALID,
            "multipart boundary must not contain CR, LF, or NUL bytes",
        ));
    }
    if boundary.ends_with(' ') || boundary.ends_with('\t') {
        return Err(ForgeError::new(
            ERR_HTTP_MULTIPART_INVALID,
            "multipart boundary must not end with whitespace",
        ));
    }

    Ok(boundary)
}

/// Parses an RFC 7578 `multipart/form-data` payload according to `content_type`
/// and `limits`.
///
/// # Errors
///
/// - [`ERR_HTTP_PAYLOAD_TOO_LARGE`] (`413 Payload Too Large`) if `body.len()`
///   exceeds `limits.max_total_bytes` or the number of parts exceeds
///   `limits.max_parts`.
/// - [`ERR_HTTP_MULTIPART_INVALID`] (`400 Bad Request`) if the `Content-Type`
///   boundary is invalid, a part header or `Content-Disposition` is malformed,
///   a field name exceeds `limits.max_field_name_bytes`, or the closing
///   `--boundary--` delimiter is missing.
pub fn parse_multipart(
    content_type: &str,
    body: &[u8],
    limits: &MultipartLimits,
) -> Result<Vec<MultipartPart>> {
    if body.len() > limits.max_total_bytes {
        return Err(ForgeError::new(
            ERR_HTTP_PAYLOAD_TOO_LARGE,
            format!(
                "multipart body size ({} bytes) exceeds maximum allowed limit of {} bytes",
                body.len(),
                limits.max_total_bytes
            ),
        )
        .with_context(format!(
            "max_total_bytes={}, observed_bytes={}",
            limits.max_total_bytes,
            body.len()
        )));
    }

    let boundary = parse_multipart_boundary(content_type)?;
    let dash_boundary = format!("--{boundary}");
    let dash_bytes = dash_boundary.as_bytes();

    let (mut cursor, mut is_closing) = find_opening_boundary(body, dash_bytes)?;
    let mut parts = Vec::new();

    while !is_closing {
        if parts.len() >= limits.max_parts {
            return Err(ForgeError::new(
                ERR_HTTP_PAYLOAD_TOO_LARGE,
                format!(
                    "multipart payload exceeds maximum allowed part count of {}",
                    limits.max_parts
                ),
            )
            .with_context(format!("max_parts={}", limits.max_parts)));
        }

        let (headers, body_start) = parse_part_headers(body, cursor)?;
        let (part_body, next_cursor, next_is_closing) =
            find_next_boundary(body, body_start, dash_bytes)?;

        let disposition_raw = headers.get("content-disposition").ok_or_else(|| {
            ForgeError::new(
                ERR_HTTP_MULTIPART_INVALID,
                "multipart part is missing required Content-Disposition header",
            )
        })?;
        let (name, filename) =
            parse_content_disposition(disposition_raw, limits.max_field_name_bytes)?;
        let part_content_type = headers.get("content-type").cloned();

        parts.push(MultipartPart {
            name,
            filename,
            content_type: part_content_type,
            headers,
            body: part_body.to_vec(),
        });

        cursor = next_cursor;
        is_closing = next_is_closing;
    }

    Ok(parts)
}

/// Convenience helper parsing an [`HttpRequest`]'s `Content-Type` header and
/// raw body as `multipart/form-data`.
///
/// # Errors
///
/// Returns [`ERR_HTTP_MULTIPART_INVALID`] if the `Content-Type` header is
/// missing or invalid, or propagates any error from [`parse_multipart`].
pub fn parse_multipart_request(
    request: &HttpRequest,
    limits: &MultipartLimits,
) -> Result<Vec<MultipartPart>> {
    let content_type = request
        .header(header::CONTENT_TYPE.as_str())
        .ok_or_else(|| {
            ForgeError::new(
                ERR_HTTP_MULTIPART_INVALID,
                "request is missing Content-Type header for multipart/form-data",
            )
        })?;
    parse_multipart(content_type, request.body(), limits)
}

// ---------------------------------------------------------------------------
// Internal parsing helpers
// ---------------------------------------------------------------------------

enum DelimiterKind {
    PartStart(usize),
    Closing(usize),
}

/// Checks whether `body[pos..]` starts with `dash_bytes` followed by either
/// `--` (closing) or optional horizontal whitespace + CRLF/LF (part start).
fn match_boundary_at(body: &[u8], pos: usize, dash_bytes: &[u8]) -> Option<DelimiterKind> {
    if !body.get(pos..)?.starts_with(dash_bytes) {
        return None;
    }
    let after = pos + dash_bytes.len();

    // Closing delimiter `--boundary--`
    if body.get(after..)?.starts_with(b"--") {
        let mut end = after + 2;
        while end < body.len() && (body[end] == b' ' || body[end] == b'\t') {
            end += 1;
        }
        if end == body.len() {
            return Some(DelimiterKind::Closing(end));
        }
        if body[end] == b'\r' && body.get(end + 1) == Some(&b'\n') {
            return Some(DelimiterKind::Closing(end + 2));
        }
        if body[end] == b'\n' {
            return Some(DelimiterKind::Closing(end + 1));
        }
        return None;
    }

    // Normal part delimiter `--boundary[LWSP](\r\n|\n)`
    let mut idx = after;
    while idx < body.len() && (body[idx] == b' ' || body[idx] == b'\t') {
        idx += 1;
    }
    if idx < body.len() && body[idx] == b'\r' && body.get(idx + 1) == Some(&b'\n') {
        return Some(DelimiterKind::PartStart(idx + 2));
    }
    if idx < body.len() && body[idx] == b'\n' {
        return Some(DelimiterKind::PartStart(idx + 1));
    }

    None
}

fn find_opening_boundary(body: &[u8], dash_bytes: &[u8]) -> Result<(usize, bool)> {
    // Direct start at offset 0
    if let Some(kind) = match_boundary_at(body, 0, dash_bytes) {
        return Ok(match kind {
            DelimiterKind::PartStart(next) => (next, false),
            DelimiterKind::Closing(next) => (next, true),
        });
    }

    // Optional RFC 2046 preamble before first `\r\n--boundary` or `\n--boundary`
    let mut idx = 0;
    while idx < body.len() {
        if body[idx] == b'\n'
            && let Some(kind) = match_boundary_at(body, idx + 1, dash_bytes)
        {
            return Ok(match kind {
                DelimiterKind::PartStart(next) => (next, false),
                DelimiterKind::Closing(next) => (next, true),
            });
        }
        idx += 1;
    }

    Err(ForgeError::new(
        ERR_HTTP_MULTIPART_INVALID,
        "multipart body does not contain opening boundary delimiter",
    ))
}

fn find_next_boundary<'a>(
    body: &'a [u8],
    body_start: usize,
    dash_bytes: &[u8],
) -> Result<(&'a [u8], usize, bool)> {
    let mut idx = body_start;
    while idx < body.len() {
        let newline_len = if body[idx] == b'\r' && body.get(idx + 1) == Some(&b'\n') {
            2
        } else if body[idx] == b'\n' {
            1
        } else {
            idx += 1;
            continue;
        };

        let boundary_pos = idx + newline_len;
        if let Some(kind) = match_boundary_at(body, boundary_pos, dash_bytes) {
            let part_bytes = &body[body_start..idx];
            return Ok(match kind {
                DelimiterKind::PartStart(next) => (part_bytes, next, false),
                DelimiterKind::Closing(next) => (part_bytes, next, true),
            });
        }

        idx += newline_len;
    }

    Err(ForgeError::new(
        ERR_HTTP_MULTIPART_INVALID,
        "multipart body is missing closing '--boundary--' delimiter",
    ))
}

fn parse_part_headers(body: &[u8], mut cursor: usize) -> Result<(BTreeMap<String, String>, usize)> {
    let mut headers = BTreeMap::new();

    loop {
        let (line_bytes, next_cursor) = read_header_line(body, cursor)?;
        cursor = next_cursor;

        if line_bytes.is_empty() {
            return Ok((headers, cursor));
        }

        let line = core::str::from_utf8(line_bytes).map_err(|err| {
            ForgeError::new(
                ERR_HTTP_MULTIPART_INVALID,
                "multipart part header line is not valid UTF-8",
            )
            .with_source(err)
        })?;

        let (raw_name, raw_val) = line.split_once(':').ok_or_else(|| {
            ForgeError::new(
                ERR_HTTP_MULTIPART_INVALID,
                format!("malformed multipart part header line '{line}'"),
            )
        })?;

        let name = raw_name.trim_matches(|c| c == ' ' || c == '\t');
        if name.is_empty() || !name.bytes().all(is_http_token_char) {
            return Err(ForgeError::new(
                ERR_HTTP_MULTIPART_INVALID,
                format!("invalid multipart part header name '{name}'"),
            ));
        }

        let value = raw_val.trim_matches(|c| c == ' ' || c == '\t').to_owned();
        headers.insert(name.to_ascii_lowercase(), value);
    }
}

fn read_header_line(body: &[u8], start: usize) -> Result<(&[u8], usize)> {
    let mut idx = start;
    while idx < body.len() {
        if body[idx] == b'\r' && body.get(idx + 1) == Some(&b'\n') {
            return Ok((&body[start..idx], idx + 2));
        }
        if body[idx] == b'\n' {
            return Ok((&body[start..idx], idx + 1));
        }
        idx += 1;
    }
    Err(ForgeError::new(
        ERR_HTTP_MULTIPART_INVALID,
        "unterminated multipart part header block",
    ))
}

fn parse_content_disposition(
    raw: &str,
    max_field_name_bytes: usize,
) -> Result<(String, Option<String>)> {
    let (disposition_type, params) = parse_header_params(raw)?;
    if !disposition_type.eq_ignore_ascii_case("form-data") {
        return Err(ForgeError::new(
            ERR_HTTP_MULTIPART_INVALID,
            format!("expected Content-Disposition 'form-data', got '{disposition_type}'"),
        ));
    }

    let mut name: Option<String> = None;
    let mut filename: Option<String> = None;

    for (key, value) in params {
        if key.eq_ignore_ascii_case("name") {
            name = Some(value);
        } else if key.eq_ignore_ascii_case("filename") {
            filename = Some(value);
        }
    }

    let field_name = name.ok_or_else(|| {
        ForgeError::new(
            ERR_HTTP_MULTIPART_INVALID,
            "Content-Disposition header is missing required 'name' parameter",
        )
    })?;

    if field_name.len() > max_field_name_bytes {
        return Err(ForgeError::new(
            ERR_HTTP_MULTIPART_INVALID,
            format!(
                "multipart field name length ({} bytes) exceeds maximum allowed limit of {max_field_name_bytes} bytes",
                field_name.len()
            ),
        ));
    }

    Ok((field_name, filename))
}

/// Parses a structured HTTP header value of the form
/// `primary-value; param1=val1; param2="quoted;val"`.
fn parse_header_params(raw: &str) -> Result<(String, Vec<(String, String)>)> {
    let bytes = raw.as_bytes();
    let mut idx = 0;

    // Parse primary token up to first ';'
    while idx < bytes.len() && bytes[idx] != b';' {
        idx += 1;
    }
    let primary = raw[..idx]
        .trim_matches(|c| c == ' ' || c == '\t')
        .to_owned();
    if primary.is_empty() {
        return Err(ForgeError::new(
            ERR_HTTP_MULTIPART_INVALID,
            format!("empty primary value in header '{raw}'"),
        ));
    }

    let mut params = Vec::new();
    while idx < bytes.len() {
        // Skip ';' and OWS
        idx += 1;
        while idx < bytes.len() && (bytes[idx] == b' ' || bytes[idx] == b'\t') {
            idx += 1;
        }
        if idx >= bytes.len() {
            break;
        }

        // Parameter name up to '='
        let key_start = idx;
        while idx < bytes.len() && bytes[idx] != b'=' && bytes[idx] != b';' {
            idx += 1;
        }
        if idx >= bytes.len() || bytes[idx] != b'=' {
            return Err(ForgeError::new(
                ERR_HTTP_MULTIPART_INVALID,
                format!("malformed parameter in header '{raw}'"),
            ));
        }
        let key = raw[key_start..idx]
            .trim_matches(|c| c == ' ' || c == '\t')
            .to_owned();
        if key.is_empty() {
            return Err(ForgeError::new(
                ERR_HTTP_MULTIPART_INVALID,
                format!("empty parameter name in header '{raw}'"),
            ));
        }

        // Skip '=' and OWS
        idx += 1;
        while idx < bytes.len() && (bytes[idx] == b' ' || bytes[idx] == b'\t') {
            idx += 1;
        }

        let value = if idx < bytes.len() && bytes[idx] == b'"' {
            // Quoted string with RFC 9110 `\` escape support
            idx += 1;
            let mut val = String::new();
            let mut closed = false;
            while idx < bytes.len() {
                let ch = raw[idx..].chars().next().ok_or_else(|| {
                    ForgeError::new(ERR_HTTP_MULTIPART_INVALID, "invalid UTF-8 in quoted param")
                })?;
                idx += ch.len_utf8();
                if ch == '\\' {
                    let escaped = raw[idx..].chars().next().ok_or_else(|| {
                        ForgeError::new(
                            ERR_HTTP_MULTIPART_INVALID,
                            "dangling escape in quoted header parameter",
                        )
                    })?;
                    idx += escaped.len_utf8();
                    val.push(escaped);
                } else if ch == '"' {
                    closed = true;
                    break;
                } else {
                    val.push(ch);
                }
            }
            if !closed {
                return Err(ForgeError::new(
                    ERR_HTTP_MULTIPART_INVALID,
                    format!("unterminated quoted parameter '{key}' in header '{raw}'"),
                ));
            }
            // Skip OWS up to next ';' or end
            while idx < bytes.len() && (bytes[idx] == b' ' || bytes[idx] == b'\t') {
                idx += 1;
            }
            if idx < bytes.len() && bytes[idx] != b';' {
                return Err(ForgeError::new(
                    ERR_HTTP_MULTIPART_INVALID,
                    format!("unexpected trailing characters after quoted parameter '{key}'"),
                ));
            }
            val
        } else {
            let val_start = idx;
            while idx < bytes.len() && bytes[idx] != b';' {
                idx += 1;
            }
            raw[val_start..idx]
                .trim_matches(|c| c == ' ' || c == '\t')
                .to_owned()
        };

        params.push((key, value));
    }

    Ok((primary, params))
}

const fn is_http_token_char(b: u8) -> bool {
    matches!(
        b,
        b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_'
            | b'`' | b'|' | b'~' | b'0'..=b'9' | b'A'..=b'Z' | b'a'..=b'z'
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_quoted_unquoted_and_case_insensitive_boundaries() -> Result<()> {
        assert_eq!(
            parse_multipart_boundary("multipart/form-data; boundary=----ForgeBound123")?,
            "----ForgeBound123"
        );
        assert_eq!(
            parse_multipart_boundary(
                "Multipart/Form-Data; charset=utf-8; BOUNDARY=\"quoted;b=1\""
            )?,
            "quoted;b=1"
        );

        assert_eq!(
            parse_multipart_boundary("application/json")
                .err()
                .map(|e| e.code()),
            Some(ERR_HTTP_MULTIPART_INVALID)
        );
        assert_eq!(
            parse_multipart_boundary("multipart/form-data")
                .err()
                .map(|e| e.code()),
            Some(ERR_HTTP_MULTIPART_INVALID)
        );
        assert_eq!(
            parse_multipart_boundary("multipart/form-data; boundary=\"unclosed")
                .err()
                .map(|e| e.code()),
            Some(ERR_HTTP_MULTIPART_INVALID)
        );
        Ok(())
    }

    #[test]
    fn parses_crlf_lf_binary_and_empty_multipart_parts_verbatim() -> Result<()> {
        let boundary = "ForgeBoundary77";
        let ct = format!("multipart/form-data; boundary=\"{boundary}\"");
        let binary_payload: Vec<u8> =
            vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0xFF];

        let mut body = Vec::new();
        body.extend_from_slice(
            b"--ForgeBoundary77\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nFORGE Release\r\n",
        );
        body.extend_from_slice(
            b"--ForgeBoundary77\r\nContent-Disposition: form-data; name=\"empty\"\r\n\r\n\r\n",
        );
        body.extend_from_slice(
            b"--ForgeBoundary77\r\nContent-Disposition: form-data; name=\"file\"; filename=\"logo.png\"\r\nContent-Type: image/png\r\n\r\n",
        );
        body.extend_from_slice(&binary_payload);
        body.extend_from_slice(b"\r\n--ForgeBoundary77--\r\n");

        let parts = parse_multipart(&ct, &body, &MultipartLimits::default())?;
        assert_eq!(parts.len(), 3);

        assert_eq!(parts[0].name, "title");
        assert_eq!(parts[0].filename, None);
        assert_eq!(parts[0].body_text()?, "FORGE Release");

        assert_eq!(parts[1].name, "empty");
        assert_eq!(parts[1].body, b"");

        assert_eq!(parts[2].name, "file");
        assert_eq!(parts[2].filename.as_deref(), Some("logo.png"));
        assert_eq!(parts[2].content_type.as_deref(), Some("image/png"));
        assert_eq!(parts[2].body, binary_payload);

        // LF-only variant
        let lf_body = b"--b1\nContent-Disposition: form-data; name=\"note\"\n\nhello lf\n--b1--\n";
        let lf_parts = parse_multipart(
            "multipart/form-data; boundary=b1",
            lf_body,
            &MultipartLimits::default(),
        )?;
        assert_eq!(lf_parts.len(), 1);
        assert_eq!(lf_parts[0].body_text()?, "hello lf");
        Ok(())
    }

    #[test]
    fn enforces_missing_closing_boundary_and_dos_limits() {
        let ct = "multipart/form-data; boundary=xyz";

        // Missing closing `--xyz--`
        let truncated =
            b"--xyz\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nval\r\n--xyz\r\n";
        assert_eq!(
            parse_multipart(ct, truncated, &MultipartLimits::default())
                .err()
                .map(|e| e.code()),
            Some(ERR_HTTP_MULTIPART_INVALID)
        );

        // Oversized payload -> 413
        let valid =
            b"--xyz\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n0123456789\r\n--xyz--\r\n";
        let tiny_total = MultipartLimits::default().with_max_total_bytes(16);
        assert_eq!(
            parse_multipart(ct, valid, &tiny_total)
                .err()
                .map(|e| e.code()),
            Some(ERR_HTTP_PAYLOAD_TOO_LARGE)
        );

        // Excess parts -> 413
        let two_parts = b"--xyz\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--xyz\r\nContent-Disposition: form-data; name=\"b\"\r\n\r\n2\r\n--xyz--\r\n";
        let max_one = MultipartLimits::default().with_max_parts(1);
        assert_eq!(
            parse_multipart(ct, two_parts, &max_one)
                .err()
                .map(|e| e.code()),
            Some(ERR_HTTP_PAYLOAD_TOO_LARGE)
        );

        // Oversized field name -> 400
        let max_short_name = MultipartLimits::default().with_max_field_name_bytes(4);
        let long_name = b"--xyz\r\nContent-Disposition: form-data; name=\"toolongname\"\r\n\r\n1\r\n--xyz--\r\n";
        assert_eq!(
            parse_multipart(ct, long_name, &max_short_name)
                .err()
                .map(|e| e.code()),
            Some(ERR_HTTP_MULTIPART_INVALID)
        );
    }
}
