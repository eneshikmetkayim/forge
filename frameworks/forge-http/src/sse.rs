//! Spec-compliant Server-Sent Events (SSE) builder and HTTP response wrapper
//! following the WHATWG `text/event-stream` specification with newline-injection
//! hardening on control fields (`id`, `event`).

use core::fmt::Write as _;

use bytes::Bytes;
use forge_foundation::{ForgeError, Result};
use http::StatusCode;
use http::header::{self, HeaderValue};
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::types::HttpResponse;
use crate::{
    ERR_HTTP_BODY_PARSE, ERR_HTTP_CLIENT_INVALID_CONFIG, ERR_HTTP_INVALID_SSE,
    ERR_HTTP_RESPONSE_BUILD, ERR_HTTP_SSE_EVENT_TOO_LARGE,
};

/// Canonical MIME content type for Server-Sent Events streams.
pub const CONTENT_TYPE_EVENT_STREAM: &str = "text/event-stream; charset=utf-8";

/// Default maximum permitted byte size for a single parsed SSE event (`1 MiB`).
pub const DEFAULT_MAX_SSE_EVENT_BYTES: usize = 1024 * 1024;

/// A single Server-Sent Event frame (`comment`, `id`, `event`, `retry`, `data`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SseEvent {
    id: Option<String>,
    event: Option<String>,
    data: Option<String>,
    retry_ms: Option<u64>,
    comment: Option<String>,
}

impl SseEvent {
    /// Creates an empty [`SseEvent`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates an [`SseEvent`] carrying UTF-8 `data` (multi-line safe).
    pub fn data(data: impl Into<String>) -> Self {
        Self::new().with_data(data)
    }

    /// Creates an [`SseEvent`] whose `data` payload is JSON-serialized from `value`.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_HTTP_RESPONSE_BUILD`] if JSON serialization fails.
    pub fn json<T: Serialize>(value: &T) -> Result<Self> {
        let encoded = serde_json::to_string(value).map_err(|err| {
            ForgeError::new(
                ERR_HTTP_RESPONSE_BUILD,
                "failed to serialize JSON SSE event payload",
            )
            .with_source(err)
        })?;
        Ok(Self::data(encoded))
    }

    /// Creates a standard SSE keep-alive comment frame (`: ping\n\n`).
    pub fn keep_alive() -> Self {
        Self {
            comment: Some(String::from("ping")),
            ..Self::default()
        }
    }

    /// Creates a validated SSE comment-only frame.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_HTTP_INVALID_SSE`] if `comment` contains a NUL byte (`\0`).
    pub fn try_comment(comment: impl Into<String>) -> Result<Self> {
        Self::new().try_with_comment(comment)
    }

    /// Attaches a validated `id:` field to this event.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_HTTP_INVALID_SSE`] if `id` contains `\r`, `\n`, or `\0`
    /// (preventing SSE frame/header injection).
    pub fn try_with_id(mut self, id: impl Into<String>) -> Result<Self> {
        let value = id.into();
        validate_single_line_field("id", &value)?;
        self.id = Some(value);
        Ok(self)
    }

    /// Attaches a validated `event:` type name to this event.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_HTTP_INVALID_SSE`] if `event` is empty or contains `\r`,
    /// `\n`, or `\0` (preventing SSE frame/header injection).
    pub fn try_with_event(mut self, event: impl Into<String>) -> Result<Self> {
        let value = event.into();
        if value.is_empty() {
            return Err(ForgeError::new(
                ERR_HTTP_INVALID_SSE,
                "SSE event name must not be empty",
            ));
        }
        validate_single_line_field("event", &value)?;
        self.event = Some(value);
        Ok(self)
    }

    /// Attaches a `data:` payload (multi-line payloads are emitted as consecutive
    /// `data:` lines per WHATWG SSE framing rules).
    #[must_use]
    pub fn with_data(mut self, data: impl Into<String>) -> Self {
        self.data = Some(data.into());
        self
    }

    /// Attaches a `retry:` reconnection delay in milliseconds.
    #[must_use]
    pub const fn with_retry_ms(mut self, retry_ms: u64) -> Self {
        self.retry_ms = Some(retry_ms);
        self
    }

    /// Attaches a comment line (`: <comment>`) to this frame.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_HTTP_INVALID_SSE`] if `comment` contains a NUL byte (`\0`).
    pub fn try_with_comment(mut self, comment: impl Into<String>) -> Result<Self> {
        let value = comment.into();
        if value.contains('\0') {
            return Err(ForgeError::new(
                ERR_HTTP_INVALID_SSE,
                "SSE comment must not contain NUL bytes",
            ));
        }
        self.comment = Some(value);
        Ok(self)
    }

    /// Returns the event ID (`id:` field), if present.
    pub fn id(&self) -> Option<&str> {
        self.id.as_deref()
    }

    /// Returns the event type name (`event:` field), if present.
    pub fn event_type(&self) -> Option<&str> {
        self.event.as_deref()
    }

    /// Returns the `data:` payload as a string slice, or `""` if no data field was set.
    pub fn data_str(&self) -> &str {
        self.data.as_deref().unwrap_or("")
    }

    /// Returns the optional `data:` payload.
    pub fn data_opt(&self) -> Option<&str> {
        self.data.as_deref()
    }

    /// Returns the reconnection delay (`retry:` field in milliseconds), if present.
    pub const fn retry_ms(&self) -> Option<u64> {
        self.retry_ms
    }

    /// Returns the comment text attached to this frame, if any.
    pub fn comment(&self) -> Option<&str> {
        self.comment.as_deref()
    }

    /// Deserializes this event's `data:` payload as JSON into `T`.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_HTTP_BODY_PARSE`] if JSON deserialization fails.
    pub fn json_data<T: DeserializeOwned>(&self) -> Result<T> {
        serde_json::from_str(self.data_str()).map_err(|err| {
            ForgeError::new(
                ERR_HTTP_BODY_PARSE,
                format!(
                    "failed to deserialize SSE event data as {}",
                    core::any::type_name::<T>()
                ),
            )
            .with_source(err)
        })
    }

    /// Renders this [`SseEvent`] into a wire-compliant `text/event-stream` frame
    /// terminated by an empty line (`\n\n`).
    pub fn format_frame(&self) -> String {
        let mut out = String::new();

        if let Some(comment) = &self.comment {
            for line in split_sse_lines(comment) {
                let _ = writeln!(out, ": {line}");
            }
        }
        if let Some(id) = &self.id {
            let _ = writeln!(out, "id: {id}");
        }
        if let Some(event) = &self.event {
            let _ = writeln!(out, "event: {event}");
        }
        if let Some(retry_ms) = self.retry_ms {
            let _ = writeln!(out, "retry: {retry_ms}");
        }
        if let Some(data) = &self.data {
            for line in split_sse_lines(data) {
                let _ = writeln!(out, "data: {line}");
            }
        }

        out.push('\n');
        out
    }
}

/// Builder for a `text/event-stream; charset=utf-8` HTTP response composed of
/// one or more [`SseEvent`] frames.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SseResponse {
    events: Vec<SseEvent>,
}

impl SseResponse {
    /// Creates an empty [`SseResponse`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates an [`SseResponse`] from an iterator of [`SseEvent`] frames.
    pub fn from_events(events: impl IntoIterator<Item = SseEvent>) -> Self {
        Self {
            events: events.into_iter().collect(),
        }
    }

    /// Appends an [`SseEvent`] in place.
    pub fn push(&mut self, event: SseEvent) {
        self.events.push(event);
    }

    /// Builder-style helper appending an [`SseEvent`].
    #[must_use]
    pub fn with_event(mut self, event: SseEvent) -> Self {
        self.events.push(event);
        self
    }

    /// Builder-style helper appending a `: ping\n\n` keep-alive frame.
    #[must_use]
    pub fn with_keep_alive(mut self) -> Self {
        self.events.push(SseEvent::keep_alive());
        self
    }

    /// Returns the buffered [`SseEvent`] frames.
    pub fn events(&self) -> &[SseEvent] {
        &self.events
    }

    /// Renders all frames concatenated into a single `text/event-stream` string.
    pub fn render(&self) -> String {
        let mut body = String::new();
        for event in &self.events {
            body.push_str(&event.format_frame());
        }
        body
    }

    /// Converts this [`SseResponse`] into an [`HttpResponse`] with status
    /// `200 OK`, `Content-Type: text/event-stream; charset=utf-8`, and
    /// `Cache-Control: no-cache`.
    pub fn into_http_response(self) -> HttpResponse {
        let rendered = self.render();
        let mut resp = HttpResponse::new(StatusCode::OK)
            .with_header(
                header::CONTENT_TYPE,
                HeaderValue::from_static(CONTENT_TYPE_EVENT_STREAM),
            )
            .with_header(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
        resp.set_body(Bytes::from(rendered));
        resp
    }
}

impl From<SseResponse> for HttpResponse {
    fn from(value: SseResponse) -> Self {
        value.into_http_response()
    }
}

/// Pure-safe streaming parser for WHATWG Server-Sent Events (`text/event-stream`).
///
/// Conforms to the WHATWG `EventSource` parsing algorithm:
/// - Handles `\r\n`, `\n`, and `\r` line endings across arbitrary chunk boundaries.
/// - Strips a leading UTF-8 BOM (`\u{FEFF}`) at stream start if present.
/// - Ignores comment lines (`:...`).
/// - Strips at most a single leading ASCII space (`' '`) after the first `:`.
/// - Joins multiple `data:` lines within a block with `\n`.
/// - Persists `last_event_id` across events (ignoring `id:` lines containing NUL).
/// - Parses ASCII-digit `retry:` values into `retry_ms: Option<u64>`.
/// - Enforces a strict `max_event_bytes` cap against unbounded memory allocation.
#[derive(Debug, Clone)]
pub struct SseParser {
    max_event_bytes: usize,
    bom_checked: bool,
    bom_buf: Vec<u8>,
    line_buf: Vec<u8>,
    pending_cr: bool,
    event_type: Option<String>,
    data_buf: String,
    has_data: bool,
    last_event_id: Option<String>,
    retry_ms: Option<u64>,
    current_event_bytes: usize,
}

impl Default for SseParser {
    fn default() -> Self {
        Self::new()
    }
}

impl SseParser {
    /// Creates a new [`SseParser`] with [`DEFAULT_MAX_SSE_EVENT_BYTES`] (`1 MiB`).
    pub const fn new() -> Self {
        Self {
            max_event_bytes: DEFAULT_MAX_SSE_EVENT_BYTES,
            bom_checked: false,
            bom_buf: Vec::new(),
            line_buf: Vec::new(),
            pending_cr: false,
            event_type: None,
            data_buf: String::new(),
            has_data: false,
            last_event_id: None,
            retry_ms: None,
            current_event_bytes: 0,
        }
    }

    /// Creates a new [`SseParser`] enforcing a custom `max_event_bytes` cap.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_HTTP_CLIENT_INVALID_CONFIG`] if `max_event_bytes == 0`.
    pub fn with_max_event_bytes(max_event_bytes: usize) -> Result<Self> {
        if max_event_bytes == 0 {
            return Err(ForgeError::new(
                ERR_HTTP_CLIENT_INVALID_CONFIG,
                "SseParser max_event_bytes must be greater than zero",
            ));
        }
        Ok(Self {
            max_event_bytes,
            ..Self::new()
        })
    }

    /// Returns the configured maximum byte budget per SSE event.
    pub const fn max_event_bytes(&self) -> usize {
        self.max_event_bytes
    }

    /// Returns the most recently observed valid `id:` value in the stream.
    pub fn last_event_id(&self) -> Option<&str> {
        self.last_event_id.as_deref()
    }

    /// Feeds an incremental byte chunk into the parser and returns all complete
    /// [`SseEvent`]s dispatched by blank lines within this chunk.
    ///
    /// # Errors
    ///
    /// - Returns [`ERR_HTTP_SSE_EVENT_TOO_LARGE`] if an event line or
    ///   accumulated event exceeds `max_event_bytes`.
    /// - Returns [`ERR_HTTP_INVALID_SSE`] if a line contains invalid UTF-8.
    pub fn feed(&mut self, chunk: &[u8]) -> Result<Vec<SseEvent>> {
        let mut events = Vec::new();
        let mut slice = chunk;

        if !self.bom_checked {
            let bom = [0xEF_u8, 0xBB, 0xBF];
            while !slice.is_empty() && self.bom_buf.len() < 3 {
                let next = slice[0];
                if next == bom[self.bom_buf.len()] {
                    self.bom_buf.push(next);
                    slice = &slice[1..];
                    if self.bom_buf.len() == 3 {
                        self.bom_buf.clear();
                        self.bom_checked = true;
                        break;
                    }
                } else {
                    self.bom_checked = true;
                    let buffered = core::mem::take(&mut self.bom_buf);
                    for byte in buffered {
                        self.process_byte(byte, &mut events)?;
                    }
                    break;
                }
            }
            if !self.bom_checked {
                return Ok(events);
            }
        }

        for &byte in slice {
            self.process_byte(byte, &mut events)?;
        }

        Ok(events)
    }

    /// Finalizes the stream after EOF.
    ///
    /// Per the WHATWG `EventSource` specification, any trailing bytes without a
    /// terminating blank line are discarded rather than dispatched as a partial
    /// event. Any buffered incomplete BOM prefix is flushed and cleared.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_HTTP_INVALID_SSE`] or [`ERR_HTTP_SSE_EVENT_TOO_LARGE`] only
    /// if flushing buffered state triggers a validation error.
    pub fn finish(&mut self) -> Result<Vec<SseEvent>> {
        let mut events = Vec::new();
        if !self.bom_checked && !self.bom_buf.is_empty() {
            self.bom_checked = true;
            let buffered = core::mem::take(&mut self.bom_buf);
            for byte in buffered {
                self.process_byte(byte, &mut events)?;
            }
        }
        self.line_buf.clear();
        self.pending_cr = false;
        self.event_type = None;
        self.data_buf.clear();
        self.has_data = false;
        self.retry_ms = None;
        self.current_event_bytes = 0;
        Ok(events)
    }

    fn process_byte(&mut self, byte: u8, events: &mut Vec<SseEvent>) -> Result<()> {
        if self.pending_cr {
            self.pending_cr = false;
            if byte == b'\n' {
                return Ok(());
            }
        }

        match byte {
            b'\r' => {
                self.pending_cr = true;
                self.process_line(events)?;
            }
            b'\n' => {
                self.process_line(events)?;
            }
            other => {
                if self.line_buf.len().saturating_add(1) > self.max_event_bytes {
                    return Err(sse_size_limit_error(self.max_event_bytes));
                }
                self.line_buf.push(other);
            }
        }
        Ok(())
    }

    fn process_line(&mut self, events: &mut Vec<SseEvent>) -> Result<()> {
        let raw_line = core::mem::take(&mut self.line_buf);
        let line = core::str::from_utf8(&raw_line).map_err(|err| {
            ForgeError::new(ERR_HTTP_INVALID_SSE, "SSE stream line is not valid UTF-8")
                .with_source(err)
        })?;

        if line.is_empty() {
            self.dispatch_event(events);
            return Ok(());
        }

        if line.starts_with(':') {
            return Ok(());
        }

        let (field, value) = match line.split_once(':') {
            Some((name, rest)) => (name, rest.strip_prefix(' ').unwrap_or(rest)),
            None => (line, ""),
        };

        match field {
            "data" => {
                let extra = value.len().saturating_add(usize::from(self.has_data));
                self.charge_event_bytes(extra)?;
                if self.has_data {
                    self.data_buf.push('\n');
                }
                self.data_buf.push_str(value);
                self.has_data = true;
            }
            "event" => {
                self.charge_event_bytes(value.len())?;
                self.event_type = if value.is_empty() {
                    None
                } else {
                    Some(value.to_owned())
                };
            }
            "id" => {
                if !value.contains('\0') {
                    self.charge_event_bytes(value.len())?;
                    self.last_event_id = if value.is_empty() {
                        None
                    } else {
                        Some(value.to_owned())
                    };
                }
            }
            "retry" => {
                if !value.is_empty()
                    && value.bytes().all(|b| b.is_ascii_digit())
                    && let Ok(ms) = value.parse::<u64>()
                {
                    self.retry_ms = Some(ms);
                }
            }
            _ => {}
        }

        Ok(())
    }

    fn charge_event_bytes(&mut self, delta: usize) -> Result<()> {
        let next = self.current_event_bytes.saturating_add(delta);
        if next > self.max_event_bytes {
            return Err(sse_size_limit_error(self.max_event_bytes));
        }
        self.current_event_bytes = next;
        Ok(())
    }

    fn dispatch_event(&mut self, events: &mut Vec<SseEvent>) {
        if self.has_data {
            let data = core::mem::take(&mut self.data_buf);
            let event = SseEvent {
                id: self.last_event_id.clone(),
                event: self.event_type.take(),
                data: Some(data),
                retry_ms: self.retry_ms.take(),
                comment: None,
            };
            events.push(event);
        } else {
            self.event_type = None;
            self.retry_ms = None;
        }
        self.has_data = false;
        self.current_event_bytes = 0;
    }
}

/// Parses a complete `text/event-stream` byte slice using [`SseParser`] with
/// a strict `max_event_bytes` cap.
///
/// # Errors
///
/// Returns [`ERR_HTTP_CLIENT_INVALID_CONFIG`], [`ERR_HTTP_SSE_EVENT_TOO_LARGE`],
/// or [`ERR_HTTP_INVALID_SSE`] if configuration or parsing fails.
pub fn parse_sse_stream(bytes: &[u8], max_event_bytes: usize) -> Result<Vec<SseEvent>> {
    let mut parser = SseParser::with_max_event_bytes(max_event_bytes)?;
    let mut events = parser.feed(bytes)?;
    events.extend(parser.finish()?);
    Ok(events)
}

fn sse_size_limit_error(limit: usize) -> ForgeError {
    ForgeError::new(
        ERR_HTTP_SSE_EVENT_TOO_LARGE,
        format!("SSE event exceeded max_event_bytes limit of {limit} bytes"),
    )
    .with_context(format!("limit={limit}"))
}

fn validate_single_line_field(field: &str, value: &str) -> Result<()> {
    if value.contains(['\r', '\n', '\0']) {
        return Err(ForgeError::new(
            ERR_HTTP_INVALID_SSE,
            format!("SSE '{field}' field must not contain CR, LF, or NUL bytes"),
        )
        .with_context(field));
    }
    Ok(())
}

/// Splits SSE data/comment text on `\r\n`, `\n`, or `\r` per WHATWG SSE framing.
fn split_sse_lines(input: &str) -> Vec<&str> {
    if input.is_empty() {
        return vec![""];
    }
    let bytes = input.as_bytes();
    let mut lines = Vec::new();
    let mut start = 0;
    let mut idx = 0;

    while idx < bytes.len() {
        match bytes[idx] {
            b'\r' => {
                lines.push(&input[start..idx]);
                if idx + 1 < bytes.len() && bytes[idx + 1] == b'\n' {
                    idx += 2;
                } else {
                    idx += 1;
                }
                start = idx;
            }
            b'\n' => {
                lines.push(&input[start..idx]);
                idx += 1;
                start = idx;
            }
            _ => {
                idx += 1;
            }
        }
    }
    lines.push(&input[start..]);
    lines
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn formats_spec_compliant_sse_frames_and_headers() -> Result<()> {
        let event = SseEvent::data("line-one\nline-two\r\nline-three")
            .try_with_id("evt-42")?
            .try_with_event("order.updated")?
            .with_retry_ms(3000);

        let json_event = SseEvent::json(&json!({ "ok": true }))?.try_with_id("evt-43")?;

        let response = SseResponse::new()
            .with_keep_alive()
            .with_event(event)
            .with_event(json_event)
            .into_http_response();

        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.header("content-type"),
            Some(CONTENT_TYPE_EVENT_STREAM)
        );
        assert_eq!(response.header("cache-control"), Some("no-cache"));

        let expected = concat!(
            ": ping\n\n",
            "id: evt-42\n",
            "event: order.updated\n",
            "retry: 3000\n",
            "data: line-one\n",
            "data: line-two\n",
            "data: line-three\n\n",
            "id: evt-43\n",
            "data: {\"ok\":true}\n\n",
        );
        assert_eq!(response.body_text()?, expected);
        Ok(())
    }

    #[test]
    fn rejects_newline_and_nul_injection_in_id_and_event() {
        for bad in ["1\nevent: forged", "1\r\ndata: forged", "1\rfoo", "1\0bar"] {
            assert!(matches!(
                SseEvent::new().try_with_id(bad),
                Err(e) if e.code() == ERR_HTTP_INVALID_SSE
            ));
            assert!(matches!(
                SseEvent::new().try_with_event(bad),
                Err(e) if e.code() == ERR_HTTP_INVALID_SSE
            ));
        }

        assert!(matches!(
            SseEvent::new().try_with_event(""),
            Err(e) if e.code() == ERR_HTTP_INVALID_SSE
        ));
    }

    #[test]
    fn streaming_sse_parser_handles_line_endings_multiline_comments_and_bounds() -> Result<()> {
        let raw = concat!(
            "\u{FEFF}: keep-alive comment\r\n\r\n",
            "event: order.created\r\n",
            "id: 101\r",
            "retry: 2500\n",
            "data: first line\r\n",
            "data:  leading-space-preserved\n",
            "data:no-space\r",
            "\r\n",
            ": ignored comment inside block\n",
            "retry: not-a-number\n",
            "id: bad\0nul-ignored\n",
            "data: second event inherits id\n\n",
            "data: trailing-without-blank-line-discarded\n"
        );

        // Feed byte-by-byte to stress chunk boundary splitting (including BOM and CRLF).
        let mut parser = SseParser::with_max_event_bytes(4096)?;
        let mut events = Vec::new();
        for chunk in raw.as_bytes().chunks(1) {
            events.extend(parser.feed(chunk)?);
        }
        events.extend(parser.finish()?);

        assert_eq!(events.len(), 2);
        assert_eq!(events[0].event_type(), Some("order.created"));
        assert_eq!(events[0].id(), Some("101"));
        assert_eq!(events[0].retry_ms(), Some(2500));
        assert_eq!(
            events[0].data_str(),
            "first line\n leading-space-preserved\nno-space"
        );

        assert_eq!(events[1].event_type(), None);
        assert_eq!(events[1].id(), Some("101"));
        assert_eq!(events[1].retry_ms(), None);
        assert_eq!(events[1].data_str(), "second event inherits id");

        // Guard against oversized SSE events (OOM defense).
        let mut bounded = SseParser::with_max_event_bytes(16)?;
        let err = bounded.feed(b"data: 0123456789abcdef_overflow\n\n");
        assert!(matches!(
            err,
            Err(ref e) if e.code() == ERR_HTTP_SSE_EVENT_TOO_LARGE
        ));
        Ok(())
    }
}
