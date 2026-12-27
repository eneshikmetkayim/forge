//! Spec-compliant Server-Sent Events (SSE) builder and HTTP response wrapper
//! following the WHATWG `text/event-stream` specification with newline-injection
//! hardening on control fields (`id`, `event`).

use core::fmt::Write as _;

use bytes::Bytes;
use forge_foundation::{ForgeError, Result};
use http::StatusCode;
use http::header::{self, HeaderValue};
use serde::Serialize;

use crate::types::HttpResponse;
use crate::{ERR_HTTP_INVALID_SSE, ERR_HTTP_RESPONSE_BUILD};

/// Canonical MIME content type for Server-Sent Events streams.
pub const CONTENT_TYPE_EVENT_STREAM: &str = "text/event-stream; charset=utf-8";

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
}
