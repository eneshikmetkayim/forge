//! Pure-safe server-side Server-Sent Events (`text/event-stream`) HTTP response
//! builder ([`SseStreamResponse`]) for `forge-web` handlers.
//!
//! Emits WHATWG-compliant `text/event-stream; charset=utf-8` responses with
//! `Cache-Control: no-cache` and properly escaped multi-line `data:`, `event:`,
//! `id:`, `retry:`, and comment frames, rejecting CR/LF/NUL injection in
//! control fields (`event:`, `id:`).

use forge_foundation::{ForgeError, Result};
use forge_http::{
    CONTENT_TYPE_EVENT_STREAM, ERR_HTTP_INVALID_HEADER, HeaderName, HeaderValue, HttpResponse,
    SseEvent, StatusCode, header,
};
use serde::Serialize;

/// Pure-safe server-side builder emitting valid `text/event-stream` HTTP
/// responses (`Content-Type: text/event-stream; charset=utf-8`,
/// `Cache-Control: no-cache`) with validated, multi-line-safe SSE frames.
///
/// # Examples
///
/// ```
/// use forge_web::SseStreamResponse;
///
/// let response = SseStreamResponse::new()
///     .keep_alive()
///     .try_event_full(
///         Some("evt-1"),
///         Some("order.updated"),
///         Some(2500),
///         "line-one\nline-two",
///     )?
///     .into_response();
///
/// assert_eq!(
///     response.header("content-type"),
///     Some("text/event-stream; charset=utf-8")
/// );
/// assert_eq!(response.header("cache-control"), Some("no-cache"));
/// # Ok::<(), forge_foundation::ForgeError>(())
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SseStreamResponse {
    events: Vec<SseEvent>,
    extra_headers: Vec<(HeaderName, HeaderValue)>,
}

impl SseStreamResponse {
    /// Creates an empty [`SseStreamResponse`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates an [`SseStreamResponse`] initialized from an iterator of [`SseEvent`]s.
    pub fn from_events(events: impl IntoIterator<Item = SseEvent>) -> Self {
        Self {
            events: events.into_iter().collect(),
            extra_headers: Vec::new(),
        }
    }

    /// Appends a pre-validated [`SseEvent`] frame in place.
    pub fn push_event(&mut self, event: SseEvent) {
        self.events.push(event);
    }

    /// Builder-style helper appending a pre-validated [`SseEvent`] frame.
    #[must_use]
    pub fn with_event(mut self, event: SseEvent) -> Self {
        self.events.push(event);
        self
    }

    /// Appends a standard `: ping\n\n` keep-alive comment frame.
    #[must_use]
    pub fn keep_alive(mut self) -> Self {
        self.events.push(SseEvent::keep_alive());
        self
    }

    /// Appends a validated SSE comment frame (`: <comment>\n\n`).
    ///
    /// # Errors
    ///
    /// Returns [`forge_http::ERR_HTTP_INVALID_SSE`] if `comment` contains a NUL byte.
    pub fn try_comment(mut self, comment: impl Into<String>) -> Result<Self> {
        self.events.push(SseEvent::try_comment(comment)?);
        Ok(self)
    }

    /// Appends a multi-line-safe `data:` event frame (splitting `\r\n`, `\n`, and `\r`
    /// into consecutive `data:` lines).
    #[must_use]
    pub fn data(mut self, data: impl Into<String>) -> Self {
        self.events.push(SseEvent::data(data));
        self
    }

    /// Appends a named SSE event (`event:` + multi-line-safe `data:`).
    ///
    /// # Errors
    ///
    /// Returns [`forge_http::ERR_HTTP_INVALID_SSE`] if `event_name` is empty or
    /// contains `\r`, `\n`, or `\0`.
    pub fn try_event(
        mut self,
        event_name: impl Into<String>,
        data: impl Into<String>,
    ) -> Result<Self> {
        let evt = SseEvent::data(data).try_with_event(event_name)?;
        self.events.push(evt);
        Ok(self)
    }

    /// Appends a complete SSE frame with optional `id:`, `event:`, `retry:`, and
    /// multi-line-safe `data:` payload.
    ///
    /// # Errors
    ///
    /// Returns [`forge_http::ERR_HTTP_INVALID_SSE`] if `id` or `event_name`
    /// violates single-line SSE control field rules (CR/LF/NUL or empty event name).
    pub fn try_event_full(
        mut self,
        id: Option<&str>,
        event_name: Option<&str>,
        retry_ms: Option<u64>,
        data: impl Into<String>,
    ) -> Result<Self> {
        let mut evt = SseEvent::data(data);
        if let Some(id_val) = id {
            evt = evt.try_with_id(id_val)?;
        }
        if let Some(event_val) = event_name {
            evt = evt.try_with_event(event_val)?;
        }
        if let Some(ms) = retry_ms {
            evt = evt.with_retry_ms(ms);
        }
        self.events.push(evt);
        Ok(self)
    }

    /// Appends a JSON-serialized SSE frame with optional `id:`, `event:`, and `retry:`.
    ///
    /// # Errors
    ///
    /// Returns [`forge_http::ERR_HTTP_RESPONSE_BUILD`] if JSON serialization fails
    /// or [`forge_http::ERR_HTTP_INVALID_SSE`] if `id` or `event_name` is invalid.
    pub fn try_json_event<T: Serialize>(
        mut self,
        id: Option<&str>,
        event_name: Option<&str>,
        retry_ms: Option<u64>,
        payload: &T,
    ) -> Result<Self> {
        let mut evt = SseEvent::json(payload)?;
        if let Some(id_val) = id {
            evt = evt.try_with_id(id_val)?;
        }
        if let Some(event_val) = event_name {
            evt = evt.try_with_event(event_val)?;
        }
        if let Some(ms) = retry_ms {
            evt = evt.with_retry_ms(ms);
        }
        self.events.push(evt);
        Ok(self)
    }

    /// Attaches an additional HTTP response header (for example `x-accel-buffering: no`).
    ///
    /// Rejects attempts to override `content-type` or `cache-control` so SSE
    /// protocol invariants remain enforced.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_HTTP_INVALID_HEADER`] if the header name/value is invalid or
    /// attempts to override `content-type` or `cache-control`.
    pub fn try_with_header(mut self, name: &str, value: &str) -> Result<Self> {
        if name.eq_ignore_ascii_case("content-type") || name.eq_ignore_ascii_case("cache-control") {
            return Err(ForgeError::new(
                ERR_HTTP_INVALID_HEADER,
                format!(
                    "SseStreamResponse manages '{name}' automatically and forbids overriding it"
                ),
            )
            .with_context(name));
        }
        let header_name = HeaderName::from_bytes(name.as_bytes()).map_err(|err| {
            ForgeError::new(
                ERR_HTTP_INVALID_HEADER,
                format!("invalid HTTP header name '{name}'"),
            )
            .with_context(name)
            .with_source(err)
        })?;
        let header_value = HeaderValue::from_str(value).map_err(|err| {
            ForgeError::new(
                ERR_HTTP_INVALID_HEADER,
                format!("invalid HTTP header value for '{name}'"),
            )
            .with_context(name)
            .with_source(err)
        })?;
        self.extra_headers.push((header_name, header_value));
        Ok(self)
    }

    /// Returns the buffered [`SseEvent`] frames.
    pub fn events(&self) -> &[SseEvent] {
        &self.events
    }

    /// Returns the number of buffered SSE frames.
    pub const fn len(&self) -> usize {
        self.events.len()
    }

    /// Returns `true` if no SSE frames have been added yet.
    pub const fn is_empty(&self) -> bool {
        self.events.is_empty()
    }

    /// Renders all buffered frames into a wire-compliant `text/event-stream` string.
    pub fn render(&self) -> String {
        let mut out = String::new();
        for evt in &self.events {
            out.push_str(&evt.format_frame());
        }
        out
    }

    /// Converts this [`SseStreamResponse`] into an [`HttpResponse`] with status
    /// `200 OK`, `Content-Type: text/event-stream; charset=utf-8`,
    /// `Cache-Control: no-cache`, and accurate `Content-Length`.
    pub fn into_response(self) -> HttpResponse {
        let body = self.render();
        let body_len = body.len();
        let mut resp = HttpResponse::new(StatusCode::OK)
            .with_header(
                header::CONTENT_TYPE,
                HeaderValue::from_static(CONTENT_TYPE_EVENT_STREAM),
            )
            .with_header(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));

        if let Ok(len_val) = HeaderValue::from_str(&body_len.to_string()) {
            resp.headers_mut().insert(header::CONTENT_LENGTH, len_val);
        }

        for (name, value) in self.extra_headers {
            resp.headers_mut().insert(name, value);
        }

        resp.set_body(body);
        resp
    }

    /// Alias for [`Self::into_response`].
    pub fn into_http_response(self) -> HttpResponse {
        self.into_response()
    }
}

impl From<SseStreamResponse> for HttpResponse {
    fn from(value: SseStreamResponse) -> Self {
        value.into_response()
    }
}

#[cfg(test)]
mod tests {
    use forge_http::{ERR_HTTP_INVALID_SSE, parse_sse_stream};
    use serde_json::json;

    use super::*;

    #[test]
    fn builds_valid_sse_response_with_multiline_data_and_roundtrips_parser() -> Result<()> {
        let resp = SseStreamResponse::new()
            .keep_alive()
            .try_event_full(
                Some("evt-100"),
                Some("inventory.changed"),
                Some(2000),
                "first line\nsecond line\r\nthird line",
            )?
            .try_json_event(
                Some("evt-101"),
                Some("heartbeat"),
                None,
                &json!({ "ok": true, "seq": 2 }),
            )?
            .try_with_header("x-accel-buffering", "no")?
            .into_response();

        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.header("content-type"), Some(CONTENT_TYPE_EVENT_STREAM));
        assert_eq!(resp.header("cache-control"), Some("no-cache"));
        assert_eq!(resp.header("x-accel-buffering"), Some("no"));

        let parsed = parse_sse_stream(resp.body(), 64 * 1024)?;
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].id(), Some("evt-100"));
        assert_eq!(parsed[0].event_type(), Some("inventory.changed"));
        assert_eq!(parsed[0].retry_ms(), Some(2000));
        assert_eq!(parsed[0].data_str(), "first line\nsecond line\nthird line");
        assert_eq!(parsed[1].id(), Some("evt-101"));
        assert_eq!(parsed[1].event_type(), Some("heartbeat"));
        assert_eq!(
            parsed[1].json_data::<serde_json::Value>()?,
            json!({ "ok": true, "seq": 2 })
        );
        Ok(())
    }

    #[test]
    fn rejects_control_field_injection_and_protected_header_overrides() {
        assert!(matches!(
            SseStreamResponse::new().try_event("bad\nevent: forged", "hello"),
            Err(ref e) if e.code() == ERR_HTTP_INVALID_SSE
        ));
        assert!(matches!(
            SseStreamResponse::new().try_event_full(Some("id\r\ninjected"), None, None, "x"),
            Err(ref e) if e.code() == ERR_HTTP_INVALID_SSE
        ));
        assert!(matches!(
            SseStreamResponse::new().try_with_header("content-type", "text/plain"),
            Err(ref e) if e.code() == ERR_HTTP_INVALID_HEADER
        ));
        assert!(matches!(
            SseStreamResponse::new().try_with_header("cache-control", "public"),
            Err(ref e) if e.code() == ERR_HTTP_INVALID_HEADER
        ));
    }
}
