//! W3C Trace Context linked span ring-buffer and deterministic JSON exporter.
//!
//! Provides a bounded, thread-safe, zero-unsafe [`InMemorySpanExporter`] backed
//! by a fixed-capacity ring buffer so long-running services never suffer
//! unbounded trace memory growth, together with [`SpanRecord`] linked directly
//! to [`W3cTraceParent`] and RFC 8259 compliant [`InMemorySpanExporter::export_json`].

use core::fmt::{self, Write as _};
use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex, PoisonError};

use forge_foundation::{ErrorCode, ErrorDomain, ForgeError, Result};
use serde::{Deserialize, Serialize};

use crate::redaction::TelemetryRedactor;
use crate::w3c::W3cTraceParent;

/// Error code returned when constructing an invalid span record or span
/// exporter configuration.
pub const ERR_INVALID_SPAN_EXPORT: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 506);

/// Default maximum number of finished spans retained by [`InMemorySpanExporter`].
pub const DEFAULT_MAX_SPANS: usize = 1024;

/// Completion status of an exported trace span.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum SpanStatus {
    /// Span status was not explicitly set.
    #[default]
    Unset,
    /// Span operation completed successfully.
    Ok,
    /// Span operation failed with a diagnostic error description.
    Error(String),
}

impl SpanStatus {
    /// Returns the canonical uppercase status code (`"UNSET"`, `"OK"`, or
    /// `"ERROR"`).
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Unset => "UNSET",
            Self::Ok => "OK",
            Self::Error(_) => "ERROR",
        }
    }

    /// Returns the error description when this status is [`Self::Error`].
    pub fn message(&self) -> Option<&str> {
        match self {
            Self::Error(msg) => Some(msg.as_str()),
            Self::Unset | Self::Ok => None,
        }
    }
}

/// Owned, W3C-linked trace span record exported by [`InMemorySpanExporter`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpanRecord {
    /// 32-character lowercase hex W3C Trace Context `trace_id`.
    pub trace_id: String,
    /// 16-character lowercase hex W3C span identifier.
    pub span_id: String,
    /// Optional 16-character lowercase hex parent span identifier.
    pub parent_span_id: Option<String>,
    /// Logical operation name of the span.
    pub name: String,
    /// Span start timestamp in nanoseconds since the Unix epoch.
    pub start_unix_ns: u64,
    /// Span duration in nanoseconds.
    pub duration_ns: u64,
    /// Completion status of the span.
    pub status: SpanStatus,
    /// Deterministic sorted key-value attributes attached to the span.
    pub attributes: BTreeMap<String, String>,
}

impl SpanRecord {
    /// Constructs a validated [`SpanRecord`] with explicit W3C identifiers.
    ///
    /// # Errors
    ///
    /// Returns [`crate::w3c::ERR_INVALID_TRACE_CONTEXT`] if `trace_id`,
    /// `span_id`, or `parent_span_id` fails W3C Trace Context validation, or
    /// [`ERR_INVALID_SPAN_EXPORT`] if `name` is blank.
    pub fn new(
        trace_id: impl Into<String>,
        span_id: impl Into<String>,
        parent_span_id: Option<String>,
        name: impl Into<String>,
        start_unix_ns: u64,
        duration_ns: u64,
    ) -> Result<Self> {
        let trace_id = trace_id.into();
        let span_id = span_id.into();
        let name = name.into();
        if name.trim().is_empty() {
            return Err(ForgeError::new(
                ERR_INVALID_SPAN_EXPORT,
                "span record name must not be empty",
            ));
        }

        // Validate W3C trace_id and span_id format and non-zero invariants.
        let validated = W3cTraceParent::new(trace_id, span_id, true)?;
        if let Some(parent_id) = &parent_span_id {
            let _ = validated.new_child_span(parent_id.clone())?;
        }

        Ok(Self {
            trace_id: validated.trace_id().to_owned(),
            span_id: validated.parent_id().to_owned(),
            parent_span_id,
            name,
            start_unix_ns,
            duration_ns,
            status: SpanStatus::Unset,
            attributes: BTreeMap::new(),
        })
    }

    /// Constructs a [`SpanRecord`] directly from a [`W3cTraceParent`] representing
    /// this span's active context (`trace_id` and `span_id`) and an optional
    /// `parent_span_id`.
    ///
    /// # Errors
    ///
    /// Returns [`crate::w3c::ERR_INVALID_TRACE_CONTEXT`] if `parent_span_id` is
    /// malformed, or [`ERR_INVALID_SPAN_EXPORT`] if `name` is blank.
    pub fn from_trace_parent(
        current: &W3cTraceParent,
        parent_span_id: Option<&str>,
        name: impl Into<String>,
        start_unix_ns: u64,
        duration_ns: u64,
    ) -> Result<Self> {
        Self::new(
            current.trace_id(),
            current.parent_id(),
            parent_span_id.map(ToOwned::to_owned),
            name,
            start_unix_ns,
            duration_ns,
        )
    }

    /// Constructs a child [`SpanRecord`] linked to an incoming parent
    /// [`W3cTraceParent`], inheriting `parent.trace_id()` and setting
    /// `parent_span_id` to `Some(parent.parent_id())`.
    ///
    /// # Errors
    ///
    /// Returns [`crate::w3c::ERR_INVALID_TRACE_CONTEXT`] if `child_span_id` is
    /// invalid, or [`ERR_INVALID_SPAN_EXPORT`] if `name` is blank.
    pub fn new_child_of(
        parent: &W3cTraceParent,
        child_span_id: impl Into<String>,
        name: impl Into<String>,
        start_unix_ns: u64,
        duration_ns: u64,
    ) -> Result<Self> {
        let child = parent.new_child_span(child_span_id)?;
        Self::from_trace_parent(
            &child,
            Some(parent.parent_id()),
            name,
            start_unix_ns,
            duration_ns,
        )
    }

    /// Sets the span's [`SpanStatus`].
    #[must_use]
    pub fn with_status(mut self, status: SpanStatus) -> Self {
        self.status = status;
        self
    }

    /// Inserts a key-value attribute into the span's sorted attribute map.
    #[must_use]
    pub fn with_attribute(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.attributes.insert(key.into(), value.into());
        self
    }

    /// Inserts multiple key-value attributes into the span's sorted attribute
    /// map.
    #[must_use]
    pub fn with_attributes<K, V>(mut self, attrs: impl IntoIterator<Item = (K, V)>) -> Self
    where
        K: Into<String>,
        V: Into<String>,
    {
        for (k, v) in attrs {
            self.attributes.insert(k.into(), v.into());
        }
        self
    }

    /// Returns the end timestamp in nanoseconds since the Unix epoch
    /// (`start_unix_ns.saturating_add(duration_ns)`).
    pub const fn end_unix_ns(&self) -> u64 {
        self.start_unix_ns.saturating_add(self.duration_ns)
    }

    /// Converts this span's identity (`trace_id`, `span_id`) into a W3C
    /// [`W3cTraceParent`] header value with the given `sampled` flag.
    ///
    /// # Errors
    ///
    /// Returns [`crate::w3c::ERR_INVALID_TRACE_CONTEXT`] if either identifier
    /// was mutated into an invalid format.
    pub fn to_trace_parent(&self, sampled: bool) -> Result<W3cTraceParent> {
        W3cTraceParent::new(self.trace_id.clone(), self.span_id.clone(), sampled)
    }
}

#[derive(Debug)]
struct SpanRingBuffer {
    max_spans: usize,
    spans: VecDeque<SpanRecord>,
    dropped_spans: u64,
}

/// Bounded, thread-safe in-memory span ring-buffer and JSON trace exporter.
///
/// Retains at most `max_spans` most-recently recorded [`SpanRecord`]s. When full,
/// recording a new span evicts the oldest buffered span so memory usage stays
/// strictly bounded.
#[derive(Clone)]
pub struct InMemorySpanExporter {
    inner: Arc<Mutex<SpanRingBuffer>>,
}

impl Default for InMemorySpanExporter {
    fn default() -> Self {
        Self {
            inner: Arc::new(Mutex::new(SpanRingBuffer {
                max_spans: DEFAULT_MAX_SPANS,
                spans: VecDeque::with_capacity(DEFAULT_MAX_SPANS.min(64)),
                dropped_spans: 0,
            })),
        }
    }
}

impl InMemorySpanExporter {
    /// Creates a bounded [`InMemorySpanExporter`] retaining at most `max_spans`
    /// spans.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_INVALID_SPAN_EXPORT`] if `max_spans == 0`.
    pub fn new(max_spans: usize) -> Result<Self> {
        if max_spans == 0 {
            return Err(ForgeError::new(
                ERR_INVALID_SPAN_EXPORT,
                "InMemorySpanExporter max_spans must be at least 1",
            ));
        }
        Ok(Self {
            inner: Arc::new(Mutex::new(SpanRingBuffer {
                max_spans,
                spans: VecDeque::with_capacity(max_spans.min(64)),
                dropped_spans: 0,
            })),
        })
    }

    /// Returns the configured ring-buffer capacity.
    pub fn max_spans(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .max_spans
    }

    /// Returns the number of spans currently buffered.
    pub fn len(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .spans
            .len()
    }

    /// Returns `true` if no spans are currently buffered.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Returns the number of oldest spans evicted due to ring-buffer capacity
    /// limits since creation or the last [`Self::clear`].
    pub fn dropped_spans(&self) -> u64 {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .dropped_spans
    }

    /// Appends `span` to the bounded ring buffer, evicting the oldest span if
    /// already at [`Self::max_spans`].
    pub fn record(&self, span: SpanRecord) {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if guard.spans.len() >= guard.max_spans {
            let _ = guard.spans.pop_front();
            guard.dropped_spans = guard.dropped_spans.saturating_add(1);
        }
        guard.spans.push_back(span);
    }

    /// Returns a cloned snapshot of all currently buffered spans in oldest-to-
    /// newest recording order.
    pub fn snapshot(&self) -> Vec<SpanRecord> {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .spans
            .iter()
            .cloned()
            .collect()
    }

    /// Clears all buffered spans and resets the dropped-span counter.
    pub fn clear(&self) {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        guard.spans.clear();
        guard.dropped_spans = 0;
    }

    /// Redacts sensitive attributes using `redactor` before recording `span` into the
    /// bounded ring buffer.
    pub fn record_redacted(&self, mut span: SpanRecord, redactor: &TelemetryRedactor) {
        let _ = redactor.redact_attributes_in_place(&mut span.attributes);
        self.record(span);
    }

    /// Serializes the buffered spans into a clean, deterministic RFC 8259 JSON
    /// trace payload after applying `redactor` to every span's attributes.
    pub fn export_redacted_json(&self, redactor: &TelemetryRedactor) -> String {
        let (max_spans, dropped_spans, spans) = {
            let guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            (
                guard.max_spans,
                guard.dropped_spans,
                guard
                    .spans
                    .iter()
                    .map(|span| redactor.redact_span(span))
                    .collect::<Vec<_>>(),
            )
        };
        render_spans_json(max_spans, dropped_spans, &spans)
    }

    /// Serializes the buffered spans into a clean, deterministic RFC 8259 JSON
    /// trace payload.
    pub fn export_json(&self) -> String {
        let (max_spans, dropped_spans, spans) = {
            let guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            (
                guard.max_spans,
                guard.dropped_spans,
                guard.spans.iter().cloned().collect::<Vec<_>>(),
            )
        };
        render_spans_json(max_spans, dropped_spans, &spans)
    }
}

impl fmt::Debug for InMemorySpanExporter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        f.debug_struct("InMemorySpanExporter")
            .field("max_spans", &guard.max_spans)
            .field("buffered_spans", &guard.spans.len())
            .field("dropped_spans", &guard.dropped_spans)
            .finish()
    }
}

fn render_spans_json(max_spans: usize, dropped_spans: u64, spans: &[SpanRecord]) -> String {
    let mut out = String::new();
    out.push_str("{\n");
    out.push_str("  \"schema\": \"forge.trace.v1\",\n");
    let _ = writeln!(out, "  \"max_spans\": {max_spans},");
    let _ = writeln!(out, "  \"span_count\": {},", spans.len());
    let _ = writeln!(out, "  \"dropped_spans\": {dropped_spans},");
    if spans.is_empty() {
        out.push_str("  \"spans\": []\n");
    } else {
        out.push_str("  \"spans\": [\n");
        for (idx, span) in spans.iter().enumerate() {
            write_span_json(span, &mut out);
            if idx + 1 < spans.len() {
                out.push(',');
            }
            out.push('\n');
        }
        out.push_str("  ]\n");
    }
    out.push_str("}\n");
    out
}

fn write_span_json(span: &SpanRecord, out: &mut String) {
    out.push_str("    {\n");
    out.push_str("      \"trace_id\": ");
    push_json_string(&span.trace_id, out);
    out.push_str(",\n");

    out.push_str("      \"span_id\": ");
    push_json_string(&span.span_id, out);
    out.push_str(",\n");

    out.push_str("      \"parent_span_id\": ");
    match &span.parent_span_id {
        Some(parent) => push_json_string(parent, out),
        None => out.push_str("null"),
    }
    out.push_str(",\n");

    out.push_str("      \"name\": ");
    push_json_string(&span.name, out);
    out.push_str(",\n");

    let _ = writeln!(out, "      \"start_unix_ns\": {},", span.start_unix_ns);
    let _ = writeln!(out, "      \"duration_ns\": {},", span.duration_ns);
    let _ = writeln!(out, "      \"end_unix_ns\": {},", span.end_unix_ns());

    out.push_str("      \"status\": {\n");
    out.push_str("        \"code\": ");
    push_json_string(span.status.code(), out);
    if let Some(msg) = span.status.message() {
        out.push_str(",\n        \"message\": ");
        push_json_string(msg, out);
        out.push('\n');
    } else {
        out.push('\n');
    }
    out.push_str("      },\n");

    if span.attributes.is_empty() {
        out.push_str("      \"attributes\": {}\n");
    } else {
        out.push_str("      \"attributes\": {\n");
        let total = span.attributes.len();
        for (idx, (k, v)) in span.attributes.iter().enumerate() {
            out.push_str("        ");
            push_json_string(k, out);
            out.push_str(": ");
            push_json_string(v, out);
            if idx + 1 < total {
                out.push(',');
            }
            out.push('\n');
        }
        out.push_str("      }\n");
    }
    out.push_str("    }");
}

fn push_json_string(input: &str, out: &mut String) {
    out.push('"');
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            other => out.push(other),
        }
    }
    out.push('"');
}

#[cfg(test)]
mod tests {
    use serde_json::Value;

    use super::*;
    use crate::w3c::ERR_INVALID_TRACE_CONTEXT;

    #[test]
    fn ring_buffer_evicts_oldest_spans_and_exports_valid_w3c_linked_json() -> Result<()> {
        let exporter = InMemorySpanExporter::new(2)?;
        assert_eq!(exporter.max_spans(), 2);
        assert!(exporter.is_empty());

        let root_ctx =
            W3cTraceParent::parse("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")?;

        let root_span = SpanRecord::from_trace_parent(&root_ctx, None, "root-op", 1_000, 500)?
            .with_status(SpanStatus::Ok)
            .with_attribute("http.method", "GET");

        let child_span =
            SpanRecord::new_child_of(&root_ctx, "b7ad6b7169203331", "db.query", 1_100, 250)?
                .with_status(SpanStatus::Error("timeout \"5s\" \\ retry\nnow".to_owned()))
                .with_attributes([("z.key", "last"), ("a.key", "first\twith\x01ctrl")]);

        let third_span =
            SpanRecord::new_child_of(&root_ctx, "1111222233334444", "cache.get", 1_400, 50)?
                .with_status(SpanStatus::Unset);

        exporter.record(root_span);
        exporter.record(child_span.clone());
        exporter.record(third_span);

        // Capacity is 2, so `root-op` was evicted.
        assert_eq!(exporter.len(), 2);
        assert_eq!(exporter.dropped_spans(), 1);
        let snap = exporter.snapshot();
        assert_eq!(snap.len(), 2);
        assert_eq!(snap[0].name, "db.query");
        assert_eq!(snap[0].trace_id, root_ctx.trace_id());
        assert_eq!(snap[0].span_id, "b7ad6b7169203331");
        assert_eq!(snap[0].parent_span_id.as_deref(), Some("00f067aa0ba902b7"));
        assert_eq!(snap[0].end_unix_ns(), 1_350);
        assert_eq!(
            child_span.to_trace_parent(true)?.to_header_value(),
            "00-4bf92f3577b34da6a3ce929d0e0e4736-b7ad6b7169203331-01"
        );
        assert_eq!(snap[1].name, "cache.get");

        let json_text = exporter.export_json();
        let parsed: Value = serde_json::from_str(&json_text)
            .map_err(|err| ForgeError::new(ERR_INVALID_SPAN_EXPORT, err.to_string()))?;
        assert_eq!(parsed["schema"], "forge.trace.v1");
        assert_eq!(parsed["max_spans"], 2);
        assert_eq!(parsed["span_count"], 2);
        assert_eq!(parsed["dropped_spans"], 1);
        assert_eq!(parsed["spans"][0]["trace_id"], root_ctx.trace_id());
        assert_eq!(parsed["spans"][0]["span_id"], "b7ad6b7169203331");
        assert_eq!(parsed["spans"][0]["parent_span_id"], "00f067aa0ba902b7");
        assert_eq!(parsed["spans"][0]["status"]["code"], "ERROR");
        assert_eq!(
            parsed["spans"][0]["status"]["message"],
            "timeout \"5s\" \\ retry\nnow"
        );
        assert_eq!(
            parsed["spans"][0]["attributes"]["a.key"],
            "first\twith\x01ctrl"
        );
        assert_eq!(parsed["spans"][0]["attributes"]["z.key"], "last");
        assert_eq!(parsed["spans"][1]["status"]["code"], "UNSET");
        assert!(parsed["spans"][1]["status"].get("message").is_none());

        // Attributes appear in deterministic sorted key order in raw JSON.
        let pos_a = json_text.find("\"a.key\"");
        let pos_z = json_text.find("\"z.key\"");
        assert!(pos_a < pos_z);

        exporter.clear();
        assert!(exporter.is_empty());
        assert_eq!(exporter.dropped_spans(), 0);
        let empty_json: Value = serde_json::from_str(&exporter.export_json())
            .map_err(|err| ForgeError::new(ERR_INVALID_SPAN_EXPORT, err.to_string()))?;
        assert_eq!(empty_json["span_count"], 0);
        assert_eq!(empty_json["spans"], Value::Array(Vec::new()));
        Ok(())
    }

    #[test]
    fn rejects_zero_capacity_and_invalid_span_metadata() {
        assert_eq!(
            InMemorySpanExporter::new(0).err().map(|e| e.code()),
            Some(ERR_INVALID_SPAN_EXPORT)
        );
        assert_eq!(
            SpanRecord::new(
                "4bf92f3577b34da6a3ce929d0e0e4736",
                "00f067aa0ba902b7",
                None,
                "   ",
                0,
                10
            )
            .err()
            .map(|e| e.code()),
            Some(ERR_INVALID_SPAN_EXPORT)
        );
        assert_eq!(
            SpanRecord::new(
                "00000000000000000000000000000000",
                "00f067aa0ba902b7",
                None,
                "bad-trace",
                0,
                10
            )
            .err()
            .map(|e| e.code()),
            Some(ERR_INVALID_TRACE_CONTEXT)
        );
        assert_eq!(
            SpanRecord::new(
                "4bf92f3577b34da6a3ce929d0e0e4736",
                "00f067aa0ba902b7",
                Some("0000000000000000".to_owned()),
                "bad-parent",
                0,
                10
            )
            .err()
            .map(|e| e.code()),
            Some(ERR_INVALID_TRACE_CONTEXT)
        );
    }
}
