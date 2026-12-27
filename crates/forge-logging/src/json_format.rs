//! Redacted structured JSON log line formatting with trace correlation metadata.
//!
//! Produces RFC 8259 compliant single-line JSON log records including optional
//! `service`, `trace_id`, and `span_id` correlation fields while automatically
//! redacting sensitive field keys (case-insensitively matching `password`,
//! `secret`, `token`, `authorization`, `api_key`, `api-key`, and `cookie`) to
//! [`REDACTED_VALUE`] (`"[REDACTED]"`).

use core::fmt::Write as _;
use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::CapturedLog;

/// Replacement string substituted for sensitive structured log field values.
pub const REDACTED_VALUE: &str = "[REDACTED]";

const SENSITIVE_LOG_KEY_MARKERS: [&str; 7] = [
    "password",
    "secret",
    "token",
    "authorization",
    "api_key",
    "api-key",
    "cookie",
];

/// Returns `true` if `key` matches any sensitive log field marker (`password`,
/// `secret`, `token`, `authorization`, `api_key`, `api-key`, or `cookie`),
/// matched ASCII case-insensitively.
pub fn is_sensitive_log_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    SENSITIVE_LOG_KEY_MARKERS
        .iter()
        .any(|marker| lower.contains(marker))
}

/// Returns a cloned map of `fields` where every sensitive key's value has been
/// replaced with [`REDACTED_VALUE`].
pub fn redact_log_fields(fields: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    fields
        .iter()
        .map(|(k, v)| {
            let value = if is_sensitive_log_key(k) {
                REDACTED_VALUE.to_owned()
            } else {
                v.clone()
            };
            (k.clone(), value)
        })
        .collect()
}

/// Correlation metadata attached to a formatted structured JSON log line.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogCorrelation {
    /// Distributed trace identifier (for example a W3C 32-hex `trace_id`).
    pub trace_id: Option<String>,
    /// Active span identifier (for example a W3C 16-hex `span_id`).
    pub span_id: Option<String>,
    /// Logical service name producing the log event.
    pub service: Option<String>,
}

impl LogCorrelation {
    /// Creates an empty [`LogCorrelation`] with no metadata set.
    pub const fn new() -> Self {
        Self {
            trace_id: None,
            span_id: None,
            service: None,
        }
    }

    /// Sets the `trace_id` correlation field.
    #[must_use]
    pub fn with_trace_id(mut self, trace_id: impl Into<String>) -> Self {
        self.trace_id = Some(trace_id.into());
        self
    }

    /// Sets the `span_id` correlation field.
    #[must_use]
    pub fn with_span_id(mut self, span_id: impl Into<String>) -> Self {
        self.span_id = Some(span_id.into());
        self
    }

    /// Sets the `service` correlation field.
    #[must_use]
    pub fn with_service(mut self, service: impl Into<String>) -> Self {
        self.service = Some(service.into());
        self
    }
}

/// Formats `entry` and `correlation` metadata as a single-line RFC 8259 JSON
/// object with automatic case-insensitive secret redaction on all structured
/// field keys.
///
/// Any field key containing `password`, `secret`, `token`, `authorization`,
/// `api_key`, `api-key`, or `cookie` (case-insensitive) has its value replaced
/// by `"[REDACTED]"`.
pub fn format_json_log_line(entry: &CapturedLog, correlation: &LogCorrelation) -> String {
    let mut out = String::with_capacity(128);
    out.push('{');

    write_json_kv(&mut out, "level", entry.level.as_str(), true);
    write_json_kv(&mut out, "target", &entry.target, false);
    write_json_kv(&mut out, "message", &entry.message, false);

    if let Some(service) = &correlation.service {
        write_json_kv(&mut out, "service", service, false);
    }
    if let Some(trace_id) = &correlation.trace_id {
        write_json_kv(&mut out, "trace_id", trace_id, false);
    }
    if let Some(span_id) = &correlation.span_id {
        write_json_kv(&mut out, "span_id", span_id, false);
    }

    out.push_str(",\"fields\":{");
    let redacted = redact_log_fields(&entry.fields);
    for (idx, (key, value)) in redacted.iter().enumerate() {
        write_json_kv(&mut out, key, value, idx == 0);
    }
    out.push_str("}}");
    out
}

fn write_json_kv(out: &mut String, key: &str, value: &str, first: bool) {
    if !first {
        out.push(',');
    }
    push_json_string(out, key);
    out.push(':');
    push_json_string(out, value);
}

fn push_json_string(out: &mut String, input: &str) {
    out.push('"');
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}
