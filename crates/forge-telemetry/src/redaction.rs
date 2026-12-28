//! Sensitive span-attribute redaction for in-memory and OTLP/JSON v1 trace exports.
//!
//! [`TelemetryRedactor`] and [`redact_span_attributes`] scrub values whose attribute keys
//! match sensitive credential/secret keywords (case-insensitive substring match for
//! `password`, `secret`, `token`, `authorization`, `cookie`, `api_key`, `apikey`,
//! `credential`, `private_key`) to `"[REDACTED]"` before spans leave the process.

use std::collections::BTreeMap;

use crate::otlp::{OtlpResource, export_otlp_traces_json};
use crate::span_export::{InMemorySpanExporter, SpanRecord};

/// Default replacement string written in place of redacted attribute values.
pub const DEFAULT_REDACTED_VALUE: &str = "[REDACTED]";

/// Default case-insensitive attribute key substrings considered sensitive.
pub const DEFAULT_SENSITIVE_KEY_PATTERNS: &[&str] = &[
    "password",
    "secret",
    "token",
    "authorization",
    "cookie",
    "api_key",
    "apikey",
    "credential",
    "private_key",
];

/// Configurable sensitive-attribute scrubber for trace spans and OTLP/JSON v1 exports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TelemetryRedactor {
    sensitive_patterns_lower: Vec<String>,
    replacement: String,
}

impl Default for TelemetryRedactor {
    fn default() -> Self {
        Self::new()
    }
}

impl TelemetryRedactor {
    /// Creates a [`TelemetryRedactor`] configured with [`DEFAULT_SENSITIVE_KEY_PATTERNS`]
    /// and [`DEFAULT_REDACTED_VALUE`] (`"[REDACTED]"`).
    pub fn new() -> Self {
        Self {
            sensitive_patterns_lower: DEFAULT_SENSITIVE_KEY_PATTERNS
                .iter()
                .map(|p| p.to_ascii_lowercase())
                .collect(),
            replacement: String::from(DEFAULT_REDACTED_VALUE),
        }
    }

    /// Appends an additional case-insensitive sensitive key substring pattern.
    ///
    /// Empty patterns are ignored to avoid redacting every attribute unintentionally.
    #[must_use]
    pub fn with_pattern(mut self, pattern: impl Into<String>) -> Self {
        let lower = pattern.into().to_ascii_lowercase();
        if !lower.is_empty() && !self.sensitive_patterns_lower.contains(&lower) {
            self.sensitive_patterns_lower.push(lower);
        }
        self
    }

    /// Overrides the replacement string written for redacted attribute values.
    #[must_use]
    pub fn with_replacement(mut self, replacement: impl Into<String>) -> Self {
        self.replacement = replacement.into();
        self
    }

    /// Returns the active replacement value (defaults to `"[REDACTED]"`).
    pub fn replacement(&self) -> &str {
        &self.replacement
    }

    /// Returns the configured lowercase sensitive key substring patterns.
    pub fn patterns(&self) -> &[String] {
        &self.sensitive_patterns_lower
    }

    /// Returns `true` if `key` matches any configured sensitive substring pattern
    /// (case-insensitive).
    pub fn is_sensitive_key(&self, key: &str) -> bool {
        let lower = key.to_ascii_lowercase();
        self.sensitive_patterns_lower
            .iter()
            .any(|pattern| lower.contains(pattern.as_str()))
    }

    /// Returns a cloned attribute map with all sensitive keys scrubbed to
    /// [`Self::replacement`].
    pub fn redact_attributes(&self, attrs: &BTreeMap<String, String>) -> BTreeMap<String, String> {
        attrs
            .iter()
            .map(|(k, v)| {
                if self.is_sensitive_key(k) {
                    (k.clone(), self.replacement.clone())
                } else {
                    (k.clone(), v.clone())
                }
            })
            .collect()
    }

    /// Scrubs all sensitive attribute values in `attrs` in place, returning the number of
    /// attributes redacted.
    pub fn redact_attributes_in_place(&self, attrs: &mut BTreeMap<String, String>) -> usize {
        let mut count = 0_usize;
        for (key, value) in attrs.iter_mut() {
            if self.is_sensitive_key(key) {
                value.clone_from(&self.replacement);
                count += 1;
            }
        }
        count
    }

    /// Returns a cloned [`SpanRecord`] with all sensitive attributes redacted.
    pub fn redact_span(&self, span: &SpanRecord) -> SpanRecord {
        let mut cloned = span.clone();
        let _ = self.redact_attributes_in_place(&mut cloned.attributes);
        cloned
    }

    /// Returns cloned [`SpanRecord`]s with all sensitive attributes redacted.
    pub fn redact_spans(&self, spans: &[SpanRecord]) -> Vec<SpanRecord> {
        spans.iter().map(|span| self.redact_span(span)).collect()
    }

    /// Redacts `span` and records it into `exporter`.
    pub fn record_redacted(&self, exporter: &InMemorySpanExporter, mut span: SpanRecord) {
        let _ = self.redact_attributes_in_place(&mut span.attributes);
        exporter.record(span);
    }

    /// Redacts all spans and exports them as deterministic OTLP/JSON v1 `resourceSpans`.
    pub fn export_otlp_traces_json(
        &self,
        resource: &OtlpResource,
        scope_name: &str,
        spans: &[SpanRecord],
    ) -> String {
        let redacted = self.redact_spans(spans);
        export_otlp_traces_json(resource, scope_name, &redacted)
    }
}

/// Redacts sensitive span attributes using the default [`TelemetryRedactor`] rules
/// (case-insensitive substring match for `password`, `secret`, `token`, `authorization`,
/// `cookie`, `api_key`, `apikey`, `credential`, `private_key` -> `"[REDACTED]"`).
pub fn redact_span_attributes(attrs: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    TelemetryRedactor::new().redact_attributes(attrs)
}

/// Redacts all spans with `redactor` and renders deterministic OTLP/JSON v1
/// `resourceSpans` JSON.
pub fn export_redacted_otlp_traces_json(
    resource: &OtlpResource,
    scope_name: &str,
    spans: &[SpanRecord],
    redactor: &TelemetryRedactor,
) -> String {
    redactor.export_otlp_traces_json(resource, scope_name, spans)
}
