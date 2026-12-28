//! Structured logging and diagnostics foundation for FORGE Rust-native applications.
//!
//! `forge-logging` sits in Layer 1 (`crates/`) and builds on [`tracing`] and
//! [`tracing_subscriber`] to provide:
//!
//! - Serde-serializable [`LogLevel`], [`LogFormat`], and [`LogConfig`] types that
//!   bind directly from `forge-config` sections.
//! - Idempotent, panic-free subscriber installation via [`init_logging`].
//! - Deterministic in-memory event capture via [`LogCaptureLayer`],
//!   [`LogCaptureBuffer`], and [`CapturedLog`] for unit and integration tests using
//!   [`tracing::subscriber::with_default`].
//!
//! # Examples
//!
//! ```
//! use forge_logging::{LogCaptureLayer, LogLevel};
//! use tracing_subscriber::layer::SubscriberExt;
//!
//! let (layer, buffer) = LogCaptureLayer::new();
//! let subscriber = tracing_subscriber::registry().with(layer);
//!
//! tracing::subscriber::with_default(subscriber, || {
//!     tracing::info!(worker = "heartbeat", tick = 1_u64, "tick completed");
//! });
//!
//! let entries = buffer.entries();
//! assert_eq!(entries.len(), 1);
//! assert_eq!(entries[0].level, LogLevel::Info);
//! assert_eq!(entries[0].message, "tick completed");
//! assert_eq!(entries[0].fields.get("worker").map(String::as_str), Some("heartbeat"));
//! assert_eq!(entries[0].fields.get("tick").map(String::as_str), Some("1"));
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs)]

/// Structured JSON log line formatting with correlation metadata and secret redaction.
pub mod json_format;
/// Size-based rotating, secret-redacted NDJSON file sink.
pub mod rotating_sink;

use core::fmt;
use core::str::FromStr;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};

use forge_foundation::{ErrorCode, ErrorDomain, ForgeError, Result};
use serde::{Deserialize, Serialize};
use tracing::field::{Field, Visit};
use tracing::{Event, Level, Subscriber};
use tracing_subscriber::EnvFilter;
use tracing_subscriber::filter::LevelFilter;
use tracing_subscriber::layer::{Context, Layer, SubscriberExt};

pub use crate::json_format::{
    LogCorrelation, REDACTED_VALUE, format_json_log_line, is_sensitive_log_key, redact_log_fields,
};
pub use crate::rotating_sink::{
    ERR_LOG_SINK_IO, RotatingNdjsonSink, RotatingSinkConfig, RotatingSinkMetrics,
};

/// Error code for invalid logging filter directives or configuration.
pub const ERR_INVALID_LOG_CONFIG: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 200);

/// Severity level for structured log events.
///
/// Serializes and deserializes as lowercase strings (`"trace"`, `"debug"`,
/// `"info"`, `"warn"`, `"error"`) so it binds cleanly from `forge-config`.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "lowercase")]
pub enum LogLevel {
    /// Extremely verbose diagnostic trace events.
    Trace,
    /// Developer-focused debugging information.
    Debug,
    /// Normal operational lifecycle events.
    #[default]
    Info,
    /// Recoverable anomalies or degraded conditions.
    Warn,
    /// Failures requiring attention.
    Error,
}

impl LogLevel {
    /// Returns the canonical lowercase string name of this level.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Trace => "trace",
            Self::Debug => "debug",
            Self::Info => "info",
            Self::Warn => "warn",
            Self::Error => "error",
        }
    }

    /// Converts this level into the corresponding [`tracing::Level`].
    pub const fn to_tracing_level(self) -> Level {
        match self {
            Self::Trace => Level::TRACE,
            Self::Debug => Level::DEBUG,
            Self::Info => Level::INFO,
            Self::Warn => Level::WARN,
            Self::Error => Level::ERROR,
        }
    }

    /// Converts this level into a [`tracing_subscriber::filter::LevelFilter`].
    pub const fn to_level_filter(self) -> LevelFilter {
        match self {
            Self::Trace => LevelFilter::TRACE,
            Self::Debug => LevelFilter::DEBUG,
            Self::Info => LevelFilter::INFO,
            Self::Warn => LevelFilter::WARN,
            Self::Error => LevelFilter::ERROR,
        }
    }

    /// Converts a [`tracing::Level`] into [`LogLevel`].
    pub const fn from_tracing_level(level: Level) -> Self {
        match level {
            Level::TRACE => Self::Trace,
            Level::DEBUG => Self::Debug,
            Level::INFO => Self::Info,
            Level::WARN => Self::Warn,
            Level::ERROR => Self::Error,
        }
    }
}

impl fmt::Display for LogLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for LogLevel {
    type Err = ForgeError;

    fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "trace" => Ok(Self::Trace),
            "debug" => Ok(Self::Debug),
            "info" => Ok(Self::Info),
            "warn" | "warning" => Ok(Self::Warn),
            "error" => Ok(Self::Error),
            _ => Err(ForgeError::new(
                ERR_INVALID_LOG_CONFIG,
                format!("unrecognized log level '{s}'"),
            )
            .with_context(s)),
        }
    }
}

/// Output wire/rendering format for the global structured log subscriber.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogFormat {
    /// Single-line compact human-readable output.
    #[default]
    Compact,
    /// Multi-line pretty-printed output suited for interactive development.
    Pretty,
    /// Machine-readable newline-delimited JSON output.
    Json,
}

impl LogFormat {
    /// Returns the canonical lowercase string name of this format.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Compact => "compact",
            Self::Pretty => "pretty",
            Self::Json => "json",
        }
    }
}

impl fmt::Display for LogFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for LogFormat {
    type Err = ForgeError;

    fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "compact" => Ok(Self::Compact),
            "pretty" => Ok(Self::Pretty),
            "json" => Ok(Self::Json),
            _ => Err(ForgeError::new(
                ERR_INVALID_LOG_CONFIG,
                format!("unrecognized log format '{s}'"),
            )
            .with_context(s)),
        }
    }
}

const fn default_true() -> bool {
    true
}

/// Declarative configuration for initializing FORGE structured logging.
///
/// All fields have sensible defaults and support serde deserialization directly
/// from `forge-config` sections.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct LogConfig {
    /// Minimum default log level when `filter_directive` is not set.
    pub level: LogLevel,
    /// Output formatting style (`compact`, `pretty`, or `json`).
    pub format: LogFormat,
    /// Whether to include the Rust module target on emitted log lines.
    #[serde(default = "default_true")]
    pub with_target: bool,
    /// Whether to emit ANSI color escape codes.
    pub with_ansi: bool,
    /// Optional explicit `tracing_subscriber::EnvFilter` directive string
    /// (for example `"forge_hosting=debug,info"`).
    pub filter_directive: Option<String>,
}

impl Default for LogConfig {
    fn default() -> Self {
        Self {
            level: LogLevel::Info,
            format: LogFormat::Compact,
            with_target: true,
            with_ansi: false,
            filter_directive: None,
        }
    }
}

impl LogConfig {
    /// Creates a [`LogConfig`] with default settings (`Info`, `Compact`).
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the minimum [`LogLevel`].
    #[must_use]
    pub const fn with_level(mut self, level: LogLevel) -> Self {
        self.level = level;
        self
    }

    /// Sets the [`LogFormat`].
    #[must_use]
    pub const fn with_format(mut self, format: LogFormat) -> Self {
        self.format = format;
        self
    }

    /// Controls whether event targets are rendered.
    #[must_use]
    pub const fn with_target(mut self, with_target: bool) -> Self {
        self.with_target = with_target;
        self
    }

    /// Controls whether ANSI escape codes are rendered.
    #[must_use]
    pub const fn with_ansi(mut self, with_ansi: bool) -> Self {
        self.with_ansi = with_ansi;
        self
    }

    /// Sets an explicit `EnvFilter` directive overriding `level`.
    #[must_use]
    pub fn with_filter_directive(mut self, directive: impl Into<String>) -> Self {
        self.filter_directive = Some(directive.into());
        self
    }

    fn build_env_filter(&self) -> Result<EnvFilter> {
        match &self.filter_directive {
            Some(directive) => EnvFilter::try_new(directive).map_err(|err| {
                ForgeError::new(
                    ERR_INVALID_LOG_CONFIG,
                    format!("invalid log filter directive '{directive}'"),
                )
                .with_context(directive.clone())
                .with_source(err)
            }),
            None => Ok(EnvFilter::new(self.level.as_str())),
        }
    }
}

/// Initializes the global `tracing` subscriber according to `config`.
///
/// Initialization is idempotent and panic-free: if a global subscriber is already
/// installed in the current process, `Ok(())` is returned without modifying it.
/// Invalid filter directives in `config` are still validated and reported as a
/// structured [`ForgeError`] under [`ErrorDomain::Foundation`].
///
/// # Errors
///
/// Returns [`ERR_INVALID_LOG_CONFIG`] if `config.filter_directive` cannot be parsed.
pub fn init_logging(config: &LogConfig) -> Result<()> {
    let filter = config.build_env_filter()?;

    match config.format {
        LogFormat::Compact => {
            let layer = tracing_subscriber::fmt::layer()
                .compact()
                .with_target(config.with_target)
                .with_ansi(config.with_ansi);
            let subscriber = tracing_subscriber::registry().with(filter).with(layer);
            let _ = tracing::subscriber::set_global_default(subscriber);
        }
        LogFormat::Pretty => {
            let layer = tracing_subscriber::fmt::layer()
                .pretty()
                .with_target(config.with_target)
                .with_ansi(config.with_ansi);
            let subscriber = tracing_subscriber::registry().with(filter).with(layer);
            let _ = tracing::subscriber::set_global_default(subscriber);
        }
        LogFormat::Json => {
            let layer = tracing_subscriber::fmt::layer()
                .json()
                .with_target(config.with_target)
                .with_ansi(config.with_ansi);
            let subscriber = tracing_subscriber::registry().with(filter).with(layer);
            let _ = tracing::subscriber::set_global_default(subscriber);
        }
    }

    Ok(())
}

/// A single structured log event captured in memory by [`LogCaptureLayer`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapturedLog {
    /// Severity level of the captured event.
    pub level: LogLevel,
    /// Rust target path (typically module path) of the captured event.
    pub target: String,
    /// Primary formatted message field of the event, if present.
    pub message: String,
    /// Additional structured key-value fields attached to the event.
    pub fields: BTreeMap<String, String>,
}

/// Thread-safe handle to the in-memory log buffer populated by [`LogCaptureLayer`].
#[derive(Debug, Clone, Default)]
pub struct LogCaptureBuffer {
    entries: Arc<Mutex<Vec<CapturedLog>>>,
}

impl LogCaptureBuffer {
    /// Returns a cloned snapshot of all captured log entries in emission order.
    pub fn entries(&self) -> Vec<CapturedLog> {
        self.entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Returns the number of currently captured log entries.
    pub fn len(&self) -> usize {
        self.entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    /// Returns `true` if no log entries have been captured yet.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Clears all previously captured entries from the buffer.
    pub fn clear(&self) {
        self.entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
    }

    /// Returns `true` if any captured entry's message contains `needle`.
    pub fn contains_message(&self, needle: &str) -> bool {
        self.entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .any(|entry| entry.message.contains(needle))
    }

    fn push(&self, entry: CapturedLog) {
        self.entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(entry);
    }
}

/// In-memory [`tracing_subscriber::Layer`] for deterministic log assertions in tests.
#[derive(Debug, Clone)]
pub struct LogCaptureLayer {
    buffer: LogCaptureBuffer,
    min_level: LogLevel,
}

impl LogCaptureLayer {
    /// Creates a new [`LogCaptureLayer`] capturing events at [`LogLevel::Trace`] and
    /// above, returning the layer and its shared [`LogCaptureBuffer`].
    pub fn new() -> (Self, LogCaptureBuffer) {
        Self::with_min_level(LogLevel::Trace)
    }

    /// Creates a new [`LogCaptureLayer`] capturing events at or above `min_level`.
    pub fn with_min_level(min_level: LogLevel) -> (Self, LogCaptureBuffer) {
        let buffer = LogCaptureBuffer::default();
        let layer = Self {
            buffer: buffer.clone(),
            min_level,
        };
        (layer, buffer)
    }

    /// Returns a cloned handle to this layer's [`LogCaptureBuffer`].
    pub fn buffer(&self) -> LogCaptureBuffer {
        self.buffer.clone()
    }
}

impl<S: Subscriber> Layer<S> for LogCaptureLayer {
    fn on_event(&self, event: &Event<'_>, _ctx: Context<'_, S>) {
        let metadata = event.metadata();
        let level = LogLevel::from_tracing_level(*metadata.level());
        if level < self.min_level {
            return;
        }

        let mut visitor = FieldCollector::default();
        event.record(&mut visitor);

        self.buffer.push(CapturedLog {
            level,
            target: metadata.target().to_owned(),
            message: visitor.message,
            fields: visitor.fields,
        });
    }
}

#[derive(Default)]
pub(crate) struct FieldCollector {
    pub(crate) message: String,
    pub(crate) fields: BTreeMap<String, String>,
}

impl FieldCollector {
    fn record_pair(&mut self, name: &str, value: String) {
        if name == "message" {
            self.message = value;
        } else {
            self.fields.insert(name.to_owned(), value);
        }
    }
}

impl Visit for FieldCollector {
    fn record_f64(&mut self, field: &Field, value: f64) {
        self.record_pair(field.name(), value.to_string());
    }

    fn record_i64(&mut self, field: &Field, value: i64) {
        self.record_pair(field.name(), value.to_string());
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        self.record_pair(field.name(), value.to_string());
    }

    fn record_i128(&mut self, field: &Field, value: i128) {
        self.record_pair(field.name(), value.to_string());
    }

    fn record_u128(&mut self, field: &Field, value: u128) {
        self.record_pair(field.name(), value.to_string());
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        self.record_pair(field.name(), value.to_string());
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        self.record_pair(field.name(), value.to_owned());
    }

    fn record_error(&mut self, field: &Field, value: &(dyn std::error::Error + 'static)) {
        self.record_pair(field.name(), value.to_string());
    }

    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        self.record_pair(field.name(), format!("{value:?}"));
    }
}

/// Runs closure `f` with a thread-local [`LogCaptureLayer`] installed via
/// [`tracing::subscriber::with_default`], returning the closure's result alongside
/// all captured events at or above `min_level`.
pub fn with_captured_logs<F, R>(min_level: LogLevel, f: F) -> (R, Vec<CapturedLog>)
where
    F: FnOnce() -> R,
{
    let (layer, buffer) = LogCaptureLayer::with_min_level(min_level);
    let subscriber = tracing_subscriber::registry().with(layer);
    let output = tracing::subscriber::with_default(subscriber, f);
    (output, buffer.entries())
}

#[cfg(test)]
mod tests {
    use forge_config::ConfigBuilder;
    use tracing_subscriber::layer::SubscriberExt;

    use super::*;

    #[test]
    fn log_config_binds_from_forge_config() -> Result<()> {
        let cfg = ConfigBuilder::new()
            .add_json_str(
                r#"{
                    "logging": {
                        "level": "debug",
                        "format": "json",
                        "with_target": false,
                        "with_ansi": true,
                        "filter_directive": "forge_logging=trace,info"
                    }
                }"#,
            )
            .build()?;

        let log_cfg: LogConfig = cfg.bind_section("logging")?;
        assert_eq!(log_cfg.level, LogLevel::Debug);
        assert_eq!(log_cfg.format, LogFormat::Json);
        assert!(!log_cfg.with_target);
        assert!(log_cfg.with_ansi);
        assert_eq!(
            log_cfg.filter_directive.as_deref(),
            Some("forge_logging=trace,info")
        );
        Ok(())
    }

    #[test]
    fn init_logging_is_idempotent_and_rejects_invalid_directive() -> Result<()> {
        let valid = LogConfig::new()
            .with_level(LogLevel::Info)
            .with_format(LogFormat::Compact);
        init_logging(&valid)?;
        init_logging(&valid.clone().with_format(LogFormat::Pretty))?;
        init_logging(&valid.with_format(LogFormat::Json))?;

        let invalid = LogConfig::new().with_filter_directive("invalid[directive");
        let err = init_logging(&invalid).err();
        assert!(err.is_some());
        if let Some(err) = err {
            assert_eq!(err.domain(), ErrorDomain::Foundation);
            assert_eq!(err.code(), ERR_INVALID_LOG_CONFIG);
        }
        Ok(())
    }

    #[test]
    fn capture_layer_records_structured_fields_and_respects_min_level() {
        let (layer, buffer) = LogCaptureLayer::with_min_level(LogLevel::Info);
        let subscriber = tracing_subscriber::registry().with(layer);

        tracing::subscriber::with_default(subscriber, || {
            tracing::debug!(skipped = true, "this debug event is filtered out");
            tracing::info!(
                service = "forge-di",
                count = 3_u64,
                ok = true,
                "service initialized"
            );
            tracing::warn!(code = 42_i64, "degraded mode");
            tracing::error!("fatal condition");
        });

        let entries = buffer.entries();
        assert_eq!(entries.len(), 3);
        assert!(buffer.contains_message("service initialized"));

        assert_eq!(entries[0].level, LogLevel::Info);
        assert_eq!(entries[0].message, "service initialized");
        assert!(entries[0].target.contains("forge_logging"));
        assert_eq!(
            entries[0].fields.get("service").map(String::as_str),
            Some("forge-di")
        );
        assert_eq!(
            entries[0].fields.get("count").map(String::as_str),
            Some("3")
        );
        assert_eq!(
            entries[0].fields.get("ok").map(String::as_str),
            Some("true")
        );

        assert_eq!(entries[1].level, LogLevel::Warn);
        assert_eq!(entries[1].message, "degraded mode");
        assert_eq!(
            entries[1].fields.get("code").map(String::as_str),
            Some("42")
        );

        assert_eq!(entries[2].level, LogLevel::Error);
        assert_eq!(entries[2].message, "fatal condition");

        buffer.clear();
        assert!(buffer.is_empty());
    }

    #[test]
    fn level_and_format_parse_and_round_trip() -> Result<()> {
        for (raw, expected) in [
            ("trace", LogLevel::Trace),
            ("DEBUG", LogLevel::Debug),
            ("info", LogLevel::Info),
            ("warn", LogLevel::Warn),
            ("warning", LogLevel::Warn),
            ("ERROR", LogLevel::Error),
        ] {
            let parsed: LogLevel = raw.parse()?;
            assert_eq!(parsed, expected);
            assert_eq!(
                LogLevel::from_tracing_level(parsed.to_tracing_level()),
                expected
            );
        }

        for (raw, expected) in [
            ("compact", LogFormat::Compact),
            ("Pretty", LogFormat::Pretty),
            ("JSON", LogFormat::Json),
        ] {
            let parsed: LogFormat = raw.parse()?;
            assert_eq!(parsed, expected);
            assert_eq!(parsed.to_string(), expected.as_str());
        }

        assert!("bogus".parse::<LogLevel>().is_err());
        assert!("xml".parse::<LogFormat>().is_err());
        Ok(())
    }

    #[test]
    fn with_captured_logs_helper_captures_in_isolation() {
        let (value, logs) = with_captured_logs(LogLevel::Debug, || {
            tracing::debug!(step = "one", "running helper");
            99_u32
        });

        assert_eq!(value, 99);
        assert_eq!(logs.len(), 1);
        assert_eq!(logs[0].level, LogLevel::Debug);
        assert_eq!(logs[0].message, "running helper");
    }

    #[test]
    fn format_json_log_line_includes_correlation_and_redacts_secrets_case_insensitively() {
        let ((), logs) = with_captured_logs(LogLevel::Info, || {
            tracing::info!(
                request_id = "req-42",
                Password = "super-secret-password",
                client_SECRET = "shhh-secret",
                access_Token = "tok_live_999",
                AUTHORIZATION = "Bearer jwt-value",
                x_API_KEY = "ak_12345",
                Cookie = "session=abc",
                note = "line1\n\"quoted\"",
                "request processed"
            );
        });

        assert_eq!(logs.len(), 1);
        let correlation = LogCorrelation::new()
            .with_service("forge-gateway")
            .with_trace_id("4bf92f3577b34da6a3ce929d0e0e4736")
            .with_span_id("00f067aa0ba902b7");

        let json_line = format_json_log_line(&logs[0], &correlation);

        // Single-line valid JSON envelope with correlation metadata.
        assert!(!json_line.contains('\n'));
        assert!(json_line.starts_with('{') && json_line.ends_with('}'));
        assert!(json_line.contains("\"level\":\"info\""));
        assert!(json_line.contains("\"message\":\"request processed\""));
        assert!(json_line.contains("\"service\":\"forge-gateway\""));
        assert!(json_line.contains("\"trace_id\":\"4bf92f3577b34da6a3ce929d0e0e4736\""));
        assert!(json_line.contains("\"span_id\":\"00f067aa0ba902b7\""));
        assert!(json_line.contains("\"request_id\":\"req-42\""));
        assert!(json_line.contains("\"note\":\"line1\\n\\\"quoted\\\"\""));

        // All sensitive keys redacted, zero secret leakage.
        for key in [
            "Password",
            "client_SECRET",
            "access_Token",
            "AUTHORIZATION",
            "x_API_KEY",
            "Cookie",
        ] {
            let expected = format!("\"{key}\":\"{REDACTED_VALUE}\"");
            assert!(
                json_line.contains(&expected),
                "expected redacted pair {expected} in {json_line}"
            );
        }

        for secret in [
            "super-secret-password",
            "shhh-secret",
            "tok_live_999",
            "Bearer jwt-value",
            "ak_12345",
            "session=abc",
        ] {
            assert!(
                !json_line.contains(secret),
                "secret '{secret}' leaked into JSON log line: {json_line}"
            );
        }
    }
}
