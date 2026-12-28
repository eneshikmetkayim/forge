//! Size-based rotating, secret-redacted NDJSON file log sink.
//!
//! [`RotatingNdjsonSink`] writes RFC 8259 single-line JSON log records using
//! [`crate::format_json_log_line`] (automatically redacting sensitive keys such
//! as `password`, `secret`, `token`, `authorization`, `api_key`, `api-key`, and
//! `cookie`), rotates `app.ndjson -> app.ndjson.1 -> app.ndjson.2 ...`
//! atomically when `max_file_bytes` would be exceeded, prunes backups beyond
//! `max_backups`, and exposes [`RotatingNdjsonSink::flush`] and
//! [`RotatingNdjsonSink::metrics`] / [`RotatingNdjsonSink::rotation_count`].

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use forge_foundation::{ErrorCode, ErrorDomain, ForgeError, Result};
use serde::{Deserialize, Serialize};
use tracing::{Event, Subscriber};
use tracing_subscriber::layer::{Context, Layer};

use crate::json_format::{LogCorrelation, format_json_log_line};
use crate::{CapturedLog, ERR_INVALID_LOG_CONFIG, FieldCollector, LogLevel};

/// Error code for file I/O or rotation failures in [`RotatingNdjsonSink`].
pub const ERR_LOG_SINK_IO: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 201);

/// Configuration for [`RotatingNdjsonSink`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RotatingSinkConfig {
    /// Directory where active and rotated NDJSON log files are stored.
    pub directory: PathBuf,
    /// Base filename for the active log file (for example `"app.ndjson"`).
    pub filename: String,
    /// Maximum size in bytes of the active log file before triggering rotation
    /// (must be `>= 1`).
    pub max_file_bytes: u64,
    /// Maximum number of rotated backups (`<filename>.1` .. `<filename>.N`) to
    /// retain; older backups beyond `max_backups` are pruned.
    pub max_backups: usize,
    /// Minimum [`LogLevel`] recorded when attached as a [`tracing_subscriber::Layer`].
    pub min_level: LogLevel,
    /// Default [`LogCorrelation`] metadata attached to events captured via
    /// [`tracing_subscriber::Layer`].
    pub correlation: LogCorrelation,
}

impl RotatingSinkConfig {
    /// Creates a new [`RotatingSinkConfig`] with `min_level = LogLevel::Trace`
    /// and empty default [`LogCorrelation`].
    pub fn new(
        directory: impl Into<PathBuf>,
        filename: impl Into<String>,
        max_file_bytes: u64,
        max_backups: usize,
    ) -> Self {
        Self {
            directory: directory.into(),
            filename: filename.into(),
            max_file_bytes,
            max_backups,
            min_level: LogLevel::Trace,
            correlation: LogCorrelation::new(),
        }
    }

    /// Sets the minimum [`LogLevel`] captured when used as a `tracing` layer.
    #[must_use]
    pub const fn with_min_level(mut self, min_level: LogLevel) -> Self {
        self.min_level = min_level;
        self
    }

    /// Sets the default [`LogCorrelation`] attached when used as a `tracing` layer.
    #[must_use]
    pub fn with_correlation(mut self, correlation: LogCorrelation) -> Self {
        self.correlation = correlation;
        self
    }

    /// Validates configuration invariants.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_INVALID_LOG_CONFIG`] if `max_file_bytes == 0` or if
    /// `filename` is empty or contains path separators / traversal segments.
    pub fn validate(&self) -> Result<()> {
        if self.max_file_bytes == 0 {
            return Err(ForgeError::new(
                ERR_INVALID_LOG_CONFIG,
                "RotatingSinkConfig::max_file_bytes must be greater than zero",
            ));
        }
        let trimmed = self.filename.trim();
        if trimmed.is_empty()
            || trimmed.contains('/')
            || trimmed.contains('\\')
            || trimmed == "."
            || trimmed == ".."
            || trimmed.contains("..")
        {
            return Err(ForgeError::new(
                ERR_INVALID_LOG_CONFIG,
                format!("invalid RotatingSinkConfig::filename '{}'", self.filename),
            ));
        }
        Ok(())
    }
}

/// Telemetry counters exposed by [`RotatingNdjsonSink::metrics`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RotatingSinkMetrics {
    /// Total redacted NDJSON lines successfully written.
    pub lines_written: u64,
    /// Total serialized bytes written across all rotations.
    pub bytes_written: u64,
    /// Current byte size of the active NDJSON log file.
    pub current_file_bytes: u64,
    /// Total number of file rotations performed.
    pub rotations: u64,
    /// Total number of backup files pruned beyond `max_backups`.
    pub pruned_backups: u64,
    /// Number of I/O errors encountered when invoked through the `tracing` layer.
    pub write_errors: u64,
}

struct SinkState {
    config: RotatingSinkConfig,
    writer: Option<BufWriter<File>>,
    metrics: RotatingSinkMetrics,
}

impl SinkState {
    fn active_path(&self) -> PathBuf {
        self.config.directory.join(&self.config.filename)
    }

    fn backup_path(&self, index: usize) -> PathBuf {
        self.config
            .directory
            .join(format!("{}.{index}", self.config.filename))
    }

    fn ensure_open(&mut self) -> Result<()> {
        if self.writer.is_some() {
            return Ok(());
        }
        let path = self.active_path();
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .map_err(|err| io_error("failed to open active NDJSON log file", &path, err))?;
        let existing_len = file
            .metadata()
            .map_err(|err| io_error("failed to stat active NDJSON log file", &path, err))?
            .len();
        self.metrics.current_file_bytes = existing_len;
        self.writer = Some(BufWriter::new(file));
        Ok(())
    }

    fn flush(&mut self) -> Result<()> {
        let path = self.active_path();
        if let Some(writer) = self.writer.as_mut() {
            writer
                .flush()
                .map_err(|err| io_error("failed to flush NDJSON log file", &path, err))?;
        }
        Ok(())
    }

    fn rotate(&mut self) -> Result<()> {
        // Flush and close the active file handle before renaming (mandatory on Windows).
        if let Some(mut writer) = self.writer.take() {
            let path = self.active_path();
            writer.flush().map_err(|err| {
                io_error(
                    "failed to flush active NDJSON file prior to rotation",
                    &path,
                    err,
                )
            })?;
            drop(writer);
        }

        let active = self.active_path();
        if self.config.max_backups == 0 {
            if active.exists() {
                fs::remove_file(&active).map_err(|err| {
                    io_error("failed to remove rotated NDJSON file", &active, err)
                })?;
            }
        } else {
            let oldest = self.backup_path(self.config.max_backups);
            if oldest.exists() {
                fs::remove_file(&oldest).map_err(|err| {
                    io_error("failed to prune oldest NDJSON backup", &oldest, err)
                })?;
                self.metrics.pruned_backups = self.metrics.pruned_backups.saturating_add(1);
            }

            for idx in (1..self.config.max_backups).rev() {
                let src = self.backup_path(idx);
                if src.exists() {
                    let dst = self.backup_path(idx + 1);
                    fs::rename(&src, &dst).map_err(|err| {
                        io_error(
                            &format!("failed to rotate backup '{idx}' to '{}'", idx + 1),
                            &src,
                            err,
                        )
                    })?;
                }
            }

            if active.exists() {
                let first_backup = self.backup_path(1);
                fs::rename(&active, &first_backup).map_err(|err| {
                    io_error(
                        "failed to rotate active NDJSON file to .1 backup",
                        &active,
                        err,
                    )
                })?;
            }
        }

        let fresh = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&active)
            .map_err(|err| {
                io_error(
                    "failed to create fresh active NDJSON log file",
                    &active,
                    err,
                )
            })?;

        self.writer = Some(BufWriter::new(fresh));
        self.metrics.current_file_bytes = 0;
        self.metrics.rotations = self.metrics.rotations.saturating_add(1);
        Ok(())
    }

    fn write_entry(&mut self, entry: &CapturedLog, correlation: &LogCorrelation) -> Result<()> {
        self.ensure_open()?;

        let mut line = format_json_log_line(entry, correlation);
        line.push('\n');
        let line_bytes = u64::try_from(line.len()).unwrap_or(u64::MAX);

        if self.metrics.current_file_bytes > 0
            && self.metrics.current_file_bytes.saturating_add(line_bytes)
                > self.config.max_file_bytes
        {
            self.rotate()?;
        }

        let path = self.active_path();
        if let Some(writer) = self.writer.as_mut() {
            writer
                .write_all(line.as_bytes())
                .map_err(|err| io_error("failed to write NDJSON log line", &path, err))?;
        }
        self.metrics.current_file_bytes =
            self.metrics.current_file_bytes.saturating_add(line_bytes);
        self.metrics.bytes_written = self.metrics.bytes_written.saturating_add(line_bytes);
        self.metrics.lines_written = self.metrics.lines_written.saturating_add(1);
        Ok(())
    }
}

/// Thread-safe, cloneable size-based rotating redacted NDJSON file sink.
///
/// Can be invoked directly via [`Self::write_entry`] / [`Self::write_record`]
/// or installed as a [`tracing_subscriber::Layer`] via
/// `tracing_subscriber::registry().with(sink.clone())`.
#[derive(Clone)]
pub struct RotatingNdjsonSink {
    inner: Arc<Mutex<SinkState>>,
}

impl core::fmt::Debug for RotatingNdjsonSink {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        f.debug_struct("RotatingNdjsonSink")
            .field("active_path", &guard.active_path())
            .field("max_file_bytes", &guard.config.max_file_bytes)
            .field("max_backups", &guard.config.max_backups)
            .field("metrics", &guard.metrics)
            .finish()
    }
}

impl RotatingNdjsonSink {
    /// Creates a new [`RotatingNdjsonSink`], creating `config.directory` if
    /// necessary and opening the active NDJSON file in append mode.
    ///
    /// # Errors
    ///
    /// - Returns [`ERR_INVALID_LOG_CONFIG`] if `config` fails validation.
    /// - Returns [`ERR_LOG_SINK_IO`] if the directory or active log file cannot
    ///   be created or opened.
    pub fn new(config: RotatingSinkConfig) -> Result<Self> {
        config.validate()?;
        fs::create_dir_all(&config.directory).map_err(|err| {
            io_error(
                "failed to create NDJSON log directory",
                &config.directory,
                err,
            )
        })?;

        let mut state = SinkState {
            config,
            writer: None,
            metrics: RotatingSinkMetrics::default(),
        };
        state.ensure_open()?;

        Ok(Self {
            inner: Arc::new(Mutex::new(state)),
        })
    }

    /// Writes a redacted NDJSON line for `entry` with `correlation` metadata,
    /// rotating the active file first when `max_file_bytes` would be exceeded.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_LOG_SINK_IO`] if writing or rotating the log file fails.
    pub fn write_entry(&self, entry: &CapturedLog, correlation: &LogCorrelation) -> Result<()> {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        guard.write_entry(entry, correlation)
    }

    /// Convenience helper constructing a [`CapturedLog`] and writing it as a
    /// redacted NDJSON line.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_LOG_SINK_IO`] if writing or rotating the log file fails.
    pub fn write_record(
        &self,
        level: LogLevel,
        target: impl Into<String>,
        message: impl Into<String>,
        fields: BTreeMap<String, String>,
        correlation: &LogCorrelation,
    ) -> Result<()> {
        let entry = CapturedLog {
            level,
            target: target.into(),
            message: message.into(),
            fields,
        };
        self.write_entry(&entry, correlation)
    }

    /// Flushes any buffered NDJSON bytes to the active log file.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_LOG_SINK_IO`] if flushing fails.
    pub fn flush(&self) -> Result<()> {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        guard.flush()
    }

    /// Returns a snapshot of [`RotatingSinkMetrics`] including line, byte,
    /// rotation, and pruned backup counters.
    pub fn metrics(&self) -> RotatingSinkMetrics {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .metrics
    }

    /// Returns the total number of file rotations performed so far.
    pub fn rotation_count(&self) -> u64 {
        self.metrics().rotations
    }

    /// Returns the path of the active NDJSON file (`<directory>/<filename>`).
    pub fn active_path(&self) -> PathBuf {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .active_path()
    }

    /// Returns the path of the `index`-th rotated backup file
    /// (`<directory>/<filename>.<index>`).
    pub fn backup_path(&self, index: usize) -> PathBuf {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .backup_path(index)
    }
}

impl<S: Subscriber> Layer<S> for RotatingNdjsonSink {
    fn on_event(&self, event: &Event<'_>, _ctx: Context<'_, S>) {
        let metadata = event.metadata();
        let level = LogLevel::from_tracing_level(*metadata.level());

        let mut visitor = FieldCollector::default();
        event.record(&mut visitor);

        let entry = CapturedLog {
            level,
            target: metadata.target().to_owned(),
            message: visitor.message,
            fields: visitor.fields,
        };

        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if level < guard.config.min_level {
            return;
        }
        let correlation = guard.config.correlation.clone();
        if guard.write_entry(&entry, &correlation).is_err() {
            guard.metrics.write_errors = guard.metrics.write_errors.saturating_add(1);
        }
    }
}

fn io_error(message: &str, path: &Path, err: std::io::Error) -> ForgeError {
    ForgeError::new(ERR_LOG_SINK_IO, message)
        .with_context(path.display().to_string())
        .with_source(err)
}
