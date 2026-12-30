//! Bounded, thread-safe, redacting [`BatchSpanProcessor`] for OpenTelemetry-style spans.
//!
//! Spans enqueued into [`BatchSpanProcessor`] are immediately scrubbed with
//! [`TelemetryRedactor`], buffered up to `max_queue_size` under a configurable
//! [`DropPolicy`] (`DropNewest` or `DropOldest`), and drained in exact FIFO batches of up
//! to `max_export_batch_size` via [`BatchSpanProcessor::flush_batch`], while tracking
//! atomic counters (`enqueued`, `exported`, `dropped`, `batches_flushed`).

use core::fmt;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use forge_foundation::{ErrorCode, ErrorDomain, ForgeError, Result};
use serde::{Deserialize, Serialize};

use crate::redaction::TelemetryRedactor;
use crate::span_export::{InMemorySpanExporter, SpanRecord};

/// Error code returned when constructing a [`BatchSpanProcessor`] with invalid parameters.
pub const ERR_INVALID_BATCH_PROCESSOR: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 510);

/// Eviction strategy applied when [`BatchSpanProcessor`] reaches `max_queue_size`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum DropPolicy {
    /// Reject and drop the newly arriving span, preserving older queued spans.
    #[default]
    DropNewest,
    /// Evict and drop the oldest queued span to make room for the newly arriving span.
    DropOldest,
}

/// Configuration for [`BatchSpanProcessor`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchProcessorConfig {
    /// Hard upper bound on spans buffered in memory before applying `drop_policy`.
    pub max_queue_size: usize,
    /// Maximum number of spans drained per [`BatchSpanProcessor::flush_batch`] call.
    pub max_export_batch_size: usize,
    /// Eviction strategy used when the queue is full.
    pub drop_policy: DropPolicy,
}

impl BatchProcessorConfig {
    /// Constructs a [`BatchProcessorConfig`] with explicit bounds and drop policy.
    pub const fn new(
        max_queue_size: usize,
        max_export_batch_size: usize,
        drop_policy: DropPolicy,
    ) -> Self {
        Self {
            max_queue_size,
            max_export_batch_size,
            drop_policy,
        }
    }

    /// Validates that `max_queue_size >= 1` and `max_export_batch_size >= 1`.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_INVALID_BATCH_PROCESSOR`] when either limit is zero.
    pub fn validate(&self) -> Result<()> {
        if self.max_queue_size == 0 {
            return Err(ForgeError::new(
                ERR_INVALID_BATCH_PROCESSOR,
                "BatchSpanProcessor max_queue_size must be at least 1",
            ));
        }
        if self.max_export_batch_size == 0 {
            return Err(ForgeError::new(
                ERR_INVALID_BATCH_PROCESSOR,
                "BatchSpanProcessor max_export_batch_size must be at least 1",
            ));
        }
        Ok(())
    }
}

/// Atomic metrics snapshot exposed by [`BatchSpanProcessor::metrics`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct BatchProcessorMetrics {
    /// Total spans accepted into the queue.
    pub enqueued: u64,
    /// Total spans exported out of the queue via batch flushes.
    pub exported: u64,
    /// Total spans dropped due to `max_queue_size` pressure (`DropNewest` or `DropOldest`).
    pub dropped: u64,
    /// Total non-empty batches flushed via [`BatchSpanProcessor::flush_batch`].
    pub batches_flushed: u64,
}

struct BatchProcessorInner {
    config: BatchProcessorConfig,
    redactor: TelemetryRedactor,
    queue: Mutex<VecDeque<SpanRecord>>,
    enqueued: AtomicU64,
    exported: AtomicU64,
    dropped: AtomicU64,
    batches_flushed: AtomicU64,
}

/// Thread-safe, bounded, redacting batch span processor with atomic operational metrics.
#[derive(Clone)]
pub struct BatchSpanProcessor {
    inner: Arc<BatchProcessorInner>,
}

impl BatchSpanProcessor {
    /// Creates a [`BatchSpanProcessor`] using the default [`TelemetryRedactor`].
    ///
    /// # Errors
    ///
    /// Returns [`ERR_INVALID_BATCH_PROCESSOR`] if `max_queue_size == 0` or
    /// `max_export_batch_size == 0`.
    pub fn new(
        max_queue_size: usize,
        max_export_batch_size: usize,
        drop_policy: DropPolicy,
    ) -> Result<Self> {
        Self::with_redactor(
            max_queue_size,
            max_export_batch_size,
            drop_policy,
            TelemetryRedactor::new(),
        )
    }

    /// Creates a [`BatchSpanProcessor`] with a custom [`TelemetryRedactor`].
    ///
    /// # Errors
    ///
    /// Returns [`ERR_INVALID_BATCH_PROCESSOR`] if `max_queue_size == 0` or
    /// `max_export_batch_size == 0`.
    pub fn with_redactor(
        max_queue_size: usize,
        max_export_batch_size: usize,
        drop_policy: DropPolicy,
        redactor: TelemetryRedactor,
    ) -> Result<Self> {
        let config = BatchProcessorConfig::new(max_queue_size, max_export_batch_size, drop_policy);
        Self::from_config(config, redactor)
    }

    /// Creates a [`BatchSpanProcessor`] from an explicit [`BatchProcessorConfig`] and
    /// [`TelemetryRedactor`].
    ///
    /// # Errors
    ///
    /// Returns [`ERR_INVALID_BATCH_PROCESSOR`] if `config` fails validation.
    pub fn from_config(config: BatchProcessorConfig, redactor: TelemetryRedactor) -> Result<Self> {
        config.validate()?;
        Ok(Self {
            inner: Arc::new(BatchProcessorInner {
                config,
                redactor,
                queue: Mutex::new(VecDeque::with_capacity(config.max_queue_size.min(64))),
                enqueued: AtomicU64::new(0),
                exported: AtomicU64::new(0),
                dropped: AtomicU64::new(0),
                batches_flushed: AtomicU64::new(0),
            }),
        })
    }

    /// Returns the active [`BatchProcessorConfig`].
    pub fn config(&self) -> BatchProcessorConfig {
        self.inner.config
    }

    /// Returns a reference to the configured [`TelemetryRedactor`].
    pub fn redactor(&self) -> &TelemetryRedactor {
        &self.inner.redactor
    }

    /// Redacts sensitive attributes on `span` using the configured [`TelemetryRedactor`]
    /// and attempts to enqueue it under the configured [`DropPolicy`].
    ///
    /// Returns `true` if `span` was accepted into the queue, or `false` if dropped under
    /// [`DropPolicy::DropNewest`]. Under [`DropPolicy::DropOldest`], the oldest queued
    /// span is evicted (`dropped += 1`) and the new span is accepted (`enqueued += 1`,
    /// returning `true`).
    pub fn enqueue(&self, mut span: SpanRecord) -> bool {
        let _ = self
            .inner
            .redactor
            .redact_attributes_in_place(&mut span.attributes);

        let mut queue = self
            .inner
            .queue
            .lock()
            .unwrap_or_else(PoisonError::into_inner);

        if queue.len() >= self.inner.config.max_queue_size {
            match self.inner.config.drop_policy {
                DropPolicy::DropNewest => {
                    self.inner.dropped.fetch_add(1, Ordering::AcqRel);
                    return false;
                }
                DropPolicy::DropOldest => {
                    let _ = queue.pop_front();
                    self.inner.dropped.fetch_add(1, Ordering::AcqRel);
                }
            }
        }

        queue.push_back(span);
        self.inner.enqueued.fetch_add(1, Ordering::AcqRel);
        true
    }

    /// Drains up to `max_export_batch_size` redacted spans from the front of the queue in
    /// FIFO order and updates atomic export counters (`exported`, `batches_flushed`).
    ///
    /// Calling `flush_batch` on an empty queue returns an empty `Vec` and does **not**
    /// increment `batches_flushed`.
    pub fn flush_batch(&self) -> Vec<SpanRecord> {
        let mut queue = self
            .inner
            .queue
            .lock()
            .unwrap_or_else(PoisonError::into_inner);

        let take = queue.len().min(self.inner.config.max_export_batch_size);
        if take == 0 {
            return Vec::new();
        }

        let mut batch = Vec::with_capacity(take);
        for _ in 0..take {
            if let Some(span) = queue.pop_front() {
                batch.push(span);
            }
        }
        drop(queue);

        let exported_count = u64::try_from(batch.len()).unwrap_or(u64::MAX);
        self.inner
            .exported
            .fetch_add(exported_count, Ordering::AcqRel);
        self.inner.batches_flushed.fetch_add(1, Ordering::AcqRel);
        batch
    }

    /// Flushes a single batch via [`Self::flush_batch`] and forwards every span into
    /// `exporter`, returning the number of spans exported.
    pub fn flush_batch_to(&self, exporter: &InMemorySpanExporter) -> usize {
        let batch = self.flush_batch();
        let count = batch.len();
        for span in batch {
            exporter.record(span);
        }
        count
    }

    /// Repeatedly flushes exact batches until the queue is empty, returning every
    /// non-empty batch in FIFO order.
    pub fn flush_all(&self) -> Vec<Vec<SpanRecord>> {
        let mut batches = Vec::new();
        loop {
            let batch = self.flush_batch();
            if batch.is_empty() {
                break;
            }
            batches.push(batch);
        }
        batches
    }

    /// Returns the number of spans currently buffered in the queue.
    pub fn pending_len(&self) -> usize {
        self.inner
            .queue
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    /// Returns `true` when no spans are buffered in the queue.
    pub fn is_empty(&self) -> bool {
        self.pending_len() == 0
    }

    /// Returns total spans accepted into the queue.
    pub fn enqueued(&self) -> u64 {
        self.inner.enqueued.load(Ordering::Acquire)
    }

    /// Returns total spans exported via batch flushes.
    pub fn exported(&self) -> u64 {
        self.inner.exported.load(Ordering::Acquire)
    }

    /// Returns total spans dropped due to queue capacity limits.
    pub fn dropped(&self) -> u64 {
        self.inner.dropped.load(Ordering::Acquire)
    }

    /// Returns total non-empty batches flushed.
    pub fn batches_flushed(&self) -> u64 {
        self.inner.batches_flushed.load(Ordering::Acquire)
    }

    /// Captures a point-in-time [`BatchProcessorMetrics`] snapshot from atomic counters.
    pub fn metrics(&self) -> BatchProcessorMetrics {
        BatchProcessorMetrics {
            enqueued: self.enqueued(),
            exported: self.exported(),
            dropped: self.dropped(),
            batches_flushed: self.batches_flushed(),
        }
    }
}

impl fmt::Debug for BatchSpanProcessor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BatchSpanProcessor")
            .field("config", &self.inner.config)
            .field("pending_len", &self.pending_len())
            .field("metrics", &self.metrics())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::redaction::DEFAULT_REDACTED_VALUE;

    fn sample_span(idx: u64) -> Result<SpanRecord> {
        let span_id = format!("{:016x}", idx + 1);
        Ok(SpanRecord::new(
            "4bf92f3577b34da6a3ce929d0e0e4736",
            span_id,
            None,
            format!("op-{idx}"),
            1_000 + idx,
            50,
        )?
        .with_attribute("http.route", "/orders")
        .with_attribute("authorization", "Bearer super-secret"))
    }

    #[test]
    fn rejects_zero_queue_or_batch_size() {
        assert_eq!(
            BatchSpanProcessor::new(0, 4, DropPolicy::DropNewest)
                .err()
                .map(|e| e.code()),
            Some(ERR_INVALID_BATCH_PROCESSOR)
        );
        assert_eq!(
            BatchSpanProcessor::new(4, 0, DropPolicy::DropOldest)
                .err()
                .map(|e| e.code()),
            Some(ERR_INVALID_BATCH_PROCESSOR)
        );
    }

    #[test]
    fn drop_newest_and_redaction_and_batch_flushing() -> Result<()> {
        let proc = BatchSpanProcessor::new(3, 2, DropPolicy::DropNewest)?;
        assert!(proc.enqueue(sample_span(0)?));
        assert!(proc.enqueue(sample_span(1)?));
        assert!(proc.enqueue(sample_span(2)?));
        assert!(!proc.enqueue(sample_span(3)?));

        let b1 = proc.flush_batch();
        assert_eq!(b1.len(), 2);
        assert_eq!(b1[0].name, "op-0");
        assert_eq!(
            b1[0].attributes.get("authorization").map(String::as_str),
            Some(DEFAULT_REDACTED_VALUE)
        );
        assert_eq!(b1[1].name, "op-1");

        let b2 = proc.flush_batch();
        assert_eq!(b2.len(), 1);
        assert_eq!(b2[0].name, "op-2");
        assert_eq!(proc.flush_batch(), Vec::new());

        assert_eq!(
            proc.metrics(),
            BatchProcessorMetrics {
                enqueued: 3,
                exported: 3,
                dropped: 1,
                batches_flushed: 2,
            }
        );
        Ok(())
    }
}
