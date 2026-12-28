//! Bounded write-behind coalescing buffer with explicit backpressure and
//! retry-retaining batch flushes.
//!
//! [`WriteBehindBuffer`] absorbs bursty writes in memory, coalescing repeated
//! updates to the same key (last-write-wins within the pending flush window),
//! enforcing a hard capacity bound via [`WriteBehindError::BufferFull`], and
//! draining deterministic FIFO batches through [`WriteBehindBuffer::flush_batch`]
//! while retaining failed items for retry on flusher error.

use core::fmt;
use core::hash::Hash;
use std::collections::{HashMap, VecDeque};
use std::sync::{Mutex, PoisonError};

use forge_foundation::ForgeError;
use serde::{Deserialize, Serialize};

use crate::{ERR_CACHE_INVALID_CONFIG, ERR_CACHE_WRITE_BEHIND_FULL};

/// Errors produced by [`WriteBehindBuffer`] configuration and write admission.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WriteBehindError {
    /// Rejecting a new distinct key because the buffer is at its configured
    /// maximum capacity (`capacity` pending + in-flight keys).
    BufferFull {
        /// Configured maximum distinct key capacity of the buffer.
        capacity: usize,
    },
    /// Invalid [`WriteBehindBuffer`] configuration (for example `max_capacity == 0`).
    InvalidConfig(String),
}

impl fmt::Display for WriteBehindError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BufferFull { capacity } => {
                write!(
                    f,
                    "write-behind buffer is full at capacity {capacity}; apply backpressure or flush"
                )
            }
            Self::InvalidConfig(msg) => write!(f, "invalid write-behind configuration: {msg}"),
        }
    }
}

impl std::error::Error for WriteBehindError {}

impl From<WriteBehindError> for ForgeError {
    fn from(err: WriteBehindError) -> Self {
        match err {
            WriteBehindError::BufferFull { capacity } => Self::new(
                ERR_CACHE_WRITE_BEHIND_FULL,
                format!("write-behind buffer full (capacity={capacity})"),
            ),
            WriteBehindError::InvalidConfig(msg) => Self::new(ERR_CACHE_INVALID_CONFIG, msg),
        }
    }
}

/// Outcome returned by [`WriteBehindBuffer::enqueue`] / [`WriteBehindBuffer::enqueue_at`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum WriteEnqueueOutcome {
    /// Key was not previously buffered and was appended to the pending flush queue.
    Inserted,
    /// Key was already buffered and its pending value was coalesced (last-write-wins).
    Coalesced,
}

/// Summary returned by a successful [`WriteBehindBuffer::flush_batch`] call.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlushBatchReport {
    /// Number of distinct keys flushed in this batch.
    pub flushed_keys: usize,
    /// Total write operations (including coalesced overwrites) represented by this batch.
    pub coalesced_writes_committed: u64,
    /// Number of distinct keys still pending in the buffer after this batch.
    pub remaining_keys: usize,
}

/// Telemetry counters for [`WriteBehindBuffer`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WriteBehindStats {
    /// Current number of distinct keys waiting to be flushed.
    pub pending_keys: usize,
    /// Total accepted write calls (both initial inserts and coalesced overwrites).
    pub enqueued_writes: u64,
    /// Number of writes coalesced onto an already-pending key.
    pub coalesced_writes: u64,
    /// Number of writes rejected with [`WriteBehindError::BufferFull`].
    pub rejected_backpressure: u64,
    /// Total distinct keys committed by successful [`WriteBehindBuffer::flush_batch`] calls.
    pub flushed_entries: u64,
    /// Number of successful non-empty flush batches executed.
    pub flush_batches: u64,
    /// Number of flush batches that failed and retained their entries for retry.
    pub failed_flushes: u64,
    /// Total distinct keys restored into the buffer after flusher errors.
    pub retried_entries: u64,
}

#[derive(Debug, Clone)]
struct PendingEntry<V> {
    value: V,
    first_written_ms: u64,
    last_written_ms: u64,
    write_count: u64,
}

#[derive(Debug)]
struct BufferInner<K, V> {
    max_capacity: usize,
    in_flight_keys: usize,
    order: VecDeque<K>,
    entries: HashMap<K, PendingEntry<V>>,
    stats: WriteBehindStats,
}

/// Thread-safe, bounded write-behind coalescing buffer with deterministic FIFO
/// batch flushing, explicit backpressure, and retry retention on error.
#[derive(Debug)]
pub struct WriteBehindBuffer<K, V> {
    inner: Mutex<BufferInner<K, V>>,
}

impl<K, V> WriteBehindBuffer<K, V>
where
    K: Eq + Hash + Clone,
{
    /// Creates a new [`WriteBehindBuffer`] enforcing a hard upper bound of
    /// `max_capacity` distinct buffered keys.
    ///
    /// # Errors
    ///
    /// Returns [`WriteBehindError::InvalidConfig`] when `max_capacity == 0`.
    pub fn new(max_capacity: usize) -> Result<Self, WriteBehindError> {
        if max_capacity == 0 {
            return Err(WriteBehindError::InvalidConfig(
                "max_capacity must be greater than zero".to_owned(),
            ));
        }
        Ok(Self {
            inner: Mutex::new(BufferInner {
                max_capacity,
                in_flight_keys: 0,
                order: VecDeque::with_capacity(max_capacity.min(256)),
                entries: HashMap::with_capacity(max_capacity.min(256)),
                stats: WriteBehindStats::default(),
            }),
        })
    }

    /// Enqueues `(key, value)` with timestamp `0`, coalescing into any existing
    /// pending write for `key` (last-write-wins).
    ///
    /// # Errors
    ///
    /// Returns [`WriteBehindError::BufferFull`] if `key` is new and the buffer
    /// has reached its configured `max_capacity`.
    pub fn enqueue(&self, key: K, value: V) -> Result<WriteEnqueueOutcome, WriteBehindError> {
        self.enqueue_at(key, value, 0)
    }

    /// Enqueues `(key, value)` at virtual timestamp `now_ms`, coalescing into
    /// any existing pending write for `key` (last-write-wins).
    ///
    /// Updating an already-buffered key never consumes extra capacity and
    /// succeeds even when the buffer is full.
    ///
    /// # Errors
    ///
    /// Returns [`WriteBehindError::BufferFull`] if `key` is not currently
    /// buffered and `pending_keys + in_flight_keys >= max_capacity`.
    pub fn enqueue_at(
        &self,
        key: K,
        value: V,
        now_ms: u64,
    ) -> Result<WriteEnqueueOutcome, WriteBehindError> {
        let mut guard = self.lock_inner();

        if let Some(existing) = guard.entries.get_mut(&key) {
            existing.value = value;
            existing.last_written_ms = now_ms;
            existing.write_count = existing.write_count.saturating_add(1);
            guard.stats.enqueued_writes = guard.stats.enqueued_writes.saturating_add(1);
            guard.stats.coalesced_writes = guard.stats.coalesced_writes.saturating_add(1);
            return Ok(WriteEnqueueOutcome::Coalesced);
        }

        if guard.entries.len().saturating_add(guard.in_flight_keys) >= guard.max_capacity {
            guard.stats.rejected_backpressure = guard.stats.rejected_backpressure.saturating_add(1);
            return Err(WriteBehindError::BufferFull {
                capacity: guard.max_capacity,
            });
        }

        guard.order.push_back(key.clone());
        guard.entries.insert(
            key,
            PendingEntry {
                value,
                first_written_ms: now_ms,
                last_written_ms: now_ms,
                write_count: 1,
            },
        );
        guard.stats.enqueued_writes = guard.stats.enqueued_writes.saturating_add(1);
        guard.stats.pending_keys = guard.entries.len();
        Ok(WriteEnqueueOutcome::Inserted)
    }

    /// Flushes up to `max_items` pending entries in deterministic FIFO order by
    /// invoking `flusher` outside the internal buffer lock.
    ///
    /// - When `flusher` returns `Ok(())`, the flushed entries are permanently
    ///   committed and a [`FlushBatchReport`] is returned.
    /// - When `flusher` returns `Err(err)`, every entry from the failed batch
    ///   that was not superseded by a newer concurrent write is restored at the
    ///   front of the pending queue in original FIFO order for retry, and `err`
    ///   is propagated to the caller.
    ///
    /// # Errors
    ///
    /// Propagates any error returned by `flusher` after restoring uncommitted
    /// entries for retry.
    pub fn flush_batch<E, F>(&self, max_items: usize, flusher: F) -> Result<FlushBatchReport, E>
    where
        F: FnOnce(&[(K, V)]) -> Result<(), E>,
    {
        if max_items == 0 {
            let remaining_keys = self.lock_inner().entries.len();
            return Ok(FlushBatchReport {
                flushed_keys: 0,
                coalesced_writes_committed: 0,
                remaining_keys,
            });
        }

        let mut taken: Vec<(K, PendingEntry<V>)> = Vec::new();
        {
            let mut guard = self.lock_inner();
            while taken.len() < max_items {
                let Some(key) = guard.order.pop_front() else {
                    break;
                };
                if let Some(entry) = guard.entries.remove(&key) {
                    taken.push((key, entry));
                }
            }
            if taken.is_empty() {
                return Ok(FlushBatchReport {
                    flushed_keys: 0,
                    coalesced_writes_committed: 0,
                    remaining_keys: guard.entries.len(),
                });
            }
            guard.in_flight_keys = guard.in_flight_keys.saturating_add(taken.len());
            guard.stats.pending_keys = guard.entries.len();
        }

        let batch_len = taken.len();
        let batch_writes: u64 = taken.iter().fold(0_u64, |acc, (_, entry)| {
            acc.saturating_add(entry.write_count)
        });

        // Build payload slice for flusher while preserving metadata for retry retention.
        let mut payload = Vec::with_capacity(batch_len);
        let mut meta = Vec::with_capacity(batch_len);
        for (key, entry) in taken {
            payload.push((key, entry.value));
            meta.push((
                entry.first_written_ms,
                entry.last_written_ms,
                entry.write_count,
            ));
        }

        let flush_result = flusher(&payload);

        let mut guard = self.lock_inner();
        guard.in_flight_keys = guard.in_flight_keys.saturating_sub(batch_len);

        match flush_result {
            Ok(()) => {
                guard.stats.flushed_entries = guard
                    .stats
                    .flushed_entries
                    .saturating_add(u64::try_from(batch_len).unwrap_or(u64::MAX));
                guard.stats.flush_batches = guard.stats.flush_batches.saturating_add(1);
                guard.stats.pending_keys = guard.entries.len();
                Ok(FlushBatchReport {
                    flushed_keys: batch_len,
                    coalesced_writes_committed: batch_writes,
                    remaining_keys: guard.entries.len(),
                })
            }
            Err(err) => {
                guard.stats.failed_flushes = guard.stats.failed_flushes.saturating_add(1);
                let mut restored = 0_u64;
                // Restore in reverse order to `push_front` so FIFO ordering is preserved.
                for ((key, value), (first_ms, last_ms, write_count)) in
                    payload.into_iter().zip(meta).rev()
                {
                    if let Some(newer) = guard.entries.get_mut(&key) {
                        // A newer write arrived while flushing; keep newer value and
                        // merge historical metadata.
                        newer.first_written_ms = newer.first_written_ms.min(first_ms);
                        newer.write_count = newer.write_count.saturating_add(write_count);
                    } else {
                        guard.order.push_front(key.clone());
                        guard.entries.insert(
                            key,
                            PendingEntry {
                                value,
                                first_written_ms: first_ms,
                                last_written_ms: last_ms,
                                write_count,
                            },
                        );
                        restored = restored.saturating_add(1);
                    }
                }
                guard.stats.retried_entries = guard.stats.retried_entries.saturating_add(restored);
                guard.stats.pending_keys = guard.entries.len();
                Err(err)
            }
        }
    }

    /// Returns a cloned snapshot of the currently buffered value for `key`, if pending.
    pub fn peek(&self, key: &K) -> Option<V>
    where
        V: Clone,
    {
        self.lock_inner()
            .entries
            .get(key)
            .map(|entry| entry.value.clone())
    }

    /// Returns the configured maximum distinct key capacity.
    pub fn capacity(&self) -> usize {
        self.lock_inner().max_capacity
    }

    /// Returns the number of distinct keys currently waiting to be flushed.
    pub fn pending_len(&self) -> usize {
        self.lock_inner().entries.len()
    }

    /// Returns `true` when no keys are waiting to be flushed.
    pub fn is_empty(&self) -> bool {
        self.pending_len() == 0
    }

    /// Returns a snapshot of [`WriteBehindStats`] counters.
    pub fn stats(&self) -> WriteBehindStats {
        let guard = self.lock_inner();
        let mut stats = guard.stats;
        stats.pending_keys = guard.entries.len();
        stats
    }

    fn lock_inner(&self) -> std::sync::MutexGuard<'_, BufferInner<K, V>> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }
}
