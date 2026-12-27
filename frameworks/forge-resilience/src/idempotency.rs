//! Thread-safe, TTL-bounded [`IdempotencyStore`] preventing duplicate execution
//! of retried commands while keeping transient failures retryable.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use forge_foundation::{ForgeError, Result};
use serde::{Deserialize, Serialize};

use crate::clock::{Clock, MonotonicTime, SystemClock};
use crate::{
    ERR_RESILIENCE_IDEMPOTENCY_IN_FLIGHT, ERR_RESILIENCE_IDEMPOTENCY_INVALID_KEY,
    ERR_RESILIENCE_INVALID_CONFIG,
};

/// Configuration for [`IdempotencyStore`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdempotencyConfig {
    /// Time-to-live in milliseconds for completed idempotency records (must be `>= 1`).
    pub ttl_ms: u64,
    /// Maximum number of tracked entries (in-flight + completed; must be `>= 1`).
    pub max_entries: usize,
}

impl IdempotencyConfig {
    /// Creates and validates an [`IdempotencyConfig`].
    ///
    /// # Errors
    ///
    /// Returns [`ERR_RESILIENCE_INVALID_CONFIG`] if `ttl_ms == 0` or `max_entries == 0`.
    pub fn new(ttl_ms: u64, max_entries: usize) -> Result<Self> {
        let cfg = Self {
            ttl_ms,
            max_entries,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    /// Validates configuration invariants.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_RESILIENCE_INVALID_CONFIG`] if `ttl_ms == 0` or `max_entries == 0`.
    pub fn validate(&self) -> Result<()> {
        if self.ttl_ms == 0 {
            return Err(ForgeError::new(
                ERR_RESILIENCE_INVALID_CONFIG,
                "IdempotencyConfig::ttl_ms must be at least 1",
            ));
        }
        if self.max_entries == 0 {
            return Err(ForgeError::new(
                ERR_RESILIENCE_INVALID_CONFIG,
                "IdempotencyConfig::max_entries must be at least 1",
            ));
        }
        Ok(())
    }
}

/// Outcome returned by [`IdempotencyStore::execute`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdempotencyOutcome<T> {
    /// First execution for the idempotency key; the closure ran and its result was cached.
    Executed(T),
    /// Duplicate call within TTL; the closure was skipped and the cached result replayed.
    Replayed(T),
}

impl<T> IdempotencyOutcome<T> {
    /// Consumes the outcome and returns the inner result value.
    pub fn into_inner(self) -> T {
        match self {
            Self::Executed(v) | Self::Replayed(v) => v,
        }
    }

    /// Returns a shared reference to the inner result value.
    pub const fn value(&self) -> &T {
        match self {
            Self::Executed(v) | Self::Replayed(v) => v,
        }
    }

    /// Returns `true` if the operation was newly executed.
    pub const fn is_executed(&self) -> bool {
        matches!(self, Self::Executed(_))
    }

    /// Returns `true` if the cached result was replayed without executing the closure.
    pub const fn is_replayed(&self) -> bool {
        matches!(self, Self::Replayed(_))
    }
}

/// Diagnostic counters snapshot for [`IdempotencyStore`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdempotencyStats {
    /// Total currently tracked entries (in-flight + completed).
    pub active_entries: usize,
    /// Number of entries currently executing (`InFlight`).
    pub in_flight_entries: usize,
    /// Number of cached completed entries.
    pub completed_entries: usize,
    /// Total number of first-time executions that completed with `Ok`.
    pub executed_count: u64,
    /// Total number of duplicate calls satisfied by replaying cached results.
    pub replayed_count: u64,
    /// Total number of concurrent calls rejected with [`ERR_RESILIENCE_IDEMPOTENCY_IN_FLIGHT`].
    pub in_flight_conflicts: u64,
    /// Total number of executions that returned `Err` and released their key for retry.
    pub failed_executions: u64,
    /// Total number of completed entries evicted due to TTL expiration.
    pub expired_evictions: u64,
    /// Total number of completed entries evicted to enforce `max_entries`.
    pub capacity_evictions: u64,
}

#[derive(Debug)]
enum EntryState<T> {
    InFlight {
        seq: u64,
    },
    Completed {
        value: T,
        expires_at: MonotonicTime,
        seq: u64,
    },
}

#[derive(Debug)]
struct StoreState<T> {
    entries: HashMap<String, EntryState<T>>,
    next_seq: u64,
    executed_count: u64,
    replayed_count: u64,
    in_flight_conflicts: u64,
    failed_executions: u64,
    expired_evictions: u64,
    capacity_evictions: u64,
}

impl<T> StoreState<T> {
    fn new() -> Self {
        Self {
            entries: HashMap::new(),
            next_seq: 1,
            executed_count: 0,
            replayed_count: 0,
            in_flight_conflicts: 0,
            failed_executions: 0,
            expired_evictions: 0,
            capacity_evictions: 0,
        }
    }

    fn purge_expired_at(&mut self, now: MonotonicTime) -> usize {
        let expired_keys: Vec<String> = self
            .entries
            .iter()
            .filter_map(|(key, entry)| match entry {
                EntryState::Completed { expires_at, .. } if now >= *expires_at => Some(key.clone()),
                _ => None,
            })
            .collect();

        let count = expired_keys.len();
        for key in expired_keys {
            self.entries.remove(&key);
        }
        self.expired_evictions = self
            .expired_evictions
            .saturating_add(u64::try_from(count).unwrap_or(u64::MAX));
        count
    }

    fn evict_oldest_completed(&mut self) -> bool {
        let oldest_key = self
            .entries
            .iter()
            .filter_map(|(key, entry)| match entry {
                EntryState::Completed { seq, .. } => Some((*seq, key.as_str())),
                EntryState::InFlight { .. } => None,
            })
            .min_by_key(|(seq, _)| *seq)
            .map(|(_, key)| key.to_owned());

        if let Some(key) = oldest_key {
            self.entries.remove(&key);
            self.capacity_evictions = self.capacity_evictions.saturating_add(1);
            true
        } else {
            false
        }
    }
}

#[derive(Debug)]
struct IdempotencyInner<T, C> {
    config: IdempotencyConfig,
    clock: C,
    state: Mutex<StoreState<T>>,
}

/// Thread-safe, clonable, TTL- and capacity-bounded idempotency guard.
///
/// # Concurrency Semantics
///
/// - The first caller for a `key` marks it `InFlight` and runs `f()` **outside** the
///   store lock so unrelated keys proceed concurrently.
/// - If a concurrent caller invokes [`Self::execute`] with the same `key` while the
///   first execution is still `InFlight`, the concurrent caller immediately receives
///   [`ERR_RESILIENCE_IDEMPOTENCY_IN_FLIGHT`] without blocking or double-executing.
/// - On `Ok(val)`, the result is cached as `Completed(val)` for `ttl_ms`, and future
///   calls before expiration skip `f()` and return [`IdempotencyOutcome::Replayed`].
/// - On `Err(err)` (or panic unwind), the `InFlight` marker is removed via an RAII
///   guard so transient failures never poison the key and retries can proceed cleanly.
#[derive(Debug)]
pub struct IdempotencyStore<T, C = SystemClock> {
    inner: Arc<IdempotencyInner<T, C>>,
}

impl<T, C> Clone for IdempotencyStore<T, C> {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

impl<T> IdempotencyStore<T, SystemClock> {
    /// Creates a new [`IdempotencyStore`] using [`SystemClock`].
    ///
    /// # Errors
    ///
    /// Returns [`ERR_RESILIENCE_INVALID_CONFIG`] if `config` is invalid.
    pub fn new(config: IdempotencyConfig) -> Result<Self> {
        Self::with_clock(config, SystemClock::new())
    }
}

impl<T, C: Clock> IdempotencyStore<T, C> {
    /// Creates a new [`IdempotencyStore`] driven by a custom [`Clock`] (such as
    /// [`crate::ManualClock`] for deterministic tests).
    ///
    /// # Errors
    ///
    /// Returns [`ERR_RESILIENCE_INVALID_CONFIG`] if `config` is invalid.
    pub fn with_clock(config: IdempotencyConfig, clock: C) -> Result<Self> {
        config.validate()?;
        Ok(Self {
            inner: Arc::new(IdempotencyInner {
                config,
                clock,
                state: Mutex::new(StoreState::new()),
            }),
        })
    }

    /// Returns the configured [`IdempotencyConfig`].
    pub fn config(&self) -> IdempotencyConfig {
        self.inner.config
    }

    /// Executes `f()` guarded by `key`.
    ///
    /// - Returns [`IdempotencyOutcome::Replayed`] immediately if a non-expired
    ///   completed result already exists for `key`.
    /// - Marks `key` as `InFlight`, runs `f()` outside the lock, caches `Ok(val)`
    ///   for `ttl_ms`, and returns [`IdempotencyOutcome::Executed`].
    /// - Removes `InFlight` on `Err(err)` or panic so retries are never blocked.
    ///
    /// # Errors
    ///
    /// - [`ERR_RESILIENCE_IDEMPOTENCY_INVALID_KEY`] if `key` is empty.
    /// - [`ERR_RESILIENCE_IDEMPOTENCY_IN_FLIGHT`] if `key` is already executing
    ///   concurrently (or if all `max_entries` slots are currently `InFlight`).
    /// - Propagates any [`ForgeError`] returned by `f`.
    pub fn execute<F>(&self, key: impl AsRef<str>, f: F) -> Result<IdempotencyOutcome<T>>
    where
        T: Clone,
        F: FnOnce() -> Result<T>,
    {
        let key_str = key.as_ref();
        if key_str.is_empty() {
            return Err(ForgeError::new(
                ERR_RESILIENCE_IDEMPOTENCY_INVALID_KEY,
                "idempotency key must not be empty",
            ));
        }

        let seq = {
            let now = self.inner.clock.now();
            let mut state = self.lock_state();

            if let Some(existing) = state.entries.get(key_str) {
                match existing {
                    EntryState::Completed {
                        value, expires_at, ..
                    } if now < *expires_at => {
                        let replayed = value.clone();
                        state.replayed_count = state.replayed_count.saturating_add(1);
                        return Ok(IdempotencyOutcome::Replayed(replayed));
                    }
                    EntryState::Completed { .. } => {
                        state.entries.remove(key_str);
                        state.expired_evictions = state.expired_evictions.saturating_add(1);
                    }
                    EntryState::InFlight { .. } => {
                        state.in_flight_conflicts = state.in_flight_conflicts.saturating_add(1);
                        return Err(ForgeError::new(
                            ERR_RESILIENCE_IDEMPOTENCY_IN_FLIGHT,
                            format!("idempotency key '{key_str}' is already in flight"),
                        )
                        .with_context(key_str.to_owned()));
                    }
                }
            }

            if state.entries.len() >= self.inner.config.max_entries {
                let _ = state.purge_expired_at(now);
            }
            while state.entries.len() >= self.inner.config.max_entries {
                if !state.evict_oldest_completed() {
                    state.in_flight_conflicts = state.in_flight_conflicts.saturating_add(1);
                    return Err(ForgeError::new(
                        ERR_RESILIENCE_IDEMPOTENCY_IN_FLIGHT,
                        "idempotency store capacity saturated by in-flight entries",
                    )
                    .with_context(key_str.to_owned()));
                }
            }

            let seq = state.next_seq;
            state.next_seq = state.next_seq.saturating_add(1);
            state
                .entries
                .insert(key_str.to_owned(), EntryState::InFlight { seq });
            seq
        };

        let mut guard = InFlightGuard {
            inner: Arc::clone(&self.inner),
            key: key_str.to_owned(),
            seq,
            active: true,
        };

        match f() {
            Ok(value) => {
                let expires_at = MonotonicTime::from_millis(
                    self.inner
                        .clock
                        .now()
                        .as_millis()
                        .saturating_add(self.inner.config.ttl_ms),
                );
                let mut state = self.lock_state();
                guard.active = false;
                state.entries.insert(
                    key_str.to_owned(),
                    EntryState::Completed {
                        value: value.clone(),
                        expires_at,
                        seq,
                    },
                );
                state.executed_count = state.executed_count.saturating_add(1);
                Ok(IdempotencyOutcome::Executed(value))
            }
            Err(err) => {
                let mut state = self.lock_state();
                guard.active = false;
                if matches!(
                    state.entries.get(key_str),
                    Some(EntryState::InFlight { seq: s }) if *s == seq
                ) {
                    state.entries.remove(key_str);
                }
                state.failed_executions = state.failed_executions.saturating_add(1);
                Err(err)
            }
        }
    }

    /// Actively removes all expired completed entries at `clock.now()`, returning
    /// the number of purged entries.
    pub fn purge_expired(&self) -> usize {
        let now = self.inner.clock.now();
        self.lock_state().purge_expired_at(now)
    }

    /// Returns `true` if a non-expired completed record currently exists for `key`.
    pub fn contains_completed(&self, key: &str) -> bool {
        let now = self.inner.clock.now();
        let state = self.lock_state();
        matches!(
            state.entries.get(key),
            Some(EntryState::Completed { expires_at, .. }) if now < *expires_at
        )
    }

    /// Returns the number of currently tracked entries (including not-yet-purged expired entries).
    pub fn len(&self) -> usize {
        self.lock_state().entries.len()
    }

    /// Returns `true` if no entries are currently tracked.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Returns a diagnostic [`IdempotencyStats`] snapshot.
    pub fn stats(&self) -> IdempotencyStats {
        let state = self.lock_state();
        let mut in_flight_entries = 0_usize;
        let mut completed_entries = 0_usize;
        for entry in state.entries.values() {
            match entry {
                EntryState::InFlight { .. } => in_flight_entries += 1,
                EntryState::Completed { .. } => completed_entries += 1,
            }
        }
        IdempotencyStats {
            active_entries: state.entries.len(),
            in_flight_entries,
            completed_entries,
            executed_count: state.executed_count,
            replayed_count: state.replayed_count,
            in_flight_conflicts: state.in_flight_conflicts,
            failed_executions: state.failed_executions,
            expired_evictions: state.expired_evictions,
            capacity_evictions: state.capacity_evictions,
        }
    }

    fn lock_state(&self) -> std::sync::MutexGuard<'_, StoreState<T>> {
        self.inner
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }
}

struct InFlightGuard<T, C> {
    inner: Arc<IdempotencyInner<T, C>>,
    key: String,
    seq: u64,
    active: bool,
}

impl<T, C> Drop for InFlightGuard<T, C> {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        let mut state = self
            .inner
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if matches!(
            state.entries.get(&self.key),
            Some(EntryState::InFlight { seq }) if *seq == self.seq
        ) {
            state.entries.remove(&self.key);
            state.failed_executions = state.failed_executions.saturating_add(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ManualClock;

    #[test]
    fn rejects_invalid_config_and_empty_key() -> Result<()> {
        assert_eq!(
            IdempotencyConfig::new(0, 10).err().map(|e| e.code()),
            Some(ERR_RESILIENCE_INVALID_CONFIG)
        );
        assert_eq!(
            IdempotencyConfig::new(100, 0).err().map(|e| e.code()),
            Some(ERR_RESILIENCE_INVALID_CONFIG)
        );

        let store = IdempotencyStore::<u32, _>::with_clock(
            IdempotencyConfig::new(1_000, 8)?,
            ManualClock::new(),
        )?;
        let err = store.execute("", || Ok(1_u32)).err();
        assert_eq!(
            err.map(|e| e.code()),
            Some(ERR_RESILIENCE_IDEMPOTENCY_INVALID_KEY)
        );
        Ok(())
    }

    #[test]
    fn panic_in_closure_cleans_up_in_flight_slot() -> Result<()> {
        let store = IdempotencyStore::<u32, _>::with_clock(
            IdempotencyConfig::new(1_000, 4)?,
            ManualClock::new(),
        )?;
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = store.execute("panic-key", || -> Result<u32> {
                std::panic::resume_unwind(Box::new("simulated panic"));
            });
        }));
        assert!(res.is_err());
        assert!(store.is_empty());

        // Subsequent execution succeeds cleanly without being stuck InFlight.
        let outcome = store.execute("panic-key", || Ok(77_u32))?;
        assert_eq!(outcome, IdempotencyOutcome::Executed(77));
        Ok(())
    }
}
