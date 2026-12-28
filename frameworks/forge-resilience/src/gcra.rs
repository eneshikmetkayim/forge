//! Pure-safe Generic Cell Rate Algorithm (GCRA) keyed rate limiter with
//! deterministic virtual-clock checks and bounded oldest-TAT eviction to
//! prevent unbounded memory `DoS` from attacker-controlled keys.

use core::hash::Hash;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use forge_foundation::{ForgeError, Result};
use serde::{Deserialize, Serialize};

use crate::ERR_RESILIENCE_INVALID_CONFIG;
use crate::clock::{Clock, SystemClock};

/// Configuration for [`GcraRateLimiter`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct GcraConfig {
    /// Steady-state emission interval `T` in milliseconds between allowed requests (`>= 1`).
    pub emission_interval_ms: u64,
    /// Maximum instantaneous burst capacity `B` (`>= 1`). Delay variation tolerance is `(B - 1) * T`.
    pub burst_capacity: u32,
    /// Hard upper bound on the number of distinct keys tracked simultaneously (`>= 1`).
    pub max_keys: usize,
}

impl GcraConfig {
    /// Creates and validates a [`GcraConfig`].
    ///
    /// # Errors
    ///
    /// Returns [`ERR_RESILIENCE_INVALID_CONFIG`] if `emission_interval_ms == 0`,
    /// `burst_capacity == 0`, or `max_keys == 0`.
    pub fn new(emission_interval_ms: u64, burst_capacity: u32, max_keys: usize) -> Result<Self> {
        let cfg = Self {
            emission_interval_ms,
            burst_capacity,
            max_keys,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    /// Validates GCRA configuration invariants.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_RESILIENCE_INVALID_CONFIG`] if any parameter is zero.
    pub fn validate(&self) -> Result<()> {
        if self.emission_interval_ms == 0 {
            return Err(ForgeError::new(
                ERR_RESILIENCE_INVALID_CONFIG,
                "GcraConfig::emission_interval_ms must be at least 1",
            ));
        }
        if self.burst_capacity == 0 {
            return Err(ForgeError::new(
                ERR_RESILIENCE_INVALID_CONFIG,
                "GcraConfig::burst_capacity must be at least 1",
            ));
        }
        if self.max_keys == 0 {
            return Err(ForgeError::new(
                ERR_RESILIENCE_INVALID_CONFIG,
                "GcraConfig::max_keys must be at least 1",
            ));
        }
        Ok(())
    }
}

/// Decision returned by [`GcraRateLimiter::check_at`] and [`GcraRateLimiter::check`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum GcraDecision {
    /// Request conforms to the GCRA rate and burst limits.
    Allowed {
        /// Number of additional requests that could still be admitted immediately at `now_ms`.
        remaining_burst: u32,
        /// Milliseconds from `now_ms` until the key's full burst capacity is restored (`TAT - now`).
        reset_after_ms: u64,
    },
    /// Request exceeds the GCRA burst limit.
    Rejected {
        /// Minimum milliseconds to wait before the next request for this key will be admitted.
        retry_after_ms: u64,
    },
}

impl GcraDecision {
    /// Returns `true` if this decision admitted the request.
    pub const fn is_allowed(self) -> bool {
        matches!(self, Self::Allowed { .. })
    }

    /// Returns `true` if this decision rejected the request.
    pub const fn is_rejected(self) -> bool {
        matches!(self, Self::Rejected { .. })
    }
}

/// Diagnostic statistics snapshot for [`GcraRateLimiter`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GcraStats {
    /// Number of distinct keys currently tracked (always `<= config.max_keys`).
    pub tracked_keys: usize,
    /// Total number of admitted requests.
    pub allowed_count: u64,
    /// Total number of rejected requests.
    pub rejected_count: u64,
    /// Total number of key entries evicted to enforce `max_keys`.
    pub evicted_keys: u64,
}

#[derive(Debug, Clone, Copy)]
struct KeyEntry {
    tat_ms: u64,
    last_seen_seq: u64,
}

#[derive(Debug)]
struct GcraState<K> {
    entries: HashMap<K, KeyEntry>,
    next_seq: u64,
    allowed_count: u64,
    rejected_count: u64,
    evicted_keys: u64,
}

impl<K> GcraState<K> {
    fn new() -> Self {
        Self {
            entries: HashMap::new(),
            next_seq: 1,
            allowed_count: 0,
            rejected_count: 0,
            evicted_keys: 0,
        }
    }
}

/// Thread-safe, clonable Generic Cell Rate Algorithm (GCRA) keyed rate limiter.
///
/// Tracks per-key Theoretical Arrival Times (`TAT`) in a bounded table of at most
/// `max_keys` entries, evicting the oldest-TAT / least-recently-used entry when
/// at capacity to prevent unbounded memory growth under attacker key floods.
#[derive(Debug)]
pub struct GcraRateLimiter<K, C = SystemClock> {
    config: GcraConfig,
    clock: C,
    state: Arc<Mutex<GcraState<K>>>,
}

impl<K, C: Clone> Clone for GcraRateLimiter<K, C> {
    fn clone(&self) -> Self {
        Self {
            config: self.config,
            clock: self.clock.clone(),
            state: Arc::clone(&self.state),
        }
    }
}

impl<K> GcraRateLimiter<K, SystemClock>
where
    K: Eq + Hash + Clone,
{
    /// Creates a new [`GcraRateLimiter`] backed by [`SystemClock`].
    ///
    /// # Errors
    ///
    /// Returns [`ERR_RESILIENCE_INVALID_CONFIG`] if `config` is invalid.
    pub fn new(config: GcraConfig) -> Result<Self> {
        Self::with_clock(config, SystemClock::new())
    }
}

impl<K, C> GcraRateLimiter<K, C>
where
    K: Eq + Hash + Clone,
    C: Clock,
{
    /// Creates a new [`GcraRateLimiter`] using a custom [`Clock`].
    ///
    /// # Errors
    ///
    /// Returns [`ERR_RESILIENCE_INVALID_CONFIG`] if `config` is invalid.
    pub fn with_clock(config: GcraConfig, clock: C) -> Result<Self> {
        config.validate()?;
        Ok(Self {
            config,
            clock,
            state: Arc::new(Mutex::new(GcraState::new())),
        })
    }

    /// Returns the validated [`GcraConfig`].
    pub const fn config(&self) -> GcraConfig {
        self.config
    }

    /// Evaluates the GCRA rate limit for `key` using the limiter's configured [`Clock`].
    pub fn check(&self, key: K) -> GcraDecision {
        let now_ms = self.clock.now().as_millis();
        self.check_at(key, now_ms)
    }

    /// Evaluates the GCRA rate limit for `key` at deterministic virtual timestamp `now_ms`.
    pub fn check_at(&self, key: K, now_ms: u64) -> GcraDecision {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);

        let t = u128::from(self.config.emission_interval_ms);
        let burst = u128::from(self.config.burst_capacity);
        let tau = burst.saturating_sub(1).saturating_mul(t);
        let now = u128::from(now_ms);

        let current_tat = guard
            .entries
            .get(&key)
            .map_or(now, |entry| u128::from(entry.tat_ms));

        // GCRA admission test: allow iff now >= tat - tau  <=>  now + tau >= tat.
        let allow_horizon = now.saturating_add(tau);
        if allow_horizon < current_tat {
            let retry_after = current_tat.saturating_sub(allow_horizon);
            let retry_after_ms = u64::try_from(retry_after).unwrap_or(u64::MAX);
            guard.rejected_count = guard.rejected_count.saturating_add(1);
            // Touch LRU sequence on existing entry without changing TAT.
            let seq = guard.next_seq;
            guard.next_seq = guard.next_seq.saturating_add(1);
            if let Some(entry) = guard.entries.get_mut(&key) {
                entry.last_seen_seq = seq;
            }
            return GcraDecision::Rejected { retry_after_ms };
        }

        // Admitted: compute new TAT = max(current_tat, now) + T.
        let new_tat = current_tat.max(now).saturating_add(t);
        let new_tat_u64 = u64::try_from(new_tat).unwrap_or(u64::MAX);

        if !guard.entries.contains_key(&key) && guard.entries.len() >= self.config.max_keys {
            evict_oldest_tat_entry(&mut guard);
        }

        let seq = guard.next_seq;
        guard.next_seq = guard.next_seq.saturating_add(1);
        guard.entries.insert(
            key,
            KeyEntry {
                tat_ms: new_tat_u64,
                last_seen_seq: seq,
            },
        );
        guard.allowed_count = guard.allowed_count.saturating_add(1);

        let reset_after_ms = u64::try_from(new_tat.saturating_sub(now)).unwrap_or(u64::MAX);
        let full_window = now.saturating_add(burst.saturating_mul(t));
        let remaining_burst =
            u32::try_from(full_window.saturating_sub(new_tat) / t).unwrap_or(u32::MAX);

        GcraDecision::Allowed {
            remaining_burst,
            reset_after_ms,
        }
    }

    /// Returns the number of currently tracked keys.
    pub fn tracked_keys(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entries
            .len()
    }

    /// Returns a diagnostic [`GcraStats`] snapshot.
    pub fn stats(&self) -> GcraStats {
        let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        GcraStats {
            tracked_keys: guard.entries.len(),
            allowed_count: guard.allowed_count,
            rejected_count: guard.rejected_count,
            evicted_keys: guard.evicted_keys,
        }
    }
}

fn evict_oldest_tat_entry<K: Eq + Hash + Clone>(state: &mut GcraState<K>) {
    let victim = state
        .entries
        .iter()
        .min_by_key(|(_, entry)| (entry.tat_ms, entry.last_seen_seq))
        .map(|(k, _)| k.clone());

    if let Some(key) = victim {
        state.entries.remove(&key);
        state.evicted_keys = state.evicted_keys.saturating_add(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gcra_exact_burst_emission_and_retry_after() -> Result<()> {
        let cfg = GcraConfig::new(100, 3, 16)?;
        let limiter = GcraRateLimiter::<String>::new(cfg)?;

        assert_eq!(
            limiter.check_at("tenant-a".to_owned(), 0),
            GcraDecision::Allowed {
                remaining_burst: 2,
                reset_after_ms: 100,
            }
        );
        assert_eq!(
            limiter.check_at("tenant-a".to_owned(), 0),
            GcraDecision::Allowed {
                remaining_burst: 1,
                reset_after_ms: 200,
            }
        );
        assert_eq!(
            limiter.check_at("tenant-a".to_owned(), 0),
            GcraDecision::Allowed {
                remaining_burst: 0,
                reset_after_ms: 300,
            }
        );
        assert_eq!(
            limiter.check_at("tenant-a".to_owned(), 0),
            GcraDecision::Rejected {
                retry_after_ms: 100,
            }
        );
        assert_eq!(
            limiter.check_at("tenant-a".to_owned(), 99),
            GcraDecision::Rejected { retry_after_ms: 1 }
        );
        assert_eq!(
            limiter.check_at("tenant-a".to_owned(), 100),
            GcraDecision::Allowed {
                remaining_burst: 0,
                reset_after_ms: 300,
            }
        );
        Ok(())
    }

    #[test]
    fn bounded_table_evicts_oldest_tat_under_attacker_flood() -> Result<()> {
        let cfg = GcraConfig::new(100, 2, 4)?;
        let limiter = GcraRateLimiter::<u64>::new(cfg)?;

        for key in 0_u64..100 {
            let decision = limiter.check_at(key, key * 10);
            assert!(decision.is_allowed());
            assert!(limiter.tracked_keys() <= 4);
        }

        let stats = limiter.stats();
        assert_eq!(stats.tracked_keys, 4);
        assert_eq!(stats.evicted_keys, 96);
        assert_eq!(stats.allowed_count, 100);
        Ok(())
    }
}
