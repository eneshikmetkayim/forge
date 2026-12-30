//! Pure-safe count-based [`SlidingWindowCircuitBreaker`] driven by a
//! deterministic virtual millisecond clock.
//!
//! Tracks the last `window_size` call outcomes in a bounded ring buffer and
//! implements the `Closed -> Open -> HalfOpen -> Closed | Open` state machine:
//!
//! - **Closed:** Records successes and failures in the sliding window. Once at
//!   least `min_calls` outcomes are in the window and
//!   `window_failures / window_calls >= failure_rate_threshold`, trips to
//!   [`CircuitState::Open`].
//! - **Open:** Rejects all calls until `now_ms - opened_at_ms >= open_duration_ms`,
//!   then transitions to [`CircuitState::HalfOpen`].
//! - **`HalfOpen`:** Admits up to `half_open_max_probes` trial calls. If all
//!   `half_open_max_probes` succeed, resets the sliding window and closes; on
//!   any failure, immediately re-opens for another `open_duration_ms`.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, PoisonError};

use forge_foundation::{ForgeError, Result};
use serde::{Deserialize, Serialize};

use crate::{CircuitState, ERR_RESILIENCE_CIRCUIT_OPEN, ERR_RESILIENCE_INVALID_CONFIG};

/// Configuration for [`SlidingWindowCircuitBreaker`].
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct SlidingBreakerConfig {
    /// Maximum number of recent call outcomes retained in the sliding window (`>= 1`).
    pub window_size: usize,
    /// Minimum recorded calls required before evaluating `failure_rate_threshold` (`1..=window_size`).
    pub min_calls: usize,
    /// Failure rate in `(0.0, 1.0]` at or above which the circuit trips `Open`.
    pub failure_rate_threshold: f64,
    /// Cooldown duration in milliseconds spent in [`CircuitState::Open`] (`>= 1`).
    pub open_duration_ms: u64,
    /// Maximum trial probes admitted in [`CircuitState::HalfOpen`] (and required
    /// successes to transition back to [`CircuitState::Closed`]) (`>= 1`).
    pub half_open_max_probes: u32,
}

impl SlidingBreakerConfig {
    /// Creates and validates a [`SlidingBreakerConfig`].
    ///
    /// # Errors
    ///
    /// Returns [`ERR_RESILIENCE_INVALID_CONFIG`] if any configuration invariant
    /// is violated.
    pub fn new(
        window_size: usize,
        min_calls: usize,
        failure_rate_threshold: f64,
        open_duration_ms: u64,
        half_open_max_probes: u32,
    ) -> Result<Self> {
        let cfg = Self {
            window_size,
            min_calls,
            failure_rate_threshold,
            open_duration_ms,
            half_open_max_probes,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    /// Validates all [`SlidingBreakerConfig`] invariants.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_RESILIENCE_INVALID_CONFIG`] if `window_size == 0`,
    /// `min_calls == 0`, `min_calls > window_size`, `failure_rate_threshold`
    /// is non-finite or outside `(0.0, 1.0]`, `open_duration_ms == 0`, or
    /// `half_open_max_probes == 0`.
    pub fn validate(&self) -> Result<()> {
        if self.window_size == 0 {
            return Err(ForgeError::new(
                ERR_RESILIENCE_INVALID_CONFIG,
                "SlidingBreakerConfig::window_size must be at least 1",
            ));
        }
        if self.min_calls == 0 || self.min_calls > self.window_size {
            return Err(ForgeError::new(
                ERR_RESILIENCE_INVALID_CONFIG,
                "SlidingBreakerConfig::min_calls must be within 1..=window_size",
            ));
        }
        if !self.failure_rate_threshold.is_finite()
            || self.failure_rate_threshold <= 0.0
            || self.failure_rate_threshold > 1.0
        {
            return Err(ForgeError::new(
                ERR_RESILIENCE_INVALID_CONFIG,
                "SlidingBreakerConfig::failure_rate_threshold must be finite and within (0.0, 1.0]",
            ));
        }
        if self.open_duration_ms == 0 {
            return Err(ForgeError::new(
                ERR_RESILIENCE_INVALID_CONFIG,
                "SlidingBreakerConfig::open_duration_ms must be at least 1",
            ));
        }
        if self.half_open_max_probes == 0 {
            return Err(ForgeError::new(
                ERR_RESILIENCE_INVALID_CONFIG,
                "SlidingBreakerConfig::half_open_max_probes must be at least 1",
            ));
        }
        Ok(())
    }
}

/// Metrics and state snapshot of [`SlidingWindowCircuitBreaker`] at a given
/// virtual timestamp.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct SlidingBreakerSnapshot {
    /// Current effective state at `now_ms`.
    pub state: CircuitState,
    /// Number of call outcomes currently in the sliding window.
    pub window_calls: usize,
    /// Number of failed calls currently in the sliding window.
    pub window_failures: usize,
    /// Exact failure rate `window_failures / window_calls` (`0.0` when window is empty).
    pub failure_rate: f64,
    /// Trial probes admitted so far in the current `HalfOpen` epoch (`0` outside `HalfOpen`).
    pub half_open_probes_admitted: u32,
    /// Successful trial probes recorded in the current `HalfOpen` epoch (`0` outside `HalfOpen`).
    pub half_open_probes_succeeded: u32,
    /// Cumulative calls admitted by [`SlidingWindowCircuitBreaker::allow_call`].
    pub total_admitted: u64,
    /// Cumulative calls rejected while `Open` or `HalfOpen` probe quota saturated.
    pub total_rejected: u64,
    /// Cumulative recorded successes.
    pub total_successes: u64,
    /// Cumulative recorded failures.
    pub total_failures: u64,
    /// Cumulative transitions into [`CircuitState::Open`].
    pub trip_count: u64,
}

#[derive(Debug, Clone, Copy)]
enum SlidingPhase {
    Closed,
    Open {
        opened_at_ms: u64,
    },
    HalfOpen {
        probes_admitted: u32,
        probes_succeeded: u32,
    },
}

#[derive(Debug)]
struct SlidingBreakerInner {
    config: SlidingBreakerConfig,
    phase: SlidingPhase,
    /// Ring buffer of recent outcomes (`true` = success, `false` = failure).
    window: VecDeque<bool>,
    window_failures: usize,
    total_admitted: u64,
    total_rejected: u64,
    total_successes: u64,
    total_failures: u64,
    trip_count: u64,
}

impl SlidingBreakerInner {
    fn refresh_phase(&mut self, now_ms: u64) {
        if let SlidingPhase::Open { opened_at_ms } = self.phase
            && now_ms.saturating_sub(opened_at_ms) >= self.config.open_duration_ms
        {
            self.phase = SlidingPhase::HalfOpen {
                probes_admitted: 0,
                probes_succeeded: 0,
            };
        }
    }

    const fn state(&self) -> CircuitState {
        match self.phase {
            SlidingPhase::Closed => CircuitState::Closed,
            SlidingPhase::Open { .. } => CircuitState::Open,
            SlidingPhase::HalfOpen { .. } => CircuitState::HalfOpen,
        }
    }

    fn push_outcome(&mut self, succeeded: bool) {
        if self.window.len() == self.config.window_size
            && let Some(evicted) = self.window.pop_front()
            && !evicted
        {
            self.window_failures = self.window_failures.saturating_sub(1);
        }
        self.window.push_back(succeeded);
        if !succeeded {
            self.window_failures = self.window_failures.saturating_add(1);
        }
    }

    #[allow(clippy::cast_precision_loss)]
    fn failure_rate(&self) -> f64 {
        if self.window.is_empty() {
            0.0
        } else {
            (self.window_failures as f64) / (self.window.len() as f64)
        }
    }

    fn trip_open(&mut self, now_ms: u64) {
        self.phase = SlidingPhase::Open {
            opened_at_ms: now_ms,
        };
        self.trip_count = self.trip_count.saturating_add(1);
    }
}

/// Thread-safe, deterministic virtual-clock count-based sliding-window circuit
/// breaker.
///
/// Cloning a [`SlidingWindowCircuitBreaker`] shares its underlying state.
#[derive(Debug, Clone)]
pub struct SlidingWindowCircuitBreaker {
    inner: Arc<Mutex<SlidingBreakerInner>>,
}

impl SlidingWindowCircuitBreaker {
    /// Creates a new [`SlidingWindowCircuitBreaker`] in [`CircuitState::Closed`].
    ///
    /// # Errors
    ///
    /// Returns [`ERR_RESILIENCE_INVALID_CONFIG`] if `config` fails validation.
    pub fn new(config: SlidingBreakerConfig) -> Result<Self> {
        config.validate()?;
        Ok(Self {
            inner: Arc::new(Mutex::new(SlidingBreakerInner {
                config,
                phase: SlidingPhase::Closed,
                window: VecDeque::with_capacity(config.window_size),
                window_failures: 0,
                total_admitted: 0,
                total_rejected: 0,
                total_successes: 0,
                total_failures: 0,
                trip_count: 0,
            })),
        })
    }

    /// Returns the immutable [`SlidingBreakerConfig`].
    pub fn config(&self) -> SlidingBreakerConfig {
        let guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        guard.config
    }

    /// Returns the effective [`CircuitState`] at virtual timestamp `now_ms`.
    pub fn state_at(&self, now_ms: u64) -> CircuitState {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        guard.refresh_phase(now_ms);
        guard.state()
    }

    /// Checks whether a call is permitted at virtual timestamp `now_ms`.
    ///
    /// - In [`CircuitState::Closed`], always admits.
    /// - In [`CircuitState::Open`], transitions to [`CircuitState::HalfOpen`]
    ///   if `open_duration_ms` has elapsed; otherwise rejects.
    /// - In [`CircuitState::HalfOpen`], admits up to `half_open_max_probes`
    ///   trial probes and rejects additional calls while saturated.
    pub fn allow_call(&self, now_ms: u64) -> bool {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        guard.refresh_phase(now_ms);
        let max_probes = guard.config.half_open_max_probes;

        match &mut guard.phase {
            SlidingPhase::Closed => {
                guard.total_admitted = guard.total_admitted.saturating_add(1);
                true
            }
            SlidingPhase::Open { .. } => {
                guard.total_rejected = guard.total_rejected.saturating_add(1);
                false
            }
            SlidingPhase::HalfOpen {
                probes_admitted, ..
            } => {
                if *probes_admitted < max_probes {
                    *probes_admitted = probes_admitted.saturating_add(1);
                    guard.total_admitted = guard.total_admitted.saturating_add(1);
                    true
                } else {
                    guard.total_rejected = guard.total_rejected.saturating_add(1);
                    false
                }
            }
        }
    }

    /// Records a successful call outcome at virtual timestamp `now_ms`.
    pub fn record_success(&self, now_ms: u64) {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        guard.refresh_phase(now_ms);
        guard.total_successes = guard.total_successes.saturating_add(1);

        match guard.phase {
            SlidingPhase::Closed => {
                guard.push_outcome(true);
            }
            SlidingPhase::HalfOpen {
                probes_admitted,
                probes_succeeded,
            } => {
                let next_succeeded = probes_succeeded.saturating_add(1);
                if next_succeeded >= guard.config.half_open_max_probes {
                    guard.window.clear();
                    guard.window_failures = 0;
                    guard.phase = SlidingPhase::Closed;
                } else {
                    guard.phase = SlidingPhase::HalfOpen {
                        probes_admitted,
                        probes_succeeded: next_succeeded,
                    };
                }
            }
            SlidingPhase::Open { .. } => {}
        }
    }

    /// Records a failed call outcome at virtual timestamp `now_ms`.
    pub fn record_failure(&self, now_ms: u64) {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        guard.refresh_phase(now_ms);
        guard.total_failures = guard.total_failures.saturating_add(1);

        match guard.phase {
            SlidingPhase::Closed => {
                guard.push_outcome(false);
                if guard.window.len() >= guard.config.min_calls
                    && guard.failure_rate() >= guard.config.failure_rate_threshold
                {
                    guard.trip_open(now_ms);
                }
            }
            SlidingPhase::HalfOpen { .. } => {
                guard.trip_open(now_ms);
            }
            SlidingPhase::Open { .. } => {}
        }
    }

    /// Executes synchronous operation `op` guarded by this circuit breaker at
    /// virtual timestamp `now_ms`.
    ///
    /// # Errors
    ///
    /// - Returns [`ERR_RESILIENCE_CIRCUIT_OPEN`] immediately without invoking
    ///   `op` if the breaker rejects the call.
    /// - Propagates any error returned by `op` after recording a failure.
    pub fn call_at<T, F>(&self, now_ms: u64, op: F) -> Result<T>
    where
        F: FnOnce() -> Result<T>,
    {
        if !self.allow_call(now_ms) {
            return Err(ForgeError::new(
                ERR_RESILIENCE_CIRCUIT_OPEN,
                "sliding-window circuit breaker is open or half-open probe quota is saturated",
            ));
        }
        match op() {
            Ok(value) => {
                self.record_success(now_ms);
                Ok(value)
            }
            Err(err) => {
                self.record_failure(now_ms);
                Err(err)
            }
        }
    }

    /// Returns a [`SlidingBreakerSnapshot`] evaluated at virtual timestamp `now_ms`.
    pub fn snapshot(&self, now_ms: u64) -> SlidingBreakerSnapshot {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        guard.refresh_phase(now_ms);

        let (half_open_probes_admitted, half_open_probes_succeeded) = match guard.phase {
            SlidingPhase::HalfOpen {
                probes_admitted,
                probes_succeeded,
            } => (probes_admitted, probes_succeeded),
            SlidingPhase::Closed | SlidingPhase::Open { .. } => (0, 0),
        };

        SlidingBreakerSnapshot {
            state: guard.state(),
            window_calls: guard.window.len(),
            window_failures: guard.window_failures,
            failure_rate: guard.failure_rate(),
            half_open_probes_admitted,
            half_open_probes_succeeded,
            total_admitted: guard.total_admitted,
            total_rejected: guard.total_rejected,
            total_successes: guard.total_successes,
            total_failures: guard.total_failures,
            trip_count: guard.trip_count,
        }
    }

    /// Resets the breaker back to [`CircuitState::Closed`] with an empty sliding
    /// window (preserving cumulative diagnostic counters).
    pub fn reset(&self) {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        guard.phase = SlidingPhase::Closed;
        guard.window.clear();
        guard.window_failures = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn full_closed_open_half_open_closed_and_reopen_lifecycle() -> Result<()> {
        let cfg = SlidingBreakerConfig::new(4, 4, 0.5, 1_000, 2)?;
        let breaker = SlidingWindowCircuitBreaker::new(cfg)?;

        // 2 successes, 2 failures => 4 calls, 50% failure rate => trips Open at t = 100.
        for _ in 0..2 {
            assert!(breaker.allow_call(100));
            breaker.record_success(100);
        }
        assert!(breaker.allow_call(100));
        breaker.record_failure(100);
        assert_eq!(breaker.state_at(100), CircuitState::Closed);

        assert!(breaker.allow_call(100));
        breaker.record_failure(100);
        assert_eq!(breaker.state_at(100), CircuitState::Open);
        assert!(!breaker.allow_call(1_099));

        // At t = 1100 (1000ms later), enters HalfOpen and allows exactly 2 probes.
        assert_eq!(breaker.state_at(1_100), CircuitState::HalfOpen);
        assert!(breaker.allow_call(1_100));
        assert!(breaker.allow_call(1_100));
        assert!(!breaker.allow_call(1_100));

        // First probe fails => immediately re-opens at t = 1100.
        breaker.record_failure(1_100);
        assert_eq!(breaker.state_at(1_100), CircuitState::Open);
        assert!(!breaker.allow_call(2_099));

        // At t = 2100, enters HalfOpen again; 2 successes close the breaker.
        assert!(breaker.allow_call(2_100));
        breaker.record_success(2_100);
        assert_eq!(breaker.state_at(2_100), CircuitState::HalfOpen);
        assert!(breaker.allow_call(2_100));
        breaker.record_success(2_100);
        assert_eq!(breaker.state_at(2_100), CircuitState::Closed);

        let snap = breaker.snapshot(2_100);
        assert_eq!(snap.trip_count, 2);
        assert_eq!(snap.window_calls, 0);
        assert_eq!(snap.window_failures, 0);
        Ok(())
    }

    #[test]
    fn rejects_invalid_sliding_breaker_config() {
        assert!(SlidingBreakerConfig::new(0, 1, 0.5, 100, 1).is_err());
        assert!(SlidingBreakerConfig::new(4, 0, 0.5, 100, 1).is_err());
        assert!(SlidingBreakerConfig::new(4, 5, 0.5, 100, 1).is_err());
        assert!(SlidingBreakerConfig::new(4, 2, 0.0, 100, 1).is_err());
        assert!(SlidingBreakerConfig::new(4, 2, 1.1, 100, 1).is_err());
        assert!(SlidingBreakerConfig::new(4, 2, 0.5, 0, 1).is_err());
        assert!(SlidingBreakerConfig::new(4, 2, 0.5, 100, 0).is_err());
    }
}
