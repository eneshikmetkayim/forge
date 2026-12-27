//! AIMD / TCP-Vegas-style [`AdaptiveLimiter`] dynamically adjusting concurrency
//! limits based on observed request latency and failures with RAII permit release.

use std::sync::{Arc, Mutex, PoisonError};

use forge_foundation::{ForgeError, Result};
use serde::{Deserialize, Serialize};

use crate::{ERR_RESILIENCE_ADAPTIVE_LIMIT_REJECTED, ERR_RESILIENCE_INVALID_CONFIG};

/// Configuration for [`AdaptiveLimiter`].
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct AdaptiveLimitConfig {
    /// Minimum concurrency floor (must be `>= 1`).
    pub min_limit: usize,
    /// Initial dynamic concurrency limit (`min_limit <= initial_limit <= max_limit`).
    pub initial_limit: usize,
    /// Maximum concurrency ceiling (`>= min_limit`).
    pub max_limit: usize,
    /// Target latency threshold in milliseconds (must be `>= 1`).
    ///
    /// Completions with `latency_ms <= target_latency_ms` increase the limit additively;
    /// completions with `latency_ms > target_latency_ms` trigger multiplicative backoff.
    pub target_latency_ms: u64,
    /// Additive concurrency increase applied on each fast success (must be `>= 1`).
    pub additive_increase: usize,
    /// Multiplicative decrease factor applied on latency spikes, explicit failures,
    /// or dropped permits without recorded success (must be finite and in `(0.0, 1.0)`).
    pub multiplicative_decrease: f64,
}

impl AdaptiveLimitConfig {
    /// Creates and validates an [`AdaptiveLimitConfig`].
    ///
    /// # Errors
    ///
    /// Returns [`ERR_RESILIENCE_INVALID_CONFIG`] if any parameter violates bounds.
    pub fn new(
        min_limit: usize,
        initial_limit: usize,
        max_limit: usize,
        target_latency_ms: u64,
        additive_increase: usize,
        multiplicative_decrease: f64,
    ) -> Result<Self> {
        let cfg = Self {
            min_limit,
            initial_limit,
            max_limit,
            target_latency_ms,
            additive_increase,
            multiplicative_decrease,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    /// Validates all adaptive limiter invariants.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_RESILIENCE_INVALID_CONFIG`] if bounds or decrease factor are invalid.
    pub fn validate(&self) -> Result<()> {
        if self.min_limit == 0 {
            return Err(ForgeError::new(
                ERR_RESILIENCE_INVALID_CONFIG,
                "AdaptiveLimitConfig::min_limit must be at least 1",
            ));
        }
        if self.max_limit < self.min_limit {
            return Err(ForgeError::new(
                ERR_RESILIENCE_INVALID_CONFIG,
                "AdaptiveLimitConfig::max_limit must be >= min_limit",
            ));
        }
        if self.initial_limit < self.min_limit || self.initial_limit > self.max_limit {
            return Err(ForgeError::new(
                ERR_RESILIENCE_INVALID_CONFIG,
                "AdaptiveLimitConfig::initial_limit must be within [min_limit, max_limit]",
            ));
        }
        if self.target_latency_ms == 0 {
            return Err(ForgeError::new(
                ERR_RESILIENCE_INVALID_CONFIG,
                "AdaptiveLimitConfig::target_latency_ms must be at least 1",
            ));
        }
        if self.additive_increase == 0 {
            return Err(ForgeError::new(
                ERR_RESILIENCE_INVALID_CONFIG,
                "AdaptiveLimitConfig::additive_increase must be at least 1",
            ));
        }
        if !self.multiplicative_decrease.is_finite()
            || self.multiplicative_decrease <= 0.0
            || self.multiplicative_decrease >= 1.0
        {
            return Err(ForgeError::new(
                ERR_RESILIENCE_INVALID_CONFIG,
                "AdaptiveLimitConfig::multiplicative_decrease must be finite and strictly within (0.0, 1.0)",
            ));
        }
        Ok(())
    }
}

/// Diagnostic snapshot returned by [`AdaptiveLimiter::stats`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdaptiveLimitStats {
    /// Current dynamic concurrency limit (`min_limit..=max_limit`).
    pub current_limit: usize,
    /// Number of currently held in-flight permits.
    pub in_flight: usize,
    /// Total number of acquired permits.
    pub accepted: u64,
    /// Total number of acquire attempts rejected because `in_flight >= current_limit`.
    pub rejected: u64,
    /// Total number of multiplicative reductions caused by latency exceeding `target_latency_ms`.
    pub latency_sheds: u64,
}

#[derive(Debug)]
struct AdaptiveState {
    current_limit: usize,
    in_flight: usize,
    accepted: u64,
    rejected: u64,
    latency_sheds: u64,
}

#[derive(Debug)]
struct AdaptiveInner {
    config: AdaptiveLimitConfig,
    state: Mutex<AdaptiveState>,
}

/// RAII permit acquired from [`AdaptiveLimiter::try_acquire`].
///
/// Call [`Self::record_success`] with the observed latency upon normal completion,
/// or [`Self::record_failure`] when the downstream call fails. Dropping an unrecorded
/// permit (for example due to early return, cancellation, or panic) unconditionally
/// releases the in-flight slot and applies multiplicative backoff to protect
/// downstream capacity.
#[derive(Debug)]
pub struct AdaptivePermit {
    inner: Arc<AdaptiveInner>,
    recorded: bool,
}

impl AdaptivePermit {
    /// Releases the permit and records a successful completion with observed
    /// `latency_ms`.
    ///
    /// - If `latency_ms <= target_latency_ms`, increases `current_limit` additively
    ///   by `additive_increase` (clamped to `max_limit`).
    /// - If `latency_ms > target_latency_ms`, increments `latency_sheds` and shrinks
    ///   `current_limit` multiplicatively (clamped to `min_limit`).
    pub fn record_success(mut self, latency_ms: u64) {
        self.recorded = true;
        let mut state = self
            .inner
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        state.in_flight = state.in_flight.saturating_sub(1);

        if latency_ms <= self.inner.config.target_latency_ms {
            state.current_limit = state
                .current_limit
                .saturating_add(self.inner.config.additive_increase)
                .min(self.inner.config.max_limit);
        } else {
            state.latency_sheds = state.latency_sheds.saturating_add(1);
            state.current_limit = apply_multiplicative_decrease(
                state.current_limit,
                self.inner.config.min_limit,
                self.inner.config.multiplicative_decrease,
            );
        }
    }

    /// Releases the permit and records an execution failure, shrinking
    /// `current_limit` multiplicatively down to `min_limit`.
    pub fn record_failure(mut self) {
        self.recorded = true;
        let mut state = self
            .inner
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        state.in_flight = state.in_flight.saturating_sub(1);
        state.current_limit = apply_multiplicative_decrease(
            state.current_limit,
            self.inner.config.min_limit,
            self.inner.config.multiplicative_decrease,
        );
    }
}

impl Drop for AdaptivePermit {
    fn drop(&mut self) {
        if self.recorded {
            return;
        }
        let mut state = self
            .inner
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        state.in_flight = state.in_flight.saturating_sub(1);
        state.current_limit = apply_multiplicative_decrease(
            state.current_limit,
            self.inner.config.min_limit,
            self.inner.config.multiplicative_decrease,
        );
    }
}

/// Thread-safe, clonable AIMD adaptive concurrency limiter.
#[derive(Debug, Clone)]
pub struct AdaptiveLimiter {
    inner: Arc<AdaptiveInner>,
}

impl AdaptiveLimiter {
    /// Creates a new [`AdaptiveLimiter`] with validated `config`.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_RESILIENCE_INVALID_CONFIG`] if `config` fails validation.
    pub fn new(config: AdaptiveLimitConfig) -> Result<Self> {
        config.validate()?;
        Ok(Self {
            inner: Arc::new(AdaptiveInner {
                config,
                state: Mutex::new(AdaptiveState {
                    current_limit: config.initial_limit,
                    in_flight: 0,
                    accepted: 0,
                    rejected: 0,
                    latency_sheds: 0,
                }),
            }),
        })
    }

    /// Returns the immutable [`AdaptiveLimitConfig`].
    pub fn config(&self) -> AdaptiveLimitConfig {
        self.inner.config
    }

    /// Returns the current dynamic concurrency limit.
    pub fn current_limit(&self) -> usize {
        self.lock_state().current_limit
    }

    /// Returns the current number of held in-flight permits.
    pub fn in_flight(&self) -> usize {
        self.lock_state().in_flight
    }

    /// Returns a live [`AdaptiveLimitStats`] snapshot.
    pub fn stats(&self) -> AdaptiveLimitStats {
        let state = self.lock_state();
        AdaptiveLimitStats {
            current_limit: state.current_limit,
            in_flight: state.in_flight,
            accepted: state.accepted,
            rejected: state.rejected,
            latency_sheds: state.latency_sheds,
        }
    }

    /// Attempts to acquire an [`AdaptivePermit`] without blocking.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_RESILIENCE_ADAPTIVE_LIMIT_REJECTED`] if `in_flight >= current_limit`.
    pub fn try_acquire(&self) -> Result<AdaptivePermit> {
        let mut state = self.lock_state();
        if state.in_flight >= state.current_limit {
            state.rejected = state.rejected.saturating_add(1);
            return Err(ForgeError::new(
                ERR_RESILIENCE_ADAPTIVE_LIMIT_REJECTED,
                "AdaptiveLimitRejected: dynamic concurrency limit reached",
            )
            .with_context(format!(
                "current_limit={}, in_flight={}",
                state.current_limit, state.in_flight
            )));
        }

        state.in_flight += 1;
        state.accepted = state.accepted.saturating_add(1);
        Ok(AdaptivePermit {
            inner: Arc::clone(&self.inner),
            recorded: false,
        })
    }

    fn lock_state(&self) -> std::sync::MutexGuard<'_, AdaptiveState> {
        self.inner
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }
}

#[allow(
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss
)]
fn apply_multiplicative_decrease(current: usize, min_limit: usize, factor: f64) -> usize {
    if current <= min_limit {
        return min_limit;
    }
    let scaled = ((current as f64) * factor).floor() as usize;
    scaled.min(current.saturating_sub(1)).max(min_limit)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_invalid_adaptive_configs() {
        let invalid_cases = [
            AdaptiveLimitConfig::new(0, 1, 10, 50, 1, 0.5),
            AdaptiveLimitConfig::new(5, 5, 4, 50, 1, 0.5),
            AdaptiveLimitConfig::new(2, 1, 10, 50, 1, 0.5),
            AdaptiveLimitConfig::new(2, 11, 10, 50, 1, 0.5),
            AdaptiveLimitConfig::new(2, 4, 10, 0, 1, 0.5),
            AdaptiveLimitConfig::new(2, 4, 10, 50, 0, 0.5),
            AdaptiveLimitConfig::new(2, 4, 10, 50, 1, 0.0),
            AdaptiveLimitConfig::new(2, 4, 10, 50, 1, 1.0),
            AdaptiveLimitConfig::new(2, 4, 10, 50, 1, f64::NAN),
        ];

        for case in invalid_cases {
            assert_eq!(
                case.err().map(|e| e.code()),
                Some(ERR_RESILIENCE_INVALID_CONFIG)
            );
        }
    }
}
