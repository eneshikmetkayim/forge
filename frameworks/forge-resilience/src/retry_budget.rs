//! Pure-safe deterministic virtual-clock [`RetryBudget`] preventing retry
//! amplification storms during downstream brownouts.
//!
//! Normal requests are recorded via [`RetryBudget::record_request`], and
//! candidate retries request admission via [`RetryBudget::try_acquire_retry`].
//! A retry is admitted if and only if the number of retries already admitted in
//! the active sliding window `[now_ms - window_ms + 1, now_ms]` is strictly
//! below:
//!
//! ```text
//! max(floor(min_retries_per_sec * window_ms / 1000), floor(requests_in_window * retry_ratio))
//! ```

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, PoisonError};

use forge_foundation::{ForgeError, Result};
use serde::{Deserialize, Serialize};

use crate::ERR_RESILIENCE_INVALID_CONFIG;

/// Configuration for [`RetryBudget`].
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct RetryBudgetConfig {
    /// Minimum retry allowance per second (scaled proportionally across `window_ms`).
    pub min_retries_per_sec: u32,
    /// Maximum fraction of normal requests allowed as retries in `[0.0, 1.0]`.
    pub retry_ratio: f64,
    /// Sliding evaluation window length in milliseconds (`>= 1`).
    pub window_ms: u64,
}

impl RetryBudgetConfig {
    /// Creates and validates a [`RetryBudgetConfig`].
    ///
    /// # Errors
    ///
    /// Returns [`ERR_RESILIENCE_INVALID_CONFIG`] if `window_ms == 0` or
    /// `retry_ratio` is not finite or outside `[0.0, 1.0]`.
    pub fn new(min_retries_per_sec: u32, retry_ratio: f64, window_ms: u64) -> Result<Self> {
        let cfg = Self {
            min_retries_per_sec,
            retry_ratio,
            window_ms,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    /// Validates retry budget configuration invariants.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_RESILIENCE_INVALID_CONFIG`] if `window_ms == 0` or
    /// `retry_ratio` is outside `[0.0, 1.0]` / non-finite.
    pub fn validate(&self) -> Result<()> {
        if self.window_ms == 0 {
            return Err(ForgeError::new(
                ERR_RESILIENCE_INVALID_CONFIG,
                "RetryBudgetConfig::window_ms must be at least 1",
            ));
        }
        if !self.retry_ratio.is_finite() || !(0.0..=1.0).contains(&self.retry_ratio) {
            return Err(ForgeError::new(
                ERR_RESILIENCE_INVALID_CONFIG,
                "RetryBudgetConfig::retry_ratio must be finite and within [0.0, 1.0]",
            ));
        }
        Ok(())
    }

    /// Computes the baseline minimum retry allowance across the full window:
    /// `floor(min_retries_per_sec * window_ms / 1000)`.
    pub fn min_retries_in_window(&self) -> u64 {
        let scaled = (u128::from(self.min_retries_per_sec) * u128::from(self.window_ms)) / 1_000;
        u64::try_from(scaled).unwrap_or(u64::MAX)
    }
}

/// Diagnostic snapshot of a [`RetryBudget`] at a point in virtual time.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetryBudgetSnapshot {
    /// Normal requests currently inside the active sliding window.
    pub requests_in_window: usize,
    /// Admitted retries currently inside the active sliding window.
    pub retries_in_window: usize,
    /// Effective retry budget limit for the current window.
    pub current_budget: u64,
    /// Cumulative normal requests recorded.
    pub total_requests: u64,
    /// Cumulative retries admitted.
    pub admitted_retries: u64,
    /// Cumulative retries rejected due to budget exhaustion.
    pub rejected_retries: u64,
}

#[derive(Debug)]
struct RetryBudgetInner {
    config: RetryBudgetConfig,
    requests: VecDeque<u64>,
    retries: VecDeque<u64>,
    total_requests: u64,
    admitted_retries: u64,
    rejected_retries: u64,
}

impl RetryBudgetInner {
    fn evict_expired(&mut self, now_ms: u64) {
        let window_ms = self.config.window_ms;
        while let Some(&ts) = self.requests.front() {
            if now_ms.saturating_sub(ts) >= window_ms {
                self.requests.pop_front();
            } else {
                break;
            }
        }
        while let Some(&ts) = self.retries.front() {
            if now_ms.saturating_sub(ts) >= window_ms {
                self.retries.pop_front();
            } else {
                break;
            }
        }
    }

    fn current_budget(&self) -> u64 {
        let min_retries = self.config.min_retries_in_window();
        let ratio_retries = floor_ratio(self.requests.len(), self.config.retry_ratio);
        min_retries.max(ratio_retries)
    }
}

#[allow(
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss
)]
fn floor_ratio(requests: usize, ratio: f64) -> u64 {
    let product = (requests as f64) * ratio;
    if !product.is_finite() || product <= 0.0 {
        return 0;
    }
    product.floor() as u64
}

/// Thread-safe, deterministic virtual-clock retry budget limiter.
///
/// Cloning a [`RetryBudget`] shares its underlying synchronized window state.
#[derive(Debug, Clone)]
pub struct RetryBudget {
    inner: Arc<Mutex<RetryBudgetInner>>,
}

impl RetryBudget {
    /// Creates a new [`RetryBudget`] from a validated [`RetryBudgetConfig`].
    ///
    /// # Errors
    ///
    /// Returns [`ERR_RESILIENCE_INVALID_CONFIG`] if `config` fails validation.
    pub fn new(config: RetryBudgetConfig) -> Result<Self> {
        config.validate()?;
        Ok(Self {
            inner: Arc::new(Mutex::new(RetryBudgetInner {
                config,
                requests: VecDeque::new(),
                retries: VecDeque::new(),
                total_requests: 0,
                admitted_retries: 0,
                rejected_retries: 0,
            })),
        })
    }

    /// Returns the immutable [`RetryBudgetConfig`].
    pub fn config(&self) -> RetryBudgetConfig {
        let guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        guard.config
    }

    /// Records a normal (non-retry) request at virtual timestamp `now_ms`.
    pub fn record_request(&self, now_ms: u64) {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        guard.evict_expired(now_ms);
        guard.requests.push_back(now_ms);
        guard.total_requests = guard.total_requests.saturating_add(1);
    }

    /// Attempts to acquire a retry slot at virtual timestamp `now_ms`.
    ///
    /// Returns `true` and consumes one retry slot in the sliding window if
    /// `retries_in_window < max(min_retries, floor(requests * retry_ratio))`;
    /// otherwise returns `false`.
    pub fn try_acquire_retry(&self, now_ms: u64) -> bool {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        guard.evict_expired(now_ms);

        let budget = guard.current_budget();
        let active_retries = u64::try_from(guard.retries.len()).unwrap_or(u64::MAX);
        if active_retries < budget {
            guard.retries.push_back(now_ms);
            guard.admitted_retries = guard.admitted_retries.saturating_add(1);
            true
        } else {
            guard.rejected_retries = guard.rejected_retries.saturating_add(1);
            false
        }
    }

    /// Returns a diagnostic [`RetryBudgetSnapshot`] evaluated at `now_ms`.
    pub fn snapshot(&self, now_ms: u64) -> RetryBudgetSnapshot {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        guard.evict_expired(now_ms);
        let current_budget = guard.current_budget();
        RetryBudgetSnapshot {
            requests_in_window: guard.requests.len(),
            retries_in_window: guard.retries.len(),
            current_budget,
            total_requests: guard.total_requests,
            admitted_retries: guard.admitted_retries,
            rejected_retries: guard.rejected_retries,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_min_retries_floor_ratio_budget_and_window_expiry() -> Result<()> {
        // min_retries_per_sec = 2 over 1000ms => baseline floor = 2; ratio = 0.2
        let budget = RetryBudget::new(RetryBudgetConfig::new(2, 0.2, 1_000)?)?;

        // With 0 requests, baseline min_retries (2) permits 2 retries and rejects the 3rd.
        assert!(budget.try_acquire_retry(100));
        assert!(budget.try_acquire_retry(100));
        assert!(!budget.try_acquire_retry(100));

        // Recording 20 normal requests raises ratio budget to floor(20 * 0.2) = 4,
        // allowing 2 more retries (total 4 in window).
        for _ in 0..20 {
            budget.record_request(200);
        }
        assert!(budget.try_acquire_retry(200));
        assert!(budget.try_acquire_retry(200));
        assert!(!budget.try_acquire_retry(200));

        // After t = 1100, the 2 retries from t = 100 expire while the 20 requests at t = 200 remain.
        assert!(budget.try_acquire_retry(1_100));
        assert!(budget.try_acquire_retry(1_100));
        assert!(!budget.try_acquire_retry(1_100));

        let snap = budget.snapshot(1_100);
        assert_eq!(snap.requests_in_window, 20);
        assert_eq!(snap.retries_in_window, 4);
        assert_eq!(snap.current_budget, 4);
        assert_eq!(snap.admitted_retries, 6);
        assert_eq!(snap.rejected_retries, 3);
        Ok(())
    }

    #[test]
    fn rejects_invalid_retry_budget_config() {
        assert!(RetryBudgetConfig::new(1, 0.2, 0).is_err());
        assert!(RetryBudgetConfig::new(1, -0.1, 1_000).is_err());
        assert!(RetryBudgetConfig::new(1, 1.1, 1_000).is_err());
        assert!(RetryBudgetConfig::new(1, f64::NAN, 1_000).is_err());
    }
}
