//! Deterministic retry policy with fixed or capped exponential backoff and pluggable
//! sleep execution.

use core::fmt;
use core::future::{Future, ready};
use core::pin::Pin;
use core::time::Duration;
use std::sync::{Arc, Mutex, PoisonError};

use forge_foundation::{ForgeError, Result};
use serde::{Deserialize, Serialize};

use crate::ERR_RESILIENCE_INVALID_CONFIG;
use crate::clock::ManualClock;

/// Heap-allocated future returned by [`BackoffSleeper::sleep`].
pub type BoxSleepFuture = Pin<Box<dyn Future<Output = ()> + Send + 'static>>;

/// Backoff curve used between retry attempts in [`RetryPolicy`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BackoffStrategy {
    /// Constant delay equal to `base_delay` (clamped to `max_delay`).
    Fixed,
    /// Exponentially doubling delay (`base_delay * 2^retry_index`), clamped to `max_delay`.
    Exponential,
}

/// Pluggable async sleeper enabling deterministic zero-sleep retry testing.
pub trait BackoffSleeper: Send + Sync + fmt::Debug {
    /// Waits for `duration` before the next retry attempt executes.
    fn sleep(&self, duration: Duration) -> BoxSleepFuture;
}

/// Production [`BackoffSleeper`] backed by [`tokio::time::sleep`].
#[derive(Debug, Clone, Copy, Default)]
pub struct TokioSleeper;

impl BackoffSleeper for TokioSleeper {
    fn sleep(&self, duration: Duration) -> BoxSleepFuture {
        Box::pin(tokio::time::sleep(duration))
    }
}

/// Deterministic [`BackoffSleeper`] for tests that records every requested backoff
/// [`Duration`] immediately without real sleeping.
///
/// Optionally advances an attached [`ManualClock`] by each requested delay so combined
/// retry + circuit-breaker tests progress virtual time seamlessly.
#[derive(Debug, Clone, Default)]
pub struct RecordingSleeper {
    delays: Arc<Mutex<Vec<Duration>>>,
    clock: Option<ManualClock>,
}

impl RecordingSleeper {
    /// Creates an empty [`RecordingSleeper`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a [`RecordingSleeper`] that also advances `clock` on each recorded delay.
    pub fn with_clock(clock: ManualClock) -> Self {
        Self {
            delays: Arc::new(Mutex::new(Vec::new())),
            clock: Some(clock),
        }
    }

    /// Returns a snapshot of all delays requested so far, in call order.
    pub fn recorded_delays(&self) -> Vec<Duration> {
        self.delays
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Clears all recorded delays.
    pub fn clear(&self) {
        self.delays
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
    }
}

impl BackoffSleeper for RecordingSleeper {
    fn sleep(&self, duration: Duration) -> BoxSleepFuture {
        self.delays
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(duration);
        if let Some(clock) = &self.clock {
            let _ = clock.advance(duration);
        }
        Box::pin(ready(()))
    }
}

/// Convenience retry predicate that marks every error `E` as retryable.
pub const fn always_retry<E>(_err: &E) -> bool {
    true
}

/// Configurable retry policy supporting fixed and capped exponential backoff.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetryPolicy {
    /// Total attempts allowed, including the initial attempt (must be `>= 1`).
    pub max_attempts: usize,
    /// Backoff growth curve applied between attempts.
    pub strategy: BackoffStrategy,
    /// Base delay used for the first retry interval.
    pub base_delay: Duration,
    /// Upper bound on any single retry delay.
    pub max_delay: Duration,
}

impl RetryPolicy {
    /// Constructs and validates a [`RetryPolicy`].
    ///
    /// # Errors
    ///
    /// Returns [`ERR_RESILIENCE_INVALID_CONFIG`] if `max_attempts == 0` or
    /// `base_delay > max_delay`.
    pub fn new(
        max_attempts: usize,
        strategy: BackoffStrategy,
        base_delay: Duration,
        max_delay: Duration,
    ) -> Result<Self> {
        let policy = Self {
            max_attempts,
            strategy,
            base_delay,
            max_delay,
        };
        policy.validate()?;
        Ok(policy)
    }

    /// Validates retry configuration invariants.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_RESILIENCE_INVALID_CONFIG`] if `max_attempts == 0` or
    /// `base_delay > max_delay`.
    pub fn validate(&self) -> Result<()> {
        if self.max_attempts == 0 {
            return Err(ForgeError::new(
                ERR_RESILIENCE_INVALID_CONFIG,
                "RetryPolicy::max_attempts must be at least 1",
            ));
        }
        if self.base_delay > self.max_delay {
            return Err(ForgeError::new(
                ERR_RESILIENCE_INVALID_CONFIG,
                "RetryPolicy::base_delay must not exceed max_delay",
            ));
        }
        Ok(())
    }

    /// Computes the backoff delay for zero-based `retry_index` (`0` is the delay after
    /// attempt 1 fails, `1` after attempt 2 fails, etc.).
    pub fn delay_for_retry(&self, retry_index: u32) -> Duration {
        let raw = match self.strategy {
            BackoffStrategy::Fixed => self.base_delay,
            BackoffStrategy::Exponential => {
                let factor = 1_u32.checked_shl(retry_index);
                match factor {
                    Some(mult) => self.base_delay.saturating_mul(mult),
                    None => self.max_delay,
                }
            }
        };
        raw.min(self.max_delay)
    }

    /// Executes `operation` up to `self.max_attempts` times, sleeping via `sleeper`
    /// whenever an attempt fails with an error matching `should_retry`.
    ///
    /// `operation` receives the 1-based attempt number (`1..=max_attempts`).
    ///
    /// # Errors
    ///
    /// Returns the error from the final failed attempt (or the first error for which
    /// `should_retry` returns `false`).
    pub async fn execute<T, E, Op, Fut, Pred>(
        &self,
        sleeper: &dyn BackoffSleeper,
        should_retry: Pred,
        mut operation: Op,
    ) -> core::result::Result<T, E>
    where
        Op: FnMut(usize) -> Fut,
        Fut: Future<Output = core::result::Result<T, E>>,
        Pred: Fn(&E) -> bool,
    {
        let attempts = self.max_attempts.max(1);
        let mut attempt = 1_usize;
        loop {
            match operation(attempt).await {
                Ok(value) => return Ok(value),
                Err(err) => {
                    if attempt >= attempts || !should_retry(&err) {
                        return Err(err);
                    }
                    let retry_idx = u32::try_from(attempt - 1).unwrap_or(u32::MAX);
                    let delay = self.delay_for_retry(retry_idx);
                    sleeper.sleep(delay).await;
                    attempt += 1;
                }
            }
        }
    }

    /// Convenience wrapper over [`Self::execute`] using [`TokioSleeper`].
    ///
    /// # Errors
    ///
    /// Returns the terminal error from `operation`.
    pub async fn execute_with_default_sleeper<T, E, Op, Fut, Pred>(
        &self,
        should_retry: Pred,
        operation: Op,
    ) -> core::result::Result<T, E>
    where
        Op: FnMut(usize) -> Fut,
        Fut: Future<Output = core::result::Result<T, E>>,
        Pred: Fn(&E) -> bool,
    {
        let sleeper = TokioSleeper;
        self.execute(&sleeper, should_retry, operation).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_invalid_retry_policy_configurations() {
        assert!(
            RetryPolicy::new(
                0,
                BackoffStrategy::Fixed,
                Duration::from_millis(10),
                Duration::from_millis(100)
            )
            .is_err()
        );
        assert!(
            RetryPolicy::new(
                3,
                BackoffStrategy::Exponential,
                Duration::from_millis(200),
                Duration::from_millis(100)
            )
            .is_err()
        );
    }

    #[tokio::test]
    async fn retry_recovers_and_records_exact_exponential_backoff_cap() -> Result<()> {
        let policy = RetryPolicy::new(
            5,
            BackoffStrategy::Exponential,
            Duration::from_millis(25),
            Duration::from_millis(80),
        )?;
        let sleeper = RecordingSleeper::new();
        let mut observed_attempts = Vec::new();

        let value = policy
            .execute(&sleeper, always_retry, |attempt| {
                observed_attempts.push(attempt);
                async move {
                    if attempt < 4 {
                        Err(ForgeError::foundation(950, format!("transient #{attempt}")))
                    } else {
                        Ok(attempt * 10)
                    }
                }
            })
            .await?;

        assert_eq!(value, 40);
        assert_eq!(observed_attempts, vec![1, 2, 3, 4]);
        // Retry 0: 25ms, Retry 1: 50ms, Retry 2: min(100ms, 80ms) = 80ms.
        assert_eq!(
            sleeper.recorded_delays(),
            vec![
                Duration::from_millis(25),
                Duration::from_millis(50),
                Duration::from_millis(80),
            ]
        );
        Ok(())
    }

    #[tokio::test]
    async fn retry_exhaustion_and_non_retryable_predicate() -> Result<()> {
        let policy = RetryPolicy::new(
            4,
            BackoffStrategy::Fixed,
            Duration::from_millis(15),
            Duration::from_millis(100),
        )?;
        let sleeper = RecordingSleeper::new();

        // Exhaust all 4 attempts -> 3 fixed sleeps.
        let exhausted = policy
            .execute(&sleeper, always_retry, |attempt| async move {
                Err::<(), _>(ForgeError::foundation(951, format!("fail-{attempt}")))
            })
            .await;
        assert!(exhausted.is_err());
        assert_eq!(
            sleeper.recorded_delays(),
            vec![
                Duration::from_millis(15),
                Duration::from_millis(15),
                Duration::from_millis(15),
            ]
        );

        // Non-retryable error stops immediately after attempt 1 with zero sleeps.
        sleeper.clear();
        let mut calls = 0_usize;
        let non_retryable = policy
            .execute(
                &sleeper,
                |err: &ForgeError| err.code().number() != 999,
                |_| {
                    calls += 1;
                    async { Err::<(), _>(ForgeError::foundation(999, "fatal")) }
                },
            )
            .await;
        assert!(non_retryable.is_err());
        assert_eq!(calls, 1);
        assert_eq!(sleeper.recorded_delays(), Vec::<Duration>::new());
        Ok(())
    }

    #[tokio::test]
    async fn recording_sleeper_with_clock_advances_manual_clock() -> Result<()> {
        use crate::clock::Clock;

        let clock = ManualClock::new();
        let sleeper = RecordingSleeper::with_clock(clock.clone());
        let policy = RetryPolicy::new(
            3,
            BackoffStrategy::Exponential,
            Duration::from_millis(30),
            Duration::from_millis(200),
        )?;

        let result = policy
            .execute(&sleeper, always_retry, |attempt| async move {
                if attempt < 3 {
                    Err(ForgeError::foundation(952, "retry"))
                } else {
                    Ok(attempt)
                }
            })
            .await?;

        assert_eq!(result, 3);
        assert_eq!(clock.now().as_millis(), 90);
        assert_eq!(
            sleeper.recorded_delays(),
            vec![Duration::from_millis(30), Duration::from_millis(60)]
        );
        Ok(())
    }
}
