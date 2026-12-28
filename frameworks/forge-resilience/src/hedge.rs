//! Pure-safe Hedged Request Executor for tail-latency mitigation.
//!
//! Launches a primary attempt and fires backup attempt(s) if the primary exceeds
//! [`HedgePolicy::hedge_delay`] without completing (or fails with a retryable
//! error), returning the first `Ok` result while deterministically tracking
//! [`HedgeMetrics`].

use core::future::{Future, poll_fn};
use core::pin::Pin;
use core::task::Poll;
use core::time::Duration;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use forge_foundation::{ForgeError, Result};
use serde::{Deserialize, Serialize};
use tokio::time::Sleep;

use crate::ERR_RESILIENCE_INVALID_CONFIG;

/// Policy controlling hedged request execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct HedgePolicy {
    /// Maximum total attempts including the primary attempt (`>= 1`).
    pub max_attempts: usize,
    /// Delay before launching the next backup attempt when earlier attempts have
    /// not yet completed with `Ok`.
    pub hedge_delay: Duration,
    /// When `true`, all remaining in-flight attempt futures are dropped immediately
    /// upon the first `Ok` completion. When `false`, already-launched attempts are
    /// drained to completion before returning the winning `Ok` value.
    pub cancel_on_first_ok: bool,
}

impl HedgePolicy {
    /// Creates and validates a [`HedgePolicy`].
    ///
    /// # Errors
    ///
    /// Returns [`ERR_RESILIENCE_INVALID_CONFIG`] if `max_attempts == 0`.
    pub fn new(
        max_attempts: usize,
        hedge_delay: Duration,
        cancel_on_first_ok: bool,
    ) -> Result<Self> {
        let policy = Self {
            max_attempts,
            hedge_delay,
            cancel_on_first_ok,
        };
        policy.validate()?;
        Ok(policy)
    }

    /// Validates hedged execution invariants.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_RESILIENCE_INVALID_CONFIG`] if `max_attempts == 0`.
    pub fn validate(&self) -> Result<()> {
        if self.max_attempts == 0 {
            return Err(ForgeError::new(
                ERR_RESILIENCE_INVALID_CONFIG,
                "HedgePolicy::max_attempts must be at least 1",
            ));
        }
        Ok(())
    }
}

/// Deterministic counters summarizing hedged request execution outcomes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HedgeMetrics {
    /// Total hedged calls initiated.
    pub total_calls: u64,
    /// Total backup attempts triggered (either by hedge delay expiry or retryable error).
    pub hedged_triggers: u64,
    /// Number of calls where the primary attempt (attempt `1`) returned the first `Ok`.
    pub primary_wins: u64,
    /// Number of calls where a backup attempt (attempt `> 1`) returned the first `Ok`.
    pub backup_wins: u64,
}

/// Thread-safe, clonable atomic collector backing [`HedgeMetrics`].
#[derive(Debug, Clone, Default)]
pub struct HedgeMetricsTracker {
    inner: Arc<HedgeMetricsAtomics>,
}

#[derive(Debug, Default)]
struct HedgeMetricsAtomics {
    total_calls: AtomicU64,
    hedged_triggers: AtomicU64,
    primary_wins: AtomicU64,
    backup_wins: AtomicU64,
}

impl HedgeMetricsTracker {
    /// Creates a zero-initialized [`HedgeMetricsTracker`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns a consistent snapshot of current [`HedgeMetrics`].
    pub fn snapshot(&self) -> HedgeMetrics {
        HedgeMetrics {
            total_calls: self.inner.total_calls.load(Ordering::SeqCst),
            hedged_triggers: self.inner.hedged_triggers.load(Ordering::SeqCst),
            primary_wins: self.inner.primary_wins.load(Ordering::SeqCst),
            backup_wins: self.inner.backup_wins.load(Ordering::SeqCst),
        }
    }

    fn record_call(&self) {
        self.inner.total_calls.fetch_add(1, Ordering::SeqCst);
    }

    fn record_hedge_trigger(&self) {
        self.inner.hedged_triggers.fetch_add(1, Ordering::SeqCst);
    }

    fn record_win(&self, attempt_index: usize) {
        if attempt_index == 1 {
            self.inner.primary_wins.fetch_add(1, Ordering::SeqCst);
        } else {
            self.inner.backup_wins.fetch_add(1, Ordering::SeqCst);
        }
    }
}

/// Reusable hedged request executor combining a validated [`HedgePolicy`] with a
/// shared [`HedgeMetricsTracker`].
#[derive(Debug, Clone)]
pub struct HedgedExecutor {
    policy: HedgePolicy,
    metrics: HedgeMetricsTracker,
}

impl HedgedExecutor {
    /// Constructs a validated [`HedgedExecutor`].
    ///
    /// # Errors
    ///
    /// Returns [`ERR_RESILIENCE_INVALID_CONFIG`] if `policy` is invalid.
    pub fn new(policy: HedgePolicy) -> Result<Self> {
        policy.validate()?;
        Ok(Self {
            policy,
            metrics: HedgeMetricsTracker::new(),
        })
    }

    /// Returns the configured [`HedgePolicy`].
    pub const fn policy(&self) -> HedgePolicy {
        self.policy
    }

    /// Returns a snapshot of [`HedgeMetrics`] observed by this executor.
    pub fn metrics(&self) -> HedgeMetrics {
        self.metrics.snapshot()
    }

    /// Executes `operation` under this executor's [`HedgePolicy`].
    ///
    /// `operation` receives the 1-based attempt number (`1..=policy.max_attempts`).
    ///
    /// # Errors
    ///
    /// Returns the last error if all launched attempts fail or a non-retryable
    /// error terminates execution with no succeeding attempt.
    pub async fn execute<T, E, Op, Fut, Pred>(
        &self,
        should_hedge_on_err: Pred,
        operation: Op,
    ) -> core::result::Result<T, E>
    where
        Op: FnMut(usize) -> Fut,
        Fut: Future<Output = core::result::Result<T, E>>,
        Pred: Fn(&E) -> bool,
    {
        execute_hedged(&self.policy, &self.metrics, should_hedge_on_err, operation).await
    }
}

/// Executes `operation` using [`HedgePolicy`] and updates `metrics` deterministically.
///
/// - Launches attempt `1` (primary) immediately.
/// - If attempt `1` does not finish within `policy.hedge_delay`, fires backup
///   attempt `2` (and up to `policy.max_attempts`, spaced by `policy.hedge_delay`).
/// - If any attempt returns `Err(e)` where `should_hedge_on_err(&e)` is `true`
///   and attempts remain, immediately launches the next backup attempt without
///   waiting for the remaining hedge timer.
/// - Returns the first `Ok(value)` produced by any in-flight attempt; when
///   `policy.cancel_on_first_ok` is `true`, drops all other in-flight futures
///   immediately.
///
/// # Errors
///
/// Returns the error from the terminal failed attempt when no attempt succeeds.
pub async fn execute_hedged<T, E, Op, Fut, Pred>(
    policy: &HedgePolicy,
    metrics: &HedgeMetricsTracker,
    should_hedge_on_err: Pred,
    mut operation: Op,
) -> core::result::Result<T, E>
where
    Op: FnMut(usize) -> Fut,
    Fut: Future<Output = core::result::Result<T, E>>,
    Pred: Fn(&E) -> bool,
{
    let max_attempts = policy.max_attempts.max(1);
    metrics.record_call();

    let mut launched: usize = 1;
    let mut in_flight: Vec<(usize, Pin<Box<Fut>>)> = vec![(1, Box::pin(operation(1)))];
    let mut timer: Option<Pin<Box<Sleep>>> = if launched < max_attempts {
        Some(Box::pin(tokio::time::sleep(policy.hedge_delay)))
    } else {
        None
    };

    let mut allow_more_hedges = true;
    let mut winner: Option<T> = None;
    let mut last_err: Option<E> = None;

    poll_fn(|cx| {
        loop {
            let mut spawned_new_attempt = false;
            let mut idx = 0;

            while idx < in_flight.len() {
                let poll_res = in_flight[idx].1.as_mut().poll(cx);
                match poll_res {
                    Poll::Ready(Ok(val)) => {
                        let (attempt_num, _) = in_flight.remove(idx);
                        if winner.is_none() {
                            metrics.record_win(attempt_num);
                            timer = None;
                            allow_more_hedges = false;
                            if policy.cancel_on_first_ok {
                                in_flight.clear();
                                return Poll::Ready(Ok(val));
                            }
                            winner = Some(val);
                        }
                    }
                    Poll::Ready(Err(err)) => {
                        let _ = in_flight.remove(idx);
                        if winner.is_none() {
                            let retryable = should_hedge_on_err(&err);
                            last_err = Some(err);
                            if retryable && allow_more_hedges && launched < max_attempts {
                                launched += 1;
                                metrics.record_hedge_trigger();
                                in_flight.push((launched, Box::pin(operation(launched))));
                                timer = if launched < max_attempts {
                                    Some(Box::pin(tokio::time::sleep(policy.hedge_delay)))
                                } else {
                                    None
                                };
                                spawned_new_attempt = true;
                            } else if !retryable {
                                allow_more_hedges = false;
                                timer = None;
                            }
                        }
                    }
                    Poll::Pending => {
                        idx += 1;
                    }
                }
            }

            if winner.is_some() {
                if in_flight.is_empty()
                    && let Some(val) = winner.take()
                {
                    return Poll::Ready(Ok(val));
                }
                return Poll::Pending;
            }

            if spawned_new_attempt {
                continue;
            }

            if in_flight.is_empty() && (!allow_more_hedges || launched >= max_attempts) {
                if let Some(err) = last_err.take() {
                    return Poll::Ready(Err(err));
                }
                return Poll::Pending;
            }

            if allow_more_hedges
                && launched < max_attempts
                && let Some(sleep) = timer.as_mut()
                && sleep.as_mut().poll(cx).is_ready()
            {
                launched += 1;
                metrics.record_hedge_trigger();
                in_flight.push((launched, Box::pin(operation(launched))));
                timer = if launched < max_attempts {
                    Some(Box::pin(tokio::time::sleep(policy.hedge_delay)))
                } else {
                    None
                };
                continue;
            }

            return Poll::Pending;
        }
    })
    .await
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicBool;

    use super::*;
    use crate::always_retry;

    struct DropFlag(Arc<AtomicBool>);

    impl Drop for DropFlag {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn backup_wins_on_slow_primary_and_cancels_primary() -> Result<()> {
        let executor = HedgedExecutor::new(HedgePolicy::new(2, Duration::from_millis(50), true)?)?;
        let primary_dropped = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&primary_dropped);

        let result = executor
            .execute(always_retry::<ForgeError>, |attempt| {
                let drop_flag = Arc::clone(&flag);
                async move {
                    if attempt == 1 {
                        let _guard = DropFlag(drop_flag);
                        tokio::time::sleep(Duration::from_millis(500)).await;
                        Ok("primary")
                    } else {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                        Ok("backup")
                    }
                }
            })
            .await?;

        assert_eq!(result, "backup");
        assert!(primary_dropped.load(Ordering::SeqCst));
        assert_eq!(
            executor.metrics(),
            HedgeMetrics {
                total_calls: 1,
                hedged_triggers: 1,
                primary_wins: 0,
                backup_wins: 1,
            }
        );
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn fast_primary_wins_without_triggering_backup() -> Result<()> {
        let executor = HedgedExecutor::new(HedgePolicy::new(3, Duration::from_millis(100), true)?)?;

        let result = executor
            .execute(always_retry::<ForgeError>, |attempt| async move {
                assert_eq!(attempt, 1);
                tokio::time::sleep(Duration::from_millis(10)).await;
                Ok("fast-primary")
            })
            .await?;

        assert_eq!(result, "fast-primary");
        assert_eq!(
            executor.metrics(),
            HedgeMetrics {
                total_calls: 1,
                hedged_triggers: 0,
                primary_wins: 1,
                backup_wins: 0,
            }
        );
        Ok(())
    }
}
