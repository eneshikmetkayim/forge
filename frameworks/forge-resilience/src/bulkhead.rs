//! Bounded concurrency bulkhead limiter with RAII permit release and live metrics.

use core::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use forge_foundation::{ForgeError, Result};
use serde::{Deserialize, Serialize};

use crate::{ERR_RESILIENCE_BULKHEAD_REJECTED, ERR_RESILIENCE_INVALID_CONFIG};

/// Configuration policy for [`Bulkhead`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BulkheadPolicy {
    /// Maximum number of concurrent in-flight executions permitted (must be `>= 1`).
    pub max_concurrent: usize,
}

impl BulkheadPolicy {
    /// Creates and validates a [`BulkheadPolicy`] permitting up to `max_concurrent`
    /// simultaneous executions.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_RESILIENCE_INVALID_CONFIG`] if `max_concurrent == 0`.
    pub fn new(max_concurrent: usize) -> Result<Self> {
        let policy = Self { max_concurrent };
        policy.validate()?;
        Ok(policy)
    }

    /// Validates bulkhead configuration invariants.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_RESILIENCE_INVALID_CONFIG`] if `max_concurrent == 0`.
    pub fn validate(&self) -> Result<()> {
        if self.max_concurrent == 0 {
            return Err(ForgeError::new(
                ERR_RESILIENCE_INVALID_CONFIG,
                "BulkheadPolicy::max_concurrent must be at least 1",
            ));
        }
        Ok(())
    }
}

/// Diagnostic snapshot of a [`Bulkhead`]'s live concurrency and rejection counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BulkheadSnapshot {
    /// Configured maximum concurrent executions.
    pub max_concurrent: usize,
    /// Number of currently active in-flight executions holding a permit.
    pub active_count: usize,
    /// Total number of excess callers rejected with [`ERR_RESILIENCE_BULKHEAD_REJECTED`].
    pub rejected_count: u64,
}

#[derive(Debug)]
struct BulkheadInner {
    max_concurrent: usize,
    active: AtomicUsize,
    rejected: AtomicU64,
}

/// RAII concurrency permit acquired from [`Bulkhead::try_acquire`].
///
/// Dropping this permit unconditionally releases the concurrency slot—even when an
/// operation returns `Err` or an async future is cancelled mid-flight.
#[derive(Debug)]
pub struct BulkheadPermit {
    inner: Arc<BulkheadInner>,
}

impl Drop for BulkheadPermit {
    fn drop(&mut self) {
        self.inner.active.fetch_sub(1, Ordering::Release);
    }
}

/// Thread-safe, clonable concurrency bulkhead limiter rejecting excess callers
/// immediately with [`ERR_RESILIENCE_BULKHEAD_REJECTED`].
///
/// Cloning a [`Bulkhead`] shares the same underlying concurrency counter across
/// async tasks and cloned Tower services.
#[derive(Debug, Clone)]
pub struct Bulkhead {
    inner: Arc<BulkheadInner>,
}

impl Bulkhead {
    /// Creates a new [`Bulkhead`] enforcing `policy`.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_RESILIENCE_INVALID_CONFIG`] if `policy.max_concurrent == 0`.
    pub fn new(policy: BulkheadPolicy) -> Result<Self> {
        policy.validate()?;
        Ok(Self {
            inner: Arc::new(BulkheadInner {
                max_concurrent: policy.max_concurrent,
                active: AtomicUsize::new(0),
                rejected: AtomicU64::new(0),
            }),
        })
    }

    /// Returns the configured [`BulkheadPolicy`].
    pub fn policy(&self) -> BulkheadPolicy {
        BulkheadPolicy {
            max_concurrent: self.inner.max_concurrent,
        }
    }

    /// Returns the maximum permitted concurrent executions.
    pub fn max_concurrent(&self) -> usize {
        self.inner.max_concurrent
    }

    /// Returns the current number of active in-flight executions.
    pub fn active_count(&self) -> usize {
        self.inner.active.load(Ordering::Acquire)
    }

    /// Returns the total number of callers rejected due to concurrency saturation.
    pub fn rejected_count(&self) -> u64 {
        self.inner.rejected.load(Ordering::Acquire)
    }

    /// Returns the number of currently available concurrency slots.
    pub fn available_permits(&self) -> usize {
        self.inner
            .max_concurrent
            .saturating_sub(self.active_count())
    }

    /// Returns a diagnostic [`BulkheadSnapshot`] of live bulkhead metrics.
    pub fn snapshot(&self) -> BulkheadSnapshot {
        BulkheadSnapshot {
            max_concurrent: self.inner.max_concurrent,
            active_count: self.active_count(),
            rejected_count: self.rejected_count(),
        }
    }

    /// Attempts to acquire a [`BulkheadPermit`] without waiting.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_RESILIENCE_BULKHEAD_REJECTED`] (`BulkheadRejected`) immediately
    /// when `active_count() >= max_concurrent()`.
    pub fn try_acquire(&self) -> Result<BulkheadPermit> {
        let mut current = self.inner.active.load(Ordering::Acquire);
        loop {
            if current >= self.inner.max_concurrent {
                self.inner.rejected.fetch_add(1, Ordering::AcqRel);
                return Err(ForgeError::new(
                    ERR_RESILIENCE_BULKHEAD_REJECTED,
                    "BulkheadRejected: concurrency limit reached",
                )
                .with_context(format!("max_concurrent={}", self.inner.max_concurrent)));
            }

            match self.inner.active.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Ok(BulkheadPermit {
                        inner: Arc::clone(&self.inner),
                    });
                }
                Err(observed) => current = observed,
            }
        }
    }

    /// Executes an async `operation` inside this [`Bulkhead`], releasing the acquired
    /// [`BulkheadPermit`] unconditionally on success, error, or future cancellation.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_RESILIENCE_BULKHEAD_REJECTED`] if no concurrency permit is available,
    /// or propagates any error returned by `operation`.
    pub async fn call<T, Op, Fut>(&self, operation: Op) -> Result<T>
    where
        Op: FnOnce() -> Fut,
        Fut: Future<Output = Result<T>>,
    {
        let _permit = self.try_acquire()?;
        operation().await
    }
}

#[cfg(test)]
mod tests {
    use tokio::sync::oneshot;

    use super::*;

    #[test]
    fn rejects_zero_max_concurrent_policy() {
        let err = BulkheadPolicy::new(0).err();
        assert!(err.is_some());
        if let Some(err) = err {
            assert_eq!(err.code(), ERR_RESILIENCE_INVALID_CONFIG);
        }
    }

    #[test]
    fn permits_enforce_limit_and_release_via_raii_drop() -> Result<()> {
        let bulkhead = Bulkhead::new(BulkheadPolicy::new(2)?)?;
        assert_eq!(bulkhead.active_count(), 0);
        assert_eq!(bulkhead.available_permits(), 2);
        assert_eq!(bulkhead.rejected_count(), 0);

        let p1 = bulkhead.try_acquire()?;
        assert_eq!(bulkhead.active_count(), 1);
        assert_eq!(bulkhead.available_permits(), 1);

        let p2 = bulkhead.try_acquire()?;
        assert_eq!(bulkhead.active_count(), 2);
        assert_eq!(bulkhead.available_permits(), 0);

        // 3rd concurrent caller is rejected immediately with ERR_RESILIENCE_BULKHEAD_REJECTED.
        let rejected = bulkhead.try_acquire().err();
        assert!(rejected.is_some());
        if let Some(err) = rejected {
            assert_eq!(err.code(), ERR_RESILIENCE_BULKHEAD_REJECTED);
            assert!(err.message().contains("BulkheadRejected"));
        }
        assert_eq!(bulkhead.active_count(), 2);
        assert_eq!(bulkhead.rejected_count(), 1);

        // Dropping p1 restores a permit cleanly.
        drop(p1);
        assert_eq!(bulkhead.active_count(), 1);
        let p3 = bulkhead.try_acquire()?;
        assert_eq!(bulkhead.active_count(), 2);

        drop(p2);
        drop(p3);
        assert_eq!(bulkhead.active_count(), 0);
        assert_eq!(bulkhead.rejected_count(), 1);
        Ok(())
    }

    #[tokio::test]
    async fn call_releases_permit_on_error_and_cancellation() -> Result<()> {
        let bulkhead = Bulkhead::new(BulkheadPolicy::new(1)?)?;

        // Returning Err from operation MUST still release the permit.
        let err = bulkhead
            .call(|| async { Err::<u32, _>(ForgeError::foundation(980, "downstream failed")) })
            .await
            .err();
        assert!(err.is_some());
        assert_eq!(bulkhead.active_count(), 0);

        // Concurrent in-flight operation blocks a second caller deterministically via oneshot.
        let (entered_tx, entered_rx) = oneshot::channel::<()>();
        let (release_tx, release_rx) = oneshot::channel::<()>();

        let bh_task = bulkhead.clone();
        let handle = tokio::spawn(async move {
            bh_task
                .call(|| async move {
                    let _ = entered_tx.send(());
                    let _ = release_rx.await;
                    Ok::<u32, ForgeError>(42)
                })
                .await
        });

        // Wait until the spawned task has acquired the permit.
        let _ = entered_rx.await;
        assert_eq!(bulkhead.active_count(), 1);

        // Second caller is immediately rejected while the first holds the permit.
        let excess = bulkhead
            .call(|| async { Ok::<u32, ForgeError>(99) })
            .await
            .err();
        assert!(excess.is_some());
        if let Some(err) = excess {
            assert_eq!(err.code(), ERR_RESILIENCE_BULKHEAD_REJECTED);
        }
        assert_eq!(bulkhead.rejected_count(), 1);

        // Release first task and verify clean completion + permit drop.
        let _ = release_tx.send(());
        let task_result = handle.await.map_err(|err| {
            ForgeError::foundation(981, "bulkhead task join error").with_context(err.to_string())
        })??;
        assert_eq!(task_result, 42);
        assert_eq!(bulkhead.active_count(), 0);

        // Aborted/cancelled task also releases its permit via RAII Drop.
        let (started_tx, started_rx) = oneshot::channel::<()>();
        let bh_cancel = bulkhead.clone();
        let cancel_handle = tokio::spawn(async move {
            bh_cancel
                .call(|| async move {
                    let _ = started_tx.send(());
                    core::future::pending::<Result<()>>().await
                })
                .await
        });
        let _ = started_rx.await;
        assert_eq!(bulkhead.active_count(), 1);
        cancel_handle.abort();
        let _ = cancel_handle.await;
        assert_eq!(bulkhead.active_count(), 0);
        Ok(())
    }
}
