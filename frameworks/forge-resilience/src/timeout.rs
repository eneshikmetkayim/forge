//! Async timeout policy returning structured [`ForgeError`] on deadline expiration.

use core::future::Future;
use core::time::Duration;

use forge_foundation::{ForgeError, Result};
use serde::{Deserialize, Serialize};

use crate::{ERR_RESILIENCE_INVALID_CONFIG, ERR_RESILIENCE_TIMEOUT};

/// Per-operation async timeout policy backed by [`tokio::time::timeout`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimeoutPolicy {
    duration: Duration,
}

impl TimeoutPolicy {
    /// Creates a [`TimeoutPolicy`] enforcing a strictly positive deadline `duration`.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_RESILIENCE_INVALID_CONFIG`] if `duration.is_zero()`.
    pub fn new(duration: Duration) -> Result<Self> {
        if duration.is_zero() {
            return Err(ForgeError::new(
                ERR_RESILIENCE_INVALID_CONFIG,
                "TimeoutPolicy duration must be greater than zero",
            ));
        }
        Ok(Self { duration })
    }

    /// Returns the configured timeout [`Duration`].
    pub const fn duration(&self) -> Duration {
        self.duration
    }

    /// Awaits `future` up to `self.duration`, mapping expiration to
    /// [`ERR_RESILIENCE_TIMEOUT`].
    ///
    /// # Errors
    ///
    /// Returns [`ERR_RESILIENCE_TIMEOUT`] if the deadline expires before `future`
    /// completes, or propagates any error returned by `future`.
    pub async fn execute<T, Fut>(&self, future: Fut) -> Result<T>
    where
        Fut: Future<Output = Result<T>>,
    {
        match tokio::time::timeout(self.duration, future).await {
            Ok(outcome) => outcome,
            Err(_) => Err(ForgeError::new(
                ERR_RESILIENCE_TIMEOUT,
                format!("operation timed out after {}ms", self.duration.as_millis()),
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_zero_timeout_duration() {
        let err = TimeoutPolicy::new(Duration::ZERO).err();
        assert!(err.is_some());
        if let Some(err) = err {
            assert_eq!(err.code(), ERR_RESILIENCE_INVALID_CONFIG);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn timeout_expires_deterministically_under_paused_tokio_time() -> Result<()> {
        let policy = TimeoutPolicy::new(Duration::from_millis(250))?;

        // Fast operation completes well within deadline.
        let ok = policy
            .execute(async {
                tokio::time::sleep(Duration::from_millis(50)).await;
                Ok::<u32, ForgeError>(7)
            })
            .await?;
        assert_eq!(ok, 7);

        // Slow operation exceeds 250ms deadline; Tokio auto-advances virtual time with
        // zero real wall-clock sleep.
        let timed_out = policy
            .execute(async {
                tokio::time::sleep(Duration::from_secs(10)).await;
                Ok::<u32, ForgeError>(99)
            })
            .await
            .err();
        assert!(timed_out.is_some());
        if let Some(err) = timed_out {
            assert_eq!(err.code(), ERR_RESILIENCE_TIMEOUT);
        }
        Ok(())
    }
}
