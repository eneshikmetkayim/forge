//! Deterministic circuit breaker state machine (`Closed -> Open -> HalfOpen -> Closed`).

use core::future::Future;
use core::time::Duration;
use std::sync::{Arc, Mutex, PoisonError};

use forge_foundation::{ForgeError, Result};
use serde::{Deserialize, Serialize};

use crate::clock::{Clock, MonotonicTime, SystemClock};
use crate::{ERR_RESILIENCE_CIRCUIT_OPEN, ERR_RESILIENCE_INVALID_CONFIG};

/// Observable state of a [`CircuitBreaker`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CircuitState {
    /// Normal operation: calls flow through while consecutive failures are tracked.
    Closed,
    /// Tripped state: calls are rejected immediately until `open_cooldown` elapses.
    Open,
    /// Recovery probe state: trial calls are allowed; enough consecutive successes close
    /// the breaker while any failure immediately re-opens it.
    HalfOpen,
}

/// Configuration for [`CircuitBreaker`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CircuitBreakerConfig {
    /// Consecutive failures in [`CircuitState::Closed`] required to trip the breaker open.
    pub failure_threshold: u32,
    /// Cooldown duration the breaker stays [`CircuitState::Open`] before entering
    /// [`CircuitState::HalfOpen`].
    pub open_cooldown: Duration,
    /// Consecutive successes in [`CircuitState::HalfOpen`] required to transition back to
    /// [`CircuitState::Closed`].
    pub half_open_success_threshold: u32,
}

impl CircuitBreakerConfig {
    /// Creates a new [`CircuitBreakerConfig`].
    pub const fn new(
        failure_threshold: u32,
        open_cooldown: Duration,
        half_open_success_threshold: u32,
    ) -> Self {
        Self {
            failure_threshold,
            open_cooldown,
            half_open_success_threshold,
        }
    }

    /// Validates configuration invariants.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_RESILIENCE_INVALID_CONFIG`] if `failure_threshold == 0` or
    /// `half_open_success_threshold == 0`.
    pub fn validate(&self) -> Result<()> {
        if self.failure_threshold == 0 {
            return Err(ForgeError::new(
                ERR_RESILIENCE_INVALID_CONFIG,
                "CircuitBreakerConfig::failure_threshold must be at least 1",
            ));
        }
        if self.half_open_success_threshold == 0 {
            return Err(ForgeError::new(
                ERR_RESILIENCE_INVALID_CONFIG,
                "CircuitBreakerConfig::half_open_success_threshold must be at least 1",
            ));
        }
        Ok(())
    }
}

/// Diagnostic snapshot of a [`CircuitBreaker`]'s current state and counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CircuitBreakerSnapshot {
    /// Current effective state at `clock.now()`.
    pub state: CircuitState,
    /// Consecutive failures recorded while closed.
    pub consecutive_failures: u32,
    /// Consecutive successes recorded while half-open.
    pub half_open_successes: u32,
    /// Total calls rejected due to an open circuit.
    pub rejected_count: u64,
}

#[derive(Debug, Clone, Copy)]
enum BreakerPhase {
    Closed { consecutive_failures: u32 },
    Open { opened_at: MonotonicTime },
    HalfOpen { consecutive_successes: u32 },
}

#[derive(Debug)]
struct BreakerInner {
    config: CircuitBreakerConfig,
    phase: BreakerPhase,
    rejected_count: u64,
}

impl BreakerInner {
    fn refresh_phase(&mut self, now: MonotonicTime) {
        if let BreakerPhase::Open { opened_at } = self.phase
            && now.saturating_sub(opened_at) >= self.config.open_cooldown
        {
            self.phase = BreakerPhase::HalfOpen {
                consecutive_successes: 0,
            };
        }
    }

    const fn state(&self) -> CircuitState {
        match self.phase {
            BreakerPhase::Closed { .. } => CircuitState::Closed,
            BreakerPhase::Open { .. } => CircuitState::Open,
            BreakerPhase::HalfOpen { .. } => CircuitState::HalfOpen,
        }
    }
}

/// Thread-safe, clonable circuit breaker backed by a deterministic [`Clock`].
///
/// Cloning a [`CircuitBreaker`] shares its underlying state across cloned Tower services
/// and concurrent async tasks.
#[derive(Debug, Clone)]
pub struct CircuitBreaker {
    clock: Arc<dyn Clock>,
    inner: Arc<Mutex<BreakerInner>>,
}

impl CircuitBreaker {
    /// Creates a [`CircuitBreaker`] using the production [`SystemClock`].
    ///
    /// # Errors
    ///
    /// Returns [`ERR_RESILIENCE_INVALID_CONFIG`] if `config` is invalid.
    pub fn new(config: CircuitBreakerConfig) -> Result<Self> {
        Self::with_clock(config, Arc::new(SystemClock::new()))
    }

    /// Creates a [`CircuitBreaker`] driven by a custom [`Clock`] (such as
    /// [`crate::ManualClock`] for deterministic tests).
    ///
    /// # Errors
    ///
    /// Returns [`ERR_RESILIENCE_INVALID_CONFIG`] if `config` is invalid.
    pub fn with_clock(config: CircuitBreakerConfig, clock: Arc<dyn Clock>) -> Result<Self> {
        config.validate()?;
        Ok(Self {
            clock,
            inner: Arc::new(Mutex::new(BreakerInner {
                config,
                phase: BreakerPhase::Closed {
                    consecutive_failures: 0,
                },
                rejected_count: 0,
            })),
        })
    }

    /// Returns the effective [`CircuitState`] at `clock.now()`.
    pub fn state(&self) -> CircuitState {
        let now = self.clock.now();
        let mut guard = self.lock_inner();
        guard.refresh_phase(now);
        guard.state()
    }

    /// Returns a diagnostic [`CircuitBreakerSnapshot`] at `clock.now()`.
    pub fn snapshot(&self) -> CircuitBreakerSnapshot {
        let now = self.clock.now();
        let mut guard = self.lock_inner();
        guard.refresh_phase(now);
        let (consecutive_failures, half_open_successes) = match guard.phase {
            BreakerPhase::Closed {
                consecutive_failures,
            } => (consecutive_failures, 0),
            BreakerPhase::Open { .. } => (guard.config.failure_threshold, 0),
            BreakerPhase::HalfOpen {
                consecutive_successes,
            } => (0, consecutive_successes),
        };
        CircuitBreakerSnapshot {
            state: guard.state(),
            consecutive_failures,
            half_open_successes,
            rejected_count: guard.rejected_count,
        }
    }

    /// Checks whether a new call is permitted at `clock.now()`, transitioning
    /// `Open -> HalfOpen` once `open_cooldown` has elapsed.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_RESILIENCE_CIRCUIT_OPEN`] when the circuit is currently open and its
    /// cooldown has not yet elapsed.
    pub fn before_call(&self) -> Result<()> {
        let now = self.clock.now();
        let mut guard = self.lock_inner();
        guard.refresh_phase(now);
        if let BreakerPhase::Open { opened_at } = guard.phase {
            guard.rejected_count = guard.rejected_count.saturating_add(1);
            let elapsed = now.saturating_sub(opened_at);
            let remaining = guard.config.open_cooldown.saturating_sub(elapsed);
            return Err(
                ForgeError::new(ERR_RESILIENCE_CIRCUIT_OPEN, "circuit breaker is open")
                    .with_context(format!("cooldown_remaining_ms={}", remaining.as_millis())),
            );
        }
        Ok(())
    }

    /// Records a successful call outcome, resetting failure counters or closing a
    /// [`CircuitState::HalfOpen`] breaker once `half_open_success_threshold` is met.
    pub fn record_success(&self) {
        let mut guard = self.lock_inner();
        match guard.phase {
            BreakerPhase::Closed { .. } => {
                guard.phase = BreakerPhase::Closed {
                    consecutive_failures: 0,
                };
            }
            BreakerPhase::HalfOpen {
                consecutive_successes,
            } => {
                let next = consecutive_successes.saturating_add(1);
                if next >= guard.config.half_open_success_threshold {
                    guard.phase = BreakerPhase::Closed {
                        consecutive_failures: 0,
                    };
                } else {
                    guard.phase = BreakerPhase::HalfOpen {
                        consecutive_successes: next,
                    };
                }
            }
            BreakerPhase::Open { .. } => {}
        }
    }

    /// Records a failed call outcome, opening the breaker once `failure_threshold` is
    /// reached or immediately re-opening it from [`CircuitState::HalfOpen`].
    pub fn record_failure(&self) {
        let now = self.clock.now();
        let mut guard = self.lock_inner();
        match guard.phase {
            BreakerPhase::Closed {
                consecutive_failures,
            } => {
                let next = consecutive_failures.saturating_add(1);
                if next >= guard.config.failure_threshold {
                    guard.phase = BreakerPhase::Open { opened_at: now };
                } else {
                    guard.phase = BreakerPhase::Closed {
                        consecutive_failures: next,
                    };
                }
            }
            BreakerPhase::HalfOpen { .. } => {
                guard.phase = BreakerPhase::Open { opened_at: now };
            }
            BreakerPhase::Open { .. } => {}
        }
    }

    /// Guards an async operation with this [`CircuitBreaker`].
    ///
    /// # Errors
    ///
    /// Returns [`ERR_RESILIENCE_CIRCUIT_OPEN`] if the circuit is open, or propagates any
    /// error returned by `operation` (after recording the failure).
    pub async fn call<T, Op, Fut>(&self, operation: Op) -> Result<T>
    where
        Op: FnOnce() -> Fut,
        Fut: Future<Output = Result<T>>,
    {
        self.before_call()?;
        match operation().await {
            Ok(value) => {
                self.record_success();
                Ok(value)
            }
            Err(err) => {
                self.record_failure();
                Err(err)
            }
        }
    }

    fn lock_inner(&self) -> std::sync::MutexGuard<'_, BreakerInner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::ManualClock;

    #[test]
    fn rejects_invalid_circuit_breaker_config() {
        assert!(
            CircuitBreaker::new(CircuitBreakerConfig::new(0, Duration::from_secs(1), 1)).is_err()
        );
        assert!(
            CircuitBreaker::new(CircuitBreakerConfig::new(2, Duration::from_secs(1), 0)).is_err()
        );
    }

    #[tokio::test]
    async fn closed_to_open_to_half_open_to_closed_transition() -> Result<()> {
        let clock = ManualClock::new();
        let config = CircuitBreakerConfig::new(2, Duration::from_millis(500), 2);
        let breaker = CircuitBreaker::with_clock(config, Arc::new(clock.clone()))?;

        assert_eq!(breaker.state(), CircuitState::Closed);

        // 1st failure keeps breaker closed.
        let _ = breaker
            .call(|| async { Err::<(), _>(ForgeError::foundation(960, "boom-1")) })
            .await;
        assert_eq!(breaker.state(), CircuitState::Closed);
        assert_eq!(breaker.snapshot().consecutive_failures, 1);

        // 2nd consecutive failure trips breaker to Open.
        let _ = breaker
            .call(|| async { Err::<(), _>(ForgeError::foundation(960, "boom-2")) })
            .await;
        assert_eq!(breaker.state(), CircuitState::Open);

        // Calls while Open are rejected immediately without invoking operation.
        let mut invoked = false;
        let rejected = breaker
            .call(|| {
                invoked = true;
                async { Ok::<u32, ForgeError>(1) }
            })
            .await
            .err();
        assert!(!invoked);
        assert!(rejected.is_some());
        if let Some(err) = rejected {
            assert_eq!(err.code(), ERR_RESILIENCE_CIRCUIT_OPEN);
        }
        assert_eq!(breaker.snapshot().rejected_count, 1);

        // Before cooldown ends (499ms), circuit remains Open.
        clock.advance_millis(499);
        assert_eq!(breaker.state(), CircuitState::Open);

        // At 500ms cooldown elapses -> HalfOpen.
        clock.advance_millis(1);
        assert_eq!(breaker.state(), CircuitState::HalfOpen);

        // First HalfOpen success keeps it HalfOpen (threshold = 2).
        let r1 = breaker.call(|| async { Ok::<u32, ForgeError>(10) }).await?;
        assert_eq!(r1, 10);
        assert_eq!(breaker.state(), CircuitState::HalfOpen);
        assert_eq!(breaker.snapshot().half_open_successes, 1);

        // Second HalfOpen success closes the breaker.
        let r2 = breaker.call(|| async { Ok::<u32, ForgeError>(20) }).await?;
        assert_eq!(r2, 20);
        assert_eq!(breaker.state(), CircuitState::Closed);
        assert_eq!(breaker.snapshot().consecutive_failures, 0);
        Ok(())
    }

    #[tokio::test]
    async fn half_open_failure_immediately_reopens_circuit() -> Result<()> {
        let clock = ManualClock::new();
        let config = CircuitBreakerConfig::new(1, Duration::from_millis(300), 2);
        let breaker = CircuitBreaker::with_clock(config, Arc::new(clock.clone()))?;

        // Trip to Open.
        let _ = breaker
            .call(|| async { Err::<(), _>(ForgeError::foundation(961, "trip")) })
            .await;
        assert_eq!(breaker.state(), CircuitState::Open);

        // Advance past cooldown -> HalfOpen.
        clock.advance_millis(300);
        assert_eq!(breaker.state(), CircuitState::HalfOpen);

        // Failure in HalfOpen re-opens immediately with a fresh cooldown.
        let _ = breaker
            .call(|| async { Err::<(), _>(ForgeError::foundation(961, "probe-failed")) })
            .await;
        assert_eq!(breaker.state(), CircuitState::Open);

        // Advancing 299ms must still be Open (fresh cooldown anchored at t=300ms).
        clock.advance_millis(299);
        assert_eq!(breaker.state(), CircuitState::Open);
        assert!(breaker.before_call().is_err());

        // Advancing 1 more ms reaches t=600ms -> HalfOpen again.
        clock.advance_millis(1);
        assert_eq!(breaker.state(), CircuitState::HalfOpen);
        Ok(())
    }

    #[tokio::test]
    async fn closed_success_resets_consecutive_failure_streak() -> Result<()> {
        let clock = ManualClock::new();
        let config = CircuitBreakerConfig::new(3, Duration::from_secs(1), 1);
        let breaker = CircuitBreaker::with_clock(config, Arc::new(clock))?;

        let _ = breaker
            .call(|| async { Err::<(), _>(ForgeError::foundation(962, "f1")) })
            .await;
        let _ = breaker
            .call(|| async { Err::<(), _>(ForgeError::foundation(962, "f2")) })
            .await;
        assert_eq!(breaker.snapshot().consecutive_failures, 2);

        // One success resets streak back to 0 so two more failures do not trip.
        let ok = breaker.call(|| async { Ok::<u32, ForgeError>(1) }).await?;
        assert_eq!(ok, 1);
        assert_eq!(breaker.snapshot().consecutive_failures, 0);

        let _ = breaker
            .call(|| async { Err::<(), _>(ForgeError::foundation(962, "f3")) })
            .await;
        let _ = breaker
            .call(|| async { Err::<(), _>(ForgeError::foundation(962, "f4")) })
            .await;
        assert_eq!(breaker.state(), CircuitState::Closed);
        assert_eq!(breaker.snapshot().consecutive_failures, 2);
        Ok(())
    }
}
