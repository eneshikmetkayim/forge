//! Deterministic resilience policies and Tower middleware for **FORGE**.
//!
//! `forge-resilience` sits in Layer 4 (`frameworks/`) of the FORGE dependency graph. It is
//! strictly `#![forbid(unsafe_code)]` and provides composable fault-tolerance primitives
//! designed for deterministic testing with zero real-time sleeps:
//!
//! - **Retry Policy** ([`RetryPolicy`], [`BackoffStrategy`], [`BackoffSleeper`],
//!   [`TokioSleeper`], [`RecordingSleeper`]) with fixed or capped exponential backoff and
//!   custom retry predicates.
//! - **Circuit Breaker** ([`CircuitBreaker`], [`CircuitBreakerConfig`], [`CircuitState`])
//!   implementing the `Closed -> Open -> HalfOpen -> Closed` (and `HalfOpen -> Open`)
//!   state machine driven by a deterministic [`Clock`] ([`SystemClock`] / [`ManualClock`]).
//! - **Bulkhead Concurrency Limiter** ([`Bulkhead`], [`BulkheadPolicy`], [`BulkheadPermit`],
//!   [`BulkheadSnapshot`]) bounding active executions with RAII permit release and live metrics.
//! - **Timeout Policy** ([`TimeoutPolicy`]) wrapping async futures with `tokio::time::timeout`.
//! - **Composable Pipeline, Fallback & Tower Layer** ([`ResiliencePipeline`],
//!   [`FallbackPolicy`], [`FallbackPipeline`], [`ResilienceLayer`], [`ResilienceService`])
//!   ready to wrap `forge-http` and `forge-web` services.
//!
//! # Examples
//!
//! ```
//! use core::time::Duration;
//! use forge_resilience::{BackoffStrategy, RetryPolicy};
//!
//! let policy = RetryPolicy::new(
//!     4,
//!     BackoffStrategy::Exponential,
//!     Duration::from_millis(50),
//!     Duration::from_millis(150),
//! )?;
//! assert_eq!(policy.delay_for_retry(0), Duration::from_millis(50));
//! assert_eq!(policy.delay_for_retry(1), Duration::from_millis(100));
//! assert_eq!(policy.delay_for_retry(2), Duration::from_millis(150));
//! # Ok::<(), forge_foundation::ForgeError>(())
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod adaptive;
pub mod bulkhead;
pub mod circuit_breaker;
pub mod clock;
pub mod gcra;
pub mod hedge;
pub mod idempotency;
pub mod pipeline;
pub mod retry;
pub mod retry_budget;
pub mod sliding_breaker;
pub mod timeout;

use forge_foundation::{ErrorCode, ErrorDomain};

pub use adaptive::{AdaptiveLimitConfig, AdaptiveLimitStats, AdaptiveLimiter, AdaptivePermit};
pub use bulkhead::{Bulkhead, BulkheadPermit, BulkheadPolicy, BulkheadSnapshot};
pub use circuit_breaker::{
    CircuitBreaker, CircuitBreakerConfig, CircuitBreakerSnapshot, CircuitState,
};
pub use clock::{Clock, ManualClock, MonotonicTime, SystemClock};
pub use gcra::{GcraConfig, GcraDecision, GcraRateLimiter, GcraStats};
pub use hedge::{HedgeMetrics, HedgeMetricsTracker, HedgePolicy, HedgedExecutor, execute_hedged};
pub use idempotency::{IdempotencyConfig, IdempotencyOutcome, IdempotencyStats, IdempotencyStore};
pub use pipeline::{
    BoxResilienceFuture, FallbackPipeline, FallbackPolicy, ResilienceLayer, ResiliencePipeline,
    ResilienceService,
};
pub use retry::{
    BackoffSleeper, BackoffStrategy, BoxSleepFuture, RecordingSleeper, RetryPolicy, TokioSleeper,
    always_retry,
};
pub use retry_budget::{RetryBudget, RetryBudgetConfig, RetryBudgetSnapshot};
pub use sliding_breaker::{
    SlidingBreakerConfig, SlidingBreakerSnapshot, SlidingWindowCircuitBreaker,
};
pub use timeout::TimeoutPolicy;

/// Error code for invalid resilience policy configurations.
pub const ERR_RESILIENCE_INVALID_CONFIG: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 900);
/// Error code returned when a [`CircuitBreaker`] rejects a call while in [`CircuitState::Open`].
pub const ERR_RESILIENCE_CIRCUIT_OPEN: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 901);
/// Error code returned when a [`TimeoutPolicy`] expires before the operation completes.
pub const ERR_RESILIENCE_TIMEOUT: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 902);
/// Error code returned when a [`Bulkhead`] rejects a call because `max_concurrent` is saturated.
pub const ERR_RESILIENCE_BULKHEAD_REJECTED: ErrorCode =
    ErrorCode::new(ErrorDomain::Foundation, 903);
/// Error code returned when an [`IdempotencyStore`] rejects a concurrent call for an already `InFlight` key.
pub const ERR_RESILIENCE_IDEMPOTENCY_IN_FLIGHT: ErrorCode =
    ErrorCode::new(ErrorDomain::Foundation, 904);
/// Error code returned when an [`IdempotencyStore`] receives an empty idempotency key.
pub const ERR_RESILIENCE_IDEMPOTENCY_INVALID_KEY: ErrorCode =
    ErrorCode::new(ErrorDomain::Foundation, 905);
/// Error code returned when an [`AdaptiveLimiter`] rejects a call because `in_flight >= current_limit`.
pub const ERR_RESILIENCE_ADAPTIVE_LIMIT_REJECTED: ErrorCode =
    ErrorCode::new(ErrorDomain::Foundation, 906);
