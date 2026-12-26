//! Composable [`ResiliencePipeline`] and Tower 0.5 [`ResilienceLayer`] /
//! [`ResilienceService`] middleware.

use core::fmt;
use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll};
use std::sync::Arc;

use forge_foundation::{ForgeError, Result};
use tower::{Layer, Service, ServiceExt};

use crate::ERR_RESILIENCE_CIRCUIT_OPEN;
use crate::circuit_breaker::CircuitBreaker;
use crate::retry::{BackoffSleeper, RetryPolicy, TokioSleeper};
use crate::timeout::TimeoutPolicy;

/// Heap-allocated future returned by [`ResilienceService`].
pub type BoxResilienceFuture<T> = Pin<Box<dyn Future<Output = Result<T>> + Send + 'static>>;

type RetryPredicate = Arc<dyn Fn(&ForgeError) -> bool + Send + Sync>;

/// Default retry predicate for [`ResiliencePipeline`]: retries all errors except
/// [`ERR_RESILIENCE_CIRCUIT_OPEN`] so an open circuit fails fast without hammering the
/// breaker.
fn default_retry_predicate(err: &ForgeError) -> bool {
    err.code() != ERR_RESILIENCE_CIRCUIT_OPEN
}

/// Composable async resilience pipeline layering **Retry (outer)** -> **Circuit Breaker
/// (middle)** -> **Timeout (inner)** around fallible operations.
#[derive(Clone)]
pub struct ResiliencePipeline {
    retry: Option<RetryPolicy>,
    sleeper: Arc<dyn BackoffSleeper>,
    retry_predicate: Option<RetryPredicate>,
    circuit_breaker: Option<CircuitBreaker>,
    timeout: Option<TimeoutPolicy>,
}

impl fmt::Debug for ResiliencePipeline {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResiliencePipeline")
            .field("retry", &self.retry)
            .field("sleeper", &self.sleeper)
            .field(
                "has_custom_retry_predicate",
                &self.retry_predicate.is_some(),
            )
            .field("circuit_breaker", &self.circuit_breaker)
            .field("timeout", &self.timeout)
            .finish()
    }
}

impl Default for ResiliencePipeline {
    fn default() -> Self {
        Self::new()
    }
}

impl ResiliencePipeline {
    /// Creates an empty passthrough [`ResiliencePipeline`] using [`TokioSleeper`].
    pub fn new() -> Self {
        Self {
            retry: None,
            sleeper: Arc::new(TokioSleeper),
            retry_predicate: None,
            circuit_breaker: None,
            timeout: None,
        }
    }

    /// Attaches an outer [`RetryPolicy`] to this pipeline.
    #[must_use]
    pub const fn with_retry(mut self, retry: RetryPolicy) -> Self {
        self.retry = Some(retry);
        self
    }

    /// Replaces the [`BackoffSleeper`] used by the retry policy (e.g., with
    /// [`crate::RecordingSleeper`] for deterministic tests).
    #[must_use]
    pub fn with_sleeper(mut self, sleeper: Arc<dyn BackoffSleeper>) -> Self {
        self.sleeper = sleeper;
        self
    }

    /// Configures a custom retry predicate governing which [`ForgeError`] values trigger
    /// retries.
    #[must_use]
    pub fn with_retry_predicate<P>(mut self, predicate: P) -> Self
    where
        P: Fn(&ForgeError) -> bool + Send + Sync + 'static,
    {
        self.retry_predicate = Some(Arc::new(predicate));
        self
    }

    /// Attaches a middle [`CircuitBreaker`] guarding each attempt.
    #[must_use]
    pub fn with_circuit_breaker(mut self, circuit_breaker: CircuitBreaker) -> Self {
        self.circuit_breaker = Some(circuit_breaker);
        self
    }

    /// Attaches an inner per-attempt [`TimeoutPolicy`].
    #[must_use]
    pub const fn with_timeout(mut self, timeout: TimeoutPolicy) -> Self {
        self.timeout = Some(timeout);
        self
    }

    /// Converts this pipeline into a Tower 0.5 [`ResilienceLayer`].
    pub const fn into_layer(self) -> ResilienceLayer {
        ResilienceLayer::new(self)
    }

    /// Executes `operation` through the configured resilience layers.
    ///
    /// `operation` receives the 1-based attempt number (`1..=max_attempts`).
    ///
    /// # Errors
    ///
    /// Returns [`ERR_RESILIENCE_CIRCUIT_OPEN`], [`crate::ERR_RESILIENCE_TIMEOUT`], or the
    /// terminal [`ForgeError`] returned by `operation`.
    pub async fn execute<T, Op, Fut>(&self, mut operation: Op) -> Result<T>
    where
        Op: FnMut(usize) -> Fut,
        Fut: Future<Output = Result<T>>,
    {
        let run_single = |attempt: usize, op: &mut Op| {
            let breaker = self.circuit_breaker.clone();
            let timeout = self.timeout;
            let fut = op(attempt);
            async move {
                if let Some(cb) = &breaker {
                    cb.before_call()?;
                }
                let outcome = if let Some(tp) = timeout {
                    tp.execute(fut).await
                } else {
                    fut.await
                };
                if let Some(cb) = &breaker {
                    match &outcome {
                        Ok(_) => cb.record_success(),
                        Err(_) => cb.record_failure(),
                    }
                }
                outcome
            }
        };

        if let Some(retry) = self.retry {
            let should_retry = |err: &ForgeError| match &self.retry_predicate {
                Some(pred) => pred(err),
                None => default_retry_predicate(err),
            };
            retry
                .execute(self.sleeper.as_ref(), should_retry, |attempt| {
                    run_single(attempt, &mut operation)
                })
                .await
        } else {
            run_single(1, &mut operation).await
        }
    }
}

/// Tower 0.5 [`Layer`] applying a [`ResiliencePipeline`] around any compatible
/// [`Service`] returning [`ForgeError`].
#[derive(Debug, Clone)]
pub struct ResilienceLayer {
    pipeline: ResiliencePipeline,
}

impl ResilienceLayer {
    /// Creates a new [`ResilienceLayer`] from `pipeline`.
    pub const fn new(pipeline: ResiliencePipeline) -> Self {
        Self { pipeline }
    }

    /// Returns a reference to the underlying [`ResiliencePipeline`].
    pub const fn pipeline(&self) -> &ResiliencePipeline {
        &self.pipeline
    }
}

impl<S> Layer<S> for ResilienceLayer {
    type Service = ResilienceService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        ResilienceService {
            inner,
            pipeline: self.pipeline.clone(),
        }
    }
}

/// Tower 0.5 [`Service`] produced by [`ResilienceLayer`].
#[derive(Debug, Clone)]
pub struct ResilienceService<S> {
    inner: S,
    pipeline: ResiliencePipeline,
}

impl<S> ResilienceService<S> {
    /// Returns a shared reference to the wrapped inner service.
    pub const fn inner(&self) -> &S {
        &self.inner
    }
}

impl<S, Req> Service<Req> for ResilienceService<S>
where
    Req: Clone + Send + 'static,
    S: Service<Req, Error = ForgeError> + Clone + Send + 'static,
    S::Response: Send + 'static,
    S::Future: Send + 'static,
{
    type Response = S::Response;
    type Error = ForgeError;
    type Future = BoxResilienceFuture<S::Response>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<()>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: Req) -> Self::Future {
        let clone = self.inner.clone();
        let inner = std::mem::replace(&mut self.inner, clone);
        let pipeline = self.pipeline.clone();

        Box::pin(async move {
            pipeline
                .execute(move |_| {
                    let mut svc = inner.clone();
                    let req_clone = req.clone();
                    async move {
                        let ready_svc = svc.ready().await?;
                        ready_svc.call(req_clone).await
                    }
                })
                .await
        })
    }
}

#[cfg(test)]
mod tests {
    use core::sync::atomic::{AtomicUsize, Ordering};
    use core::time::Duration;
    use tower::{ServiceBuilder, service_fn};

    use super::*;
    use crate::ERR_RESILIENCE_TIMEOUT;
    use crate::circuit_breaker::{CircuitBreakerConfig, CircuitState};
    use crate::clock::ManualClock;
    use crate::retry::{BackoffStrategy, RecordingSleeper};

    #[tokio::test(start_paused = true)]
    async fn pipeline_composes_retry_circuit_breaker_and_timeout() -> Result<()> {
        let clock = ManualClock::new();
        let sleeper = RecordingSleeper::new();
        let breaker = CircuitBreaker::with_clock(
            CircuitBreakerConfig::new(2, Duration::from_millis(500), 1),
            Arc::new(clock.clone()),
        )?;
        let retry = RetryPolicy::new(
            4,
            BackoffStrategy::Exponential,
            Duration::from_millis(20),
            Duration::from_millis(100),
        )?;
        let timeout = TimeoutPolicy::new(Duration::from_millis(100))?;

        let pipeline = ResiliencePipeline::new()
            .with_retry(retry)
            .with_sleeper(Arc::new(sleeper.clone()))
            .with_circuit_breaker(breaker.clone())
            .with_timeout(timeout);

        // Two timeouts trip the breaker open; the 3rd retry attempt immediately observes
        // ERR_RESILIENCE_CIRCUIT_OPEN and fails fast (default predicate does not retry
        // circuit-open errors).
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_ref = Arc::clone(&calls);
        let err = pipeline
            .execute(move |_| {
                let c = Arc::clone(&calls_ref);
                async move {
                    c.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    Ok::<u32, ForgeError>(1)
                }
            })
            .await
            .err();

        assert!(err.is_some());
        if let Some(err) = err {
            assert_eq!(err.code(), ERR_RESILIENCE_CIRCUIT_OPEN);
        }
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert_eq!(breaker.state(), CircuitState::Open);
        assert_eq!(
            sleeper.recorded_delays(),
            vec![Duration::from_millis(20), Duration::from_millis(40)]
        );

        // Advance manual clock past cooldown -> next call probes HalfOpen and closes.
        clock.advance_millis(500);
        let recovered = pipeline
            .execute(|_| async { Ok::<u32, ForgeError>(42) })
            .await?;
        assert_eq!(recovered, 42);
        assert_eq!(breaker.state(), CircuitState::Closed);
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn tower_resilience_layer_retries_and_enforces_timeout() -> Result<()> {
        let clock = ManualClock::new();
        let sleeper = RecordingSleeper::new();
        let breaker = CircuitBreaker::with_clock(
            CircuitBreakerConfig::new(5, Duration::from_secs(1), 1),
            Arc::new(clock),
        )?;
        let retry = RetryPolicy::new(
            3,
            BackoffStrategy::Fixed,
            Duration::from_millis(10),
            Duration::from_millis(50),
        )?;
        let timeout = TimeoutPolicy::new(Duration::from_millis(100))?;

        let layer = ResiliencePipeline::new()
            .with_retry(retry)
            .with_sleeper(Arc::new(sleeper.clone()))
            .with_circuit_breaker(breaker.clone())
            .with_timeout(timeout)
            .into_layer();

        let attempts = Arc::new(AtomicUsize::new(0));
        let attempts_ref = Arc::clone(&attempts);
        let mut service =
            ServiceBuilder::new()
                .layer(layer)
                .service(service_fn(move |req: String| {
                    let counter = Arc::clone(&attempts_ref);
                    async move {
                        if req == "hang" {
                            tokio::time::sleep(Duration::from_secs(10)).await;
                            return Ok(String::from("never"));
                        }
                        let n = counter.fetch_add(1, Ordering::SeqCst) + 1;
                        if n < 3 {
                            Err(ForgeError::foundation(970, format!("flaky-{n}")))
                        } else {
                            Ok(format!("ok:{req}:attempt-{n}"))
                        }
                    }
                }));

        let resp = service.ready().await?.call(String::from("ping")).await?;
        assert_eq!(resp, "ok:ping:attempt-3");
        assert_eq!(attempts.load(Ordering::SeqCst), 3);
        assert_eq!(
            sleeper.recorded_delays(),
            vec![Duration::from_millis(10), Duration::from_millis(10)]
        );
        assert_eq!(breaker.state(), CircuitState::Closed);

        // Hanging request exhausts 3 attempts via deterministic timeout.
        sleeper.clear();
        let err = service
            .ready()
            .await?
            .call(String::from("hang"))
            .await
            .err();
        assert!(err.is_some());
        if let Some(err) = err {
            assert_eq!(err.code(), ERR_RESILIENCE_TIMEOUT);
        }
        assert_eq!(sleeper.recorded_delays().len(), 2);
        Ok(())
    }
}
