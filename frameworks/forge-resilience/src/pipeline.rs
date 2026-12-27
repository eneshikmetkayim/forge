//! Composable [`ResiliencePipeline`] and Tower 0.5 [`ResilienceLayer`] /
//! [`ResilienceService`] middleware.

use core::fmt;
use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll};
use std::sync::Arc;

use forge_foundation::{ForgeError, Result};
use tower::{Layer, Service, ServiceExt};

use crate::bulkhead::{Bulkhead, BulkheadPermit};
use crate::circuit_breaker::CircuitBreaker;
use crate::retry::{BackoffSleeper, RetryPolicy, TokioSleeper};
use crate::timeout::TimeoutPolicy;
use crate::{ERR_RESILIENCE_BULKHEAD_REJECTED, ERR_RESILIENCE_CIRCUIT_OPEN};

/// Heap-allocated future returned by [`ResilienceService`].
pub type BoxResilienceFuture<T> = Pin<Box<dyn Future<Output = Result<T>> + Send + 'static>>;

type RetryPredicate = Arc<dyn Fn(&ForgeError) -> bool + Send + Sync>;
type FallbackHandler<T> = Arc<dyn Fn(&ForgeError) -> Result<T> + Send + Sync>;

/// Default retry predicate for [`ResiliencePipeline`]: retries all errors except
/// [`ERR_RESILIENCE_CIRCUIT_OPEN`] and [`ERR_RESILIENCE_BULKHEAD_REJECTED`] so open
/// circuits and saturated bulkheads fail fast without amplifying load.
fn default_retry_predicate(err: &ForgeError) -> bool {
    err.code() != ERR_RESILIENCE_CIRCUIT_OPEN && err.code() != ERR_RESILIENCE_BULKHEAD_REJECTED
}

/// Deterministic fallback strategy applied when a [`ResiliencePipeline`] terminates
/// with an error.
pub enum FallbackPolicy<T> {
    /// Returns a cloned static fallback value on any terminal pipeline error.
    Value(T),
    /// Invokes a deterministic fallback handler receiving the terminal [`ForgeError`].
    Handler(FallbackHandler<T>),
}

impl<T: Clone> Clone for FallbackPolicy<T> {
    fn clone(&self) -> Self {
        match self {
            Self::Value(v) => Self::Value(v.clone()),
            Self::Handler(h) => Self::Handler(Arc::clone(h)),
        }
    }
}

impl<T: fmt::Debug> fmt::Debug for FallbackPolicy<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Value(v) => f.debug_tuple("FallbackPolicy::Value").field(v).finish(),
            Self::Handler(_) => f.write_str("FallbackPolicy::Handler(<fn>)"),
        }
    }
}

impl<T> FallbackPolicy<T> {
    /// Creates a static-value [`FallbackPolicy`] returning clones of `value`.
    pub const fn value(value: T) -> Self {
        Self::Value(value)
    }

    /// Creates a handler-based [`FallbackPolicy`] that inspects the terminal
    /// [`ForgeError`] and either recovers with `Ok(T)` or propagates an error.
    pub fn handler<F>(handler: F) -> Self
    where
        F: Fn(&ForgeError) -> Result<T> + Send + Sync + 'static,
    {
        Self::Handler(Arc::new(handler))
    }

    /// Evaluates this fallback against a terminal `error`.
    ///
    /// # Errors
    ///
    /// Propagates any error returned by a [`Self::Handler`] fallback.
    pub fn apply(&self, error: &ForgeError) -> Result<T>
    where
        T: Clone,
    {
        match self {
            Self::Value(v) => Ok(v.clone()),
            Self::Handler(h) => h(error),
        }
    }
}

/// Reusable typed resilience pipeline combining a [`ResiliencePipeline`] with a
/// deterministic [`FallbackPolicy`].
pub struct FallbackPipeline<T> {
    pipeline: ResiliencePipeline,
    fallback: FallbackPolicy<T>,
}

impl<T: Clone> Clone for FallbackPipeline<T> {
    fn clone(&self) -> Self {
        Self {
            pipeline: self.pipeline.clone(),
            fallback: self.fallback.clone(),
        }
    }
}

impl<T: fmt::Debug> fmt::Debug for FallbackPipeline<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FallbackPipeline")
            .field("pipeline", &self.pipeline)
            .field("fallback", &self.fallback)
            .finish()
    }
}

impl<T: Clone> FallbackPipeline<T> {
    /// Returns a reference to the underlying [`ResiliencePipeline`].
    pub const fn pipeline(&self) -> &ResiliencePipeline {
        &self.pipeline
    }

    /// Executes `operation` through the composed pipeline and applies the configured
    /// [`FallbackPolicy`] if execution terminates with an error.
    ///
    /// # Errors
    ///
    /// Propagates any error returned by the configured fallback handler.
    pub async fn execute<Op, Fut>(&self, operation: Op) -> Result<T>
    where
        Op: FnMut(usize) -> Fut,
        Fut: Future<Output = Result<T>>,
    {
        match self.pipeline.execute(operation).await {
            Ok(value) => Ok(value),
            Err(err) => self.fallback.apply(&err),
        }
    }
}

/// Composable async resilience pipeline layering **Retry (outer)** -> **Bulkhead** ->
/// **Circuit Breaker** -> **Timeout (inner)** around fallible operations, with optional
/// deterministic fallback recovery.
#[derive(Clone)]
pub struct ResiliencePipeline {
    retry: Option<RetryPolicy>,
    sleeper: Arc<dyn BackoffSleeper>,
    retry_predicate: Option<RetryPredicate>,
    bulkhead: Option<Bulkhead>,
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
            .field("bulkhead", &self.bulkhead)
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
            bulkhead: None,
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

    /// Attaches a [`Bulkhead`] concurrency limiter guarding each execution attempt.
    #[must_use]
    pub fn with_bulkhead(mut self, bulkhead: Bulkhead) -> Self {
        self.bulkhead = Some(bulkhead);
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

    /// Wraps this pipeline with a reusable [`FallbackPolicy`] producing a typed
    /// [`FallbackPipeline`].
    pub fn with_fallback<T>(self, fallback: FallbackPolicy<T>) -> FallbackPipeline<T> {
        FallbackPipeline {
            pipeline: self,
            fallback,
        }
    }

    /// Returns a reference to the attached [`Bulkhead`], if configured.
    pub const fn bulkhead(&self) -> Option<&Bulkhead> {
        self.bulkhead.as_ref()
    }

    /// Returns a reference to the attached [`CircuitBreaker`], if configured.
    pub const fn circuit_breaker(&self) -> Option<&CircuitBreaker> {
        self.circuit_breaker.as_ref()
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
    /// Returns [`ERR_RESILIENCE_BULKHEAD_REJECTED`], [`ERR_RESILIENCE_CIRCUIT_OPEN`],
    /// [`crate::ERR_RESILIENCE_TIMEOUT`], or the terminal [`ForgeError`] returned by
    /// `operation`.
    pub async fn execute<T, Op, Fut>(&self, mut operation: Op) -> Result<T>
    where
        Op: FnMut(usize) -> Fut,
        Fut: Future<Output = Result<T>>,
    {
        let run_single = |attempt: usize, op: &mut Op| {
            let bulkhead = self.bulkhead.clone();
            let breaker = self.circuit_breaker.clone();
            let timeout = self.timeout;
            let preflight = (|| -> Result<(Option<BulkheadPermit>, Fut)> {
                let permit = match &bulkhead {
                    Some(bh) => Some(bh.try_acquire()?),
                    None => None,
                };
                if let Some(cb) = &breaker {
                    cb.before_call()?;
                }
                Ok((permit, op(attempt)))
            })();
            async move {
                let (_permit, fut) = preflight?;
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

    /// Executes `operation` through this pipeline, returning `fallback_value` if the
    /// pipeline terminates with any error.
    pub async fn execute_with_fallback_value<T, Op, Fut>(
        &self,
        operation: Op,
        fallback_value: T,
    ) -> T
    where
        Op: FnMut(usize) -> Fut,
        Fut: Future<Output = Result<T>>,
    {
        self.execute(operation).await.unwrap_or(fallback_value)
    }

    /// Executes `operation` through this pipeline and invokes `fallback` with the
    /// terminal [`ForgeError`] if execution fails.
    ///
    /// # Errors
    ///
    /// Propagates any error returned by `fallback`.
    pub async fn execute_with_fallback<T, Op, Fut, Fb>(
        &self,
        operation: Op,
        fallback: Fb,
    ) -> Result<T>
    where
        Op: FnMut(usize) -> Fut,
        Fut: Future<Output = Result<T>>,
        Fb: FnOnce(ForgeError) -> Result<T>,
    {
        match self.execute(operation).await {
            Ok(value) => Ok(value),
            Err(err) => fallback(err),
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

    #[tokio::test]
    async fn composed_bulkhead_and_fallback_sheds_load_without_tripping_breaker() -> Result<()> {
        use crate::bulkhead::BulkheadPolicy;
        use tokio::sync::oneshot;

        let clock = ManualClock::new();
        let sleeper = RecordingSleeper::new();
        let bulkhead = Bulkhead::new(BulkheadPolicy::new(1)?)?;
        let breaker = CircuitBreaker::with_clock(
            CircuitBreakerConfig::new(2, Duration::from_millis(200), 1),
            Arc::new(clock),
        )?;
        let retry = RetryPolicy::new(
            3,
            BackoffStrategy::Exponential,
            Duration::from_millis(10),
            Duration::from_millis(50),
        )?;

        let pipeline = ResiliencePipeline::new()
            .with_retry(retry)
            .with_sleeper(Arc::new(sleeper.clone()))
            .with_bulkhead(bulkhead.clone())
            .with_circuit_breaker(breaker.clone());

        // Saturated bulkhead fails fast without retrying or tripping the circuit breaker,
        // and triggers the deterministic fallback handler.
        let (entered_tx, entered_rx) = oneshot::channel::<()>();
        let (release_tx, release_rx) = oneshot::channel::<()>();
        let p_in_flight = pipeline.clone();
        let mut entered_opt = Some(entered_tx);
        let mut release_opt = Some(release_rx);
        let in_flight = tokio::spawn(async move {
            p_in_flight
                .execute(move |_| {
                    if let Some(tx) = entered_opt.take() {
                        let _ = tx.send(());
                    }
                    let rx = release_opt.take();
                    async move {
                        if let Some(rx) = rx {
                            let _ = rx.await;
                        }
                        Ok::<String, ForgeError>(String::from("primary-ok"))
                    }
                })
                .await
        });
        let _ = entered_rx.await;
        assert_eq!(bulkhead.active_count(), 1);

        let fallback_pipeline = pipeline.with_fallback(FallbackPolicy::handler(|err| {
            if err.code() == ERR_RESILIENCE_BULKHEAD_REJECTED {
                Ok(String::from("degraded:bulkhead"))
            } else {
                Ok(String::from("degraded:other"))
            }
        }));

        let shed_result = fallback_pipeline
            .execute(|_| async { Ok::<String, ForgeError>(String::from("never-runs")) })
            .await?;
        assert_eq!(shed_result, "degraded:bulkhead");
        assert_eq!(bulkhead.rejected_count(), 1);
        assert_eq!(breaker.state(), CircuitState::Closed);
        assert_eq!(sleeper.recorded_delays(), Vec::<Duration>::new());

        // Finish in-flight request cleanly and release bulkhead slot.
        let _ = release_tx.send(());
        let primary = in_flight.await.map_err(|err| {
            ForgeError::foundation(985, "join failed").with_context(err.to_string())
        })??;
        assert_eq!(primary, "primary-ok");
        assert_eq!(bulkhead.active_count(), 0);
        Ok(())
    }

    #[tokio::test]
    async fn composed_pipeline_circuit_trip_fallback_recovery_and_selective_propagation()
    -> Result<()> {
        use crate::bulkhead::BulkheadPolicy;

        let clock = ManualClock::new();
        let sleeper = RecordingSleeper::new();
        let bulkhead = Bulkhead::new(BulkheadPolicy::new(2)?)?;
        let breaker = CircuitBreaker::with_clock(
            CircuitBreakerConfig::new(2, Duration::from_millis(200), 1),
            Arc::new(clock.clone()),
        )?;
        let retry = RetryPolicy::new(
            3,
            BackoffStrategy::Exponential,
            Duration::from_millis(10),
            Duration::from_millis(50),
        )?;

        let pipeline = ResiliencePipeline::new()
            .with_retry(retry)
            .with_sleeper(Arc::new(sleeper.clone()))
            .with_bulkhead(bulkhead.clone())
            .with_circuit_breaker(breaker.clone());

        let fallback_pipeline = pipeline
            .clone()
            .with_fallback(FallbackPolicy::handler(|err| {
                if err.code() == ERR_RESILIENCE_CIRCUIT_OPEN {
                    Ok(String::from("degraded:circuit-open"))
                } else {
                    Ok(String::from("degraded:generic"))
                }
            }));

        // Two failures trip the circuit breaker; 3rd attempt sees Open circuit,
        // releases bulkhead permit cleanly, and falls back deterministically.
        let tripped_val = fallback_pipeline
            .execute(|attempt| async move {
                Err::<String, _>(ForgeError::foundation(986, format!("boom-{attempt}")))
            })
            .await?;
        assert_eq!(tripped_val, "degraded:circuit-open");
        assert_eq!(breaker.state(), CircuitState::Open);
        assert_eq!(bulkhead.active_count(), 0);
        assert_eq!(
            sleeper.recorded_delays(),
            vec![Duration::from_millis(10), Duration::from_millis(20)]
        );

        // Static FallbackPolicy::value and execute_with_fallback_value recover cleanly.
        let static_fallback = pipeline
            .clone()
            .with_fallback(FallbackPolicy::value(String::from("cached-default")));
        assert_eq!(
            static_fallback
                .execute(|_| async { Ok::<String, ForgeError>(String::from("unreachable")) })
                .await?,
            "cached-default"
        );
        assert_eq!(
            pipeline
                .execute_with_fallback_value(|_| async { Ok::<u32, ForgeError>(1) }, 777_u32)
                .await,
            777
        );

        // Advance clock past cooldown -> HalfOpen -> primary succeeds & closes circuit.
        clock.advance_millis(200);
        let recovered = fallback_pipeline
            .execute(|_| async { Ok::<String, ForgeError>(String::from("live-recovered")) })
            .await?;
        assert_eq!(recovered, "live-recovered");
        assert_eq!(breaker.state(), CircuitState::Closed);
        assert_eq!(bulkhead.active_count(), 0);

        // execute_with_fallback allows selective error propagation (non-retryable fatal error
        // stops on attempt 1 and propagates directly without matching the circuit-open fallback).
        let selective_pipeline = pipeline
            .clone()
            .with_retry_predicate(|err| err.code().number() != 987);
        let propagated = selective_pipeline
            .execute_with_fallback(
                |_| async { Err::<String, _>(ForgeError::foundation(987, "fatal-domain-error")) },
                |err| {
                    if err.code() == ERR_RESILIENCE_CIRCUIT_OPEN {
                        Ok(String::from("degraded"))
                    } else {
                        Err(err)
                    }
                },
            )
            .await;
        assert!(propagated.is_err());
        if let Err(err) = propagated {
            assert_eq!(err.code().number(), 987);
        }
        Ok(())
    }
}
