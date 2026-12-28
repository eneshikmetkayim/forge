//! Graceful shutdown drain controller and Tower middleware for `forge-web`.
//!
//! Provides:
//! - [`GracefulDrainController`]: atomic drain flag (`is_draining`), atomic
//!   `in_flight` request counter, panic-safe RAII [`InFlightGuard`], and
//!   race-free [`GracefulDrainController::wait_for_drain`] (async) /
//!   [`GracefulDrainController::wait_for_drain_blocking`] (sync) returning
//!   [`DrainOutcome`].
//! - [`DrainMiddleware`] / [`DrainService`]: Tower middleware integrating into
//!   [`crate::WebApp`] that tracks active requests and immediately rejects new
//!   incoming requests once draining begins with `503 Service Unavailable`,
//!   `Connection: close`, `Retry-After`, and RFC 9457 `application/problem+json`
//!   correlated with the active W3C `traceId`.

use core::fmt;
use core::task::{Context, Poll};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use forge_foundation::ForgeError;
use forge_http::{BoxHttpFuture, HeaderValue, HttpRequest, HttpResponse, header};
use tokio::sync::Notify;
use tower::{Layer, Service};

use crate::problem::ProblemDetails;

/// Default `Retry-After` header delay (in seconds) returned on `503` drain responses.
pub const DEFAULT_DRAIN_RETRY_AFTER_SECS: u64 = 5;

/// Outcome returned by [`GracefulDrainController::wait_for_drain`] and
/// [`GracefulDrainController::wait_for_drain_blocking`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DrainOutcome {
    /// Every in-flight request completed before the drain timeout elapsed.
    DrainedCleanly,
    /// The drain timeout elapsed while requests were still executing.
    TimedOut {
        /// Number of requests still in flight when the drain timeout expired.
        remaining_in_flight: usize,
    },
}

struct DrainState {
    draining: AtomicBool,
    in_flight: AtomicUsize,
    notify: Notify,
    sync_lock: Mutex<()>,
    sync_condvar: Condvar,
}

impl DrainState {
    fn new() -> Self {
        Self {
            draining: AtomicBool::new(false),
            in_flight: AtomicUsize::new(0),
            notify: Notify::new(),
            sync_lock: Mutex::new(()),
            sync_condvar: Condvar::new(),
        }
    }

    fn decrement_and_notify(&self) {
        let prev = self.in_flight.fetch_sub(1, Ordering::SeqCst);
        if prev == 1 {
            self.notify.notify_waiters();
            if let Ok(_guard) = self.sync_lock.lock() {
                self.sync_condvar.notify_all();
            }
        }
    }
}

/// Panic-safe RAII guard representing one active in-flight HTTP request tracked
/// by [`GracefulDrainController`].
///
/// Dropping this guard (whether on normal completion, error return, future
/// cancellation, or unwind) atomically decrements `in_flight` and wakes any
/// drain waiters when the count reaches zero.
pub struct InFlightGuard {
    state: Arc<DrainState>,
}

impl fmt::Debug for InFlightGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InFlightGuard")
            .field("in_flight", &self.state.in_flight.load(Ordering::SeqCst))
            .finish()
    }
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.state.decrement_and_notify();
    }
}

/// Shared, cheaply clonable graceful shutdown drain controller coordinating
/// in-flight request tracking with [`DrainMiddleware`].
#[derive(Clone)]
pub struct GracefulDrainController {
    state: Arc<DrainState>,
}

impl Default for GracefulDrainController {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for GracefulDrainController {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GracefulDrainController")
            .field("is_draining", &self.is_draining())
            .field("in_flight", &self.in_flight())
            .finish()
    }
}

impl GracefulDrainController {
    /// Creates a fresh [`GracefulDrainController`] accepting traffic
    /// (`is_draining = false`, `in_flight = 0`).
    pub fn new() -> Self {
        Self {
            state: Arc::new(DrainState::new()),
        }
    }

    /// Transitions the controller into draining mode so all subsequent
    /// [`Self::try_enter`] calls immediately reject new requests.
    ///
    /// Already-entered in-flight requests continue running to completion.
    pub fn begin_drain(&self) {
        self.state.draining.store(true, Ordering::SeqCst);
        if self.state.in_flight.load(Ordering::SeqCst) == 0 {
            self.state.notify.notify_waiters();
            if let Ok(_guard) = self.state.sync_lock.lock() {
                self.state.sync_condvar.notify_all();
            }
        }
    }

    /// Returns `true` once [`Self::begin_drain`] has been called.
    pub fn is_draining(&self) -> bool {
        self.state.draining.load(Ordering::SeqCst)
    }

    /// Returns the number of currently active in-flight requests.
    pub fn in_flight(&self) -> usize {
        self.state.in_flight.load(Ordering::SeqCst)
    }

    /// Attempts to enter a new request under drain tracking.
    ///
    /// Uses a `SeqCst` double-checked increment so no request can slip in after
    /// `begin_drain()` followed by observing `in_flight == 0`. Returns `None`
    /// if the controller is draining.
    pub fn try_enter(&self) -> Option<InFlightGuard> {
        if self.state.draining.load(Ordering::SeqCst) {
            return None;
        }
        self.state.in_flight.fetch_add(1, Ordering::SeqCst);
        let guard = InFlightGuard {
            state: Arc::clone(&self.state),
        };
        if self.state.draining.load(Ordering::SeqCst) {
            drop(guard);
            return None;
        }
        Some(guard)
    }

    /// Initiates draining (if not already active) and asynchronously waits
    /// until `in_flight == 0` or `timeout` elapses.
    pub async fn wait_for_drain(&self, timeout: Duration) -> DrainOutcome {
        self.begin_drain();
        let deadline = tokio::time::Instant::now() + timeout;

        loop {
            let notified = self.state.notify.notified();
            tokio::pin!(notified);
            // Register waiter BEFORE checking `in_flight` to eliminate lost wakeups.
            notified.as_mut().enable();

            if self.in_flight() == 0 {
                return DrainOutcome::DrainedCleanly;
            }

            if tokio::time::timeout_at(deadline, notified).await.is_err() {
                let remaining = self.in_flight();
                if remaining == 0 {
                    return DrainOutcome::DrainedCleanly;
                }
                return DrainOutcome::TimedOut {
                    remaining_in_flight: remaining,
                };
            }
        }
    }

    /// Initiates draining (if not already active) and blocks the current OS
    /// thread on a `Condvar` until `in_flight == 0` or `timeout` elapses.
    pub fn wait_for_drain_blocking(&self, timeout: Duration) -> DrainOutcome {
        self.begin_drain();
        let deadline = Instant::now() + timeout;

        let Ok(mut guard) = self.state.sync_lock.lock() else {
            let remaining = self.in_flight();
            return if remaining == 0 {
                DrainOutcome::DrainedCleanly
            } else {
                DrainOutcome::TimedOut {
                    remaining_in_flight: remaining,
                }
            };
        };

        loop {
            let remaining = self.in_flight();
            if remaining == 0 {
                return DrainOutcome::DrainedCleanly;
            }
            let now = Instant::now();
            if now >= deadline {
                return DrainOutcome::TimedOut {
                    remaining_in_flight: remaining,
                };
            }
            let wait_for = deadline.saturating_duration_since(now);
            let Ok((next_guard, _)) = self.state.sync_condvar.wait_timeout(guard, wait_for) else {
                let rem = self.in_flight();
                return if rem == 0 {
                    DrainOutcome::DrainedCleanly
                } else {
                    DrainOutcome::TimedOut {
                        remaining_in_flight: rem,
                    }
                };
            };
            guard = next_guard;
        }
    }
}

/// Composable Tower [`Layer`] enforcing graceful request draining backed by a
/// shared [`GracefulDrainController`].
///
/// While active traffic is accepted, each request holds an RAII
/// [`InFlightGuard`] for the full duration of downstream execution. Once
/// [`GracefulDrainController::begin_drain`] is triggered, new incoming requests
/// immediately receive `503 Service Unavailable` with `Connection: close`,
/// `Retry-After`, and an RFC 9457 `application/problem+json` body carrying the
/// correlated `traceId`.
#[derive(Debug, Clone)]
pub struct DrainMiddleware {
    controller: GracefulDrainController,
    retry_after_secs: u64,
}

impl DrainMiddleware {
    /// Creates a [`DrainMiddleware`] backed by `controller` with default
    /// `Retry-After: 5`.
    pub const fn new(controller: GracefulDrainController) -> Self {
        Self {
            controller,
            retry_after_secs: DEFAULT_DRAIN_RETRY_AFTER_SECS,
        }
    }

    /// Overrides the `Retry-After` delay (in seconds) sent on `503` responses
    /// while draining.
    #[must_use]
    pub const fn with_retry_after_secs(mut self, retry_after_secs: u64) -> Self {
        self.retry_after_secs = retry_after_secs;
        self
    }

    /// Returns the shared [`GracefulDrainController`].
    pub const fn controller(&self) -> &GracefulDrainController {
        &self.controller
    }

    /// Returns the configured `Retry-After` header value in seconds.
    pub const fn retry_after_secs(&self) -> u64 {
        self.retry_after_secs
    }
}

impl<S> Layer<S> for DrainMiddleware {
    type Service = DrainService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        DrainService {
            inner,
            controller: self.controller.clone(),
            retry_after_secs: self.retry_after_secs,
        }
    }
}

/// Tower [`Service`] produced by [`DrainMiddleware`].
#[derive(Debug, Clone)]
pub struct DrainService<S> {
    inner: S,
    controller: GracefulDrainController,
    retry_after_secs: u64,
}

impl<S> Service<HttpRequest> for DrainService<S>
where
    S: Service<HttpRequest, Response = HttpResponse, Error = ForgeError> + Clone + Send + 'static,
    S::Future: Send + 'static,
{
    type Response = HttpResponse;
    type Error = ForgeError;
    type Future = BoxHttpFuture;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<forge_foundation::Result<()>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: HttpRequest) -> Self::Future {
        if let Some(guard) = self.controller.try_enter() {
            let clone = self.inner.clone();
            let mut inner = core::mem::replace(&mut self.inner, clone);
            return Box::pin(async move {
                let _in_flight_guard = guard;
                inner.call(req).await
            });
        }

        let retry_after = self.retry_after_secs;
        let problem = ProblemDetails::service_unavailable(
            "Server is draining and not accepting new requests.",
        )
        .with_instance(req.path())
        .with_trace_from_headers(req.headers())
        .with_extension("draining", serde_json::Value::Bool(true));

        let mut resp = problem
            .into_response_lossy()
            .with_header(header::CONNECTION, HeaderValue::from_static("close"));
        if let Ok(retry_val) = HeaderValue::from_str(&retry_after.to_string()) {
            resp = resp.with_header(header::RETRY_AFTER, retry_val);
        }
        Box::pin(async move { Ok(resp) })
    }
}

#[cfg(test)]
mod tests {
    use forge_foundation::Result;
    use forge_http::StatusCode;
    use tower::{ServiceBuilder, ServiceExt, service_fn};

    use crate::observability::TRACEPARENT_HEADER;
    use crate::validation::CONTENT_TYPE_PROBLEM_JSON;

    use super::*;

    #[tokio::test]
    async fn controller_tracks_in_flight_drains_cleanly_and_reports_timeouts() {
        let controller = GracefulDrainController::new();
        assert!(!controller.is_draining());
        assert_eq!(controller.in_flight(), 0);

        let guard1 = controller.try_enter();
        assert!(guard1.is_some());
        assert_eq!(controller.in_flight(), 1);

        // Drain while 1 request is still active -> wait with short timeout reports TimedOut { 1 }.
        controller.begin_drain();
        assert!(controller.is_draining());
        assert!(controller.try_enter().is_none());

        let timed_out = controller.wait_for_drain(Duration::from_millis(25)).await;
        assert_eq!(
            timed_out,
            DrainOutcome::TimedOut {
                remaining_in_flight: 1
            }
        );

        // Release guard on background task -> wait_for_drain completes cleanly.
        let waiter_ctrl = controller.clone();
        let releaser = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(20)).await;
            drop(guard1);
        });

        let drained = waiter_ctrl.wait_for_drain(Duration::from_secs(2)).await;
        assert_eq!(drained, DrainOutcome::DrainedCleanly);
        assert_eq!(controller.in_flight(), 0);
        let _ = releaser.await;
    }

    #[tokio::test]
    async fn middleware_returns_503_connection_close_retry_after_and_problem_json() -> Result<()> {
        let controller = GracefulDrainController::new();
        let svc = service_fn(|_req: HttpRequest| async {
            Ok::<HttpResponse, ForgeError>(HttpResponse::text(StatusCode::OK, "ok"))
        });

        let mut stack = ServiceBuilder::new()
            .layer(DrainMiddleware::new(controller.clone()).with_retry_after_secs(12))
            .service(svc);

        let ok_resp = stack
            .ready()
            .await?
            .call(HttpRequest::get("/work")?)
            .await?;
        assert_eq!(ok_resp.status(), StatusCode::OK);
        assert_eq!(controller.in_flight(), 0);

        controller.begin_drain();

        let draining_req = HttpRequest::get("/work")?.try_with_header(
            TRACEPARENT_HEADER,
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
        )?;
        let resp = stack.ready().await?.call(draining_req).await?;
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(resp.header("connection"), Some("close"));
        assert_eq!(resp.header("retry-after"), Some("12"));
        assert_eq!(resp.header("content-type"), Some(CONTENT_TYPE_PROBLEM_JSON));

        let problem: ProblemDetails = resp.json_body()?;
        assert_eq!(problem.status, 503);
        assert_eq!(problem.instance.as_deref(), Some("/work"));
        assert_eq!(
            problem.trace_id.as_deref(),
            Some("4bf92f3577b34da6a3ce929d0e0e4736")
        );
        assert_eq!(
            problem.extensions.get("draining"),
            Some(&serde_json::Value::Bool(true))
        );
        Ok(())
    }
}
