//! Deterministic token-bucket rate limiter middleware for `forge-http`.
//!
//! Uses exact integer nanosecond scaling to avoid floating-point drift and
//! accepts an injectable [`RateLimitClock`] ([`SystemRateLimitClock`] in
//! production, [`ManualRateLimitClock`] in deterministic tests).

use core::fmt;
use core::task::{Context, Poll};
use core::time::Duration;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use forge_foundation::{ForgeError, Result};
use http::{HeaderName, HeaderValue, StatusCode};
use tower::{Layer, Service};

use crate::middleware::BoxHttpFuture;
use crate::types::{HttpRequest, HttpResponse};
use crate::{ERR_HTTP_INVALID_RATE_LIMIT, ERR_HTTP_RATE_LIMITED};

/// Standard response header carrying the configured burst capacity.
pub const RATE_LIMIT_LIMIT_HEADER: &str = "x-ratelimit-limit";
/// Standard response header carrying the remaining whole tokens in the bucket.
pub const RATE_LIMIT_REMAINING_HEADER: &str = "x-ratelimit-remaining";
/// Standard RFC 9110 response header advising when the client may retry (seconds).
pub const RETRY_AFTER_HEADER: &str = "retry-after";

const DEFAULT_MAX_TRACKED_KEYS: usize = 10_000;
const NANOS_PER_SEC: u128 = 1_000_000_000;

/// Monotonic clock source used by [`RateLimiterMiddleware`].
pub trait RateLimitClock: Send + Sync + 'static {
    /// Returns the elapsed monotonic time since the clock's epoch.
    fn now(&self) -> Duration;
}

/// Production [`RateLimitClock`] backed by [`std::time::Instant`].
#[derive(Debug, Clone)]
pub struct SystemRateLimitClock {
    epoch: Instant,
}

impl Default for SystemRateLimitClock {
    fn default() -> Self {
        Self::new()
    }
}

impl SystemRateLimitClock {
    /// Creates a new [`SystemRateLimitClock`] anchored at [`Instant::now`].
    pub fn new() -> Self {
        Self {
            epoch: Instant::now(),
        }
    }
}

impl RateLimitClock for SystemRateLimitClock {
    fn now(&self) -> Duration {
        self.epoch.elapsed()
    }
}

/// Deterministic, lock-free [`RateLimitClock`] for zero-flakiness rate-limit tests.
#[derive(Debug, Default)]
pub struct ManualRateLimitClock {
    elapsed_nanos: AtomicU64,
}

impl ManualRateLimitClock {
    /// Creates a [`ManualRateLimitClock`] starting at `Duration::ZERO`.
    pub const fn new() -> Self {
        Self {
            elapsed_nanos: AtomicU64::new(0),
        }
    }

    /// Creates a [`ManualRateLimitClock`] initialized at `initial`.
    pub fn at(initial: Duration) -> Self {
        let nanos = u64::try_from(initial.as_nanos()).unwrap_or(u64::MAX);
        Self {
            elapsed_nanos: AtomicU64::new(nanos),
        }
    }

    /// Advances the clock monotonically by `delta`.
    pub fn advance(&self, delta: Duration) {
        let delta_nanos = u64::try_from(delta.as_nanos()).unwrap_or(u64::MAX);
        let _ = self
            .elapsed_nanos
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |curr| {
                Some(curr.saturating_add(delta_nanos))
            });
    }

    /// Sets the clock explicitly to `timestamp`.
    pub fn set(&self, timestamp: Duration) {
        let nanos = u64::try_from(timestamp.as_nanos()).unwrap_or(u64::MAX);
        self.elapsed_nanos.store(nanos, Ordering::SeqCst);
    }
}

impl RateLimitClock for ManualRateLimitClock {
    fn now(&self) -> Duration {
        Duration::from_nanos(self.elapsed_nanos.load(Ordering::SeqCst))
    }
}

/// Strategy for extracting a rate-limiting client key from an [`HttpRequest`].
#[derive(Clone)]
pub enum ClientKeyExtractor {
    /// Extracts the TCP peer IP address (`HttpRequest::peer_addr`), falling back to `"unknown"`.
    PeerIp,
    /// Extracts the trimmed value of HTTP header `name`, falling back to peer IP or `"unknown"`.
    Header(String),
    /// Uses a custom user-supplied extractor callback.
    Custom(Arc<dyn Fn(&HttpRequest) -> String + Send + Sync>),
}

impl ClientKeyExtractor {
    /// Constructs a [`ClientKeyExtractor::Custom`] from a closure.
    pub fn custom<F>(extractor: F) -> Self
    where
        F: Fn(&HttpRequest) -> String + Send + Sync + 'static,
    {
        Self::Custom(Arc::new(extractor))
    }

    /// Extracts the client bucket key for `req`.
    pub fn extract(&self, req: &HttpRequest) -> String {
        match self {
            Self::PeerIp => req
                .peer_addr()
                .map_or_else(|| String::from("unknown"), |addr| addr.ip().to_string()),
            Self::Header(name) => req
                .header(name)
                .map(str::trim)
                .filter(|val| !val.is_empty())
                .map_or_else(
                    || {
                        req.peer_addr()
                            .map_or_else(|| String::from("unknown"), |addr| addr.ip().to_string())
                    },
                    ToOwned::to_owned,
                ),
            Self::Custom(func) => func(req),
        }
    }
}

impl fmt::Debug for ClientKeyExtractor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PeerIp => f.write_str("ClientKeyExtractor::PeerIp"),
            Self::Header(name) => f
                .debug_tuple("ClientKeyExtractor::Header")
                .field(name)
                .finish(),
            Self::Custom(_) => f.write_str("ClientKeyExtractor::Custom(..)"),
        }
    }
}

/// Validated token-bucket rate limit policy.
#[derive(Debug, Clone)]
pub struct RateLimitPolicy {
    capacity: u64,
    refill_tokens: u64,
    refill_interval: Duration,
    key_extractor: ClientKeyExtractor,
    max_tracked_keys: usize,
}

impl RateLimitPolicy {
    /// Creates a [`RateLimitPolicy`] with burst `capacity` and refill rate of
    /// `refill_tokens` every `refill_interval`.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_HTTP_INVALID_RATE_LIMIT`] if `capacity == 0`,
    /// `refill_tokens == 0`, or `refill_interval.is_zero()`.
    pub fn new(capacity: u64, refill_tokens: u64, refill_interval: Duration) -> Result<Self> {
        if capacity == 0 {
            return Err(ForgeError::new(
                ERR_HTTP_INVALID_RATE_LIMIT,
                "rate limit burst capacity must be at least 1",
            ));
        }
        if refill_tokens == 0 {
            return Err(ForgeError::new(
                ERR_HTTP_INVALID_RATE_LIMIT,
                "rate limit refill_tokens must be at least 1",
            ));
        }
        if refill_interval.is_zero() {
            return Err(ForgeError::new(
                ERR_HTTP_INVALID_RATE_LIMIT,
                "rate limit refill_interval must be greater than zero",
            ));
        }
        Ok(Self {
            capacity,
            refill_tokens,
            refill_interval,
            key_extractor: ClientKeyExtractor::PeerIp,
            max_tracked_keys: DEFAULT_MAX_TRACKED_KEYS,
        })
    }

    /// Convenience constructor for `refill_per_sec` tokens per second with burst `capacity`.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_HTTP_INVALID_RATE_LIMIT`] if `capacity == 0` or `refill_per_sec == 0`.
    pub fn per_second(capacity: u64, refill_per_sec: u64) -> Result<Self> {
        Self::new(capacity, refill_per_sec, Duration::from_secs(1))
    }

    /// Overrides the [`ClientKeyExtractor`] used to partition rate-limit buckets.
    #[must_use]
    pub fn with_key_extractor(mut self, extractor: ClientKeyExtractor) -> Self {
        self.key_extractor = extractor;
        self
    }

    /// Shorthand for keying buckets by an HTTP header (for example `"x-api-key"`).
    #[must_use]
    pub fn with_header_key(self, header_name: impl Into<String>) -> Self {
        self.with_key_extractor(ClientKeyExtractor::Header(header_name.into()))
    }

    /// Bounds the maximum number of distinct client buckets tracked in memory.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_HTTP_INVALID_RATE_LIMIT`] if `max_keys == 0`.
    pub fn with_max_tracked_keys(mut self, max_keys: usize) -> Result<Self> {
        if max_keys == 0 {
            return Err(ForgeError::new(
                ERR_HTTP_INVALID_RATE_LIMIT,
                "rate limit max_tracked_keys must be at least 1",
            ));
        }
        self.max_tracked_keys = max_keys;
        Ok(self)
    }

    /// Returns the configured burst capacity.
    pub const fn capacity(&self) -> u64 {
        self.capacity
    }

    /// Returns the number of tokens refilled per [`Self::refill_interval`].
    pub const fn refill_tokens(&self) -> u64 {
        self.refill_tokens
    }

    /// Returns the refill interval duration.
    pub const fn refill_interval(&self) -> Duration {
        self.refill_interval
    }

    /// Returns the configured [`ClientKeyExtractor`].
    pub const fn key_extractor(&self) -> &ClientKeyExtractor {
        &self.key_extractor
    }
}

/// Outcome of a single token-bucket check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RateLimitDecision {
    /// Request permitted; carries the bucket limit and remaining whole tokens.
    Allowed {
        /// Configured burst capacity.
        limit: u64,
        /// Whole tokens remaining after consuming one token.
        remaining: u64,
    },
    /// Request denied (`429 Too Many Requests`); carries wait time in seconds.
    Limited {
        /// Configured burst capacity.
        limit: u64,
        /// Minimum whole seconds until one token becomes available (`>= 1`).
        retry_after_secs: u64,
    },
}

#[derive(Debug, Clone, Copy)]
struct TokenBucket {
    /// Available tokens scaled by `interval_nanos` (1 whole token == `interval_nanos`).
    tokens_scaled: u128,
    /// Last monotonic refill timestamp in nanoseconds.
    last_refill_nanos: u128,
}

struct RateLimiterState {
    policy: RateLimitPolicy,
    clock: Arc<dyn RateLimitClock>,
    buckets: Mutex<HashMap<String, TokenBucket>>,
}

impl fmt::Debug for RateLimiterState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RateLimiterState")
            .field("policy", &self.policy)
            .finish_non_exhaustive()
    }
}

impl RateLimiterState {
    fn check_key(&self, key: &str) -> RateLimitDecision {
        let now_nanos = self.clock.now().as_nanos();
        let interval_nanos = self.policy.refill_interval.as_nanos().max(1);
        let full_capacity = u128::from(self.policy.capacity).saturating_mul(interval_nanos);
        let refill_tokens = u128::from(self.policy.refill_tokens);

        let Ok(mut buckets) = self.buckets.lock() else {
            return RateLimitDecision::Allowed {
                limit: self.policy.capacity,
                remaining: 0,
            };
        };

        if !buckets.contains_key(key) && buckets.len() >= self.policy.max_tracked_keys {
            // Evict any oldest/idle bucket to prevent unbounded memory growth.
            if let Some(evict_key) = buckets
                .iter()
                .min_by_key(|(_, bucket)| bucket.last_refill_nanos)
                .map(|(k, _)| k.clone())
            {
                buckets.remove(&evict_key);
            }
        }

        let bucket = buckets.entry(key.to_owned()).or_insert(TokenBucket {
            tokens_scaled: full_capacity,
            last_refill_nanos: now_nanos,
        });

        if now_nanos > bucket.last_refill_nanos {
            let elapsed = now_nanos - bucket.last_refill_nanos;
            let added = elapsed.saturating_mul(refill_tokens);
            bucket.tokens_scaled = bucket
                .tokens_scaled
                .saturating_add(added)
                .min(full_capacity);
            bucket.last_refill_nanos = now_nanos;
        }

        if bucket.tokens_scaled >= interval_nanos {
            bucket.tokens_scaled -= interval_nanos;
            let remaining = u64::try_from(bucket.tokens_scaled / interval_nanos).unwrap_or(0);
            RateLimitDecision::Allowed {
                limit: self.policy.capacity,
                remaining,
            }
        } else {
            let deficit = interval_nanos - bucket.tokens_scaled;
            let wait_nanos = deficit.div_ceil(refill_tokens);
            let retry_after_secs =
                u64::try_from(wait_nanos.div_ceil(NANOS_PER_SEC).max(1)).unwrap_or(u64::MAX);
            RateLimitDecision::Limited {
                limit: self.policy.capacity,
                retry_after_secs,
            }
        }
    }
}

/// Tower [`Layer`] enforcing a deterministic per-client token-bucket rate limit.
#[derive(Debug, Clone)]
pub struct RateLimiterMiddleware {
    state: Arc<RateLimiterState>,
}

impl RateLimiterMiddleware {
    /// Creates a [`RateLimiterMiddleware`] backed by [`SystemRateLimitClock`].
    pub fn new(policy: RateLimitPolicy) -> Self {
        Self::with_clock(policy, Arc::new(SystemRateLimitClock::new()))
    }

    /// Creates a [`RateLimiterMiddleware`] backed by an injectable [`RateLimitClock`].
    pub fn with_clock(policy: RateLimitPolicy, clock: Arc<dyn RateLimitClock>) -> Self {
        Self {
            state: Arc::new(RateLimiterState {
                policy,
                clock,
                buckets: Mutex::new(HashMap::new()),
            }),
        }
    }

    /// Evaluates a single token-bucket decision directly for `key`.
    pub fn check_key(&self, key: &str) -> RateLimitDecision {
        self.state.check_key(key)
    }

    /// Returns the configured [`RateLimitPolicy`].
    pub fn policy(&self) -> &RateLimitPolicy {
        &self.state.policy
    }
}

impl<S> Layer<S> for RateLimiterMiddleware {
    type Service = RateLimiterService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        RateLimiterService {
            inner,
            state: Arc::clone(&self.state),
        }
    }
}

/// Tower [`Service`] produced by [`RateLimiterMiddleware`].
#[derive(Debug, Clone)]
pub struct RateLimiterService<S> {
    inner: S,
    state: Arc<RateLimiterState>,
}

impl<S> Service<HttpRequest> for RateLimiterService<S>
where
    S: Service<HttpRequest, Response = HttpResponse, Error = ForgeError> + Clone + Send + 'static,
    S::Future: Send + 'static,
{
    type Response = HttpResponse;
    type Error = ForgeError;
    type Future = BoxHttpFuture;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<()>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: HttpRequest) -> Self::Future {
        let key = self.state.policy.key_extractor.extract(&req);
        let decision = self.state.check_key(&key);

        match decision {
            RateLimitDecision::Limited {
                limit,
                retry_after_secs,
            } => {
                let err = ForgeError::new(
                    ERR_HTTP_RATE_LIMITED,
                    format!(
                        "rate limit exceeded for client '{key}'; retry after {retry_after_secs}s"
                    ),
                )
                .with_context(key);
                let mut resp =
                    HttpResponse::problem_json_with_status(StatusCode::TOO_MANY_REQUESTS, &err);
                attach_rate_limit_headers(&mut resp, limit, 0, Some(retry_after_secs));
                Box::pin(async move { Ok(resp) })
            }
            RateLimitDecision::Allowed { limit, remaining } => {
                let clone = self.inner.clone();
                let mut inner = std::mem::replace(&mut self.inner, clone);
                Box::pin(async move {
                    let mut resp = inner.call(req).await?;
                    attach_rate_limit_headers(&mut resp, limit, remaining, None);
                    Ok(resp)
                })
            }
        }
    }
}

fn attach_rate_limit_headers(
    resp: &mut HttpResponse,
    limit: u64,
    remaining: u64,
    retry_after_secs: Option<u64>,
) {
    let headers = resp.headers_mut();
    if let Ok(val) = HeaderValue::from_str(&limit.to_string()) {
        headers.insert(HeaderName::from_static(RATE_LIMIT_LIMIT_HEADER), val);
    }
    if let Ok(val) = HeaderValue::from_str(&remaining.to_string()) {
        headers.insert(HeaderName::from_static(RATE_LIMIT_REMAINING_HEADER), val);
    }
    if let Some(secs) = retry_after_secs
        && let Ok(val) = HeaderValue::from_str(&secs.to_string())
    {
        headers.insert(HeaderName::from_static(RETRY_AFTER_HEADER), val);
    }
}

#[cfg(test)]
mod tests {
    use tower::{ServiceBuilder, ServiceExt, service_fn};

    use crate::types::ProblemDetails;

    use super::*;

    #[test]
    fn policy_rejects_zero_capacity_refill_or_interval() {
        assert!(matches!(
            RateLimitPolicy::per_second(0, 5),
            Err(e) if e.code() == ERR_HTTP_INVALID_RATE_LIMIT
        ));
        assert!(matches!(
            RateLimitPolicy::per_second(5, 0),
            Err(e) if e.code() == ERR_HTTP_INVALID_RATE_LIMIT
        ));
        assert!(matches!(
            RateLimitPolicy::new(5, 1, Duration::ZERO),
            Err(e) if e.code() == ERR_HTTP_INVALID_RATE_LIMIT
        ));
    }

    #[tokio::test]
    async fn token_bucket_exhaustion_and_deterministic_clock_refill() -> Result<()> {
        let clock = Arc::new(ManualRateLimitClock::new());
        let policy = RateLimitPolicy::per_second(2, 1)?.with_header_key("x-client-id");
        let middleware = RateLimiterMiddleware::with_clock(
            policy,
            Arc::clone(&clock) as Arc<dyn RateLimitClock>,
        );

        let base = service_fn(|_req: HttpRequest| async {
            Ok::<HttpResponse, ForgeError>(HttpResponse::text(StatusCode::OK, "ok"))
        });
        let mut svc = ServiceBuilder::new().layer(middleware).service(base);

        // Burst 1 -> 200, remaining 1
        let r1 = svc
            .ready()
            .await?
            .call(HttpRequest::get("/api")?.try_with_header("x-client-id", "alpha")?)
            .await?;
        assert_eq!(r1.status(), StatusCode::OK);
        assert_eq!(r1.header(RATE_LIMIT_LIMIT_HEADER), Some("2"));
        assert_eq!(r1.header(RATE_LIMIT_REMAINING_HEADER), Some("1"));

        // Burst 2 -> 200, remaining 0
        let r2 = svc
            .ready()
            .await?
            .call(HttpRequest::get("/api")?.try_with_header("x-client-id", "alpha")?)
            .await?;
        assert_eq!(r2.status(), StatusCode::OK);
        assert_eq!(r2.header(RATE_LIMIT_REMAINING_HEADER), Some("0"));

        // Exhausted -> 429 + Retry-After + ProblemDetails
        let r3 = svc
            .ready()
            .await?
            .call(HttpRequest::get("/api")?.try_with_header("x-client-id", "alpha")?)
            .await?;
        assert_eq!(r3.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(r3.header(RATE_LIMIT_LIMIT_HEADER), Some("2"));
        assert_eq!(r3.header(RATE_LIMIT_REMAINING_HEADER), Some("0"));
        assert_eq!(r3.header(RETRY_AFTER_HEADER), Some("1"));
        assert_eq!(r3.header("content-type"), Some("application/problem+json"));
        let prob: ProblemDetails = r3.json_body()?;
        assert_eq!(prob.status, 429);
        assert_eq!(prob.code, ERR_HTTP_RATE_LIMITED.to_string());

        // Separate client key is unaffected
        let other = svc
            .ready()
            .await?
            .call(HttpRequest::get("/api")?.try_with_header("x-client-id", "beta")?)
            .await?;
        assert_eq!(other.status(), StatusCode::OK);
        assert_eq!(other.header(RATE_LIMIT_REMAINING_HEADER), Some("1"));

        // Half-interval advance is still insufficient
        clock.advance(Duration::from_millis(500));
        let r4 = svc
            .ready()
            .await?
            .call(HttpRequest::get("/api")?.try_with_header("x-client-id", "alpha")?)
            .await?;
        assert_eq!(r4.status(), StatusCode::TOO_MANY_REQUESTS);

        // Full 1s elapsed -> 1 token refilled -> recovers with 200 OK
        clock.advance(Duration::from_millis(500));
        let r5 = svc
            .ready()
            .await?
            .call(HttpRequest::get("/api")?.try_with_header("x-client-id", "alpha")?)
            .await?;
        assert_eq!(r5.status(), StatusCode::OK);
        assert_eq!(r5.header(RATE_LIMIT_REMAINING_HEADER), Some("0"));
        Ok(())
    }

    #[tokio::test]
    async fn peer_ip_extractor_partitions_buckets_by_remote_ip() -> Result<()> {
        use std::net::SocketAddr;

        let clock = Arc::new(ManualRateLimitClock::new());
        let policy = RateLimitPolicy::per_second(1, 1)?;
        let middleware = RateLimiterMiddleware::with_clock(policy, clock);

        let base = service_fn(|_req: HttpRequest| async {
            Ok::<HttpResponse, ForgeError>(HttpResponse::text(StatusCode::OK, "ok"))
        });
        let mut svc = ServiceBuilder::new().layer(middleware).service(base);

        let ip_a = SocketAddr::from(([10, 0, 0, 1], 40001));
        let ip_a_other_port = SocketAddr::from(([10, 0, 0, 1], 40002));
        let ip_b = SocketAddr::from(([10, 0, 0, 2], 40003));

        let r1 = svc
            .ready()
            .await?
            .call(HttpRequest::get("/a")?.with_peer_addr(ip_a))
            .await?;
        assert_eq!(r1.status(), StatusCode::OK);

        // Same IP on a different ephemeral port shares the bucket -> 429
        let r2 = svc
            .ready()
            .await?
            .call(HttpRequest::get("/a")?.with_peer_addr(ip_a_other_port))
            .await?;
        assert_eq!(r2.status(), StatusCode::TOO_MANY_REQUESTS);

        // Distinct IP has its own bucket -> 200
        let r3 = svc
            .ready()
            .await?
            .call(HttpRequest::get("/a")?.with_peer_addr(ip_b))
            .await?;
        assert_eq!(r3.status(), StatusCode::OK);
        Ok(())
    }
}
