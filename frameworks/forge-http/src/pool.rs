//! Pure-safe bounded HTTP/1.1 Keep-Alive connection pool for [`crate::ForgeHttpClient`].
//!
//! Features:
//! - Keys idle persistent HTTP/1.1 connections by canonical `(scheme, host, port)` ([`OriginKey`]).
//! - Enforces strict per-origin (`max_idle_per_origin`), global (`max_total_idle`),
//!   and idle time-to-live (`idle_ttl_ms`) bounds via [`HttpPoolConfig`].
//! - Automatically drops closed or expired idle connections during checkout/checkin.
//! - Exposes deterministic observability metrics via [`PoolStats`]
//!   (`active_idle`, `hits`, `misses`, `evictions`, `stale_retries`).

use core::time::Duration;
use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use bytes::Bytes;
use forge_foundation::{ForgeError, Result};
use http::header;
use http::{HeaderMap, Method, StatusCode, Version};
use http_body_util::Full;
use hyper::client::conn::http1::SendRequest;
use tokio::task::JoinHandle;

use crate::ERR_HTTP_CLIENT_INVALID_CONFIG;
use crate::tls::TlsSessionInfo;

/// Default maximum idle keep-alive connections retained per `(scheme, host, port)` origin.
pub const DEFAULT_MAX_IDLE_PER_ORIGIN: usize = 8;

/// Default maximum total idle keep-alive connections retained across all origins.
pub const DEFAULT_MAX_TOTAL_IDLE: usize = 64;

/// Default idle keep-alive connection TTL in milliseconds (30 seconds).
pub const DEFAULT_IDLE_TTL_MS: u64 = 30_000;

/// Configuration for [`HttpConnectionPool`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct HttpPoolConfig {
    /// Maximum idle connections retained per `(scheme, host, port)` origin.
    pub max_idle_per_origin: usize,
    /// Maximum total idle connections retained across all origins.
    pub max_total_idle: usize,
    /// Maximum time an idle connection may sit unused before eviction (milliseconds).
    pub idle_ttl_ms: u64,
}

impl HttpPoolConfig {
    /// Creates an [`HttpPoolConfig`] with production-safe defaults
    /// (`max_idle_per_origin = 8`, `max_total_idle = 64`, `idle_ttl_ms = 30_000`).
    pub const fn new() -> Self {
        Self {
            max_idle_per_origin: DEFAULT_MAX_IDLE_PER_ORIGIN,
            max_total_idle: DEFAULT_MAX_TOTAL_IDLE,
            idle_ttl_ms: DEFAULT_IDLE_TTL_MS,
        }
    }

    /// Overrides the maximum idle connections per origin.
    #[must_use]
    pub const fn with_max_idle_per_origin(mut self, max_idle_per_origin: usize) -> Self {
        self.max_idle_per_origin = max_idle_per_origin;
        self
    }

    /// Overrides the global maximum idle connections across all origins.
    #[must_use]
    pub const fn with_max_total_idle(mut self, max_total_idle: usize) -> Self {
        self.max_total_idle = max_total_idle;
        self
    }

    /// Overrides the idle connection time-to-live in milliseconds.
    #[must_use]
    pub const fn with_idle_ttl_ms(mut self, idle_ttl_ms: u64) -> Self {
        self.idle_ttl_ms = idle_ttl_ms;
        self
    }

    /// Validates this pool configuration.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_HTTP_CLIENT_INVALID_CONFIG`] if `max_idle_per_origin == 0`,
    /// `max_total_idle == 0`, `max_idle_per_origin > max_total_idle`, or `idle_ttl_ms == 0`.
    pub fn validate(&self) -> Result<()> {
        if self.max_idle_per_origin == 0 {
            return Err(ForgeError::new(
                ERR_HTTP_CLIENT_INVALID_CONFIG,
                "HttpPoolConfig max_idle_per_origin must be greater than zero",
            ));
        }
        if self.max_total_idle == 0 {
            return Err(ForgeError::new(
                ERR_HTTP_CLIENT_INVALID_CONFIG,
                "HttpPoolConfig max_total_idle must be greater than zero",
            ));
        }
        if self.max_idle_per_origin > self.max_total_idle {
            return Err(ForgeError::new(
                ERR_HTTP_CLIENT_INVALID_CONFIG,
                format!(
                    "HttpPoolConfig max_idle_per_origin ({}) cannot exceed max_total_idle ({})",
                    self.max_idle_per_origin, self.max_total_idle
                ),
            ));
        }
        if self.idle_ttl_ms == 0 {
            return Err(ForgeError::new(
                ERR_HTTP_CLIENT_INVALID_CONFIG,
                "HttpPoolConfig idle_ttl_ms must be greater than zero",
            ));
        }
        Ok(())
    }
}

impl Default for HttpPoolConfig {
    fn default() -> Self {
        Self::new()
    }
}

/// Snapshot of [`HttpConnectionPool`] operational metrics.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct PoolStats {
    /// Current number of live idle connections stored in the pool.
    pub active_idle: usize,
    /// Number of requests served by reusing an existing idle keep-alive connection.
    pub hits: u64,
    /// Number of requests that had to establish a new TCP/TLS connection.
    pub misses: u64,
    /// Number of idle connections evicted due to capacity bounds, TTL expiry, or peer close.
    pub evictions: u64,
    /// Number of idempotent `GET`/`HEAD` requests retried cleanly after a stale-socket EOF.
    pub stale_retries: u64,
}

/// Canonical `(scheme, host, port)` key identifying an HTTP origin in [`HttpConnectionPool`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OriginKey {
    /// Lowercased URI scheme (`"http"` or `"https"`).
    pub scheme: String,
    /// Lowercased host or IP literal.
    pub host: String,
    /// Target TCP port.
    pub port: u16,
}

impl OriginKey {
    /// Constructs a canonicalized [`OriginKey`].
    pub fn new(scheme: impl AsRef<str>, host: impl AsRef<str>, port: u16) -> Self {
        Self {
            scheme: scheme.as_ref().to_ascii_lowercase(),
            host: host.as_ref().to_ascii_lowercase(),
            port,
        }
    }
}

/// A live persistent HTTP/1.1 connection driver stored in [`HttpConnectionPool`].
pub(crate) struct PooledHttp1Connection {
    pub(crate) sender: SendRequest<Full<Bytes>>,
    conn_task: JoinHandle<()>,
    pub(crate) tls_session: Option<TlsSessionInfo>,
    pub(crate) last_used: Instant,
}

impl PooledHttp1Connection {
    pub(crate) fn new(
        sender: SendRequest<Full<Bytes>>,
        conn_task: JoinHandle<()>,
        tls_session: Option<TlsSessionInfo>,
    ) -> Self {
        Self {
            sender,
            conn_task,
            tls_session,
            last_used: Instant::now(),
        }
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.sender.is_closed() || self.conn_task.is_finished()
    }

    pub(crate) fn is_expired(&self, now: Instant, ttl: Duration) -> bool {
        now.saturating_duration_since(self.last_used) >= ttl
    }

    pub(crate) fn touch(&mut self) {
        self.last_used = Instant::now();
    }
}

impl Drop for PooledHttp1Connection {
    fn drop(&mut self) {
        self.conn_task.abort();
    }
}

#[derive(Default)]
struct PoolInner {
    idle: BTreeMap<OriginKey, VecDeque<PooledHttp1Connection>>,
    total_idle: usize,
    hits: u64,
    misses: u64,
    evictions: u64,
    stale_retries: u64,
}

impl PoolInner {
    fn purge_stale(&mut self, now: Instant, ttl: Duration) -> usize {
        let mut evicted = 0_usize;
        let mut empty_keys = Vec::new();

        for (key, queue) in &mut self.idle {
            let before = queue.len();
            queue.retain(|conn| !conn.is_closed() && !conn.is_expired(now, ttl));
            let removed = before - queue.len();
            if removed > 0 {
                self.total_idle = self.total_idle.saturating_sub(removed);
                self.evictions = self.evictions.saturating_add(removed as u64);
                evicted = evicted.saturating_add(removed);
            }
            if queue.is_empty() {
                empty_keys.push(key.clone());
            }
        }

        for key in empty_keys {
            self.idle.remove(&key);
        }
        evicted
    }

    fn evict_oldest_global(&mut self) -> bool {
        let oldest_key = self
            .idle
            .iter()
            .filter_map(|(k, q)| q.front().map(|c| (c.last_used, k.clone())))
            .min_by_key(|(ts, _)| *ts)
            .map(|(_, k)| k);

        let Some(key) = oldest_key else {
            return false;
        };

        let remove_entry = if let Some(queue) = self.idle.get_mut(&key) {
            if queue.pop_front().is_some() {
                self.total_idle = self.total_idle.saturating_sub(1);
                self.evictions = self.evictions.saturating_add(1);
            }
            queue.is_empty()
        } else {
            false
        };

        if remove_entry {
            self.idle.remove(&key);
        }
        true
    }
}

/// Thread-safe, bounded HTTP/1.1 Keep-Alive connection pool keyed by [`OriginKey`].
#[derive(Clone)]
pub struct HttpConnectionPool {
    config: HttpPoolConfig,
    inner: Arc<Mutex<PoolInner>>,
}

impl core::fmt::Debug for HttpConnectionPool {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HttpConnectionPool")
            .field("config", &self.config)
            .field("stats", &self.stats())
            .finish_non_exhaustive()
    }
}

impl HttpConnectionPool {
    /// Creates a validated [`HttpConnectionPool`] from `config`.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_HTTP_CLIENT_INVALID_CONFIG`] if `config` fails validation.
    pub fn new(config: HttpPoolConfig) -> Result<Self> {
        config.validate()?;
        Ok(Self {
            config,
            inner: Arc::new(Mutex::new(PoolInner::default())),
        })
    }

    /// Creates an [`HttpConnectionPool`] using [`HttpPoolConfig::default`].
    pub fn with_defaults() -> Self {
        Self {
            config: HttpPoolConfig::default(),
            inner: Arc::new(Mutex::new(PoolInner::default())),
        }
    }

    /// Returns the immutable [`HttpPoolConfig`] governing this pool.
    pub const fn config(&self) -> HttpPoolConfig {
        self.config
    }

    /// Returns a point-in-time [`PoolStats`] snapshot.
    pub fn stats(&self) -> PoolStats {
        let Ok(guard) = self.inner.lock() else {
            return PoolStats::default();
        };
        PoolStats {
            active_idle: guard.total_idle,
            hits: guard.hits,
            misses: guard.misses,
            evictions: guard.evictions,
            stale_retries: guard.stale_retries,
        }
    }

    /// Purges all expired or peer-closed idle connections immediately, returning
    /// the number of connections evicted.
    pub fn evict_expired(&self) -> usize {
        let Ok(mut guard) = self.inner.lock() else {
            return 0;
        };
        guard.purge_stale(
            Instant::now(),
            Duration::from_millis(self.config.idle_ttl_ms),
        )
    }

    /// Closes and drops all idle connections currently retained in the pool.
    pub fn clear(&self) {
        let Ok(mut guard) = self.inner.lock() else {
            return;
        };
        let count = guard.total_idle;
        guard.idle.clear();
        guard.total_idle = 0;
        guard.evictions = guard.evictions.saturating_add(count as u64);
    }

    pub(crate) fn checkout(&self, key: &OriginKey) -> Option<PooledHttp1Connection> {
        let Ok(mut guard) = self.inner.lock() else {
            return None;
        };
        let inner = &mut *guard;
        let now = Instant::now();
        let ttl = Duration::from_millis(self.config.idle_ttl_ms);
        inner.purge_stale(now, ttl);

        // Pop most recently used (LIFO) for best keep-alive freshness.
        let popped = if let Some(queue) = inner.idle.get_mut(key) {
            let mut found = None;
            while let Some(conn) = queue.pop_back() {
                inner.total_idle = inner.total_idle.saturating_sub(1);
                if conn.is_closed() || conn.is_expired(now, ttl) {
                    inner.evictions = inner.evictions.saturating_add(1);
                    continue;
                }
                found = Some(conn);
                break;
            }
            if queue.is_empty() {
                inner.idle.remove(key);
            }
            found
        } else {
            None
        };

        if popped.is_some() {
            inner.hits = inner.hits.saturating_add(1);
        } else {
            inner.misses = inner.misses.saturating_add(1);
        }
        popped
    }

    pub(crate) fn checkin(&self, key: OriginKey, mut conn: PooledHttp1Connection) {
        if conn.is_closed() {
            return;
        }
        let Ok(mut guard) = self.inner.lock() else {
            return;
        };
        let inner = &mut *guard;
        let now = Instant::now();
        let ttl = Duration::from_millis(self.config.idle_ttl_ms);
        inner.purge_stale(now, ttl);

        conn.touch();

        // Enforce per-origin idle cap (evict oldest idle socket for this origin).
        if let Some(queue) = inner.idle.get_mut(&key) {
            while queue.len() >= self.config.max_idle_per_origin {
                if queue.pop_front().is_some() {
                    inner.total_idle = inner.total_idle.saturating_sub(1);
                    inner.evictions = inner.evictions.saturating_add(1);
                }
            }
        }

        // Enforce global idle cap (evict oldest idle socket across all origins).
        while inner.total_idle >= self.config.max_total_idle {
            if !inner.evict_oldest_global() {
                break;
            }
        }

        inner.idle.entry(key).or_default().push_back(conn);
        inner.total_idle = inner.total_idle.saturating_add(1);
    }

    pub(crate) fn record_stale_retry(&self) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.stale_retries = guard.stale_retries.saturating_add(1);
        }
    }
}

impl Default for HttpConnectionPool {
    fn default() -> Self {
        Self::with_defaults()
    }
}

/// Determines whether an HTTP response is eligible for persistent HTTP/1.1
/// keep-alive reuse after its body has been completely drained.
///
/// Follows RFC 9112 §9.3:
/// - Rejects reuse if either the request or response includes `Connection: close`.
/// - For HTTP/1.0, requires an explicit `Connection: keep-alive` response token.
/// - For HTTP/1.1 (default), permits reuse unless `Connection: close` is present.
/// - Requires deterministic body framing (`Content-Length`, `Transfer-Encoding: chunked`,
///   `HEAD`, `1xx`, `204 No Content`, or `304 Not Modified`).
pub fn is_keep_alive_eligible(
    version: Version,
    req_headers: &HeaderMap,
    resp_headers: &HeaderMap,
    method: &Method,
    status: StatusCode,
) -> bool {
    if header_has_token(req_headers, &header::CONNECTION, "close")
        || header_has_token(resp_headers, &header::CONNECTION, "close")
    {
        return false;
    }

    if version == Version::HTTP_10
        && !header_has_token(resp_headers, &header::CONNECTION, "keep-alive")
    {
        return false;
    }

    let has_no_body = *method == Method::HEAD
        || status.is_informational()
        || status == StatusCode::NO_CONTENT
        || status == StatusCode::NOT_MODIFIED;

    let has_content_length = resp_headers.contains_key(header::CONTENT_LENGTH);
    let has_chunked = header_has_token(resp_headers, &header::TRANSFER_ENCODING, "chunked");

    has_no_body || has_content_length || has_chunked
}

fn header_has_token(headers: &HeaderMap, name: &header::HeaderName, token: &str) -> bool {
    headers.get_all(name).iter().any(|val| {
        val.to_str().is_ok_and(|s| {
            s.split(',')
                .any(|part| part.trim().eq_ignore_ascii_case(token))
        })
    })
}

#[cfg(test)]
mod tests {
    use http::HeaderValue;

    use super::*;

    #[test]
    fn pool_config_validation_rejects_zero_and_inconsistent_bounds() {
        assert!(HttpPoolConfig::default().validate().is_ok());

        for bad in [
            HttpPoolConfig::new().with_max_idle_per_origin(0),
            HttpPoolConfig::new().with_max_total_idle(0),
            HttpPoolConfig::new()
                .with_max_idle_per_origin(10)
                .with_max_total_idle(4),
            HttpPoolConfig::new().with_idle_ttl_ms(0),
        ] {
            assert!(matches!(
                HttpConnectionPool::new(bad),
                Err(ref e) if e.code() == ERR_HTTP_CLIENT_INVALID_CONFIG
            ));
        }
    }

    #[test]
    fn keep_alive_eligibility_follows_rfc9112_connection_and_framing_rules() {
        let empty = HeaderMap::new();
        let mut with_cl = HeaderMap::new();
        with_cl.insert(header::CONTENT_LENGTH, HeaderValue::from_static("12"));

        let mut with_chunked = HeaderMap::new();
        with_chunked.insert(
            header::TRANSFER_ENCODING,
            HeaderValue::from_static("chunked"),
        );

        let mut with_close = with_cl.clone();
        with_close.insert(header::CONNECTION, HeaderValue::from_static("close"));

        let mut http10_ka = with_cl.clone();
        http10_ka.insert(header::CONNECTION, HeaderValue::from_static("Keep-Alive"));

        // HTTP/1.1 + Content-Length / chunked / 204 / HEAD -> eligible
        assert!(is_keep_alive_eligible(
            Version::HTTP_11,
            &empty,
            &with_cl,
            &Method::GET,
            StatusCode::OK
        ));
        assert!(is_keep_alive_eligible(
            Version::HTTP_11,
            &empty,
            &with_chunked,
            &Method::GET,
            StatusCode::OK
        ));
        assert!(is_keep_alive_eligible(
            Version::HTTP_11,
            &empty,
            &empty,
            &Method::HEAD,
            StatusCode::OK
        ));
        assert!(is_keep_alive_eligible(
            Version::HTTP_11,
            &empty,
            &empty,
            &Method::GET,
            StatusCode::NO_CONTENT
        ));

        // Close-delimited HTTP/1.1 response (no Content-Length / no chunked) -> NOT eligible
        assert!(!is_keep_alive_eligible(
            Version::HTTP_11,
            &empty,
            &empty,
            &Method::GET,
            StatusCode::OK
        ));

        // Connection: close in response or request -> NOT eligible
        assert!(!is_keep_alive_eligible(
            Version::HTTP_11,
            &empty,
            &with_close,
            &Method::GET,
            StatusCode::OK
        ));
        assert!(!is_keep_alive_eligible(
            Version::HTTP_11,
            &with_close,
            &with_cl,
            &Method::GET,
            StatusCode::OK
        ));

        // HTTP/1.0 requires explicit keep-alive
        assert!(!is_keep_alive_eligible(
            Version::HTTP_10,
            &empty,
            &with_cl,
            &Method::GET,
            StatusCode::OK
        ));
        assert!(is_keep_alive_eligible(
            Version::HTTP_10,
            &empty,
            &http10_ka,
            &Method::GET,
            StatusCode::OK
        ));
    }
}
