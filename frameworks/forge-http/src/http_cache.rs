//! Pure-safe, deterministic RFC 9111 HTTP client response cache
//! ([`HttpResponseCache`]) and optional caching wrapper ([`CachingHttpClient`])
//! around [`ForgeHttpClient`].
//!
//! # Provided Capabilities
//!
//! - **RFC 9111 `Cache-Control` & `Vary` Parsing:** Parses `max-age=<n>`,
//!   `no-store`, `no-cache`, `must-revalidate`, `private`, and `public`
//!   directives along with multi-header `Vary` lists (strictly refusing
//!   `Vary: *` caching).
//! - **Bounded LRU Storage:** Stores cacheable `GET`/`HEAD` responses keyed by
//!   `(method, normalized_url, varied_request_headers)`, enforcing hard
//!   `max_entries` and `max_body_bytes` caps with deterministic LRU eviction.
//! - **Conditional Revalidation (`If-None-Match` -> `304 Not Modified`):**
//!   Stale or `no-cache` entries carrying an `ETag` trigger conditional
//!   `If-None-Match` validation; on `304 Not Modified`, headers and freshness
//!   lifetime are refreshed and the cached body is returned without
//!   re-downloading.
//! - **Deterministic Virtual Clock:** Accepts [`HttpCacheClock`]
//!   ([`SystemHttpCacheClock`] in production, [`ManualHttpCacheClock`] in
//!   zero-flakiness unit/integration tests).

use core::fmt;
use core::time::Duration;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use bytes::Bytes;
use forge_foundation::{ForgeError, Result};
use http::header::{self, HeaderName, HeaderValue};
use http::{HeaderMap, Method, StatusCode};
use serde::{Deserialize, Serialize};

use crate::client::{ForgeHttpClient, HttpClientResponse, parse_validated_header};
use crate::{ERR_HTTP_BODY_PARSE, ERR_HTTP_CLIENT_INVALID_CONFIG, ERR_HTTP_INVALID_HEADER};

/// Default maximum number of cached HTTP responses retained before LRU eviction.
pub const DEFAULT_CACHE_MAX_ENTRIES: usize = 256;

/// Default maximum response body size cached per entry (1 MiB).
pub const DEFAULT_CACHE_MAX_BODY_BYTES: usize = 1024 * 1024;

const CONTENT_TYPE_JSON: &str = "application/json";

/// Monotonic clock source used by [`HttpResponseCache`] to evaluate RFC 9111
/// freshness lifetimes deterministically.
pub trait HttpCacheClock: Send + Sync + 'static {
    /// Returns the elapsed monotonic time since the clock's epoch.
    fn now(&self) -> Duration;
}

/// Production [`HttpCacheClock`] backed by [`std::time::Instant`].
#[derive(Debug, Clone)]
pub struct SystemHttpCacheClock {
    epoch: Instant,
}

impl Default for SystemHttpCacheClock {
    fn default() -> Self {
        Self::new()
    }
}

impl SystemHttpCacheClock {
    /// Creates a new [`SystemHttpCacheClock`] anchored at [`Instant::now`].
    pub fn new() -> Self {
        Self {
            epoch: Instant::now(),
        }
    }
}

impl HttpCacheClock for SystemHttpCacheClock {
    fn now(&self) -> Duration {
        self.epoch.elapsed()
    }
}

/// Deterministic virtual [`HttpCacheClock`] for zero-flakiness freshness and
/// revalidation tests.
#[derive(Debug, Default)]
pub struct ManualHttpCacheClock {
    elapsed_nanos: AtomicU64,
}

impl ManualHttpCacheClock {
    /// Creates a [`ManualHttpCacheClock`] starting at `Duration::ZERO`.
    pub const fn new() -> Self {
        Self {
            elapsed_nanos: AtomicU64::new(0),
        }
    }

    /// Creates a [`ManualHttpCacheClock`] initialized at `initial`.
    pub fn at(initial: Duration) -> Self {
        let nanos = u64::try_from(initial.as_nanos()).unwrap_or(u64::MAX);
        Self {
            elapsed_nanos: AtomicU64::new(nanos),
        }
    }

    /// Advances the virtual clock monotonically by `delta`.
    pub fn advance(&self, delta: Duration) {
        let delta_nanos = u64::try_from(delta.as_nanos()).unwrap_or(u64::MAX);
        let _ = self
            .elapsed_nanos
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |curr| {
                Some(curr.saturating_add(delta_nanos))
            });
    }

    /// Sets the virtual clock explicitly to `timestamp`.
    pub fn set(&self, timestamp: Duration) {
        let nanos = u64::try_from(timestamp.as_nanos()).unwrap_or(u64::MAX);
        self.elapsed_nanos.store(nanos, Ordering::SeqCst);
    }
}

impl HttpCacheClock for ManualHttpCacheClock {
    fn now(&self) -> Duration {
        Duration::from_nanos(self.elapsed_nanos.load(Ordering::SeqCst))
    }
}

/// Parsed RFC 9111 `Cache-Control` directives.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[allow(clippy::struct_excessive_bools)]
pub struct CacheControlDirectives {
    /// Parsed `max-age=<seconds>` directive, if valid.
    pub max_age: Option<u64>,
    /// `no-store`: response MUST NOT be stored in any cache.
    pub no_store: bool,
    /// `no-cache`: response MUST be revalidated with origin before reuse.
    pub no_cache: bool,
    /// `must-revalidate`: stale entry MUST NOT be served without revalidation.
    pub must_revalidate: bool,
    /// `private`: response is intended for a single-user private cache.
    pub private: bool,
    /// `public`: response may be stored by shared or private caches.
    pub public: bool,
}

/// Parses RFC 9111 `Cache-Control` directives from all `Cache-Control` headers
/// in `headers`.
pub fn parse_cache_control(headers: &HeaderMap) -> CacheControlDirectives {
    let mut out = CacheControlDirectives::default();
    for val in headers.get_all(header::CACHE_CONTROL) {
        if let Ok(raw) = val.to_str() {
            merge_cache_control_str(raw, &mut out);
        }
    }
    out
}

/// Parses RFC 9111 `Cache-Control` directives from a single header string.
pub fn parse_cache_control_str(raw: &str) -> CacheControlDirectives {
    let mut out = CacheControlDirectives::default();
    merge_cache_control_str(raw, &mut out);
    out
}

fn merge_cache_control_str(raw: &str, out: &mut CacheControlDirectives) {
    for token in split_comma_respecting_quotes(raw) {
        let trimmed = token.trim();
        if trimmed.is_empty() {
            continue;
        }
        let (name_raw, value_opt) = match trimmed.split_once('=') {
            Some((n, v)) => (n.trim(), Some(unquote_http_value(v.trim()))),
            None => (trimmed, None),
        };
        if name_raw.eq_ignore_ascii_case("no-store") {
            out.no_store = true;
        } else if name_raw.eq_ignore_ascii_case("no-cache") {
            out.no_cache = true;
        } else if name_raw.eq_ignore_ascii_case("must-revalidate") {
            out.must_revalidate = true;
        } else if name_raw.eq_ignore_ascii_case("private") {
            out.private = true;
        } else if name_raw.eq_ignore_ascii_case("public") {
            out.public = true;
        } else if name_raw.eq_ignore_ascii_case("max-age")
            && let Some(val) = value_opt
            && !val.is_empty()
            && val.bytes().all(|b| b.is_ascii_digit())
            && let Ok(secs) = val.parse::<u64>()
        {
            out.max_age = Some(secs);
        }
    }
}

fn split_comma_respecting_quotes(input: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let bytes = input.as_bytes();
    let mut start = 0_usize;
    let mut in_quotes = false;
    let mut escaped = false;

    for (idx, &b) in bytes.iter().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        if b == b'\\' && in_quotes {
            escaped = true;
        } else if b == b'"' {
            in_quotes = !in_quotes;
        } else if b == b',' && !in_quotes {
            parts.push(&input[start..idx]);
            start = idx + 1;
        }
    }
    if start <= input.len() {
        parts.push(&input[start..]);
    }
    parts
}

fn unquote_http_value(raw: &str) -> &str {
    raw.strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or(raw)
}

/// Parsed RFC 9110 / RFC 9111 `Vary` header specification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VarySpec {
    /// No `Vary` header was present.
    None,
    /// `Vary: *` — response is uncacheable per RFC 9111 Section 4.1.
    Wildcard,
    /// Sorted, deduplicated lowercase request header names that form the cache variant key.
    Headers(Vec<String>),
}

/// Parses all `Vary` headers on a response into a canonical [`VarySpec`].
pub fn parse_vary_headers(headers: &HeaderMap) -> VarySpec {
    let mut names = BTreeSet::new();
    for val in headers.get_all(header::VARY) {
        if let Ok(raw) = val.to_str() {
            for part in raw.split(',') {
                let token = part.trim();
                if token.is_empty() {
                    continue;
                }
                if token == "*" {
                    return VarySpec::Wildcard;
                }
                names.insert(token.to_ascii_lowercase());
            }
        }
    }
    if names.is_empty() {
        VarySpec::None
    } else {
        VarySpec::Headers(names.into_iter().collect())
    }
}

/// Configuration for [`HttpResponseCache`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpCacheConfig {
    /// Maximum number of stored cache entries before LRU eviction (default: `256`).
    pub max_entries: usize,
    /// Maximum body size in bytes per cached entry (default: `1 MiB`).
    pub max_body_bytes: usize,
    /// When `true`, behaves as a shared cache refusing `Cache-Control: private`
    /// responses (default: `false`, private client cache).
    pub shared_cache: bool,
}

impl HttpCacheConfig {
    /// Creates an [`HttpCacheConfig`] with safe defaults (`256` entries, `1 MiB` max body).
    pub const fn new() -> Self {
        Self {
            max_entries: DEFAULT_CACHE_MAX_ENTRIES,
            max_body_bytes: DEFAULT_CACHE_MAX_BODY_BYTES,
            shared_cache: false,
        }
    }

    /// Sets the maximum number of cached entries.
    #[must_use]
    pub const fn with_max_entries(mut self, max_entries: usize) -> Self {
        self.max_entries = max_entries;
        self
    }

    /// Sets the maximum cacheable response body size in bytes.
    #[must_use]
    pub const fn with_max_body_bytes(mut self, max_body_bytes: usize) -> Self {
        self.max_body_bytes = max_body_bytes;
        self
    }

    /// Configures whether the cache enforces shared-cache `private` refusal.
    #[must_use]
    pub const fn with_shared_cache(mut self, shared_cache: bool) -> Self {
        self.shared_cache = shared_cache;
        self
    }

    /// Validates that `max_entries` and `max_body_bytes` are both positive.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_HTTP_CLIENT_INVALID_CONFIG`] if either bound is zero.
    pub fn validate(&self) -> Result<()> {
        if self.max_entries == 0 {
            return Err(ForgeError::new(
                ERR_HTTP_CLIENT_INVALID_CONFIG,
                "HttpCacheConfig max_entries must be greater than zero",
            ));
        }
        if self.max_body_bytes == 0 {
            return Err(ForgeError::new(
                ERR_HTTP_CLIENT_INVALID_CONFIG,
                "HttpCacheConfig max_body_bytes must be greater than zero",
            ));
        }
        Ok(())
    }
}

impl Default for HttpCacheConfig {
    fn default() -> Self {
        Self::new()
    }
}

/// Canonical cache entry key: `(method, normalized_url, varied_request_headers)`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HttpCacheKey {
    /// Uppercase HTTP method (`"GET"` or `"HEAD"`).
    pub method: String,
    /// Normalized absolute URL (`scheme://host[:port]/path[?query]`).
    pub normalized_url: String,
    /// Canonical sorted `(lowercase_header_name, normalized_value)` pairs from `Vary`.
    pub varied_request_headers: Vec<(String, String)>,
}

/// Snapshot of a stored cache entry returned on a hit or revalidation match.
#[derive(Debug, Clone)]
pub struct CachedHttpResponse {
    /// Original cached HTTP status code (for example `200 OK`).
    pub status: StatusCode,
    /// Stored response headers.
    pub headers: HeaderMap,
    /// Stored response body bytes.
    pub body: Bytes,
    /// Monotonic timestamp when the entry was stored or last revalidated.
    pub stored_at: Duration,
    /// Freshness lifetime derived from `Cache-Control: max-age=<n>`.
    pub freshness_lifetime: Duration,
    /// Whether `Cache-Control: no-cache` forces conditional revalidation before reuse.
    pub must_revalidate_always: bool,
    /// Stored `ETag` validator, if present.
    pub etag: Option<String>,
    /// Lowercase request header names listed in the response's `Vary` header.
    pub vary_headers: Vec<String>,
}

/// Outcome of querying [`HttpResponseCache::lookup`].
#[derive(Debug, Clone)]
pub enum CacheLookup {
    /// Entry is fresh and can be served immediately without contacting the origin.
    Fresh(CachedHttpResponse),
    /// Entry is stale or marked `no-cache`, but carries an `ETag` validator for
    /// conditional `If-None-Match` revalidation.
    NeedsRevalidation {
        /// Key identifying the stored variant to refresh on `304 Not Modified`.
        key: HttpCacheKey,
        /// Entity-tag value to transmit in `If-None-Match`.
        etag: String,
        /// Cached response whose body will be reused if the origin returns `304`.
        cached: CachedHttpResponse,
    },
    /// No reusable entry matched (or request `Cache-Control` disallowed cache reuse).
    Miss,
}

/// Operational telemetry counters for [`HttpResponseCache`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct HttpCacheStats {
    /// Fresh cache hits served without network I/O.
    pub hits: u64,
    /// Cache misses (including stale entries without an `ETag` validator).
    pub misses: u64,
    /// Conditional revalidations satisfied by `304 Not Modified`.
    pub revalidated_304: u64,
    /// Responses stored into the cache.
    pub stores: u64,
    /// Entries evicted via LRU capacity bounds.
    pub evictions: u64,
    /// Responses not stored because of `Cache-Control: no-store`.
    pub bypassed_no_store: u64,
    /// Responses not stored because of `Vary: *`.
    pub bypassed_vary_star: u64,
    /// Responses not stored because body size exceeded `max_body_bytes`.
    pub bypassed_too_large: u64,
    /// Current number of cached entries.
    pub entries: usize,
}

#[derive(Debug)]
struct StoredEntry {
    response: CachedHttpResponse,
    last_used_seq: u64,
}

#[derive(Debug)]
struct CacheState {
    config: HttpCacheConfig,
    next_seq: u64,
    entries: HashMap<HttpCacheKey, StoredEntry>,
    primary_index: HashMap<(String, String), BTreeSet<HttpCacheKey>>,
    lru_order: BTreeMap<u64, HttpCacheKey>,
    stats: HttpCacheStats,
}

impl CacheState {
    fn new(config: HttpCacheConfig) -> Self {
        Self {
            config,
            next_seq: 1,
            entries: HashMap::with_capacity(config.max_entries.min(1024)),
            primary_index: HashMap::new(),
            lru_order: BTreeMap::new(),
            stats: HttpCacheStats::default(),
        }
    }

    fn bump_seq(&mut self) -> u64 {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        seq
    }

    fn touch(&mut self, key: &HttpCacheKey) {
        if let Some(entry) = self.entries.get_mut(key) {
            let old_seq = entry.last_used_seq;
            let new_seq = self.next_seq;
            self.next_seq = self.next_seq.saturating_add(1);
            entry.last_used_seq = new_seq;
            let _ = self.lru_order.remove(&old_seq);
            self.lru_order.insert(new_seq, key.clone());
        }
    }

    fn remove_key(&mut self, key: &HttpCacheKey) -> bool {
        let Some(removed) = self.entries.remove(key) else {
            return false;
        };
        let _ = self.lru_order.remove(&removed.last_used_seq);
        let primary = (key.method.clone(), key.normalized_url.clone());
        if let Some(keys) = self.primary_index.get_mut(&primary) {
            keys.remove(key);
            if keys.is_empty() {
                self.primary_index.remove(&primary);
            }
        }
        true
    }

    fn evict_lru_if_needed(&mut self) {
        while self.entries.len() >= self.config.max_entries {
            if let Some((_, oldest_key)) = self.lru_order.pop_first() {
                if self.entries.remove(&oldest_key).is_some() {
                    let primary = (oldest_key.method.clone(), oldest_key.normalized_url.clone());
                    if let Some(keys) = self.primary_index.get_mut(&primary) {
                        keys.remove(&oldest_key);
                        if keys.is_empty() {
                            self.primary_index.remove(&primary);
                        }
                    }
                    self.stats.evictions = self.stats.evictions.saturating_add(1);
                }
            } else {
                break;
            }
        }
    }

    fn insert_entry(&mut self, key: HttpCacheKey, response: CachedHttpResponse) {
        if self.entries.contains_key(&key) {
            let _ = self.remove_key(&key);
        }
        self.evict_lru_if_needed();
        let seq = self.bump_seq();
        let primary = (key.method.clone(), key.normalized_url.clone());
        self.primary_index
            .entry(primary)
            .or_default()
            .insert(key.clone());
        self.lru_order.insert(seq, key.clone());
        self.entries.insert(
            key,
            StoredEntry {
                response,
                last_used_seq: seq,
            },
        );
        self.stats.stores = self.stats.stores.saturating_add(1);
    }
}

/// Pure-safe, deterministic RFC 9111 client HTTP response cache with bounded
/// LRU eviction, `Cache-Control` & `Vary` enforcement, and conditional
/// `If-None-Match` / `304 Not Modified` revalidation.
#[derive(Clone)]
pub struct HttpResponseCache {
    clock: Arc<dyn HttpCacheClock>,
    inner: Arc<Mutex<CacheState>>,
}

impl fmt::Debug for HttpResponseCache {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpResponseCache")
            .field("stats", &self.stats())
            .finish()
    }
}

impl HttpResponseCache {
    /// Creates an [`HttpResponseCache`] backed by [`SystemHttpCacheClock`].
    ///
    /// # Errors
    ///
    /// Returns [`ERR_HTTP_CLIENT_INVALID_CONFIG`] if `config` has zero bounds.
    pub fn new(config: HttpCacheConfig) -> Result<Self> {
        Self::with_clock(config, SystemHttpCacheClock::new())
    }

    /// Creates an [`HttpResponseCache`] with an injectable [`HttpCacheClock`]
    /// (for example [`ManualHttpCacheClock`] in deterministic tests).
    ///
    /// # Errors
    ///
    /// Returns [`ERR_HTTP_CLIENT_INVALID_CONFIG`] if `config` has zero bounds.
    pub fn with_clock<C: HttpCacheClock>(config: HttpCacheConfig, clock: C) -> Result<Self> {
        config.validate()?;
        Ok(Self {
            clock: Arc::new(clock),
            inner: Arc::new(Mutex::new(CacheState::new(config))),
        })
    }

    /// Creates an [`HttpResponseCache`] backed by a shared `Arc<dyn HttpCacheClock>`.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_HTTP_CLIENT_INVALID_CONFIG`] if `config` has zero bounds.
    pub fn with_shared_clock(
        config: HttpCacheConfig,
        clock: Arc<dyn HttpCacheClock>,
    ) -> Result<Self> {
        config.validate()?;
        Ok(Self {
            clock,
            inner: Arc::new(Mutex::new(CacheState::new(config))),
        })
    }

    /// Creates an [`HttpResponseCache`] using [`HttpCacheConfig::default`].
    pub fn with_defaults() -> Self {
        Self {
            clock: Arc::new(SystemHttpCacheClock::new()),
            inner: Arc::new(Mutex::new(CacheState::new(HttpCacheConfig::default()))),
        }
    }

    /// Returns a snapshot of cache hit, miss, revalidation, eviction, and bypass stats.
    pub fn stats(&self) -> HttpCacheStats {
        self.inner.lock().map_or_else(
            |_| HttpCacheStats::default(),
            |guard| {
                let mut stats = guard.stats;
                stats.entries = guard.entries.len();
                stats
            },
        )
    }

    /// Returns the number of currently stored cache entries.
    pub fn len(&self) -> usize {
        self.inner.lock().map_or(0, |guard| guard.entries.len())
    }

    /// Returns `true` if the cache holds no entries.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Clears all stored cache entries without resetting cumulative telemetry counters.
    pub fn clear(&self) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.entries.clear();
            guard.primary_index.clear();
            guard.lru_order.clear();
        }
    }

    /// Invalidates all cached `GET` and `HEAD` variants stored for `normalized_url`,
    /// returning the number of entries removed.
    pub fn invalidate_url(&self, normalized_url: &str) -> usize {
        let Ok(mut guard) = self.inner.lock() else {
            return 0;
        };
        let mut keys_to_remove = Vec::new();
        for method in ["GET", "HEAD"] {
            if let Some(keys) = guard
                .primary_index
                .get(&(method.to_owned(), normalized_url.to_owned()))
            {
                keys_to_remove.extend(keys.iter().cloned());
            }
        }
        let mut removed = 0_usize;
        for key in keys_to_remove {
            if guard.remove_key(&key) {
                removed += 1;
            }
        }
        removed
    }

    /// Removes a specific [`HttpCacheKey`] from the cache.
    pub fn remove_key(&self, key: &HttpCacheKey) -> bool {
        self.inner
            .lock()
            .is_ok_and(|mut guard| guard.remove_key(key))
    }

    /// Looks up a cached response for `(method, normalized_url, request_headers)`
    /// against the cache clock and RFC 9111 freshness/revalidation rules.
    pub fn lookup(
        &self,
        method: &Method,
        normalized_url: &str,
        request_headers: &HeaderMap,
    ) -> CacheLookup {
        if !is_cacheable_method(method) {
            return CacheLookup::Miss;
        }

        let req_cc = parse_cache_control(request_headers);
        let now = self.clock.now();

        let Ok(mut guard) = self.inner.lock() else {
            return CacheLookup::Miss;
        };

        if req_cc.no_store {
            guard.stats.misses = guard.stats.misses.saturating_add(1);
            return CacheLookup::Miss;
        }

        let primary = (method.as_str().to_owned(), normalized_url.to_owned());
        let Some(candidate_keys) = guard.primary_index.get(&primary) else {
            guard.stats.misses = guard.stats.misses.saturating_add(1);
            return CacheLookup::Miss;
        };

        let mut matched_key: Option<HttpCacheKey> = None;
        for key in candidate_keys {
            if let Some(entry) = guard.entries.get(key) {
                let req_varied =
                    extract_varied_request_headers(request_headers, &entry.response.vary_headers);
                if req_varied == key.varied_request_headers {
                    matched_key = Some(key.clone());
                    break;
                }
            }
        }

        let Some(key) = matched_key else {
            guard.stats.misses = guard.stats.misses.saturating_add(1);
            return CacheLookup::Miss;
        };

        let Some(entry) = guard.entries.get(&key) else {
            guard.stats.misses = guard.stats.misses.saturating_add(1);
            return CacheLookup::Miss;
        };
        let cached = entry.response.clone();

        let age = now.saturating_sub(cached.stored_at);
        let req_forces_reval = req_cc.no_cache || req_cc.max_age == Some(0);
        let req_max_age_exceeded = req_cc
            .max_age
            .is_some_and(|secs| age >= Duration::from_secs(secs));
        let is_fresh = !cached.must_revalidate_always
            && !req_forces_reval
            && !req_max_age_exceeded
            && age < cached.freshness_lifetime;

        if is_fresh {
            guard.touch(&key);
            guard.stats.hits = guard.stats.hits.saturating_add(1);
            return CacheLookup::Fresh(cached);
        }

        if let Some(etag) = cached.etag.clone() {
            return CacheLookup::NeedsRevalidation { key, etag, cached };
        }

        guard.stats.misses = guard.stats.misses.saturating_add(1);
        CacheLookup::Miss
    }

    /// Evaluates RFC 9111 cacheability and, if eligible, stores the response
    /// under `(method, normalized_url, varied_request_headers)`.
    ///
    /// Returns `true` if the response was stored, or `false` if bypassed due to
    /// method, status, `no-store`, `Vary: *`, shared-cache `private`, missing
    /// freshness/validator metadata, or `max_body_bytes`.
    pub fn store(
        &self,
        method: &Method,
        normalized_url: &str,
        request_headers: &HeaderMap,
        status: StatusCode,
        response_headers: &HeaderMap,
        body: Bytes,
    ) -> bool {
        if !is_cacheable_method(method) || !is_cacheable_status(status) {
            return false;
        }

        let req_cc = parse_cache_control(request_headers);
        let resp_cc = parse_cache_control(response_headers);
        let vary_spec = parse_vary_headers(response_headers);

        let Ok(mut guard) = self.inner.lock() else {
            return false;
        };

        if req_cc.no_store || resp_cc.no_store {
            guard.stats.bypassed_no_store = guard.stats.bypassed_no_store.saturating_add(1);
            return false;
        }

        if guard.config.shared_cache && resp_cc.private {
            return false;
        }

        let vary_headers = match vary_spec {
            VarySpec::Wildcard => {
                guard.stats.bypassed_vary_star = guard.stats.bypassed_vary_star.saturating_add(1);
                return false;
            }
            VarySpec::None => Vec::new(),
            VarySpec::Headers(h) => h,
        };

        if body.len() > guard.config.max_body_bytes {
            guard.stats.bypassed_too_large = guard.stats.bypassed_too_large.saturating_add(1);
            return false;
        }

        let etag = extract_etag(response_headers);
        let freshness_lifetime = resp_cc.max_age.map_or(Duration::ZERO, Duration::from_secs);

        // Require either an explicit freshness directive (`max-age`) or a validator (`ETag`).
        if resp_cc.max_age.is_none() && etag.is_none() {
            return false;
        }
        // `no-cache` without a validator cannot be conditionally revalidated.
        if resp_cc.no_cache && etag.is_none() {
            return false;
        }

        let varied_request_headers = extract_varied_request_headers(request_headers, &vary_headers);
        let key = HttpCacheKey {
            method: method.as_str().to_owned(),
            normalized_url: normalized_url.to_owned(),
            varied_request_headers,
        };
        let entry = CachedHttpResponse {
            status,
            headers: response_headers.clone(),
            body,
            stored_at: self.clock.now(),
            freshness_lifetime,
            must_revalidate_always: resp_cc.no_cache,
            etag,
            vary_headers,
        };

        guard.insert_entry(key, entry);
        true
    }

    /// Refreshes a stored cache entry upon receiving an origin `304 Not Modified`
    /// response, merging updated headers, resetting `stored_at`, recomputing
    /// freshness lifetime, and returning the refreshed [`CachedHttpResponse`].
    ///
    /// If the `304` response carries `Cache-Control: no-store` or `Vary: *`,
    /// the entry is evicted from the cache and `None` is returned.
    pub fn revalidate_not_modified(
        &self,
        key: &HttpCacheKey,
        not_modified_headers: &HeaderMap,
    ) -> Option<CachedHttpResponse> {
        let now = self.clock.now();
        let Ok(mut guard) = self.inner.lock() else {
            return None;
        };

        let existing = guard.entries.get(key)?.response.clone();
        let mut merged_headers = existing.headers;
        merge_304_headers(&mut merged_headers, not_modified_headers);

        let new_cc = parse_cache_control(&merged_headers);
        if new_cc.no_store {
            guard.stats.bypassed_no_store = guard.stats.bypassed_no_store.saturating_add(1);
            let _ = guard.remove_key(key);
            return None;
        }

        let new_vary_headers = match parse_vary_headers(&merged_headers) {
            VarySpec::Wildcard => {
                guard.stats.bypassed_vary_star = guard.stats.bypassed_vary_star.saturating_add(1);
                let _ = guard.remove_key(key);
                return None;
            }
            VarySpec::None => Vec::new(),
            VarySpec::Headers(h) => h,
        };

        let refreshed = CachedHttpResponse {
            status: existing.status,
            headers: merged_headers,
            body: existing.body,
            stored_at: now,
            freshness_lifetime: new_cc.max_age.map_or(Duration::ZERO, Duration::from_secs),
            must_revalidate_always: new_cc.no_cache,
            etag: extract_etag(not_modified_headers).or(existing.etag),
            vary_headers: new_vary_headers,
        };

        if let Some(slot) = guard.entries.get_mut(key) {
            slot.response = refreshed.clone();
        }
        guard.touch(key);
        guard.stats.revalidated_304 = guard.stats.revalidated_304.saturating_add(1);
        Some(refreshed)
    }
}

impl Default for HttpResponseCache {
    fn default() -> Self {
        Self::with_defaults()
    }
}

/// Optional RFC 9111 caching wrapper around [`ForgeHttpClient`].
///
/// Serves fresh `GET`/`HEAD` responses directly from [`HttpResponseCache`],
/// performs automatic conditional `If-None-Match` -> `304 Not Modified`
/// revalidation for stale/`no-cache` entries with an `ETag`, bypasses
/// `Cache-Control: no-store` and `Vary: *` responses, and invalidates cached
/// URL entries on successful unsafe writes (`POST`/`PUT`/`PATCH`/`DELETE`).
#[derive(Debug, Clone)]
pub struct CachingHttpClient {
    client: ForgeHttpClient,
    cache: HttpResponseCache,
}

impl CachingHttpClient {
    /// Wraps `client` with an explicit [`HttpResponseCache`].
    pub const fn new(client: ForgeHttpClient, cache: HttpResponseCache) -> Self {
        Self { client, cache }
    }

    /// Wraps `client` with a new [`HttpResponseCache`] constructed from `config`.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_HTTP_CLIENT_INVALID_CONFIG`] if `config` has zero bounds.
    pub fn with_config(client: ForgeHttpClient, config: HttpCacheConfig) -> Result<Self> {
        Ok(Self {
            client,
            cache: HttpResponseCache::new(config)?,
        })
    }

    /// Returns a reference to the underlying [`ForgeHttpClient`].
    pub const fn client(&self) -> &ForgeHttpClient {
        &self.client
    }

    /// Returns a reference to the backing [`HttpResponseCache`].
    pub const fn cache(&self) -> &HttpResponseCache {
        &self.cache
    }

    /// Returns a snapshot of the backing [`HttpCacheStats`].
    pub fn stats(&self) -> HttpCacheStats {
        self.cache.stats()
    }

    /// Starts building an HTTP request with an arbitrary [`Method`] and `url`.
    pub fn request(&self, method: Method, url: impl Into<String>) -> CachingRequestBuilder<'_> {
        CachingRequestBuilder {
            caching_client: self,
            method,
            url: url.into(),
            headers: Vec::new(),
            body: Bytes::new(),
            timeout_override: None,
            max_response_bytes_override: None,
            pending_error: None,
        }
    }

    /// Starts building a cached `GET` request targeting `url`.
    pub fn get(&self, url: impl Into<String>) -> CachingRequestBuilder<'_> {
        self.request(Method::GET, url)
    }

    /// Starts building a cached `HEAD` request targeting `url`.
    pub fn head(&self, url: impl Into<String>) -> CachingRequestBuilder<'_> {
        self.request(Method::HEAD, url)
    }

    /// Starts building a `POST` request targeting `url` (invalidates cached URL on `2xx`/`3xx`).
    pub fn post(&self, url: impl Into<String>) -> CachingRequestBuilder<'_> {
        self.request(Method::POST, url)
    }

    /// Starts building a `PUT` request targeting `url` (invalidates cached URL on `2xx`/`3xx`).
    pub fn put(&self, url: impl Into<String>) -> CachingRequestBuilder<'_> {
        self.request(Method::PUT, url)
    }

    /// Starts building a `PATCH` request targeting `url` (invalidates cached URL on `2xx`/`3xx`).
    pub fn patch(&self, url: impl Into<String>) -> CachingRequestBuilder<'_> {
        self.request(Method::PATCH, url)
    }

    /// Starts building a `DELETE` request targeting `url` (invalidates cached URL on `2xx`/`3xx`).
    pub fn delete(&self, url: impl Into<String>) -> CachingRequestBuilder<'_> {
        self.request(Method::DELETE, url)
    }
}

/// Fluent request builder produced by [`CachingHttpClient`].
#[derive(Debug)]
pub struct CachingRequestBuilder<'a> {
    caching_client: &'a CachingHttpClient,
    method: Method,
    url: String,
    headers: Vec<(HeaderName, HeaderValue)>,
    body: Bytes,
    timeout_override: Option<Duration>,
    max_response_bytes_override: Option<usize>,
    pending_error: Option<ForgeError>,
}

impl CachingRequestBuilder<'_> {
    /// Attaches an HTTP header `(name, value)` to the outgoing request.
    #[must_use]
    pub fn header(mut self, name: impl AsRef<str>, value: impl AsRef<str>) -> Self {
        if self.pending_error.is_none() {
            match parse_validated_header(name.as_ref(), value.as_ref()) {
                Ok(pair) => self.headers.push(pair),
                Err(err) => self.pending_error = Some(err),
            }
        }
        self
    }

    /// Attaches an `Authorization: Bearer <token>` header to the request.
    #[must_use]
    pub fn bearer_auth(mut self, token: impl AsRef<str>) -> Self {
        if self.pending_error.is_none() {
            let tok = token.as_ref();
            if tok.is_empty()
                || tok
                    .bytes()
                    .any(|b| b <= 0x20 || b == 0x7F || b == b'\r' || b == b'\n')
            {
                self.pending_error = Some(ForgeError::new(
                    ERR_HTTP_INVALID_HEADER,
                    "bearer authentication token must be non-empty and free of whitespace/control characters",
                ));
            } else {
                let value = format!("Bearer {tok}");
                match parse_validated_header("authorization", &value) {
                    Ok(pair) => self.headers.push(pair),
                    Err(err) => self.pending_error = Some(err),
                }
            }
        }
        self
    }

    /// Serializes `payload` as JSON, sets the request body, and attaches
    /// `Content-Type: application/json`.
    #[must_use]
    pub fn json_body<T: Serialize>(mut self, payload: &T) -> Self {
        if self.pending_error.is_none() {
            match serde_json::to_vec(payload) {
                Ok(encoded) => {
                    self.body = Bytes::from(encoded);
                    self.headers.push((
                        header::CONTENT_TYPE,
                        HeaderValue::from_static(CONTENT_TYPE_JSON),
                    ));
                }
                Err(err) => {
                    self.pending_error = Some(
                        ForgeError::new(
                            ERR_HTTP_BODY_PARSE,
                            "failed to serialize JSON HTTP client request payload",
                        )
                        .with_source(err),
                    );
                }
            }
        }
        self
    }

    /// Replaces the raw request body bytes.
    #[must_use]
    pub fn body(mut self, bytes: impl Into<Bytes>) -> Self {
        self.body = bytes.into();
        self
    }

    /// Overrides the client's default timeout for this single request.
    #[must_use]
    pub const fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout_override = Some(timeout);
        self
    }

    /// Overrides the client's default `max_response_bytes` cap for this single request.
    #[must_use]
    pub const fn max_response_bytes(mut self, max_bytes: usize) -> Self {
        self.max_response_bytes_override = Some(max_bytes);
        self
    }

    /// Executes this request through [`HttpResponseCache`] and [`ForgeHttpClient`].
    ///
    /// # Errors
    ///
    /// Propagates URL validation, header validation, TLS, timeout, response
    /// size limit, and transport errors from [`ForgeHttpClient`].
    pub async fn send(self) -> Result<HttpClientResponse> {
        if let Some(err) = self.pending_error {
            return Err(err);
        }

        let client = &self.caching_client.client;
        let cache = &self.caching_client.cache;
        let normalized_url = client.resolve_normalized_url(&self.url)?;

        let mut effective_headers = HeaderMap::new();
        for (name, value) in client.parsed_default_headers() {
            effective_headers.insert(name.clone(), value.clone());
        }
        for (name, value) in &self.headers {
            effective_headers.insert(name.clone(), value.clone());
        }

        let caller_supplied_if_none_match = effective_headers.contains_key(header::IF_NONE_MATCH);

        let reval_state = if is_cacheable_method(&self.method) {
            match cache.lookup(&self.method, &normalized_url, &effective_headers) {
                CacheLookup::Fresh(cached) => {
                    return Ok(HttpClientResponse::from_parts(
                        cached.status,
                        cached.headers,
                        cached.body,
                        None,
                    ));
                }
                CacheLookup::NeedsRevalidation { key, etag, cached } => Some((key, etag, cached)),
                CacheLookup::Miss => None,
            }
        } else {
            None
        };

        let mut req_builder = client
            .request(self.method.clone(), &self.url)
            .body(self.body);
        for (name, value) in &self.headers {
            if let Ok(val_str) = value.to_str() {
                req_builder = req_builder.header(name.as_str(), val_str);
            }
        }
        if let Some((_, ref etag, _)) = reval_state
            && !caller_supplied_if_none_match
        {
            req_builder = req_builder.header("if-none-match", etag);
        }
        if let Some(timeout) = self.timeout_override {
            req_builder = req_builder.timeout(timeout);
        }
        if let Some(max_bytes) = self.max_response_bytes_override {
            req_builder = req_builder.max_response_bytes(max_bytes);
        }

        let resp = req_builder.send().await?;

        if !is_cacheable_method(&self.method) {
            if resp.status_code().is_success() || resp.status_code().is_redirection() {
                let _ = cache.invalidate_url(&normalized_url);
            }
            return Ok(resp);
        }

        if resp.status_code() == StatusCode::NOT_MODIFIED
            && let Some((key, _, cached)) = reval_state
        {
            if let Some(refreshed) = cache.revalidate_not_modified(&key, resp.headers()) {
                return Ok(HttpClientResponse::from_parts(
                    refreshed.status,
                    refreshed.headers,
                    refreshed.body,
                    resp.tls_session().cloned(),
                ));
            }
            // Entry was evicted (e.g., 304 included no-store) — still return cached body for this response.
            let mut merged = cached.headers;
            merge_304_headers(&mut merged, resp.headers());
            return Ok(HttpClientResponse::from_parts(
                cached.status,
                merged,
                cached.body,
                resp.tls_session().cloned(),
            ));
        }

        let stored = cache.store(
            &self.method,
            &normalized_url,
            &effective_headers,
            resp.status_code(),
            resp.headers(),
            Bytes::copy_from_slice(resp.body_bytes()),
        );
        if !stored && let Some((old_key, _, _)) = reval_state {
            let _ = cache.remove_key(&old_key);
        }

        Ok(resp)
    }
}

fn is_cacheable_method(method: &Method) -> bool {
    *method == Method::GET || *method == Method::HEAD
}

const fn is_cacheable_status(status: StatusCode) -> bool {
    matches!(status.as_u16(), 200 | 203 | 204 | 300 | 301 | 404 | 410)
}

fn extract_etag(headers: &HeaderMap) -> Option<String> {
    headers
        .get(header::ETAG)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
}

fn extract_varied_request_headers(
    request_headers: &HeaderMap,
    vary_headers: &[String],
) -> Vec<(String, String)> {
    let mut out = Vec::with_capacity(vary_headers.len());
    for header_name in vary_headers {
        let joined: Vec<&str> = request_headers
            .get_all(header_name.as_str())
            .iter()
            .filter_map(|v| v.to_str().ok())
            .map(str::trim)
            .collect();
        out.push((header_name.clone(), joined.join(", ")));
    }
    out
}

fn merge_304_headers(target: &mut HeaderMap, not_modified: &HeaderMap) {
    let mut seen = BTreeSet::new();
    for (name, value) in not_modified {
        if seen.insert(name.as_str().to_owned()) {
            target.remove(name);
        }
        target.append(name.clone(), value.clone());
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::sync::atomic::AtomicUsize;

    use forge_hosting::ShutdownToken;
    use tower::service_fn;

    use crate::client::HttpClientConfig;
    use crate::server::HttpServer;
    use crate::types::{HttpRequest, HttpResponse};

    use super::*;

    #[test]
    fn cache_control_and_vary_parsing_handles_directives_and_wildcard() {
        let cc = parse_cache_control_str(
            "Public, max-age=\"120\", must-revalidate, private, no-cache=\"Set-Cookie\"",
        );
        assert!(cc.public);
        assert!(cc.private);
        assert!(cc.must_revalidate);
        assert!(cc.no_cache);
        assert!(!cc.no_store);
        assert_eq!(cc.max_age, Some(120));

        let no_store = parse_cache_control_str("no-store, max-age=60");
        assert!(no_store.no_store);
        assert_eq!(no_store.max_age, Some(60));

        let mut headers = HeaderMap::new();
        headers.append(
            header::VARY,
            HeaderValue::from_static("Accept-Encoding, Accept-Language"),
        );
        headers.append(header::VARY, HeaderValue::from_static("accept-encoding"));
        assert_eq!(
            parse_vary_headers(&headers),
            VarySpec::Headers(vec![
                String::from("accept-encoding"),
                String::from("accept-language"),
            ])
        );

        let mut star_headers = HeaderMap::new();
        star_headers.insert(header::VARY, HeaderValue::from_static("Accept-Encoding, *"));
        assert_eq!(parse_vary_headers(&star_headers), VarySpec::Wildcard);
    }

    fn make_headers(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for &(k, v) in pairs {
            if let (Ok(name), Ok(val)) = (
                HeaderName::from_bytes(k.as_bytes()),
                HeaderValue::from_str(v),
            ) {
                map.append(name, val);
            }
        }
        map
    }

    #[test]
    fn virtual_clock_freshness_vary_lru_eviction_and_revalidation() -> Result<()> {
        let clock = Arc::new(ManualHttpCacheClock::new());
        let cache = HttpResponseCache::with_shared_clock(
            HttpCacheConfig::new()
                .with_max_entries(2)
                .with_max_body_bytes(64),
            Arc::clone(&clock) as Arc<dyn HttpCacheClock>,
        )?;

        let req_en = make_headers(&[("accept-language", "en-US")]);
        let req_fr = make_headers(&[("accept-language", "fr-FR")]);
        let resp_headers = make_headers(&[
            ("cache-control", "public, max-age=10"),
            ("etag", "\"v1\""),
            ("vary", "Accept-Language"),
        ]);

        assert!(cache.store(
            &Method::GET,
            "http://example.local/greeting",
            &req_en,
            StatusCode::OK,
            &resp_headers,
            Bytes::from_static(b"hello"),
        ));

        assert!(matches!(
            cache.lookup(&Method::GET, "http://example.local/greeting", &req_en),
            CacheLookup::Fresh(ref c) if c.body == Bytes::from_static(b"hello")
        ));
        assert!(matches!(
            cache.lookup(&Method::GET, "http://example.local/greeting", &req_fr),
            CacheLookup::Miss
        ));

        clock.advance(Duration::from_secs(11));
        let CacheLookup::NeedsRevalidation { key, etag, cached } =
            cache.lookup(&Method::GET, "http://example.local/greeting", &req_en)
        else {
            return Err(ForgeError::foundation(699, "expected NeedsRevalidation"));
        };
        assert_eq!(etag, "\"v1\"");
        assert_eq!(cached.body, Bytes::from_static(b"hello"));

        let nm_headers =
            make_headers(&[("cache-control", "public, max-age=30"), ("etag", "\"v1\"")]);
        let refreshed = cache
            .revalidate_not_modified(&key, &nm_headers)
            .ok_or_else(|| ForgeError::foundation(699, "expected refreshed entry"))?;
        assert_eq!(refreshed.freshness_lifetime, Duration::from_secs(30));

        clock.advance(Duration::from_secs(20));
        assert!(matches!(
            cache.lookup(&Method::GET, "http://example.local/greeting", &req_en),
            CacheLookup::Fresh(_)
        ));

        let vary_star = make_headers(&[("cache-control", "max-age=60"), ("vary", "*")]);
        assert!(!cache.store(
            &Method::GET,
            "http://example.local/star",
            &HeaderMap::new(),
            StatusCode::OK,
            &vary_star,
            Bytes::from_static(b"nope"),
        ));

        let max_age_hdr = make_headers(&[("cache-control", "max-age=60")]);
        assert!(!cache.store(
            &Method::GET,
            "http://example.local/big",
            &HeaderMap::new(),
            StatusCode::OK,
            &max_age_hdr,
            Bytes::from(vec![b'x'; 128]),
        ));

        for (url, body) in [
            ("http://example.local/a", b"a".as_slice()),
            ("http://example.local/b", b"b".as_slice()),
        ] {
            assert!(cache.store(
                &Method::GET,
                url,
                &HeaderMap::new(),
                StatusCode::OK,
                &max_age_hdr,
                Bytes::copy_from_slice(body),
            ));
        }

        let stats = cache.stats();
        assert_eq!(stats.entries, 2);
        assert_eq!(stats.evictions, 1);
        assert_eq!(stats.revalidated_304, 1);
        assert_eq!(stats.bypassed_vary_star, 1);
        assert_eq!(stats.bypassed_too_large, 1);
        Ok(())
    }

    #[tokio::test]
    async fn caching_http_client_live_loopback_hit_304_revalidation_and_no_store() -> Result<()> {
        let origin_hits = Arc::new(AtomicUsize::new(0));
        let no_store_hits = Arc::new(AtomicUsize::new(0));
        let origin_hits_srv = Arc::clone(&origin_hits);
        let no_store_srv = Arc::clone(&no_store_hits);

        let service = service_fn(move |req: HttpRequest| {
            let origin_hits = Arc::clone(&origin_hits_srv);
            let no_store_hits = Arc::clone(&no_store_srv);
            async move {
                match req.path() {
                    "/catalog" => {
                        origin_hits.fetch_add(1, Ordering::SeqCst);
                        let etag = "\"cat-v1\"";
                        if req.header("if-none-match") == Some(etag) {
                            return Ok::<HttpResponse, ForgeError>(
                                HttpResponse::new(StatusCode::NOT_MODIFIED)
                                    .with_header(header::ETAG, HeaderValue::from_static(etag))
                                    .with_header(
                                        header::CACHE_CONTROL,
                                        HeaderValue::from_static("public, max-age=60"),
                                    ),
                            );
                        }
                        Ok(HttpResponse::text(StatusCode::OK, "catalog-payload-v1")
                            .with_header(header::ETAG, HeaderValue::from_static(etag))
                            .with_header(
                                header::CACHE_CONTROL,
                                HeaderValue::from_static("public, max-age=10"),
                            ))
                    }
                    "/secret" => {
                        let n = no_store_hits.fetch_add(1, Ordering::SeqCst) + 1;
                        Ok(
                            HttpResponse::text(StatusCode::OK, format!("fresh-{n}")).with_header(
                                header::CACHE_CONTROL,
                                HeaderValue::from_static("no-store"),
                            ),
                        )
                    }
                    _ => Ok(HttpResponse::text(StatusCode::NOT_FOUND, "not found")),
                }
            }
        });

        let shutdown = ShutdownToken::new();
        let server = HttpServer::bind(SocketAddr::from(([127, 0, 0, 1], 0))).await?;
        let handle = server.spawn(service, shutdown.clone());

        let clock = Arc::new(ManualHttpCacheClock::new());
        let cache = HttpResponseCache::with_shared_clock(
            HttpCacheConfig::new(),
            Arc::clone(&clock) as Arc<dyn HttpCacheClock>,
        )?;
        let base_client = ForgeHttpClient::new(
            HttpClientConfig::new()
                .with_base_url(format!("http://{}", handle.local_addr()))
                .with_timeout(Duration::from_secs(5)),
        )?;
        let client = CachingHttpClient::new(base_client, cache);

        // 1. Initial GET -> 200 OK from origin, cached!
        let r1 = client.get("/catalog").send().await?;
        assert_eq!(r1.status(), 200);
        assert_eq!(r1.text()?, "catalog-payload-v1");
        assert_eq!(origin_hits.load(Ordering::SeqCst), 1);

        // 2. Second GET while fresh -> cache hit, ZERO origin hits!
        let r2 = client.get("/catalog").send().await?;
        assert_eq!(r2.status(), 200);
        assert_eq!(r2.text()?, "catalog-payload-v1");
        assert_eq!(origin_hits.load(Ordering::SeqCst), 1);
        assert_eq!(client.stats().hits, 1);

        // 3. Advance clock past max-age=10 -> conditional If-None-Match -> 304 -> cached body!
        clock.advance(Duration::from_secs(15));
        let r3 = client.get("/catalog").send().await?;
        assert_eq!(r3.status(), 200);
        assert_eq!(r3.text()?, "catalog-payload-v1");
        assert_eq!(origin_hits.load(Ordering::SeqCst), 2);
        assert_eq!(client.stats().revalidated_304, 1);

        // 4. Subsequent GET within refreshed max-age=60 -> cache hit!
        clock.advance(Duration::from_secs(30));
        let r4 = client.get("/catalog").send().await?;
        assert_eq!(r4.status(), 200);
        assert_eq!(r4.text()?, "catalog-payload-v1");
        assert_eq!(origin_hits.load(Ordering::SeqCst), 2);
        assert_eq!(client.stats().hits, 2);

        // 5. Cache-Control: no-store always bypasses cache and hits origin every time
        let s1 = client.get("/secret").send().await?;
        let s2 = client.get("/secret").send().await?;
        assert_eq!(s1.text()?, "fresh-1");
        assert_eq!(s2.text()?, "fresh-2");
        assert_eq!(no_store_hits.load(Ordering::SeqCst), 2);
        assert_eq!(client.stats().bypassed_no_store, 2);

        shutdown.cancel();
        handle.shutdown().await?;
        Ok(())
    }
}
