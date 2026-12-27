//! Bounded thread-safe TTL + LRU in-memory cache implementation.

use core::hash::Hash;
use core::time::Duration;
use std::collections::{HashMap, HashSet};
use std::sync::{Mutex, PoisonError};

use forge_foundation::{ForgeError, Result};
use serde::{Deserialize, Serialize};

use crate::ERR_CACHE_INVALID_CONFIG;
use crate::clock::{Clock, MonotonicTime, SystemClock};
use crate::singleflight::{SingleflightGroup, SingleflightStats};

/// Configuration for [`MemoryCache`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheConfig {
    /// Maximum number of live entries retained before least-recently-used eviction occurs.
    pub max_entries: usize,
    /// Optional default time-to-live applied by [`MemoryCache::insert`] and
    /// [`MemoryCache::get_or_try_insert_with`].
    pub default_ttl: Option<Duration>,
}

impl CacheConfig {
    /// Creates a [`CacheConfig`] with `max_entries` capacity and no default TTL.
    pub const fn new(max_entries: usize) -> Self {
        Self {
            max_entries,
            default_ttl: None,
        }
    }

    /// Sets the default time-to-live for inserted entries.
    #[must_use]
    pub const fn with_default_ttl(mut self, ttl: Duration) -> Self {
        self.default_ttl = Some(ttl);
        self
    }

    /// Validates configuration invariants.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_CACHE_INVALID_CONFIG`] when `max_entries == 0`.
    pub fn validate(&self) -> Result<()> {
        if self.max_entries == 0 {
            return Err(ForgeError::new(
                ERR_CACHE_INVALID_CONFIG,
                "CacheConfig::max_entries must be greater than zero",
            ));
        }
        Ok(())
    }
}

/// Snapshot of [`MemoryCache`] lookup, eviction, expiration, and tag-invalidation counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheStats {
    /// Number of successful non-expired lookups.
    pub hits: u64,
    /// Number of lookups that missed (key absent or lazily expired).
    pub misses: u64,
    /// Number of live entries evicted due to `max_entries` capacity pressure.
    pub evictions: u64,
    /// Number of entries removed due to TTL expiration (lazy or via `purge_expired`).
    pub expirations: u64,
    /// Number of live entries removed via tag-based group invalidation.
    pub tag_invalidations: u64,
}

#[derive(Debug)]
struct Node<K, V> {
    key: K,
    value: V,
    expires_at: Option<MonotonicTime>,
    tags: Vec<String>,
    prev: Option<usize>,
    next: Option<usize>,
}

#[derive(Debug)]
struct CacheInner<K, V> {
    max_entries: usize,
    default_ttl: Option<Duration>,
    map: HashMap<K, usize>,
    nodes: Vec<Option<Node<K, V>>>,
    free_indices: Vec<usize>,
    tag_index: HashMap<String, HashSet<usize>>,
    head: Option<usize>,
    tail: Option<usize>,
    stats: CacheStats,
}

impl<K, V> CacheInner<K, V>
where
    K: Eq + Hash + Clone,
{
    fn new(config: CacheConfig) -> Self {
        Self {
            max_entries: config.max_entries,
            default_ttl: config.default_ttl,
            map: HashMap::new(),
            nodes: Vec::new(),
            free_indices: Vec::new(),
            tag_index: HashMap::new(),
            head: None,
            tail: None,
            stats: CacheStats::default(),
        }
    }

    fn is_expired(expires_at: Option<MonotonicTime>, now: MonotonicTime) -> bool {
        expires_at.is_some_and(|deadline| now >= deadline)
    }

    fn unlink(&mut self, idx: usize) {
        let Some(node) = self.nodes.get_mut(idx).and_then(Option::as_mut) else {
            return;
        };
        let prev = node.prev.take();
        let next = node.next.take();

        if let Some(prev_idx) = prev {
            if let Some(prev_node) = self.nodes.get_mut(prev_idx).and_then(Option::as_mut) {
                prev_node.next = next;
            }
        } else {
            self.head = next;
        }

        if let Some(next_idx) = next {
            if let Some(next_node) = self.nodes.get_mut(next_idx).and_then(Option::as_mut) {
                next_node.prev = prev;
            }
        } else {
            self.tail = prev;
        }
    }

    fn push_front(&mut self, idx: usize) {
        let old_head = self.head;
        if let Some(node) = self.nodes.get_mut(idx).and_then(Option::as_mut) {
            node.prev = None;
            node.next = old_head;
        }
        if let Some(old_head_idx) = old_head {
            if let Some(head_node) = self.nodes.get_mut(old_head_idx).and_then(Option::as_mut) {
                head_node.prev = Some(idx);
            }
        } else {
            self.tail = Some(idx);
        }
        self.head = Some(idx);
    }

    fn move_to_front(&mut self, idx: usize) {
        if self.head == Some(idx) {
            return;
        }
        self.unlink(idx);
        self.push_front(idx);
    }

    fn attach_tags(&mut self, idx: usize, tags: &[String]) {
        for tag in tags {
            self.tag_index.entry(tag.clone()).or_default().insert(idx);
        }
    }

    fn detach_tags(&mut self, idx: usize, tags: &[String]) {
        for tag in tags {
            let remove_bucket = if let Some(indices) = self.tag_index.get_mut(tag) {
                indices.remove(&idx);
                indices.is_empty()
            } else {
                false
            };
            if remove_bucket {
                self.tag_index.remove(tag);
            }
        }
    }

    fn remove_node(&mut self, idx: usize) -> Option<Node<K, V>> {
        self.unlink(idx);
        let removed = self.nodes.get_mut(idx).and_then(Option::take)?;
        self.map.remove(&removed.key);
        self.detach_tags(idx, &removed.tags);
        self.free_indices.push(idx);
        Some(removed)
    }

    fn alloc_node(&mut self, node: Node<K, V>) -> usize {
        if let Some(idx) = self.free_indices.pop()
            && let Some(slot) = self.nodes.get_mut(idx)
        {
            *slot = Some(node);
            return idx;
        }
        let idx = self.nodes.len();
        self.nodes.push(Some(node));
        idx
    }

    fn purge_expired_at(&mut self, now: MonotonicTime) -> usize {
        let expired_indices: Vec<usize> = self
            .nodes
            .iter()
            .enumerate()
            .filter_map(|(idx, slot)| {
                slot.as_ref()
                    .filter(|node| Self::is_expired(node.expires_at, now))
                    .map(|_| idx)
            })
            .collect();

        let count = expired_indices.len();
        for idx in expired_indices {
            let _ = self.remove_node(idx);
        }
        self.stats.expirations = self
            .stats
            .expirations
            .saturating_add(u64::try_from(count).unwrap_or(u64::MAX));
        count
    }

    fn insert_at(
        &mut self,
        key: K,
        value: V,
        ttl: Option<Duration>,
        tags: Vec<String>,
        now: MonotonicTime,
    ) {
        let expires_at = ttl.map(|d| now.saturating_add(d));

        // Zero-duration TTL entries are already expired upon insertion.
        if Self::is_expired(expires_at, now) {
            if let Some(&existing_idx) = self.map.get(&key) {
                let _ = self.remove_node(existing_idx);
            }
            self.stats.expirations = self.stats.expirations.saturating_add(1);
            return;
        }

        if let Some(&existing_idx) = self.map.get(&key) {
            let old_tags = self
                .nodes
                .get_mut(existing_idx)
                .and_then(Option::as_mut)
                .map(|node| {
                    node.value = value;
                    node.expires_at = expires_at;
                    core::mem::replace(&mut node.tags, tags)
                });
            if let Some(old_tags) = old_tags {
                self.detach_tags(existing_idx, &old_tags);
            }
            if let Some(new_tags) = self
                .nodes
                .get(existing_idx)
                .and_then(Option::as_ref)
                .map(|node| node.tags.clone())
            {
                self.attach_tags(existing_idx, &new_tags);
            }
            self.move_to_front(existing_idx);
            return;
        }

        // Before evicting live entries on capacity pressure, sweep any expired entries so
        // they are accounted as expirations rather than LRU evictions.
        if self.map.len() >= self.max_entries {
            let _ = self.purge_expired_at(now);
        }
        while self.map.len() >= self.max_entries {
            if let Some(lru_idx) = self.tail {
                let _ = self.remove_node(lru_idx);
                self.stats.evictions = self.stats.evictions.saturating_add(1);
            } else {
                break;
            }
        }

        let idx = self.alloc_node(Node {
            key: key.clone(),
            value,
            expires_at,
            tags: tags.clone(),
            prev: None,
            next: None,
        });
        self.map.insert(key, idx);
        self.attach_tags(idx, &tags);
        self.push_front(idx);
    }

    fn invalidate_tag_at(&mut self, tag: &str, now: MonotonicTime) -> usize {
        let Some(indices) = self.tag_index.remove(tag) else {
            return 0;
        };

        let mut live_invalidated = 0_usize;
        for idx in indices {
            if let Some(removed) = self.remove_node(idx) {
                if Self::is_expired(removed.expires_at, now) {
                    self.stats.expirations = self.stats.expirations.saturating_add(1);
                } else {
                    live_invalidated += 1;
                    self.stats.tag_invalidations = self.stats.tag_invalidations.saturating_add(1);
                }
            }
        }
        live_invalidated
    }

    fn get_at(&mut self, key: &K, now: MonotonicTime) -> Option<V>
    where
        V: Clone,
    {
        let Some(&idx) = self.map.get(key) else {
            self.stats.misses = self.stats.misses.saturating_add(1);
            return None;
        };

        let expired = self
            .nodes
            .get(idx)
            .and_then(Option::as_ref)
            .is_some_and(|node| Self::is_expired(node.expires_at, now));
        if expired {
            let _ = self.remove_node(idx);
            self.stats.expirations = self.stats.expirations.saturating_add(1);
            self.stats.misses = self.stats.misses.saturating_add(1);
            return None;
        }

        self.move_to_front(idx);
        let value = self
            .nodes
            .get(idx)
            .and_then(Option::as_ref)
            .map(|node| node.value.clone());
        if value.is_some() {
            self.stats.hits = self.stats.hits.saturating_add(1);
        } else {
            self.stats.misses = self.stats.misses.saturating_add(1);
        }
        value
    }

    fn remove_at(&mut self, key: &K, now: MonotonicTime) -> Option<V> {
        let idx = *self.map.get(key)?;
        let removed = self.remove_node(idx)?;
        if Self::is_expired(removed.expires_at, now) {
            self.stats.expirations = self.stats.expirations.saturating_add(1);
            None
        } else {
            Some(removed.value)
        }
    }

    fn clear(&mut self) {
        self.map.clear();
        self.nodes.clear();
        self.free_indices.clear();
        self.tag_index.clear();
        self.head = None;
        self.tail = None;
    }
}

/// Thread-safe, bounded TTL + LRU in-memory cache parameterized over a deterministic
/// [`Clock`].
#[derive(Debug)]
pub struct MemoryCache<K, V, C = SystemClock> {
    clock: C,
    inner: Mutex<CacheInner<K, V>>,
    singleflight: SingleflightGroup<K, V>,
}

impl<K, V> MemoryCache<K, V, SystemClock>
where
    K: Eq + Hash + Clone,
{
    /// Creates a new [`MemoryCache`] using the production [`SystemClock`].
    ///
    /// # Errors
    ///
    /// Returns [`ERR_CACHE_INVALID_CONFIG`] if `config.max_entries == 0`.
    pub fn new(config: CacheConfig) -> Result<Self> {
        Self::with_clock(config, SystemClock::new())
    }
}

impl<K, V, C> MemoryCache<K, V, C>
where
    K: Eq + Hash + Clone,
    C: Clock,
{
    /// Creates a new [`MemoryCache`] driven by a custom [`Clock`] (such as
    /// [`crate::ManualClock`] for deterministic tests).
    ///
    /// # Errors
    ///
    /// Returns [`ERR_CACHE_INVALID_CONFIG`] if `config.max_entries == 0`.
    pub fn with_clock(config: CacheConfig, clock: C) -> Result<Self> {
        config.validate()?;
        Ok(Self {
            clock,
            inner: Mutex::new(CacheInner::new(config)),
            singleflight: SingleflightGroup::new(),
        })
    }

    /// Inserts `(key, value)` using the cache's configured `default_ttl`.
    pub fn insert(&self, key: K, value: V) {
        let now = self.clock.now();
        let mut guard = self.lock_inner();
        let ttl = guard.default_ttl;
        guard.insert_at(key, value, ttl, Vec::new(), now);
    }

    /// Inserts `(key, value)` with an explicit per-entry `ttl` override (`None` means no
    /// expiration regardless of `default_ttl`).
    pub fn insert_with_ttl(&self, key: K, value: V, ttl: Option<Duration>) {
        let now = self.clock.now();
        let mut guard = self.lock_inner();
        guard.insert_at(key, value, ttl, Vec::new(), now);
    }

    /// Inserts `(key, value)` associated with zero or more string `tags` (such as
    /// `&["users", "tenant:42"]`) using the cache's configured `default_ttl`.
    pub fn insert_with_tags<I, S>(&self, key: K, value: V, tags: I)
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let normalized = normalize_tags(tags);
        let now = self.clock.now();
        let mut guard = self.lock_inner();
        let ttl = guard.default_ttl;
        guard.insert_at(key, value, ttl, normalized, now);
    }

    /// Inserts `(key, value)` with both an explicit per-entry `ttl` override and
    /// associated `tags`.
    pub fn insert_with_ttl_and_tags<I, S>(&self, key: K, value: V, ttl: Option<Duration>, tags: I)
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let normalized = normalize_tags(tags);
        let now = self.clock.now();
        let mut guard = self.lock_inner();
        guard.insert_at(key, value, ttl, normalized, now);
    }

    /// Atomically evicts all entries associated with `tag`, returning the number of
    /// live (unexpired) entries invalidated.
    ///
    /// Reverse tag indices for all other tags carried by the invalidated entries are
    /// also cleaned up immediately so tag metadata never leaks memory.
    pub fn invalidate_tag(&self, tag: &str) -> usize {
        let now = self.clock.now();
        let mut guard = self.lock_inner();
        guard.invalidate_tag_at(tag, now)
    }

    /// Looks up `key`, returning a cloned value if present and unexpired.
    ///
    /// Updates LRU recency on hit, and lazily removes and counts expired entries on miss.
    pub fn get(&self, key: &K) -> Option<V>
    where
        V: Clone,
    {
        let now = self.clock.now();
        let mut guard = self.lock_inner();
        guard.get_at(key, now)
    }

    /// Cache-aside helper: returns the cached value for `key` if present and unexpired,
    /// or computes and caches a new value via `f()` outside the cache lock using
    /// `default_ttl`.
    pub fn get_or_insert_with<F>(&self, key: &K, f: F) -> V
    where
        V: Clone,
        F: FnOnce() -> V,
    {
        if let Some(existing) = self.get(key) {
            return existing;
        }
        let computed = f();
        self.insert(key.clone(), computed.clone());
        computed
    }

    /// Tagged cache-aside helper: returns the cached value for `key` if present and
    /// unexpired, or computes and caches a new value tagged with `tags` via `f()`.
    pub fn get_or_insert_with_tags<I, S, F>(&self, key: &K, tags: I, f: F) -> V
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
        V: Clone,
        F: FnOnce() -> V,
    {
        if let Some(existing) = self.get(key) {
            return existing;
        }
        let computed = f();
        self.insert_with_tags(key.clone(), computed.clone(), tags);
        computed
    }

    /// Fallible cache-aside helper: returns the cached value for `key` if present and
    /// unexpired, or invokes `f()` outside the cache lock to compute and insert a new
    /// value using `default_ttl`.
    ///
    /// If `f()` returns `Err(err)`, nothing is inserted and `err` is propagated directly.
    ///
    /// # Errors
    ///
    /// Propagates any error returned by `f`.
    pub fn try_get_or_insert_with<E, F>(&self, key: &K, f: F) -> core::result::Result<V, E>
    where
        V: Clone,
        F: FnOnce() -> core::result::Result<V, E>,
    {
        self.get_or_try_insert_with(key, f)
    }

    /// Tagged fallible cache-aside helper: returns the cached value for `key` if present
    /// and unexpired, or invokes `f()` outside the cache lock to compute and insert a
    /// new value associated with `tags`.
    ///
    /// # Errors
    ///
    /// Propagates any error returned by `f`.
    pub fn try_get_or_insert_with_tags<I, S, E, F>(
        &self,
        key: &K,
        tags: I,
        f: F,
    ) -> core::result::Result<V, E>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
        V: Clone,
        F: FnOnce() -> core::result::Result<V, E>,
    {
        if let Some(existing) = self.get(key) {
            return Ok(existing);
        }
        let computed = f()?;
        self.insert_with_tags(key.clone(), computed.clone(), tags);
        Ok(computed)
    }

    /// Returns the cached value for `key` if present and unexpired, or invokes `f()` outside
    /// the cache lock to compute and insert a new value using `default_ttl`.
    ///
    /// If `f()` returns `Err(err)`, nothing is inserted and `err` is propagated directly.
    ///
    /// # Errors
    ///
    /// Propagates any error returned by `f`.
    pub fn get_or_try_insert_with<E, F>(&self, key: &K, f: F) -> core::result::Result<V, E>
    where
        V: Clone,
        F: FnOnce() -> core::result::Result<V, E>,
    {
        if let Some(existing) = self.get(key) {
            return Ok(existing);
        }
        let computed = f()?;
        self.insert(key.clone(), computed.clone());
        Ok(computed)
    }

    /// Stampede-protected cache-aside loader: returns the cached value for `key` if
    /// present and unexpired, or coalesces concurrent cache misses for the same `key`
    /// through this cache's built-in [`SingleflightGroup`] so only **1 leader thread**
    /// invokes `loader()` while concurrent callers wait on a [`std::sync::Condvar`]
    /// and receive the shared result.
    ///
    /// If `loader()` returns `Err(err)`, nothing is inserted and the error is
    /// propagated to all coalesced callers.
    ///
    /// # Errors
    ///
    /// - Propagates any [`ForgeError`] returned by `loader`.
    /// - Returns [`crate::ERR_CACHE_SINGLEFLIGHT_PANICKED`] to coalesced waiters if
    ///   the leader panics while executing `loader`.
    pub fn get_or_load_coalesced<F>(&self, key: &K, loader: F) -> Result<V>
    where
        V: Clone,
        F: FnOnce() -> Result<V>,
    {
        if let Some(existing) = self.get(key) {
            return Ok(existing);
        }
        self.singleflight.execute(key.clone(), || {
            if let Some(existing) = self.get(key) {
                return Ok(existing);
            }
            let value = loader()?;
            self.insert(key.clone(), value.clone());
            Ok(value)
        })
    }

    /// Tagged stampede-protected cache-aside loader, identical to
    /// [`Self::get_or_load_coalesced`] while associating newly loaded values with `tags`.
    ///
    /// # Errors
    ///
    /// - Propagates any [`ForgeError`] returned by `loader`.
    /// - Returns [`crate::ERR_CACHE_SINGLEFLIGHT_PANICKED`] to coalesced waiters if
    ///   the leader panics while executing `loader`.
    pub fn get_or_load_coalesced_with_tags<I, S, F>(&self, key: &K, tags: I, loader: F) -> Result<V>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
        V: Clone,
        F: FnOnce() -> Result<V>,
    {
        if let Some(existing) = self.get(key) {
            return Ok(existing);
        }
        let normalized_tags = normalize_tags(tags);
        self.singleflight.execute(key.clone(), || {
            if let Some(existing) = self.get(key) {
                return Ok(existing);
            }
            let value = loader()?;
            self.insert_with_tags(key.clone(), value.clone(), normalized_tags);
            Ok(value)
        })
    }

    /// Returns singleflight stampede-coalescing statistics for [`Self::get_or_load_coalesced`].
    pub fn singleflight_stats(&self) -> SingleflightStats {
        self.singleflight.stats()
    }

    /// Removes `key` from the cache, returning its value if it existed and was unexpired.
    pub fn remove(&self, key: &K) -> Option<V> {
        let now = self.clock.now();
        let mut guard = self.lock_inner();
        guard.remove_at(key, now)
    }

    /// Actively scans and removes all entries whose TTL has elapsed at `clock.now()`,
    /// returning the number of purged entries.
    pub fn purge_expired(&self) -> usize {
        let now = self.clock.now();
        let mut guard = self.lock_inner();
        guard.purge_expired_at(now)
    }

    /// Removes all entries from the cache while preserving accumulated [`CacheStats`].
    pub fn clear(&self) {
        let mut guard = self.lock_inner();
        guard.clear();
    }

    /// Returns the number of entries currently stored in the cache (including entries not
    /// yet lazily expired or purged).
    pub fn len(&self) -> usize {
        self.lock_inner().map.len()
    }

    /// Returns `true` if no entries are currently stored.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Returns the configured maximum entry capacity.
    pub fn capacity(&self) -> usize {
        self.lock_inner().max_entries
    }

    /// Returns a copy of the current [`CacheStats`] counters.
    pub fn stats(&self) -> CacheStats {
        self.lock_inner().stats
    }

    /// Returns the number of distinct active tags currently tracked in the reverse tag index.
    pub fn tracked_tag_count(&self) -> usize {
        self.lock_inner().tag_index.len()
    }

    /// Returns the number of entries currently indexed under `tag`.
    pub fn tag_entry_count(&self, tag: &str) -> usize {
        self.lock_inner().tag_index.get(tag).map_or(0, HashSet::len)
    }

    fn lock_inner(&self) -> std::sync::MutexGuard<'_, CacheInner<K, V>> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn snapshot_live_entries(&self) -> Vec<(K, V, Option<u64>, Vec<String>)>
    where
        V: Clone,
    {
        let now = self.clock.now();
        let guard = self.lock_inner();
        let mut out = Vec::with_capacity(guard.map.len());

        // Walk from LRU (tail) to MRU (head) so re-importing preserves LRU order.
        let mut cursor = guard.tail;
        while let Some(idx) = cursor {
            if let Some(node) = guard.nodes.get(idx).and_then(Option::as_ref) {
                if !CacheInner::<K, V>::is_expired(node.expires_at, now) {
                    let remaining_ttl_ms = node
                        .expires_at
                        .map(|deadline| deadline.as_millis().saturating_sub(now.as_millis()));
                    let mut sorted_tags = node.tags.clone();
                    sorted_tags.sort();
                    out.push((
                        node.key.clone(),
                        node.value.clone(),
                        remaining_ttl_ms,
                        sorted_tags,
                    ));
                }
                cursor = node.prev;
            } else {
                break;
            }
        }
        out
    }

    pub(crate) fn restore_snapshot_entries(&self, entries: Vec<(K, V, Option<u64>, Vec<String>)>) {
        let now = self.clock.now();
        let mut guard = self.lock_inner();
        guard.clear();
        for (key, value, remaining_ttl_ms, tags) in entries {
            let ttl = remaining_ttl_ms.map(Duration::from_millis);
            let normalized = normalize_tags(tags);
            guard.insert_at(key, value, ttl, normalized, now);
        }
    }
}

fn normalize_tags<I, S>(tags: I) -> Vec<String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for tag in tags {
        let s = tag.as_ref();
        if !s.is_empty() && seen.insert(s.to_owned()) {
            out.push(s.to_owned());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use core::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::thread;

    use super::*;
    use crate::clock::ManualClock;

    #[test]
    fn rejects_zero_capacity_config() {
        let err = MemoryCache::<String, u32>::new(CacheConfig::new(0)).err();
        assert!(err.is_some());
        if let Some(err) = err {
            assert_eq!(err.code(), ERR_CACHE_INVALID_CONFIG);
        }
    }

    #[test]
    fn lru_eviction_order_respects_recency_updates() -> Result<()> {
        let clock = ManualClock::new();
        let cache = MemoryCache::with_clock(CacheConfig::new(3), clock)?;

        cache.insert("k1", 1_u32);
        cache.insert("k2", 2_u32);
        cache.insert("k3", 3_u32);
        assert_eq!(cache.len(), 3);

        // Touch k1 -> order from MRU to LRU becomes [k1, k3, k2].
        assert_eq!(cache.get(&"k1"), Some(1));

        // Update k2 in place -> order becomes [k2, k1, k3], no eviction.
        cache.insert("k2", 20_u32);
        assert_eq!(cache.stats().evictions, 0);

        // Insert k4 -> evicts k3 (LRU).
        cache.insert("k4", 4_u32);
        assert_eq!(cache.len(), 3);
        assert_eq!(cache.get(&"k3"), None);
        assert_eq!(cache.get(&"k1"), Some(1));
        assert_eq!(cache.get(&"k2"), Some(20));
        assert_eq!(cache.get(&"k4"), Some(4));

        let stats = cache.stats();
        assert_eq!(stats.evictions, 1);
        assert_eq!(stats.hits, 4);
        assert_eq!(stats.misses, 1);
        Ok(())
    }

    #[test]
    fn per_entry_ttl_expiration_and_purge_expired_are_deterministic() -> Result<()> {
        let clock = ManualClock::new();
        let config = CacheConfig::new(4).with_default_ttl(Duration::from_millis(100));
        let cache = MemoryCache::with_clock(config, clock.clone())?;

        cache.insert("default_100", "a");
        cache.insert_with_ttl("short_50", "b", Some(Duration::from_millis(50)));
        cache.insert_with_ttl("long_250", "c", Some(Duration::from_millis(250)));
        cache.insert_with_ttl("never", "d", None);

        // At t=49ms everything is live.
        clock.advance_millis(49);
        assert_eq!(cache.get(&"short_50"), Some("b"));
        assert_eq!(cache.get(&"default_100"), Some("a"));

        // At t=50ms short_50 lazily expires on get.
        clock.advance_millis(1);
        assert_eq!(cache.get(&"short_50"), None);
        assert_eq!(cache.stats().expirations, 1);
        assert_eq!(cache.stats().misses, 1);

        // At t=100ms default_100 expires; purge_expired removes it proactively.
        clock.advance_millis(50);
        assert_eq!(cache.purge_expired(), 1);
        assert_eq!(cache.len(), 2);
        assert_eq!(cache.stats().expirations, 2);

        // At t=250ms long_250 expires; "never" remains live forever.
        clock.advance_millis(150);
        assert_eq!(cache.purge_expired(), 1);
        assert_eq!(cache.get(&"long_250"), None);
        assert_eq!(cache.get(&"never"), Some("d"));

        // Clear removes remaining entries while keeping stats intact.
        cache.clear();
        assert!(cache.is_empty());
        assert_eq!(cache.stats().expirations, 3);
        Ok(())
    }

    #[test]
    fn get_or_try_insert_with_handles_hit_miss_expiry_and_errors() -> Result<()> {
        let clock = ManualClock::new();
        let config = CacheConfig::new(4).with_default_ttl(Duration::from_secs(5));
        let cache = MemoryCache::with_clock(config, clock.clone())?;
        let compute_calls = AtomicUsize::new(0);

        // First call misses and populates cache.
        let v1 = cache.get_or_try_insert_with(&"user:1", || -> Result<String> {
            compute_calls.fetch_add(1, Ordering::SeqCst);
            Ok(String::from("alice"))
        })?;
        assert_eq!(v1, "alice");
        assert_eq!(compute_calls.load(Ordering::SeqCst), 1);

        // Second call hits; closure is NOT executed.
        let v2 = cache.get_or_try_insert_with(&"user:1", || -> Result<String> {
            compute_calls.fetch_add(1, Ordering::SeqCst);
            Ok(String::from("should-not-run"))
        })?;
        assert_eq!(v2, "alice");
        assert_eq!(compute_calls.load(Ordering::SeqCst), 1);

        // Error propagation must NOT cache anything.
        let err = cache
            .get_or_try_insert_with(&"user:2", || -> Result<String> {
                compute_calls.fetch_add(1, Ordering::SeqCst);
                Err(ForgeError::foundation(899, "upstream lookup failed"))
            })
            .err();
        assert!(err.is_some());
        assert_eq!(cache.get(&"user:2"), None);
        assert_eq!(compute_calls.load(Ordering::SeqCst), 2);

        // After TTL elapses, closure recomputes a fresh value.
        clock.advance(Duration::from_secs(5));
        let v3 = cache.get_or_try_insert_with(&"user:1", || -> Result<String> {
            compute_calls.fetch_add(1, Ordering::SeqCst);
            Ok(String::from("alice-refreshed"))
        })?;
        assert_eq!(v3, "alice-refreshed");
        assert_eq!(compute_calls.load(Ordering::SeqCst), 3);
        Ok(())
    }

    #[test]
    fn concurrent_multithreaded_reads_writes_and_purges_are_safe() -> Result<()> {
        let clock = ManualClock::new();
        let config = CacheConfig::new(32).with_default_ttl(Duration::from_millis(20));
        let cache = Arc::new(MemoryCache::with_clock(config, clock.clone())?);

        thread::scope(|scope| {
            for worker in 0_u32..4 {
                let cache_ref = Arc::clone(&cache);
                let clock_ref = clock.clone();
                scope.spawn(move || {
                    for step in 0_u32..200 {
                        let key = (worker * 17 + step) % 64;
                        cache_ref.insert(key, step);
                        let _ = cache_ref.get(&key);
                        if step % 25 == 0 {
                            clock_ref.advance_millis(5);
                            let _ = cache_ref.purge_expired();
                        }
                        if step % 40 == 0 {
                            let _ = cache_ref.remove(&key);
                        }
                    }
                });
            }
        });

        assert!(cache.len() <= 32);
        let stats = cache.stats();
        assert!(stats.hits + stats.misses >= 800);
        Ok(())
    }

    #[test]
    fn expired_entries_count_as_expirations_not_evictions_and_remove_hides_expired() -> Result<()> {
        let clock = ManualClock::new();
        let config = CacheConfig::new(2).with_default_ttl(Duration::from_millis(50));
        let cache = MemoryCache::with_clock(config, clock.clone())?;

        cache.insert("a", 1_u32);
        cache.insert("b", 2_u32);
        assert_eq!(cache.remove(&"b"), Some(2));
        cache.insert("b", 22_u32);

        // Expire both entries while cache is at capacity, then insert "c".
        // Expired entries must be swept as expirations, not counted as LRU evictions.
        clock.advance_millis(50);
        cache.insert("c", 3_u32);

        let stats = cache.stats();
        assert_eq!(stats.evictions, 0);
        assert_eq!(stats.expirations, 2);
        assert_eq!(cache.len(), 1);
        assert_eq!(cache.get(&"c"), Some(3));

        // Removing an already-expired entry returns None and increments expirations.
        clock.advance_millis(50);
        assert_eq!(cache.remove(&"c"), None);
        assert_eq!(cache.stats().expirations, 3);

        // Verify SystemClock basic construction and read.
        let sys_cache = MemoryCache::<&str, u32>::new(CacheConfig::new(2))?;
        sys_cache.insert("live", 9);
        assert_eq!(sys_cache.get(&"live"), Some(9));
        Ok(())
    }

    #[test]
    fn tag_invalidation_removes_matching_group_and_cleans_reverse_indices() -> Result<()> {
        let clock = ManualClock::new();
        let cache = MemoryCache::with_clock(CacheConfig::new(10), clock)?;

        cache.insert_with_tags("user:1", "alice", ["users", "tenant:42", "users"]);
        cache.insert_with_tags("user:2", "bob", ["users", "tenant:42"]);
        cache.insert_with_tags("user:3", "carol", ["users", "tenant:99"]);
        cache.insert_with_tags("order:1", "o1", ["orders", "tenant:42"]);
        cache.insert("global:cfg", "v1");

        assert_eq!(cache.tracked_tag_count(), 4);
        assert_eq!(cache.tag_entry_count("tenant:42"), 3);
        assert_eq!(cache.tag_entry_count("users"), 3);
        assert_eq!(cache.tag_entry_count("orders"), 1);

        // Invalidate tenant:42 -> removes user:1, user:2, order:1 atomically,
        // and cleans up "orders" completely while reducing "users" to 1.
        let invalidated = cache.invalidate_tag("tenant:42");
        assert_eq!(invalidated, 3);
        assert_eq!(cache.stats().tag_invalidations, 3);
        assert_eq!(cache.get(&"user:1"), None);
        assert_eq!(cache.get(&"user:2"), None);
        assert_eq!(cache.get(&"order:1"), None);
        assert_eq!(cache.get(&"user:3"), Some("carol"));
        assert_eq!(cache.get(&"global:cfg"), Some("v1"));

        assert_eq!(cache.tag_entry_count("tenant:42"), 0);
        assert_eq!(cache.tag_entry_count("orders"), 0);
        assert_eq!(cache.tag_entry_count("users"), 1);
        assert_eq!(cache.tracked_tag_count(), 2); // only "users" and "tenant:99"

        // Re-invalidating an already-empty or unknown tag is a no-op.
        assert_eq!(cache.invalidate_tag("tenant:42"), 0);
        assert_eq!(cache.invalidate_tag("nonexistent"), 0);

        // Overwriting user:3 with a new tag set detaches old tags cleanly.
        cache.insert_with_tags("user:3", "carol-v2", ["vip"]);
        assert_eq!(cache.tag_entry_count("users"), 0);
        assert_eq!(cache.tag_entry_count("tenant:99"), 0);
        assert_eq!(cache.tag_entry_count("vip"), 1);
        assert_eq!(cache.tracked_tag_count(), 1);
        Ok(())
    }

    #[test]
    fn reverse_tag_indices_do_not_leak_on_lru_eviction_ttl_expiration_or_clear() -> Result<()> {
        let clock = ManualClock::new();
        let config = CacheConfig::new(2).with_default_ttl(Duration::from_millis(100));
        let cache = MemoryCache::with_clock(config, clock.clone())?;

        // 1. LRU eviction cleans up tag indices completely.
        cache.insert_with_tags("k1", 1_u32, ["tag-a", "shared"]);
        cache.insert_with_tags("k2", 2_u32, ["tag-b", "shared"]);
        assert_eq!(cache.tracked_tag_count(), 3);

        // Inserting k3 evicts k1 (LRU) -> "tag-a" MUST be removed from tag_index!
        cache.insert_with_tags("k3", 3_u32, ["tag-c"]);
        assert_eq!(cache.stats().evictions, 1);
        assert_eq!(cache.tag_entry_count("tag-a"), 0);
        assert_eq!(cache.tag_entry_count("shared"), 1);
        assert_eq!(cache.tracked_tag_count(), 3); // tag-b, shared, tag-c

        // 2. Lazy TTL expiration on get() cleans up tag indices.
        clock.advance_millis(100);
        assert_eq!(cache.get(&"k2"), None);
        assert_eq!(cache.tag_entry_count("tag-b"), 0);
        assert_eq!(cache.tag_entry_count("shared"), 0);
        assert_eq!(cache.tracked_tag_count(), 1); // only tag-c (k3 still awaiting purge)

        // 3. purge_expired() cleans up remaining expired tags.
        assert_eq!(cache.purge_expired(), 1);
        assert_eq!(cache.tracked_tag_count(), 0);
        assert_eq!(cache.stats().expirations, 2);

        // 4. invalidate_tag on an already-expired entry counts as expiration, not tag_invalidation.
        cache.insert_with_ttl_and_tags("k4", 4_u32, Some(Duration::from_millis(20)), ["ephemeral"]);
        clock.advance_millis(20);
        assert_eq!(cache.invalidate_tag("ephemeral"), 0);
        assert_eq!(cache.stats().tag_invalidations, 0);
        assert_eq!(cache.stats().expirations, 3);
        assert_eq!(cache.tracked_tag_count(), 0);

        // 5. clear() clears tag indices.
        cache.insert_with_tags("k5", 5_u32, ["cleanme"]);
        assert_eq!(cache.tracked_tag_count(), 1);
        cache.clear();
        assert_eq!(cache.tracked_tag_count(), 0);
        Ok(())
    }

    #[test]
    fn cache_aside_get_or_insert_with_and_try_get_or_insert_with_work_with_tags() -> Result<()> {
        let clock = ManualClock::new();
        let config = CacheConfig::new(8).with_default_ttl(Duration::from_secs(30));
        let cache = MemoryCache::with_clock(config, clock)?;
        let loader_calls = AtomicUsize::new(0);

        // Infallible get_or_insert_with populates on miss and skips loader on hit.
        let v1 = cache.get_or_insert_with(&"cfg:theme", || {
            loader_calls.fetch_add(1, Ordering::SeqCst);
            String::from("dark")
        });
        assert_eq!(v1, "dark");
        let v2 = cache.get_or_insert_with(&"cfg:theme", || {
            loader_calls.fetch_add(1, Ordering::SeqCst);
            String::from("light")
        });
        assert_eq!(v2, "dark");
        assert_eq!(loader_calls.load(Ordering::SeqCst), 1);

        // Tagged try_get_or_insert_with_tags caches on Ok, propagates Err without caching,
        // and invalidates cleanly via invalidate_tag.
        let user = cache.try_get_or_insert_with_tags(
            &"tenant:7:profile",
            ["profiles", "tenant:7"],
            || -> Result<String> {
                loader_calls.fetch_add(1, Ordering::SeqCst);
                Ok(String::from("profile-v1"))
            },
        )?;
        assert_eq!(user, "profile-v1");
        assert_eq!(loader_calls.load(Ordering::SeqCst), 2);

        let err_res = cache.try_get_or_insert_with(&"tenant:7:broken", || -> Result<String> {
            loader_calls.fetch_add(1, Ordering::SeqCst);
            Err(ForgeError::foundation(898, "db unavailable"))
        });
        assert!(err_res.is_err());
        assert_eq!(cache.get(&"tenant:7:broken"), None);

        // Invalidate tenant:7 -> subsequent cache-aside call recomputes.
        assert_eq!(cache.invalidate_tag("tenant:7"), 1);
        let refreshed =
            cache.get_or_insert_with_tags(&"tenant:7:profile", &["profiles", "tenant:7"], || {
                loader_calls.fetch_add(1, Ordering::SeqCst);
                String::from("profile-v2")
            });
        assert_eq!(refreshed, "profile-v2");
        assert_eq!(loader_calls.load(Ordering::SeqCst), 4);
        assert_eq!(cache.stats().tag_invalidations, 1);
        Ok(())
    }

    #[test]
    fn concurrent_tagged_inserts_and_invalidations_remain_consistent() -> Result<()> {
        let clock = ManualClock::new();
        let config = CacheConfig::new(64).with_default_ttl(Duration::from_millis(50));
        let cache = Arc::new(MemoryCache::with_clock(config, clock.clone())?);

        thread::scope(|scope| {
            for worker in 0_u32..4 {
                let cache_ref = Arc::clone(&cache);
                let clock_ref = clock.clone();
                scope.spawn(move || {
                    for step in 0_u32..150 {
                        let tenant = format!("tenant:{}", (worker + step) % 4);
                        let key = format!("k:{worker}:{step}");
                        cache_ref.insert_with_tags(key.clone(), step, [tenant.as_str(), "all"]);
                        let _ = cache_ref.get_or_insert_with(&key, || step);
                        if step % 15 == 0 {
                            let _ = cache_ref.invalidate_tag(&tenant);
                        }
                        if step % 30 == 0 {
                            clock_ref.advance_millis(10);
                            let _ = cache_ref.purge_expired();
                        }
                    }
                });
            }
        });

        assert!(cache.len() <= 64);
        cache.clear();
        assert!(cache.is_empty());
        assert_eq!(cache.tracked_tag_count(), 0);
        Ok(())
    }
}
