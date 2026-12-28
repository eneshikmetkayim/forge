//! Lock-striped sharded in-memory LRU cache with virtual-clock TTL and
//! Stale-While-Revalidate (SWR) semantics.
//!
//! [`ShardedCache`] partitions keys deterministically across a power-of-two
//! number of independent shards, each with its own bounded O(1) LRU ring,
//! virtual-clock soft/hard TTL tracking, refresh coalescing flag, and
//! lock-free atomic telemetry counters aggregated by [`ShardedCache::stats`].

use core::hash::{Hash, Hasher};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Mutex, PoisonError};

use forge_foundation::{ForgeError, Result};
use serde::{Deserialize, Serialize};

use crate::ERR_CACHE_INVALID_CONFIG;

/// Configuration for [`ShardedCache`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShardedCacheConfig {
    /// Number of independent lock-striped shards (must be a non-zero power of 2).
    pub shard_count: usize,
    /// Maximum number of live entries retained in each individual shard before
    /// per-shard LRU eviction occurs (must be `>= 1`).
    pub max_entries_per_shard: usize,
    /// Optional soft TTL (in milliseconds) after which lookups return
    /// [`SwrResult::StaleHit`] while remaining within `hard_ttl_ms`.
    pub soft_ttl_ms: Option<u64>,
    /// Optional hard TTL (in milliseconds) after which entries expire completely
    /// and trigger a fresh load.
    pub hard_ttl_ms: Option<u64>,
}

impl ShardedCacheConfig {
    /// Creates a [`ShardedCacheConfig`] with `shard_count` shards and
    /// `max_entries_per_shard` capacity per shard (no default TTL).
    pub const fn new(shard_count: usize, max_entries_per_shard: usize) -> Self {
        Self {
            shard_count,
            max_entries_per_shard,
            soft_ttl_ms: None,
            hard_ttl_ms: None,
        }
    }

    /// Configures soft (freshness) and hard (expiration) virtual-clock TTLs in
    /// milliseconds for Stale-While-Revalidate (SWR) behavior.
    #[must_use]
    pub const fn with_swr_ttls(mut self, soft_ttl_ms: u64, hard_ttl_ms: u64) -> Self {
        self.soft_ttl_ms = Some(soft_ttl_ms);
        self.hard_ttl_ms = Some(hard_ttl_ms);
        self
    }

    /// Configures a hard TTL without a separate stale window (`soft_ttl == hard_ttl`).
    #[must_use]
    pub const fn with_hard_ttl_ms(mut self, hard_ttl_ms: u64) -> Self {
        self.soft_ttl_ms = None;
        self.hard_ttl_ms = Some(hard_ttl_ms);
        self
    }

    /// Validates configuration invariants.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_CACHE_INVALID_CONFIG`] if:
    /// - `shard_count` is `0` or not a power of two.
    /// - `max_entries_per_shard` is `0`.
    /// - Both `soft_ttl_ms` and `hard_ttl_ms` are set and `soft_ttl_ms > hard_ttl_ms`.
    pub fn validate(&self) -> Result<()> {
        if self.shard_count == 0 || !self.shard_count.is_power_of_two() {
            return Err(ForgeError::new(
                ERR_CACHE_INVALID_CONFIG,
                format!(
                    "ShardedCacheConfig::shard_count must be a non-zero power of two, got {}",
                    self.shard_count
                ),
            ));
        }
        if self.max_entries_per_shard == 0 {
            return Err(ForgeError::new(
                ERR_CACHE_INVALID_CONFIG,
                "ShardedCacheConfig::max_entries_per_shard must be greater than zero",
            ));
        }
        if let (Some(soft), Some(hard)) = (self.soft_ttl_ms, self.hard_ttl_ms)
            && soft > hard
        {
            return Err(ForgeError::new(
                ERR_CACHE_INVALID_CONFIG,
                format!(
                    "ShardedCacheConfig::soft_ttl_ms ({soft}) cannot exceed hard_ttl_ms ({hard})"
                ),
            ));
        }
        Ok(())
    }
}

/// Outcome returned by [`ShardedCache::get_or_revalidate_at`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SwrResult<V> {
    /// Entry was present and within its soft TTL (fresh).
    FreshHit(V),
    /// Entry exceeded its soft TTL but is still within its hard TTL.
    StaleHit {
        /// Stale cached value returned immediately to the caller.
        value: V,
        /// `true` for the single caller selected to initiate an asynchronous
        /// refresh via [`ShardedCache::complete_refresh`]; `false` when another
        /// refresh for the same key is already in flight.
        needs_refresh: bool,
    },
    /// Entry was absent or past its hard TTL, so the loader computed and stored it.
    MissLoaded(V),
}

impl<V> SwrResult<V> {
    /// Returns a shared reference to the resolved value.
    pub const fn value(&self) -> &V {
        match self {
            Self::FreshHit(v) | Self::StaleHit { value: v, .. } | Self::MissLoaded(v) => v,
        }
    }

    /// Consumes this result and returns the inner value.
    pub fn into_value(self) -> V {
        match self {
            Self::FreshHit(v) | Self::StaleHit { value: v, .. } | Self::MissLoaded(v) => v,
        }
    }

    /// Returns `true` for [`Self::FreshHit`].
    pub const fn is_fresh(&self) -> bool {
        matches!(self, Self::FreshHit(_))
    }

    /// Returns `true` for [`Self::StaleHit`].
    pub const fn is_stale(&self) -> bool {
        matches!(self, Self::StaleHit { .. })
    }

    /// Returns `true` when this lookup is a [`Self::StaleHit`] with `needs_refresh == true`.
    pub const fn needs_refresh(&self) -> bool {
        matches!(
            self,
            Self::StaleHit {
                needs_refresh: true,
                ..
            }
        )
    }
}

/// Lock-free atomic telemetry snapshot aggregated across all shards of a
/// [`ShardedCache`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShardedCacheStats {
    /// Number of fresh (within soft TTL) cache hits.
    pub hits: u64,
    /// Number of stale-while-revalidate hits (between soft TTL and hard TTL).
    pub stale_hits: u64,
    /// Number of cache misses (key absent or past hard TTL).
    pub misses: u64,
    /// Number of live entries evicted due to per-shard LRU capacity limits.
    pub evictions: u64,
    /// Number of entries removed due to hard-TTL expiration.
    pub expirations: u64,
    /// Number of background refreshes completed via [`ShardedCache::complete_refresh`].
    pub refreshes: u64,
    /// Current total number of entries stored across all shards.
    pub entry_count: usize,
}

#[derive(Debug)]
struct ShardNode<K, V> {
    key: K,
    value: V,
    soft_expires_at_ms: Option<u64>,
    hard_expires_at_ms: Option<u64>,
    refresh_in_flight: bool,
    prev: Option<usize>,
    next: Option<usize>,
}

#[derive(Debug)]
struct ShardState<K, V> {
    max_entries: usize,
    map: HashMap<K, usize>,
    nodes: Vec<Option<ShardNode<K, V>>>,
    free_indices: Vec<usize>,
    head: Option<usize>,
    tail: Option<usize>,
}

impl<K, V> ShardState<K, V>
where
    K: Eq + Hash + Clone,
{
    fn new(max_entries: usize) -> Self {
        Self {
            max_entries,
            map: HashMap::new(),
            nodes: Vec::new(),
            free_indices: Vec::new(),
            head: None,
            tail: None,
        }
    }

    fn is_hard_expired(hard_expires_at_ms: Option<u64>, now_ms: u64) -> bool {
        hard_expires_at_ms.is_some_and(|deadline| now_ms >= deadline)
    }

    fn is_soft_expired(soft_expires_at_ms: Option<u64>, now_ms: u64) -> bool {
        soft_expires_at_ms.is_some_and(|deadline| now_ms >= deadline)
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

    fn remove_node(&mut self, idx: usize) -> Option<ShardNode<K, V>> {
        self.unlink(idx);
        let removed = self.nodes.get_mut(idx).and_then(Option::take)?;
        self.map.remove(&removed.key);
        self.free_indices.push(idx);
        Some(removed)
    }

    fn alloc_node(&mut self, node: ShardNode<K, V>) -> usize {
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

    fn purge_expired_at(&mut self, now_ms: u64) -> usize {
        let expired: Vec<usize> = self
            .nodes
            .iter()
            .enumerate()
            .filter_map(|(idx, slot)| {
                slot.as_ref()
                    .filter(|node| Self::is_hard_expired(node.hard_expires_at_ms, now_ms))
                    .map(|_| idx)
            })
            .collect();

        let count = expired.len();
        for idx in expired {
            let _ = self.remove_node(idx);
        }
        count
    }

    fn insert_at(
        &mut self,
        key: K,
        value: V,
        soft_ttl_ms: Option<u64>,
        hard_ttl_ms: Option<u64>,
        now_ms: u64,
    ) -> InsertDelta {
        let soft_expires_at_ms = soft_ttl_ms.map(|d| now_ms.saturating_add(d));
        let hard_expires_at_ms = hard_ttl_ms.map(|d| now_ms.saturating_add(d));

        if Self::is_hard_expired(hard_expires_at_ms, now_ms) {
            if let Some(&existing_idx) = self.map.get(&key) {
                let _ = self.remove_node(existing_idx);
            }
            return InsertDelta {
                evictions: 0,
                expirations: 1,
            };
        }

        if let Some(&existing_idx) = self.map.get(&key) {
            if let Some(node) = self.nodes.get_mut(existing_idx).and_then(Option::as_mut) {
                node.value = value;
                node.soft_expires_at_ms = soft_expires_at_ms;
                node.hard_expires_at_ms = hard_expires_at_ms;
                node.refresh_in_flight = false;
            }
            self.move_to_front(existing_idx);
            return InsertDelta::default();
        }

        let mut expirations = 0_u64;
        if self.map.len() >= self.max_entries {
            let purged = self.purge_expired_at(now_ms);
            expirations = expirations.saturating_add(u64::try_from(purged).unwrap_or(u64::MAX));
        }

        let mut evictions = 0_u64;
        while self.map.len() >= self.max_entries {
            if let Some(lru_idx) = self.tail {
                let _ = self.remove_node(lru_idx);
                evictions = evictions.saturating_add(1);
            } else {
                break;
            }
        }

        let idx = self.alloc_node(ShardNode {
            key: key.clone(),
            value,
            soft_expires_at_ms,
            hard_expires_at_ms,
            refresh_in_flight: false,
            prev: None,
            next: None,
        });
        self.map.insert(key, idx);
        self.push_front(idx);

        InsertDelta {
            evictions,
            expirations,
        }
    }
}

#[derive(Clone, Copy, Default)]
struct InsertDelta {
    evictions: u64,
    expirations: u64,
}

#[derive(Debug, Default)]
struct ShardCounters {
    hits: AtomicU64,
    stale_hits: AtomicU64,
    misses: AtomicU64,
    evictions: AtomicU64,
    expirations: AtomicU64,
    refreshes: AtomicU64,
    entry_count: AtomicUsize,
}

#[derive(Debug)]
struct CacheShard<K, V> {
    state: Mutex<ShardState<K, V>>,
    counters: ShardCounters,
}

impl<K, V> CacheShard<K, V>
where
    K: Eq + Hash + Clone,
{
    fn new(max_entries: usize) -> Self {
        Self {
            state: Mutex::new(ShardState::new(max_entries)),
            counters: ShardCounters::default(),
        }
    }

    fn lock_state(&self) -> std::sync::MutexGuard<'_, ShardState<K, V>> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn record_delta(&self, delta: InsertDelta, current_len: usize) {
        if delta.evictions > 0 {
            self.counters
                .evictions
                .fetch_add(delta.evictions, Ordering::Relaxed);
        }
        if delta.expirations > 0 {
            self.counters
                .expirations
                .fetch_add(delta.expirations, Ordering::Relaxed);
        }
        self.counters
            .entry_count
            .store(current_len, Ordering::Relaxed);
    }
}

/// Lock-striped, power-of-two sharded bounded LRU cache with virtual-clock TTL
/// and Stale-While-Revalidate (SWR) support.
#[derive(Debug)]
pub struct ShardedCache<K, V> {
    shards: Vec<CacheShard<K, V>>,
    shard_mask: usize,
    soft_ttl_ms: Option<u64>,
    hard_ttl_ms: Option<u64>,
    max_entries_per_shard: usize,
}

impl<K, V> ShardedCache<K, V>
where
    K: Eq + Hash + Clone,
{
    /// Creates a new [`ShardedCache`] validated against `config`.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_CACHE_INVALID_CONFIG`] if `config` fails validation.
    pub fn new(config: ShardedCacheConfig) -> Result<Self> {
        config.validate()?;
        let mut shards = Vec::with_capacity(config.shard_count);
        for _ in 0..config.shard_count {
            shards.push(CacheShard::new(config.max_entries_per_shard));
        }
        Ok(Self {
            shards,
            shard_mask: config.shard_count - 1,
            soft_ttl_ms: config.soft_ttl_ms,
            hard_ttl_ms: config.hard_ttl_ms,
            max_entries_per_shard: config.max_entries_per_shard,
        })
    }

    /// Returns the number of configured shards (always a power of 2).
    pub fn shard_count(&self) -> usize {
        self.shards.len()
    }

    /// Returns the total configured capacity across all shards.
    pub fn total_capacity(&self) -> usize {
        self.shards.len().saturating_mul(self.max_entries_per_shard)
    }

    /// Returns the deterministic shard index assigned to `key`.
    pub fn shard_index(&self, key: &K) -> usize {
        let mut hasher = DeterministicFnv1aHasher::new();
        key.hash(&mut hasher);
        #[allow(clippy::cast_possible_truncation)]
        let hash_usize = hasher.finish() as usize;
        hash_usize & self.shard_mask
    }

    /// Inserts `(key, value)` at virtual timestamp `now_ms` using the cache's
    /// configured soft and hard TTLs.
    pub fn insert_at(&self, key: K, value: V, now_ms: u64) {
        self.insert_with_ttls_at(key, value, self.soft_ttl_ms, self.hard_ttl_ms, now_ms);
    }

    /// Inserts `(key, value)` at virtual timestamp `now_ms` with explicit
    /// per-entry soft and hard TTL overrides.
    pub fn insert_with_ttls_at(
        &self,
        key: K,
        value: V,
        soft_ttl_ms: Option<u64>,
        hard_ttl_ms: Option<u64>,
        now_ms: u64,
    ) {
        let shard = self.shard_for(&key);
        let mut guard = shard.lock_state();
        let delta = guard.insert_at(key, value, soft_ttl_ms, hard_ttl_ms, now_ms);
        let len = guard.map.len();
        drop(guard);
        shard.record_delta(delta, len);
    }

    /// Looks up `key` at virtual timestamp `now_ms`, returning a cloned value if
    /// present and not past its hard TTL (both fresh and stale entries return `Some`).
    pub fn get_at(&self, key: &K, now_ms: u64) -> Option<V>
    where
        V: Clone,
    {
        let shard = self.shard_for(key);
        let mut guard = shard.lock_state();
        let Some(&idx) = guard.map.get(key) else {
            shard.counters.misses.fetch_add(1, Ordering::Relaxed);
            return None;
        };

        let (hard_expired, soft_expired) =
            guard
                .nodes
                .get(idx)
                .and_then(Option::as_ref)
                .map_or((true, false), |node| {
                    (
                        ShardState::<K, V>::is_hard_expired(node.hard_expires_at_ms, now_ms),
                        ShardState::<K, V>::is_soft_expired(node.soft_expires_at_ms, now_ms),
                    )
                });

        if hard_expired {
            let _ = guard.remove_node(idx);
            let len = guard.map.len();
            drop(guard);
            shard.counters.expirations.fetch_add(1, Ordering::Relaxed);
            shard.counters.misses.fetch_add(1, Ordering::Relaxed);
            shard.counters.entry_count.store(len, Ordering::Relaxed);
            return None;
        }

        guard.move_to_front(idx);
        let val = guard
            .nodes
            .get(idx)
            .and_then(Option::as_ref)
            .map(|node| node.value.clone());
        drop(guard);

        if val.is_some() {
            if soft_expired {
                shard.counters.stale_hits.fetch_add(1, Ordering::Relaxed);
            } else {
                shard.counters.hits.fetch_add(1, Ordering::Relaxed);
            }
        }
        val
    }

    /// Stale-While-Revalidate lookup at virtual timestamp `now_ms`:
    ///
    /// - Returns [`SwrResult::FreshHit`] when `key` is within its soft TTL.
    /// - Returns [`SwrResult::StaleHit`] when `key` is past its soft TTL but
    ///   within its hard TTL; `needs_refresh` is `true` for the first caller and
    ///   `false` for subsequent callers until [`Self::complete_refresh`] or
    ///   [`Self::abort_refresh`] runs.
    /// - Invokes `loader` outside the shard lock on absence or hard expiration,
    ///   stores the loaded value at `now_ms`, and returns [`SwrResult::MissLoaded`].
    ///
    /// # Errors
    ///
    /// Propagates any error returned by `loader` without modifying the cache.
    pub fn get_or_revalidate_at<E, F>(
        &self,
        key: K,
        now_ms: u64,
        loader: F,
    ) -> core::result::Result<SwrResult<V>, E>
    where
        V: Clone,
        F: FnOnce() -> core::result::Result<V, E>,
    {
        let shard = self.shard_for(&key);
        {
            let mut guard = shard.lock_state();
            if let Some(&idx) = guard.map.get(&key) {
                let (hard_expired, soft_expired) = guard
                    .nodes
                    .get(idx)
                    .and_then(Option::as_ref)
                    .map_or((true, false), |node| {
                        (
                            ShardState::<K, V>::is_hard_expired(node.hard_expires_at_ms, now_ms),
                            ShardState::<K, V>::is_soft_expired(node.soft_expires_at_ms, now_ms),
                        )
                    });

                if hard_expired {
                    let _ = guard.remove_node(idx);
                    let len = guard.map.len();
                    drop(guard);
                    shard.counters.expirations.fetch_add(1, Ordering::Relaxed);
                    shard.counters.misses.fetch_add(1, Ordering::Relaxed);
                    shard.counters.entry_count.store(len, Ordering::Relaxed);
                } else {
                    guard.move_to_front(idx);
                    if soft_expired {
                        let result =
                            guard
                                .nodes
                                .get_mut(idx)
                                .and_then(Option::as_mut)
                                .map(|node| {
                                    let needs_refresh = !node.refresh_in_flight;
                                    if needs_refresh {
                                        node.refresh_in_flight = true;
                                    }
                                    (node.value.clone(), needs_refresh)
                                });
                        drop(guard);
                        if let Some((value, needs_refresh)) = result {
                            shard.counters.stale_hits.fetch_add(1, Ordering::Relaxed);
                            return Ok(SwrResult::StaleHit {
                                value,
                                needs_refresh,
                            });
                        }
                    } else if let Some(value) = guard
                        .nodes
                        .get(idx)
                        .and_then(Option::as_ref)
                        .map(|node| node.value.clone())
                    {
                        drop(guard);
                        shard.counters.hits.fetch_add(1, Ordering::Relaxed);
                        return Ok(SwrResult::FreshHit(value));
                    }
                }
            } else {
                drop(guard);
                shard.counters.misses.fetch_add(1, Ordering::Relaxed);
            }
        }

        let fresh_value = loader()?;
        self.insert_at(key, fresh_value.clone(), now_ms);
        Ok(SwrResult::MissLoaded(fresh_value))
    }

    /// Completes an asynchronous Stale-While-Revalidate refresh for `key` at
    /// virtual timestamp `now_ms`, replacing the cached value, resetting its
    /// soft/hard TTL windows, clearing the in-flight refresh flag, and
    /// incrementing [`ShardedCacheStats::refreshes`].
    pub fn complete_refresh(&self, key: K, value: V, now_ms: u64) {
        let shard = self.shard_for(&key);
        let mut guard = shard.lock_state();
        let delta = guard.insert_at(key, value, self.soft_ttl_ms, self.hard_ttl_ms, now_ms);
        let len = guard.map.len();
        drop(guard);
        shard.record_delta(delta, len);
        shard.counters.refreshes.fetch_add(1, Ordering::Relaxed);
    }

    /// Clears the in-flight refresh flag for `key` after a failed background
    /// refresh attempt so the next stale lookup can trigger a retry.
    pub fn abort_refresh(&self, key: &K) {
        let shard = self.shard_for(key);
        let mut guard = shard.lock_state();
        if let Some(&idx) = guard.map.get(key)
            && let Some(node) = guard.nodes.get_mut(idx).and_then(Option::as_mut)
        {
            node.refresh_in_flight = false;
        }
    }

    /// Removes `key` from its shard at `now_ms`, returning its value if present
    /// and not hard-expired.
    pub fn remove_at(&self, key: &K, now_ms: u64) -> Option<V> {
        let shard = self.shard_for(key);
        let mut guard = shard.lock_state();
        let idx = *guard.map.get(key)?;
        let removed = guard.remove_node(idx)?;
        let len = guard.map.len();
        drop(guard);
        shard.counters.entry_count.store(len, Ordering::Relaxed);
        if ShardState::<K, V>::is_hard_expired(removed.hard_expires_at_ms, now_ms) {
            shard.counters.expirations.fetch_add(1, Ordering::Relaxed);
            None
        } else {
            Some(removed.value)
        }
    }

    /// Actively sweeps all hard-expired entries across every shard at `now_ms`,
    /// returning the total number of purged entries.
    pub fn purge_expired_at(&self, now_ms: u64) -> usize {
        let mut total_purged = 0_usize;
        for shard in &self.shards {
            let mut guard = shard.lock_state();
            let purged = guard.purge_expired_at(now_ms);
            let len = guard.map.len();
            drop(guard);
            if purged > 0 {
                shard
                    .counters
                    .expirations
                    .fetch_add(u64::try_from(purged).unwrap_or(u64::MAX), Ordering::Relaxed);
                shard.counters.entry_count.store(len, Ordering::Relaxed);
                total_purged += purged;
            }
        }
        total_purged
    }

    /// Returns a lock-free atomic telemetry snapshot aggregated across all shards.
    pub fn stats(&self) -> ShardedCacheStats {
        let mut agg = ShardedCacheStats::default();
        for shard in &self.shards {
            let c = &shard.counters;
            agg.hits = agg.hits.saturating_add(c.hits.load(Ordering::Relaxed));
            agg.stale_hits = agg
                .stale_hits
                .saturating_add(c.stale_hits.load(Ordering::Relaxed));
            agg.misses = agg.misses.saturating_add(c.misses.load(Ordering::Relaxed));
            agg.evictions = agg
                .evictions
                .saturating_add(c.evictions.load(Ordering::Relaxed));
            agg.expirations = agg
                .expirations
                .saturating_add(c.expirations.load(Ordering::Relaxed));
            agg.refreshes = agg
                .refreshes
                .saturating_add(c.refreshes.load(Ordering::Relaxed));
            agg.entry_count = agg
                .entry_count
                .saturating_add(c.entry_count.load(Ordering::Relaxed));
        }
        agg
    }

    /// Returns the total number of entries currently stored across all shards.
    pub fn len(&self) -> usize {
        self.stats().entry_count
    }

    /// Returns `true` if no entries are currently stored in any shard.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn shard_for(&self, key: &K) -> &CacheShard<K, V> {
        let idx = self.shard_index(key);
        &self.shards[idx]
    }
}

/// Deterministic 64-bit FNV-1a hasher used for reproducible shard routing.
struct DeterministicFnv1aHasher {
    state: u64,
}

impl DeterministicFnv1aHasher {
    const OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
    const PRIME: u64 = 0x0100_0000_01b3;

    const fn new() -> Self {
        Self {
            state: Self::OFFSET_BASIS,
        }
    }
}

impl Hasher for DeterministicFnv1aHasher {
    fn finish(&self) -> u64 {
        self.state
    }

    fn write(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            self.state ^= u64::from(byte);
            self.state = self.state.wrapping_mul(Self::PRIME);
        }
    }
}
