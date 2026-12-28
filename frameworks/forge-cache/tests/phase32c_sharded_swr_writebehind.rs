//! Phase 32C integration tests for `forge-cache`:
//! - Power-of-two `ShardedCache` with per-shard LRU, virtual-clock TTL,
//!   Stale-While-Revalidate (`get_or_revalidate_at` / `complete_refresh`), and
//!   lock-free aggregated atomic telemetry (`ShardedCacheStats`).
//! - `WriteBehindBuffer` key coalescing, bounded backpressure (`BufferFull`),
//!   and deterministic `flush_batch` with retry retention on flusher error.

#![forbid(unsafe_code)]

use std::sync::atomic::{AtomicUsize, Ordering};

use forge_cache::{
    ERR_CACHE_INVALID_CONFIG, ShardedCache, ShardedCacheConfig, SwrResult, WriteBehindBuffer,
    WriteBehindError, WriteEnqueueOutcome,
};
use forge_foundation::Result;

#[test]
fn sharded_cache_validates_config_and_enforces_swr_lifecycle_and_stats() -> Result<()> {
    // Reject non-power-of-two shard count, zero shard count, zero capacity, and soft > hard.
    for bad in [
        ShardedCacheConfig::new(0, 4),
        ShardedCacheConfig::new(3, 4),
        ShardedCacheConfig::new(4, 0),
        ShardedCacheConfig::new(4, 4).with_swr_ttls(200, 100),
    ] {
        let err = ShardedCache::<String, u64>::new(bad).err();
        assert!(err.is_some());
        if let Some(err) = err {
            assert_eq!(err.code(), ERR_CACHE_INVALID_CONFIG);
        }
    }

    let config = ShardedCacheConfig::new(4, 8).with_swr_ttls(100, 300);
    let cache: ShardedCache<String, String> = ShardedCache::new(config)?;
    assert_eq!(cache.shard_count(), 4);
    assert_eq!(cache.total_capacity(), 32);

    let load_calls = AtomicUsize::new(0);

    // t = 0ms: cache miss -> loader runs once.
    let first = cache.get_or_revalidate_at("profile:42".to_owned(), 0, || -> Result<String> {
        load_calls.fetch_add(1, Ordering::SeqCst);
        Ok("v1".to_owned())
    })?;
    assert_eq!(first, SwrResult::MissLoaded("v1".to_owned()));
    assert_eq!(load_calls.load(Ordering::SeqCst), 1);

    // t = 50ms (< soft 100ms): FreshHit without calling loader.
    let fresh = cache.get_or_revalidate_at("profile:42".to_owned(), 50, || -> Result<String> {
        load_calls.fetch_add(1, Ordering::SeqCst);
        Ok("should-not-run".to_owned())
    })?;
    assert_eq!(fresh, SwrResult::FreshHit("v1".to_owned()));
    assert!(fresh.is_fresh());
    assert_eq!(load_calls.load(Ordering::SeqCst), 1);

    // t = 150ms (between soft 100ms and hard 300ms): first caller gets StaleHit with needs_refresh = true.
    let stale_leader =
        cache.get_or_revalidate_at("profile:42".to_owned(), 150, || -> Result<String> {
            load_calls.fetch_add(1, Ordering::SeqCst);
            Ok("should-not-run".to_owned())
        })?;
    assert_eq!(
        stale_leader,
        SwrResult::StaleHit {
            value: "v1".to_owned(),
            needs_refresh: true,
        }
    );
    assert!(stale_leader.needs_refresh());

    // t = 160ms: second caller sees coalesced StaleHit with needs_refresh = false.
    let stale_follower =
        cache.get_or_revalidate_at("profile:42".to_owned(), 160, || -> Result<String> {
            load_calls.fetch_add(1, Ordering::SeqCst);
            Ok("should-not-run".to_owned())
        })?;
    assert_eq!(
        stale_follower,
        SwrResult::StaleHit {
            value: "v1".to_owned(),
            needs_refresh: false,
        }
    );
    assert!(stale_follower.is_stale());
    assert!(!stale_follower.needs_refresh());

    // Background refresh completes at t = 170ms -> resets soft=270ms, hard=470ms.
    cache.complete_refresh("profile:42".to_owned(), "v2".to_owned(), 170);

    // t = 220ms (< 270ms): FreshHit with updated "v2".
    let refreshed =
        cache.get_or_revalidate_at("profile:42".to_owned(), 220, || -> Result<String> {
            load_calls.fetch_add(1, Ordering::SeqCst);
            Ok("should-not-run".to_owned())
        })?;
    assert_eq!(refreshed, SwrResult::FreshHit("v2".to_owned()));

    // t = 500ms (>= hard 470ms): expired -> loader runs again and produces "v3".
    let after_hard =
        cache.get_or_revalidate_at("profile:42".to_owned(), 500, || -> Result<String> {
            load_calls.fetch_add(1, Ordering::SeqCst);
            Ok("v3".to_owned())
        })?;
    assert_eq!(after_hard, SwrResult::MissLoaded("v3".to_owned()));
    assert_eq!(load_calls.load(Ordering::SeqCst), 2);

    let stats = cache.stats();
    assert_eq!(stats.hits, 2);
    assert_eq!(stats.stale_hits, 2);
    assert_eq!(stats.misses, 2);
    assert_eq!(stats.expirations, 1);
    assert_eq!(stats.refreshes, 1);
    assert_eq!(stats.entry_count, 1);
    assert_eq!(stats.evictions, 0);
    Ok(())
}

#[test]
fn sharded_cache_enforces_per_shard_lru_eviction() -> Result<()> {
    // 1 shard with capacity 2 makes LRU eviction order 100% deterministic.
    let cache = ShardedCache::new(ShardedCacheConfig::new(1, 2))?;
    cache.insert_at("k1", 10_u32, 0);
    cache.insert_at("k2", 20_u32, 1);
    // Touch k1 -> k2 becomes LRU.
    assert_eq!(cache.get_at(&"k1", 2), Some(10));
    // Insert k3 -> evicts k2.
    cache.insert_at("k3", 30_u32, 3);

    assert_eq!(cache.get_at(&"k2", 4), None);
    assert_eq!(cache.get_at(&"k1", 4), Some(10));
    assert_eq!(cache.get_at(&"k3", 4), Some(30));

    let stats = cache.stats();
    assert_eq!(stats.evictions, 1);
    assert_eq!(stats.entry_count, 2);
    Ok(())
}

#[test]
fn write_behind_buffer_coalesces_applies_backpressure_and_retains_on_flush_error() {
    let invalid = WriteBehindBuffer::<String, u64>::new(0);
    assert!(matches!(invalid, Err(WriteBehindError::InvalidConfig(_))));

    let created = WriteBehindBuffer::<String, u64>::new(2);
    assert!(created.is_ok());
    let Ok(buffer) = created else {
        return;
    };

    // Rapid writes to the same key coalesce (last-write-wins).
    assert_eq!(
        buffer.enqueue_at("alpha".to_owned(), 1, 10),
        Ok(WriteEnqueueOutcome::Inserted)
    );
    assert_eq!(
        buffer.enqueue_at("alpha".to_owned(), 2, 11),
        Ok(WriteEnqueueOutcome::Coalesced)
    );
    assert_eq!(
        buffer.enqueue_at("beta".to_owned(), 100, 12),
        Ok(WriteEnqueueOutcome::Inserted)
    );
    assert_eq!(buffer.pending_len(), 2);

    // Buffer is full (2/2): new distinct key fails with explicit BufferFull backpressure.
    assert_eq!(
        buffer.enqueue_at("gamma".to_owned(), 999, 13),
        Err(WriteBehindError::BufferFull { capacity: 2 })
    );

    // Updating an already-buffered key still succeeds even when full!
    assert_eq!(
        buffer.enqueue_at("beta".to_owned(), 200, 14),
        Ok(WriteEnqueueOutcome::Coalesced)
    );
    assert_eq!(buffer.peek(&"alpha".to_owned()), Some(2));
    assert_eq!(buffer.peek(&"beta".to_owned()), Some(200));

    // Failing flush_batch retains all failed items in original FIFO order for retry.
    let failed: core::result::Result<_, &str> = buffer.flush_batch(2, |batch| {
        assert_eq!(batch, &[("alpha".to_owned(), 2), ("beta".to_owned(), 200)]);
        Err("transient backend outage")
    });
    assert_eq!(failed, Err("transient backend outage"));
    assert_eq!(buffer.pending_len(), 2);

    // Subsequent flush_batch(1, ...) drains "alpha" first, then "beta".
    let mut flushed_first = Vec::new();
    let report1 = buffer.flush_batch(1, |batch| -> core::result::Result<(), ()> {
        flushed_first.extend_from_slice(batch);
        Ok(())
    });
    assert!(report1.is_ok());
    assert_eq!(flushed_first, vec![("alpha".to_owned(), 2)]);
    if let Ok(r) = report1 {
        assert_eq!(r.flushed_keys, 1);
        assert_eq!(r.coalesced_writes_committed, 2);
        assert_eq!(r.remaining_keys, 1);
    }

    // Now there is room for "gamma".
    assert_eq!(
        buffer.enqueue_at("gamma".to_owned(), 300, 20),
        Ok(WriteEnqueueOutcome::Inserted)
    );

    let mut flushed_rest = Vec::new();
    let report2 = buffer.flush_batch(10, |batch| -> core::result::Result<(), ()> {
        flushed_rest.extend_from_slice(batch);
        Ok(())
    });
    assert!(report2.is_ok());
    assert_eq!(
        flushed_rest,
        vec![("beta".to_owned(), 200), ("gamma".to_owned(), 300)]
    );
    assert!(buffer.is_empty());

    let stats = buffer.stats();
    assert_eq!(stats.enqueued_writes, 5);
    assert_eq!(stats.coalesced_writes, 2);
    assert_eq!(stats.rejected_backpressure, 1);
    assert_eq!(stats.failed_flushes, 1);
    assert_eq!(stats.retried_entries, 2);
    assert_eq!(stats.flush_batches, 2);
    assert_eq!(stats.flushed_entries, 3);
    assert_eq!(stats.pending_keys, 0);
}
