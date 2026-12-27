//! Phase 25B integration tests for [`forge_cache::SingleflightGroup`] and CRC32 snapshots.

#![forbid(unsafe_code)]

use core::time::Duration;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, mpsc};
use std::thread;

use forge_cache::{
    CacheConfig, ERR_CACHE_SINGLEFLIGHT_PANICKED, ERR_CACHE_SNAPSHOT_CORRUPT, ForgeCache,
    ManualClock, SNAPSHOT_MAGIC, SingleflightGroup, ieee_crc32,
};
use forge_foundation::{ForgeError, Result};

#[test]
fn singleflight_eight_thread_cache_miss_storm_executes_loader_exactly_once() -> Result<()> {
    let clock = ManualClock::new();
    let config = CacheConfig::new(16).with_default_ttl(Duration::from_secs(60));
    let cache = Arc::new(ForgeCache::<String, String, _>::with_clock(config, clock)?);
    let loader_calls = Arc::new(AtomicUsize::new(0));
    let barrier = Arc::new(Barrier::new(8));

    let mut handles = Vec::with_capacity(8);
    for _ in 0..8 {
        let cache_ref = Arc::clone(&cache);
        let calls_ref = Arc::clone(&loader_calls);
        let barrier_ref = Arc::clone(&barrier);
        handles.push(thread::spawn(move || -> Result<String> {
            barrier_ref.wait();
            cache_ref.get_or_load_coalesced(&String::from("hot:product:7"), || {
                calls_ref.fetch_add(1, Ordering::SeqCst);
                // Wait until all 7 sibling threads have coalesced onto this flight.
                while cache_ref.singleflight_stats().coalesced_waiters < 7 {
                    thread::yield_now();
                }
                Ok(String::from("payload-v1"))
            })
        }));
    }

    for handle in handles {
        let val = handle
            .join()
            .map_err(|_| ForgeError::foundation(891, "storm worker thread panicked"))??;
        assert_eq!(val, "payload-v1");
    }

    assert_eq!(loader_calls.load(Ordering::SeqCst), 1);
    let sf_stats = cache.singleflight_stats();
    assert_eq!(sf_stats.leader_executions, 1);
    assert_eq!(sf_stats.coalesced_waiters, 7);
    assert_eq!(sf_stats.leader_panics, 0);

    // Subsequent call hits cache without touching singleflight or loader.
    let cached = cache.get_or_load_coalesced(&String::from("hot:product:7"), || {
        loader_calls.fetch_add(1, Ordering::SeqCst);
        Ok(String::from("should-not-load"))
    })?;
    assert_eq!(cached, "payload-v1");
    assert_eq!(loader_calls.load(Ordering::SeqCst), 1);
    Ok(())
}

#[test]
fn singleflight_panic_safety_wakes_all_waiters_and_cleans_in_flight_slot() -> Result<()> {
    let group = Arc::new(SingleflightGroup::<String, String>::new());
    let (leader_entered_tx, leader_entered_rx) = mpsc::channel::<()>();

    let g_leader = Arc::clone(&group);
    let leader_handle = thread::spawn(move || {
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = g_leader.execute(String::from("panic:key"), || -> Result<String> {
                let _ = leader_entered_tx.send(());
                while g_leader.stats().coalesced_waiters < 3 {
                    thread::yield_now();
                }
                std::panic::resume_unwind(Box::new("simulated loader panic"));
            });
        }))
    });

    // Wait until leader has registered the in-flight slot before launching waiters.
    let _ = leader_entered_rx.recv();

    let mut waiter_handles = Vec::with_capacity(3);
    for _ in 0..3 {
        let g_waiter = Arc::clone(&group);
        waiter_handles.push(thread::spawn(move || {
            g_waiter.execute(String::from("panic:key"), || {
                Ok(String::from("should-not-run"))
            })
        }));
    }

    // Leader caught its own panic cleanly.
    let leader_unwind = leader_handle
        .join()
        .map_err(|_| ForgeError::foundation(892, "leader join failed"))?;
    assert!(leader_unwind.is_err());

    // Every coalesced waiter MUST wake up with ERR_CACHE_SINGLEFLIGHT_PANICKED (zero deadlock).
    for handle in waiter_handles {
        let waiter_result = handle
            .join()
            .map_err(|_| ForgeError::foundation(893, "waiter join failed"))?;
        let err = waiter_result.err();
        assert!(err.is_some());
        if let Some(err) = err {
            assert_eq!(err.code(), ERR_CACHE_SINGLEFLIGHT_PANICKED);
        }
    }

    assert_eq!(group.in_flight_count(), 0);
    assert_eq!(group.stats().leader_panics, 1);

    // Key is cleanly reusable after leader panic.
    let recovered = group.execute(String::from("panic:key"), || Ok(String::from("recovered")))?;
    assert_eq!(recovered, "recovered");
    Ok(())
}

#[test]
fn cache_snapshot_atomic_file_roundtrip_preserves_remaining_ttls_tags_and_rejects_corruption()
-> Result<()> {
    let clock_src = ManualClock::at_millis(10_000);
    let src_cache = ForgeCache::<String, String, _>::with_clock(
        CacheConfig::new(16).with_default_ttl(Duration::from_millis(500)),
        clock_src.clone(),
    )?;

    src_cache.insert_with_ttl_and_tags(
        String::from("session:expired"),
        String::from("gone"),
        Some(Duration::from_millis(100)),
        ["sessions"],
    );
    src_cache.insert_with_ttl_and_tags(
        String::from("user:1"),
        String::from("alice"),
        Some(Duration::from_millis(400)),
        ["users", "tenant:alpha"],
    );
    src_cache.insert_with_ttl_and_tags(
        String::from("config:global"),
        String::from("v3"),
        None,
        ["config"],
    );

    // Advance 150ms: `session:expired` is now expired; `user:1` has 250ms left; `config:global` never expires.
    clock_src.advance_millis(150);

    let temp_dir = std::env::temp_dir().join(format!("forge_cache_p25b_{}", std::process::id()));
    std::fs::create_dir_all(&temp_dir)
        .map_err(|err| ForgeError::foundation(894, "create temp dir failed").with_source(err))?;
    let snapshot_path = temp_dir.join("state.fgcs");

    let saved = src_cache.save_snapshot_file(&snapshot_path)?;
    assert_eq!(saved.entry_count, 2);
    assert!(saved.byte_len >= 16);

    let raw_bytes = std::fs::read(&snapshot_path)
        .map_err(|err| ForgeError::foundation(895, "read snapshot failed").with_source(err))?;
    assert_eq!(&raw_bytes[0..4], SNAPSHOT_MAGIC.as_slice());

    // Load into a fresh cache on a separate clock starting at t=50_000ms.
    let clock_dst = ManualClock::at_millis(50_000);
    let dst_cache =
        ForgeCache::<String, String, _>::with_clock(CacheConfig::new(16), clock_dst.clone())?;

    let loaded = dst_cache.load_snapshot_file(&snapshot_path)?;
    assert_eq!(loaded.entry_count, 2);
    assert_eq!(loaded.crc32, saved.crc32);
    assert_eq!(dst_cache.get(&String::from("session:expired")), None);
    assert_eq!(
        dst_cache.get(&String::from("user:1")),
        Some(String::from("alice"))
    );
    assert_eq!(
        dst_cache.get(&String::from("config:global")),
        Some(String::from("v3"))
    );

    // Verify tag metadata survived snapshot round-trip.
    assert_eq!(dst_cache.tag_entry_count("users"), 1);
    assert_eq!(dst_cache.tag_entry_count("tenant:alpha"), 1);
    assert_eq!(dst_cache.tag_entry_count("config"), 1);

    // Verify remaining TTL (250ms) survived faithfully.
    clock_dst.advance_millis(249);
    assert_eq!(
        dst_cache.get(&String::from("user:1")),
        Some(String::from("alice"))
    );
    clock_dst.advance_millis(1);
    assert_eq!(dst_cache.get(&String::from("user:1")), None);
    assert_eq!(
        dst_cache.get(&String::from("config:global")),
        Some(String::from("v3"))
    );

    // Verify tag invalidation works on restored entries.
    assert_eq!(dst_cache.invalidate_tag("config"), 1);
    assert_eq!(dst_cache.get(&String::from("config:global")), None);

    let _ = std::fs::remove_file(&snapshot_path);
    let _ = std::fs::remove_dir(&temp_dir);
    Ok(())
}

#[test]
fn cache_snapshot_rejects_truncated_corrupted_and_invalid_payloads_without_mutating_state()
-> Result<()> {
    let clock = ManualClock::at_millis(1_000);
    let src = ForgeCache::<String, String, _>::with_clock(CacheConfig::new(8), clock.clone())?;
    src.insert_with_tags(String::from("k1"), String::from("v1"), ["t1"]);
    let raw_bytes = src.export_snapshot_bytes()?;

    let dst = ForgeCache::<String, String, _>::with_clock(CacheConfig::new(8), clock)?;
    dst.insert(String::from("sentinel"), String::from("must-survive"));

    // 1. Truncated buffer.
    let truncated = &raw_bytes[..raw_bytes.len() - 5];
    assert_eq!(
        dst.import_snapshot_bytes(truncated).err().map(|e| e.code()),
        Some(ERR_CACHE_SNAPSHOT_CORRUPT)
    );

    // 2. Single-bit flip (CRC32 mismatch).
    let mut bit_flipped = raw_bytes.clone();
    bit_flipped[12] ^= 0x01;
    assert_eq!(
        dst.import_snapshot_bytes(&bit_flipped)
            .err()
            .map(|e| e.code()),
        Some(ERR_CACHE_SNAPSHOT_CORRUPT)
    );

    // 3. Invalid magic bytes.
    let mut bad_magic = raw_bytes.clone();
    bad_magic[0] = b'X';
    assert_eq!(
        dst.import_snapshot_bytes(&bad_magic)
            .err()
            .map(|e| e.code()),
        Some(ERR_CACHE_SNAPSHOT_CORRUPT)
    );

    // 4. Unsupported version (even with recomputed CRC32).
    let mut bad_version = raw_bytes[..raw_bytes.len() - 4].to_vec();
    bad_version[4] = 2;
    bad_version[5] = 0;
    let bad_ver_crc = ieee_crc32(&bad_version);
    bad_version.extend_from_slice(&bad_ver_crc.to_le_bytes());
    assert_eq!(
        dst.import_snapshot_bytes(&bad_version)
            .err()
            .map(|e| e.code()),
        Some(ERR_CACHE_SNAPSHOT_CORRUPT)
    );

    // 5. Trailing garbage bytes (even with recomputed CRC32).
    let mut trailing = raw_bytes[..raw_bytes.len() - 4].to_vec();
    trailing.push(0xAA);
    let trailing_crc = ieee_crc32(&trailing);
    trailing.extend_from_slice(&trailing_crc.to_le_bytes());
    assert_eq!(
        dst.import_snapshot_bytes(&trailing).err().map(|e| e.code()),
        Some(ERR_CACHE_SNAPSHOT_CORRUPT)
    );

    // Existing cache entry MUST remain completely intact after all failed imports.
    assert_eq!(
        dst.get(&String::from("sentinel")),
        Some(String::from("must-survive"))
    );
    assert_eq!(dst.len(), 1);
    Ok(())
}

#[test]
fn singleflight_coalesces_loader_error_across_concurrent_waiters_and_supports_tags() -> Result<()> {
    let clock = ManualClock::new();
    let cache = Arc::new(ForgeCache::<String, String, _>::with_clock(
        CacheConfig::new(8),
        clock,
    )?);
    let loader_calls = Arc::new(AtomicUsize::new(0));
    let barrier = Arc::new(Barrier::new(4));

    let mut handles = Vec::with_capacity(4);
    for _ in 0..4 {
        let cache_ref = Arc::clone(&cache);
        let calls_ref = Arc::clone(&loader_calls);
        let barrier_ref = Arc::clone(&barrier);
        handles.push(thread::spawn(move || -> Result<String> {
            barrier_ref.wait();
            cache_ref.get_or_load_coalesced(&String::from("err:key"), || {
                calls_ref.fetch_add(1, Ordering::SeqCst);
                while cache_ref.singleflight_stats().coalesced_waiters < 3 {
                    thread::yield_now();
                }
                Err(ForgeError::foundation(898, "upstream 503").with_context("node-a"))
            })
        }));
    }

    for handle in handles {
        let err = handle
            .join()
            .map_err(|_| ForgeError::foundation(896, "error worker join failed"))?
            .err();
        assert!(err.is_some());
        if let Some(err) = err {
            assert_eq!(err.code().number(), 898);
            assert_eq!(err.context(), Some("node-a"));
        }
    }

    assert_eq!(loader_calls.load(Ordering::SeqCst), 1);
    assert_eq!(cache.get(&String::from("err:key")), None);

    // Tagged coalesced load populates cache and reverse tag index cleanly.
    let val = cache.get_or_load_coalesced_with_tags(
        &String::from("err:key"),
        ["catalog", "tenant:1"],
        || Ok(String::from("ok-now")),
    )?;
    assert_eq!(val, "ok-now");
    assert_eq!(cache.invalidate_tag("catalog"), 1);
    assert_eq!(cache.get(&String::from("err:key")), None);
    Ok(())
}
