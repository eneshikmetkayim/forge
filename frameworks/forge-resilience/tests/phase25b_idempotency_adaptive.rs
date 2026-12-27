//! Phase 25B integration tests for [`forge_resilience::IdempotencyStore`] and [`forge_resilience::AdaptiveLimiter`].

#![forbid(unsafe_code)]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
use std::thread;

use forge_foundation::{ForgeError, Result};
use forge_resilience::{
    AdaptiveLimitConfig, AdaptiveLimiter, ERR_RESILIENCE_ADAPTIVE_LIMIT_REJECTED,
    ERR_RESILIENCE_IDEMPOTENCY_IN_FLIGHT, IdempotencyConfig, IdempotencyOutcome, IdempotencyStore,
    ManualClock,
};

#[test]
fn idempotency_store_executes_once_replays_within_ttl_and_expires_deterministically() -> Result<()>
{
    let clock = ManualClock::new();
    let store =
        IdempotencyStore::<String, _>::with_clock(IdempotencyConfig::new(500, 16)?, clock.clone())?;
    let calls = AtomicUsize::new(0);

    // First call executes closure.
    let first = store.execute("pay:order-42", || {
        calls.fetch_add(1, Ordering::SeqCst);
        Ok(String::from("tx-1001"))
    })?;
    assert_eq!(first, IdempotencyOutcome::Executed(String::from("tx-1001")));
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    // Subsequent call before TTL replays without executing closure.
    clock.advance_millis(499);
    let second = store.execute("pay:order-42", || {
        calls.fetch_add(1, Ordering::SeqCst);
        Ok(String::from("tx-should-not-run"))
    })?;
    assert_eq!(
        second,
        IdempotencyOutcome::Replayed(String::from("tx-1001"))
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    // Advancing clock past TTL expires entry so closure executes fresh.
    clock.advance_millis(1);
    assert!(!store.contains_completed("pay:order-42"));
    let third = store.execute("pay:order-42", || {
        calls.fetch_add(1, Ordering::SeqCst);
        Ok(String::from("tx-1002"))
    })?;
    assert_eq!(third, IdempotencyOutcome::Executed(String::from("tx-1002")));
    assert_eq!(calls.load(Ordering::SeqCst), 2);

    let stats = store.stats();
    assert_eq!(stats.executed_count, 2);
    assert_eq!(stats.replayed_count, 1);
    assert_eq!(stats.expired_evictions, 1);
    Ok(())
}

#[test]
fn idempotency_store_does_not_poison_key_on_transient_failure() -> Result<()> {
    let clock = ManualClock::new();
    let store = IdempotencyStore::<u64, _>::with_clock(IdempotencyConfig::new(1_000, 8)?, clock)?;
    let attempts = AtomicUsize::new(0);

    // Transient error removes InFlight marker cleanly.
    let err = store
        .execute("charge:99", || {
            attempts.fetch_add(1, Ordering::SeqCst);
            Err(ForgeError::foundation(990, "gateway timeout"))
        })
        .err();
    assert!(err.is_some());
    assert!(store.is_empty());

    // Immediate retry executes and succeeds.
    let ok = store.execute("charge:99", || {
        attempts.fetch_add(1, Ordering::SeqCst);
        Ok(5500_u64)
    })?;
    assert_eq!(ok, IdempotencyOutcome::Executed(5500));
    assert_eq!(attempts.load(Ordering::SeqCst), 2);

    // Next call replays the succeeded result.
    let replayed = store.execute("charge:99", || {
        attempts.fetch_add(1, Ordering::SeqCst);
        Ok(9999_u64)
    })?;
    assert_eq!(replayed, IdempotencyOutcome::Replayed(5500));
    assert_eq!(attempts.load(Ordering::SeqCst), 2);
    assert_eq!(store.stats().failed_executions, 1);
    Ok(())
}

#[test]
fn idempotency_store_enforces_capacity_bound_and_rejects_in_flight_conflicts() -> Result<()> {
    let clock = ManualClock::new();
    let store = IdempotencyStore::<u32, _>::with_clock(IdempotencyConfig::new(1_000, 2)?, clock)?;

    // Fill capacity with k1 and k2; inserting k3 deterministically evicts oldest completed k1.
    store.execute("k1", || Ok(1))?;
    store.execute("k2", || Ok(2))?;
    store.execute("k3", || Ok(3))?;
    assert_eq!(store.len(), 2);
    assert!(!store.contains_completed("k1"));
    assert!(store.contains_completed("k2"));
    assert!(store.contains_completed("k3"));
    assert_eq!(store.stats().capacity_evictions, 1);

    // Concurrent InFlight conflict test with deterministic channel handoff (zero sleeps).
    let (entered_tx, entered_rx) = mpsc::channel::<()>();
    let (release_tx, release_rx) = mpsc::channel::<()>();
    let store_worker = store.clone();

    let handle = thread::spawn(move || {
        store_worker.execute("inflight-order", || {
            let _ = entered_tx.send(());
            let _ = release_rx.recv();
            Ok(42_u32)
        })
    });

    // Wait until worker holds the key InFlight.
    let _ = entered_rx.recv();
    let conflict = store.execute("inflight-order", || Ok(99_u32)).err();
    assert!(conflict.is_some());
    if let Some(err) = conflict {
        assert_eq!(err.code(), ERR_RESILIENCE_IDEMPOTENCY_IN_FLIGHT);
    }
    assert_eq!(store.stats().in_flight_conflicts, 1);

    // Release leader and verify clean completion + replay.
    let _ = release_tx.send(());
    let worker_outcome = handle.join().map_err(|_| {
        ForgeError::foundation(991, "idempotency worker thread panicked unexpectedly")
    })??;
    assert_eq!(worker_outcome, IdempotencyOutcome::Executed(42));

    let replayed = store.execute("inflight-order", || Ok(100_u32))?;
    assert_eq!(replayed, IdempotencyOutcome::Replayed(42));
    Ok(())
}

#[test]
fn adaptive_limiter_aimd_growth_latency_backoff_failure_clamping_and_raii_drop() -> Result<()> {
    let config = AdaptiveLimitConfig::new(2, 4, 8, 50, 1, 0.5)?;
    let limiter = AdaptiveLimiter::new(config)?;
    assert_eq!(limiter.current_limit(), 4);
    assert_eq!(limiter.in_flight(), 0);

    // Fast successes (<= 50ms) grow limit additively up to max_limit (8).
    for expected in [5, 6, 7, 8, 8] {
        let permit = limiter.try_acquire()?;
        assert_eq!(limiter.in_flight(), 1);
        permit.record_success(20);
        assert_eq!(limiter.in_flight(), 0);
        assert_eq!(limiter.current_limit(), expected);
    }

    // Slow latency spike (> 50ms) sheds load multiplicatively (8 * 0.5 = 4) and counts latency_sheds.
    let slow_permit = limiter.try_acquire()?;
    slow_permit.record_success(120);
    assert_eq!(limiter.current_limit(), 4);
    assert_eq!(limiter.stats().latency_sheds, 1);

    // Explicit failure shrinks multiplicatively down to min_limit (4 -> 2 -> clamped at 2).
    let fail_p1 = limiter.try_acquire()?;
    fail_p1.record_failure();
    assert_eq!(limiter.current_limit(), 2);

    let fail_p2 = limiter.try_acquire()?;
    fail_p2.record_failure();
    assert_eq!(limiter.current_limit(), 2);

    // Enforce live concurrency limit (2) and reject 3rd concurrent caller.
    let p1 = limiter.try_acquire()?;
    let p2 = limiter.try_acquire()?;
    assert_eq!(limiter.in_flight(), 2);
    let rejected = limiter.try_acquire().err();
    assert!(rejected.is_some());
    if let Some(err) = rejected {
        assert_eq!(err.code(), ERR_RESILIENCE_ADAPTIVE_LIMIT_REJECTED);
    }
    assert_eq!(limiter.stats().rejected, 1);

    // Fast successes grow back up to 4.
    p1.record_success(10);
    p2.record_success(15);
    assert_eq!(limiter.current_limit(), 4);
    assert_eq!(limiter.in_flight(), 0);

    // Dropping an unrecorded permit releases in_flight AND applies multiplicative backoff (4 -> 2).
    {
        let _abandoned = limiter.try_acquire()?;
        assert_eq!(limiter.in_flight(), 1);
    }
    assert_eq!(limiter.in_flight(), 0);
    assert_eq!(limiter.current_limit(), 2);

    let stats = limiter.stats();
    assert_eq!(stats.current_limit, 2);
    assert_eq!(stats.in_flight, 0);
    assert_eq!(stats.accepted, 11);
    assert_eq!(stats.rejected, 1);
    assert_eq!(stats.latency_sheds, 1);
    Ok(())
}
