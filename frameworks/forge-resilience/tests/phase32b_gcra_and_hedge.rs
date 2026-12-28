//! Phase 32B integration tests for the keyed GCRA rate limiter and hedged
//! request executor in `forge-resilience`.

use core::time::Duration;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use forge_foundation::{ForgeError, Result};
use forge_resilience::{
    GcraConfig, GcraDecision, GcraRateLimiter, HedgeMetrics, HedgeMetricsTracker, HedgePolicy,
    HedgedExecutor, ManualClock, MonotonicTime, always_retry, execute_hedged,
};

struct CancelProbe(Arc<AtomicBool>);

impl Drop for CancelProbe {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

#[test]
fn gcra_virtual_clock_isolation_and_memory_dos_eviction() -> Result<()> {
    let clock = ManualClock::at_millis(1_000);
    // 100ms emission interval, burst 2 (tau = 100ms), max 3 keys tracked.
    let limiter = GcraRateLimiter::with_clock(GcraConfig::new(100, 2, 3)?, clock.clone())?;

    // Tenant A uses full burst of 2 at t=1_000.
    assert_eq!(
        limiter.check("tenant-a"),
        GcraDecision::Allowed {
            remaining_burst: 1,
            reset_after_ms: 100,
        }
    );
    assert_eq!(
        limiter.check("tenant-a"),
        GcraDecision::Allowed {
            remaining_burst: 0,
            reset_after_ms: 200,
        }
    );
    assert_eq!(
        limiter.check("tenant-a"),
        GcraDecision::Rejected {
            retry_after_ms: 100,
        }
    );

    // Tenant B is completely isolated from Tenant A's throttling.
    assert_eq!(
        limiter.check("tenant-b"),
        GcraDecision::Allowed {
            remaining_burst: 1,
            reset_after_ms: 100,
        }
    );

    // Advancing clock by 100ms admits 1 more request for Tenant A.
    clock.set(MonotonicTime::from_millis(1_100));
    assert_eq!(
        limiter.check("tenant-a"),
        GcraDecision::Allowed {
            remaining_burst: 0,
            reset_after_ms: 200,
        }
    );

    // Attacker floods 500 distinct random keys: tracked key table stays <= max_keys (8).
    let flood_limiter = GcraRateLimiter::<String>::new(GcraConfig::new(50, 2, 8)?)?;
    for idx in 0_u64..500 {
        let decision = flood_limiter.check_at(format!("attacker-ip-{idx}"), 1_000 + idx);
        assert!(decision.is_allowed());
        assert!(flood_limiter.tracked_keys() <= 8);
    }
    let stats = flood_limiter.stats();
    assert_eq!(stats.tracked_keys, 8);
    assert_eq!(stats.evicted_keys, 492);
    assert_eq!(stats.allowed_count, 500);
    assert_eq!(stats.rejected_count, 0);

    Ok(())
}

#[tokio::test(start_paused = true)]
async fn hedged_executor_handles_slow_primary_retryable_error_and_all_fail() -> Result<()> {
    let policy = HedgePolicy::new(3, Duration::from_millis(40), true)?;
    let executor = HedgedExecutor::new(policy)?;

    // 1. Slow primary triggers backup after 40ms; backup finishes in 5ms and cancels primary.
    let primary_cancelled = Arc::new(AtomicBool::new(false));
    let cancel_flag = Arc::clone(&primary_cancelled);
    let slow_res = executor
        .execute(always_retry::<ForgeError>, |attempt| {
            let probe_flag = Arc::clone(&cancel_flag);
            async move {
                if attempt == 1 {
                    let _probe = CancelProbe(probe_flag);
                    tokio::time::sleep(Duration::from_millis(500)).await;
                    Ok("primary-slow")
                } else {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                    Ok("backup-fast")
                }
            }
        })
        .await?;
    assert_eq!(slow_res, "backup-fast");
    assert!(primary_cancelled.load(Ordering::SeqCst));

    // 2. Primary returns retryable error immediately -> backup fires immediately without waiting 40ms.
    let started_at = tokio::time::Instant::now();
    let err_hedge_res = executor
        .execute(always_retry::<ForgeError>, |attempt| async move {
            if attempt == 1 {
                Err(ForgeError::foundation(960, "transient 503"))
            } else {
                Ok("backup-after-error")
            }
        })
        .await?;
    assert_eq!(err_hedge_res, "backup-after-error");
    assert_eq!(started_at.elapsed(), Duration::ZERO);

    // 3. Fast primary completes in 5ms -> zero hedges triggered, primary_wins incremented.
    let fast_res = executor
        .execute(always_retry::<ForgeError>, |_attempt| async move {
            tokio::time::sleep(Duration::from_millis(5)).await;
            Ok("primary-fast")
        })
        .await?;
    assert_eq!(fast_res, "primary-fast");

    // 4. All attempts fail -> returns terminal error, triggers both backups (max_attempts = 3).
    let attempts_run = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&attempts_run);
    let all_fail = executor
        .execute(always_retry::<ForgeError>, |attempt| {
            counter.fetch_add(1, Ordering::SeqCst);
            async move { Err::<&str, _>(ForgeError::foundation(961, format!("err-{attempt}"))) }
        })
        .await;
    assert!(all_fail.is_err());
    assert_eq!(attempts_run.load(Ordering::SeqCst), 3);

    assert_eq!(
        executor.metrics(),
        HedgeMetrics {
            total_calls: 4,
            hedged_triggers: 4, // 1 (slow) + 1 (retryable err) + 0 (fast) + 2 (all fail)
            primary_wins: 1,
            backup_wins: 2,
        }
    );

    // 5. Standalone execute_hedged with cancel_on_first_ok = false drains in-flight attempts.
    let no_cancel_policy = HedgePolicy::new(2, Duration::from_millis(20), false)?;
    let tracker = HedgeMetricsTracker::new();
    let primary_finished = Arc::new(AtomicBool::new(false));
    let done_flag = Arc::clone(&primary_finished);
    let drained_res = execute_hedged(
        &no_cancel_policy,
        &tracker,
        always_retry::<ForgeError>,
        |attempt| {
            let f = Arc::clone(&done_flag);
            async move {
                if attempt == 1 {
                    tokio::time::sleep(Duration::from_millis(60)).await;
                    f.store(true, Ordering::SeqCst);
                    Ok("primary-late")
                } else {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                    Ok("backup-first")
                }
            }
        },
    )
    .await?;
    assert_eq!(drained_res, "backup-first");
    assert!(primary_finished.load(Ordering::SeqCst));
    assert_eq!(tracker.snapshot().backup_wins, 1);

    Ok(())
}
