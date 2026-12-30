//! Phase 34C integration tests for [`RetryBudget`] and
//! [`SlidingWindowCircuitBreaker`] in `forge-resilience`.

use forge_foundation::{ForgeError, Result};
use forge_resilience::{
    CircuitState, ERR_RESILIENCE_CIRCUIT_OPEN, ERR_RESILIENCE_INVALID_CONFIG, RetryBudget,
    RetryBudgetConfig, SlidingBreakerConfig, SlidingWindowCircuitBreaker,
};

#[test]
fn retry_budget_prevents_retry_amplification_storms_deterministically() -> Result<()> {
    // 10s window, min_retries_per_sec = 1 => floor = 10; retry_ratio = 0.2 (20%)
    let budget = RetryBudget::new(RetryBudgetConfig::new(1, 0.2, 10_000)?)?;

    // Record 100 normal requests at t = 1_000 => ratio budget = floor(100 * 0.2) = 20 (> floor 10).
    for _ in 0..100 {
        budget.record_request(1_000);
    }

    // Attempt a 500-retry amplification storm: strictly 20 admitted, 480 rejected.
    let mut admitted = 0_u32;
    let mut rejected = 0_u32;
    for _ in 0..500 {
        if budget.try_acquire_retry(2_000) {
            admitted += 1;
        } else {
            rejected += 1;
        }
    }
    assert_eq!(admitted, 20);
    assert_eq!(rejected, 480);

    let snap = budget.snapshot(2_000);
    assert_eq!(snap.requests_in_window, 100);
    assert_eq!(snap.retries_in_window, 20);
    assert_eq!(snap.current_budget, 20);
    assert_eq!(snap.admitted_retries, 20);
    assert_eq!(snap.rejected_retries, 480);

    // At t = 11_000, the 100 requests from t = 1_000 have expired, while retries from t = 2_000 remain.
    // Budget drops back to min_retries = 10, and 20 active retries >= 10 -> still rejected.
    assert!(!budget.try_acquire_retry(11_000));

    // At t = 12_000, the retries from t = 2_000 also expire -> baseline min_retries (10) available again.
    let mut recovered = 0_u32;
    for _ in 0..25 {
        if budget.try_acquire_retry(12_000) {
            recovered += 1;
        }
    }
    assert_eq!(recovered, 10);

    // Invalid configs rejected.
    assert!(matches!(
        RetryBudgetConfig::new(1, 0.2, 0),
        Err(err) if err.code() == ERR_RESILIENCE_INVALID_CONFIG
    ));
    assert!(matches!(
        RetryBudgetConfig::new(1, 1.5, 1_000),
        Err(err) if err.code() == ERR_RESILIENCE_INVALID_CONFIG
    ));
    Ok(())
}

#[test]
fn sliding_window_circuit_breaker_tracks_exact_failure_rate_and_state_machine() -> Result<()> {
    // Window of 5 calls, min_calls = 4, trip at >= 60% failure rate, open for 5_000ms, 2 half-open probes.
    let cfg = SlidingBreakerConfig::new(5, 4, 0.6, 5_000, 2)?;
    let breaker = SlidingWindowCircuitBreaker::new(cfg)?;

    // 3 consecutive failures (< min_calls = 4) MUST NOT trip yet even though failure rate is 100%.
    for t in [100_u64, 200, 300] {
        let res: Result<()> = breaker.call_at(t, || Err(ForgeError::foundation(999, "transient")));
        assert!(res.is_err());
        assert_eq!(breaker.state_at(t), CircuitState::Closed);
    }

    // 2 successes bring window to [F, F, F, S, S] (3/5 = 0.60, wait: after 4th call [F,F,F,S] = 3/4 = 0.75!)
    // Actually on 4th call (success), record_success does not trip! Let's verify sliding eviction!
    let ok1 = breaker.call_at(400, || Ok(1_u32))?;
    assert_eq!(ok1, 1);
    assert_eq!(breaker.state_at(400), CircuitState::Closed);

    // 5th, 6th, 7th successes slide all 3 early failures out: window becomes [F, S, S, S, S] -> [S, S, S, S, S].
    for t in [500_u64, 600, 700, 800] {
        breaker.call_at(t, || Ok(()))?;
    }
    let clean = breaker.snapshot(800);
    assert_eq!(clean.state, CircuitState::Closed);
    assert_eq!(clean.window_calls, 5);
    assert_eq!(clean.window_failures, 0);
    assert!((clean.failure_rate - 0.0).abs() < f64::EPSILON);

    // Now inject 3 failures into the 5-call window: [S, S, F, F, F] => 3/5 = 0.6 >= 0.6 -> trips Open at t = 1_100!
    let _ = breaker.call_at(900, || Err::<(), _>(ForgeError::foundation(999, "fail-1")));
    let _ = breaker.call_at(1_000, || {
        Err::<(), _>(ForgeError::foundation(999, "fail-2"))
    });
    assert_eq!(breaker.state_at(1_000), CircuitState::Closed);
    let _ = breaker.call_at(1_100, || {
        Err::<(), _>(ForgeError::foundation(999, "fail-3"))
    });
    assert_eq!(breaker.state_at(1_100), CircuitState::Open);

    // Open rejects calls immediately without invoking closure.
    let open_err = breaker.call_at(6_099, || Ok(42_u32));
    assert!(matches!(
        open_err,
        Err(err) if err.code() == ERR_RESILIENCE_CIRCUIT_OPEN
    ));

    // At t = 6_100 (opened_at 1_100 + 5_000), enters HalfOpen.
    assert_eq!(breaker.state_at(6_100), CircuitState::HalfOpen);
    assert!(breaker.allow_call(6_100));
    assert!(breaker.allow_call(6_100));
    // 3rd concurrent probe exceeds half_open_max_probes = 2 and is rejected.
    assert!(!breaker.allow_call(6_100));

    // Probe failure immediately re-opens breaker at t = 6_200.
    breaker.record_failure(6_200);
    assert_eq!(breaker.state_at(6_200), CircuitState::Open);
    assert!(!breaker.allow_call(11_199));

    // At t = 11_200, HalfOpen again; 2 probe successes transition cleanly back to Closed.
    assert!(breaker.allow_call(11_200));
    breaker.record_success(11_200);
    assert_eq!(breaker.state_at(11_200), CircuitState::HalfOpen);
    assert!(breaker.allow_call(11_200));
    breaker.record_success(11_200);
    assert_eq!(breaker.state_at(11_200), CircuitState::Closed);

    let final_snap = breaker.snapshot(11_200);
    assert_eq!(final_snap.trip_count, 2);
    assert_eq!(final_snap.window_calls, 0);
    assert_eq!(final_snap.window_failures, 0);
    assert_eq!(final_snap.total_rejected, 3);
    Ok(())
}
