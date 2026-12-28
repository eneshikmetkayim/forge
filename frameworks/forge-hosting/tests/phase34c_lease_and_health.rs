//! Phase 34C integration tests for fencing-token [`LeaseManager`] and
//! [`HealthRegistry`] in `forge-hosting`.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use forge_foundation::Result;
use forge_hosting::{
    ERR_HEALTH_INVALID_PROBE, HealthProbe, HealthRegistry, HealthStatus, LeaseManager, ProbeKind,
    ProbeOutcome,
};

#[test]
fn lease_manager_enforces_strictly_monotonic_fencing_tokens_and_blocks_split_brain() {
    let manager = LeaseManager::new();

    // Invalid inputs rejected.
    assert!(manager.try_acquire("", "node-a", 1_000, 0).is_none());
    assert!(manager.try_acquire("db-primary", "  ", 1_000, 0).is_none());
    assert!(manager.try_acquire("db-primary", "node-a", 0, 0).is_none());

    // Node A acquires token 1 for [100, 1100).
    let initial_grant = manager.try_acquire("db-primary", "node-a", 1_000, 100);
    assert!(initial_grant.is_some());
    let Some(initial_grant) = initial_grant else {
        return;
    };
    assert_eq!(initial_grant.fencing_token, 1);
    assert_eq!(initial_grant.expires_at_ms, 1_100);
    assert!(manager.validate_token("db-primary", 1, 1_099));

    // Independent resource maintains its own monotonic sequence.
    let other = manager.try_acquire("cache-primary", "node-x", 500, 100);
    assert!(other.as_ref().is_some_and(|g| g.fencing_token == 1));

    // Node B cannot steal active lease; wrong holder cannot renew or release.
    assert!(
        manager
            .try_acquire("db-primary", "node-b", 1_000, 500)
            .is_none()
    );
    assert!(
        manager
            .renew("db-primary", "node-b", 1, 1_000, 500)
            .is_none()
    );
    assert!(!manager.release("db-primary", "node-b", 1, 500));

    // Node A renews at t = 900 -> token strictly advances to 2, invalidating token 1.
    let renewed_grant = manager.renew("db-primary", "node-a", 1, 1_000, 900);
    assert!(renewed_grant.is_some());
    let Some(renewed_grant) = renewed_grant else {
        return;
    };
    assert_eq!(renewed_grant.fencing_token, 2);
    assert_eq!(renewed_grant.expires_at_ms, 1_900);
    assert!(!manager.validate_token("db-primary", 1, 900));
    assert!(manager.validate_token("db-primary", 2, 900));

    // Lease expires at t = 1900 (node-a paused / GC stop-the-world).
    assert!(!manager.validate_token("db-primary", 2, 1_900));
    assert!(manager.current_lease("db-primary", 1_900).is_none());
    assert!(
        manager
            .renew("db-primary", "node-a", 2, 1_000, 1_900)
            .is_none()
    );

    // Node B re-acquires after expiry -> receives strictly greater fencing_token = 3.
    let takeover_grant = manager.try_acquire("db-primary", "node-b", 2_000, 1_900);
    assert!(takeover_grant.is_some());
    let Some(takeover_grant) = takeover_grant else {
        return;
    };
    assert_eq!(takeover_grant.fencing_token, 3);
    assert!(takeover_grant.fencing_token > renewed_grant.fencing_token);

    // Stale node-a cannot commit split-brain writes or release node-b's lease!
    assert!(!manager.validate_token("db-primary", renewed_grant.fencing_token, 2_000));
    assert!(manager.validate_token("db-primary", takeover_grant.fencing_token, 2_000));
    assert!(!manager.release("db-primary", "node-a", renewed_grant.fencing_token, 2_000));

    // Explicit release & expiry purge preserve high-water mark so token never regresses.
    assert!(manager.release("db-primary", "node-b", takeover_grant.fencing_token, 2_000));
    assert_eq!(manager.purge_expired(2_000), 1); // purges expired cache-primary
    assert_eq!(manager.highest_fencing_token("db-primary"), 3);
    assert_eq!(manager.highest_fencing_token("cache-primary"), 1);

    let post_release_grant = manager.try_acquire("db-primary", "node-c", 500, 2_100);
    assert!(
        post_release_grant
            .as_ref()
            .is_some_and(|g| g.fencing_token == 4)
    );
}

struct ToggleProbe {
    healthy: Arc<AtomicBool>,
}

impl HealthProbe for ToggleProbe {
    fn check(&self) -> ProbeOutcome {
        if self.healthy.load(Ordering::SeqCst) {
            ProbeOutcome::healthy_with_detail("connected")
        } else {
            ProbeOutcome::unhealthy("connection refused\nretry=\"pending\"\x07")
        }
    }
}

#[test]
fn health_registry_aggregates_probes_and_emits_deterministic_rfc8259_json() -> Result<()> {
    let registry = HealthRegistry::new();

    // Empty registry reports Healthy.
    let empty = registry.evaluate();
    assert_eq!(empty.overall, HealthStatus::Healthy);
    assert_eq!(empty.checks.len(), 0);
    assert_eq!(empty.to_json(), r#"{"overall":"healthy","checks":[]}"#);

    let db_ok = Arc::new(AtomicBool::new(true));
    registry.register(
        "postgres",
        ProbeKind::Readiness,
        ToggleProbe {
            healthy: Arc::clone(&db_ok),
        },
    )?;
    registry.register_liveness("event-loop", ProbeOutcome::healthy)?;
    registry.register_readiness("cache", || ProbeOutcome::degraded("eviction pressure"))?;
    assert_eq!(registry.probe_count(), 3);

    // Checks are sorted alphabetically (cache, event-loop, postgres), overall = Degraded.
    let report = registry.evaluate();
    assert_eq!(report.overall, HealthStatus::Degraded);
    assert_eq!(report.checks.len(), 3);
    assert_eq!(report.checks[0].name, "cache");
    assert_eq!(report.checks[1].name, "event-loop");
    assert_eq!(report.checks[2].name, "postgres");

    // Liveness-only evaluation stays Healthy while Readiness is Degraded.
    let liveness = registry.evaluate_liveness();
    assert_eq!(liveness.overall, HealthStatus::Healthy);
    assert_eq!(liveness.checks.len(), 1);

    let readiness = registry.evaluate_readiness();
    assert_eq!(readiness.overall, HealthStatus::Degraded);
    assert_eq!(readiness.checks.len(), 2);

    // Flipping postgres to Unhealthy escalates overall to Unhealthy and escapes control chars per RFC 8259.
    db_ok.store(false, Ordering::SeqCst);
    let unhealthy = registry.evaluate();
    assert_eq!(unhealthy.overall, HealthStatus::Unhealthy);
    assert_eq!(
        unhealthy.to_json(),
        r#"{"overall":"unhealthy","checks":[{"name":"cache","kind":"readiness","status":"degraded","detail":"eviction pressure"},{"name":"event-loop","kind":"liveness","status":"healthy","detail":null},{"name":"postgres","kind":"readiness","status":"unhealthy","detail":"connection refused\nretry=\"pending\"\u0007"}]}"#
    );

    // Unregistering postgres drops overall back to Degraded.
    assert!(registry.unregister("postgres"));
    assert!(!registry.unregister("postgres"));
    assert_eq!(registry.evaluate().overall, HealthStatus::Degraded);

    // Duplicate or blank registration rejected.
    assert!(matches!(
        registry.register_liveness("cache", ProbeOutcome::healthy),
        Err(err) if err.code() == ERR_HEALTH_INVALID_PROBE
    ));
    assert!(matches!(
        registry.register_liveness("", ProbeOutcome::healthy),
        Err(err) if err.code() == ERR_HEALTH_INVALID_PROBE
    ));
    Ok(())
}
