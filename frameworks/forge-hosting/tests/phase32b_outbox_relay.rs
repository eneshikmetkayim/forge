//! Phase 32B integration tests for the transactional outbox store, deterministic
//! backoff/DLQ relay, visibility leases, and [`HostBuilder`] [`BackgroundService`]
//! integration in `forge-hosting`.

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use forge_foundation::{ForgeError, Result};
use forge_hosting::{
    BoxFuture, HostBuilder, HostState, InMemoryOutboxStore, ManualOutboxClock, OutboxDispatcher,
    OutboxMessage, OutboxRelay, OutboxRelayConfig, OutboxStatus,
};
use tokio::sync::Notify;

struct ScriptedDispatcher {
    fail_topics: Mutex<Vec<String>>,
    delivered_ids: Mutex<Vec<u64>>,
    notify_on_delivery: Option<Arc<Notify>>,
    attempts_seen: AtomicU32,
}

impl ScriptedDispatcher {
    fn new(fail_topics: Vec<String>) -> Self {
        Self {
            fail_topics: Mutex::new(fail_topics),
            delivered_ids: Mutex::new(Vec::new()),
            notify_on_delivery: None,
            attempts_seen: AtomicU32::new(0),
        }
    }

    fn with_notify(mut self, notify: Arc<Notify>) -> Self {
        self.notify_on_delivery = Some(notify);
        self
    }

    fn delivered(&self) -> Vec<u64> {
        self.delivered_ids
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl OutboxDispatcher for ScriptedDispatcher {
    fn dispatch<'a>(&'a self, message: &'a OutboxMessage) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            self.attempts_seen.fetch_add(1, Ordering::SeqCst);
            let should_fail = self
                .fail_topics
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .iter()
                .any(|t| t == &message.topic);
            if should_fail {
                return Err(ForgeError::foundation(496, "downstream unavailable"));
            }
            self.delivered_ids
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(message.id);
            if let Some(ref notify) = self.notify_on_delivery {
                notify.notify_waiters();
            }
            Ok(())
        })
    }
}

#[tokio::test]
async fn idempotent_dedup_visibility_lease_backoff_and_dlq_requeue() -> Result<()> {
    let clock = Arc::new(ManualOutboxClock::new(10_000));
    let store = InMemoryOutboxStore::new();

    // 1. Idempotent dedup_key insertion prevents duplicates.
    let m1 = store.insert(
        "payments.captured",
        b"tx-1",
        Some("dedup-tx-1".to_owned()),
        10_000,
    )?;
    let m1_dup = store.insert(
        "payments.captured",
        b"tx-1-retry",
        Some("dedup-tx-1".to_owned()),
        10_005,
    )?;
    assert!(m1.is_inserted());
    assert!(m1_dup.is_duplicate());
    assert_eq!(m1.message().id, m1_dup.message().id);
    assert_eq!(store.pending_count(), 1);

    // 2. Visibility lease prevents double-claiming until lease expires.
    let leased = store.claim_batch(10, 10_000, 500);
    assert_eq!(leased.len(), 1);
    assert_eq!(store.claim_batch(10, 10_499, 500).len(), 0);
    // At exact lease expiry (10_500), message becomes reclaimable.
    let reclaimed = store.claim_batch(10, 10_500, 500);
    assert_eq!(reclaimed.len(), 1);
    assert_eq!(reclaimed[0].id, m1.message().id);
    // Clear by moving virtual clock past lease so relay can claim it.
    clock.set_millis(11_000);

    // Insert a failing poison message alongside m1.
    let poison = store.insert(
        "payments.poison",
        b"bad-record",
        Some("dedup-poison".to_owned()),
        11_000,
    )?;

    let dispatcher = Arc::new(ScriptedDispatcher::new(vec!["payments.poison".to_owned()]));
    let config = OutboxRelayConfig {
        batch_size: 10,
        max_attempts: 3,
        base_backoff_ms: 100,
        max_backoff_ms: 150,
        lease_duration_ms: 500,
        poll_interval: Duration::from_millis(20),
    };
    let relay = OutboxRelay::new(store.clone(), Arc::clone(&dispatcher) as _, config)?
        .with_clock(Arc::clone(&clock));

    // Poll 1 at t=11_000: m1 delivered, poison fails attempt 1 -> backoff 100ms (due at 11_100).
    let r1 = relay.poll_once().await?;
    assert_eq!(r1.claimed, 2);
    assert_eq!(r1.delivered, 1);
    assert_eq!(r1.retried, 1);
    assert_eq!(r1.dead_lettered, 0);
    assert_eq!(store.delivered_count(), 1);
    assert_eq!(dispatcher.delivered(), vec![m1.message().id]);

    // Before backoff expires -> 0 claimed.
    clock.set_millis(11_099);
    assert_eq!(relay.poll_once().await?.claimed, 0);

    // Poll 2 at t=11_100: poison fails attempt 2 -> capped backoff min(200, 150) = 150ms (due at 11_250).
    clock.set_millis(11_100);
    let r2 = relay.poll_once().await?;
    assert_eq!(r2.retried, 1);
    assert_eq!(
        store.get(poison.message().id).map(|m| m.available_at_ms),
        Some(11_250)
    );

    // Poll 3 at t=11_250: poison fails attempt 3 (== max_attempts) -> DeadLettered!
    clock.set_millis(11_250);
    let r3 = relay.poll_once().await?;
    assert_eq!(r3.dead_lettered, 1);
    assert_eq!(store.dead_letter_count(), 1);
    let dlq = store.dead_letters();
    assert_eq!(dlq.len(), 1);
    assert_eq!(dlq[0].id, poison.message().id);
    assert_eq!(dlq[0].status, OutboxStatus::DeadLettered);
    assert_eq!(dlq[0].attempts, 3);

    // Fix downstream and requeue from DLQ -> delivers cleanly.
    dispatcher
        .fail_topics
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clear();
    store.requeue_dead_letter(poison.message().id, 12_000)?;
    clock.set_millis(12_000);
    let r4 = relay.poll_once().await?;
    assert_eq!(r4.delivered, 1);
    assert_eq!(store.dead_letter_count(), 0);
    assert_eq!(store.delivered_count(), 2);

    Ok(())
}

#[tokio::test]
async fn outbox_relay_runs_cleanly_as_hosted_background_service() -> Result<()> {
    let store = InMemoryOutboxStore::new();
    let msg = store.insert("audit.events", b"event-body", None, 0)?;

    let delivered_notify = Arc::new(Notify::new());
    let dispatcher =
        Arc::new(ScriptedDispatcher::new(Vec::new()).with_notify(Arc::clone(&delivered_notify)));

    let store_for_host = store.clone();
    let disp_for_host = Arc::clone(&dispatcher);

    let mut host = HostBuilder::new()
        .with_shutdown_timeout(Duration::from_secs(2))
        .add_hosted_service(move |_sp| {
            let cfg = OutboxRelayConfig {
                poll_interval: Duration::from_millis(5),
                ..OutboxRelayConfig::default()
            };
            Ok(OutboxRelay::new(store_for_host, disp_for_host, cfg)?
                .with_name("phase32b-outbox-relay"))
        })
        .build()?;

    let report = host
        .run_until_shutdown(async {
            if store.delivered_count() == 0 {
                delivered_notify.notified().await;
            }
        })
        .await?;

    assert!(report.completed_cleanly());
    assert_eq!(host.state(), HostState::Stopped);
    assert_eq!(
        report.started_services(),
        &["phase32b-outbox-relay".to_owned()]
    );
    assert_eq!(store.delivered_count(), 1);
    assert_eq!(dispatcher.delivered(), vec![msg.message().id]);
    Ok(())
}
