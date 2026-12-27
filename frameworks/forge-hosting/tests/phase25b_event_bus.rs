//! Phase 25B integration tests for [`forge_hosting::EventBus`] and Dead-Letter Queue.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use forge_foundation::{ForgeError, Result};
use forge_hosting::{
    BackpressurePolicy, DeterministicSleeper, ERR_EVENT_BUS_DEAD_LETTER_NOT_FOUND,
    ERR_EVENT_BUS_QUEUE_FULL, ERR_EVENT_BUS_SHUTDOWN, EventBus, EventBusBackgroundService,
    ManualEventBusClock, RestartPolicy, SupervisedHostBuilder, TopicPattern,
};

type DeliveryRecord = (String, String, u64, u64);

fn register_recording_subscriber(
    bus: &EventBus,
    name: &str,
    tag: &str,
    pattern: &str,
    log: &Arc<Mutex<Vec<DeliveryRecord>>>,
) -> Result<()> {
    let sink = Arc::clone(log);
    let tag_owned = tag.to_owned();
    let _ = bus.subscribe(
        name,
        TopicPattern::parse(pattern)?,
        8,
        BackpressurePolicy::RejectFull,
        0,
        move |env| {
            sink.lock().unwrap_or_else(PoisonError::into_inner).push((
                tag_owned.clone(),
                env.topic.clone(),
                env.id,
                env.published_at_ms,
            ));
            Ok(())
        },
    )?;
    Ok(())
}

#[test]
fn event_bus_routes_exact_single_and_multi_segment_wildcards_deterministically() -> Result<()> {
    let clock = ManualEventBusClock::new(1_000);
    let bus = EventBus::with_clock(clock.clone());
    let log = Arc::new(Mutex::new(Vec::<DeliveryRecord>::new()));

    register_recording_subscriber(
        &bus,
        "exact-orders-created",
        "exact",
        "orders.created",
        &log,
    )?;
    register_recording_subscriber(&bus, "single-orders-star", "single", "orders.*", &log)?;
    register_recording_subscriber(&bus, "multi-orders-hash", "multi", "orders.#", &log)?;

    // Matches all 3 subscribers.
    let r1 = bus.publish("orders.created", b"order-1".to_vec(), BTreeMap::new())?;
    assert_eq!(r1.matched_subscribers, 3);
    assert_eq!(r1.enqueued, 3);

    // Matches only `orders.*` and `orders.#`.
    clock.advance_millis(25);
    let r2 = bus.publish("orders.cancelled", b"order-2".to_vec(), BTreeMap::new())?;
    assert_eq!(r2.matched_subscribers, 2);
    assert_eq!(r2.enqueued, 2);

    // Matches only `orders.#`.
    clock.advance_millis(25);
    let r3 = bus.publish("orders.eu.created", b"order-3".to_vec(), BTreeMap::new())?;
    assert_eq!(r3.matched_subscribers, 1);
    assert_eq!(r3.enqueued, 1);

    // Unmatched topic.
    let r4 = bus.publish("billing.charged", b"inv-1".to_vec(), BTreeMap::new())?;
    assert_eq!(r4.matched_subscribers, 0);
    assert_eq!(r4.enqueued, 0);

    let dispatch = bus.dispatch_all();
    assert_eq!(dispatch.delivered, 6);
    assert_eq!(dispatch.retries, 0);
    assert_eq!(dispatch.dead_lettered, 0);

    let entries = log.lock().unwrap_or_else(PoisonError::into_inner).clone();
    assert_eq!(
        entries,
        vec![
            (
                String::from("exact"),
                String::from("orders.created"),
                1,
                1_000
            ),
            (
                String::from("single"),
                String::from("orders.created"),
                1,
                1_000
            ),
            (
                String::from("single"),
                String::from("orders.cancelled"),
                2,
                1_025
            ),
            (
                String::from("multi"),
                String::from("orders.created"),
                1,
                1_000
            ),
            (
                String::from("multi"),
                String::from("orders.cancelled"),
                2,
                1_025
            ),
            (
                String::from("multi"),
                String::from("orders.eu.created"),
                3,
                1_050
            ),
        ]
    );
    Ok(())
}

#[test]
fn event_bus_enforces_reject_full_and_drop_oldest_backpressure_policies() -> Result<()> {
    // 1. RejectFull policy rejects when bounded queue is full and increments rejected metric.
    let bus_reject = EventBus::new();
    let seen_reject = Arc::new(Mutex::new(Vec::<String>::new()));
    let sink_reject = Arc::clone(&seen_reject);
    let _ = bus_reject.subscribe(
        "strict-consumer",
        TopicPattern::parse("jobs.*")?,
        2,
        BackpressurePolicy::RejectFull,
        0,
        move |env| {
            sink_reject
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(env.payload_as_str().unwrap_or_default().to_owned());
            Ok(())
        },
    )?;

    bus_reject.publish("jobs.run", b"job-1".to_vec(), BTreeMap::new())?;
    bus_reject.publish("jobs.run", b"job-2".to_vec(), BTreeMap::new())?;
    let err = bus_reject
        .publish("jobs.run", b"job-3".to_vec(), BTreeMap::new())
        .err();
    assert!(err.is_some());
    if let Some(err) = err {
        assert_eq!(err.code(), ERR_EVENT_BUS_QUEUE_FULL);
    }
    assert_eq!(bus_reject.metrics().rejected, 1);

    let report = bus_reject.drain();
    assert_eq!(report.delivered, 2);
    assert_eq!(
        *seen_reject.lock().unwrap_or_else(PoisonError::into_inner),
        vec![String::from("job-1"), String::from("job-2")]
    );

    // 2. DropOldest policy evicts oldest queued event and increments dropped metric.
    let bus_drop = EventBus::new();
    let seen_drop = Arc::new(Mutex::new(Vec::<String>::new()));
    let sink_drop = Arc::clone(&seen_drop);
    let _ = bus_drop.subscribe(
        "telemetry-consumer",
        TopicPattern::parse("metrics.#")?,
        2,
        BackpressurePolicy::DropOldest,
        0,
        move |env| {
            sink_drop
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(env.payload_as_str().unwrap_or_default().to_owned());
            Ok(())
        },
    )?;

    let p1 = bus_drop.publish("metrics.cpu", b"m1".to_vec(), BTreeMap::new())?;
    let p2 = bus_drop.publish("metrics.cpu", b"m2".to_vec(), BTreeMap::new())?;
    let p3 = bus_drop.publish("metrics.cpu", b"m3".to_vec(), BTreeMap::new())?;
    assert_eq!(p1.dropped_oldest, 0);
    assert_eq!(p2.dropped_oldest, 0);
    assert_eq!(p3.dropped_oldest, 1);
    assert_eq!(bus_drop.metrics().dropped_oldest, 1);

    let report = bus_drop.drain();
    assert_eq!(report.delivered, 2);
    assert_eq!(
        *seen_drop.lock().unwrap_or_else(PoisonError::into_inner),
        vec![String::from("m2"), String::from("m3")]
    );
    Ok(())
}

#[test]
fn event_bus_retries_dead_letters_preserves_headers_and_replays_cleanly() -> Result<()> {
    let clock = ManualEventBusClock::new(5_000);
    let bus = EventBus::with_clock(clock.clone());

    let fail_mode = Arc::new(AtomicBool::new(true));
    let attempts_seen = Arc::new(AtomicU32::new(0));
    let delivered_headers = Arc::new(Mutex::new(
        Vec::<(Option<String>, Option<String>, u32)>::new(),
    ));

    let fm = Arc::clone(&fail_mode);
    let att = Arc::clone(&attempts_seen);
    let hdrs = Arc::clone(&delivered_headers);
    let _sub = bus.subscribe(
        "payments-worker",
        TopicPattern::parse("payments.settled")?,
        4,
        BackpressurePolicy::RejectFull,
        2, // 1 initial + 2 retries = 3 total attempts before DLQ
        move |env| {
            att.fetch_add(1, Ordering::SeqCst);
            if fm.load(Ordering::SeqCst) {
                return Err(ForgeError::foundation(491, "ledger temporarily offline"));
            }
            hdrs.lock().unwrap_or_else(PoisonError::into_inner).push((
                env.traceparent().map(ToOwned::to_owned),
                env.request_id().map(ToOwned::to_owned),
                env.attempt,
            ));
            Ok(())
        },
    )?;

    let mut headers = BTreeMap::new();
    headers.insert(
        String::from("traceparent"),
        String::from("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"),
    );
    headers.insert(String::from("request_id"), String::from("req-25b-001"));

    bus.publish("payments.settled", b"amount=9900".to_vec(), headers)?;
    clock.advance_millis(120);

    let first_drain = bus.drain();
    assert_eq!(first_drain.delivered, 0);
    assert_eq!(first_drain.retries, 2);
    assert_eq!(first_drain.dead_lettered, 1);
    assert_eq!(attempts_seen.load(Ordering::SeqCst), 3);

    let dlq = bus.dead_letters();
    assert_eq!(dlq.len(), 1);
    let dlq_entry = &dlq[0];
    assert_eq!(dlq_entry.subscriber_name, "payments-worker");
    assert_eq!(dlq_entry.failed_attempts, 3);
    assert_eq!(dlq_entry.envelope.attempt, 3);
    assert_eq!(dlq_entry.dead_lettered_at_ms, 5_120);
    assert!(dlq_entry.reason.contains("ledger temporarily offline"));
    assert_eq!(dlq_entry.envelope.request_id(), Some("req-25b-001"));
    assert_eq!(
        dlq_entry.envelope.traceparent(),
        Some("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
    );

    // Replaying an unknown DLQ ID returns structured error.
    let missing = bus.replay_dead_letter(999).err();
    assert_eq!(
        missing.map(|e| e.code()),
        Some(ERR_EVENT_BUS_DEAD_LETTER_NOT_FOUND)
    );

    // Recover downstream handler, replay DLQ entry, and drain successfully.
    fail_mode.store(false, Ordering::SeqCst);
    let replayed = bus.replay_dead_letter(dlq_entry.id)?;
    assert_eq!(replayed.attempt, 0);
    assert_eq!(bus.dead_letter_count(), 0);

    let replay_drain = bus.drain();
    assert_eq!(replay_drain.delivered, 1);
    assert_eq!(replay_drain.retries, 0);
    assert_eq!(replay_drain.dead_lettered, 0);

    let captured = delivered_headers
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    assert_eq!(
        captured,
        vec![(
            Some(String::from(
                "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
            )),
            Some(String::from("req-25b-001")),
            1,
        )]
    );

    // Verify purge_dead_letters clears accumulated entries cleanly.
    fail_mode.store(true, Ordering::SeqCst);
    bus.publish("payments.settled", b"bad".to_vec(), BTreeMap::new())?;
    let _ = bus.drain();
    assert_eq!(bus.dead_letter_count(), 1);
    assert_eq!(bus.purge_dead_letters(), 1);
    assert_eq!(bus.dead_letter_count(), 0);
    Ok(())
}

#[tokio::test]
async fn event_bus_graceful_shutdown_drains_inflight_and_integrates_with_supervised_host()
-> Result<()> {
    let bus = EventBus::new();
    let delivered = Arc::new(Mutex::new(Vec::<String>::new()));
    let sink = Arc::clone(&delivered);
    let _sub = bus.subscribe(
        "order-indexer",
        TopicPattern::parse("orders.*")?,
        8,
        BackpressurePolicy::RejectFull,
        0,
        move |env| {
            sink.lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(env.payload_as_str().unwrap_or_default().to_owned());
            Ok(())
        },
    )?;

    // Enqueue events before shutdown without draining yet.
    bus.publish("orders.created", b"o-1".to_vec(), BTreeMap::new())?;
    bus.publish("orders.updated", b"o-2".to_vec(), BTreeMap::new())?;
    assert_eq!(bus.metrics().queued_events, 2);

    let bus_for_host = bus.clone();
    let mut host = SupervisedHostBuilder::new()
        .with_sleeper(DeterministicSleeper::new())
        .with_shutdown_timeout(Duration::from_secs(2))
        .add_worker(RestartPolicy::Never, move |_sp| {
            Ok(EventBusBackgroundService::new(
                "event-bus-drain",
                bus_for_host,
            ))
        })
        .build()?;

    let lifecycle = host.run_until_shutdown(async {}).await?;
    assert!(lifecycle.completed_cleanly());
    assert!(bus.is_shutdown());
    assert_eq!(bus.metrics().queued_events, 0);
    assert_eq!(
        *delivered.lock().unwrap_or_else(PoisonError::into_inner),
        vec![String::from("o-1"), String::from("o-2")]
    );

    // Subsequent publishes after shutdown are rejected cleanly.
    let err = bus
        .publish("orders.created", b"o-3".to_vec(), BTreeMap::new())
        .err();
    assert!(err.is_some());
    if let Some(err) = err {
        assert_eq!(err.code(), ERR_EVENT_BUS_SHUTDOWN);
    }
    Ok(())
}
