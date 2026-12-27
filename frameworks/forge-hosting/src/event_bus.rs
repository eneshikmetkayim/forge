//! Pure-safe in-process topic [`EventBus`] with wildcard routing (`*`, `#`),
//! bounded per-subscriber queues, configurable [`BackpressurePolicy`], retries,
//! Dead-Letter Queue (DLQ) inspection/replay, and graceful shutdown compatible
//! with [`crate::SupervisedHost`].

use core::fmt;
use core::str::FromStr;
use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use forge_foundation::{ForgeError, Result};

use crate::{
    BackgroundService, BoxFuture, ERR_EVENT_BUS_DEAD_LETTER_NOT_FOUND,
    ERR_EVENT_BUS_INVALID_SUBSCRIPTION, ERR_EVENT_BUS_INVALID_TOPIC, ERR_EVENT_BUS_QUEUE_FULL,
    ERR_EVENT_BUS_SHUTDOWN, ServiceContext,
};

/// Monotonic millisecond clock used by [`EventBus`] to stamp published and
/// dead-lettered events.
pub trait EventBusClock: Send + Sync + fmt::Debug {
    /// Returns the current timestamp in milliseconds.
    fn now_ms(&self) -> u64;
}

/// Production [`EventBusClock`] backed by [`SystemTime::now`] (UTC Unix epoch milliseconds).
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemEventBusClock;

impl EventBusClock for SystemEventBusClock {
    fn now_ms(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
    }
}

/// Deterministic, manually controllable [`EventBusClock`] for flake-free tests.
#[derive(Debug, Clone)]
pub struct ManualEventBusClock {
    now_ms: Arc<AtomicU64>,
}

impl Default for ManualEventBusClock {
    fn default() -> Self {
        Self::new(0)
    }
}

impl ManualEventBusClock {
    /// Creates a [`ManualEventBusClock`] initialized to `initial_ms`.
    pub fn new(initial_ms: u64) -> Self {
        Self {
            now_ms: Arc::new(AtomicU64::new(initial_ms)),
        }
    }

    /// Advances the clock atomically by `delta_ms` milliseconds.
    pub fn advance_millis(&self, delta_ms: u64) -> u64 {
        let mut current = self.now_ms.load(Ordering::SeqCst);
        loop {
            let next = current.saturating_add(delta_ms);
            match self.now_ms.compare_exchange_weak(
                current,
                next,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => return next,
                Err(observed) => current = observed,
            }
        }
    }

    /// Sets the clock directly to `timestamp_ms`.
    pub fn set_millis(&self, timestamp_ms: u64) {
        self.now_ms.store(timestamp_ms, Ordering::SeqCst);
    }
}

impl EventBusClock for ManualEventBusClock {
    fn now_ms(&self) -> u64 {
        self.now_ms.load(Ordering::SeqCst)
    }
}

/// Validates a concrete dot-separated publication topic name (e.g. `orders.created`).
///
/// Concrete topics reject empty strings, whitespace, control characters, empty
/// dot-separated segments (`orders..created`, `.orders`, `orders.`), and wildcard
/// tokens (`*`, `#`).
///
/// # Errors
///
/// Returns [`ERR_EVENT_BUS_INVALID_TOPIC`] if `topic` violates topic naming rules.
pub fn validate_topic(topic: &str) -> Result<()> {
    if topic.is_empty() {
        return Err(ForgeError::new(
            ERR_EVENT_BUS_INVALID_TOPIC,
            "topic must not be empty",
        ));
    }
    if topic
        .chars()
        .any(|ch| ch.is_whitespace() || ch.is_control())
    {
        return Err(ForgeError::new(
            ERR_EVENT_BUS_INVALID_TOPIC,
            format!("topic '{topic}' must not contain whitespace or control characters"),
        )
        .with_context(topic.to_owned()));
    }
    for segment in topic.split('.') {
        if segment.is_empty() {
            return Err(ForgeError::new(
                ERR_EVENT_BUS_INVALID_TOPIC,
                format!("topic '{topic}' contains an empty segment"),
            )
            .with_context(topic.to_owned()));
        }
        if segment.contains('*') || segment.contains('#') {
            return Err(ForgeError::new(
                ERR_EVENT_BUS_INVALID_TOPIC,
                format!("published topic '{topic}' must not contain wildcard characters"),
            )
            .with_context(topic.to_owned()));
        }
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum PatternSegment {
    Literal(String),
    SingleWildcard,
    MultiWildcard,
}

/// Validated dot-separated topic subscription pattern supporting exact topics
/// (`orders.created`), single-segment wildcards (`orders.*`), and multi-segment
/// wildcards (`orders.#`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TopicPattern {
    raw: String,
    segments: Vec<PatternSegment>,
}

impl TopicPattern {
    /// Parses and validates a topic pattern.
    ///
    /// # Rules
    ///
    /// - Must not be empty or contain whitespace/control characters.
    /// - Segments are separated by `.` and must not be empty.
    /// - `*` matches exactly one segment; `#` matches zero or more segments.
    /// - Wildcard characters `*` and `#` must occupy an entire segment (e.g. `orders.*`,
    ///   not `orders.foo*`).
    ///
    /// # Errors
    ///
    /// Returns [`ERR_EVENT_BUS_INVALID_TOPIC`] if `pattern` is malformed.
    pub fn parse(pattern: &str) -> Result<Self> {
        if pattern.is_empty() {
            return Err(ForgeError::new(
                ERR_EVENT_BUS_INVALID_TOPIC,
                "topic pattern must not be empty",
            ));
        }
        if pattern
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control())
        {
            return Err(ForgeError::new(
                ERR_EVENT_BUS_INVALID_TOPIC,
                format!(
                    "topic pattern '{pattern}' must not contain whitespace or control characters"
                ),
            )
            .with_context(pattern.to_owned()));
        }

        let mut segments = Vec::new();
        for seg in pattern.split('.') {
            if seg.is_empty() {
                return Err(ForgeError::new(
                    ERR_EVENT_BUS_INVALID_TOPIC,
                    format!("topic pattern '{pattern}' contains an empty segment"),
                )
                .with_context(pattern.to_owned()));
            }
            match seg {
                "*" => segments.push(PatternSegment::SingleWildcard),
                "#" => segments.push(PatternSegment::MultiWildcard),
                literal => {
                    if literal.contains('*') || literal.contains('#') {
                        return Err(ForgeError::new(
                            ERR_EVENT_BUS_INVALID_TOPIC,
                            format!(
                                "topic pattern '{pattern}' has wildcard embedded inside segment '{literal}'"
                            ),
                        )
                        .with_context(pattern.to_owned()));
                    }
                    segments.push(PatternSegment::Literal(literal.to_owned()));
                }
            }
        }

        Ok(Self {
            raw: pattern.to_owned(),
            segments,
        })
    }

    /// Returns the original validated pattern string.
    pub fn as_str(&self) -> &str {
        &self.raw
    }

    /// Returns `true` if `topic` is a valid concrete topic that matches this pattern.
    pub fn matches(&self, topic: &str) -> bool {
        if validate_topic(topic).is_err() {
            return false;
        }
        let topic_segments: Vec<&str> = topic.split('.').collect();
        self.matches_segments(&topic_segments)
    }

    fn matches_segments(&self, topic_segments: &[&str]) -> bool {
        let t_len = topic_segments.len();
        let mut prev = vec![false; t_len + 1];
        prev[0] = true;

        for segment in &self.segments {
            let mut curr = vec![false; t_len + 1];
            match segment {
                PatternSegment::MultiWildcard => {
                    curr[0] = prev[0];
                    for t_idx in 1..=t_len {
                        curr[t_idx] = prev[t_idx] || curr[t_idx - 1];
                    }
                }
                PatternSegment::SingleWildcard => {
                    curr[1..=t_len].copy_from_slice(&prev[..t_len]);
                }
                PatternSegment::Literal(expected) => {
                    for t_idx in 1..=t_len {
                        if prev[t_idx - 1] && topic_segments[t_idx - 1] == expected {
                            curr[t_idx] = true;
                        }
                    }
                }
            }
            prev = curr;
        }

        prev[t_len]
    }
}

impl FromStr for TopicPattern {
    type Err = ForgeError;

    fn from_str(s: &str) -> Result<Self> {
        Self::parse(s)
    }
}

impl fmt::Display for TopicPattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.raw)
    }
}

/// Queue overflow behavior enforced when a subscriber's bounded queue reaches
/// `max_queue_depth`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BackpressurePolicy {
    /// Reject incoming publications with [`ERR_EVENT_BUS_QUEUE_FULL`] and increment
    /// the rejected counter.
    RejectFull,
    /// Evict the oldest queued event to make room for the newest event and increment
    /// the dropped counter.
    DropOldest,
}

/// Unique handle identifying an active subscriber registered with [`EventBus`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SubscriptionId(pub u64);

impl fmt::Display for SubscriptionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "sub-{}", self.0)
    }
}

/// Event message envelope routed through [`EventBus`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventEnvelope {
    /// Monotonically increasing bus-assigned event identifier.
    pub id: u64,
    /// Validated concrete topic name (e.g. `orders.created`).
    pub topic: String,
    /// Raw event payload bytes.
    pub payload: Vec<u8>,
    /// Ordered correlation and routing headers (e.g. `traceparent`, `request_id`).
    pub headers: BTreeMap<String, String>,
    /// Publication timestamp in milliseconds from the bus clock.
    pub published_at_ms: u64,
    /// Delivery attempt number (`0` while queued, `1` on initial attempt, `> 1` on retry).
    pub attempt: u32,
}

impl EventEnvelope {
    /// Looks up a header value by exact key.
    pub fn header(&self, key: &str) -> Option<&str> {
        self.headers.get(key).map(String::as_str)
    }

    /// Returns the W3C `traceparent` header if present.
    pub fn traceparent(&self) -> Option<&str> {
        self.header("traceparent")
    }

    /// Returns the `request_id` correlation header if present.
    pub fn request_id(&self) -> Option<&str> {
        self.header("request_id")
    }

    /// Returns the payload interpreted as UTF-8 text if valid UTF-8.
    pub fn payload_as_str(&self) -> Option<&str> {
        core::str::from_utf8(&self.payload).ok()
    }
}

/// Dead-Letter Queue entry recorded when a subscriber exhausts its retry budget.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeadLetterEntry {
    /// Unique monotonically assigned dead-letter entry identifier.
    pub id: u64,
    /// Event envelope that failed processing (with `attempt` equal to the final attempt).
    pub envelope: EventEnvelope,
    /// Subscription identifier of the subscriber that failed delivery.
    pub subscription_id: SubscriptionId,
    /// Name of the subscriber that failed delivery.
    pub subscriber_name: String,
    /// Diagnostic reason reported by the final failed delivery attempt.
    pub reason: String,
    /// Total number of failed delivery attempts (`1 + max_retries`).
    pub failed_attempts: u32,
    /// Timestamp in milliseconds when the entry entered the dead-letter queue.
    pub dead_lettered_at_ms: u64,
}

/// Summary returned by [`EventBus::publish`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PublishReport {
    /// Bus-assigned identifier of the published event.
    pub event_id: u64,
    /// Number of active subscribers whose [`TopicPattern`] matched the topic.
    pub matched_subscribers: usize,
    /// Number of subscriber queues into which the event was enqueued.
    pub enqueued: usize,
    /// Number of older queued events evicted under [`BackpressurePolicy::DropOldest`].
    pub dropped_oldest: usize,
}

/// Summary returned by [`EventBus::drain`], [`EventBus::dispatch_all`], and
/// [`EventBus::shutdown`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DispatchReport {
    /// Total number of subscriber deliveries that succeeded.
    pub delivered: u64,
    /// Total number of retry attempts executed beyond initial attempts.
    pub retries: u64,
    /// Total number of deliveries routed to the Dead-Letter Queue after exhausting retries.
    pub dead_lettered: u64,
}

/// Diagnostic metrics snapshot exposed by [`EventBus::metrics`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct EventBusMetrics {
    /// Total number of accepted `publish` calls.
    pub published: u64,
    /// Total number of events enqueued across all subscriber queues.
    pub enqueued: u64,
    /// Total number of successfully delivered events.
    pub delivered: u64,
    /// Total number of retry attempts executed.
    pub retries: u64,
    /// Total number of oldest queued events evicted under [`BackpressurePolicy::DropOldest`].
    pub dropped_oldest: u64,
    /// Total number of subscriber enqueue rejections under [`BackpressurePolicy::RejectFull`].
    pub rejected: u64,
    /// Total number of deliveries routed to the Dead-Letter Queue.
    pub dead_lettered: u64,
    /// Total number of dead-letter entries replayed back into subscriber queues.
    pub replayed: u64,
    /// Current number of active subscribers.
    pub active_subscribers: usize,
    /// Current total number of events waiting in subscriber queues.
    pub queued_events: usize,
    /// Current number of entries stored in the Dead-Letter Queue.
    pub dead_letter_depth: usize,
}

/// Thread-safe event handler callback invoked when delivering an [`EventEnvelope`].
pub type EventHandler = Arc<dyn Fn(&EventEnvelope) -> Result<()> + Send + Sync>;

struct SubscriberState {
    id: SubscriptionId,
    name: String,
    pattern: TopicPattern,
    max_queue_depth: usize,
    backpressure: BackpressurePolicy,
    max_retries: u32,
    handler: EventHandler,
    queue: VecDeque<EventEnvelope>,
}

struct EventBusState {
    next_event_id: u64,
    next_subscription_id: u64,
    next_dead_letter_id: u64,
    shutdown: bool,
    subscribers: BTreeMap<SubscriptionId, SubscriberState>,
    dead_letters: Vec<DeadLetterEntry>,
    published: u64,
    enqueued: u64,
    delivered: u64,
    retries: u64,
    dropped_oldest: u64,
    rejected: u64,
    dead_lettered: u64,
    replayed: u64,
}

impl EventBusState {
    const fn new() -> Self {
        Self {
            next_event_id: 1,
            next_subscription_id: 1,
            next_dead_letter_id: 1,
            shutdown: false,
            subscribers: BTreeMap::new(),
            dead_letters: Vec::new(),
            published: 0,
            enqueued: 0,
            delivered: 0,
            retries: 0,
            dropped_oldest: 0,
            rejected: 0,
            dead_lettered: 0,
            replayed: 0,
        }
    }
}

struct EventBusInner {
    clock: Arc<dyn EventBusClock>,
    state: Mutex<EventBusState>,
}

/// Thread-safe, clonable, pure-safe in-process topic [`EventBus`] with bounded
/// per-subscriber queues, backpressure enforcement, retry budgets, Dead-Letter
/// Queue (DLQ) replay, and graceful shutdown.
#[derive(Clone)]
pub struct EventBus {
    inner: Arc<EventBusInner>,
}

impl Default for EventBus {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for EventBus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let metrics = self.metrics();
        f.debug_struct("EventBus")
            .field("shutdown", &self.is_shutdown())
            .field("active_subscribers", &metrics.active_subscribers)
            .field("queued_events", &metrics.queued_events)
            .field("dead_letter_depth", &metrics.dead_letter_depth)
            .finish()
    }
}

impl EventBus {
    /// Creates a new [`EventBus`] using [`SystemEventBusClock`].
    pub fn new() -> Self {
        Self::with_clock(SystemEventBusClock)
    }

    /// Creates a new [`EventBus`] driven by a custom [`EventBusClock`] (such as
    /// [`ManualEventBusClock`] for deterministic tests).
    pub fn with_clock<C: EventBusClock + 'static>(clock: C) -> Self {
        Self {
            inner: Arc::new(EventBusInner {
                clock: Arc::new(clock),
                state: Mutex::new(EventBusState::new()),
            }),
        }
    }

    /// Registers a subscriber for events matching `pattern`.
    ///
    /// # Errors
    ///
    /// - [`ERR_EVENT_BUS_SHUTDOWN`] if the bus has been shut down.
    /// - [`ERR_EVENT_BUS_INVALID_SUBSCRIPTION`] if `subscriber_name` is blank or
    ///   `max_queue_depth == 0`.
    pub fn subscribe<F>(
        &self,
        subscriber_name: impl Into<String>,
        pattern: TopicPattern,
        max_queue_depth: usize,
        backpressure: BackpressurePolicy,
        max_retries: u32,
        handler: F,
    ) -> Result<SubscriptionId>
    where
        F: Fn(&EventEnvelope) -> Result<()> + Send + Sync + 'static,
    {
        let name = subscriber_name.into();
        if name.trim().is_empty() {
            return Err(ForgeError::new(
                ERR_EVENT_BUS_INVALID_SUBSCRIPTION,
                "subscriber_name must not be empty",
            ));
        }
        if max_queue_depth == 0 {
            return Err(ForgeError::new(
                ERR_EVENT_BUS_INVALID_SUBSCRIPTION,
                "max_queue_depth must be at least 1",
            )
            .with_context(name));
        }

        let mut state = self.lock_state();
        if state.shutdown {
            return Err(ForgeError::new(
                ERR_EVENT_BUS_SHUTDOWN,
                "cannot subscribe to an event bus that is shut down",
            ));
        }

        let id = SubscriptionId(state.next_subscription_id);
        state.next_subscription_id = state.next_subscription_id.saturating_add(1);
        state.subscribers.insert(
            id,
            SubscriberState {
                id,
                name,
                pattern,
                max_queue_depth,
                backpressure,
                max_retries,
                handler: Arc::new(handler),
                queue: VecDeque::with_capacity(max_queue_depth.min(64)),
            },
        );
        Ok(id)
    }

    /// Removes a previously registered subscriber, dropping any undelivered events
    /// queued solely for that subscriber.
    ///
    /// Returns `true` if the subscription existed and was removed.
    pub fn unsubscribe(&self, id: SubscriptionId) -> bool {
        let mut state = self.lock_state();
        state.subscribers.remove(&id).is_some()
    }

    /// Publishes an event on `topic`, deterministically routing it to all matching
    /// subscribers in registration order while enforcing each subscriber's
    /// [`BackpressurePolicy`].
    ///
    /// If any matching subscriber uses [`BackpressurePolicy::RejectFull`] and its
    /// queue is full, the publication is rejected atomically with
    /// [`ERR_EVENT_BUS_QUEUE_FULL`] (incrementing the rejected metric without
    /// partially enqueueing into other subscribers).
    ///
    /// # Errors
    ///
    /// - [`ERR_EVENT_BUS_SHUTDOWN`] if [`Self::shutdown`] has already been invoked.
    /// - [`ERR_EVENT_BUS_INVALID_TOPIC`] if `topic` is invalid.
    /// - [`ERR_EVENT_BUS_QUEUE_FULL`] if any matching [`BackpressurePolicy::RejectFull`]
    ///   subscriber is at capacity.
    pub fn publish(
        &self,
        topic: impl AsRef<str>,
        payload: impl Into<Vec<u8>>,
        headers: BTreeMap<String, String>,
    ) -> Result<PublishReport> {
        let topic_str = topic.as_ref();
        validate_topic(topic_str)?;
        let topic_segments: Vec<&str> = topic_str.split('.').collect();
        let payload_bytes = payload.into();
        let published_at_ms = self.inner.clock.now_ms();

        let mut state = self.lock_state();
        if state.shutdown {
            return Err(ForgeError::new(
                ERR_EVENT_BUS_SHUTDOWN,
                "cannot publish event: event bus is shut down",
            )
            .with_context(topic_str.to_owned()));
        }

        let matching_ids: Vec<SubscriptionId> = state
            .subscribers
            .iter()
            .filter_map(|(&id, sub)| sub.pattern.matches_segments(&topic_segments).then_some(id))
            .collect();

        // Check RejectFull subscribers up front so publication rejection is atomic.
        let mut rejected_names = Vec::new();
        for &id in &matching_ids {
            if let Some(sub) = state.subscribers.get(&id)
                && sub.backpressure == BackpressurePolicy::RejectFull
                && sub.queue.len() >= sub.max_queue_depth
            {
                rejected_names.push(sub.name.clone());
            }
        }
        if !rejected_names.is_empty() {
            state.rejected = state
                .rejected
                .saturating_add(u64::try_from(rejected_names.len()).unwrap_or(u64::MAX));
            let joined = rejected_names.join(", ");
            return Err(ForgeError::new(
                ERR_EVENT_BUS_QUEUE_FULL,
                format!("subscriber queue(s) full under RejectFull policy: {joined}"),
            )
            .with_context(joined));
        }

        let event_id = state.next_event_id;
        state.next_event_id = state.next_event_id.saturating_add(1);
        state.published = state.published.saturating_add(1);

        let envelope = EventEnvelope {
            id: event_id,
            topic: topic_str.to_owned(),
            payload: payload_bytes,
            headers,
            published_at_ms,
            attempt: 0,
        };

        let mut enqueued = 0_usize;
        let mut dropped_oldest = 0_usize;

        for &id in &matching_ids {
            if let Some(sub) = state.subscribers.get_mut(&id) {
                if sub.queue.len() >= sub.max_queue_depth {
                    let _ = sub.queue.pop_front();
                    dropped_oldest += 1;
                }
                sub.queue.push_back(envelope.clone());
                enqueued += 1;
            }
        }

        state.enqueued = state
            .enqueued
            .saturating_add(u64::try_from(enqueued).unwrap_or(u64::MAX));
        state.dropped_oldest = state
            .dropped_oldest
            .saturating_add(u64::try_from(dropped_oldest).unwrap_or(u64::MAX));

        Ok(PublishReport {
            event_id,
            matched_subscribers: matching_ids.len(),
            enqueued,
            dropped_oldest,
        })
    }

    /// Drains and dispatches all currently queued events across all subscribers in
    /// deterministic registration order, honoring each subscriber's `max_retries`
    /// budget and routing exhausted failures into the Dead-Letter Queue.
    pub fn drain(&self) -> DispatchReport {
        let mut report = DispatchReport::default();

        while let Some(task) = self.pop_next_delivery() {
            let outcome = execute_delivery(task);
            let mut state = self.lock_state();
            report.retries = report.retries.saturating_add(outcome.retries);
            state.retries = state.retries.saturating_add(outcome.retries);

            match outcome.status {
                DeliveryOutcomeStatus::Delivered => {
                    report.delivered = report.delivered.saturating_add(1);
                    state.delivered = state.delivered.saturating_add(1);
                }
                DeliveryOutcomeStatus::DeadLettered {
                    envelope,
                    reason,
                    failed_attempts,
                } => {
                    let dlq_id = state.next_dead_letter_id;
                    state.next_dead_letter_id = state.next_dead_letter_id.saturating_add(1);
                    let dead_lettered_at_ms = self.inner.clock.now_ms();
                    state.dead_letters.push(DeadLetterEntry {
                        id: dlq_id,
                        envelope,
                        subscription_id: outcome.subscription_id,
                        subscriber_name: outcome.subscriber_name,
                        reason,
                        failed_attempts,
                        dead_lettered_at_ms,
                    });
                    report.dead_lettered = report.dead_lettered.saturating_add(1);
                    state.dead_lettered = state.dead_lettered.saturating_add(1);
                }
            }
        }

        report
    }

    /// Alias for [`Self::drain`] that dispatches all queued events across all subscribers.
    pub fn dispatch_all(&self) -> DispatchReport {
        self.drain()
    }

    /// Returns a cloned snapshot of all entries currently in the Dead-Letter Queue.
    pub fn dead_letters(&self) -> Vec<DeadLetterEntry> {
        self.lock_state().dead_letters.clone()
    }

    /// Returns the number of entries currently stored in the Dead-Letter Queue.
    pub fn dead_letter_count(&self) -> usize {
        self.lock_state().dead_letters.len()
    }

    /// Re-enqueues a dead-lettered event back into its target subscriber's queue
    /// (resetting `attempt` to `0`) and removes it from the Dead-Letter Queue.
    ///
    /// Call [`Self::drain`] / [`Self::dispatch_all`] afterwards to dispatch the
    /// replayed event.
    ///
    /// # Errors
    ///
    /// - [`ERR_EVENT_BUS_SHUTDOWN`] if the bus has been shut down.
    /// - [`ERR_EVENT_BUS_DEAD_LETTER_NOT_FOUND`] if no dead-letter entry matches `dead_letter_id`.
    /// - [`ERR_EVENT_BUS_INVALID_SUBSCRIPTION`] if the target subscriber is no longer registered.
    /// - [`ERR_EVENT_BUS_QUEUE_FULL`] if the target subscriber uses
    ///   [`BackpressurePolicy::RejectFull`] and its queue is full (entry remains in DLQ).
    pub fn replay_dead_letter(&self, dead_letter_id: u64) -> Result<EventEnvelope> {
        let mut state = self.lock_state();
        if state.shutdown {
            return Err(ForgeError::new(
                ERR_EVENT_BUS_SHUTDOWN,
                "cannot replay dead letter: event bus is shut down",
            ));
        }

        let Some(pos) = state
            .dead_letters
            .iter()
            .position(|entry| entry.id == dead_letter_id)
        else {
            return Err(ForgeError::new(
                ERR_EVENT_BUS_DEAD_LETTER_NOT_FOUND,
                format!("dead-letter entry {dead_letter_id} not found"),
            )
            .with_context(dead_letter_id.to_string()));
        };

        let target_sub_id = state.dead_letters[pos].subscription_id;
        let target_sub_name = state.dead_letters[pos].subscriber_name.clone();
        let resolved_sub_id = if state.subscribers.contains_key(&target_sub_id) {
            Some(target_sub_id)
        } else {
            state
                .subscribers
                .iter()
                .find_map(|(&id, sub)| (sub.name == target_sub_name).then_some(id))
        };

        let Some(sub_id) = resolved_sub_id else {
            return Err(ForgeError::new(
                ERR_EVENT_BUS_INVALID_SUBSCRIPTION,
                format!(
                    "cannot replay dead-letter entry {dead_letter_id}: subscriber '{target_sub_name}' is no longer registered"
                ),
            )
            .with_context(target_sub_name));
        };

        let mut dropped_one = false;
        let full_sub_name = state.subscribers.get(&sub_id).and_then(|sub| {
            (sub.queue.len() >= sub.max_queue_depth
                && sub.backpressure == BackpressurePolicy::RejectFull)
                .then(|| sub.name.clone())
        });
        if let Some(sub_name) = full_sub_name {
            state.rejected = state.rejected.saturating_add(1);
            return Err(ForgeError::new(
                ERR_EVENT_BUS_QUEUE_FULL,
                format!(
                    "cannot replay dead-letter entry {dead_letter_id}: subscriber '{sub_name}' queue is full"
                ),
            )
            .with_context(sub_name));
        }

        let mut entry = state.dead_letters.remove(pos);
        entry.envelope.attempt = 0;
        let replayed_envelope = entry.envelope.clone();

        if let Some(sub) = state.subscribers.get_mut(&sub_id) {
            if sub.queue.len() >= sub.max_queue_depth {
                let _ = sub.queue.pop_front();
                dropped_one = true;
            }
            sub.queue.push_back(entry.envelope);
        }

        state.enqueued = state.enqueued.saturating_add(1);
        state.replayed = state.replayed.saturating_add(1);
        if dropped_one {
            state.dropped_oldest = state.dropped_oldest.saturating_add(1);
        }

        Ok(replayed_envelope)
    }

    /// Removes all entries from the Dead-Letter Queue, returning how many entries were purged.
    pub fn purge_dead_letters(&self) -> usize {
        let mut state = self.lock_state();
        let count = state.dead_letters.len();
        state.dead_letters.clear();
        count
    }

    /// Initiates graceful shutdown: immediately rejects any new `publish`,
    /// `subscribe`, or `replay_dead_letter` calls with [`ERR_EVENT_BUS_SHUTDOWN`],
    /// then drains all in-flight queued events before returning.
    ///
    /// Calling `shutdown()` multiple times is idempotent.
    pub fn shutdown(&self) -> DispatchReport {
        {
            let mut state = self.lock_state();
            state.shutdown = true;
        }
        self.drain()
    }

    /// Returns `true` if [`Self::shutdown`] has been invoked.
    pub fn is_shutdown(&self) -> bool {
        self.lock_state().shutdown
    }

    /// Returns a diagnostic [`EventBusMetrics`] snapshot.
    pub fn metrics(&self) -> EventBusMetrics {
        let state = self.lock_state();
        let queued_events = state.subscribers.values().map(|sub| sub.queue.len()).sum();
        EventBusMetrics {
            published: state.published,
            enqueued: state.enqueued,
            delivered: state.delivered,
            retries: state.retries,
            dropped_oldest: state.dropped_oldest,
            rejected: state.rejected,
            dead_lettered: state.dead_lettered,
            replayed: state.replayed,
            active_subscribers: state.subscribers.len(),
            queued_events,
            dead_letter_depth: state.dead_letters.len(),
        }
    }

    fn pop_next_delivery(&self) -> Option<PendingDelivery> {
        let mut state = self.lock_state();
        for sub in state.subscribers.values_mut() {
            if let Some(envelope) = sub.queue.pop_front() {
                return Some(PendingDelivery {
                    subscription_id: sub.id,
                    subscriber_name: sub.name.clone(),
                    max_retries: sub.max_retries,
                    handler: Arc::clone(&sub.handler),
                    envelope,
                });
            }
        }
        None
    }

    fn lock_state(&self) -> std::sync::MutexGuard<'_, EventBusState> {
        self.inner
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }
}

struct PendingDelivery {
    subscription_id: SubscriptionId,
    subscriber_name: String,
    max_retries: u32,
    handler: EventHandler,
    envelope: EventEnvelope,
}

enum DeliveryOutcomeStatus {
    Delivered,
    DeadLettered {
        envelope: EventEnvelope,
        reason: String,
        failed_attempts: u32,
    },
}

struct DeliveryOutcome {
    subscription_id: SubscriptionId,
    subscriber_name: String,
    retries: u64,
    status: DeliveryOutcomeStatus,
}

fn execute_delivery(mut task: PendingDelivery) -> DeliveryOutcome {
    let max_attempts = task.max_retries.saturating_add(1);
    let mut last_reason = String::new();
    let mut retries = 0_u64;

    for attempt in 1..=max_attempts {
        if attempt > 1 {
            retries = retries.saturating_add(1);
        }
        task.envelope.attempt = attempt;
        match (task.handler)(&task.envelope) {
            Ok(()) => {
                return DeliveryOutcome {
                    subscription_id: task.subscription_id,
                    subscriber_name: task.subscriber_name,
                    retries,
                    status: DeliveryOutcomeStatus::Delivered,
                };
            }
            Err(err) => {
                last_reason = err.to_string();
            }
        }
    }

    DeliveryOutcome {
        subscription_id: task.subscription_id,
        subscriber_name: task.subscriber_name,
        retries,
        status: DeliveryOutcomeStatus::DeadLettered {
            envelope: task.envelope,
            reason: last_reason,
            failed_attempts: max_attempts,
        },
    }
}

/// Hosted [`BackgroundService`] adapter integrating [`EventBus`] graceful shutdown
/// cleanly into [`crate::Host`] and [`crate::SupervisedHost`].
///
/// While active, the service waits for cooperative cancellation via
/// [`ServiceContext::shutdown_token`]; upon cancellation, it invokes
/// [`EventBus::shutdown`] to reject new publications and drain all in-flight
/// queued events before exiting cleanly.
#[derive(Debug, Clone)]
pub struct EventBusBackgroundService {
    name: String,
    bus: EventBus,
}

impl EventBusBackgroundService {
    /// Creates a new [`EventBusBackgroundService`] managing `bus` under `name`.
    pub fn new(name: impl Into<String>, bus: EventBus) -> Self {
        Self {
            name: name.into(),
            bus,
        }
    }

    /// Returns a reference to the underlying [`EventBus`].
    pub const fn bus(&self) -> &EventBus {
        &self.bus
    }
}

impl BackgroundService for EventBusBackgroundService {
    fn name(&self) -> &str {
        &self.name
    }

    fn run(&self, ctx: ServiceContext) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            ctx.shutdown_token().cancelled().await;
            let report = self.bus.shutdown();
            tracing::info!(
                service = %self.name,
                delivered = report.delivered,
                retries = report.retries,
                dead_lettered = report.dead_lettered,
                "event bus drained in-flight events during graceful shutdown"
            );
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn topic_validation_and_wildcard_matching_rules() -> Result<()> {
        for invalid in [
            "",
            " ",
            "orders created",
            ".orders",
            "orders.",
            "orders..created",
            "orders.*",
            "orders.#",
        ] {
            let err = validate_topic(invalid).err();
            assert!(err.is_some(), "expected invalid topic: {invalid:?}");
            if let Some(err) = err {
                assert_eq!(err.code(), ERR_EVENT_BUS_INVALID_TOPIC);
            }
        }

        for invalid_pat in [
            "",
            "orders created",
            ".orders",
            "orders.",
            "orders..*",
            "orders.foo*",
            "orders.#bar",
        ] {
            let err = TopicPattern::parse(invalid_pat).err();
            assert!(err.is_some(), "expected invalid pattern: {invalid_pat:?}");
            if let Some(err) = err {
                assert_eq!(err.code(), ERR_EVENT_BUS_INVALID_TOPIC);
            }
        }

        let exact = TopicPattern::parse("orders.created")?;
        assert!(exact.matches("orders.created"));
        assert!(!exact.matches("orders.updated"));
        assert!(!exact.matches("orders.eu.created"));

        let single = TopicPattern::parse("orders.*")?;
        assert!(single.matches("orders.created"));
        assert!(single.matches("orders.cancelled"));
        assert!(!single.matches("orders"));
        assert!(!single.matches("orders.eu.created"));

        let multi = TopicPattern::parse("orders.#")?;
        assert!(multi.matches("orders"));
        assert!(multi.matches("orders.created"));
        assert!(multi.matches("orders.eu.v2.created"));
        assert!(!multi.matches("payments.created"));

        let middle_multi = TopicPattern::parse("orders.#.failed")?;
        assert!(middle_multi.matches("orders.failed"));
        assert!(middle_multi.matches("orders.eu.v2.failed"));
        assert!(!middle_multi.matches("orders.eu.succeeded"));

        Ok(())
    }

    #[test]
    fn unsubscribe_stops_future_deliveries() -> Result<()> {
        let bus = EventBus::new();
        let delivered = Arc::new(Mutex::new(Vec::<u64>::new()));
        let sink = Arc::clone(&delivered);

        let sub = bus.subscribe(
            "audit",
            TopicPattern::parse("orders.*")?,
            4,
            BackpressurePolicy::RejectFull,
            0,
            move |env| {
                sink.lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push(env.id);
                Ok(())
            },
        )?;

        let r1 = bus.publish("orders.created", b"a".to_vec(), BTreeMap::new())?;
        assert_eq!(r1.enqueued, 1);
        assert!(bus.unsubscribe(sub));
        assert!(!bus.unsubscribe(sub));

        let r2 = bus.publish("orders.updated", b"b".to_vec(), BTreeMap::new())?;
        assert_eq!(r2.matched_subscribers, 0);
        assert_eq!(r2.enqueued, 0);
        assert_eq!(bus.drain().delivered, 0);
        assert!(
            delivered
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .is_empty()
        );
        Ok(())
    }
}
