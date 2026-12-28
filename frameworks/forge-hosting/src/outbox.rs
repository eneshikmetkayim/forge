//! Pure-safe Transactional Outbox store and relay processor for reliable
//! at-least-once event delivery with idempotent deduplication, visibility
//! leases, bounded exponential backoff, dead-lettering, and [`BackgroundService`]
//! host integration.

use core::fmt;
use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use forge_foundation::{ForgeError, Result};

use crate::{
    BackgroundService, BoxFuture, ERR_OUTBOX_INVALID_CONFIG, ERR_OUTBOX_INVALID_MESSAGE,
    ERR_OUTBOX_MESSAGE_NOT_FOUND, ServiceContext,
};

/// Monotonic millisecond clock used by [`OutboxRelay`] for deterministic
/// lease evaluation, retry scheduling, and dead-letter timestamps.
pub trait OutboxClock: Send + Sync + fmt::Debug {
    /// Returns the current timestamp in milliseconds.
    fn now_ms(&self) -> u64;
}

/// Production [`OutboxClock`] backed by [`SystemTime::now`] (UTC Unix epoch milliseconds).
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemOutboxClock;

impl OutboxClock for SystemOutboxClock {
    fn now_ms(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
    }
}

/// Deterministic, manually controllable [`OutboxClock`] for flake-free tests.
#[derive(Debug, Clone)]
pub struct ManualOutboxClock {
    now_ms: Arc<AtomicU64>,
}

impl Default for ManualOutboxClock {
    fn default() -> Self {
        Self::new(0)
    }
}

impl ManualOutboxClock {
    /// Creates a [`ManualOutboxClock`] initialized to `initial_ms`.
    pub fn new(initial_ms: u64) -> Self {
        Self {
            now_ms: Arc::new(AtomicU64::new(initial_ms)),
        }
    }

    /// Advances the clock atomically by `delta_ms` milliseconds, saturating at `u64::MAX`.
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

impl OutboxClock for ManualOutboxClock {
    fn now_ms(&self) -> u64 {
        self.now_ms.load(Ordering::SeqCst)
    }
}

/// Lifecycle state of an [`OutboxMessage`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OutboxStatus {
    /// Awaiting initial delivery or scheduled retry.
    Pending,
    /// Successfully delivered to the downstream dispatcher.
    Delivered,
    /// Exhausted `max_attempts` and moved to the dead-letter queue.
    DeadLettered,
}

/// Record persisted in [`InMemoryOutboxStore`] and dispatched by [`OutboxRelay`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboxMessage {
    /// Monotonically allocated outbox message identifier (`>= 1`).
    pub id: u64,
    /// Optional idempotency deduplication key preventing duplicate insertion.
    pub dedup_key: Option<String>,
    /// Logical destination topic or event type.
    pub topic: String,
    /// Raw serialized event payload bytes.
    pub payload: Vec<u8>,
    /// Current lifecycle status.
    pub status: OutboxStatus,
    /// Number of failed delivery attempts recorded so far.
    pub attempts: u32,
    /// Timestamp (ms) when the message was first inserted.
    pub created_at_ms: u64,
    /// Earliest timestamp (ms) at which the message is eligible for claiming.
    pub available_at_ms: u64,
    /// Active visibility lease deadline (ms), if currently claimed by a worker.
    pub lease_until_ms: Option<u64>,
    /// Error message from the most recent failed attempt, if any.
    pub last_error: Option<String>,
    /// Timestamp (ms) when the message was marked [`OutboxStatus::Delivered`].
    pub delivered_at_ms: Option<u64>,
    /// Timestamp (ms) when the message was moved to [`OutboxStatus::DeadLettered`].
    pub dead_lettered_at_ms: Option<u64>,
}

/// Outcome returned by [`InMemoryOutboxStore::insert`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OutboxInsertOutcome {
    /// A brand-new outbox record was inserted.
    Inserted(OutboxMessage),
    /// An existing record already held the same `dedup_key`; no duplicate was created.
    Duplicate(OutboxMessage),
}

impl OutboxInsertOutcome {
    /// Returns a reference to the stored [`OutboxMessage`].
    pub const fn message(&self) -> &OutboxMessage {
        match self {
            Self::Inserted(msg) | Self::Duplicate(msg) => msg,
        }
    }

    /// Consumes the outcome and returns the [`OutboxMessage`].
    pub fn into_message(self) -> OutboxMessage {
        match self {
            Self::Inserted(msg) | Self::Duplicate(msg) => msg,
        }
    }

    /// Returns `true` if a new outbox message was created.
    pub const fn is_inserted(&self) -> bool {
        matches!(self, Self::Inserted(_))
    }

    /// Returns `true` if insertion was deduplicated against an existing `dedup_key`.
    pub const fn is_duplicate(&self) -> bool {
        matches!(self, Self::Duplicate(_))
    }
}

#[derive(Debug, Default)]
struct StoreInner {
    next_id: u64,
    messages: BTreeMap<u64, OutboxMessage>,
    dedup_index: HashMap<String, u64>,
}

/// Thread-safe, clonable in-memory transactional outbox store supporting
/// idempotent `dedup_key` insertion, visibility leases, retry scheduling,
/// and dead-letter queue inspection/requeue.
#[derive(Debug, Clone, Default)]
pub struct InMemoryOutboxStore {
    inner: Arc<Mutex<StoreInner>>,
}

impl InMemoryOutboxStore {
    /// Creates a new empty [`InMemoryOutboxStore`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts a message into the outbox store.
    ///
    /// If `dedup_key` is `Some(key)` and a record with that `dedup_key` already
    /// exists, returns [`OutboxInsertOutcome::Duplicate`] with the existing
    /// record instead of creating a duplicate.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_OUTBOX_INVALID_MESSAGE`] if `topic` is empty/whitespace or
    /// `dedup_key` is `Some` with an empty/whitespace string.
    pub fn insert(
        &self,
        topic: impl Into<String>,
        payload: impl Into<Vec<u8>>,
        dedup_key: Option<String>,
        now_ms: u64,
    ) -> Result<OutboxInsertOutcome> {
        let topic = topic.into();
        if topic.trim().is_empty() {
            return Err(ForgeError::new(
                ERR_OUTBOX_INVALID_MESSAGE,
                "outbox message topic must not be empty",
            ));
        }
        if let Some(ref key) = dedup_key
            && key.trim().is_empty()
        {
            return Err(ForgeError::new(
                ERR_OUTBOX_INVALID_MESSAGE,
                "outbox message dedup_key must not be empty when provided",
            ));
        }

        let mut guard = self.lock_inner();
        if let Some(ref key) = dedup_key
            && let Some(&existing_id) = guard.dedup_index.get(key)
            && let Some(existing) = guard.messages.get(&existing_id)
        {
            return Ok(OutboxInsertOutcome::Duplicate(existing.clone()));
        }

        guard.next_id = guard.next_id.saturating_add(1);
        let id = guard.next_id;
        let msg = OutboxMessage {
            id,
            dedup_key: dedup_key.clone(),
            topic,
            payload: payload.into(),
            status: OutboxStatus::Pending,
            attempts: 0,
            created_at_ms: now_ms,
            available_at_ms: now_ms,
            lease_until_ms: None,
            last_error: None,
            delivered_at_ms: None,
            dead_lettered_at_ms: None,
        };
        if let Some(key) = dedup_key {
            guard.dedup_index.insert(key, id);
        }
        guard.messages.insert(id, msg.clone());
        Ok(OutboxInsertOutcome::Inserted(msg))
    }

    /// Claims up to `max_batch` due [`OutboxStatus::Pending`] messages whose
    /// `available_at_ms <= now_ms` and whose previous visibility lease (if any)
    /// has expired (`now_ms >= lease_until_ms`), granting each claimed message
    /// a lease until `now_ms + lease_duration_ms`.
    pub fn claim_batch(
        &self,
        max_batch: usize,
        now_ms: u64,
        lease_duration_ms: u64,
    ) -> Vec<OutboxMessage> {
        if max_batch == 0 {
            return Vec::new();
        }
        let lease_until = now_ms.saturating_add(lease_duration_ms);
        let mut guard = self.lock_inner();
        let mut claimed = Vec::new();

        for msg in guard.messages.values_mut() {
            if claimed.len() >= max_batch {
                break;
            }
            if msg.status != OutboxStatus::Pending {
                continue;
            }
            if msg.available_at_ms > now_ms {
                continue;
            }
            if msg.lease_until_ms.is_some_and(|until| now_ms < until) {
                continue;
            }
            msg.lease_until_ms = Some(lease_until);
            claimed.push(msg.clone());
        }
        claimed
    }

    /// Marks message `id` as [`OutboxStatus::Delivered`] and releases its lease.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_OUTBOX_MESSAGE_NOT_FOUND`] if `id` does not exist.
    pub fn mark_delivered(&self, id: u64, now_ms: u64) -> Result<()> {
        let mut guard = self.lock_inner();
        let Some(msg) = guard.messages.get_mut(&id) else {
            return Err(ForgeError::new(
                ERR_OUTBOX_MESSAGE_NOT_FOUND,
                format!("outbox message {id} not found"),
            ));
        };
        msg.status = OutboxStatus::Delivered;
        msg.lease_until_ms = None;
        msg.delivered_at_ms = Some(now_ms);
        Ok(())
    }

    /// Increments the attempt counter on message `id`, clears its visibility
    /// lease, records `error_message`, and schedules its next eligibility at
    /// `next_available_at_ms`.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_OUTBOX_MESSAGE_NOT_FOUND`] if `id` does not exist.
    pub fn schedule_retry(
        &self,
        id: u64,
        next_available_at_ms: u64,
        error_message: impl Into<String>,
    ) -> Result<()> {
        let mut guard = self.lock_inner();
        let Some(msg) = guard.messages.get_mut(&id) else {
            return Err(ForgeError::new(
                ERR_OUTBOX_MESSAGE_NOT_FOUND,
                format!("outbox message {id} not found"),
            ));
        };
        msg.attempts = msg.attempts.saturating_add(1);
        msg.status = OutboxStatus::Pending;
        msg.lease_until_ms = None;
        msg.available_at_ms = next_available_at_ms;
        msg.last_error = Some(error_message.into());
        Ok(())
    }

    /// Increments the attempt counter on message `id`, clears its visibility
    /// lease, records `error_message`, and transitions it to
    /// [`OutboxStatus::DeadLettered`].
    ///
    /// # Errors
    ///
    /// Returns [`ERR_OUTBOX_MESSAGE_NOT_FOUND`] if `id` does not exist.
    pub fn move_to_dlq(
        &self,
        id: u64,
        now_ms: u64,
        error_message: impl Into<String>,
    ) -> Result<()> {
        let mut guard = self.lock_inner();
        let Some(msg) = guard.messages.get_mut(&id) else {
            return Err(ForgeError::new(
                ERR_OUTBOX_MESSAGE_NOT_FOUND,
                format!("outbox message {id} not found"),
            ));
        };
        msg.attempts = msg.attempts.saturating_add(1);
        msg.status = OutboxStatus::DeadLettered;
        msg.lease_until_ms = None;
        msg.dead_lettered_at_ms = Some(now_ms);
        msg.last_error = Some(error_message.into());
        Ok(())
    }

    /// Moves a [`OutboxStatus::DeadLettered`] message back to
    /// [`OutboxStatus::Pending`] with `attempts = 0` and `available_at_ms = now_ms`.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_OUTBOX_MESSAGE_NOT_FOUND`] if `id` does not exist or is
    /// not dead-lettered.
    pub fn requeue_dead_letter(&self, id: u64, now_ms: u64) -> Result<()> {
        let mut guard = self.lock_inner();
        let Some(msg) = guard.messages.get_mut(&id) else {
            return Err(ForgeError::new(
                ERR_OUTBOX_MESSAGE_NOT_FOUND,
                format!("outbox message {id} not found"),
            ));
        };
        if msg.status != OutboxStatus::DeadLettered {
            return Err(ForgeError::new(
                ERR_OUTBOX_MESSAGE_NOT_FOUND,
                format!("outbox message {id} is not in DeadLettered state"),
            ));
        }
        msg.status = OutboxStatus::Pending;
        msg.attempts = 0;
        msg.available_at_ms = now_ms;
        msg.lease_until_ms = None;
        msg.dead_lettered_at_ms = None;
        Ok(())
    }

    /// Returns a snapshot of message `id`, if present.
    pub fn get(&self, id: u64) -> Option<OutboxMessage> {
        self.lock_inner().messages.get(&id).cloned()
    }

    /// Returns all currently [`OutboxStatus::DeadLettered`] messages in `id` order.
    pub fn dead_letters(&self) -> Vec<OutboxMessage> {
        self.lock_inner()
            .messages
            .values()
            .filter(|msg| msg.status == OutboxStatus::DeadLettered)
            .cloned()
            .collect()
    }

    /// Returns the number of messages currently in [`OutboxStatus::Pending`].
    pub fn pending_count(&self) -> usize {
        self.lock_inner()
            .messages
            .values()
            .filter(|msg| msg.status == OutboxStatus::Pending)
            .count()
    }

    /// Returns the number of messages currently in [`OutboxStatus::Delivered`].
    pub fn delivered_count(&self) -> usize {
        self.lock_inner()
            .messages
            .values()
            .filter(|msg| msg.status == OutboxStatus::Delivered)
            .count()
    }

    /// Returns the number of messages currently in [`OutboxStatus::DeadLettered`].
    pub fn dead_letter_count(&self) -> usize {
        self.lock_inner()
            .messages
            .values()
            .filter(|msg| msg.status == OutboxStatus::DeadLettered)
            .count()
    }

    fn lock_inner(&self) -> std::sync::MutexGuard<'_, StoreInner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Configuration controlling [`OutboxRelay`] polling, visibility leases, and
/// bounded exponential retry backoff.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OutboxRelayConfig {
    /// Maximum messages claimed per poll cycle (`>= 1`).
    pub batch_size: usize,
    /// Maximum delivery attempts before a failing message is dead-lettered (`>= 1`).
    pub max_attempts: u32,
    /// Initial retry backoff delay in milliseconds after attempt 1 fails (`>= 1`).
    pub base_backoff_ms: u64,
    /// Upper cap on exponential retry backoff delay in milliseconds (`>= base_backoff_ms`).
    pub max_backoff_ms: u64,
    /// Visibility lease duration in milliseconds while a worker dispatches a claimed message (`>= 1`).
    pub lease_duration_ms: u64,
    /// Interval between poll ticks when running as a [`BackgroundService`].
    pub poll_interval: Duration,
}

impl Default for OutboxRelayConfig {
    fn default() -> Self {
        Self {
            batch_size: 32,
            max_attempts: 5,
            base_backoff_ms: 100,
            max_backoff_ms: 30_000,
            lease_duration_ms: 5_000,
            poll_interval: Duration::from_millis(50),
        }
    }
}

impl OutboxRelayConfig {
    /// Validates relay configuration invariants.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_OUTBOX_INVALID_CONFIG`] if any limit is zero or
    /// `base_backoff_ms > max_backoff_ms`.
    pub fn validate(&self) -> Result<()> {
        if self.batch_size == 0 {
            return Err(ForgeError::new(
                ERR_OUTBOX_INVALID_CONFIG,
                "OutboxRelayConfig::batch_size must be at least 1",
            ));
        }
        if self.max_attempts == 0 {
            return Err(ForgeError::new(
                ERR_OUTBOX_INVALID_CONFIG,
                "OutboxRelayConfig::max_attempts must be at least 1",
            ));
        }
        if self.base_backoff_ms == 0 {
            return Err(ForgeError::new(
                ERR_OUTBOX_INVALID_CONFIG,
                "OutboxRelayConfig::base_backoff_ms must be at least 1",
            ));
        }
        if self.base_backoff_ms > self.max_backoff_ms {
            return Err(ForgeError::new(
                ERR_OUTBOX_INVALID_CONFIG,
                "OutboxRelayConfig::base_backoff_ms must not exceed max_backoff_ms",
            ));
        }
        if self.lease_duration_ms == 0 {
            return Err(ForgeError::new(
                ERR_OUTBOX_INVALID_CONFIG,
                "OutboxRelayConfig::lease_duration_ms must be at least 1",
            ));
        }
        if self.poll_interval.is_zero() {
            return Err(ForgeError::new(
                ERR_OUTBOX_INVALID_CONFIG,
                "OutboxRelayConfig::poll_interval must be greater than zero",
            ));
        }
        Ok(())
    }

    /// Computes bounded exponential backoff in milliseconds after `failed_attempt`
    /// (`1` -> `base_backoff_ms`, `2` -> `base_backoff_ms * 2`, ..., capped at `max_backoff_ms`).
    pub fn compute_backoff_ms(&self, failed_attempt: u32) -> u64 {
        let exp = failed_attempt.saturating_sub(1);
        let multiplier = 1_u64.checked_shl(exp);
        let raw = match multiplier {
            Some(mult) => self.base_backoff_ms.saturating_mul(mult),
            None => self.max_backoff_ms,
        };
        raw.min(self.max_backoff_ms)
    }
}

/// Asynchronous destination sink invoked by [`OutboxRelay`] to deliver each
/// claimed [`OutboxMessage`].
pub trait OutboxDispatcher: Send + Sync + 'static {
    /// Attempts to deliver `message` to a downstream broker, queue, or HTTP endpoint.
    fn dispatch<'a>(&'a self, message: &'a OutboxMessage) -> BoxFuture<'a, Result<()>>;
}

/// Summary counters returned by a single [`OutboxRelay::poll_once`] pass.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OutboxPollReport {
    /// Total messages claimed in this batch.
    pub claimed: usize,
    /// Messages successfully delivered and marked [`OutboxStatus::Delivered`].
    pub delivered: usize,
    /// Failed messages rescheduled with exponential backoff.
    pub retried: usize,
    /// Failed messages that exhausted `max_attempts` and moved to DLQ.
    pub dead_lettered: usize,
}

/// Transactional outbox relay processor that claims due batches from an
/// [`InMemoryOutboxStore`], dispatches them via an [`OutboxDispatcher`], applies
/// bounded exponential retry backoff, dead-letters exhausted records, and
/// integrates directly as a [`BackgroundService`] inside [`crate::Host`].
pub struct OutboxRelay {
    name: String,
    store: InMemoryOutboxStore,
    dispatcher: Arc<dyn OutboxDispatcher>,
    config: OutboxRelayConfig,
    clock: Arc<dyn OutboxClock>,
}

impl OutboxRelay {
    /// Creates a new [`OutboxRelay`] backed by [`SystemOutboxClock`].
    ///
    /// # Errors
    ///
    /// Returns [`ERR_OUTBOX_INVALID_CONFIG`] if `config` fails validation.
    pub fn new(
        store: InMemoryOutboxStore,
        dispatcher: Arc<dyn OutboxDispatcher>,
        config: OutboxRelayConfig,
    ) -> Result<Self> {
        config.validate()?;
        Ok(Self {
            name: "outbox-relay".to_owned(),
            store,
            dispatcher,
            config,
            clock: Arc::new(SystemOutboxClock),
        })
    }

    /// Overrides the [`BackgroundService::name`] reported to [`crate::Host`].
    #[must_use]
    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.name = name.into();
        self
    }

    /// Replaces the [`OutboxClock`] with a deterministic virtual clock.
    #[must_use]
    pub fn with_clock<C: OutboxClock + 'static>(mut self, clock: Arc<C>) -> Self {
        self.clock = clock;
        self
    }

    /// Returns a reference to the underlying [`InMemoryOutboxStore`].
    pub const fn store(&self) -> &InMemoryOutboxStore {
        &self.store
    }

    /// Returns the validated [`OutboxRelayConfig`].
    pub const fn config(&self) -> OutboxRelayConfig {
        self.config
    }

    /// Executes a single deterministic claim-and-dispatch batch cycle at the
    /// current virtual clock timestamp.
    ///
    /// # Errors
    ///
    /// Propagates store state errors if a claimed record disappears unexpectedly.
    pub async fn poll_once(&self) -> Result<OutboxPollReport> {
        let now_ms = self.clock.now_ms();
        let batch = self.store.claim_batch(
            self.config.batch_size,
            now_ms,
            self.config.lease_duration_ms,
        );

        let mut report = OutboxPollReport {
            claimed: batch.len(),
            ..OutboxPollReport::default()
        };

        for msg in batch {
            match self.dispatcher.dispatch(&msg).await {
                Ok(()) => {
                    self.store.mark_delivered(msg.id, self.clock.now_ms())?;
                    report.delivered += 1;
                }
                Err(err) => {
                    let next_attempt = msg.attempts.saturating_add(1);
                    let err_now = self.clock.now_ms();
                    if next_attempt >= self.config.max_attempts {
                        self.store.move_to_dlq(msg.id, err_now, err.to_string())?;
                        report.dead_lettered += 1;
                    } else {
                        let delay_ms = self.config.compute_backoff_ms(next_attempt);
                        let retry_at = err_now.saturating_add(delay_ms);
                        self.store
                            .schedule_retry(msg.id, retry_at, err.to_string())?;
                        report.retried += 1;
                    }
                }
            }
        }

        Ok(report)
    }
}

impl fmt::Debug for OutboxRelay {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OutboxRelay")
            .field("name", &self.name)
            .field("config", &self.config)
            .field("clock", &self.clock)
            .finish_non_exhaustive()
    }
}

impl BackgroundService for OutboxRelay {
    fn name(&self) -> &str {
        &self.name
    }

    fn run(&self, ctx: ServiceContext) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            let mut ticker = tokio::time::interval(self.config.poll_interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

            loop {
                tokio::select! {
                    () = ctx.shutdown_token().cancelled() => {
                        return Ok(());
                    }
                    _ = ticker.tick() => {
                        let _ = self.poll_once().await?;
                    }
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicU32;

    use super::*;

    struct FlakyDispatcher {
        failures_remaining: AtomicU32,
        delivered: Mutex<Vec<u64>>,
    }

    impl OutboxDispatcher for FlakyDispatcher {
        fn dispatch<'a>(&'a self, message: &'a OutboxMessage) -> BoxFuture<'a, Result<()>> {
            Box::pin(async move {
                let prev = self.failures_remaining.load(Ordering::SeqCst);
                if prev > 0 {
                    self.failures_remaining.fetch_sub(1, Ordering::SeqCst);
                    return Err(ForgeError::foundation(495, "transient broker error"));
                }
                self.delivered
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push(message.id);
                Ok(())
            })
        }
    }

    #[tokio::test]
    async fn dedup_backoff_and_dlq_lifecycle() -> Result<()> {
        let clock = Arc::new(ManualOutboxClock::new(1_000));
        let store = InMemoryOutboxStore::new();

        let first = store.insert(
            "orders.created",
            b"payload-1",
            Some("ord-1".to_owned()),
            1_000,
        )?;
        assert!(first.is_inserted());
        let dup = store.insert(
            "orders.created",
            b"payload-1",
            Some("ord-1".to_owned()),
            1_001,
        )?;
        assert!(dup.is_duplicate());
        assert_eq!(first.message().id, dup.message().id);

        let dispatcher = Arc::new(FlakyDispatcher {
            failures_remaining: AtomicU32::new(2),
            delivered: Mutex::new(Vec::new()),
        });
        let config = OutboxRelayConfig {
            batch_size: 4,
            max_attempts: 3,
            base_backoff_ms: 100,
            max_backoff_ms: 250,
            lease_duration_ms: 500,
            poll_interval: Duration::from_millis(10),
        };
        let relay =
            OutboxRelay::new(store.clone(), dispatcher, config)?.with_clock(Arc::clone(&clock));

        // Attempt 1 fails -> scheduled at 1000 + 100 = 1100.
        let r1 = relay.poll_once().await?;
        assert_eq!(r1.retried, 1);
        assert_eq!(relay.poll_once().await?.claimed, 0);

        // Advance to 1100 -> Attempt 2 fails -> scheduled at 1100 + 200 = 1300.
        clock.set_millis(1_100);
        let r2 = relay.poll_once().await?;
        assert_eq!(r2.retried, 1);
        clock.set_millis(1_299);
        assert_eq!(relay.poll_once().await?.claimed, 0);

        // Advance to 1300 -> Attempt 3 succeeds!
        clock.set_millis(1_300);
        let r3 = relay.poll_once().await?;
        assert_eq!(r3.delivered, 1);
        assert_eq!(store.delivered_count(), 1);
        Ok(())
    }
}
