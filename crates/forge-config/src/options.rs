//! Thread-safe live-reloading options container (`OptionsMonitor<T>`).
//!
//! Provides an idiomatic Rust equivalent of .NET's `IOptionsMonitor<T>`:
//!
//! - Validates initial and candidate snapshots before mutating state.
//! - Preserves the last known-good snapshot atomically if a reload candidate fails
//!   validation.
//! - Tracks a monotonically increasing reload generation counter.
//! - Notifies registered change subscribers outside internal locks and returns
//!   RAII [`OptionsSubscription`] guards that unregister automatically on drop.

use core::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock, Weak};

use forge_foundation::{ErrorCode, ErrorDomain, Result};
use serde::de::DeserializeOwned;

use crate::ConfigRoot;

/// Error code for options validation failures reported via [`OptionsMonitor`].
pub const ERR_OPTIONS_VALIDATION: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 104);

type ValidatorFn<T> = Arc<dyn Fn(&T) -> Result<()> + Send + Sync>;
type ChangeCallback<T> = Arc<dyn Fn(&T, u64) + Send + Sync>;

struct SnapshotState<T> {
    value: T,
    generation: u64,
}

struct SubscriberEntry<T> {
    id: u64,
    callback: ChangeCallback<T>,
}

struct OptionsMonitorInner<T> {
    state: RwLock<SnapshotState<T>>,
    validator: ValidatorFn<T>,
    subscribers: Arc<Mutex<Vec<SubscriberEntry<T>>>>,
    next_subscriber_id: AtomicU64,
}

/// Thread-safe, atomic snapshot holder for live-reloadable typed options.
///
/// Cloning an [`OptionsMonitor`] is cheap and shares the same underlying
/// snapshot, validator, and subscriber registry.
pub struct OptionsMonitor<T> {
    inner: Arc<OptionsMonitorInner<T>>,
}

impl<T> Clone for OptionsMonitor<T> {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

impl<T: fmt::Debug> fmt::Debug for OptionsMonitor<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = self
            .inner
            .state
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        let subscriber_count = self
            .inner
            .subscribers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len();
        f.debug_struct("OptionsMonitor")
            .field("value", &state.value)
            .field("generation", &state.generation)
            .field("subscribers", &subscriber_count)
            .finish()
    }
}

impl<T> OptionsMonitor<T>
where
    T: Clone + Send + Sync + 'static,
{
    /// Creates a new [`OptionsMonitor`] after validating `initial` with `validator`.
    ///
    /// The initial snapshot starts at generation `0`.
    ///
    /// # Errors
    ///
    /// Propagates the structured [`forge_foundation::ForgeError`] returned by
    /// `validator` if `initial` is invalid.
    pub fn new<V>(initial: T, validator: V) -> Result<Self>
    where
        V: Fn(&T) -> Result<()> + Send + Sync + 'static,
    {
        validator(&initial)?;
        Ok(Self {
            inner: Arc::new(OptionsMonitorInner {
                state: RwLock::new(SnapshotState {
                    value: initial,
                    generation: 0,
                }),
                validator: Arc::new(validator),
                subscribers: Arc::new(Mutex::new(Vec::new())),
                next_subscriber_id: AtomicU64::new(1),
            }),
        })
    }

    /// Binds a typed options snapshot from `prefix` in `config` and constructs a
    /// validated [`OptionsMonitor`].
    ///
    /// # Errors
    ///
    /// Returns [`crate::ERR_CONFIG_BIND_FAILED`] if binding fails, or the
    /// structured error returned by `validator`.
    pub fn from_config_section<V>(config: &ConfigRoot, prefix: &str, validator: V) -> Result<Self>
    where
        T: DeserializeOwned,
        V: Fn(&T) -> Result<()> + Send + Sync + 'static,
    {
        let initial: T = config.bind_section(prefix)?;
        Self::new(initial, validator)
    }

    /// Returns a lock-brief cloned snapshot of the current options value.
    pub fn current(&self) -> T {
        self.inner
            .state
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .value
            .clone()
    }

    /// Returns the current options snapshot together with its monotonic generation.
    pub fn current_with_generation(&self) -> (T, u64) {
        let guard = self
            .inner
            .state
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        (guard.value.clone(), guard.generation)
    }

    /// Returns the current monotonic generation counter (`0` initially, incremented
    /// by `1` on every successful [`Self::reload`]).
    pub fn generation(&self) -> u64 {
        self.inner
            .state
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .generation
    }

    /// Validates `candidate` and, if valid, atomically swaps the current snapshot,
    /// increments the monotonic generation counter, and notifies all active
    /// [`Self::on_change`] subscribers.
    ///
    /// If validation fails, the last known-good snapshot and generation remain
    /// untouched and no subscribers are notified.
    ///
    /// # Errors
    ///
    /// Propagates the structured [`forge_foundation::ForgeError`] returned by the
    /// monitor's validator when `candidate` is rejected.
    pub fn reload(&self, candidate: T) -> Result<u64> {
        (self.inner.validator)(&candidate)?;

        let (snapshot, generation) = {
            let mut guard = self
                .inner
                .state
                .write()
                .unwrap_or_else(PoisonError::into_inner);
            guard.value = candidate;
            guard.generation = guard.generation.saturating_add(1);
            (guard.value.clone(), guard.generation)
        };

        // Snapshot callbacks before invoking them so callbacks can safely call
        // `current()` or drop their `OptionsSubscription` without deadlocking.
        let callbacks: Vec<ChangeCallback<T>> = {
            let guard = self
                .inner
                .subscribers
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            guard
                .iter()
                .map(|entry| Arc::clone(&entry.callback))
                .collect()
        };

        for callback in callbacks {
            callback(&snapshot, generation);
        }

        Ok(generation)
    }

    /// Binds a candidate snapshot from `prefix` in `config` and applies it via
    /// [`Self::reload`].
    ///
    /// # Errors
    ///
    /// Returns [`crate::ERR_CONFIG_BIND_FAILED`] if binding fails, or the
    /// validator error if the bound candidate is rejected.
    pub fn reload_from_config_section(&self, config: &ConfigRoot, prefix: &str) -> Result<u64>
    where
        T: DeserializeOwned,
    {
        let candidate: T = config.bind_section(prefix)?;
        self.reload(candidate)
    }

    /// Registers a change notification callback invoked on every successful
    /// [`Self::reload`] with the new snapshot and generation number.
    ///
    /// Dropping the returned [`OptionsSubscription`] (or calling
    /// [`OptionsSubscription::unsubscribe`]) unregisters the callback cleanly.
    pub fn on_change<F>(&self, callback: F) -> OptionsSubscription<T>
    where
        F: Fn(&T, u64) + Send + Sync + 'static,
    {
        let id = self
            .inner
            .next_subscriber_id
            .fetch_add(1, Ordering::Relaxed);
        let mut guard = self
            .inner
            .subscribers
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        guard.push(SubscriberEntry {
            id,
            callback: Arc::new(callback),
        });
        OptionsSubscription {
            id,
            subscribers: Arc::downgrade(&self.inner.subscribers),
            active: true,
        }
    }

    /// Returns the number of currently registered change subscribers.
    pub fn subscriber_count(&self) -> usize {
        self.inner
            .subscribers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }
}

/// RAII subscription handle returned by [`OptionsMonitor::on_change`].
///
/// The subscription is automatically removed when this handle is dropped or when
/// [`Self::unsubscribe`] is called explicitly.
pub struct OptionsSubscription<T> {
    id: u64,
    subscribers: Weak<Mutex<Vec<SubscriberEntry<T>>>>,
    active: bool,
}

impl<T> OptionsSubscription<T> {
    /// Returns `true` if this subscription is still registered on a live monitor.
    pub fn is_active(&self) -> bool {
        self.active && self.subscribers.strong_count() > 0
    }

    /// Explicitly unregisters this callback from the originating [`OptionsMonitor`].
    pub fn unsubscribe(mut self) {
        self.detach();
    }

    fn detach(&mut self) {
        if !self.active {
            return;
        }
        self.active = false;
        if let Some(subscribers) = self.subscribers.upgrade() {
            let mut guard = subscribers.lock().unwrap_or_else(PoisonError::into_inner);
            guard.retain(|entry| entry.id != self.id);
        }
    }
}

impl<T> Drop for OptionsSubscription<T> {
    fn drop(&mut self) {
        self.detach();
    }
}

impl<T> fmt::Debug for OptionsSubscription<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OptionsSubscription")
            .field("id", &self.id)
            .field("active", &self.is_active())
            .finish_non_exhaustive()
    }
}
