//! Thread-safe stampede prevention via [`SingleflightGroup`], coalescing
//! concurrent loads for the same key onto a single leader execution with zero
//! busy-waiting and panic-safe RAII cleanup.

use core::fmt;
use core::hash::Hash;
use std::collections::HashMap;
use std::sync::{Arc, Condvar, Mutex, PoisonError};

use forge_foundation::{ErrorCode, ForgeError, Result};
use serde::{Deserialize, Serialize};

use crate::ERR_CACHE_SINGLEFLIGHT_PANICKED;

/// Diagnostic counters snapshot for [`SingleflightGroup`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SingleflightStats {
    /// Number of leader loader invocations started across all keys.
    pub leader_executions: u64,
    /// Number of concurrent callers coalesced onto an in-flight leader.
    pub coalesced_waiters: u64,
    /// Number of leader invocations that panicked (while safely waking all waiters).
    pub leader_panics: u64,
}

#[derive(Debug, Clone)]
struct SharedError {
    code: ErrorCode,
    message: String,
    context: Option<String>,
}

impl SharedError {
    fn from_forge_error(err: &ForgeError) -> Self {
        Self {
            code: err.code(),
            message: err.message().to_owned(),
            context: err.context().map(ToOwned::to_owned),
        }
    }

    fn to_forge_error(&self) -> ForgeError {
        let err = ForgeError::new(self.code, self.message.clone());
        match &self.context {
            Some(ctx) => err.with_context(ctx.clone()),
            None => err,
        }
    }
}

enum FlightState<V> {
    InFlight,
    Completed(core::result::Result<V, SharedError>),
    Panicked,
}

struct FlightSlot<V> {
    state: Mutex<FlightState<V>>,
    ready: Condvar,
}

impl<V> FlightSlot<V> {
    fn new() -> Self {
        Self {
            state: Mutex::new(FlightState::InFlight),
            ready: Condvar::new(),
        }
    }
}

struct GroupState<K, V> {
    in_flight: HashMap<K, Arc<FlightSlot<V>>>,
    stats: SingleflightStats,
}

impl<K, V> GroupState<K, V> {
    fn new() -> Self {
        Self {
            in_flight: HashMap::new(),
            stats: SingleflightStats::default(),
        }
    }
}

/// Thread-safe, clonable singleflight coalescer ensuring at most one concurrent
/// loader executes per key at a time.
///
/// When `N` threads invoke [`Self::execute`] concurrently for the same key:
/// - Exactly **1 leader thread** executes the loader closure outside the group lock.
/// - The remaining **`N - 1` waiter threads** block on a [`Condvar`] (zero busy-wait)
///   and receive either the exact loaded value (`Ok(V)`) or a structured clone of the
///   leader's [`ForgeError`].
/// - If the leader closure panics, a panic-safe RAII guard immediately removes the
///   in-flight slot and wakes all blocked waiters with
///   [`ERR_CACHE_SINGLEFLIGHT_PANICKED`] so no thread can ever deadlock.
pub struct SingleflightGroup<K, V> {
    state: Arc<Mutex<GroupState<K, V>>>,
}

impl<K, V> Default for SingleflightGroup<K, V> {
    fn default() -> Self {
        Self::new()
    }
}

impl<K, V> Clone for SingleflightGroup<K, V> {
    fn clone(&self) -> Self {
        Self {
            state: Arc::clone(&self.state),
        }
    }
}

impl<K, V> fmt::Debug for SingleflightGroup<K, V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        f.debug_struct("SingleflightGroup")
            .field("in_flight", &guard.in_flight.len())
            .field("stats", &guard.stats)
            .finish()
    }
}

impl<K, V> SingleflightGroup<K, V> {
    /// Creates a new empty [`SingleflightGroup`].
    pub fn new() -> Self {
        Self {
            state: Arc::new(Mutex::new(GroupState::new())),
        }
    }

    /// Returns a snapshot of [`SingleflightStats`] deduplication counters.
    pub fn stats(&self) -> SingleflightStats {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .stats
    }

    /// Returns the number of keys currently executing in flight.
    pub fn in_flight_count(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .in_flight
            .len()
    }
}

impl<K, V> SingleflightGroup<K, V>
where
    K: Eq + Hash + Clone,
    V: Clone,
{
    /// Coalesces concurrent executions for `key`.
    ///
    /// If no execution for `key` is currently in flight, this thread becomes the
    /// leader and runs `loader()`. Otherwise, this thread blocks on a [`Condvar`]
    /// until the active leader completes and shares its result.
    ///
    /// # Errors
    ///
    /// - Propagates any [`ForgeError`] returned by the leader's `loader`.
    /// - Returns [`ERR_CACHE_SINGLEFLIGHT_PANICKED`] to waiting callers if the
    ///   leader panicked while executing `loader`.
    pub fn execute<F>(&self, key: K, loader: F) -> Result<V>
    where
        F: FnOnce() -> Result<V>,
    {
        let existing_slot = {
            let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(slot) = guard.in_flight.get(&key).cloned() {
                guard.stats.coalesced_waiters = guard.stats.coalesced_waiters.saturating_add(1);
                Some(slot)
            } else {
                let slot = Arc::new(FlightSlot::new());
                guard.in_flight.insert(key.clone(), Arc::clone(&slot));
                guard.stats.leader_executions = guard.stats.leader_executions.saturating_add(1);
                drop(guard);

                let mut leader_guard = LeaderGuard {
                    group_state: Arc::clone(&self.state),
                    key,
                    slot,
                    completed: false,
                };
                let outcome = loader();
                return leader_guard.finish(outcome);
            }
        };

        // Waiter path: wait on Condvar with zero busy-wait.
        let Some(slot) = existing_slot else {
            return Err(ForgeError::new(
                ERR_CACHE_SINGLEFLIGHT_PANICKED,
                "singleflight internal invariant violation: missing flight slot",
            ));
        };

        let mut slot_guard = slot.state.lock().unwrap_or_else(PoisonError::into_inner);
        while matches!(*slot_guard, FlightState::InFlight) {
            slot_guard = slot
                .ready
                .wait(slot_guard)
                .unwrap_or_else(PoisonError::into_inner);
        }

        match &*slot_guard {
            FlightState::Completed(Ok(value)) => Ok(value.clone()),
            FlightState::Completed(Err(shared_err)) => Err(shared_err.to_forge_error()),
            FlightState::Panicked | FlightState::InFlight => Err(ForgeError::new(
                ERR_CACHE_SINGLEFLIGHT_PANICKED,
                "singleflight leader panicked while loading key",
            )),
        }
    }
}

struct LeaderGuard<K: Eq + Hash, V> {
    group_state: Arc<Mutex<GroupState<K, V>>>,
    key: K,
    slot: Arc<FlightSlot<V>>,
    completed: bool,
}

impl<K: Eq + Hash, V: Clone> LeaderGuard<K, V> {
    fn finish(&mut self, outcome: Result<V>) -> Result<V> {
        self.completed = true;
        remove_slot_if_same(&self.group_state, &self.key, &self.slot, false);

        let shared_result = match &outcome {
            Ok(val) => Ok(val.clone()),
            Err(err) => Err(SharedError::from_forge_error(err)),
        };

        {
            let mut slot_guard = self
                .slot
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            *slot_guard = FlightState::Completed(shared_result);
        }
        self.slot.ready.notify_all();
        outcome
    }
}

impl<K: Eq + Hash, V> Drop for LeaderGuard<K, V> {
    fn drop(&mut self) {
        if self.completed {
            return;
        }
        // Leader panicked while running loader: clean up slot and wake all waiters.
        remove_slot_if_same(&self.group_state, &self.key, &self.slot, true);
        {
            let mut slot_guard = self
                .slot
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            *slot_guard = FlightState::Panicked;
        }
        self.slot.ready.notify_all();
    }
}

fn remove_slot_if_same<K: Eq + Hash, V>(
    group_state: &Arc<Mutex<GroupState<K, V>>>,
    key: &K,
    slot: &Arc<FlightSlot<V>>,
    record_panic: bool,
) {
    let mut guard = group_state.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(current) = guard.in_flight.get(key)
        && Arc::ptr_eq(current, slot)
    {
        guard.in_flight.remove(key);
    }
    if record_panic {
        guard.stats.leader_panics = guard.stats.leader_panics.saturating_add(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn singleflight_propagates_loader_errors_and_clears_slot() {
        let group = SingleflightGroup::<String, u32>::new();
        let err = group
            .execute(String::from("k1"), || {
                Err(ForgeError::foundation(890, "backend unavailable").with_context("shard-1"))
            })
            .err();
        assert!(err.is_some());
        if let Some(err) = err {
            assert_eq!(err.code().number(), 890);
            assert_eq!(err.context(), Some("shard-1"));
        }
        assert_eq!(group.in_flight_count(), 0);

        let val = group.execute(String::from("k1"), || Ok(123_u32));
        assert!(matches!(val, Ok(123)));
    }
}
