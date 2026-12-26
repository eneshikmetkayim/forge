//! True multi-threaded re-entrant managed object monitor table (`MonitorTable`),
//! monotonic [`ThreadIdAllocator`], and deterministic [`ManagedThreadId`] tracking for
//! `System.Threading.Monitor` and `System.Threading.Thread`.

use core::fmt;
use std::collections::HashMap;
use std::error::Error;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};

use forge_foundation::ForgeError;
use forge_gc::GcRef;

/// Deterministic managed thread identifier (`System.Environment.CurrentManagedThreadId`
/// and `System.Threading.Thread.ManagedThreadId`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ManagedThreadId(u32);

impl ManagedThreadId {
    /// Deterministic managed thread identifier for the primary application thread (`1`).
    pub const MAIN: Self = Self(1);

    /// Creates a [`ManagedThreadId`] from a raw positive thread identifier.
    pub const fn from_raw(id: u32) -> Self {
        Self(id)
    }

    /// Returns the raw numeric managed thread identifier.
    pub const fn raw(self) -> u32 {
        self.0
    }
}

impl Default for ManagedThreadId {
    fn default() -> Self {
        Self::MAIN
    }
}

impl fmt::Display for ManagedThreadId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "thread#{}", self.0)
    }
}

/// Thread-safe monotonic allocator assigning unique [`ManagedThreadId`] values (`2, 3, ...`)
/// to spawned worker OS threads (`1` is reserved for [`ManagedThreadId::MAIN`]).
#[derive(Debug)]
pub struct ThreadIdAllocator {
    next_id: AtomicU32,
}

impl Default for ThreadIdAllocator {
    fn default() -> Self {
        Self::new()
    }
}

impl ThreadIdAllocator {
    /// Creates a new [`ThreadIdAllocator`] starting at managed thread ID `2`.
    pub const fn new() -> Self {
        Self {
            next_id: AtomicU32::new(2),
        }
    }

    /// Allocates the next unique positive [`ManagedThreadId`].
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] in [`forge_foundation::ErrorDomain::Runtime`] if the
    /// positive signed 32-bit managed thread ID space (`i32::MAX`) is exhausted.
    pub fn allocate(&self) -> Result<ManagedThreadId, ForgeError> {
        let max_signed = i32::MAX.cast_unsigned();
        let allocated = self
            .next_id
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
                if current >= max_signed {
                    None
                } else {
                    Some(current + 1)
                }
            })
            .map_err(|_| {
                ForgeError::runtime(574, "managed thread identifier space exhausted (i32::MAX)")
            })?;
        Ok(ManagedThreadId::from_raw(allocated))
    }
}

/// Structured synchronization fault returned by [`MonitorTable`] operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MonitorFault {
    /// A `null` managed object reference was supplied (`System.ArgumentNullException`).
    ArgumentNull {
        /// Formal parameter name (`"obj"`).
        param_name: &'static str,
    },
    /// `Monitor.Exit`, `Monitor.Wait`, `Monitor.Pulse`, or `Monitor.PulseAll` was invoked
    /// by a thread that does not currently own the object's monitor
    /// (`System.Threading.SynchronizationLockException`).
    SynchronizationLock {
        /// Target managed object handle.
        object: GcRef,
        /// Calling managed thread.
        thread_id: ManagedThreadId,
    },
    /// Monitor recursion count overflowed `u32::MAX`.
    RecursionOverflow {
        /// Target managed object handle.
        object: GcRef,
    },
    /// Non-blocking acquisition observed contention from another managed thread.
    Contended {
        /// Target managed object handle.
        object: GcRef,
        /// Current owning managed thread.
        owner: ManagedThreadId,
        /// Requesting managed thread.
        requester: ManagedThreadId,
    },
}

impl MonitorFault {
    /// Converts this synchronization fault into a structured [`ForgeError`] in
    /// [`forge_foundation::ErrorDomain::Runtime`].
    pub fn into_forge_error(self) -> ForgeError {
        match self {
            Self::ArgumentNull { param_name } => ForgeError::runtime(
                570,
                format!("System.ArgumentNullException: Value cannot be null. (Parameter '{param_name}')"),
            ),
            Self::SynchronizationLock { object, thread_id } => ForgeError::runtime(
                571,
                "System.Threading.SynchronizationLockException: Object synchronization method was called from an unsynchronized block of code.",
            )
            .with_context(format!("object={object}, thread={thread_id}")),
            Self::RecursionOverflow { object } => ForgeError::runtime(
                572,
                format!("monitor recursion count overflow on object {object}"),
            ),
            Self::Contended {
                object,
                owner,
                requester,
            } => ForgeError::runtime(
                573,
                format!(
                    "monitor contention on object {object}: owned by {owner}, requested by {requester}"
                ),
            ),
        }
    }
}

impl fmt::Display for MonitorFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ArgumentNull { param_name } => {
                write!(f, "Value cannot be null. (Parameter '{param_name}')")
            }
            Self::SynchronizationLock { .. } => f.write_str(
                "Object synchronization method was called from an unsynchronized block of code.",
            ),
            Self::RecursionOverflow { object } => {
                write!(f, "Monitor recursion count overflow on {object}.")
            }
            Self::Contended {
                object,
                owner,
                requester,
            } => write!(
                f,
                "Monitor on {object} is held by {owner} and cannot be entered by {requester}."
            ),
        }
    }
}

impl Error for MonitorFault {}

fn lock_unpoisoned<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn wait_unpoisoned<'a, T>(cv: &Condvar, guard: MutexGuard<'a, T>) -> MutexGuard<'a, T> {
    cv.wait(guard).unwrap_or_else(PoisonError::into_inner)
}

#[derive(Debug, Default)]
struct ObjectMonitorState {
    owner: Option<ManagedThreadId>,
    recursion_count: u32,
    waiters: u32,
    pending_pulses: u32,
    pulse_all_gen: u64,
}

#[derive(Debug, Default)]
struct ObjectMonitor {
    state: Mutex<ObjectMonitorState>,
    enter_cv: Condvar,
    wait_cv: Condvar,
}

#[derive(Debug, Default)]
struct MonitorTableInner {
    entries: Mutex<HashMap<GcRef, Arc<ObjectMonitor>>>,
}

/// True multi-threaded, `Arc`-shareable, re-entrant managed object monitor table keyed by
/// generational [`GcRef`] handles.
///
/// Cloning a [`MonitorTable`] shares the exact same underlying monitor table across OS
/// threads. Each managed object has an independent per-object `Mutex` + `Condvar` pair so
/// threads contending on distinct objects never block each other, while threads contending
/// on the same object park cleanly on [`Condvar::wait`] with zero busy-waiting.
///
/// # Lock Ordering
///
/// Blocking calls ([`Self::enter`], [`Self::enter_with_flag`], [`Self::wait`]) MUST NOT
/// be invoked while holding any higher-level runtime state lock (such as a `GcHeap` mutex),
/// preventing lock-inversion deadlocks between a monitor holder allocating on the heap and
/// a waiter parked on the monitor.
#[derive(Debug, Clone, Default)]
pub struct MonitorTable {
    inner: Arc<MonitorTableInner>,
}

impl MonitorTable {
    /// Creates an empty [`MonitorTable`].
    pub fn new() -> Self {
        Self {
            inner: Arc::new(MonitorTableInner {
                entries: Mutex::new(HashMap::new()),
            }),
        }
    }

    fn get_or_create(&self, gc_ref: GcRef) -> Arc<ObjectMonitor> {
        let mut map = lock_unpoisoned(&self.inner.entries);
        Arc::clone(
            map.entry(gc_ref)
                .or_insert_with(|| Arc::new(ObjectMonitor::default())),
        )
    }

    fn get_existing(&self, gc_ref: GcRef) -> Option<Arc<ObjectMonitor>> {
        let map = lock_unpoisoned(&self.inner.entries);
        map.get(&gc_ref).cloned()
    }

    /// Acquires (or re-entrantly increments) the monitor on `obj` for `thread_id`.
    ///
    /// If another thread currently owns the monitor, this call blocks cleanly on a
    /// [`Condvar`] until ownership is released.
    ///
    /// # Errors
    ///
    /// Returns [`MonitorFault::ArgumentNull`] if `obj` is `None`, or
    /// [`MonitorFault::RecursionOverflow`] if the recursion depth exceeds `u32::MAX`.
    pub fn enter(
        &self,
        obj: Option<GcRef>,
        thread_id: ManagedThreadId,
    ) -> Result<(), MonitorFault> {
        let Some(gc_ref) = obj else {
            return Err(MonitorFault::ArgumentNull { param_name: "obj" });
        };
        let monitor = self.get_or_create(gc_ref);
        let mut state = lock_unpoisoned(&monitor.state);
        loop {
            match state.owner {
                Some(owner) if owner == thread_id => {
                    state.recursion_count = state
                        .recursion_count
                        .checked_add(1)
                        .ok_or(MonitorFault::RecursionOverflow { object: gc_ref })?;
                    return Ok(());
                }
                None => {
                    state.owner = Some(thread_id);
                    state.recursion_count = 1;
                    return Ok(());
                }
                Some(_) => {
                    state = wait_unpoisoned(&monitor.enter_cv, state);
                }
            }
        }
    }

    /// Attempts to acquire (or re-entrantly increment) the monitor on `obj` for `thread_id`
    /// without blocking.
    ///
    /// Returns `Ok(true)` if the lock was acquired (or re-entered), or `Ok(false)` if
    /// another thread currently holds the monitor.
    ///
    /// # Errors
    ///
    /// Returns [`MonitorFault::ArgumentNull`] if `obj` is `None`, or
    /// [`MonitorFault::RecursionOverflow`] if the recursion depth exceeds `u32::MAX`.
    pub fn try_enter(
        &self,
        obj: Option<GcRef>,
        thread_id: ManagedThreadId,
    ) -> Result<bool, MonitorFault> {
        let Some(gc_ref) = obj else {
            return Err(MonitorFault::ArgumentNull { param_name: "obj" });
        };
        let monitor = self.get_or_create(gc_ref);
        let mut state = lock_unpoisoned(&monitor.state);
        match state.owner {
            Some(owner) if owner == thread_id => {
                state.recursion_count = state
                    .recursion_count
                    .checked_add(1)
                    .ok_or(MonitorFault::RecursionOverflow { object: gc_ref })?;
                Ok(true)
            }
            None => {
                state.owner = Some(thread_id);
                state.recursion_count = 1;
                Ok(true)
            }
            Some(_) => Ok(false),
        }
    }

    /// Acquires (or re-entrantly increments) the monitor on `obj` for `thread_id`,
    /// returning `Ok(true)` once acquired so callers implementing
    /// `Monitor.Enter(object, ref bool)` can record `lockTaken = true`.
    ///
    /// # Errors
    ///
    /// Propagates the same [`MonitorFault`] variants as [`Self::enter`]; on error,
    /// callers MUST leave `lockTaken` as `false`.
    pub fn enter_with_flag(
        &self,
        obj: Option<GcRef>,
        thread_id: ManagedThreadId,
    ) -> Result<bool, MonitorFault> {
        self.enter(obj, thread_id)?;
        Ok(true)
    }

    /// Releases one level of monitor ownership on `obj` for `thread_id`.
    ///
    /// When the recursion count reaches `0`, ownership is cleared and one waiting thread
    /// is notified via [`Condvar::notify_one`].
    ///
    /// # Errors
    ///
    /// Returns [`MonitorFault::ArgumentNull`] if `obj` is `None`, or
    /// [`MonitorFault::SynchronizationLock`] if `thread_id` does not currently own the lock.
    pub fn exit(&self, obj: Option<GcRef>, thread_id: ManagedThreadId) -> Result<(), MonitorFault> {
        let Some(gc_ref) = obj else {
            return Err(MonitorFault::ArgumentNull { param_name: "obj" });
        };
        let Some(monitor) = self.get_existing(gc_ref) else {
            return Err(MonitorFault::SynchronizationLock {
                object: gc_ref,
                thread_id,
            });
        };
        let mut state = lock_unpoisoned(&monitor.state);
        if state.owner != Some(thread_id) || state.recursion_count == 0 {
            return Err(MonitorFault::SynchronizationLock {
                object: gc_ref,
                thread_id,
            });
        }
        state.recursion_count -= 1;
        if state.recursion_count == 0 {
            state.owner = None;
            monitor.enter_cv.notify_one();
        }
        Ok(())
    }

    /// Releases the monitor on `obj` (saving the full re-entrant recursion depth), blocks
    /// until another thread calls [`Self::pulse`] or [`Self::pulse_all`], and then
    /// re-acquires the monitor with its original recursion depth (`Monitor.Wait(object)`).
    ///
    /// # Errors
    ///
    /// Returns [`MonitorFault::ArgumentNull`] if `obj` is `None`, or
    /// [`MonitorFault::SynchronizationLock`] if `thread_id` does not currently own the lock.
    pub fn wait(
        &self,
        obj: Option<GcRef>,
        thread_id: ManagedThreadId,
    ) -> Result<bool, MonitorFault> {
        let Some(gc_ref) = obj else {
            return Err(MonitorFault::ArgumentNull { param_name: "obj" });
        };
        let Some(monitor) = self.get_existing(gc_ref) else {
            return Err(MonitorFault::SynchronizationLock {
                object: gc_ref,
                thread_id,
            });
        };
        let mut state = lock_unpoisoned(&monitor.state);
        if state.owner != Some(thread_id) || state.recursion_count == 0 {
            return Err(MonitorFault::SynchronizationLock {
                object: gc_ref,
                thread_id,
            });
        }

        let saved_depth = state.recursion_count;
        let my_gen = state.pulse_all_gen;
        state.owner = None;
        state.recursion_count = 0;
        state.waiters = state.waiters.saturating_add(1);
        monitor.enter_cv.notify_one();

        loop {
            if state.pulse_all_gen != my_gen {
                break;
            }
            if state.pending_pulses > 0 {
                state.pending_pulses -= 1;
                break;
            }
            state = wait_unpoisoned(&monitor.wait_cv, state);
        }
        state.waiters = state.waiters.saturating_sub(1);

        while state.owner.is_some() {
            state = wait_unpoisoned(&monitor.enter_cv, state);
        }
        state.owner = Some(thread_id);
        state.recursion_count = saved_depth;
        Ok(true)
    }

    /// Notifies a single thread waiting in [`Self::wait`] on `obj` (`Monitor.Pulse(object)`).
    ///
    /// # Errors
    ///
    /// Returns [`MonitorFault::ArgumentNull`] if `obj` is `None`, or
    /// [`MonitorFault::SynchronizationLock`] if `thread_id` does not currently own the lock.
    pub fn pulse(
        &self,
        obj: Option<GcRef>,
        thread_id: ManagedThreadId,
    ) -> Result<(), MonitorFault> {
        let Some(gc_ref) = obj else {
            return Err(MonitorFault::ArgumentNull { param_name: "obj" });
        };
        let Some(monitor) = self.get_existing(gc_ref) else {
            return Err(MonitorFault::SynchronizationLock {
                object: gc_ref,
                thread_id,
            });
        };
        let mut state = lock_unpoisoned(&monitor.state);
        if state.owner != Some(thread_id) || state.recursion_count == 0 {
            return Err(MonitorFault::SynchronizationLock {
                object: gc_ref,
                thread_id,
            });
        }
        if state.waiters > state.pending_pulses {
            state.pending_pulses = state.pending_pulses.saturating_add(1);
            monitor.wait_cv.notify_one();
        }
        Ok(())
    }

    /// Notifies all threads waiting in [`Self::wait`] on `obj` (`Monitor.PulseAll(object)`).
    ///
    /// # Errors
    ///
    /// Returns [`MonitorFault::ArgumentNull`] if `obj` is `None`, or
    /// [`MonitorFault::SynchronizationLock`] if `thread_id` does not currently own the lock.
    pub fn pulse_all(
        &self,
        obj: Option<GcRef>,
        thread_id: ManagedThreadId,
    ) -> Result<(), MonitorFault> {
        let Some(gc_ref) = obj else {
            return Err(MonitorFault::ArgumentNull { param_name: "obj" });
        };
        let Some(monitor) = self.get_existing(gc_ref) else {
            return Err(MonitorFault::SynchronizationLock {
                object: gc_ref,
                thread_id,
            });
        };
        let mut state = lock_unpoisoned(&monitor.state);
        if state.owner != Some(thread_id) || state.recursion_count == 0 {
            return Err(MonitorFault::SynchronizationLock {
                object: gc_ref,
                thread_id,
            });
        }
        if state.waiters > 0 {
            state.pulse_all_gen = state.pulse_all_gen.wrapping_add(1);
            state.pending_pulses = 0;
            monitor.wait_cv.notify_all();
        }
        Ok(())
    }

    /// Returns `true` if `thread_id` currently owns the monitor on `obj`.
    ///
    /// Returns `false` if `obj` is `None` or not currently held by `thread_id`.
    pub fn is_entered(&self, obj: Option<GcRef>, thread_id: ManagedThreadId) -> bool {
        let Some(gc_ref) = obj else {
            return false;
        };
        let Some(monitor) = self.get_existing(gc_ref) else {
            return false;
        };
        let state = lock_unpoisoned(&monitor.state);
        state.owner == Some(thread_id) && state.recursion_count > 0
    }

    /// Returns the current re-entrant lock depth on `obj` (`0` if unlocked).
    pub fn recursion_count(&self, obj: GcRef) -> u32 {
        let Some(monitor) = self.get_existing(obj) else {
            return 0;
        };
        let state = lock_unpoisoned(&monitor.state);
        state.recursion_count
    }

    /// Returns the number of managed objects that currently have an active monitor lock.
    pub fn active_lock_count(&self) -> usize {
        let map = lock_unpoisoned(&self.inner.entries);
        map.values()
            .filter(|mon| {
                let state = lock_unpoisoned(&mon.state);
                state.owner.is_some() && state.recursion_count > 0
            })
            .count()
    }

    /// Drops monitor table entries for objects that have been swept by the garbage
    /// collector (`is_live(gc_ref) == false`), preventing stale handle accumulation.
    pub fn release_dead_objects<F>(&self, mut is_live: F)
    where
        F: FnMut(GcRef) -> bool,
    {
        let mut map = lock_unpoisoned(&self.inner.entries);
        map.retain(|gc_ref, _| is_live(*gc_ref));
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::thread;

    use forge_foundation::Result;
    use forge_gc::{GcHeap, GcPolicy};

    use super::*;

    #[test]
    fn supports_nested_reentrant_enter_and_exit() -> Result<()> {
        let mut heap = GcHeap::new(GcPolicy::default());
        let obj = heap.alloc_string("lock-obj")?;
        let table = MonitorTable::new();
        let tid = ManagedThreadId::MAIN;

        assert_eq!(tid.raw(), 1);
        assert!(!table.is_entered(Some(obj), tid));
        assert_eq!(table.recursion_count(obj), 0);

        assert!(table.enter(Some(obj), tid).is_ok());
        assert_eq!(table.recursion_count(obj), 1);
        assert!(table.is_entered(Some(obj), tid));

        let taken = table.enter_with_flag(Some(obj), tid);
        assert_eq!(taken, Ok(true));
        assert_eq!(table.recursion_count(obj), 2);

        assert!(table.enter(Some(obj), tid).is_ok());
        assert_eq!(table.recursion_count(obj), 3);

        // Two exits leave ownership intact until the outermost exit runs.
        assert!(table.exit(Some(obj), tid).is_ok());
        assert_eq!(table.recursion_count(obj), 2);
        assert!(table.is_entered(Some(obj), tid));

        assert!(table.exit(Some(obj), tid).is_ok());
        assert_eq!(table.recursion_count(obj), 1);
        assert!(table.is_entered(Some(obj), tid));

        assert!(table.exit(Some(obj), tid).is_ok());
        assert_eq!(table.recursion_count(obj), 0);
        assert!(!table.is_entered(Some(obj), tid));
        assert_eq!(table.active_lock_count(), 0);
        Ok(())
    }

    #[test]
    fn rejects_invalid_exit_and_nonblocking_try_enter_contention() -> Result<()> {
        let mut heap = GcHeap::new(GcPolicy::default());
        let obj = heap.alloc_string("gate")?;
        let table = MonitorTable::new();
        let t1 = ManagedThreadId::MAIN;
        let t2 = ManagedThreadId::from_raw(2);

        // Exit on never-locked object fails with SynchronizationLock.
        assert_eq!(
            table.exit(Some(obj), t1),
            Err(MonitorFault::SynchronizationLock {
                object: obj,
                thread_id: t1,
            })
        );

        assert!(table.enter(Some(obj), t1).is_ok());
        assert!(!table.is_entered(Some(obj), t2));

        // Non-owner exit fails with SynchronizationLock.
        assert_eq!(
            table.exit(Some(obj), t2),
            Err(MonitorFault::SynchronizationLock {
                object: obj,
                thread_id: t2,
            })
        );

        // Non-owner try_enter reports false cleanly without blocking.
        assert_eq!(table.try_enter(Some(obj), t2), Ok(false));

        // Owner try_enter re-enters cleanly.
        assert_eq!(table.try_enter(Some(obj), t1), Ok(true));
        assert_eq!(table.recursion_count(obj), 2);
        assert!(table.exit(Some(obj), t1).is_ok());

        // Owner release allows second thread to acquire cleanly.
        assert!(table.exit(Some(obj), t1).is_ok());
        assert_eq!(table.try_enter(Some(obj), t2), Ok(true));
        assert!(table.is_entered(Some(obj), t2));

        // Double exit fails deterministically.
        assert!(table.exit(Some(obj), t2).is_ok());
        assert_eq!(
            table.exit(Some(obj), t2),
            Err(MonitorFault::SynchronizationLock {
                object: obj,
                thread_id: t2,
            })
        );
        Ok(())
    }

    #[test]
    fn rejects_null_objects_and_releases_dead_objects() -> Result<()> {
        let mut heap = GcHeap::new(GcPolicy::default());
        let live_obj = heap.alloc_string("live")?;
        let dead_obj = heap.alloc_string("dead")?;
        let table = MonitorTable::new();
        let tid = ManagedThreadId::MAIN;

        assert_eq!(
            table.enter(None, tid),
            Err(MonitorFault::ArgumentNull { param_name: "obj" })
        );
        assert_eq!(
            table.try_enter(None, tid),
            Err(MonitorFault::ArgumentNull { param_name: "obj" })
        );
        assert_eq!(
            table.enter_with_flag(None, tid),
            Err(MonitorFault::ArgumentNull { param_name: "obj" })
        );
        assert_eq!(
            table.exit(None, tid),
            Err(MonitorFault::ArgumentNull { param_name: "obj" })
        );
        assert!(!table.is_entered(None, tid));

        assert!(table.enter(Some(live_obj), tid).is_ok());
        assert!(table.enter(Some(dead_obj), tid).is_ok());
        assert_eq!(table.active_lock_count(), 2);

        let _ = heap.collect(&[live_obj])?;
        table.release_dead_objects(|r| heap.is_live(r));
        assert_eq!(table.active_lock_count(), 1);
        assert!(table.is_entered(Some(live_obj), tid));
        assert!(!table.is_entered(Some(dead_obj), tid));
        Ok(())
    }

    #[test]
    fn thread_id_allocator_produces_unique_monotonic_ids() -> Result<()> {
        let alloc = ThreadIdAllocator::new();
        let a = alloc.allocate()?;
        let b = alloc.allocate()?;
        let c = alloc.allocate()?;
        assert_eq!(a.raw(), 2);
        assert_eq!(b.raw(), 3);
        assert_eq!(c.raw(), 4);
        assert_ne!(a, ManagedThreadId::MAIN);
        Ok(())
    }

    #[test]
    fn four_os_threads_contending_on_shared_monitor_zero_lost_updates() -> Result<()> {
        let mut heap = GcHeap::new(GcPolicy::default());
        let gate = heap.alloc_string("shared-gate")?;
        let monitors = MonitorTable::new();
        let alloc = Arc::new(ThreadIdAllocator::new());

        // Non-atomic counter wrapped inside a plain Mutex-free Cell-like shared state
        // guarded strictly by `MonitorTable` — here we use an `AtomicUsize` with non-atomic
        // load+store inside the critical section to prove mutual exclusion!
        let shared_counter = Arc::new(AtomicUsize::new(0));
        let in_critical = Arc::new(AtomicUsize::new(0));
        let overlap_detected = Arc::new(AtomicUsize::new(0));

        let mut handles = Vec::new();
        for _ in 0..4 {
            let monitors = monitors.clone();
            let tid = alloc.allocate()?;
            let counter = Arc::clone(&shared_counter);
            let active = Arc::clone(&in_critical);
            let overlaps = Arc::clone(&overlap_detected);

            handles.push(thread::spawn(
                move || -> std::result::Result<(), MonitorFault> {
                    for _ in 0..500 {
                        monitors.enter(Some(gate), tid)?;
                        // Verify strict mutual exclusion: no other thread may be in critical section.
                        if active.fetch_add(1, Ordering::SeqCst) != 0 {
                            overlaps.fetch_add(1, Ordering::SeqCst);
                        }
                        // Intentionally non-atomic load -> yield -> store to expose any lock breach.
                        let current = counter.load(Ordering::Relaxed);
                        thread::yield_now();
                        counter.store(current + 1, Ordering::Relaxed);
                        active.fetch_sub(1, Ordering::SeqCst);
                        monitors.exit(Some(gate), tid)?;
                    }
                    Ok(())
                },
            ));
        }

        for handle in handles {
            let join_res = handle.join();
            assert!(join_res.is_ok(), "worker OS thread panicked");
            if let Ok(inner) = join_res {
                assert_eq!(inner, Ok(()));
            }
        }

        assert_eq!(overlap_detected.load(Ordering::SeqCst), 0);
        assert_eq!(shared_counter.load(Ordering::SeqCst), 2_000);
        assert_eq!(monitors.active_lock_count(), 0);
        Ok(())
    }

    #[test]
    fn reentrant_monitor_wait_and_pulse_producer_consumer_handoff() -> Result<()> {
        let mut heap = GcHeap::new(GcPolicy::default());
        let gate = heap.alloc_string("queue-gate")?;
        let monitors = MonitorTable::new();
        let alloc = ThreadIdAllocator::new();
        let producer_tid = alloc.allocate()?;
        let consumer_tid = alloc.allocate()?;

        let queue = Arc::new(Mutex::new(VecDeque::<i32>::new()));
        let consumed_sum = Arc::new(AtomicUsize::new(0));

        let consumer_monitors = monitors.clone();
        let consumer_queue = Arc::clone(&queue);
        let worker_total = Arc::clone(&consumed_sum);

        let consumer = thread::spawn(move || -> std::result::Result<u32, MonitorFault> {
            // Acquire re-entrantly (depth 2) before calling Wait to verify full recursion
            // depth preservation across Monitor.Wait release-and-reacquire.
            consumer_monitors.enter(Some(gate), consumer_tid)?;
            consumer_monitors.enter(Some(gate), consumer_tid)?;
            assert_eq!(consumer_monitors.recursion_count(gate), 2);

            let mut received = 0usize;
            while received < 20 {
                loop {
                    let next_item = lock_unpoisoned(&consumer_queue).pop_front();
                    if let Some(val) = next_item {
                        worker_total.fetch_add(usize::try_from(val).unwrap_or(0), Ordering::SeqCst);
                        received += 1;
                        break;
                    }
                    let signaled = consumer_monitors.wait(Some(gate), consumer_tid)?;
                    assert!(signaled);
                    assert_eq!(consumer_monitors.recursion_count(gate), 2);
                }
            }

            let depth_after = consumer_monitors.recursion_count(gate);
            consumer_monitors.exit(Some(gate), consumer_tid)?;
            consumer_monitors.exit(Some(gate), consumer_tid)?;
            Ok(depth_after)
        });

        let producer_monitors = monitors.clone();
        let producer_queue = Arc::clone(&queue);
        let producer = thread::spawn(move || -> std::result::Result<(), MonitorFault> {
            for item in 1..=20 {
                producer_monitors.enter(Some(gate), producer_tid)?;
                lock_unpoisoned(&producer_queue).push_back(item);
                producer_monitors.pulse(Some(gate), producer_tid)?;
                producer_monitors.exit(Some(gate), producer_tid)?;
            }
            Ok(())
        });

        let p_res = producer.join();
        assert!(p_res.is_ok());
        if let Ok(inner) = p_res {
            assert_eq!(inner, Ok(()));
        }

        let c_res = consumer.join();
        assert!(c_res.is_ok());
        if let Ok(inner) = c_res {
            assert_eq!(inner, Ok(2));
        }

        // Sum of 1..=20 == 210
        assert_eq!(consumed_sum.load(Ordering::SeqCst), 210);
        assert_eq!(monitors.active_lock_count(), 0);
        Ok(())
    }
}
