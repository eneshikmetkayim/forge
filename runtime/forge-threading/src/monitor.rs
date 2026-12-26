//! Re-entrant managed object monitor table (`MonitorTable`) and deterministic
//! [`ManagedThreadId`] tracking for `System.Threading.Monitor`.

use core::fmt;
use std::collections::HashMap;
use std::error::Error;

use forge_foundation::ForgeError;
use forge_gc::GcRef;

/// Deterministic managed thread identifier (`System.Environment.CurrentManagedThreadId`).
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

/// Structured synchronization fault returned by [`MonitorTable`] operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MonitorFault {
    /// A `null` managed object reference was supplied (`System.ArgumentNullException`).
    ArgumentNull {
        /// Formal parameter name (`"obj"`).
        param_name: &'static str,
    },
    /// `Monitor.Exit` was invoked by a thread that does not currently own the object's
    /// monitor (`System.Threading.SynchronizationLockException`).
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
    /// Monitor is currently owned by a different managed thread (contention cannot block
    /// in the single-threaded Phase 6A interpreter).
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct MonitorEntry {
    owner: ManagedThreadId,
    recursion_count: u32,
}

/// Re-entrant managed object monitor table keyed by generational [`GcRef`] handles.
///
/// Tracks per-object lock ownership and nested recursion depth so nested `lock (obj)`
/// blocks increment the count cleanly and release ownership only when the matching
/// outermost `Monitor.Exit` decrements the count to zero.
#[derive(Debug, Clone, Default)]
pub struct MonitorTable {
    entries: HashMap<GcRef, MonitorEntry>,
}

impl MonitorTable {
    /// Creates an empty [`MonitorTable`].
    pub fn new() -> Self {
        Self {
            entries: HashMap::new(),
        }
    }

    /// Acquires (or re-entrantly increments) the monitor on `obj` for `thread_id`.
    ///
    /// # Errors
    ///
    /// Returns [`MonitorFault::ArgumentNull`] if `obj` is `None`,
    /// [`MonitorFault::Contended`] if another thread holds the lock, or
    /// [`MonitorFault::RecursionOverflow`] if the recursion depth exceeds `u32::MAX`.
    pub fn enter(
        &mut self,
        obj: Option<GcRef>,
        thread_id: ManagedThreadId,
    ) -> Result<(), MonitorFault> {
        let Some(gc_ref) = obj else {
            return Err(MonitorFault::ArgumentNull { param_name: "obj" });
        };
        if let Some(entry) = self.entries.get_mut(&gc_ref) {
            if entry.owner != thread_id {
                return Err(MonitorFault::Contended {
                    object: gc_ref,
                    owner: entry.owner,
                    requester: thread_id,
                });
            }
            entry.recursion_count = entry
                .recursion_count
                .checked_add(1)
                .ok_or(MonitorFault::RecursionOverflow { object: gc_ref })?;
            return Ok(());
        }
        self.entries.insert(
            gc_ref,
            MonitorEntry {
                owner: thread_id,
                recursion_count: 1,
            },
        );
        Ok(())
    }

    /// Acquires (or re-entrantly increments) the monitor on `obj` for `thread_id`,
    /// returning `Ok(true)` once acquired so callers implementing
    /// `Monitor.Enter(object, ref bool)` can atomically record `lockTaken = true`.
    ///
    /// # Errors
    ///
    /// Propagates the same [`MonitorFault`] variants as [`Self::enter`]; on error,
    /// callers MUST leave `lockTaken` as `false`.
    pub fn enter_with_flag(
        &mut self,
        obj: Option<GcRef>,
        thread_id: ManagedThreadId,
    ) -> Result<bool, MonitorFault> {
        self.enter(obj, thread_id)?;
        Ok(true)
    }

    /// Releases one level of monitor ownership on `obj` for `thread_id`.
    ///
    /// When the recursion count reaches `0`, the lock entry is removed so another
    /// acquisition starts fresh.
    ///
    /// # Errors
    ///
    /// Returns [`MonitorFault::ArgumentNull`] if `obj` is `None`, or
    /// [`MonitorFault::SynchronizationLock`] if `thread_id` does not currently own the lock.
    pub fn exit(
        &mut self,
        obj: Option<GcRef>,
        thread_id: ManagedThreadId,
    ) -> Result<(), MonitorFault> {
        let Some(gc_ref) = obj else {
            return Err(MonitorFault::ArgumentNull { param_name: "obj" });
        };
        let Some(entry) = self.entries.get_mut(&gc_ref) else {
            return Err(MonitorFault::SynchronizationLock {
                object: gc_ref,
                thread_id,
            });
        };
        if entry.owner != thread_id || entry.recursion_count == 0 {
            return Err(MonitorFault::SynchronizationLock {
                object: gc_ref,
                thread_id,
            });
        }
        entry.recursion_count -= 1;
        if entry.recursion_count == 0 {
            self.entries.remove(&gc_ref);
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
        self.entries
            .get(&gc_ref)
            .is_some_and(|e| e.owner == thread_id && e.recursion_count > 0)
    }

    /// Returns the current re-entrant lock depth on `obj` (`0` if unlocked).
    pub fn recursion_count(&self, obj: GcRef) -> u32 {
        self.entries.get(&obj).map_or(0, |e| e.recursion_count)
    }

    /// Returns the number of managed objects that currently have an active monitor lock.
    pub fn active_lock_count(&self) -> usize {
        self.entries.len()
    }

    /// Drops monitor table entries for objects that have been swept by the garbage
    /// collector (`is_live(gc_ref) == false`), preventing stale handle accumulation.
    pub fn release_dead_objects<F>(&mut self, mut is_live: F)
    where
        F: FnMut(GcRef) -> bool,
    {
        self.entries.retain(|gc_ref, _| is_live(*gc_ref));
    }
}

#[cfg(test)]
mod tests {
    use forge_foundation::Result;
    use forge_gc::{GcHeap, GcPolicy};

    use super::*;

    #[test]
    fn supports_nested_reentrant_enter_and_exit() -> Result<()> {
        let mut heap = GcHeap::new(GcPolicy::default());
        let obj = heap.alloc_string("lock-obj")?;
        let mut table = MonitorTable::new();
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
    fn rejects_invalid_exit_and_cross_thread_access() -> Result<()> {
        let mut heap = GcHeap::new(GcPolicy::default());
        let obj = heap.alloc_string("gate")?;
        let mut table = MonitorTable::new();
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

        // Non-owner enter reports Contended.
        assert_eq!(
            table.enter(Some(obj), t2),
            Err(MonitorFault::Contended {
                object: obj,
                owner: t1,
                requester: t2,
            })
        );

        // Owner release allows second thread to acquire cleanly.
        assert!(table.exit(Some(obj), t1).is_ok());
        assert!(table.enter(Some(obj), t2).is_ok());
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
        let mut table = MonitorTable::new();
        let tid = ManagedThreadId::MAIN;

        assert_eq!(
            table.enter(None, tid),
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
}
