//! Multi-threaded execution coordination, thread/task completion latches, and strict
//! lock-ordering primitives for `forge-interpreter` (`Phase 11C`).
//!
//! # Lock Ordering Hierarchy (Deadlock-Free by Construction)
//!
//! All concurrent OS threads executing managed CIL inside a `std::thread::scope` obey
//! three strictly ordered synchronization levels:
//!
//! 1. **Level 1 — `SharedRuntimeState` (`Mutex`):** Protects `GcHeap`, `StaticStorage`,
//!    `TypeTable`, `ReflectionRegistry`, interning tables, and buffered worker stdout.
//!    Every instruction acquires Level 1 only for fast, non-blocking in-memory work and
//!    releases it BEFORE returning any [`BlockingAction`] or thread/task spawn request.
//! 2. **Level 2 — [`forge_threading::MonitorTable`] (`Mutex` + `Condvar`):** Blocking
//!    `Monitor.Enter` and `Monitor.Wait` calls ONLY execute inside `perform_blocking_action`
//!    AFTER Level 1 has been dropped.
//! 3. **Level 3 — [`ThreadRegistry`] (`Mutex` + per-thread / per-task / per-cctor `Condvar`):**
//!    `Thread.Join`, `Task.Wait`, `Task<T>.get_Result`, `TaskAwaiter.GetResult`,
//!    `Task.WhenAll` waits, and cross-thread `.cctor` waits ONLY block AFTER Level 1 has
//!    been dropped.

use std::collections::HashMap;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};

use forge_corelib::ByRefTarget;
use forge_foundation::{ForgeError, Result};
use forge_gc::{GcRef, TypeId};
use forge_metadata::{ElementType, MetadataToken};
use forge_threading::ManagedThreadId;

pub(crate) fn lock_unpoisoned<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn wait_unpoisoned<'a, T>(cv: &Condvar, guard: MutexGuard<'a, T>) -> MutexGuard<'a, T> {
    cv.wait(guard).unwrap_or_else(PoisonError::into_inner)
}

/// Deferred async state machine continuation waiting for a `Task` to settle.
#[derive(Debug, Clone)]
pub(crate) struct PendingContinuation {
    pub(crate) state_machine: GcRef,
    pub(crate) move_next_token: MetadataToken,
    pub(crate) type_args: Vec<ElementType>,
}

/// Blocking synchronization action executed AFTER releasing Level 1 `SharedRuntimeState`.
#[derive(Debug)]
pub(crate) enum BlockingAction {
    /// Blocking `Monitor.Enter(obj)` or `Monitor.Enter(obj, ref lockTaken)`.
    MonitorEnter {
        obj: Option<GcRef>,
        lock_taken_target: Option<ByRefTarget>,
    },
    /// Blocking `Monitor.Wait(obj)`.
    MonitorWait { obj: Option<GcRef> },
    /// Blocking `Thread.Join()` on a spawned managed thread.
    ThreadJoin { target_thread_id: ManagedThreadId },
    /// Blocking `Task.Wait()` on a background `Task`.
    WaitTaskForWait { task_ref: GcRef },
    /// Blocking `Task<T>.get_Result()` on a background `Task<T>`.
    WaitTaskForResult { task_ref: GcRef },
    /// Blocking `TaskAwaiter.GetResult()` / `TaskAwaiter<T>.GetResult()` on a background task.
    WaitTaskForAwaiterGetResult { task_ref: GcRef, is_generic: bool },
    /// Blocking `AwaitUnsafeOnCompleted` waiting on a background task before resuming `MoveNext`.
    WaitTaskForAsyncResume {
        task_ref: GcRef,
        continuation: PendingContinuation,
    },
    /// Waiting for another OS thread to finish executing `type_id`'s `.cctor`.
    WaitCctor { type_id: TypeId, rewind_pc: usize },
    /// Cooperative sleep (`Thread.Sleep(int)`).
    Sleep { millis: u64 },
}

/// Terminal outcome reported by a spawned `System.Threading.Thread` worker OS thread.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ThreadCompletion {
    /// Worker delegate returned normally.
    Normal,
    /// Worker delegate terminated with an unhandled managed exception object.
    UncaughtException(GcRef),
    /// Worker encountered an unrecoverable host runtime error.
    HostError(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ThreadSlotStatus {
    Unstarted,
    Running,
    Completed,
}

#[derive(Debug)]
struct ThreadSlotState {
    status: ThreadSlotStatus,
    completion: Option<ThreadCompletion>,
}

#[derive(Debug)]
struct ThreadSlot {
    state: Mutex<ThreadSlotState>,
    cv: Condvar,
}

impl ThreadSlot {
    fn new_unstarted() -> Self {
        Self {
            state: Mutex::new(ThreadSlotState {
                status: ThreadSlotStatus::Unstarted,
                completion: None,
            }),
            cv: Condvar::new(),
        }
    }

    fn try_mark_running(&self) -> bool {
        let mut st = lock_unpoisoned(&self.state);
        if st.status != ThreadSlotStatus::Unstarted {
            return false;
        }
        st.status = ThreadSlotStatus::Running;
        true
    }

    fn mark_completed(&self, completion: ThreadCompletion) {
        let mut st = lock_unpoisoned(&self.state);
        st.status = ThreadSlotStatus::Completed;
        st.completion = Some(completion);
        self.cv.notify_all();
    }

    fn is_running(&self) -> bool {
        lock_unpoisoned(&self.state).status == ThreadSlotStatus::Running
    }

    fn wait_completed(&self) -> ThreadCompletion {
        let mut st = lock_unpoisoned(&self.state);
        while st.status != ThreadSlotStatus::Completed {
            st = wait_unpoisoned(&self.cv, st);
        }
        st.completion.clone().unwrap_or(ThreadCompletion::Normal)
    }
}

#[derive(Debug)]
struct TaskLatchState {
    completed: bool,
    host_error: Option<String>,
}

#[derive(Debug)]
struct TaskLatch {
    state: Mutex<TaskLatchState>,
    cv: Condvar,
}

impl TaskLatch {
    fn new() -> Self {
        Self {
            state: Mutex::new(TaskLatchState {
                completed: false,
                host_error: None,
            }),
            cv: Condvar::new(),
        }
    }

    fn mark_completed(&self, host_error: Option<String>) {
        let mut st = lock_unpoisoned(&self.state);
        st.completed = true;
        st.host_error = host_error;
        self.cv.notify_all();
    }

    fn wait(&self) -> Result<()> {
        let mut st = lock_unpoisoned(&self.state);
        while !st.completed {
            st = wait_unpoisoned(&self.cv, st);
        }
        if let Some(ref msg) = st.host_error {
            return Err(ForgeError::runtime(575, msg.clone()));
        }
        Ok(())
    }
}

#[derive(Debug)]
struct CctorLatch {
    initialized: Mutex<bool>,
    cv: Condvar,
}

impl CctorLatch {
    fn new() -> Self {
        Self {
            initialized: Mutex::new(false),
            cv: Condvar::new(),
        }
    }

    fn mark_initialized(&self) {
        let mut init = lock_unpoisoned(&self.initialized);
        *init = true;
        self.cv.notify_all();
    }

    fn wait(&self) {
        let mut init = lock_unpoisoned(&self.initialized);
        while !*init {
            init = wait_unpoisoned(&self.cv, init);
        }
    }
}

/// Level 3 synchronization registry tracking live spawned `Thread`s, background `Task`
/// completion latches, and in-flight `.cctor` latches across OS threads.
#[derive(Debug, Default)]
pub(crate) struct ThreadRegistry {
    threads: Mutex<HashMap<ManagedThreadId, Arc<ThreadSlot>>>,
    tasks: Mutex<HashMap<GcRef, Arc<TaskLatch>>>,
    cctors: Mutex<HashMap<TypeId, Arc<CctorLatch>>>,
}

impl ThreadRegistry {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn register_thread(&self, tid: ManagedThreadId) {
        let mut map = lock_unpoisoned(&self.threads);
        map.insert(tid, Arc::new(ThreadSlot::new_unstarted()));
    }

    pub(crate) fn try_start_thread(&self, tid: ManagedThreadId) -> bool {
        let slot = {
            let map = lock_unpoisoned(&self.threads);
            map.get(&tid).cloned()
        };
        slot.is_some_and(|s| s.try_mark_running())
    }

    pub(crate) fn complete_thread(&self, tid: ManagedThreadId, completion: ThreadCompletion) {
        let slot = {
            let map = lock_unpoisoned(&self.threads);
            map.get(&tid).cloned()
        };
        if let Some(s) = slot {
            s.mark_completed(completion);
        }
    }

    pub(crate) fn is_thread_alive(&self, tid: ManagedThreadId) -> bool {
        if tid == ManagedThreadId::MAIN {
            return true;
        }
        let slot = {
            let map = lock_unpoisoned(&self.threads);
            map.get(&tid).cloned()
        };
        slot.is_some_and(|s| s.is_running())
    }

    /// Blocks until `tid` completes. MUST NOT be called while holding Level 1 lock.
    pub(crate) fn join_thread(&self, tid: ManagedThreadId) -> Result<ThreadCompletion> {
        let slot = {
            let map = lock_unpoisoned(&self.threads);
            map.get(&tid).cloned()
        };
        let Some(s) = slot else {
            return Err(ForgeError::runtime(
                576,
                format!("Thread.Join() target {tid} was never started or is unknown"),
            ));
        };
        Ok(s.wait_completed())
    }

    pub(crate) fn register_task(&self, task_ref: GcRef) {
        let mut map = lock_unpoisoned(&self.tasks);
        map.insert(task_ref, Arc::new(TaskLatch::new()));
    }

    pub(crate) fn has_task_latch(&self, task_ref: GcRef) -> bool {
        let map = lock_unpoisoned(&self.tasks);
        map.contains_key(&task_ref)
    }

    pub(crate) fn complete_task(&self, task_ref: GcRef, host_error: Option<String>) {
        let latch = {
            let map = lock_unpoisoned(&self.tasks);
            map.get(&task_ref).cloned()
        };
        if let Some(l) = latch {
            l.mark_completed(host_error);
        }
    }

    /// Blocks until the background task latch for `task_ref` completes (if one exists).
    /// MUST NOT be called while holding Level 1 lock.
    pub(crate) fn wait_task(&self, task_ref: GcRef) -> Result<()> {
        let latch = {
            let map = lock_unpoisoned(&self.tasks);
            map.get(&task_ref).cloned()
        };
        if let Some(l) = latch {
            l.wait()?;
        }
        Ok(())
    }

    pub(crate) fn register_cctor(&self, type_id: TypeId) {
        let mut map = lock_unpoisoned(&self.cctors);
        map.entry(type_id)
            .or_insert_with(|| Arc::new(CctorLatch::new()));
    }

    pub(crate) fn mark_cctor_initialized(&self, type_id: TypeId) {
        let latch = {
            let map = lock_unpoisoned(&self.cctors);
            map.get(&type_id).cloned()
        };
        if let Some(l) = latch {
            l.mark_initialized();
        }
    }

    /// Blocks until `type_id`'s `.cctor` finishes on another thread. MUST NOT be called
    /// while holding Level 1 lock.
    pub(crate) fn wait_cctor(&self, type_id: TypeId) {
        let latch = {
            let map = lock_unpoisoned(&self.cctors);
            map.get(&type_id).cloned()
        };
        if let Some(l) = latch {
            l.wait();
        }
    }
}
