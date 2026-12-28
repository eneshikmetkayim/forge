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
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use forge_corelib::{ByRefTarget, NetworkStreamReadOp, WsClientConnection};
use forge_foundation::{ForgeError, Result};
use forge_gc::{GcRef, ManagedValue, SpanBacking, TypeId};
use forge_metadata::{ElementType, MetadataToken};
use forge_threading::ManagedThreadId;

pub(crate) fn lock_unpoisoned<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn wait_unpoisoned<'a, T>(cv: &Condvar, guard: MutexGuard<'a, T>) -> MutexGuard<'a, T> {
    cv.wait(guard).unwrap_or_else(PoisonError::into_inner)
}

fn wait_timeout_unpoisoned<'a, T>(
    cv: &Condvar,
    guard: MutexGuard<'a, T>,
    dur: Duration,
) -> (MutexGuard<'a, T>, bool) {
    let (g, res) = cv
        .wait_timeout(guard, dur)
        .unwrap_or_else(PoisonError::into_inner);
    (g, res.timed_out())
}

/// Monotonic versioned condition variable used to wake blocked `SemaphoreSlim.Wait`,
/// `Task.Delay`, and `CancellationTokenSource.CancelAfter` threads with zero missed wakeups.
#[derive(Debug, Default)]
pub(crate) struct SignalEpoch {
    version: Mutex<u64>,
    cv: Condvar,
}

impl SignalEpoch {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn snapshot(&self) -> u64 {
        *lock_unpoisoned(&self.version)
    }

    pub(crate) fn bump(&self) {
        let mut ver = lock_unpoisoned(&self.version);
        *ver = ver.wrapping_add(1);
        self.cv.notify_all();
    }

    /// Blocks until the epoch advances past `observed` or `deadline` expires.
    /// Returns `true` if the epoch changed, `false` if `deadline` elapsed first.
    pub(crate) fn wait_change(&self, observed: u64, deadline: Option<Instant>) -> bool {
        let mut ver = lock_unpoisoned(&self.version);
        loop {
            if *ver != observed {
                return true;
            }
            match deadline {
                None => {
                    ver = wait_unpoisoned(&self.cv, ver);
                }
                Some(dl) => {
                    let now = Instant::now();
                    if now >= dl {
                        return *ver != observed;
                    }
                    let (next_ver, _) = wait_timeout_unpoisoned(&self.cv, ver, dl - now);
                    ver = next_ver;
                    if *ver != observed {
                        return true;
                    }
                    if Instant::now() >= dl {
                        return false;
                    }
                }
            }
        }
    }
}

/// Deferred async state machine continuation waiting for a `Task` to settle.
#[derive(Debug, Clone)]
pub(crate) struct PendingContinuation {
    pub(crate) state_machine: GcRef,
    pub(crate) move_next_token: MetadataToken,
    pub(crate) type_args: Vec<ElementType>,
}

/// Work descriptor executed across real OS worker threads by `System.Threading.Tasks.Parallel`.
#[derive(Debug, Clone)]
pub(crate) enum ParallelWorkKind {
    /// `Parallel.For(int fromInclusive, int toExclusive, [options,] Action<int> body)`.
    ForI32 {
        from_inclusive: i32,
        count: usize,
        body_delegate: GcRef,
    },
    /// `Parallel.For(long fromInclusive, long toExclusive, [options,] Action<long> body)`.
    ForI64 {
        from_inclusive: i64,
        count: usize,
        body_delegate: GcRef,
    },
    /// `Parallel.ForEach<TSource>(IEnumerable<TSource> source, [options,] Action<TSource> body)`.
    ForEach {
        items: Vec<ManagedValue>,
        body_delegate: GcRef,
    },
    /// `Parallel.Invoke([options,] params Action[] actions)`.
    Invoke { actions: Vec<GcRef> },
}

/// Asynchronous RFC 6455 loopback `ClientWebSocket` operation executed on a background
/// worker thread outside the Level 1 `SharedRuntimeState` lock.
#[derive(Debug)]
pub(crate) enum WsAsyncOp {
    /// `ClientWebSocket.ConnectAsync(Uri, CancellationToken)`.
    Connect {
        host: String,
        port: u16,
        path_and_query: String,
    },
    /// `ClientWebSocket.SendAsync(ArraySegment<byte>, WebSocketMessageType, bool, CancellationToken)`.
    Send {
        ws_id: u64,
        data: Vec<u8>,
        message_type: i32,
        end_of_message: bool,
    },
    /// `ClientWebSocket.ReceiveAsync(ArraySegment<byte>, CancellationToken)`.
    Receive {
        ws_id: u64,
        arr_ref: Option<GcRef>,
        offset: usize,
        count: usize,
    },
    /// `ClientWebSocket.CloseAsync` / `CloseOutputAsync`.
    Close {
        ws_id: u64,
        close_status: i32,
        description: Option<String>,
        wait_for_peer_close: bool,
    },
}

/// Lock acquisition mode for blocking `System.Threading.ReaderWriterLockSlim` waits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RwLockMode {
    /// Shared concurrent read lock (`EnterReadLock` / `TryEnterReadLock`).
    Read,
    /// Upgradeable read lock (`EnterUpgradeableReadLock` / `TryEnterUpgradeableReadLock`).
    UpgradeableRead,
    /// Exclusive write lock (`EnterWriteLock` / `TryEnterWriteLock`).
    Write,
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
    /// Blocking `AwaitUnsafeOnCompleted` on `ManagedThreadId::MAIN` waiting for a background
    /// `Task.Run`/`Task.WhenAll` latch so `Main`'s async continuation resumes on `MAIN` with
    /// tiered JIT attachment intact.
    WaitTaskForAsyncResume {
        task_ref: GcRef,
        continuation: PendingContinuation,
    },
    /// Waiting for another OS thread to finish executing `type_id`'s `.cctor`.
    WaitCctor { type_id: TypeId, rewind_pc: usize },
    /// Waiting for another OS thread to finish initializing a `System.Lazy<T>` instance.
    WaitLazy { lazy_ref: GcRef, rewind_pc: usize },
    /// Cooperative sleep (`Thread.Sleep(int)`).
    Sleep { millis: u64 },
    /// Blocking `SemaphoreSlim.Wait(...)` with optional timeout and cancellation token.
    SemaphoreWait {
        sem_ref: GcRef,
        timeout_ms: Option<i32>,
        cts_ref: Option<GcRef>,
        returns_bool: bool,
    },
    /// Blocking `TcpListener.AcceptTcpClient()` executed outside Level 1 lock.
    TcpAccept { listener_id: u64 },
    /// Blocking `TcpClient..ctor(host, port)` or `TcpClient.Connect(...)` outside Level 1 lock.
    TcpConnect {
        /// `None` for `new TcpClient(host, port)`, `Some(r)` for `client.Connect(...)`.
        client_ref: Option<GcRef>,
        host: String,
        port: u16,
    },
    /// Blocking `NetworkStream` / `BinaryWriter` / `StreamWriter` write outside Level 1 lock.
    NetworkWrite {
        stream_id: u64,
        data: Vec<u8>,
        close_stream_id: Option<u64>,
    },
    /// Blocking `NetworkStream` / `BinaryReader` / `StreamReader` read outside Level 1 lock.
    NetworkRead {
        stream_id: u64,
        op: NetworkStreamReadOp,
    },
    /// Multi-threaded `System.Threading.Tasks.Parallel.{For,ForEach,Invoke}` execution
    /// across real OS worker threads outside Level 1 lock.
    RunParallel {
        work: ParallelWorkKind,
        max_degree_of_parallelism: i32,
        cts_ref: Option<GcRef>,
        returns_loop_result: bool,
        root_owner_tid: ManagedThreadId,
    },
    /// Blocking `BlockingCollection<T>.Add` / `TryAdd` executed outside Level 1 lock.
    BlockingCollectionAdd {
        bc_ref: GcRef,
        item: ManagedValue,
        cts_ref: Option<GcRef>,
        timeout_ms: Option<i32>,
        returns_bool: bool,
    },
    /// Blocking `BlockingCollection<T>.Take` / `TryTake` executed outside Level 1 lock.
    BlockingCollectionTake {
        bc_ref: GcRef,
        elem_type: ElementType,
        cts_ref: Option<GcRef>,
        timeout_ms: Option<i32>,
        out_target: Option<ByRefTarget>,
    },
    /// Blocking `MoveNext()` on `BlockingCollection<T>.GetConsumingEnumerable()` enumerator.
    BlockingCollectionConsumingMoveNext {
        enum_ref: GcRef,
        bc_ref: GcRef,
        cts_ref: Option<GcRef>,
    },
    /// Blocking `System.Threading.Lock.{Enter,EnterScope,TryEnter}` outside Level 1 lock.
    ThreadingLockEnter {
        lock_ref: GcRef,
        timeout_ms: Option<i32>,
        returns_scope: bool,
        returns_bool: bool,
    },
    /// Blocking `System.Threading.ReaderWriterLockSlim.{Enter*,TryEnter*}` outside Level 1 lock.
    RwLockAcquire {
        rwl_ref: GcRef,
        mode: RwLockMode,
        timeout_ms: Option<i32>,
        returns_bool: bool,
    },
    /// Blocking `System.Threading.CountdownEvent.Wait(...)` outside Level 1 lock.
    CountdownWait {
        cd_ref: GcRef,
        timeout_ms: Option<i32>,
        cts_ref: Option<GcRef>,
        returns_bool: bool,
    },
}

fn push_byref_root(target: ByRefTarget, out: &mut Vec<GcRef>) {
    match target {
        ByRefTarget::Field(r, _) | ByRefTarget::ArrayElem(r, _) | ByRefTarget::StringChar(r, _) => {
            out.push(r);
        }
        ByRefTarget::Local(_)
        | ByRefTarget::Arg(_)
        | ByRefTarget::FrameLocal(_, _)
        | ByRefTarget::FrameArg(_, _)
        | ByRefTarget::StaticField(_, _) => {}
    }
}

impl BlockingAction {
    /// Appends every live managed [`GcRef`] carried inside this pending blocking action so
    /// stop-the-world GC never reclaims objects referenced across a parked OS wait (`F-03`).
    #[allow(clippy::too_many_lines)]
    pub(crate) fn collect_roots(&self, out: &mut Vec<GcRef>) {
        match self {
            Self::MonitorEnter {
                obj,
                lock_taken_target,
            } => {
                if let Some(r) = obj {
                    out.push(*r);
                }
                if let Some(t) = lock_taken_target {
                    push_byref_root(*t, out);
                }
            }
            Self::MonitorWait { obj } => {
                if let Some(r) = obj {
                    out.push(*r);
                }
            }
            Self::WaitTaskForWait { task_ref }
            | Self::WaitTaskForResult { task_ref }
            | Self::WaitTaskForAwaiterGetResult { task_ref, .. } => {
                out.push(*task_ref);
            }
            Self::WaitTaskForAsyncResume {
                task_ref,
                continuation,
            } => {
                out.push(*task_ref);
                out.push(continuation.state_machine);
            }
            Self::WaitLazy { lazy_ref, .. } => out.push(*lazy_ref),
            Self::SemaphoreWait {
                sem_ref, cts_ref, ..
            } => {
                out.push(*sem_ref);
                if let Some(r) = cts_ref {
                    out.push(*r);
                }
            }
            Self::ThreadingLockEnter { lock_ref, .. } => {
                out.push(*lock_ref);
            }
            Self::RwLockAcquire { rwl_ref, .. } => {
                out.push(*rwl_ref);
            }
            Self::CountdownWait {
                cd_ref, cts_ref, ..
            } => {
                out.push(*cd_ref);
                if let Some(r) = cts_ref {
                    out.push(*r);
                }
            }
            Self::TcpConnect { client_ref, .. } => {
                if let Some(r) = client_ref {
                    out.push(*r);
                }
            }
            Self::NetworkRead { op, .. } => match op {
                NetworkStreamReadOp::IntoArray { arr_ref, .. } => out.push(*arr_ref),
                NetworkStreamReadOp::IntoSpan { backing, .. } => match backing {
                    SpanBacking::Array(r) | SpanBacking::String(r) => out.push(*r),
                    SpanBacking::Empty => {}
                },
                NetworkStreamReadOp::CopyTo { dest_stream } => out.push(*dest_stream),
                NetworkStreamReadOp::StreamReaderLine { sr_ref, .. }
                | NetworkStreamReadOp::StreamReaderToEnd { sr_ref, .. } => out.push(*sr_ref),
                NetworkStreamReadOp::ReadByte
                | NetworkStreamReadOp::BinaryFixed(_)
                | NetworkStreamReadOp::BinaryBytes { .. }
                | NetworkStreamReadOp::BinaryString { .. } => {}
            },
            Self::RunParallel { work, cts_ref, .. } => {
                match work {
                    ParallelWorkKind::ForI32 { body_delegate, .. }
                    | ParallelWorkKind::ForI64 { body_delegate, .. } => out.push(*body_delegate),
                    ParallelWorkKind::ForEach {
                        items,
                        body_delegate,
                    } => {
                        out.push(*body_delegate);
                        for item in items {
                            if let ManagedValue::Object(r) = *item {
                                out.push(r);
                            }
                        }
                    }
                    ParallelWorkKind::Invoke { actions } => out.extend(actions.iter().copied()),
                }
                if let Some(r) = cts_ref {
                    out.push(*r);
                }
            }
            Self::BlockingCollectionAdd {
                bc_ref,
                item,
                cts_ref,
                ..
            } => {
                out.push(*bc_ref);
                if let ManagedValue::Object(r) = *item {
                    out.push(r);
                }
                if let Some(r) = cts_ref {
                    out.push(*r);
                }
            }
            Self::BlockingCollectionTake {
                bc_ref,
                cts_ref,
                out_target,
                ..
            } => {
                out.push(*bc_ref);
                if let Some(r) = cts_ref {
                    out.push(*r);
                }
                if let Some(t) = out_target {
                    push_byref_root(*t, out);
                }
            }
            Self::BlockingCollectionConsumingMoveNext {
                enum_ref,
                bc_ref,
                cts_ref,
            } => {
                out.push(*enum_ref);
                out.push(*bc_ref);
                if let Some(r) = cts_ref {
                    out.push(*r);
                }
            }
            Self::ThreadJoin { .. }
            | Self::WaitCctor { .. }
            | Self::Sleep { .. }
            | Self::TcpAccept { .. }
            | Self::NetworkWrite { .. } => {}
        }
    }
}

/// Execution state of a live CIL-executing thread tracked by [`GcSafepointCoordinator`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ThreadGcState {
    /// Actively executing CIL instructions; checks `gc_requested` at interpreter loop ticks.
    Running,
    /// Parked outside Level 1 lock (for example in `BlockingAction`); its exact roots are published.
    Parked,
    /// Stopped at a GC safepoint waiting for the active GC cycle to finish; its exact roots are published.
    AtSafepoint,
}

#[derive(Debug)]
struct RegisteredGcThread {
    state: ThreadGcState,
    roots: Vec<GcRef>,
}

#[derive(Debug, Default)]
struct SafepointCoordinatorState {
    gc_requested: bool,
    collector: Option<ManagedThreadId>,
    cycle_epoch: u64,
    threads: HashMap<ManagedThreadId, RegisteredGcThread>,
}

/// Outcome of requesting a stop-the-world GC cycle via [`GcSafepointCoordinator::begin_stw_gc`].
#[derive(Debug)]
pub(crate) enum StwRole {
    /// This thread won collector election; every other registered CIL thread is stopped at a
    /// safepoint or parked, and `Vec<GcRef>` contains the union of all thread-private roots.
    Collector(Vec<GcRef>),
    /// Another thread was already running a GC cycle; this thread published its roots, waited
    /// at the safepoint until collection finished, and may now resume.
    Participated,
}

/// Stop-the-world GC safepoint coordinator enabling precise, deadlock-free threshold and
/// explicit garbage collection across arbitrary concurrent worker threads (`F-03`).
///
/// # Lock Ordering
///
/// `GcSafepointCoordinator::state` is a strict leaf lock (never acquires Level 1
/// `SharedRuntimeState`, Level 2 `MonitorTable`, or Level 3 `ThreadRegistry`). Waiting on
/// `collector_cv` / `resume_cv` MUST ONLY occur when Level 1 `SharedRuntimeState` is NOT held.
#[derive(Debug, Default)]
pub(crate) struct GcSafepointCoordinator {
    gc_requested_fast: AtomicBool,
    state: Mutex<SafepointCoordinatorState>,
    collector_cv: Condvar,
    resume_cv: Condvar,
}

impl GcSafepointCoordinator {
    pub(crate) fn is_gc_requested(&self) -> bool {
        self.gc_requested_fast.load(Ordering::Acquire)
    }

    /// Registers a CIL-executing thread as `Running`, waiting if a GC cycle is currently active.
    pub(crate) fn register_thread(&self, tid: ManagedThreadId) {
        let mut st = lock_unpoisoned(&self.state);
        while st.gc_requested {
            st = wait_unpoisoned(&self.resume_cv, st);
        }
        st.threads.insert(
            tid,
            RegisteredGcThread {
                state: ThreadGcState::Running,
                roots: Vec::new(),
            },
        );
    }

    /// Unregisters a CIL-executing thread upon exiting `run_loop` and wakes any waiting collector.
    pub(crate) fn unregister_thread(&self, tid: ManagedThreadId) {
        let mut st = lock_unpoisoned(&self.state);
        st.threads.remove(&tid);
        self.collector_cv.notify_all();
    }

    /// Marks `tid` as `Parked` with its exact live `roots` published before entering a blocking
    /// OS / Monitor / Thread / Task / Socket / Channel wait, waking any waiting GC collector.
    pub(crate) fn park_thread(&self, tid: ManagedThreadId, roots: Vec<GcRef>) {
        let mut st = lock_unpoisoned(&self.state);
        if let Some(entry) = st.threads.get_mut(&tid) {
            entry.state = ThreadGcState::Parked;
            entry.roots = roots;
            self.collector_cv.notify_all();
        }
    }

    /// Restores `tid` from `Parked` to `Running` after a blocking wait finishes, waiting on
    /// `resume_cv` if a stop-the-world GC cycle is currently in progress.
    pub(crate) fn unpark_thread(&self, tid: ManagedThreadId) {
        let mut st = lock_unpoisoned(&self.state);
        while st.gc_requested {
            st = wait_unpoisoned(&self.resume_cv, st);
        }
        if let Some(entry) = st.threads.get_mut(&tid) {
            entry.state = ThreadGcState::Running;
            entry.roots.clear();
        }
    }

    /// Stops an active `Running` thread at a GC safepoint, publishes its live `roots`, notifies
    /// the collector, and waits until the active GC cycle clears `gc_requested`.
    pub(crate) fn arrive_and_wait(&self, tid: ManagedThreadId, roots: Vec<GcRef>) {
        let mut st = lock_unpoisoned(&self.state);
        if !st.gc_requested {
            return;
        }
        if let Some(entry) = st.threads.get_mut(&tid) {
            entry.state = ThreadGcState::AtSafepoint;
            entry.roots = roots;
            self.collector_cv.notify_all();
        }
        while st.gc_requested {
            st = wait_unpoisoned(&self.resume_cv, st);
        }
        if let Some(entry) = st.threads.get_mut(&tid) {
            entry.state = ThreadGcState::Running;
            entry.roots.clear();
        }
    }

    /// Non-blocking fast-path usable while holding Level 1 `SharedRuntimeState`: if no GC is
    /// already active and EVERY other registered CIL thread is already `Parked` or
    /// `AtSafepoint` (including the single-threaded case), immediately claims the collector
    /// role and returns all other threads' published roots.
    ///
    /// Returns `None` if another GC is active or any other thread is currently `Running`
    /// (caller must release Level 1 and run [`Self::begin_stw_gc`]).
    pub(crate) fn try_begin_immediate_gc(
        &self,
        collector_tid: ManagedThreadId,
    ) -> Option<Vec<GcRef>> {
        let mut st = lock_unpoisoned(&self.state);
        if st.gc_requested {
            return None;
        }
        let any_other_running = st
            .threads
            .iter()
            .any(|(&other, info)| other != collector_tid && info.state == ThreadGcState::Running);
        if any_other_running {
            return None;
        }
        st.gc_requested = true;
        st.collector = Some(collector_tid);
        self.gc_requested_fast.store(true, Ordering::Release);
        let mut other_roots = Vec::new();
        for (&other, info) in &st.threads {
            if other != collector_tid {
                other_roots.extend(info.roots.iter().copied());
            }
        }
        Some(other_roots)
    }

    /// Initiates a full stop-the-world GC cycle (MUST be called WITHOUT holding Level 1
    /// `SharedRuntimeState`).
    ///
    /// If another thread already won collector election, this thread smoothly parks at the
    /// safepoint as a participant instead of deadlocking.
    pub(crate) fn begin_stw_gc(&self, tid: ManagedThreadId, my_roots: Vec<GcRef>) -> StwRole {
        let mut st = lock_unpoisoned(&self.state);
        if st.gc_requested {
            if let Some(entry) = st.threads.get_mut(&tid) {
                entry.state = ThreadGcState::AtSafepoint;
                entry.roots = my_roots;
                self.collector_cv.notify_all();
            }
            while st.gc_requested {
                st = wait_unpoisoned(&self.resume_cv, st);
            }
            if let Some(entry) = st.threads.get_mut(&tid) {
                entry.state = ThreadGcState::Running;
                entry.roots.clear();
            }
            return StwRole::Participated;
        }

        st.gc_requested = true;
        st.collector = Some(tid);
        self.gc_requested_fast.store(true, Ordering::Release);

        let registered = if let Some(entry) = st.threads.get_mut(&tid) {
            entry.roots = my_roots;
            true
        } else {
            false
        };

        while st
            .threads
            .iter()
            .any(|(&other, info)| other != tid && info.state == ThreadGcState::Running)
        {
            st = wait_unpoisoned(&self.collector_cv, st);
        }

        let mut all_thread_roots = Vec::new();
        for info in st.threads.values() {
            all_thread_roots.extend(info.roots.iter().copied());
        }
        if !registered {
            // Unregistered caller (defensive): roots weren't stored in map, handled above.
            let _ = registered;
        }
        StwRole::Collector(all_thread_roots)
    }

    /// Completes an active GC cycle, clears `gc_requested`, and wakes all safepointed/parked
    /// threads.
    pub(crate) fn finish_gc(&self, collector_tid: ManagedThreadId) {
        let mut st = lock_unpoisoned(&self.state);
        st.gc_requested = false;
        st.collector = None;
        st.cycle_epoch = st.cycle_epoch.wrapping_add(1);
        if let Some(entry) = st.threads.get_mut(&collector_tid) {
            entry.roots.clear();
        }
        self.gc_requested_fast.store(false, Ordering::Release);
        self.resume_cv.notify_all();
    }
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
/// completion latches, in-flight `.cctor` latches, `SemaphoreSlim` wait epochs, and
/// `CancellationTokenSource` / `Task.Delay` wakeup epochs across OS threads.
#[derive(Debug, Default)]
pub(crate) struct ThreadRegistry {
    threads: Mutex<HashMap<ManagedThreadId, Arc<ThreadSlot>>>,
    tasks: Mutex<HashMap<GcRef, Arc<TaskLatch>>>,
    cctors: Mutex<HashMap<TypeId, Arc<CctorLatch>>>,
    lazy_latches: Mutex<HashMap<GcRef, Arc<CctorLatch>>>,
    semaphore_epochs: Mutex<HashMap<GcRef, Arc<SignalEpoch>>>,
    sync_epochs: Mutex<HashMap<GcRef, Arc<SignalEpoch>>>,
    bc_epochs: Mutex<HashMap<GcRef, Arc<SignalEpoch>>>,
    periodic_timer_epochs: Mutex<HashMap<GcRef, Arc<SignalEpoch>>>,
    cts_linked_epochs: Mutex<HashMap<GcRef, Vec<Arc<SignalEpoch>>>>,
    active_timer_epochs: Mutex<HashMap<u64, Arc<SignalEpoch>>>,
    next_timer_id: Mutex<u64>,
    next_socket_id: AtomicU64,
    tcp_listeners: Mutex<HashMap<u64, Arc<TcpListener>>>,
    tcp_streams: Mutex<HashMap<u64, Arc<TcpStream>>>,
    ws_connections: Mutex<HashMap<u64, Arc<Mutex<WsClientConnection>>>>,
    gc_safepoint: GcSafepointCoordinator,
    shutdown: AtomicBool,
}

impl ThreadRegistry {
    pub(crate) fn new() -> Self {
        Self {
            next_socket_id: AtomicU64::new(1),
            ..Self::default()
        }
    }

    pub(crate) fn gc_safepoint(&self) -> &GcSafepointCoordinator {
        &self.gc_safepoint
    }

    pub(crate) fn register_tcp_listener(&self, listener: TcpListener) -> u64 {
        let id = self.next_socket_id.fetch_add(1, Ordering::Relaxed);
        let mut map = lock_unpoisoned(&self.tcp_listeners);
        map.insert(id, Arc::new(listener));
        id
    }

    pub(crate) fn get_tcp_listener(&self, id: u64) -> Option<Arc<TcpListener>> {
        let map = lock_unpoisoned(&self.tcp_listeners);
        map.get(&id).cloned()
    }

    pub(crate) fn close_tcp_listener(&self, id: u64) {
        let mut map = lock_unpoisoned(&self.tcp_listeners);
        let _ = map.remove(&id);
    }

    pub(crate) fn register_tcp_stream(&self, stream: TcpStream) -> u64 {
        let id = self.next_socket_id.fetch_add(1, Ordering::Relaxed);
        let mut map = lock_unpoisoned(&self.tcp_streams);
        map.insert(id, Arc::new(stream));
        id
    }

    pub(crate) fn get_tcp_stream(&self, id: u64) -> Option<Arc<TcpStream>> {
        let map = lock_unpoisoned(&self.tcp_streams);
        map.get(&id).cloned()
    }

    pub(crate) fn close_tcp_stream(&self, id: u64) {
        let removed = {
            let mut map = lock_unpoisoned(&self.tcp_streams);
            map.remove(&id)
        };
        if let Some(stream) = removed {
            let _ = stream.shutdown(Shutdown::Both);
        }
    }

    pub(crate) fn register_ws_connection(&self, conn: WsClientConnection) -> u64 {
        let id = self.next_socket_id.fetch_add(1, Ordering::Relaxed);
        let mut map = lock_unpoisoned(&self.ws_connections);
        map.insert(id, Arc::new(Mutex::new(conn)));
        id
    }

    pub(crate) fn get_ws_connection(&self, id: u64) -> Option<Arc<Mutex<WsClientConnection>>> {
        let map = lock_unpoisoned(&self.ws_connections);
        map.get(&id).cloned()
    }

    pub(crate) fn close_ws_connection(&self, id: u64) {
        let removed = {
            let mut map = lock_unpoisoned(&self.ws_connections);
            map.remove(&id)
        };
        if let Some(conn) = removed {
            lock_unpoisoned(&conn).shutdown();
        }
    }

    pub(crate) fn blocking_collection_epoch(&self, bc_ref: GcRef) -> Arc<SignalEpoch> {
        let mut map = lock_unpoisoned(&self.bc_epochs);
        Arc::clone(
            map.entry(bc_ref)
                .or_insert_with(|| Arc::new(SignalEpoch::new())),
        )
    }

    pub(crate) fn notify_blocking_collection(&self, bc_ref: GcRef) {
        let ep = {
            let map = lock_unpoisoned(&self.bc_epochs);
            map.get(&bc_ref).cloned()
        };
        if let Some(e) = ep {
            e.bump();
        }
    }

    pub(crate) fn periodic_timer_epoch(&self, timer_ref: GcRef) -> Arc<SignalEpoch> {
        let mut map = lock_unpoisoned(&self.periodic_timer_epochs);
        Arc::clone(
            map.entry(timer_ref)
                .or_insert_with(|| Arc::new(SignalEpoch::new())),
        )
    }

    pub(crate) fn notify_periodic_timer(&self, timer_ref: GcRef) {
        let ep = {
            let map = lock_unpoisoned(&self.periodic_timer_epochs);
            map.get(&timer_ref).cloned()
        };
        if let Some(e) = ep {
            e.bump();
        }
    }

    pub(crate) fn is_shutdown(&self) -> bool {
        self.shutdown.load(Ordering::Acquire)
    }

    /// Signals runtime shutdown and wakes all sleeping `Task.Delay` / `CancelAfter` timers
    /// immediately so `std::thread::scope` exits without waiting for unelapsed delays.
    pub(crate) fn signal_shutdown(&self) {
        self.shutdown.store(true, Ordering::Release);
        let epochs: Vec<Arc<SignalEpoch>> = {
            let map = lock_unpoisoned(&self.active_timer_epochs);
            map.values().cloned().collect()
        };
        for ep in epochs {
            ep.bump();
        }
        let pt_epochs: Vec<Arc<SignalEpoch>> = {
            let map = lock_unpoisoned(&self.periodic_timer_epochs);
            map.values().cloned().collect()
        };
        for ep in pt_epochs {
            ep.bump();
        }
        let bc_epochs: Vec<Arc<SignalEpoch>> = {
            let map = lock_unpoisoned(&self.bc_epochs);
            map.values().cloned().collect()
        };
        for ep in bc_epochs {
            ep.bump();
        }
        let sync_epochs: Vec<Arc<SignalEpoch>> = {
            let map = lock_unpoisoned(&self.sync_epochs);
            map.values().cloned().collect()
        };
        for ep in sync_epochs {
            ep.bump();
        }
        let ws_conns: Vec<Arc<Mutex<WsClientConnection>>> = {
            let mut map = lock_unpoisoned(&self.ws_connections);
            map.drain().map(|(_, c)| c).collect()
        };
        for c in ws_conns {
            lock_unpoisoned(&c).shutdown();
        }
        let streams: Vec<Arc<TcpStream>> = {
            let mut map = lock_unpoisoned(&self.tcp_streams);
            map.drain().map(|(_, s)| s).collect()
        };
        for s in streams {
            let _ = s.shutdown(Shutdown::Both);
        }
        {
            let mut map = lock_unpoisoned(&self.tcp_listeners);
            map.clear();
        }
    }

    pub(crate) fn register_timer_epoch(&self, cts_ref: Option<GcRef>) -> (u64, Arc<SignalEpoch>) {
        let ep = Arc::new(SignalEpoch::new());
        let id = {
            let mut next = lock_unpoisoned(&self.next_timer_id);
            *next = next.wrapping_add(1);
            *next
        };
        {
            let mut map = lock_unpoisoned(&self.active_timer_epochs);
            map.insert(id, Arc::clone(&ep));
        }
        if let Some(cts) = cts_ref {
            self.attach_cts_epoch(cts, Arc::clone(&ep));
        }
        if self.is_shutdown() {
            ep.bump();
        }
        (id, ep)
    }

    pub(crate) fn unregister_timer_epoch(&self, id: u64) {
        let mut map = lock_unpoisoned(&self.active_timer_epochs);
        map.remove(&id);
    }

    pub(crate) fn semaphore_epoch(&self, sem_ref: GcRef) -> Arc<SignalEpoch> {
        let mut map = lock_unpoisoned(&self.semaphore_epochs);
        Arc::clone(
            map.entry(sem_ref)
                .or_insert_with(|| Arc::new(SignalEpoch::new())),
        )
    }

    pub(crate) fn notify_semaphore(&self, sem_ref: GcRef) {
        let ep = {
            let map = lock_unpoisoned(&self.semaphore_epochs);
            map.get(&sem_ref).cloned()
        };
        if let Some(e) = ep {
            e.bump();
        }
    }

    pub(crate) fn sync_epoch(&self, obj_ref: GcRef) -> Arc<SignalEpoch> {
        let mut map = lock_unpoisoned(&self.sync_epochs);
        Arc::clone(
            map.entry(obj_ref)
                .or_insert_with(|| Arc::new(SignalEpoch::new())),
        )
    }

    pub(crate) fn notify_sync_object(&self, obj_ref: GcRef) {
        let ep = {
            let map = lock_unpoisoned(&self.sync_epochs);
            map.get(&obj_ref).cloned()
        };
        if let Some(e) = ep {
            e.bump();
        }
    }

    pub(crate) fn attach_cts_epoch(&self, cts_ref: GcRef, ep: Arc<SignalEpoch>) {
        let mut map = lock_unpoisoned(&self.cts_linked_epochs);
        let list = map.entry(cts_ref).or_default();
        if !list.iter().any(|existing| Arc::ptr_eq(existing, &ep)) {
            list.push(ep);
        }
    }

    pub(crate) fn notify_cts(&self, cts_ref: GcRef) {
        let epochs = {
            let map = lock_unpoisoned(&self.cts_linked_epochs);
            map.get(&cts_ref).cloned().unwrap_or_default()
        };
        for ep in epochs {
            ep.bump();
        }
        let pt_epochs: Vec<Arc<SignalEpoch>> = {
            let map = lock_unpoisoned(&self.periodic_timer_epochs);
            map.values().cloned().collect()
        };
        for ep in pt_epochs {
            ep.bump();
        }
        let bc_epochs: Vec<Arc<SignalEpoch>> = {
            let map = lock_unpoisoned(&self.bc_epochs);
            map.values().cloned().collect()
        };
        for ep in bc_epochs {
            ep.bump();
        }
        let sync_epochs: Vec<Arc<SignalEpoch>> = {
            let map = lock_unpoisoned(&self.sync_epochs);
            map.values().cloned().collect()
        };
        for ep in sync_epochs {
            ep.bump();
        }
        let ws_conns: Vec<Arc<Mutex<WsClientConnection>>> = {
            let mut map = lock_unpoisoned(&self.ws_connections);
            map.drain().map(|(_, c)| c).collect()
        };
        for c in ws_conns {
            lock_unpoisoned(&c).shutdown();
        }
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
        map.entry(task_ref)
            .or_insert_with(|| Arc::new(TaskLatch::new()));
    }

    pub(crate) fn ensure_task_latch(&self, task_ref: GcRef) {
        self.register_task(task_ref);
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

    /// Fails all pending task latches with `host_error` so no waiting thread can hang
    /// if a background continuation encounters a fatal host runtime error.
    pub(crate) fn fail_all_pending_tasks(&self, host_error: &str) {
        let latches: Vec<Arc<TaskLatch>> = {
            let map = lock_unpoisoned(&self.tasks);
            map.values().cloned().collect()
        };
        for l in latches {
            let mut st = lock_unpoisoned(&l.state);
            if !st.completed {
                st.completed = true;
                st.host_error = Some(host_error.to_owned());
                l.cv.notify_all();
            }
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

    pub(crate) fn register_lazy(&self, lazy_ref: GcRef) {
        let mut map = lock_unpoisoned(&self.lazy_latches);
        map.entry(lazy_ref)
            .or_insert_with(|| Arc::new(CctorLatch::new()));
    }

    pub(crate) fn complete_lazy(&self, lazy_ref: GcRef) {
        let latch = {
            let mut map = lock_unpoisoned(&self.lazy_latches);
            map.remove(&lazy_ref)
        };
        if let Some(l) = latch {
            l.mark_initialized();
        }
    }

    /// Blocks until `lazy_ref` finishes initializing on another thread. MUST NOT be called
    /// while holding Level 1 lock.
    pub(crate) fn wait_lazy(&self, lazy_ref: GcRef) {
        let latch = {
            let map = lock_unpoisoned(&self.lazy_latches);
            map.get(&lazy_ref).cloned()
        };
        if let Some(l) = latch {
            l.wait();
        }
    }
}
