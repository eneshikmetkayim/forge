//! Phase 31C multi-threaded, GC-safepoint-safe synchronization primitives:
//! - `System.Threading.Lock` & `System.Threading.Lock+Scope` (C# 13 `lock (myLock)`)
//! - `System.Threading.ReaderWriterLockSlim` (`NoRecursion` / `SupportsRecursion`, concurrent
//!   readers, exclusive writers, upgradeable-read-to-write promotion)
//! - `System.Threading.CountdownEvent` (fan-out/fan-in barrier with `Signal`, `AddCount`,
//!   `TryAddCount`, `Reset`, `Wait`)
//!
//! All blocking waits execute strictly outside Level 1 `SharedRuntimeState` via
//! `ThreadRunner::run_parked` + Level 3 `SignalEpoch` so STW GC safepoints never deadlock.

use std::sync::Arc;
use std::time::{Duration, Instant};

use forge_eh::BuiltInExceptionKind;
use forge_foundation::{ForgeError, Result};
use forge_gc::{GcRef, HeapObject, TypeId};
use forge_metadata::{ElementType, MethodSig};

use super::{
    BlockingAction, CallFrame, RwLockMode, SharedRuntimeState, StepExec, StepOutcome, ThreadRunner,
    current_frame_mut, lock_unpoisoned,
};
use crate::heap::Value;

fn extract_timeout_ms_from_value(
    state: &SharedRuntimeState,
    val: Value,
    context: &str,
) -> Result<i64> {
    match val {
        Value::I32(ms) => Ok(i64::from(ms)),
        Value::ObjectRef(r) => match state.heap.get(r)? {
            HeapObject::TimeSpan { ticks } => Ok(*ticks / 10_000),
            other => Err(ForgeError::runtime(
                506,
                format!(
                    "{context} expected int or TimeSpan, found type {}",
                    other.runtime_type_id()
                ),
            )),
        },
        other => Err(ForgeError::runtime(
            509,
            format!("{context} expected int or TimeSpan, found {other}"),
        )),
    }
}

fn validate_timeout_ms(ms: i64) -> Option<i32> {
    if (-1..=i64::from(i32::MAX)).contains(&ms) {
        i32::try_from(ms).ok()
    } else {
        None
    }
}

fn compute_deadline(timeout_ms: Option<i32>) -> Option<Instant> {
    match timeout_ms {
        None | Some(-1) => None,
        Some(ms) if ms <= 0 => Some(Instant::now()),
        Some(ms) => Some(Instant::now() + Duration::from_millis(u64::try_from(ms).unwrap_or(0))),
    }
}

/// Outcome of a non-blocking attempt to acquire `ReaderWriterLockSlim` in `mode`.
enum RwAcquireAttempt {
    Acquired,
    Contended,
    Disposed,
    RecursionError(&'static str),
}

#[allow(clippy::too_many_lines)]
fn try_acquire_rwlock_locked(
    heap: &mut forge_gc::GcHeap,
    rwl_ref: GcRef,
    tid: u64,
    mode: RwLockMode,
    is_writer_already_counted: bool,
) -> Result<RwAcquireAttempt> {
    let HeapObject::ReaderWriterLockSlim {
        recursion_policy,
        read_holders,
        upgradeable_holder,
        write_holder,
        waiting_write_count,
        disposed,
    } = heap.get_mut(rwl_ref)?
    else {
        return Err(ForgeError::runtime(
            506,
            "expected ReaderWriterLockSlim object",
        ));
    };

    if *disposed {
        return Ok(RwAcquireAttempt::Disposed);
    }

    let supports_rec = *recursion_policy == 1;
    let read_pos = read_holders.iter().position(|&(t, c)| t == tid && c > 0);
    let has_read = read_pos.is_some();
    let has_upg = upgradeable_holder.is_some_and(|(t, c)| t == tid && c > 0);
    let has_write = write_holder.is_some_and(|(t, c)| t == tid && c > 0);

    match mode {
        RwLockMode::Read => {
            if !supports_rec && (has_read || has_upg || has_write) {
                return Ok(RwAcquireAttempt::RecursionError(
                    "Recursive read lock acquisitions not allowed in this mode.",
                ));
            }
            if let Some(pos) = read_pos {
                read_holders[pos].1 = read_holders[pos].1.saturating_add(1);
                return Ok(RwAcquireAttempt::Acquired);
            }
            if has_write || has_upg {
                read_holders.push((tid, 1));
                return Ok(RwAcquireAttempt::Acquired);
            }
            if write_holder.is_none() && *waiting_write_count == 0 {
                read_holders.push((tid, 1));
                Ok(RwAcquireAttempt::Acquired)
            } else {
                Ok(RwAcquireAttempt::Contended)
            }
        }
        RwLockMode::UpgradeableRead => {
            if has_read && !has_upg && !has_write {
                return Ok(RwAcquireAttempt::RecursionError(
                    "Upgradeable lock may not be acquired with read lock held.",
                ));
            }
            if !supports_rec && (has_upg || has_write) {
                return Ok(RwAcquireAttempt::RecursionError(
                    "Recursive upgradeable lock acquisitions not allowed in this mode.",
                ));
            }
            if let Some((_, count)) = upgradeable_holder.as_mut()
                && has_upg
            {
                *count = count.saturating_add(1);
                return Ok(RwAcquireAttempt::Acquired);
            }
            if has_write {
                *upgradeable_holder = Some((tid, 1));
                return Ok(RwAcquireAttempt::Acquired);
            }
            if write_holder.is_none() && upgradeable_holder.is_none() {
                *upgradeable_holder = Some((tid, 1));
                Ok(RwAcquireAttempt::Acquired)
            } else {
                Ok(RwAcquireAttempt::Contended)
            }
        }
        RwLockMode::Write => {
            if has_read && !has_upg && !has_write {
                return Ok(RwAcquireAttempt::RecursionError(
                    "Write lock may not be acquired with read lock held.",
                ));
            }
            if !supports_rec && has_write {
                return Ok(RwAcquireAttempt::RecursionError(
                    "Recursive write lock acquisitions not allowed in this mode.",
                ));
            }
            if let Some((_, count)) = write_holder.as_mut()
                && has_write
            {
                *count = count.saturating_add(1);
                return Ok(RwAcquireAttempt::Acquired);
            }
            if has_upg {
                let no_other_readers = read_holders.iter().all(|&(t, _)| t == tid);
                if write_holder.is_none() && no_other_readers {
                    *write_holder = Some((tid, 1));
                    if is_writer_already_counted {
                        *waiting_write_count = waiting_write_count.saturating_sub(1);
                    }
                    return Ok(RwAcquireAttempt::Acquired);
                }
                return Ok(RwAcquireAttempt::Contended);
            }
            if write_holder.is_none() && upgradeable_holder.is_none() && read_holders.is_empty() {
                *write_holder = Some((tid, 1));
                if is_writer_already_counted {
                    *waiting_write_count = waiting_write_count.saturating_sub(1);
                }
                Ok(RwAcquireAttempt::Acquired)
            } else {
                Ok(RwAcquireAttempt::Contended)
            }
        }
    }
}

impl ThreadRunner<'_, '_, '_> {
    pub(super) fn perform_threading_lock_enter(
        &mut self,
        lock_ref: GcRef,
        timeout_ms: Option<i32>,
        returns_scope: bool,
        returns_bool: bool,
    ) -> Result<()> {
        let deadline = compute_deadline(timeout_ms);
        let epoch = self.threads.sync_epoch(lock_ref);
        let tid = u64::from(self.thread_id.raw());

        loop {
            let observed = epoch.snapshot();
            {
                let mut state = lock_unpoisoned(&self.shared);
                let acquired = match state.heap.get_mut(lock_ref)? {
                    HeapObject::ThreadingLock {
                        owner_thread,
                        recursion_count,
                    } => {
                        if owner_thread.is_none() || *owner_thread == Some(tid) {
                            *owner_thread = Some(tid);
                            *recursion_count = recursion_count.saturating_add(1);
                            true
                        } else {
                            false
                        }
                    }
                    other => {
                        return Err(ForgeError::runtime(
                            506,
                            format!(
                                "expected System.Threading.Lock in blocking enter, found type {}",
                                other.runtime_type_id()
                            ),
                        ));
                    }
                };
                if acquired {
                    if returns_scope {
                        let scope_ref = state.heap.alloc_threading_lock_scope(Some(lock_ref))?;
                        current_frame_mut(&mut self.call_stack)?
                            .push(Value::ObjectRef(scope_ref))?;
                    } else if returns_bool {
                        current_frame_mut(&mut self.call_stack)?.push(Value::I32(1))?;
                    }
                    return Ok(());
                }
                if deadline.is_some_and(|dl| Instant::now() >= dl) {
                    if returns_bool {
                        current_frame_mut(&mut self.call_stack)?.push(Value::I32(0))?;
                    }
                    return Ok(());
                }
            }
            let park_roots = [lock_ref];
            let _ = self.run_parked(&park_roots, || epoch.wait_change(observed, deadline));
        }
    }

    #[allow(clippy::too_many_lines)]
    pub(super) fn perform_rwlock_acquire(
        &mut self,
        rwl_ref: GcRef,
        mode: RwLockMode,
        timeout_ms: Option<i32>,
        returns_bool: bool,
    ) -> Result<()> {
        let deadline = compute_deadline(timeout_ms);
        let epoch = self.threads.sync_epoch(rwl_ref);
        let tid = u64::from(self.thread_id.raw());
        let mut counted_as_waiting_writer = false;

        if mode == RwLockMode::Write {
            let mut state = lock_unpoisoned(&self.shared);
            if let Ok(HeapObject::ReaderWriterLockSlim {
                waiting_write_count,
                disposed,
                ..
            }) = state.heap.get_mut(rwl_ref)
                && !*disposed
            {
                *waiting_write_count = waiting_write_count.saturating_add(1);
                counted_as_waiting_writer = true;
            }
        }

        loop {
            let observed = epoch.snapshot();
            {
                let mut state = lock_unpoisoned(&self.shared);
                match try_acquire_rwlock_locked(
                    &mut state.heap,
                    rwl_ref,
                    tid,
                    mode,
                    counted_as_waiting_writer,
                )? {
                    RwAcquireAttempt::Acquired => {
                        if returns_bool {
                            current_frame_mut(&mut self.call_stack)?.push(Value::I32(1))?;
                        }
                        return Ok(());
                    }
                    RwAcquireAttempt::Disposed => {
                        if counted_as_waiting_writer
                            && let Ok(HeapObject::ReaderWriterLockSlim {
                                waiting_write_count,
                                ..
                            }) = state.heap.get_mut(rwl_ref)
                        {
                            *waiting_write_count = waiting_write_count.saturating_sub(1);
                        }
                        let mut exec = StepExec::new(
                            self.pes,
                            self.metadatas,
                            self.config,
                            &mut state,
                            &self.monitors,
                            &self.thread_ids,
                            &self.threads,
                            self.thread_id,
                            &mut self.unwind_stack,
                            &mut self.pending_constrained,
                            &mut self.unhandled_exception,
                            None,
                        );
                        return exec.throw_builtin(
                            &mut self.call_stack,
                            BuiltInExceptionKind::ObjectDisposedException,
                        );
                    }
                    RwAcquireAttempt::RecursionError(msg) => {
                        if counted_as_waiting_writer
                            && let Ok(HeapObject::ReaderWriterLockSlim {
                                waiting_write_count,
                                ..
                            }) = state.heap.get_mut(rwl_ref)
                        {
                            *waiting_write_count = waiting_write_count.saturating_sub(1);
                        }
                        self.threads.notify_sync_object(rwl_ref);
                        let mut exec = StepExec::new(
                            self.pes,
                            self.metadatas,
                            self.config,
                            &mut state,
                            &self.monitors,
                            &self.thread_ids,
                            &self.threads,
                            self.thread_id,
                            &mut self.unwind_stack,
                            &mut self.pending_constrained,
                            &mut self.unhandled_exception,
                            None,
                        );
                        return exec.throw_builtin_with_message(
                            &mut self.call_stack,
                            BuiltInExceptionKind::LockRecursionException,
                            Some(msg),
                        );
                    }
                    RwAcquireAttempt::Contended => {
                        if deadline.is_some_and(|dl| Instant::now() >= dl) {
                            if counted_as_waiting_writer
                                && let Ok(HeapObject::ReaderWriterLockSlim {
                                    waiting_write_count,
                                    ..
                                }) = state.heap.get_mut(rwl_ref)
                            {
                                *waiting_write_count = waiting_write_count.saturating_sub(1);
                            }
                            self.threads.notify_sync_object(rwl_ref);
                            if returns_bool {
                                current_frame_mut(&mut self.call_stack)?.push(Value::I32(0))?;
                            }
                            return Ok(());
                        }
                    }
                }
            }
            let park_roots = [rwl_ref];
            let _ = self.run_parked(&park_roots, || epoch.wait_change(observed, deadline));
        }
    }

    #[allow(clippy::too_many_lines)]
    pub(super) fn perform_countdown_wait(
        &mut self,
        cd_ref: GcRef,
        timeout_ms: Option<i32>,
        cts_ref: Option<GcRef>,
        returns_bool: bool,
    ) -> Result<()> {
        let deadline = compute_deadline(timeout_ms);
        let epoch = self.threads.sync_epoch(cd_ref);
        if let Some(cts) = cts_ref {
            self.threads.attach_cts_epoch(cts, Arc::clone(&epoch));
        }

        loop {
            let observed = epoch.snapshot();
            {
                let mut state = lock_unpoisoned(&self.shared);
                let is_canceled = cts_ref.is_some_and(|c| {
                    matches!(
                        state.heap.get(c),
                        Ok(HeapObject::CancellationTokenSource { canceled: true, .. })
                    )
                });
                let (disposed, is_set) = match state.heap.get(cd_ref)? {
                    HeapObject::CountdownEvent {
                        current_count,
                        disposed,
                        ..
                    } => (*disposed, *current_count <= 0),
                    other => {
                        return Err(ForgeError::runtime(
                            506,
                            format!(
                                "expected CountdownEvent in blocking wait, found type {}",
                                other.runtime_type_id()
                            ),
                        ));
                    }
                };
                if disposed {
                    let mut exec = StepExec::new(
                        self.pes,
                        self.metadatas,
                        self.config,
                        &mut state,
                        &self.monitors,
                        &self.thread_ids,
                        &self.threads,
                        self.thread_id,
                        &mut self.unwind_stack,
                        &mut self.pending_constrained,
                        &mut self.unhandled_exception,
                        None,
                    );
                    return exec.throw_builtin(
                        &mut self.call_stack,
                        BuiltInExceptionKind::ObjectDisposedException,
                    );
                }
                if is_canceled {
                    let mut exec = StepExec::new(
                        self.pes,
                        self.metadatas,
                        self.config,
                        &mut state,
                        &self.monitors,
                        &self.thread_ids,
                        &self.threads,
                        self.thread_id,
                        &mut self.unwind_stack,
                        &mut self.pending_constrained,
                        &mut self.unhandled_exception,
                        None,
                    );
                    return exec.throw_builtin(
                        &mut self.call_stack,
                        BuiltInExceptionKind::OperationCanceledException,
                    );
                }
                if is_set {
                    if returns_bool {
                        current_frame_mut(&mut self.call_stack)?.push(Value::I32(1))?;
                    }
                    return Ok(());
                }
                if deadline.is_some_and(|dl| Instant::now() >= dl) {
                    if returns_bool {
                        current_frame_mut(&mut self.call_stack)?.push(Value::I32(0))?;
                    }
                    return Ok(());
                }
            }
            let mut park_roots = vec![cd_ref];
            if let Some(cts) = cts_ref {
                park_roots.push(cts);
            }
            let _ = self.run_parked(&park_roots, || epoch.wait_change(observed, deadline));
        }
    }
}

impl StepExec<'_, '_> {
    pub(super) fn try_dispatch_p31c_sync_newobj(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        namespace: &str,
        type_name: &str,
        sig: &MethodSig,
    ) -> Result<bool> {
        if namespace != "System.Threading" {
            return Ok(false);
        }
        match (type_name, sig.params.as_slice()) {
            ("Lock", []) => {
                self.maybe_collect_garbage(call_stack, &[])?;
                let r = self.state.heap.alloc_threading_lock()?;
                current_frame_mut(call_stack)?.push(Value::ObjectRef(r))?;
                Ok(true)
            }
            ("ReaderWriterLockSlim", []) => {
                self.maybe_collect_garbage(call_stack, &[])?;
                let r = self.state.heap.alloc_reader_writer_lock_slim(0)?;
                current_frame_mut(call_stack)?.push(Value::ObjectRef(r))?;
                Ok(true)
            }
            ("ReaderWriterLockSlim", [_]) => {
                let policy = current_frame_mut(call_stack)?
                    .pop()?
                    .expect_i32("ReaderWriterLockSlim..ctor(LockRecursionPolicy)")?;
                if policy != 0 && policy != 1 {
                    self.throw_builtin(
                        call_stack,
                        BuiltInExceptionKind::ArgumentOutOfRangeException,
                    )?;
                    return Ok(true);
                }
                self.maybe_collect_garbage(call_stack, &[])?;
                let r = self.state.heap.alloc_reader_writer_lock_slim(policy)?;
                current_frame_mut(call_stack)?.push(Value::ObjectRef(r))?;
                Ok(true)
            }
            ("CountdownEvent", [ElementType::I4]) => {
                let initial = current_frame_mut(call_stack)?
                    .pop()?
                    .expect_i32("CountdownEvent..ctor(int)")?;
                if initial < 0 {
                    self.throw_builtin(
                        call_stack,
                        BuiltInExceptionKind::ArgumentOutOfRangeException,
                    )?;
                    return Ok(true);
                }
                self.maybe_collect_garbage(call_stack, &[])?;
                let r = self.state.heap.alloc_countdown_event(initial)?;
                current_frame_mut(call_stack)?.push(Value::ObjectRef(r))?;
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    pub(super) fn try_dispatch_p31c_sync_instance(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        namespace: &str,
        type_name: &str,
        method_name: &str,
        sig: &MethodSig,
        offset: usize,
    ) -> Result<bool> {
        if namespace != "System.Threading" {
            return Ok(false);
        }
        match type_name {
            "Lock" => self.dispatch_threading_lock_instance(call_stack, method_name, sig),
            "Lock+Scope" => {
                self.dispatch_threading_lock_scope_instance(call_stack, method_name, sig, offset)
            }
            "ReaderWriterLockSlim" => self.dispatch_rwlock_instance(call_stack, method_name, sig),
            "CountdownEvent" => {
                self.dispatch_countdown_event_instance(call_stack, method_name, sig, offset)
            }
            _ => Ok(false),
        }
    }

    fn exit_threading_lock_locked(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        lock_ref: GcRef,
    ) -> Result<()> {
        let tid = u64::from(self.thread_id.raw());
        let (ok, released_completely) = match self.state.heap.get_mut(lock_ref)? {
            HeapObject::ThreadingLock {
                owner_thread,
                recursion_count,
            } => {
                if *owner_thread == Some(tid) && *recursion_count > 0 {
                    *recursion_count -= 1;
                    if *recursion_count == 0 {
                        *owner_thread = None;
                        (true, true)
                    } else {
                        (true, false)
                    }
                } else {
                    (false, false)
                }
            }
            other => {
                return Err(ForgeError::runtime(
                    506,
                    format!(
                        "expected System.Threading.Lock, found type {}",
                        other.runtime_type_id()
                    ),
                ));
            }
        };
        if !ok {
            self.throw_builtin_with_message(
                call_stack,
                BuiltInExceptionKind::SynchronizationLockException,
                Some("The current thread does not hold the lock."),
            )?;
            return Ok(());
        }
        if released_completely {
            self.threads.notify_sync_object(lock_ref);
        }
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    fn dispatch_threading_lock_instance(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        method_name: &str,
        sig: &MethodSig,
    ) -> Result<bool> {
        let (receiver, mut raw_args) = {
            let frame = current_frame_mut(call_stack)?;
            let mut args = Vec::with_capacity(sig.params.len());
            for _ in 0..sig.params.len() {
                args.push(frame.pop()?);
            }
            let recv = frame.pop()?;
            (recv, args)
        };
        raw_args.reverse();

        let Some(lock_ref) =
            self.expect_non_null_or_throw(call_stack, receiver, "System.Threading.Lock")?
        else {
            return Ok(true);
        };

        let tid = u64::from(self.thread_id.raw());
        match (method_name, raw_args.as_slice()) {
            ("get_IsHeldByCurrentThread", []) => {
                let held = match self.state.heap.get(lock_ref)? {
                    HeapObject::ThreadingLock {
                        owner_thread,
                        recursion_count,
                    } => *owner_thread == Some(tid) && *recursion_count > 0,
                    other => {
                        return Err(ForgeError::runtime(
                            506,
                            format!(
                                "expected System.Threading.Lock, found type {}",
                                other.runtime_type_id()
                            ),
                        ));
                    }
                };
                current_frame_mut(call_stack)?.push(Value::I32(i32::from(held)))?;
                Ok(true)
            }
            ("Enter" | "EnterScope", []) => {
                let returns_scope = method_name == "EnterScope";
                let acquired = match self.state.heap.get_mut(lock_ref)? {
                    HeapObject::ThreadingLock {
                        owner_thread,
                        recursion_count,
                    } => {
                        if owner_thread.is_none() || *owner_thread == Some(tid) {
                            *owner_thread = Some(tid);
                            *recursion_count = recursion_count.saturating_add(1);
                            true
                        } else {
                            false
                        }
                    }
                    other => {
                        return Err(ForgeError::runtime(
                            506,
                            format!(
                                "expected System.Threading.Lock, found type {}",
                                other.runtime_type_id()
                            ),
                        ));
                    }
                };
                if acquired {
                    if returns_scope {
                        self.maybe_collect_garbage(call_stack, &[lock_ref])?;
                        let scope_ref =
                            self.state.heap.alloc_threading_lock_scope(Some(lock_ref))?;
                        current_frame_mut(call_stack)?.push(Value::ObjectRef(scope_ref))?;
                    }
                    return Ok(true);
                }
                self.pending_step_override =
                    Some(StepOutcome::Block(BlockingAction::ThreadingLockEnter {
                        lock_ref,
                        timeout_ms: None,
                        returns_scope,
                        returns_bool: false,
                    }));
                Ok(true)
            }
            ("TryEnter", []) => {
                let acquired = match self.state.heap.get_mut(lock_ref)? {
                    HeapObject::ThreadingLock {
                        owner_thread,
                        recursion_count,
                    } => {
                        if owner_thread.is_none() || *owner_thread == Some(tid) {
                            *owner_thread = Some(tid);
                            *recursion_count = recursion_count.saturating_add(1);
                            true
                        } else {
                            false
                        }
                    }
                    other => {
                        return Err(ForgeError::runtime(
                            506,
                            format!(
                                "expected System.Threading.Lock, found type {}",
                                other.runtime_type_id()
                            ),
                        ));
                    }
                };
                current_frame_mut(call_stack)?.push(Value::I32(i32::from(acquired)))?;
                Ok(true)
            }
            ("TryEnter", [arg]) => {
                let ms_i64 = extract_timeout_ms_from_value(
                    self.state,
                    *arg,
                    "System.Threading.Lock.TryEnter",
                )?;
                let Some(ms) = validate_timeout_ms(ms_i64) else {
                    self.throw_builtin(
                        call_stack,
                        BuiltInExceptionKind::ArgumentOutOfRangeException,
                    )?;
                    return Ok(true);
                };
                let acquired = match self.state.heap.get_mut(lock_ref)? {
                    HeapObject::ThreadingLock {
                        owner_thread,
                        recursion_count,
                    } => {
                        if owner_thread.is_none() || *owner_thread == Some(tid) {
                            *owner_thread = Some(tid);
                            *recursion_count = recursion_count.saturating_add(1);
                            true
                        } else {
                            false
                        }
                    }
                    other => {
                        return Err(ForgeError::runtime(
                            506,
                            format!(
                                "expected System.Threading.Lock, found type {}",
                                other.runtime_type_id()
                            ),
                        ));
                    }
                };
                if acquired {
                    current_frame_mut(call_stack)?.push(Value::I32(1))?;
                    return Ok(true);
                }
                if ms == 0 {
                    current_frame_mut(call_stack)?.push(Value::I32(0))?;
                    return Ok(true);
                }
                self.pending_step_override =
                    Some(StepOutcome::Block(BlockingAction::ThreadingLockEnter {
                        lock_ref,
                        timeout_ms: Some(ms),
                        returns_scope: false,
                        returns_bool: true,
                    }));
                Ok(true)
            }
            ("Exit", []) => {
                self.exit_threading_lock_locked(call_stack, lock_ref)?;
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    fn dispatch_threading_lock_scope_instance(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        method_name: &str,
        sig: &MethodSig,
        offset: usize,
    ) -> Result<bool> {
        if method_name != "Dispose" || !sig.params.is_empty() {
            return Ok(false);
        }
        let receiver = current_frame_mut(call_stack)?.pop()?;
        let scope_val = match receiver {
            Value::Null => return Ok(true),
            Value::ObjectRef(r) => Value::ObjectRef(r),
            addr @ (Value::LocalRef(_)
            | Value::ArgRef(_)
            | Value::FrameLocalRef(_, _)
            | Value::FrameArgRef(_, _)
            | Value::FieldRef(_, _)
            | Value::ArrayElemRef(_, _)
            | Value::StaticFieldRef(_, _)) => {
                self.read_managed_address(call_stack, addr, offset)?
            }
            other => {
                return Err(ForgeError::runtime(
                    509,
                    format!("Lock.Scope.Dispose expected Scope receiver, found {other}"),
                ));
            }
        };
        let Value::ObjectRef(scope_ref) = scope_val else {
            // Uninitialized default(Lock.Scope) -> no-op Dispose!
            return Ok(true);
        };
        let target_lock = match self.state.heap.get_mut(scope_ref)? {
            HeapObject::ThreadingLockScope { lock_ref } => lock_ref.take(),
            other => {
                return Err(ForgeError::runtime(
                    506,
                    format!(
                        "expected Lock+Scope, found type {}",
                        other.runtime_type_id()
                    ),
                ));
            }
        };
        if let Some(lock_ref) = target_lock {
            self.exit_threading_lock_locked(call_stack, lock_ref)?;
        }
        Ok(true)
    }

    #[allow(clippy::too_many_lines)]
    fn dispatch_rwlock_instance(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        method_name: &str,
        sig: &MethodSig,
    ) -> Result<bool> {
        let (receiver, mut raw_args) = {
            let frame = current_frame_mut(call_stack)?;
            let mut args = Vec::with_capacity(sig.params.len());
            for _ in 0..sig.params.len() {
                args.push(frame.pop()?);
            }
            let recv = frame.pop()?;
            (recv, args)
        };
        raw_args.reverse();

        let Some(rwl_ref) =
            self.expect_non_null_or_throw(call_stack, receiver, "ReaderWriterLockSlim")?
        else {
            return Ok(true);
        };

        let tid = u64::from(self.thread_id.raw());
        match (method_name, raw_args.as_slice()) {
            ("get_IsReadLockHeld", []) => {
                let held = match self.state.heap.get(rwl_ref)? {
                    HeapObject::ReaderWriterLockSlim { read_holders, .. } => {
                        read_holders.iter().any(|&(t, c)| t == tid && c > 0)
                    }
                    other => {
                        return Err(ForgeError::runtime(
                            506,
                            format!(
                                "expected ReaderWriterLockSlim, found type {}",
                                other.runtime_type_id()
                            ),
                        ));
                    }
                };
                current_frame_mut(call_stack)?.push(Value::I32(i32::from(held)))?;
                Ok(true)
            }
            ("get_IsWriteLockHeld", []) => {
                let held = match self.state.heap.get(rwl_ref)? {
                    HeapObject::ReaderWriterLockSlim { write_holder, .. } => {
                        write_holder.is_some_and(|(t, c)| t == tid && c > 0)
                    }
                    other => {
                        return Err(ForgeError::runtime(
                            506,
                            format!(
                                "expected ReaderWriterLockSlim, found type {}",
                                other.runtime_type_id()
                            ),
                        ));
                    }
                };
                current_frame_mut(call_stack)?.push(Value::I32(i32::from(held)))?;
                Ok(true)
            }
            ("get_IsUpgradeableReadLockHeld", []) => {
                let held = match self.state.heap.get(rwl_ref)? {
                    HeapObject::ReaderWriterLockSlim {
                        upgradeable_holder, ..
                    } => upgradeable_holder.is_some_and(|(t, c)| t == tid && c > 0),
                    other => {
                        return Err(ForgeError::runtime(
                            506,
                            format!(
                                "expected ReaderWriterLockSlim, found type {}",
                                other.runtime_type_id()
                            ),
                        ));
                    }
                };
                current_frame_mut(call_stack)?.push(Value::I32(i32::from(held)))?;
                Ok(true)
            }
            ("get_CurrentReadCount", []) => {
                let cnt = match self.state.heap.get(rwl_ref)? {
                    HeapObject::ReaderWriterLockSlim { read_holders, .. } => {
                        i32::try_from(read_holders.len()).unwrap_or(i32::MAX)
                    }
                    other => {
                        return Err(ForgeError::runtime(
                            506,
                            format!(
                                "expected ReaderWriterLockSlim, found type {}",
                                other.runtime_type_id()
                            ),
                        ));
                    }
                };
                current_frame_mut(call_stack)?.push(Value::I32(cnt))?;
                Ok(true)
            }
            ("get_RecursiveReadCount", []) => {
                let cnt = match self.state.heap.get(rwl_ref)? {
                    HeapObject::ReaderWriterLockSlim { read_holders, .. } => read_holders
                        .iter()
                        .find(|&&(t, _)| t == tid)
                        .map_or(0, |&(_, c)| i32::try_from(c).unwrap_or(i32::MAX)),
                    other => {
                        return Err(ForgeError::runtime(
                            506,
                            format!(
                                "expected ReaderWriterLockSlim, found type {}",
                                other.runtime_type_id()
                            ),
                        ));
                    }
                };
                current_frame_mut(call_stack)?.push(Value::I32(cnt))?;
                Ok(true)
            }
            ("get_RecursiveWriteCount", []) => {
                let cnt = match self.state.heap.get(rwl_ref)? {
                    HeapObject::ReaderWriterLockSlim { write_holder, .. } => write_holder
                        .filter(|&(t, _)| t == tid)
                        .map_or(0, |(_, c)| i32::try_from(c).unwrap_or(i32::MAX)),
                    other => {
                        return Err(ForgeError::runtime(
                            506,
                            format!(
                                "expected ReaderWriterLockSlim, found type {}",
                                other.runtime_type_id()
                            ),
                        ));
                    }
                };
                current_frame_mut(call_stack)?.push(Value::I32(cnt))?;
                Ok(true)
            }
            ("get_RecursiveUpgradeCount", []) => {
                let cnt = match self.state.heap.get(rwl_ref)? {
                    HeapObject::ReaderWriterLockSlim {
                        upgradeable_holder, ..
                    } => upgradeable_holder
                        .filter(|&(t, _)| t == tid)
                        .map_or(0, |(_, c)| i32::try_from(c).unwrap_or(i32::MAX)),
                    other => {
                        return Err(ForgeError::runtime(
                            506,
                            format!(
                                "expected ReaderWriterLockSlim, found type {}",
                                other.runtime_type_id()
                            ),
                        ));
                    }
                };
                current_frame_mut(call_stack)?.push(Value::I32(cnt))?;
                Ok(true)
            }
            ("get_RecursionPolicy", []) => {
                let policy = match self.state.heap.get(rwl_ref)? {
                    HeapObject::ReaderWriterLockSlim {
                        recursion_policy, ..
                    } => *recursion_policy,
                    other => {
                        return Err(ForgeError::runtime(
                            506,
                            format!(
                                "expected ReaderWriterLockSlim, found type {}",
                                other.runtime_type_id()
                            ),
                        ));
                    }
                };
                current_frame_mut(call_stack)?.push(Value::I32(policy))?;
                Ok(true)
            }
            ("get_WaitingWriteCount", []) => {
                let cnt = match self.state.heap.get(rwl_ref)? {
                    HeapObject::ReaderWriterLockSlim {
                        waiting_write_count,
                        ..
                    } => i32::try_from(*waiting_write_count).unwrap_or(i32::MAX),
                    other => {
                        return Err(ForgeError::runtime(
                            506,
                            format!(
                                "expected ReaderWriterLockSlim, found type {}",
                                other.runtime_type_id()
                            ),
                        ));
                    }
                };
                current_frame_mut(call_stack)?.push(Value::I32(cnt))?;
                Ok(true)
            }
            ("EnterReadLock" | "EnterUpgradeableReadLock" | "EnterWriteLock", []) => {
                let mode = match method_name {
                    "EnterReadLock" => RwLockMode::Read,
                    "EnterUpgradeableReadLock" => RwLockMode::UpgradeableRead,
                    _ => RwLockMode::Write,
                };
                match try_acquire_rwlock_locked(&mut self.state.heap, rwl_ref, tid, mode, false)? {
                    RwAcquireAttempt::Acquired => Ok(true),
                    RwAcquireAttempt::Disposed => {
                        self.throw_builtin(
                            call_stack,
                            BuiltInExceptionKind::ObjectDisposedException,
                        )?;
                        Ok(true)
                    }
                    RwAcquireAttempt::RecursionError(msg) => {
                        self.throw_builtin_with_message(
                            call_stack,
                            BuiltInExceptionKind::LockRecursionException,
                            Some(msg),
                        )?;
                        Ok(true)
                    }
                    RwAcquireAttempt::Contended => {
                        self.pending_step_override =
                            Some(StepOutcome::Block(BlockingAction::RwLockAcquire {
                                rwl_ref,
                                mode,
                                timeout_ms: None,
                                returns_bool: false,
                            }));
                        Ok(true)
                    }
                }
            }
            ("TryEnterReadLock" | "TryEnterUpgradeableReadLock" | "TryEnterWriteLock", [arg]) => {
                let mode = match method_name {
                    "TryEnterReadLock" => RwLockMode::Read,
                    "TryEnterUpgradeableReadLock" => RwLockMode::UpgradeableRead,
                    _ => RwLockMode::Write,
                };
                let ms_i64 = extract_timeout_ms_from_value(
                    self.state,
                    *arg,
                    "ReaderWriterLockSlim.TryEnter",
                )?;
                let Some(ms) = validate_timeout_ms(ms_i64) else {
                    self.throw_builtin(
                        call_stack,
                        BuiltInExceptionKind::ArgumentOutOfRangeException,
                    )?;
                    return Ok(true);
                };
                match try_acquire_rwlock_locked(&mut self.state.heap, rwl_ref, tid, mode, false)? {
                    RwAcquireAttempt::Acquired => {
                        current_frame_mut(call_stack)?.push(Value::I32(1))?;
                        Ok(true)
                    }
                    RwAcquireAttempt::Disposed => {
                        self.throw_builtin(
                            call_stack,
                            BuiltInExceptionKind::ObjectDisposedException,
                        )?;
                        Ok(true)
                    }
                    RwAcquireAttempt::RecursionError(msg) => {
                        self.throw_builtin_with_message(
                            call_stack,
                            BuiltInExceptionKind::LockRecursionException,
                            Some(msg),
                        )?;
                        Ok(true)
                    }
                    RwAcquireAttempt::Contended => {
                        if ms == 0 {
                            current_frame_mut(call_stack)?.push(Value::I32(0))?;
                            return Ok(true);
                        }
                        self.pending_step_override =
                            Some(StepOutcome::Block(BlockingAction::RwLockAcquire {
                                rwl_ref,
                                mode,
                                timeout_ms: Some(ms),
                                returns_bool: true,
                            }));
                        Ok(true)
                    }
                }
            }
            ("ExitReadLock", []) => {
                let (disposed, exited, notify) = match self.state.heap.get_mut(rwl_ref)? {
                    HeapObject::ReaderWriterLockSlim {
                        read_holders,
                        disposed,
                        ..
                    } => {
                        if *disposed {
                            (true, false, false)
                        } else if let Some(pos) = read_holders.iter().position(|&(t, _)| t == tid) {
                            read_holders[pos].1 -= 1;
                            if read_holders[pos].1 == 0 {
                                read_holders.swap_remove(pos);
                                (false, true, true)
                            } else {
                                (false, true, false)
                            }
                        } else {
                            (false, false, false)
                        }
                    }
                    other => {
                        return Err(ForgeError::runtime(
                            506,
                            format!(
                                "expected ReaderWriterLockSlim, found type {}",
                                other.runtime_type_id()
                            ),
                        ));
                    }
                };
                if disposed {
                    self.throw_builtin(call_stack, BuiltInExceptionKind::ObjectDisposedException)?;
                } else if !exited {
                    self.throw_builtin_with_message(
                        call_stack,
                        BuiltInExceptionKind::SynchronizationLockException,
                        Some("The read lock is being released without being held."),
                    )?;
                } else if notify {
                    self.threads.notify_sync_object(rwl_ref);
                }
                Ok(true)
            }
            ("ExitUpgradeableReadLock", []) => {
                let (disposed, exited, notify) = match self.state.heap.get_mut(rwl_ref)? {
                    HeapObject::ReaderWriterLockSlim {
                        upgradeable_holder,
                        disposed,
                        ..
                    } => {
                        if *disposed {
                            (true, false, false)
                        } else if let Some((t, count)) = upgradeable_holder.as_mut()
                            && *t == tid
                            && *count > 0
                        {
                            *count -= 1;
                            if *count == 0 {
                                *upgradeable_holder = None;
                                (false, true, true)
                            } else {
                                (false, true, false)
                            }
                        } else {
                            (false, false, false)
                        }
                    }
                    other => {
                        return Err(ForgeError::runtime(
                            506,
                            format!(
                                "expected ReaderWriterLockSlim, found type {}",
                                other.runtime_type_id()
                            ),
                        ));
                    }
                };
                if disposed {
                    self.throw_builtin(call_stack, BuiltInExceptionKind::ObjectDisposedException)?;
                } else if !exited {
                    self.throw_builtin_with_message(
                        call_stack,
                        BuiltInExceptionKind::SynchronizationLockException,
                        Some("The upgradeable lock is being released without being held."),
                    )?;
                } else if notify {
                    self.threads.notify_sync_object(rwl_ref);
                }
                Ok(true)
            }
            ("ExitWriteLock", []) => {
                let (disposed, exited, notify) = match self.state.heap.get_mut(rwl_ref)? {
                    HeapObject::ReaderWriterLockSlim {
                        write_holder,
                        disposed,
                        ..
                    } => {
                        if *disposed {
                            (true, false, false)
                        } else if let Some((t, count)) = write_holder.as_mut()
                            && *t == tid
                            && *count > 0
                        {
                            *count -= 1;
                            if *count == 0 {
                                *write_holder = None;
                                (false, true, true)
                            } else {
                                (false, true, false)
                            }
                        } else {
                            (false, false, false)
                        }
                    }
                    other => {
                        return Err(ForgeError::runtime(
                            506,
                            format!(
                                "expected ReaderWriterLockSlim, found type {}",
                                other.runtime_type_id()
                            ),
                        ));
                    }
                };
                if disposed {
                    self.throw_builtin(call_stack, BuiltInExceptionKind::ObjectDisposedException)?;
                } else if !exited {
                    self.throw_builtin_with_message(
                        call_stack,
                        BuiltInExceptionKind::SynchronizationLockException,
                        Some("The write lock is being released without being held."),
                    )?;
                } else if notify {
                    self.threads.notify_sync_object(rwl_ref);
                }
                Ok(true)
            }
            ("Dispose", []) => {
                self.dispose_rwlock_locked(call_stack, rwl_ref)?;
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    pub(super) fn dispose_rwlock_locked(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        rwl_ref: GcRef,
    ) -> Result<()> {
        let held = match self.state.heap.get_mut(rwl_ref)? {
            HeapObject::ReaderWriterLockSlim {
                read_holders,
                upgradeable_holder,
                write_holder,
                disposed,
                ..
            } => {
                if *disposed {
                    return Ok(());
                }
                if !read_holders.is_empty()
                    || upgradeable_holder.is_some()
                    || write_holder.is_some()
                {
                    true
                } else {
                    *disposed = true;
                    false
                }
            }
            other => {
                return Err(ForgeError::runtime(
                    506,
                    format!(
                        "expected ReaderWriterLockSlim, found type {}",
                        other.runtime_type_id()
                    ),
                ));
            }
        };
        if held {
            self.throw_builtin_with_message(
                call_stack,
                BuiltInExceptionKind::SynchronizationLockException,
                Some("The write lock is being released without being held."),
            )?;
            return Ok(());
        }
        self.threads.notify_sync_object(rwl_ref);
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    fn dispatch_countdown_event_instance(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        method_name: &str,
        sig: &MethodSig,
        offset: usize,
    ) -> Result<bool> {
        let (receiver, mut raw_args) = {
            let frame = current_frame_mut(call_stack)?;
            let mut args = Vec::with_capacity(sig.params.len());
            for _ in 0..sig.params.len() {
                args.push(frame.pop()?);
            }
            let recv = frame.pop()?;
            (recv, args)
        };
        raw_args.reverse();

        let Some(cd_ref) = self.expect_non_null_or_throw(call_stack, receiver, "CountdownEvent")?
        else {
            return Ok(true);
        };

        let (initial_count, current_count, disposed) = match self.state.heap.get(cd_ref)? {
            HeapObject::CountdownEvent {
                initial_count,
                current_count,
                disposed,
            } => (*initial_count, *current_count, *disposed),
            other => {
                return Err(ForgeError::runtime(
                    506,
                    format!(
                        "expected CountdownEvent, found type {}",
                        other.runtime_type_id()
                    ),
                ));
            }
        };

        match (method_name, raw_args.as_slice()) {
            ("get_CurrentCount", []) => {
                current_frame_mut(call_stack)?.push(Value::I32(current_count))?;
                Ok(true)
            }
            ("get_InitialCount", []) => {
                current_frame_mut(call_stack)?.push(Value::I32(initial_count))?;
                Ok(true)
            }
            ("get_IsSet", []) => {
                current_frame_mut(call_stack)?.push(Value::I32(i32::from(current_count <= 0)))?;
                Ok(true)
            }
            ("Dispose", []) => {
                if let HeapObject::CountdownEvent { disposed, .. } =
                    self.state.heap.get_mut(cd_ref)?
                {
                    *disposed = true;
                }
                self.threads.notify_sync_object(cd_ref);
                Ok(true)
            }
            ("Signal", [] | [_]) => {
                if disposed {
                    self.throw_builtin(call_stack, BuiltInExceptionKind::ObjectDisposedException)?;
                    return Ok(true);
                }
                let signal_count = if let Some(arg) = raw_args.first() {
                    arg.expect_i32("CountdownEvent.Signal(int)")?
                } else {
                    1
                };
                if signal_count <= 0 {
                    self.throw_builtin(
                        call_stack,
                        BuiltInExceptionKind::ArgumentOutOfRangeException,
                    )?;
                    return Ok(true);
                }
                if current_count < signal_count {
                    self.throw_builtin_with_message(
                        call_stack,
                        BuiltInExceptionKind::InvalidOperationException,
                        Some("Invalid attempt made to decrement the event's count below zero."),
                    )?;
                    return Ok(true);
                }
                let new_count = current_count - signal_count;
                if let HeapObject::CountdownEvent { current_count, .. } =
                    self.state.heap.get_mut(cd_ref)?
                {
                    *current_count = new_count;
                }
                let became_zero = new_count == 0;
                if became_zero {
                    self.threads.notify_sync_object(cd_ref);
                }
                current_frame_mut(call_stack)?.push(Value::I32(i32::from(became_zero)))?;
                Ok(true)
            }
            ("AddCount" | "TryAddCount", [] | [_]) => {
                if disposed {
                    self.throw_builtin(call_stack, BuiltInExceptionKind::ObjectDisposedException)?;
                    return Ok(true);
                }
                let is_try = method_name == "TryAddCount";
                let signal_count = if let Some(arg) = raw_args.first() {
                    arg.expect_i32("CountdownEvent.AddCount(int)")?
                } else {
                    1
                };
                if signal_count <= 0 {
                    self.throw_builtin(
                        call_stack,
                        BuiltInExceptionKind::ArgumentOutOfRangeException,
                    )?;
                    return Ok(true);
                }
                if current_count <= 0 {
                    if is_try {
                        current_frame_mut(call_stack)?.push(Value::I32(0))?;
                    } else {
                        self.throw_builtin_with_message(
                            call_stack,
                            BuiltInExceptionKind::InvalidOperationException,
                            Some(
                                "The event is already signaled and the count cannot be incremented.",
                            ),
                        )?;
                    }
                    return Ok(true);
                }
                let Some(new_count) = current_count.checked_add(signal_count) else {
                    self.throw_builtin_with_message(
                        call_stack,
                        BuiltInExceptionKind::InvalidOperationException,
                        Some("The increment operation would cause the CurrentCount to overflow."),
                    )?;
                    return Ok(true);
                };
                if let HeapObject::CountdownEvent { current_count, .. } =
                    self.state.heap.get_mut(cd_ref)?
                {
                    *current_count = new_count;
                }
                if is_try {
                    current_frame_mut(call_stack)?.push(Value::I32(1))?;
                }
                Ok(true)
            }
            ("Reset", [] | [_]) => {
                if disposed {
                    self.throw_builtin(call_stack, BuiltInExceptionKind::ObjectDisposedException)?;
                    return Ok(true);
                }
                let new_count = if let Some(arg) = raw_args.first() {
                    let c = arg.expect_i32("CountdownEvent.Reset(int)")?;
                    if c < 0 {
                        self.throw_builtin(
                            call_stack,
                            BuiltInExceptionKind::ArgumentOutOfRangeException,
                        )?;
                        return Ok(true);
                    }
                    c
                } else {
                    initial_count
                };
                if let HeapObject::CountdownEvent {
                    initial_count: ic,
                    current_count: cc,
                    ..
                } = self.state.heap.get_mut(cd_ref)?
                {
                    if !raw_args.is_empty() {
                        *ic = new_count;
                    }
                    *cc = new_count;
                }
                if new_count == 0 {
                    self.threads.notify_sync_object(cd_ref);
                }
                Ok(true)
            }
            ("Wait", _) => {
                if disposed {
                    self.throw_builtin(call_stack, BuiltInExceptionKind::ObjectDisposedException)?;
                    return Ok(true);
                }
                let (timeout_ms, ct_arg, returns_bool) =
                    match (raw_args.as_slice(), sig.params.as_slice()) {
                        ([], []) => (None, None, false),
                        ([arg], [ElementType::I4]) => {
                            let ms = arg.expect_i32("CountdownEvent.Wait(int)")?;
                            if ms < -1 {
                                self.throw_builtin(
                                    call_stack,
                                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                                )?;
                                return Ok(true);
                            }
                            (Some(ms), None, true)
                        }
                        ([arg], [ElementType::ValueType(tok)]) => {
                            let asm_idx = self.current_asm_idx(call_stack);
                            let ty = self
                                .state
                                .types
                                .resolve_type_token_in_assemblies(asm_idx, *tok, self.metadatas)
                                .ok();
                            if ty == Some(TypeId::TIME_SPAN) {
                                let ms_i64 = extract_timeout_ms_from_value(
                                    self.state,
                                    *arg,
                                    "CountdownEvent.Wait",
                                )?;
                                let Some(ms) = validate_timeout_ms(ms_i64) else {
                                    self.throw_builtin(
                                        call_stack,
                                        BuiltInExceptionKind::ArgumentOutOfRangeException,
                                    )?;
                                    return Ok(true);
                                };
                                (Some(ms), None, true)
                            } else {
                                (None, Some(*arg), false)
                            }
                        }
                        ([t_arg, c_arg], [_, _]) => {
                            let ms_i64 = extract_timeout_ms_from_value(
                                self.state,
                                *t_arg,
                                "CountdownEvent.Wait",
                            )?;
                            let Some(ms) = validate_timeout_ms(ms_i64) else {
                                self.throw_builtin(
                                    call_stack,
                                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                                )?;
                                return Ok(true);
                            };
                            (Some(ms), Some(*c_arg), true)
                        }
                        _ => return Ok(false),
                    };

                let (cts_ref, is_canceled) = if let Some(ct_val) = ct_arg {
                    let (src, canc, _) = self.resolve_ct_arg(call_stack, ct_val, offset)?;
                    (src, canc)
                } else {
                    (None, false)
                };

                if is_canceled {
                    self.throw_builtin(
                        call_stack,
                        BuiltInExceptionKind::OperationCanceledException,
                    )?;
                    return Ok(true);
                }

                if current_count <= 0 {
                    if returns_bool {
                        current_frame_mut(call_stack)?.push(Value::I32(1))?;
                    }
                    return Ok(true);
                }

                if timeout_ms == Some(0) {
                    if returns_bool {
                        current_frame_mut(call_stack)?.push(Value::I32(0))?;
                    }
                    return Ok(true);
                }

                self.pending_step_override =
                    Some(StepOutcome::Block(BlockingAction::CountdownWait {
                        cd_ref,
                        timeout_ms,
                        cts_ref,
                        returns_bool,
                    }));
                Ok(true)
            }
            _ => Ok(false),
        }
    }
}
