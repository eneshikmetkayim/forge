//! Phase 27C runtime execution primitives for `forge-interpreter`:
//!
//! 1. `System.Threading.PeriodicTimer` (GC-traced monotonic async periodic timer with
//!    `SignalEpoch` wait, `Period` get/set, `Dispose()` wakeup with `false`, and
//!    `CancellationToken` cancellation).
//! 2. W3C Trace Context distributed tracing (`System.Diagnostics.ActivitySource`,
//!    `Activity`, `ActivityListener`, `Activity.Current` per-thread stack, and synchronous
//!    listener delegate dispatch via `FrameCompletion::ActivityDispatch`).
//! 3. Pure-safe loopback RFC 6455 `System.Net.WebSockets.ClientWebSocket` async I/O
//!    (`ConnectAsync`, `SendAsync`, `ReceiveAsync`, `CloseAsync`, `CloseOutputAsync`,
//!    `Dispose`) executed strictly outside the Level 1 `SharedRuntimeState` lock.
//! 4. Multi-threaded `System.Collections.Concurrent.BlockingCollection<T>` blocking
//!    `Add`/`TryAdd`/`Take`/`TryTake`/`CompleteAdding`/`GetConsumingEnumerable` backed by
//!    Level 3 `SignalEpoch` condvars with zero busy-wait and `CancellationToken` support.

use std::sync::Arc;
use std::time::{Duration, Instant};

use forge_corelib::{
    ByRefTarget, CoreValue, WS_MSG_CLOSE, WS_STATE_ABORTED, WS_STATE_CLOSE_RECEIVED,
    WS_STATE_CLOSE_SENT, WS_STATE_CLOSED, WS_STATE_CONNECTING, WS_STATE_NONE, WS_STATE_OPEN,
    WsClientConnection, ZERO_SPAN_ID, ZERO_TRACE_ID, current_utc_ticks,
    dispatch_blocking_collection_sync_method, generate_span_id_hex, generate_trace_id_hex,
    inspect_cancellation_token,
};
use forge_cts::default_value_for_element_type;
use forge_eh::{BuiltInExceptionKind, allocate_exception};
use forge_foundation::{ForgeError, Result};
use forge_gc::{
    ArrayElementKind, EnumeratorKind, GcRef, HeapObject, ManagedValue, SpanBacking, TaskState,
    TypeId,
};
use forge_metadata::{ElementType, MethodSig};
use forge_threading::ManagedThreadId;

use super::{
    BlockingAction, CallFrame, SharedRuntimeState, StepExec, StepOutcome, ThreadRunner, WsAsyncOp,
    current_frame_mut, lock_unpoisoned, pop_core_receiver_and_args,
};
use crate::frame::{ActivityDispatchPhase, ActivityDispatchTask, FrameCompletion};
use crate::heap::Value;

/// Maximum valid `PeriodicTimer` interval in `.NET` 100-nanosecond ticks (`uint.MaxValue - 1` ms).
const MAX_PERIODIC_TIMER_TICKS: i64 = 42_949_672_940_000;

fn ticks_to_duration(ticks: i64) -> Duration {
    let clamped = u64::try_from(ticks.max(1)).unwrap_or(1);
    Duration::from_nanos(clamped.saturating_mul(100))
}

fn extract_timespan_ticks(state: &SharedRuntimeState, val: Value, ctx: &str) -> Result<i64> {
    match val {
        Value::Null => Ok(0),
        Value::ObjectRef(r) => match state.heap.get(r)? {
            HeapObject::TimeSpan { ticks } => Ok(*ticks),
            other => Err(ForgeError::runtime(
                509,
                format!(
                    "{ctx} expected System.TimeSpan, found type {}",
                    other.runtime_type_id()
                ),
            )),
        },
        other => Err(ForgeError::runtime(
            509,
            format!("{ctx} expected System.TimeSpan, found {other}"),
        )),
    }
}

fn extract_nullable_timeout_ms(
    state: &SharedRuntimeState,
    val: Value,
    ctx: &str,
) -> Result<Option<i32>> {
    match val {
        Value::I32(ms) => Ok(if ms < 0 { None } else { Some(ms) }),
        Value::ObjectRef(r) => match state.heap.get(r)? {
            HeapObject::TimeSpan { ticks } => {
                let ms = *ticks / 10_000;
                if ms == -1 {
                    Ok(None)
                } else if ms < 0 || ms > i64::from(i32::MAX) {
                    Err(ForgeError::runtime(
                        509,
                        format!("{ctx} timeout out of range"),
                    ))
                } else {
                    Ok(Some(i32::try_from(ms).unwrap_or(i32::MAX)))
                }
            }
            other => Err(ForgeError::runtime(
                509,
                format!(
                    "{ctx} expected int or TimeSpan, found type {}",
                    other.runtime_type_id()
                ),
            )),
        },
        other => Err(ForgeError::runtime(
            509,
            format!("{ctx} expected int or TimeSpan, found {other}"),
        )),
    }
}

fn extract_byte_buffer_view(
    state: &SharedRuntimeState,
    val: CoreValue,
    context: &str,
) -> Result<(Option<GcRef>, usize, usize)> {
    match val {
        CoreValue::Null => Ok((None, 0, 0)),
        CoreValue::ObjectRef(r) => match state.heap.get(r)? {
            HeapObject::ArraySegment {
                array,
                offset,
                count,
                ..
            } => Ok((*array, *offset, *count)),
            HeapObject::Memory {
                backing,
                offset,
                length,
                ..
            } => match *backing {
                SpanBacking::Empty => Ok((None, 0, 0)),
                SpanBacking::Array(arr_ref) => Ok((Some(arr_ref), *offset, *length)),
                SpanBacking::String(_) => Err(ForgeError::runtime(
                    509,
                    format!("{context} expected byte buffer, found string memory"),
                )),
            },
            HeapObject::Array { elements, .. } => Ok((Some(r), 0, elements.len())),
            other => Err(ForgeError::runtime(
                509,
                format!(
                    "{context} expected ArraySegment<byte> or Memory<byte>, found type {}",
                    other.runtime_type_id()
                ),
            )),
        },
        other => Err(ForgeError::runtime(
            509,
            format!("{context} expected ArraySegment<byte> or Memory<byte>, found {other}"),
        )),
    }
}

// ============================================================================
// 1. System.Threading.PeriodicTimer
// ============================================================================

impl StepExec<'_, '_> {
    pub(super) fn try_dispatch_periodic_timer_newobj(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        sig: &MethodSig,
    ) -> Result<bool> {
        if sig.params.len() != 1 {
            return Ok(false);
        }
        let arg = current_frame_mut(call_stack)?.pop()?;
        let ticks = extract_timespan_ticks(self.state, arg, "PeriodicTimer..ctor(TimeSpan)")?;
        if ticks <= 0 || ticks > MAX_PERIODIC_TIMER_TICKS {
            self.throw_builtin_with_message(
                call_stack,
                BuiltInExceptionKind::ArgumentOutOfRangeException,
                Some("Period must be greater than TimeSpan.Zero."),
            )?;
            return Ok(true);
        }
        self.maybe_collect_garbage(call_stack, &[])?;
        let next_tick_at = Instant::now() + ticks_to_duration(ticks);
        let timer_ref = self.state.heap.alloc_periodic_timer(ticks, next_tick_at)?;
        current_frame_mut(call_stack)?.push(Value::ObjectRef(timer_ref))?;
        Ok(true)
    }

    #[allow(clippy::too_many_lines)]
    pub(super) fn try_dispatch_periodic_timer_instance(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        method_name: &str,
        sig: &MethodSig,
    ) -> Result<bool> {
        match (method_name, sig.params.len()) {
            ("get_Period", 0) => {
                let recv = current_frame_mut(call_stack)?.pop()?;
                let Some(timer_ref) =
                    self.expect_non_null_or_throw(call_stack, recv, "PeriodicTimer.Period")?
                else {
                    return Ok(true);
                };
                let ticks = match self.state.heap.get(timer_ref)? {
                    HeapObject::PeriodicTimer { period_ticks, .. } => *period_ticks,
                    _ => return Err(ForgeError::runtime(506, "expected PeriodicTimer")),
                };
                self.maybe_collect_garbage(call_stack, &[timer_ref])?;
                let ts = self.state.heap.alloc_timespan(ticks)?;
                current_frame_mut(call_stack)?.push(Value::ObjectRef(ts))?;
                Ok(true)
            }
            ("set_Period", 1) => {
                let (val, recv) = {
                    let frame = current_frame_mut(call_stack)?;
                    let v = frame.pop()?;
                    let r = frame.pop()?;
                    (v, r)
                };
                let Some(timer_ref) =
                    self.expect_non_null_or_throw(call_stack, recv, "PeriodicTimer.set_Period")?
                else {
                    return Ok(true);
                };
                let ticks = extract_timespan_ticks(self.state, val, "PeriodicTimer.set_Period")?;
                if ticks <= 0 || ticks > MAX_PERIODIC_TIMER_TICKS {
                    self.throw_builtin_with_message(
                        call_stack,
                        BuiltInExceptionKind::ArgumentOutOfRangeException,
                        Some("Period must be greater than TimeSpan.Zero."),
                    )?;
                    return Ok(true);
                }
                let next_at = Instant::now() + ticks_to_duration(ticks);
                if let HeapObject::PeriodicTimer {
                    period_ticks,
                    next_tick_at,
                    generation,
                    ..
                } = self.state.heap.get_mut(timer_ref)?
                {
                    *period_ticks = ticks;
                    *next_tick_at = next_at;
                    *generation = generation.wrapping_add(1);
                }
                self.threads.notify_periodic_timer(timer_ref);
                Ok(true)
            }
            ("Dispose", 0) => {
                let recv = current_frame_mut(call_stack)?.pop()?;
                let Some(timer_ref) =
                    self.expect_non_null_or_throw(call_stack, recv, "PeriodicTimer.Dispose")?
                else {
                    return Ok(true);
                };
                self.dispose_periodic_timer_locked(timer_ref)?;
                Ok(true)
            }
            ("WaitForNextTickAsync", 0 | 1) => {
                let (recv, args) = pop_core_receiver_and_args(call_stack, sig.params.len())?;
                let Some(timer_ref) = self.expect_non_null_or_throw(
                    call_stack,
                    Value::from_core_value(recv),
                    "PeriodicTimer.WaitForNextTickAsync",
                )?
                else {
                    return Ok(true);
                };
                let (cts_ref, is_canceled) = if let Some(&ct_arg) = args.first() {
                    let (src, canc, _) = inspect_cancellation_token(&self.state.heap, ct_arg)?;
                    (src, canc)
                } else {
                    (None, false)
                };

                let task_bool_ty = self
                    .state
                    .types
                    .instantiate_generic_type_by_id_in_assemblies(
                        TypeId::TASK_OF_T,
                        vec![ElementType::Boolean],
                        self.metadatas,
                    )?;

                let mut roots = vec![timer_ref];
                if let Some(c) = cts_ref {
                    roots.push(c);
                }
                self.maybe_collect_garbage(call_stack, &roots)?;

                if is_canceled {
                    let ex_ref = allocate_exception(
                        &mut self.state.heap,
                        &self.state.types,
                        TypeId::OPERATION_CANCELED_EXCEPTION,
                        Some(BuiltInExceptionKind::OperationCanceledException.default_message()),
                    )?;
                    let task_ref = self.state.heap.alloc_task(
                        task_bool_ty,
                        TaskState::Canceled,
                        ManagedValue::Bool(false),
                        Some(ex_ref),
                    )?;
                    current_frame_mut(call_stack)?.push(Value::ObjectRef(task_ref))?;
                    return Ok(true);
                }

                let (period_ticks, next_tick_at, disposed, active_waiter) =
                    match self.state.heap.get(timer_ref)? {
                        HeapObject::PeriodicTimer {
                            period_ticks,
                            next_tick_at,
                            disposed,
                            active_waiter,
                            ..
                        } => (*period_ticks, *next_tick_at, *disposed, *active_waiter),
                        _ => return Err(ForgeError::runtime(506, "expected PeriodicTimer")),
                    };

                if disposed {
                    let task_ref = self.state.heap.alloc_task(
                        task_bool_ty,
                        TaskState::Completed,
                        ManagedValue::Bool(false),
                        None,
                    )?;
                    current_frame_mut(call_stack)?.push(Value::ObjectRef(task_ref))?;
                    return Ok(true);
                }

                if let Some(existing) = active_waiter
                    && self
                        .state
                        .heap
                        .task_info(existing)
                        .is_ok_and(|(_, st, _, _)| st == TaskState::Pending)
                {
                    self.throw_builtin_with_message(
                        call_stack,
                        BuiltInExceptionKind::InvalidOperationException,
                        Some("Concurrent waits on PeriodicTimer are not supported."),
                    )?;
                    return Ok(true);
                }

                let now = Instant::now();
                if now >= next_tick_at {
                    let next_at = now + ticks_to_duration(period_ticks);
                    if let HeapObject::PeriodicTimer {
                        next_tick_at: nt, ..
                    } = self.state.heap.get_mut(timer_ref)?
                    {
                        *nt = next_at;
                    }
                    let task_ref = self.state.heap.alloc_task(
                        task_bool_ty,
                        TaskState::Completed,
                        ManagedValue::Bool(true),
                        None,
                    )?;
                    current_frame_mut(call_stack)?.push(Value::ObjectRef(task_ref))?;
                    return Ok(true);
                }

                // Allocate pending Task<bool> and spawn monotonic background waiter.
                let task_ref = self.state.heap.alloc_task(
                    task_bool_ty,
                    TaskState::Pending,
                    ManagedValue::Bool(false),
                    None,
                )?;
                self.threads.register_task(task_ref);
                if let HeapObject::PeriodicTimer { active_waiter, .. } =
                    self.state.heap.get_mut(timer_ref)?
                {
                    *active_waiter = Some(task_ref);
                }
                let epoch = self.threads.periodic_timer_epoch(timer_ref);
                if let Some(cts) = cts_ref {
                    self.threads.attach_cts_epoch(cts, Arc::clone(&epoch));
                    self.state.register_cts_cancel_waiter(cts, task_ref)?;
                }

                let worker_tid = self.thread_ids.allocate()?;
                self.state.active_worker_threads =
                    self.state.active_worker_threads.saturating_add(1);
                let mut pinned = vec![timer_ref, task_ref];
                if let Some(cts) = cts_ref {
                    pinned.push(cts);
                }
                self.state.pinned_worker_roots.insert(worker_tid, pinned);
                current_frame_mut(call_stack)?.push(Value::ObjectRef(task_ref))?;
                self.pending_step_override = Some(StepOutcome::SpawnPeriodicTimerWait {
                    worker_tid,
                    timer_ref,
                    task_ref,
                    cts_ref,
                });
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    pub(super) fn dispose_periodic_timer_locked(&mut self, timer_ref: GcRef) -> Result<()> {
        let waiter_opt = match self.state.heap.get_mut(timer_ref)? {
            HeapObject::PeriodicTimer {
                disposed,
                active_waiter,
                generation,
                ..
            } => {
                *disposed = true;
                *generation = generation.wrapping_add(1);
                active_waiter.take()
            }
            _ => None,
        };
        self.threads.notify_periodic_timer(timer_ref);
        if let Some(waiter_task) = waiter_opt
            && self
                .state
                .heap
                .try_complete_task(waiter_task, ManagedValue::Bool(false))?
        {
            let ready = self.state.settle_task_and_collect_continuations(
                waiter_task,
                self.threads,
                None,
            )?;
            if !ready.is_empty() {
                let mut spawned = Vec::with_capacity(ready.len());
                for cont in ready {
                    let tid = self.thread_ids.allocate()?;
                    self.state.active_worker_threads =
                        self.state.active_worker_threads.saturating_add(1);
                    self.state
                        .pinned_worker_roots
                        .insert(tid, vec![cont.state_machine]);
                    spawned.push((tid, cont));
                }
                self.pending_step_override = Some(StepOutcome::SpawnContinuations(spawned));
            }
        }
        Ok(())
    }
}

impl<'a, 'scope, 'env> ThreadRunner<'a, 'scope, 'env>
where
    'a: 'env,
    'env: 'scope,
{
    #[allow(clippy::too_many_lines)]
    pub(super) fn spawn_periodic_timer_wait(
        &self,
        worker_tid: ManagedThreadId,
        timer_ref: GcRef,
        task_ref: GcRef,
        cts_ref: Option<GcRef>,
    ) {
        let pes = self.pes;
        let metadatas = self.metadatas;
        let config = self.config;
        let shared = Arc::clone(&self.shared);
        let monitors = self.monitors.clone();
        let thread_ids = Arc::clone(&self.thread_ids);
        let threads = Arc::clone(&self.threads);
        let scope = self.scope;

        scope.spawn(move || {
            let epoch = threads.periodic_timer_epoch(timer_ref);
            let conts_to_spawn = loop {
                let observed = epoch.snapshot();
                let next_deadline = {
                    let mut state = lock_unpoisoned(&shared);
                    let mut spawned = Vec::new();
                    let task_pending = state
                        .heap
                        .task_info(task_ref)
                        .is_ok_and(|(_, st, _, _)| st == TaskState::Pending);
                    if threads.is_shutdown() || !task_pending {
                        if let Ok(HeapObject::PeriodicTimer { active_waiter, .. }) =
                            state.heap.get_mut(timer_ref)
                            && *active_waiter == Some(task_ref)
                        {
                            *active_waiter = None;
                        }
                        state.pinned_worker_roots.remove(&worker_tid);
                        state.active_worker_threads = state.active_worker_threads.saturating_sub(1);
                        break spawned;
                    }

                    let cts_canceled = cts_ref.is_some_and(|c| {
                        matches!(
                            state.heap.get(c),
                            Ok(HeapObject::CancellationTokenSource { canceled: true, .. })
                        )
                    });
                    if cts_canceled {
                        if let Ok(HeapObject::PeriodicTimer { active_waiter, .. }) =
                            state.heap.get_mut(timer_ref)
                            && *active_waiter == Some(task_ref)
                        {
                            *active_waiter = None;
                        }
                        let state_mut = &mut *state;
                        let transitioned = allocate_exception(
                            &mut state_mut.heap,
                            &state_mut.types,
                            TypeId::OPERATION_CANCELED_EXCEPTION,
                            Some(
                                BuiltInExceptionKind::OperationCanceledException.default_message(),
                            ),
                        )
                        .and_then(|ex| state_mut.heap.try_cancel_task(task_ref, Some(ex)))
                        .unwrap_or(false);
                        if transitioned
                            && let Ok(ready) = state
                                .settle_task_and_collect_continuations(task_ref, &threads, None)
                        {
                            for cont in ready {
                                if let Ok(tid) = thread_ids.allocate() {
                                    state.active_worker_threads =
                                        state.active_worker_threads.saturating_add(1);
                                    state
                                        .pinned_worker_roots
                                        .insert(tid, vec![cont.state_machine]);
                                    spawned.push((tid, cont));
                                }
                            }
                        }
                        state.pinned_worker_roots.remove(&worker_tid);
                        state.active_worker_threads = state.active_worker_threads.saturating_sub(1);
                        break spawned;
                    }

                    let (disposed, period_ticks, next_tick_at) =
                        if let Ok(HeapObject::PeriodicTimer {
                            disposed,
                            period_ticks,
                            next_tick_at,
                            ..
                        }) = state.heap.get(timer_ref)
                        {
                            (*disposed, *period_ticks, *next_tick_at)
                        } else {
                            state.pinned_worker_roots.remove(&worker_tid);
                            state.active_worker_threads =
                                state.active_worker_threads.saturating_sub(1);
                            break spawned;
                        };

                    if disposed {
                        if let Ok(HeapObject::PeriodicTimer { active_waiter, .. }) =
                            state.heap.get_mut(timer_ref)
                            && *active_waiter == Some(task_ref)
                        {
                            *active_waiter = None;
                        }
                        if state
                            .heap
                            .try_complete_task(task_ref, ManagedValue::Bool(false))
                            .unwrap_or(false)
                            && let Ok(ready) = state
                                .settle_task_and_collect_continuations(task_ref, &threads, None)
                        {
                            for cont in ready {
                                if let Ok(tid) = thread_ids.allocate() {
                                    state.active_worker_threads =
                                        state.active_worker_threads.saturating_add(1);
                                    state
                                        .pinned_worker_roots
                                        .insert(tid, vec![cont.state_machine]);
                                    spawned.push((tid, cont));
                                }
                            }
                        }
                        state.pinned_worker_roots.remove(&worker_tid);
                        state.active_worker_threads = state.active_worker_threads.saturating_sub(1);
                        break spawned;
                    }

                    let now = Instant::now();
                    if now >= next_tick_at {
                        let dur = ticks_to_duration(period_ticks);
                        let new_next = now + dur;
                        if let Ok(HeapObject::PeriodicTimer {
                            next_tick_at: nt,
                            active_waiter,
                            ..
                        }) = state.heap.get_mut(timer_ref)
                        {
                            *nt = new_next;
                            if *active_waiter == Some(task_ref) {
                                *active_waiter = None;
                            }
                        }
                        if state
                            .heap
                            .try_complete_task(task_ref, ManagedValue::Bool(true))
                            .unwrap_or(false)
                            && let Ok(ready) = state
                                .settle_task_and_collect_continuations(task_ref, &threads, None)
                        {
                            for cont in ready {
                                if let Ok(tid) = thread_ids.allocate() {
                                    state.active_worker_threads =
                                        state.active_worker_threads.saturating_add(1);
                                    state
                                        .pinned_worker_roots
                                        .insert(tid, vec![cont.state_machine]);
                                    spawned.push((tid, cont));
                                }
                            }
                        }
                        state.pinned_worker_roots.remove(&worker_tid);
                        state.active_worker_threads = state.active_worker_threads.saturating_sub(1);
                        break spawned;
                    }
                    next_tick_at
                };
                let _ = epoch.wait_change(observed, Some(next_deadline));
            };

            if !conts_to_spawn.is_empty() {
                let spawner = ThreadRunner::new(
                    pes, metadatas, config, shared, monitors, thread_ids, threads, scope,
                    worker_tid,
                );
                spawner.spawn_continuations(conts_to_spawn);
            }
        });
    }
}

// ============================================================================
// 2. W3C Distributed Tracing: ActivitySource / Activity / ActivityListener
// ============================================================================

impl StepExec<'_, '_> {
    pub(super) fn try_dispatch_diagnostics_static(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        type_name: &str,
        method_name: &str,
        sig: &MethodSig,
    ) -> Result<bool> {
        match (type_name, method_name, sig.params.len()) {
            ("ActivitySource", "AddActivityListener", 1) => {
                let arg = current_frame_mut(call_stack)?.pop()?;
                let Some(listener_ref) = self.expect_non_null_or_throw(
                    call_stack,
                    arg,
                    "ActivitySource.AddActivityListener",
                )?
                else {
                    return Ok(true);
                };
                let is_disposed = matches!(
                    self.state.heap.get(listener_ref)?,
                    HeapObject::ActivityListener { disposed: true, .. }
                );
                if !is_disposed && !self.state.activity_listeners.contains(&listener_ref) {
                    self.state.activity_listeners.push(listener_ref);
                }
                Ok(true)
            }
            ("Activity", "get_Current", 0) => {
                let cur = self
                    .state
                    .current_activities
                    .get(&self.thread_id)
                    .copied()
                    .flatten();
                current_frame_mut(call_stack)?.push(cur.map_or(Value::Null, Value::ObjectRef))?;
                Ok(true)
            }
            ("Activity", "set_Current", 1) => {
                let val = current_frame_mut(call_stack)?.pop()?;
                let next = match val {
                    Value::Null => None,
                    Value::ObjectRef(r) => Some(r),
                    other => {
                        return Err(ForgeError::runtime(
                            509,
                            format!(
                                "Activity.set_Current expected Activity or null, found {other}"
                            ),
                        ));
                    }
                };
                if let Some(r) = next {
                    self.state
                        .current_activities
                        .insert(self.thread_id, Some(r));
                } else {
                    self.state.current_activities.remove(&self.thread_id);
                }
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    #[allow(clippy::too_many_lines)]
    pub(super) fn try_dispatch_diagnostics_instance(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        type_name: &str,
        method_name: &str,
        sig: &MethodSig,
    ) -> Result<bool> {
        match (type_name, method_name, sig.params.len()) {
            ("ActivityListener", "Dispose", 0) => {
                let recv = current_frame_mut(call_stack)?.pop()?;
                let Some(listener_ref) =
                    self.expect_non_null_or_throw(call_stack, recv, "ActivityListener.Dispose")?
                else {
                    return Ok(true);
                };
                self.dispose_activity_listener_locked(listener_ref)?;
                Ok(true)
            }
            ("ActivitySource", "StartActivity", n) if (1..=6).contains(&n) => {
                let (recv, args) = pop_core_receiver_and_args(call_stack, n)?;
                let Some(src_ref) = self.expect_non_null_or_throw(
                    call_stack,
                    Value::from_core_value(recv),
                    "ActivitySource.StartActivity",
                )?
                else {
                    return Ok(true);
                };
                let disposed = matches!(
                    self.state.heap.get(src_ref)?,
                    HeapObject::ActivitySource { disposed: true, .. }
                );
                if disposed {
                    current_frame_mut(call_stack)?.push(Value::Null)?;
                    return Ok(true);
                }

                // Extract (name, kind): support `(string name, [ActivityKind kind, ...])`
                // and `(ActivityKind kind, ...)` overloads.
                let (name, kind) = match (sig.params.first(), args.first(), args.get(1)) {
                    (Some(ElementType::String), Some(CoreValue::ObjectRef(sr)), second) => {
                        let op = self.state.heap.get_string(*sr)?.to_owned();
                        let k = match second {
                            Some(CoreValue::I32(v)) => *v,
                            _ => 0,
                        };
                        (op, k)
                    }
                    (Some(ElementType::String), Some(CoreValue::Null), second) => {
                        let k = match second {
                            Some(CoreValue::I32(v)) => *v,
                            _ => 0,
                        };
                        (String::new(), k)
                    }
                    (_, Some(CoreValue::I32(k)), _) => (String::new(), *k),
                    _ => (String::new(), 0),
                };

                let listeners: Vec<GcRef> = self
                    .state
                    .activity_listeners
                    .iter()
                    .copied()
                    .filter(|&lr| {
                        matches!(
                            self.state.heap.get(lr),
                            Ok(HeapObject::ActivityListener {
                                disposed: false,
                                ..
                            })
                        )
                    })
                    .collect();

                if listeners.is_empty() {
                    current_frame_mut(call_stack)?.push(Value::Null)?;
                    return Ok(true);
                }

                let parent_ref = self
                    .state
                    .current_activities
                    .get(&self.thread_id)
                    .copied()
                    .flatten();
                let (trace_id, parent_span_id, parent_trace_flags) = if let Some(p_ref) = parent_ref
                {
                    match self.state.heap.get(p_ref)? {
                        HeapObject::Activity {
                            trace_id,
                            span_id,
                            trace_flags,
                            ..
                        } => (trace_id.clone(), span_id.clone(), *trace_flags),
                        _ => (generate_trace_id_hex(), String::from(ZERO_SPAN_ID), 0),
                    }
                } else {
                    (generate_trace_id_hex(), String::from(ZERO_SPAN_ID), 0)
                };

                let task = ActivityDispatchTask {
                    phase: ActivityDispatchPhase::ShouldListenTo,
                    source_ref: Some(src_ref),
                    name,
                    kind,
                    listeners,
                    index: 0,
                    matched_listeners: Vec::new(),
                    max_sampling: 0,
                    activity_ref: None,
                    options_cell: None,
                    parent_ref,
                    trace_id,
                    parent_span_id,
                    parent_trace_flags,
                    restore_current: None,
                };
                let _ = self.advance_activity_dispatch(call_stack, task, None)?;
                Ok(true)
            }
            ("Activity", "Start", 0) => {
                let recv = current_frame_mut(call_stack)?.pop()?;
                let Some(act_ref) =
                    self.expect_non_null_or_throw(call_stack, recv, "Activity.Start")?
                else {
                    return Ok(true);
                };
                let already_started = matches!(
                    self.state.heap.get(act_ref)?,
                    HeapObject::Activity { started: true, .. }
                );
                if !already_started {
                    let prev_current = self
                        .state
                        .current_activities
                        .get(&self.thread_id)
                        .copied()
                        .flatten();
                    let (tid, psid, pflags) = if let Some(p_ref) = prev_current {
                        match self.state.heap.get(p_ref)? {
                            HeapObject::Activity {
                                trace_id,
                                span_id,
                                trace_flags,
                                ..
                            } => (trace_id.clone(), span_id.clone(), *trace_flags),
                            _ => (generate_trace_id_hex(), String::from(ZERO_SPAN_ID), 0),
                        }
                    } else {
                        (generate_trace_id_hex(), String::from(ZERO_SPAN_ID), 0)
                    };
                    let sid = generate_span_id_hex();
                    let now_ticks = current_utc_ticks();
                    let now_inst = Instant::now();
                    if let HeapObject::Activity {
                        parent,
                        previous_current,
                        trace_id,
                        span_id,
                        parent_span_id,
                        trace_flags,
                        start_time_utc_ticks,
                        start_instant,
                        started,
                        ..
                    } = self.state.heap.get_mut(act_ref)?
                    {
                        *parent = prev_current;
                        *previous_current = prev_current;
                        *trace_id = tid;
                        *span_id = sid;
                        *parent_span_id = psid;
                        *trace_flags = pflags;
                        *start_time_utc_ticks = now_ticks;
                        *start_instant = Some(now_inst);
                        *started = true;
                    }
                    self.state
                        .current_activities
                        .insert(self.thread_id, Some(act_ref));
                }
                current_frame_mut(call_stack)?.push(Value::ObjectRef(act_ref))?;
                Ok(true)
            }
            ("Activity", "Stop" | "Dispose", 0) => {
                let recv = current_frame_mut(call_stack)?.pop()?;
                let Some(act_ref) =
                    self.expect_non_null_or_throw(call_stack, recv, "Activity.Stop")?
                else {
                    return Ok(true);
                };
                let _ = self.start_activity_stop_pipeline(call_stack, act_ref)?;
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    pub(super) fn dispose_activity_listener_locked(&mut self, listener_ref: GcRef) -> Result<()> {
        if let HeapObject::ActivityListener { disposed, .. } =
            self.state.heap.get_mut(listener_ref)?
        {
            *disposed = true;
        }
        self.state.activity_listeners.retain(|&r| r != listener_ref);
        Ok(())
    }

    pub(super) fn start_activity_stop_pipeline(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        act_ref: GcRef,
    ) -> Result<StepOutcome> {
        let (should_stop, prev_current, listeners) = match self.state.heap.get_mut(act_ref)? {
            HeapObject::Activity {
                started,
                stopped,
                start_instant,
                duration_ticks,
                previous_current,
                matched_listeners,
                ..
            } => {
                if !*started || *stopped {
                    (false, None, Vec::new())
                } else {
                    *stopped = true;
                    if *duration_ticks == 0
                        && let Some(inst) = *start_instant
                    {
                        let elapsed_ticks =
                            i64::try_from(inst.elapsed().as_nanos() / 100).unwrap_or(0);
                        *duration_ticks = elapsed_ticks;
                    }
                    (true, *previous_current, matched_listeners.clone())
                }
            }
            _ => return Err(ForgeError::runtime(506, "expected Activity")),
        };

        if !should_stop {
            return Ok(StepOutcome::Continue);
        }

        let task = ActivityDispatchTask {
            phase: ActivityDispatchPhase::NotifyStopped,
            source_ref: None,
            name: String::new(),
            kind: 0,
            listeners,
            index: 0,
            matched_listeners: Vec::new(),
            max_sampling: 0,
            activity_ref: Some(act_ref),
            options_cell: None,
            parent_ref: None,
            trace_id: String::new(),
            parent_span_id: String::new(),
            parent_trace_flags: 0,
            restore_current: prev_current,
        };
        self.advance_activity_dispatch(call_stack, task, None)
    }

    fn push_activity_delegate_frame(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        delegate_ref: GcRef,
        args: Vec<Value>,
        task: ActivityDispatchTask,
    ) -> Result<()> {
        let (_, bound_target, method_handle) = self.state.heap.get_delegate(delegate_ref)?;
        let target = self
            .state
            .method_targets
            .get(usize::try_from(method_handle.raw()).unwrap_or(usize::MAX))
            .cloned()
            .ok_or_else(|| {
                ForgeError::runtime(
                    531,
                    format!("unresolved ActivityListener delegate target {method_handle}"),
                )
            })?;
        let callee_has_this = self
            .ensure_compiled(target.method_token)?
            .signature
            .has_this;
        if call_stack.len() >= self.config.max_call_depth {
            return Err(ForgeError::runtime(
                514,
                format!(
                    "maximum call depth ({}) exceeded invoking ActivityListener delegate",
                    self.config.max_call_depth
                ),
            ));
        }
        let mut final_args = Vec::with_capacity(args.len() + usize::from(callee_has_this));
        if callee_has_this {
            match bound_target {
                Some(t) => final_args.push(Value::ObjectRef(t)),
                None => final_args.push(Value::Null),
            }
        }
        final_args.extend(args);
        let frame = self
            .prepare_frame_with_generics(
                target.method_token,
                final_args,
                target.type_args,
                target.method_args,
            )?
            .with_completion(FrameCompletion::ActivityDispatch(Box::new(task)));
        call_stack.push(frame);
        if !callee_has_this
            && let Some(owner_type) = self.state.types.method_owner(target.method_token)
            && let Some(cctor_tok) = self
                .state
                .statics
                .needs_cctor(&self.state.types, owner_type)
            && cctor_tok != target.method_token
        {
            self.state.statics.mark_cctor_running(owner_type);
            self.state.cctor_owners.insert(owner_type, self.thread_id);
            self.threads.register_cctor(owner_type);
            let cctor_frame = self
                .prepare_frame(cctor_tok, Vec::new())?
                .with_completion(FrameCompletion::MarkCctorInitialized(owner_type));
            call_stack.push(cctor_frame);
        }
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    pub(super) fn advance_activity_dispatch(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        mut task: ActivityDispatchTask,
        mut callback_ret: Option<Value>,
    ) -> Result<StepOutcome> {
        loop {
            match task.phase {
                ActivityDispatchPhase::ShouldListenTo => {
                    if let Some(ret) = callback_ret.take() {
                        let matched = ret.is_truthy();
                        if matched {
                            let listener_ref = task.listeners[task.index];
                            task.matched_listeners.push(listener_ref);
                            task.phase = ActivityDispatchPhase::Sample;
                            continue;
                        }
                        task.index += 1;
                    }
                    if task.index >= task.listeners.len() {
                        // All listeners evaluated; materialize Activity if sampled.
                        if task.max_sampling <= 0 {
                            if let Some(caller) = call_stack.last_mut() {
                                caller.push(Value::Null)?;
                                return Ok(StepOutcome::Continue);
                            }
                            return Ok(StepOutcome::Returned(Some(Value::Null)));
                        }
                        let mut roots = Vec::new();
                        task.collect_roots(&mut roots);
                        self.maybe_collect_garbage(call_stack, &roots)?;
                        let trace_flags = i32::from(task.max_sampling == 3);
                        let all_data = task.max_sampling >= 2;
                        let span_id = generate_span_id_hex();
                        let prev_current = self
                            .state
                            .current_activities
                            .get(&self.thread_id)
                            .copied()
                            .flatten();
                        let act_ref = self.state.heap.alloc_activity(
                            task.name.clone(),
                            task.source_ref,
                            task.parent_ref,
                            prev_current,
                            task.trace_id.clone(),
                            span_id,
                            task.parent_span_id.clone(),
                            trace_flags,
                            task.kind,
                            all_data,
                            current_utc_ticks(),
                            Some(Instant::now()),
                            true,
                            task.matched_listeners.clone(),
                        )?;
                        self.state
                            .current_activities
                            .insert(self.thread_id, Some(act_ref));
                        task.activity_ref = Some(act_ref);
                        task.listeners.clone_from(&task.matched_listeners);
                        task.index = 0;
                        task.phase = ActivityDispatchPhase::NotifyStarted;
                        continue;
                    }

                    let listener_ref = task.listeners[task.index];
                    let should_del = match self.state.heap.get(listener_ref)? {
                        HeapObject::ActivityListener {
                            disposed: false,
                            should_listen_to,
                            ..
                        } => *should_listen_to,
                        _ => None,
                    };
                    if let Some(del_ref) = should_del {
                        let src_ref = task.source_ref.ok_or_else(|| {
                            ForgeError::runtime(506, "ActivitySource missing in StartActivity")
                        })?;
                        self.push_activity_delegate_frame(
                            call_stack,
                            del_ref,
                            vec![Value::ObjectRef(src_ref)],
                            task,
                        )?;
                        return Ok(StepOutcome::Continue);
                    }
                    // In .NET 10, an ActivityListener without ShouldListenTo does not match.
                    task.index += 1;
                }
                ActivityDispatchPhase::Sample => {
                    if let Some(ret) = callback_ret.take() {
                        let res_code = match ret {
                            Value::I32(v) => v,
                            _ => 0,
                        };
                        if res_code > task.max_sampling {
                            task.max_sampling = res_code;
                        }
                        task.index += 1;
                        task.phase = ActivityDispatchPhase::ShouldListenTo;
                        continue;
                    }
                    let listener_ref = task.listeners[task.index];
                    let sample_del = match self.state.heap.get(listener_ref)? {
                        HeapObject::ActivityListener {
                            disposed: false,
                            sample,
                            ..
                        } => *sample,
                        _ => None,
                    };
                    if let Some(del_ref) = sample_del {
                        let cell_ref = if let Some(c) = task.options_cell {
                            c
                        } else {
                            let mut roots = Vec::new();
                            task.collect_roots(&mut roots);
                            self.maybe_collect_garbage(call_stack, &roots)?;
                            let src_ref = task.source_ref.ok_or_else(|| {
                                ForgeError::runtime(506, "ActivitySource missing in Sample")
                            })?;
                            let opt_ref = self.state.heap.alloc_activity_creation_options(
                                TypeId::ACTIVITY_CREATION_OPTIONS,
                                src_ref,
                                task.name.clone(),
                                task.kind,
                                if task.parent_ref.is_some() {
                                    task.trace_id.clone()
                                } else {
                                    String::from(ZERO_TRACE_ID)
                                },
                                task.parent_span_id.clone(),
                                task.parent_trace_flags,
                                task.trace_id.clone(),
                            )?;
                            let c = self.state.heap.alloc_array_with_elements(
                                ArrayElementKind::Object(TypeId::ACTIVITY_CREATION_OPTIONS),
                                vec![ManagedValue::Object(opt_ref)],
                            )?;
                            task.options_cell = Some(c);
                            c
                        };
                        self.push_activity_delegate_frame(
                            call_stack,
                            del_ref,
                            vec![Value::ArrayElemRef(cell_ref, 0)],
                            task,
                        )?;
                        return Ok(StepOutcome::Continue);
                    }
                    // Default sampling when ShouldListenTo == true and Sample == null is PropagationData (1).
                    if task.max_sampling < 1 {
                        task.max_sampling = 1;
                    }
                    task.index += 1;
                    task.phase = ActivityDispatchPhase::ShouldListenTo;
                }
                ActivityDispatchPhase::NotifyStarted => {
                    while task.index < task.listeners.len() {
                        let lr = task.listeners[task.index];
                        task.index += 1;
                        let started_del = match self.state.heap.get(lr)? {
                            HeapObject::ActivityListener {
                                disposed: false,
                                activity_started,
                                ..
                            } => *activity_started,
                            _ => None,
                        };
                        if let Some(del_ref) = started_del {
                            let act_ref = task.activity_ref.ok_or_else(|| {
                                ForgeError::runtime(506, "Activity missing in ActivityStarted")
                            })?;
                            self.push_activity_delegate_frame(
                                call_stack,
                                del_ref,
                                vec![Value::ObjectRef(act_ref)],
                                task,
                            )?;
                            return Ok(StepOutcome::Continue);
                        }
                    }
                    let act_val = task.activity_ref.map_or(Value::Null, Value::ObjectRef);
                    if let Some(caller) = call_stack.last_mut() {
                        caller.push(act_val)?;
                        return Ok(StepOutcome::Continue);
                    }
                    return Ok(StepOutcome::Returned(Some(act_val)));
                }
                ActivityDispatchPhase::NotifyStopped => {
                    while task.index < task.listeners.len() {
                        let lr = task.listeners[task.index];
                        task.index += 1;
                        let stopped_del = match self.state.heap.get(lr)? {
                            HeapObject::ActivityListener {
                                disposed: false,
                                activity_stopped,
                                ..
                            } => *activity_stopped,
                            _ => None,
                        };
                        if let Some(del_ref) = stopped_del {
                            let act_ref = task.activity_ref.ok_or_else(|| {
                                ForgeError::runtime(506, "Activity missing in ActivityStopped")
                            })?;
                            self.push_activity_delegate_frame(
                                call_stack,
                                del_ref,
                                vec![Value::ObjectRef(act_ref)],
                                task,
                            )?;
                            return Ok(StepOutcome::Continue);
                        }
                    }
                    // Restore Activity.Current back to parent/previous after ActivityStopped!
                    if let Some(prev) = task.restore_current {
                        self.state
                            .current_activities
                            .insert(self.thread_id, Some(prev));
                    } else {
                        self.state.current_activities.remove(&self.thread_id);
                    }
                    return Ok(StepOutcome::Continue);
                }
            }
        }
    }
}

// ============================================================================
// 3. Pure-Safe Loopback RFC 6455 System.Net.WebSockets.ClientWebSocket
// ============================================================================

impl StepExec<'_, '_> {
    #[allow(clippy::too_many_lines)]
    pub(super) fn try_dispatch_client_websocket_instance(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        method_name: &str,
        sig: &MethodSig,
    ) -> Result<bool> {
        match (method_name, sig.params.len()) {
            ("Dispose", 0) => {
                let recv = current_frame_mut(call_stack)?.pop()?;
                let Some(ws_ref) =
                    self.expect_non_null_or_throw(call_stack, recv, "ClientWebSocket.Dispose")?
                else {
                    return Ok(true);
                };
                self.dispose_client_websocket_locked(ws_ref)?;
                Ok(true)
            }
            ("ConnectAsync", 2) => {
                let (recv, args) = pop_core_receiver_and_args(call_stack, 2)?;
                let Some(ws_ref) = self.expect_non_null_or_throw(
                    call_stack,
                    Value::from_core_value(recv),
                    "ClientWebSocket.ConnectAsync",
                )?
                else {
                    return Ok(true);
                };
                let (state, disposed) = match self.state.heap.get(ws_ref)? {
                    HeapObject::ClientWebSocket {
                        state, disposed, ..
                    } => (*state, *disposed),
                    _ => return Err(ForgeError::runtime(506, "expected ClientWebSocket")),
                };
                if disposed {
                    self.throw_builtin(call_stack, BuiltInExceptionKind::ObjectDisposedException)?;
                    return Ok(true);
                }
                if state != WS_STATE_NONE {
                    self.throw_builtin_with_message(
                        call_stack,
                        BuiltInExceptionKind::InvalidOperationException,
                        Some("The WebSocket has already been started."),
                    )?;
                    return Ok(true);
                }
                let uri_ref = match args[0] {
                    CoreValue::Null => {
                        self.throw_builtin_with_message(
                            call_stack,
                            BuiltInExceptionKind::ArgumentNullException,
                            Some("Value cannot be null. (Parameter 'uri')"),
                        )?;
                        return Ok(true);
                    }
                    CoreValue::ObjectRef(r) => r,
                    other => {
                        return Err(ForgeError::runtime(
                            509,
                            format!("ClientWebSocket.ConnectAsync expected Uri, found {other}"),
                        ));
                    }
                };
                let (_, is_canceled, _) = inspect_cancellation_token(&self.state.heap, args[1])?;
                let (is_abs, scheme, host, port, path_and_query) =
                    match self.state.heap.get(uri_ref)? {
                        HeapObject::Uri {
                            is_absolute,
                            scheme,
                            host,
                            port,
                            absolute_path,
                            query,
                            ..
                        } => {
                            let pq = format!("{absolute_path}{query}");
                            (*is_absolute, scheme.clone(), host.clone(), *port, pq)
                        }
                        other => {
                            return Err(ForgeError::runtime(
                                509,
                                format!(
                                    "ClientWebSocket.ConnectAsync expected System.Uri, found {}",
                                    other.runtime_type_id()
                                ),
                            ));
                        }
                    };
                if !is_abs || !scheme.eq_ignore_ascii_case("ws") {
                    self.throw_builtin_with_message(
                        call_stack,
                        BuiltInExceptionKind::ArgumentException,
                        Some("Only absolute 'ws://' URIs are supported by ClientWebSocket."),
                    )?;
                    return Ok(true);
                }
                let Ok(port_u16) = u16::try_from(if port < 0 { 80 } else { port }) else {
                    self.throw_builtin_with_message(
                        call_stack,
                        BuiltInExceptionKind::ArgumentException,
                        Some("Invalid WebSocket port."),
                    )?;
                    return Ok(true);
                };

                self.maybe_collect_garbage(call_stack, &[ws_ref, uri_ref])?;
                if is_canceled {
                    let ex = allocate_exception(
                        &mut self.state.heap,
                        &self.state.types,
                        TypeId::OPERATION_CANCELED_EXCEPTION,
                        Some(BuiltInExceptionKind::OperationCanceledException.default_message()),
                    )?;
                    let task_ref = self.state.heap.alloc_task(
                        TypeId::TASK,
                        TaskState::Canceled,
                        ManagedValue::Null,
                        Some(ex),
                    )?;
                    current_frame_mut(call_stack)?.push(Value::ObjectRef(task_ref))?;
                    return Ok(true);
                }

                if let HeapObject::ClientWebSocket { state, .. } =
                    self.state.heap.get_mut(ws_ref)?
                {
                    *state = WS_STATE_CONNECTING;
                }
                let task_ref = self.state.heap.alloc_task(
                    TypeId::TASK,
                    TaskState::Pending,
                    ManagedValue::Null,
                    None,
                )?;
                self.threads.register_task(task_ref);
                let worker_tid = self.thread_ids.allocate()?;
                self.state.active_worker_threads =
                    self.state.active_worker_threads.saturating_add(1);
                self.state
                    .pinned_worker_roots
                    .insert(worker_tid, vec![ws_ref, task_ref]);
                current_frame_mut(call_stack)?.push(Value::ObjectRef(task_ref))?;
                self.pending_step_override = Some(StepOutcome::SpawnWsOp {
                    worker_tid,
                    ws_ref,
                    task_ref,
                    op: WsAsyncOp::Connect {
                        host,
                        port: port_u16,
                        path_and_query,
                    },
                });
                Ok(true)
            }
            ("SendAsync", 4) => {
                let (recv, args) = pop_core_receiver_and_args(call_stack, 4)?;
                let Some(ws_ref) = self.expect_non_null_or_throw(
                    call_stack,
                    Value::from_core_value(recv),
                    "ClientWebSocket.SendAsync",
                )?
                else {
                    return Ok(true);
                };
                let (state, ws_id, disposed) = match self.state.heap.get(ws_ref)? {
                    HeapObject::ClientWebSocket {
                        state,
                        ws_id,
                        disposed,
                        ..
                    } => (*state, *ws_id, *disposed),
                    _ => return Err(ForgeError::runtime(506, "expected ClientWebSocket")),
                };
                if disposed {
                    self.throw_builtin(call_stack, BuiltInExceptionKind::ObjectDisposedException)?;
                    return Ok(true);
                }
                let (_, is_canceled, _) = inspect_cancellation_token(&self.state.heap, args[3])?;
                let (arr_opt, offset, count) =
                    extract_byte_buffer_view(self.state, args[0], "ClientWebSocket.SendAsync")?;
                let msg_type = args[1].expect_i32("ClientWebSocket.SendAsync(messageType)")?;
                let end_of_msg =
                    args[2].expect_i32("ClientWebSocket.SendAsync(endOfMessage)")? != 0;

                self.maybe_collect_garbage(call_stack, &[ws_ref])?;
                if is_canceled {
                    let ex = allocate_exception(
                        &mut self.state.heap,
                        &self.state.types,
                        TypeId::OPERATION_CANCELED_EXCEPTION,
                        Some(BuiltInExceptionKind::OperationCanceledException.default_message()),
                    )?;
                    let task_ref = self.state.heap.alloc_task(
                        TypeId::TASK,
                        TaskState::Canceled,
                        ManagedValue::Null,
                        Some(ex),
                    )?;
                    current_frame_mut(call_stack)?.push(Value::ObjectRef(task_ref))?;
                    return Ok(true);
                }
                let Some(conn_id) = ws_id else {
                    self.throw_builtin_with_message(
                        call_stack,
                        BuiltInExceptionKind::WebSocketException,
                        Some("ClientWebSocket is not connected."),
                    )?;
                    return Ok(true);
                };
                if state != WS_STATE_OPEN && state != WS_STATE_CLOSE_RECEIVED {
                    self.throw_builtin_with_message(
                        call_stack,
                        BuiltInExceptionKind::WebSocketException,
                        Some("Cannot send on a WebSocket that is not open."),
                    )?;
                    return Ok(true);
                }
                let mut data = Vec::with_capacity(count);
                if let Some(arr_ref) = arr_opt
                    && let HeapObject::Array { elements, .. } = self.state.heap.get(arr_ref)?
                {
                    for i in offset..offset.saturating_add(count).min(elements.len()) {
                        let b = match elements.get(i) {
                            Some(ManagedValue::I32(v)) => v.to_le_bytes()[0],
                            _ => 0u8,
                        };
                        data.push(b);
                    }
                }
                let task_ref = self.state.heap.alloc_task(
                    TypeId::TASK,
                    TaskState::Pending,
                    ManagedValue::Null,
                    None,
                )?;
                self.threads.register_task(task_ref);
                let worker_tid = self.thread_ids.allocate()?;
                self.state.active_worker_threads =
                    self.state.active_worker_threads.saturating_add(1);
                self.state
                    .pinned_worker_roots
                    .insert(worker_tid, vec![ws_ref, task_ref]);
                current_frame_mut(call_stack)?.push(Value::ObjectRef(task_ref))?;
                self.pending_step_override = Some(StepOutcome::SpawnWsOp {
                    worker_tid,
                    ws_ref,
                    task_ref,
                    op: WsAsyncOp::Send {
                        ws_id: conn_id,
                        data,
                        message_type: msg_type,
                        end_of_message: end_of_msg,
                    },
                });
                Ok(true)
            }
            ("ReceiveAsync", 2) => {
                let (recv, args) = pop_core_receiver_and_args(call_stack, 2)?;
                let Some(ws_ref) = self.expect_non_null_or_throw(
                    call_stack,
                    Value::from_core_value(recv),
                    "ClientWebSocket.ReceiveAsync",
                )?
                else {
                    return Ok(true);
                };
                let (state, ws_id, disposed) = match self.state.heap.get(ws_ref)? {
                    HeapObject::ClientWebSocket {
                        state,
                        ws_id,
                        disposed,
                        ..
                    } => (*state, *ws_id, *disposed),
                    _ => return Err(ForgeError::runtime(506, "expected ClientWebSocket")),
                };
                if disposed {
                    self.throw_builtin(call_stack, BuiltInExceptionKind::ObjectDisposedException)?;
                    return Ok(true);
                }
                let (_, is_canceled, _) = inspect_cancellation_token(&self.state.heap, args[1])?;
                let (arr_opt, offset, count) =
                    extract_byte_buffer_view(self.state, args[0], "ClientWebSocket.ReceiveAsync")?;

                let task_res_ty = self
                    .state
                    .types
                    .instantiate_generic_type_by_id_in_assemblies(
                        TypeId::TASK_OF_T,
                        vec![ElementType::Object],
                        self.metadatas,
                    )?;

                let mut roots = vec![ws_ref];
                if let Some(a) = arr_opt {
                    roots.push(a);
                }
                self.maybe_collect_garbage(call_stack, &roots)?;

                if is_canceled {
                    let ex = allocate_exception(
                        &mut self.state.heap,
                        &self.state.types,
                        TypeId::OPERATION_CANCELED_EXCEPTION,
                        Some(BuiltInExceptionKind::OperationCanceledException.default_message()),
                    )?;
                    let task_ref = self.state.heap.alloc_task(
                        task_res_ty,
                        TaskState::Canceled,
                        ManagedValue::Null,
                        Some(ex),
                    )?;
                    current_frame_mut(call_stack)?.push(Value::ObjectRef(task_ref))?;
                    return Ok(true);
                }
                let Some(conn_id) = ws_id else {
                    self.throw_builtin_with_message(
                        call_stack,
                        BuiltInExceptionKind::WebSocketException,
                        Some("ClientWebSocket is not connected."),
                    )?;
                    return Ok(true);
                };
                if state != WS_STATE_OPEN && state != WS_STATE_CLOSE_SENT {
                    self.throw_builtin_with_message(
                        call_stack,
                        BuiltInExceptionKind::WebSocketException,
                        Some("Cannot receive on a WebSocket that is not open."),
                    )?;
                    return Ok(true);
                }

                let task_ref = self.state.heap.alloc_task(
                    task_res_ty,
                    TaskState::Pending,
                    ManagedValue::Null,
                    None,
                )?;
                self.threads.register_task(task_ref);
                let worker_tid = self.thread_ids.allocate()?;
                self.state.active_worker_threads =
                    self.state.active_worker_threads.saturating_add(1);
                let mut pinned = vec![ws_ref, task_ref];
                if let Some(a) = arr_opt {
                    pinned.push(a);
                }
                self.state.pinned_worker_roots.insert(worker_tid, pinned);
                current_frame_mut(call_stack)?.push(Value::ObjectRef(task_ref))?;
                self.pending_step_override = Some(StepOutcome::SpawnWsOp {
                    worker_tid,
                    ws_ref,
                    task_ref,
                    op: WsAsyncOp::Receive {
                        ws_id: conn_id,
                        arr_ref: arr_opt,
                        offset,
                        count,
                    },
                });
                Ok(true)
            }
            ("CloseAsync" | "CloseOutputAsync", 3) => {
                let wait_for_peer_close = method_name == "CloseAsync";
                let (recv, args) = pop_core_receiver_and_args(call_stack, 3)?;
                let Some(ws_ref) = self.expect_non_null_or_throw(
                    call_stack,
                    Value::from_core_value(recv),
                    "ClientWebSocket.CloseAsync",
                )?
                else {
                    return Ok(true);
                };
                let (state, ws_id, disposed) = match self.state.heap.get(ws_ref)? {
                    HeapObject::ClientWebSocket {
                        state,
                        ws_id,
                        disposed,
                        ..
                    } => (*state, *ws_id, *disposed),
                    _ => return Err(ForgeError::runtime(506, "expected ClientWebSocket")),
                };
                if disposed {
                    self.throw_builtin(call_stack, BuiltInExceptionKind::ObjectDisposedException)?;
                    return Ok(true);
                }
                let close_status = args[0].expect_i32("ClientWebSocket.CloseAsync(closeStatus)")?;
                let description = match args[1] {
                    CoreValue::Null => None,
                    CoreValue::ObjectRef(r) => Some(self.state.heap.get_string(r)?.to_owned()),
                    other => {
                        return Err(ForgeError::runtime(
                            509,
                            format!(
                                "ClientWebSocket.CloseAsync expected string description, found {other}"
                            ),
                        ));
                    }
                };
                let (_, is_canceled, _) = inspect_cancellation_token(&self.state.heap, args[2])?;
                self.maybe_collect_garbage(call_stack, &[ws_ref])?;

                if is_canceled {
                    let ex = allocate_exception(
                        &mut self.state.heap,
                        &self.state.types,
                        TypeId::OPERATION_CANCELED_EXCEPTION,
                        Some(BuiltInExceptionKind::OperationCanceledException.default_message()),
                    )?;
                    let task_ref = self.state.heap.alloc_task(
                        TypeId::TASK,
                        TaskState::Canceled,
                        ManagedValue::Null,
                        Some(ex),
                    )?;
                    current_frame_mut(call_stack)?.push(Value::ObjectRef(task_ref))?;
                    return Ok(true);
                }

                let Some(conn_id) = ws_id else {
                    if let HeapObject::ClientWebSocket { state: st, .. } =
                        self.state.heap.get_mut(ws_ref)?
                    {
                        *st = WS_STATE_CLOSED;
                    }
                    let task_ref = self.state.heap.alloc_task(
                        TypeId::TASK,
                        TaskState::Completed,
                        ManagedValue::Null,
                        None,
                    )?;
                    current_frame_mut(call_stack)?.push(Value::ObjectRef(task_ref))?;
                    return Ok(true);
                };

                if state == WS_STATE_CLOSED || state == WS_STATE_ABORTED {
                    let task_ref = self.state.heap.alloc_task(
                        TypeId::TASK,
                        TaskState::Completed,
                        ManagedValue::Null,
                        None,
                    )?;
                    current_frame_mut(call_stack)?.push(Value::ObjectRef(task_ref))?;
                    return Ok(true);
                }

                let task_ref = self.state.heap.alloc_task(
                    TypeId::TASK,
                    TaskState::Pending,
                    ManagedValue::Null,
                    None,
                )?;
                self.threads.register_task(task_ref);
                let worker_tid = self.thread_ids.allocate()?;
                self.state.active_worker_threads =
                    self.state.active_worker_threads.saturating_add(1);
                self.state
                    .pinned_worker_roots
                    .insert(worker_tid, vec![ws_ref, task_ref]);
                current_frame_mut(call_stack)?.push(Value::ObjectRef(task_ref))?;
                self.pending_step_override = Some(StepOutcome::SpawnWsOp {
                    worker_tid,
                    ws_ref,
                    task_ref,
                    op: WsAsyncOp::Close {
                        ws_id: conn_id,
                        close_status,
                        description,
                        wait_for_peer_close: wait_for_peer_close
                            && state != WS_STATE_CLOSE_RECEIVED,
                    },
                });
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    pub(super) fn dispose_client_websocket_locked(&mut self, ws_ref: GcRef) -> Result<()> {
        let ws_id_opt = match self.state.heap.get_mut(ws_ref)? {
            HeapObject::ClientWebSocket {
                state,
                ws_id,
                disposed,
                ..
            } => {
                *disposed = true;
                if *state != WS_STATE_CLOSED && *state != WS_STATE_ABORTED {
                    *state = WS_STATE_CLOSED;
                }
                ws_id.take()
            }
            _ => None,
        };
        if let Some(id) = ws_id_opt {
            self.threads.close_ws_connection(id);
        }
        Ok(())
    }
}

impl<'a, 'scope, 'env> ThreadRunner<'a, 'scope, 'env>
where
    'a: 'env,
    'env: 'scope,
{
    #[allow(clippy::too_many_lines)]
    pub(super) fn spawn_ws_op(
        &self,
        worker_tid: ManagedThreadId,
        ws_ref: GcRef,
        task_ref: GcRef,
        op: WsAsyncOp,
    ) {
        let pes = self.pes;
        let metadatas = self.metadatas;
        let config = self.config;
        let shared = Arc::clone(&self.shared);
        let monitors = self.monitors.clone();
        let thread_ids = Arc::clone(&self.thread_ids);
        let threads = Arc::clone(&self.threads);
        let scope = self.scope;

        scope.spawn(move || {
            enum WsCompletion {
                Connected(u64),
                Sent,
                Received {
                    arr_ref: Option<GcRef>,
                    offset: usize,
                    outcome: forge_corelib::WsReceiveOutcome,
                },
                Closed {
                    new_state: i32,
                    close_status: Option<i32>,
                    close_desc: Option<String>,
                    drop_conn_id: Option<u64>,
                },
                Failed {
                    abort_socket: bool,
                    message: String,
                },
            }

            let completion = match op {
                WsAsyncOp::Connect {
                    host,
                    port,
                    path_and_query,
                } => match WsClientConnection::connect_loopback(&host, port, &path_and_query) {
                    Ok(conn) => WsCompletion::Connected(threads.register_ws_connection(conn)),
                    Err(msg) => WsCompletion::Failed {
                        abort_socket: true,
                        message: msg,
                    },
                },
                WsAsyncOp::Send {
                    ws_id,
                    data,
                    message_type,
                    end_of_message,
                } => {
                    if let Some(conn_arc) = threads.get_ws_connection(ws_id) {
                        let res = lock_unpoisoned(&conn_arc).send_data(
                            &data,
                            message_type,
                            end_of_message,
                        );
                        match res {
                            Ok(()) => WsCompletion::Sent,
                            Err(msg) => WsCompletion::Failed {
                                abort_socket: false,
                                message: msg,
                            },
                        }
                    } else {
                        WsCompletion::Failed {
                            abort_socket: false,
                            message: String::from("WebSocket connection is closed."),
                        }
                    }
                }
                WsAsyncOp::Receive {
                    ws_id,
                    arr_ref,
                    offset,
                    count,
                } => {
                    if let Some(conn_arc) = threads.get_ws_connection(ws_id) {
                        let res = lock_unpoisoned(&conn_arc).receive(count);
                        match res {
                            Ok(outcome) => WsCompletion::Received {
                                arr_ref,
                                offset,
                                outcome,
                            },
                            Err(msg) => WsCompletion::Failed {
                                abort_socket: false,
                                message: msg,
                            },
                        }
                    } else {
                        WsCompletion::Failed {
                            abort_socket: false,
                            message: String::from("WebSocket connection is closed."),
                        }
                    }
                }
                WsAsyncOp::Close {
                    ws_id,
                    close_status,
                    description,
                    wait_for_peer_close,
                } => {
                    if let Some(conn_arc) = threads.get_ws_connection(ws_id) {
                        let mut conn = lock_unpoisoned(&conn_arc);
                        match conn.send_close(close_status, description.as_deref()) {
                            Ok(()) => {
                                if wait_for_peer_close {
                                    // Read until peer Close handshake completes (or EOF).
                                    let mut peer_status = Some(close_status);
                                    let mut peer_desc = description;
                                    loop {
                                        match conn.receive(1024) {
                                            Ok(r) if r.message_type == WS_MSG_CLOSE => {
                                                if r.close_status.is_some() {
                                                    peer_status = r.close_status;
                                                }
                                                if r.close_status_description.is_some() {
                                                    peer_desc = r.close_status_description;
                                                }
                                                break;
                                            }
                                            Ok(_) => {}
                                            Err(_) => break,
                                        }
                                    }
                                    drop(conn);
                                    WsCompletion::Closed {
                                        new_state: WS_STATE_CLOSED,
                                        close_status: peer_status,
                                        close_desc: peer_desc,
                                        drop_conn_id: Some(ws_id),
                                    }
                                } else {
                                    drop(conn);
                                    WsCompletion::Closed {
                                        new_state: WS_STATE_CLOSE_SENT,
                                        close_status: Some(close_status),
                                        close_desc: description,
                                        drop_conn_id: None,
                                    }
                                }
                            }
                            Err(msg) => WsCompletion::Failed {
                                abort_socket: true,
                                message: msg,
                            },
                        }
                    } else {
                        WsCompletion::Closed {
                            new_state: WS_STATE_CLOSED,
                            close_status: Some(close_status),
                            close_desc: description,
                            drop_conn_id: None,
                        }
                    }
                }
            };

            let conts_to_spawn = {
                let mut state = lock_unpoisoned(&shared);
                let mut spawned = Vec::new();
                let settled_ok = match completion {
                    WsCompletion::Connected(id) => {
                        if let Ok(HeapObject::ClientWebSocket {
                            state: st, ws_id, ..
                        }) = state.heap.get_mut(ws_ref)
                        {
                            *st = WS_STATE_OPEN;
                            *ws_id = Some(id);
                        }
                        state
                            .heap
                            .try_complete_task(task_ref, ManagedValue::Null)
                            .unwrap_or(false)
                    }
                    WsCompletion::Sent => state
                        .heap
                        .try_complete_task(task_ref, ManagedValue::Null)
                        .unwrap_or(false),
                    WsCompletion::Received {
                        arr_ref,
                        offset,
                        outcome,
                    } => {
                        if let Some(a_ref) = arr_ref {
                            for (i, &byte) in outcome.payload.iter().enumerate() {
                                let _ = state.heap.set_array_element(
                                    a_ref,
                                    offset + i,
                                    ManagedValue::I32(i32::from(byte)),
                                );
                            }
                        }
                        if outcome.message_type == WS_MSG_CLOSE
                            && let Ok(HeapObject::ClientWebSocket {
                                state: st,
                                close_status,
                                close_status_description,
                                ..
                            }) = state.heap.get_mut(ws_ref)
                        {
                            *close_status = outcome.close_status;
                            close_status_description.clone_from(&outcome.close_status_description);
                            *st = if *st == WS_STATE_CLOSE_SENT {
                                WS_STATE_CLOSED
                            } else {
                                WS_STATE_CLOSE_RECEIVED
                            };
                        }
                        let count_i32 = i32::try_from(outcome.payload.len()).unwrap_or(i32::MAX);
                        match state.heap.alloc_web_socket_receive_result(
                            count_i32,
                            outcome.end_of_message,
                            outcome.message_type,
                            outcome.close_status,
                            outcome.close_status_description,
                        ) {
                            Ok(res_ref) => state
                                .heap
                                .try_complete_task(task_ref, ManagedValue::Object(res_ref))
                                .unwrap_or(false),
                            Err(err) => {
                                let state_mut = &mut *state;
                                allocate_exception(
                                    &mut state_mut.heap,
                                    &state_mut.types,
                                    TypeId::WEB_SOCKET_EXCEPTION,
                                    Some(&err.to_string()),
                                )
                                .and_then(|ex| state_mut.heap.try_fault_task(task_ref, ex))
                                .unwrap_or(false)
                            }
                        }
                    }
                    WsCompletion::Closed {
                        new_state,
                        close_status,
                        close_desc,
                        drop_conn_id,
                    } => {
                        if let Some(id) = drop_conn_id {
                            threads.close_ws_connection(id);
                        }
                        if let Ok(HeapObject::ClientWebSocket {
                            state: st,
                            close_status: cs,
                            close_status_description: cd,
                            ws_id,
                            ..
                        }) = state.heap.get_mut(ws_ref)
                        {
                            if *st == WS_STATE_CLOSE_RECEIVED || new_state == WS_STATE_CLOSED {
                                *st = WS_STATE_CLOSED;
                                if drop_conn_id.is_some() {
                                    *ws_id = None;
                                }
                            } else {
                                *st = new_state;
                            }
                            if cs.is_none() {
                                *cs = close_status;
                            }
                            if cd.is_none() {
                                *cd = close_desc;
                            }
                        }
                        state
                            .heap
                            .try_complete_task(task_ref, ManagedValue::Null)
                            .unwrap_or(false)
                    }
                    WsCompletion::Failed {
                        abort_socket,
                        message,
                    } => {
                        if abort_socket
                            && let Ok(HeapObject::ClientWebSocket { state: st, .. }) =
                                state.heap.get_mut(ws_ref)
                        {
                            *st = WS_STATE_ABORTED;
                        }
                        let state_mut = &mut *state;
                        allocate_exception(
                            &mut state_mut.heap,
                            &state_mut.types,
                            TypeId::WEB_SOCKET_EXCEPTION,
                            Some(&message),
                        )
                        .and_then(|ex| state_mut.heap.try_fault_task(task_ref, ex))
                        .unwrap_or(false)
                    }
                };

                if settled_ok
                    && let Ok(ready) =
                        state.settle_task_and_collect_continuations(task_ref, &threads, None)
                {
                    for cont in ready {
                        if let Ok(tid) = thread_ids.allocate() {
                            state.active_worker_threads =
                                state.active_worker_threads.saturating_add(1);
                            state
                                .pinned_worker_roots
                                .insert(tid, vec![cont.state_machine]);
                            spawned.push((tid, cont));
                        }
                    }
                }
                state.pinned_worker_roots.remove(&worker_tid);
                state.active_worker_threads = state.active_worker_threads.saturating_sub(1);
                spawned
            };

            if !conts_to_spawn.is_empty() {
                let spawner = ThreadRunner::new(
                    pes, metadatas, config, shared, monitors, thread_ids, threads, scope,
                    worker_tid,
                );
                spawner.spawn_continuations(conts_to_spawn);
            }
        });
    }
}

// ============================================================================
// 4. System.Collections.Concurrent.BlockingCollection<T>
// ============================================================================

impl StepExec<'_, '_> {
    #[allow(clippy::too_many_lines)]
    pub(super) fn execute_blocking_collection_method(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        method_name: &str,
        elem_ty: &ElementType,
        sig: &MethodSig,
    ) -> Result<bool> {
        match (method_name, sig.params.len()) {
            (
                "get_BoundedCapacity"
                | "get_Count"
                | "get_IsAddingCompleted"
                | "get_IsCompleted"
                | "ToArray",
                0,
            ) => {
                let (receiver, _) = pop_core_receiver_and_args(call_stack, 0)?;
                let outcome = self.run_corelib(call_stack, |ctx| {
                    dispatch_blocking_collection_sync_method(ctx, method_name, sig, receiver)
                })?;
                self.apply_corelib_outcome(call_stack, outcome)
            }
            ("CompleteAdding", 0) => {
                let recv = current_frame_mut(call_stack)?.pop()?;
                let Some(bc_ref) = self.expect_non_null_or_throw(
                    call_stack,
                    recv,
                    "BlockingCollection<T>.CompleteAdding",
                )?
                else {
                    return Ok(true);
                };
                let disposed = match self.state.heap.get_mut(bc_ref)? {
                    HeapObject::BlockingCollection {
                        adding_completed,
                        disposed,
                        ..
                    } => {
                        if *disposed {
                            true
                        } else {
                            *adding_completed = true;
                            false
                        }
                    }
                    _ => return Err(ForgeError::runtime(506, "expected BlockingCollection<T>")),
                };
                if disposed {
                    self.throw_builtin(call_stack, BuiltInExceptionKind::ObjectDisposedException)?;
                    return Ok(true);
                }
                self.threads.notify_blocking_collection(bc_ref);
                Ok(true)
            }
            ("Dispose", 0) => {
                let recv = current_frame_mut(call_stack)?.pop()?;
                let Some(bc_ref) = self.expect_non_null_or_throw(
                    call_stack,
                    recv,
                    "BlockingCollection<T>.Dispose",
                )?
                else {
                    return Ok(true);
                };
                self.dispose_blocking_collection_locked(bc_ref)?;
                Ok(true)
            }
            ("Add", 1 | 2) => {
                let (recv, args) = pop_core_receiver_and_args(call_stack, sig.params.len())?;
                let Some(bc_ref) = self.expect_non_null_or_throw(
                    call_stack,
                    Value::from_core_value(recv),
                    "BlockingCollection<T>.Add",
                )?
                else {
                    return Ok(true);
                };
                let item = args[0].into_managed(elem_ty)?;
                let (cts_ref, is_canceled) = if let Some(&ct) = args.get(1) {
                    let (src, canc, _) = inspect_cancellation_token(&self.state.heap, ct)?;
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
                match self.try_add_blocking_collection_fast(bc_ref, item)? {
                    Ok(true) => {
                        self.threads.notify_blocking_collection(bc_ref);
                        Ok(true)
                    }
                    Ok(false) => {
                        self.pending_step_override =
                            Some(StepOutcome::Block(BlockingAction::BlockingCollectionAdd {
                                bc_ref,
                                item,
                                cts_ref,
                                timeout_ms: None,
                                returns_bool: false,
                            }));
                        Ok(true)
                    }
                    Err(kind) => {
                        self.throw_builtin(call_stack, kind)?;
                        Ok(true)
                    }
                }
            }
            ("TryAdd", 1..=3) => {
                let (recv, args) = pop_core_receiver_and_args(call_stack, sig.params.len())?;
                let Some(bc_ref) = self.expect_non_null_or_throw(
                    call_stack,
                    Value::from_core_value(recv),
                    "BlockingCollection<T>.TryAdd",
                )?
                else {
                    return Ok(true);
                };
                let item = args[0].into_managed(elem_ty)?;
                let timeout_ms = if let Some(&t_arg) = args.get(1) {
                    extract_nullable_timeout_ms(
                        self.state,
                        Value::from_core_value(t_arg),
                        "BlockingCollection<T>.TryAdd",
                    )?
                } else {
                    Some(0)
                };
                let (cts_ref, is_canceled) = if let Some(&ct) = args.get(2) {
                    let (src, canc, _) = inspect_cancellation_token(&self.state.heap, ct)?;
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
                match self.try_add_blocking_collection_fast(bc_ref, item)? {
                    Ok(true) => {
                        self.threads.notify_blocking_collection(bc_ref);
                        current_frame_mut(call_stack)?.push(Value::I32(1))?;
                        Ok(true)
                    }
                    Ok(false) if timeout_ms == Some(0) => {
                        current_frame_mut(call_stack)?.push(Value::I32(0))?;
                        Ok(true)
                    }
                    Ok(false) => {
                        self.pending_step_override =
                            Some(StepOutcome::Block(BlockingAction::BlockingCollectionAdd {
                                bc_ref,
                                item,
                                cts_ref,
                                timeout_ms,
                                returns_bool: true,
                            }));
                        Ok(true)
                    }
                    Err(kind) => {
                        self.throw_builtin(call_stack, kind)?;
                        Ok(true)
                    }
                }
            }
            ("Take", 0 | 1) => {
                let (recv, args) = pop_core_receiver_and_args(call_stack, sig.params.len())?;
                let Some(bc_ref) = self.expect_non_null_or_throw(
                    call_stack,
                    Value::from_core_value(recv),
                    "BlockingCollection<T>.Take",
                )?
                else {
                    return Ok(true);
                };
                let (cts_ref, is_canceled) = if let Some(&ct) = args.first() {
                    let (src, canc, _) = inspect_cancellation_token(&self.state.heap, ct)?;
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
                match self.try_take_blocking_collection_fast(bc_ref)? {
                    Ok(Some(val)) => {
                        self.threads.notify_blocking_collection(bc_ref);
                        current_frame_mut(call_stack)?.push(Value::from_managed(val))?;
                        Ok(true)
                    }
                    Ok(None) => {
                        self.pending_step_override =
                            Some(StepOutcome::Block(BlockingAction::BlockingCollectionTake {
                                bc_ref,
                                elem_type: elem_ty.clone(),
                                cts_ref,
                                timeout_ms: None,
                                out_target: None,
                            }));
                        Ok(true)
                    }
                    Err(kind) => {
                        self.throw_builtin(call_stack, kind)?;
                        Ok(true)
                    }
                }
            }
            ("TryTake", 1..=3) => {
                let (recv, args) = pop_core_receiver_and_args(call_stack, sig.params.len())?;
                let Some(bc_ref) = self.expect_non_null_or_throw(
                    call_stack,
                    Value::from_core_value(recv),
                    "BlockingCollection<T>.TryTake",
                )?
                else {
                    return Ok(true);
                };
                let out_target = args[0].expect_byref("BlockingCollection<T>.TryTake(out T)")?;
                let timeout_ms = if let Some(&t_arg) = args.get(1) {
                    extract_nullable_timeout_ms(
                        self.state,
                        Value::from_core_value(t_arg),
                        "BlockingCollection<T>.TryTake",
                    )?
                } else {
                    Some(0)
                };
                let (cts_ref, is_canceled) = if let Some(&ct) = args.get(2) {
                    let (src, canc, _) = inspect_cancellation_token(&self.state.heap, ct)?;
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
                match self.try_take_blocking_collection_fast(bc_ref)? {
                    Ok(Some(val)) => {
                        self.threads.notify_blocking_collection(bc_ref);
                        self.write_managed_address(
                            call_stack,
                            Value::from_core_value(CoreValue::ByRef(out_target)),
                            Value::from_managed(val),
                            0,
                        )?;
                        current_frame_mut(call_stack)?.push(Value::I32(1))?;
                        Ok(true)
                    }
                    Ok(None) if timeout_ms == Some(0) => {
                        let def = default_value_for_element_type(elem_ty);
                        self.write_managed_address(
                            call_stack,
                            Value::from_core_value(CoreValue::ByRef(out_target)),
                            Value::from_managed(def),
                            0,
                        )?;
                        current_frame_mut(call_stack)?.push(Value::I32(0))?;
                        Ok(true)
                    }
                    Ok(None) => {
                        self.pending_step_override =
                            Some(StepOutcome::Block(BlockingAction::BlockingCollectionTake {
                                bc_ref,
                                elem_type: elem_ty.clone(),
                                cts_ref,
                                timeout_ms,
                                out_target: Some(out_target),
                            }));
                        Ok(true)
                    }
                    Err(BuiltInExceptionKind::InvalidOperationException) => {
                        // Completed & empty: TryTake returns false (does not throw!).
                        let def = default_value_for_element_type(elem_ty);
                        self.write_managed_address(
                            call_stack,
                            Value::from_core_value(CoreValue::ByRef(out_target)),
                            Value::from_managed(def),
                            0,
                        )?;
                        current_frame_mut(call_stack)?.push(Value::I32(0))?;
                        Ok(true)
                    }
                    Err(kind) => {
                        self.throw_builtin(call_stack, kind)?;
                        Ok(true)
                    }
                }
            }
            ("GetConsumingEnumerable", 0 | 1) => {
                let (recv, args) = pop_core_receiver_and_args(call_stack, sig.params.len())?;
                let Some(bc_ref) = self.expect_non_null_or_throw(
                    call_stack,
                    Value::from_core_value(recv),
                    "BlockingCollection<T>.GetConsumingEnumerable",
                )?
                else {
                    return Ok(true);
                };
                let (cts_ref, is_canceled, _) = if let Some(&ct) = args.first() {
                    inspect_cancellation_token(&self.state.heap, ct)?
                } else {
                    (None, false, false)
                };
                let always_canceled = is_canceled && cts_ref.is_none();
                let mut roots = vec![bc_ref];
                if let Some(c) = cts_ref {
                    roots.push(c);
                }
                self.maybe_collect_garbage(call_stack, &roots)?;
                let enum_ty = self
                    .state
                    .types
                    .instantiate_generic_type_by_id_in_assemblies(
                        TypeId::BLOCKING_COLLECTION_CONSUMING_ENUMERABLE,
                        vec![elem_ty.clone()],
                        self.metadatas,
                    )?;
                let wrapper = self
                    .state
                    .heap
                    .alloc_blocking_collection_consuming_enumerable(
                        enum_ty,
                        bc_ref,
                        cts_ref,
                        always_canceled,
                    )?;
                current_frame_mut(call_stack)?.push(Value::ObjectRef(wrapper))?;
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    pub(super) fn dispose_blocking_collection_locked(&mut self, bc_ref: GcRef) -> Result<()> {
        if let HeapObject::BlockingCollection { disposed, .. } = self.state.heap.get_mut(bc_ref)? {
            *disposed = true;
        }
        self.threads.notify_blocking_collection(bc_ref);
        Ok(())
    }

    fn try_add_blocking_collection_fast(
        &mut self,
        bc_ref: GcRef,
        item: ManagedValue,
    ) -> Result<core::result::Result<bool, BuiltInExceptionKind>> {
        match self.state.heap.get_mut(bc_ref)? {
            HeapObject::BlockingCollection {
                bounded_capacity,
                items,
                adding_completed,
                disposed,
                ..
            } => {
                if *disposed {
                    return Ok(Err(BuiltInExceptionKind::ObjectDisposedException));
                }
                if *adding_completed {
                    return Ok(Err(BuiltInExceptionKind::InvalidOperationException));
                }
                let has_room = *bounded_capacity < 0
                    || items.len() < usize::try_from(*bounded_capacity).unwrap_or(0);
                if has_room {
                    items.push_back(item);
                    Ok(Ok(true))
                } else {
                    Ok(Ok(false))
                }
            }
            _ => Err(ForgeError::runtime(506, "expected BlockingCollection<T>")),
        }
    }

    fn try_take_blocking_collection_fast(
        &mut self,
        bc_ref: GcRef,
    ) -> Result<core::result::Result<Option<ManagedValue>, BuiltInExceptionKind>> {
        match self.state.heap.get_mut(bc_ref)? {
            HeapObject::BlockingCollection {
                items,
                adding_completed,
                disposed,
                ..
            } => {
                if *disposed {
                    return Ok(Err(BuiltInExceptionKind::ObjectDisposedException));
                }
                if let Some(val) = items.pop_front() {
                    return Ok(Ok(Some(val)));
                }
                if *adding_completed {
                    return Ok(Err(BuiltInExceptionKind::InvalidOperationException));
                }
                Ok(Ok(None))
            }
            _ => Err(ForgeError::runtime(506, "expected BlockingCollection<T>")),
        }
    }

    pub(super) fn execute_blocking_collection_consuming_move_next(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        enum_ref: GcRef,
    ) -> Result<bool> {
        let (bc_ref, cts_ref, always_canceled) = match self.state.heap.enumerator(enum_ref)? {
            (
                _,
                EnumeratorKind::BlockingCollectionConsuming {
                    bc_ref,
                    cts_ref,
                    always_canceled,
                    ..
                },
            ) => (*bc_ref, *cts_ref, *always_canceled),
            _ => return Ok(false),
        };
        let is_canceled = always_canceled
            || cts_ref.is_some_and(|c| {
                matches!(
                    self.state.heap.get(c),
                    Ok(HeapObject::CancellationTokenSource { canceled: true, .. })
                )
            });
        if is_canceled {
            self.throw_builtin(call_stack, BuiltInExceptionKind::OperationCanceledException)?;
            return Ok(true);
        }
        match self.try_take_blocking_collection_fast(bc_ref)? {
            Ok(Some(val)) => {
                self.threads.notify_blocking_collection(bc_ref);
                if let (_, EnumeratorKind::BlockingCollectionConsuming { current, .. }) =
                    self.state.heap.enumerator_mut(enum_ref)?
                {
                    *current = val;
                }
                current_frame_mut(call_stack)?.push(Value::I32(1))?;
                Ok(true)
            }
            Ok(None) => {
                self.pending_step_override = Some(StepOutcome::Block(
                    BlockingAction::BlockingCollectionConsumingMoveNext {
                        enum_ref,
                        bc_ref,
                        cts_ref,
                    },
                ));
                Ok(true)
            }
            Err(BuiltInExceptionKind::InvalidOperationException) => {
                // Completed & empty: end of consuming enumeration!
                current_frame_mut(call_stack)?.push(Value::I32(0))?;
                Ok(true)
            }
            Err(kind) => {
                self.throw_builtin(call_stack, kind)?;
                Ok(true)
            }
        }
    }
}

impl<'a, 'scope, 'env> ThreadRunner<'a, 'scope, 'env>
where
    'a: 'env,
    'env: 'scope,
{
    pub(super) fn perform_blocking_collection_add(
        &mut self,
        bc_ref: GcRef,
        item: ManagedValue,
        cts_ref: Option<GcRef>,
        timeout_ms: Option<i32>,
        returns_bool: bool,
    ) -> Result<()> {
        let deadline = timeout_ms.and_then(|ms| {
            if ms < 0 {
                None
            } else {
                Some(Instant::now() + Duration::from_millis(u64::try_from(ms).unwrap_or(0)))
            }
        });
        let epoch = self.threads.blocking_collection_epoch(bc_ref);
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
                if is_canceled {
                    drop(state);
                    return self.throw_builtin_under_lock(
                        BuiltInExceptionKind::OperationCanceledException,
                        None,
                    );
                }
                let outcome = match state.heap.get_mut(bc_ref)? {
                    HeapObject::BlockingCollection {
                        bounded_capacity,
                        items,
                        adding_completed,
                        disposed,
                        ..
                    } => {
                        if *disposed {
                            Err(BuiltInExceptionKind::ObjectDisposedException)
                        } else if *adding_completed {
                            Err(BuiltInExceptionKind::InvalidOperationException)
                        } else if *bounded_capacity < 0
                            || items.len() < usize::try_from(*bounded_capacity).unwrap_or(0)
                        {
                            items.push_back(item);
                            Ok(true)
                        } else {
                            Ok(false)
                        }
                    }
                    _ => return Err(ForgeError::runtime(506, "expected BlockingCollection<T>")),
                };
                match outcome {
                    Ok(true) => {
                        self.threads.notify_blocking_collection(bc_ref);
                        if returns_bool {
                            current_frame_mut(&mut self.call_stack)?.push(Value::I32(1))?;
                        }
                        return Ok(());
                    }
                    Err(kind) => {
                        drop(state);
                        return self.throw_builtin_under_lock(kind, None);
                    }
                    Ok(false) => {}
                }
            }
            if self.threads.is_shutdown() {
                if returns_bool {
                    current_frame_mut(&mut self.call_stack)?.push(Value::I32(0))?;
                }
                return Ok(());
            }
            let mut park_roots = vec![bc_ref];
            if let ManagedValue::Object(r) = item {
                park_roots.push(r);
            }
            if let Some(cts) = cts_ref {
                park_roots.push(cts);
            }
            if !self.run_parked(&park_roots, || epoch.wait_change(observed, deadline)) {
                if returns_bool {
                    current_frame_mut(&mut self.call_stack)?.push(Value::I32(0))?;
                }
                return Ok(());
            }
        }
    }

    #[allow(clippy::too_many_lines)]
    pub(super) fn perform_blocking_collection_take(
        &mut self,
        bc_ref: GcRef,
        elem_type: &ElementType,
        cts_ref: Option<GcRef>,
        timeout_ms: Option<i32>,
        out_target: Option<ByRefTarget>,
    ) -> Result<()> {
        let deadline = timeout_ms.and_then(|ms| {
            if ms < 0 {
                None
            } else {
                Some(Instant::now() + Duration::from_millis(u64::try_from(ms).unwrap_or(0)))
            }
        });
        let epoch = self.threads.blocking_collection_epoch(bc_ref);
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
                if is_canceled {
                    drop(state);
                    return self.throw_builtin_under_lock(
                        BuiltInExceptionKind::OperationCanceledException,
                        None,
                    );
                }
                let outcome = match state.heap.get_mut(bc_ref)? {
                    HeapObject::BlockingCollection {
                        items,
                        adding_completed,
                        disposed,
                        ..
                    } => {
                        if *disposed {
                            Err(BuiltInExceptionKind::ObjectDisposedException)
                        } else if let Some(val) = items.pop_front() {
                            Ok(Some(val))
                        } else if *adding_completed {
                            Err(BuiltInExceptionKind::InvalidOperationException)
                        } else {
                            Ok(None)
                        }
                    }
                    _ => return Err(ForgeError::runtime(506, "expected BlockingCollection<T>")),
                };
                match outcome {
                    Ok(Some(val)) => {
                        self.threads.notify_blocking_collection(bc_ref);
                        if let Some(target) = out_target {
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
                            exec.write_managed_address(
                                &mut self.call_stack,
                                Value::from_core_value(CoreValue::ByRef(target)),
                                Value::from_managed(val),
                                0,
                            )?;
                            current_frame_mut(&mut self.call_stack)?.push(Value::I32(1))?;
                        } else {
                            current_frame_mut(&mut self.call_stack)?
                                .push(Value::from_managed(val))?;
                        }
                        return Ok(());
                    }
                    Err(BuiltInExceptionKind::InvalidOperationException) => {
                        if let Some(target) = out_target {
                            let def = default_value_for_element_type(elem_type);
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
                            exec.write_managed_address(
                                &mut self.call_stack,
                                Value::from_core_value(CoreValue::ByRef(target)),
                                Value::from_managed(def),
                                0,
                            )?;
                            current_frame_mut(&mut self.call_stack)?.push(Value::I32(0))?;
                            return Ok(());
                        }
                        drop(state);
                        return self.throw_builtin_under_lock(
                            BuiltInExceptionKind::InvalidOperationException,
                            None,
                        );
                    }
                    Err(kind) => {
                        drop(state);
                        return self.throw_builtin_under_lock(kind, None);
                    }
                    Ok(None) => {}
                }
            }
            let mut park_roots = vec![bc_ref];
            if let Some(cts) = cts_ref {
                park_roots.push(cts);
            }
            if let Some(
                ByRefTarget::Field(r, _)
                | ByRefTarget::ArrayElem(r, _)
                | ByRefTarget::StringChar(r, _),
            ) = out_target
            {
                park_roots.push(r);
            }
            if self.threads.is_shutdown()
                || !self.run_parked(&park_roots, || epoch.wait_change(observed, deadline))
            {
                if let Some(target) = out_target {
                    let def = default_value_for_element_type(elem_type);
                    let mut state = lock_unpoisoned(&self.shared);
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
                    exec.write_managed_address(
                        &mut self.call_stack,
                        Value::from_core_value(CoreValue::ByRef(target)),
                        Value::from_managed(def),
                        0,
                    )?;
                    current_frame_mut(&mut self.call_stack)?.push(Value::I32(0))?;
                }
                return Ok(());
            }
        }
    }

    pub(super) fn perform_blocking_collection_consuming_move_next(
        &mut self,
        enum_ref: GcRef,
        bc_ref: GcRef,
        cts_ref: Option<GcRef>,
    ) -> Result<()> {
        let epoch = self.threads.blocking_collection_epoch(bc_ref);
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
                if is_canceled {
                    drop(state);
                    return self.throw_builtin_under_lock(
                        BuiltInExceptionKind::OperationCanceledException,
                        None,
                    );
                }
                let outcome = match state.heap.get_mut(bc_ref)? {
                    HeapObject::BlockingCollection {
                        items,
                        adding_completed,
                        disposed,
                        ..
                    } => {
                        if *disposed {
                            Err(BuiltInExceptionKind::ObjectDisposedException)
                        } else if let Some(val) = items.pop_front() {
                            Ok(Some(val))
                        } else if *adding_completed {
                            Err(BuiltInExceptionKind::InvalidOperationException)
                        } else {
                            Ok(None)
                        }
                    }
                    _ => return Err(ForgeError::runtime(506, "expected BlockingCollection<T>")),
                };
                match outcome {
                    Ok(Some(val)) => {
                        self.threads.notify_blocking_collection(bc_ref);
                        if let (_, EnumeratorKind::BlockingCollectionConsuming { current, .. }) =
                            state.heap.enumerator_mut(enum_ref)?
                        {
                            *current = val;
                        }
                        current_frame_mut(&mut self.call_stack)?.push(Value::I32(1))?;
                        return Ok(());
                    }
                    Err(BuiltInExceptionKind::InvalidOperationException) => {
                        current_frame_mut(&mut self.call_stack)?.push(Value::I32(0))?;
                        return Ok(());
                    }
                    Err(kind) => {
                        drop(state);
                        return self.throw_builtin_under_lock(kind, None);
                    }
                    Ok(None) => {}
                }
            }
            if self.threads.is_shutdown() {
                current_frame_mut(&mut self.call_stack)?.push(Value::I32(0))?;
                return Ok(());
            }
            let mut park_roots = vec![enum_ref, bc_ref];
            if let Some(cts) = cts_ref {
                park_roots.push(cts);
            }
            let _ = self.run_parked(&park_roots, || epoch.wait_change(observed, None));
        }
    }
}
