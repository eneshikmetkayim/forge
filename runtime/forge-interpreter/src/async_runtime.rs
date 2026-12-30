//! Modern `.NET 10` Async & Concurrency Primitives runtime implementation for
//! `forge-interpreter` (`Phase 16A`):
//!
//! - `System.Threading.CancellationTokenSource`, `CancellationToken`, and
//!   `CancellationTokenRegistration` (including `CancelAfter`, `CreateLinkedTokenSource`,
//!   LIFO `Register` callbacks, and `Dispose`).
//! - `System.Threading.Tasks.TaskCompletionSource` / `TaskCompletionSource<T>`,
//!   `Task.Delay`, `Task.WhenAny`, and unified task settlement / continuation dispatch.
//! - `System.Threading.SemaphoreSlim` (multi-threaded `Wait` / `WaitAsync` / `Release` /
//!   `Dispose` with epoch-based `Condvar` wakeup and `SemaphoreFullException`).
//! - `System.Threading.Channels.Channel<T>`, `ChannelReader<T>`, and `ChannelWriter<T>`
//!   (bounded backpressure & unbounded async producer-consumer pipelines with GC-rooted
//!   buffers and waiter tasks).

use std::collections::VecDeque;
use std::sync::Arc;
use std::time::{Duration, Instant};

use forge_corelib::{
    CoreValue, append_bytes_to_pipe_uncommitted, dispatch_pipe_writer_buffer_method,
    extract_memory_bytes_heap, inspect_cancellation_token, read_sequence_position_heap,
};
use forge_cts::default_value_for_element_type;
use forge_eh::{BuiltInExceptionKind, allocate_exception};
use forge_foundation::{ForgeError, Result};
use forge_gc::{
    ArrayElementKind, ArrayStorage, GcRef, HeapObject, ManagedValue, SpanBacking, TaskState, TypeId,
};
use forge_metadata::{ElementType, MethodSig};
use forge_threading::ManagedThreadId;

use super::{
    BlockingAction, CallFrame, PendingContinuation, SharedRuntimeState, StepExec, StepOutcome,
    ThreadRegistry, ThreadRunner, current_frame_mut, element_type_to_array_kind_in_table_multi,
    lock_unpoisoned, pop_core_args, pop_core_receiver_and_args,
};
use crate::heap::Value;
use crate::threading::SignalEpoch;

/// Converts a managed `System.TimeSpan` (`ObjectRef`) or `int` milliseconds stack value
/// into signed milliseconds (`-1` for `Timeout.Infinite`).
fn extract_delay_millis_from_value(
    state: &SharedRuntimeState,
    val: Value,
    context: &str,
) -> Result<i64> {
    match val {
        Value::I32(ms) => Ok(i64::from(ms)),
        Value::ObjectRef(r) => match state.heap.get(r)? {
            HeapObject::TimeSpan { ticks } => Ok(*ticks / 10_000),
            other => Err(ForgeError::runtime(
                509,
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

fn validate_delay_millis(ms: i64) -> Option<i32> {
    if ms < -1 || ms > i64::from(i32::MAX) {
        None
    } else {
        i32::try_from(ms).ok()
    }
}

fn extract_task_list_from_arg(
    state: &SharedRuntimeState,
    val: Value,
    context: &str,
) -> Result<Option<Vec<ManagedValue>>> {
    match val {
        Value::Null => Ok(None),
        Value::ObjectRef(r) => match state.heap.get(r)? {
            HeapObject::Array { elements, .. } => Ok(Some(elements.to_managed_vec())),
            HeapObject::List { items, .. } => Ok(Some(items.clone())),
            HeapObject::Span {
                backing,
                offset,
                length,
                ..
            } => match *backing {
                SpanBacking::Empty => Ok(Some(Vec::new())),
                SpanBacking::Array(arr_ref) => match state.heap.get(arr_ref)? {
                    HeapObject::Array { elements, .. } => {
                        let end = offset.saturating_add(*length).min(elements.len());
                        Ok(Some(elements.slice_to_managed_vec(*offset, end)))
                    }
                    other => Err(ForgeError::runtime(
                        509,
                        format!(
                            "{context} span backing was not an array: {}",
                            other.runtime_type_id()
                        ),
                    )),
                },
                SpanBacking::String(_) => Err(ForgeError::runtime(
                    509,
                    format!("{context} expected Task collection, found string span"),
                )),
            },
            other => Err(ForgeError::runtime(
                509,
                format!(
                    "{context} expected Task[], List<Task>, or ReadOnlySpan<Task>, found type {}",
                    other.runtime_type_id()
                ),
            )),
        },
        other => Err(ForgeError::runtime(
            509,
            format!("{context} expected Task collection, found {other}"),
        )),
    }
}

impl SharedRuntimeState {
    /// Notifies `ThreadRegistry` latches for `task_ref`, cascades any `Task.WhenAny`
    /// combinators waiting on `task_ref`, and returns all `PendingContinuation`s ready to
    /// resume. MUST be called while holding the Level 1 `SharedRuntimeState` lock.
    pub(super) fn settle_task_and_collect_continuations(
        &mut self,
        task_ref: GcRef,
        threads: &ThreadRegistry,
        host_error: Option<String>,
    ) -> Result<Vec<PendingContinuation>> {
        threads.complete_task(task_ref, host_error);
        let mut queue = VecDeque::new();
        queue.push_back(task_ref);
        let mut ready = Vec::new();

        while let Some(settled) = queue.pop_front() {
            if let Some(conts) = self.pending_continuations.remove(&settled) {
                ready.extend(conts);
            }
            if let Some(when_any_list) = self.when_any_waiters.remove(&settled) {
                for wa_ref in when_any_list {
                    if self
                        .heap
                        .try_complete_task(wa_ref, ManagedValue::Object(settled))?
                    {
                        threads.complete_task(wa_ref, None);
                        queue.push_back(wa_ref);
                    }
                }
            }
        }
        Ok(ready)
    }

    /// Cancels `root_cts` and all transitively linked non-disposed child token sources,
    /// cancels any registered async cancel-waiter tasks (`Task.Delay`, `SemaphoreSlim.WaitAsync`,
    /// `Channel` async operations), notifies `ThreadRegistry` wakeup epochs, and returns
    /// `(callback_delegates_in_execution_order, ready_continuations)`.
    pub(super) fn cancel_cts_tree_locked(
        &mut self,
        root_cts: GcRef,
        threads: &ThreadRegistry,
    ) -> Result<(Vec<GcRef>, Vec<PendingContinuation>)> {
        let mut queue = VecDeque::new();
        queue.push_back(root_cts);
        let mut callbacks_to_run = Vec::new();
        let mut ready_conts = Vec::new();

        while let Some(cts_ref) = queue.pop_front() {
            let (cbs, children, waiters) = match self.heap.get_mut(cts_ref)? {
                HeapObject::CancellationTokenSource {
                    canceled,
                    disposed,
                    timer_generation,
                    callbacks,
                    linked_children,
                    cancel_waiter_tasks,
                    ..
                } => {
                    if *canceled || *disposed {
                        continue;
                    }
                    *canceled = true;
                    *timer_generation = timer_generation.wrapping_add(1);
                    let cbs = core::mem::take(callbacks);
                    let children = core::mem::take(linked_children);
                    let waiters = core::mem::take(cancel_waiter_tasks);
                    (cbs, children, waiters)
                }
                _ => continue,
            };

            threads.notify_cts(cts_ref);

            // `.NET 10` executes CancellationToken.Register callbacks in LIFO order.
            for (_, cb_ref) in cbs.into_iter().rev() {
                callbacks_to_run.push(cb_ref);
            }

            for waiter_task in waiters {
                let is_pending = self
                    .heap
                    .task_info(waiter_task)
                    .is_ok_and(|(_, st, _, _)| st == TaskState::Pending);
                if is_pending {
                    let ex_ref = allocate_exception(
                        &mut self.heap,
                        &self.types,
                        TypeId::TASK_CANCELED_EXCEPTION,
                        Some(BuiltInExceptionKind::TaskCanceledException.default_message()),
                    )?;
                    if self.heap.try_cancel_task(waiter_task, Some(ex_ref))? {
                        let conts =
                            self.settle_task_and_collect_continuations(waiter_task, threads, None)?;
                        ready_conts.extend(conts);
                    }
                }
            }

            for child in children {
                queue.push_back(child);
            }
        }

        Ok((callbacks_to_run, ready_conts))
    }

    pub(super) fn dispose_cts_locked(
        &mut self,
        cts_ref: GcRef,
        threads: &ThreadRegistry,
    ) -> Result<()> {
        let parents = match self.heap.get_mut(cts_ref)? {
            HeapObject::CancellationTokenSource {
                disposed,
                timer_generation,
                callbacks,
                linked_parents,
                ..
            } => {
                if *disposed {
                    return Ok(());
                }
                *disposed = true;
                *timer_generation = timer_generation.wrapping_add(1);
                callbacks.clear();
                core::mem::take(linked_parents)
            }
            _ => return Ok(()),
        };
        threads.notify_cts(cts_ref);
        for parent in parents {
            if let Ok(HeapObject::CancellationTokenSource {
                linked_children, ..
            }) = self.heap.get_mut(parent)
            {
                linked_children.retain(|&c| c != cts_ref);
            }
        }
        Ok(())
    }

    pub(super) fn dispose_cts_registration_locked(&mut self, reg_ref: GcRef) -> Result<bool> {
        let (src, reg_id) = match self.heap.get_mut(reg_ref)? {
            HeapObject::CancellationTokenRegistration {
                source,
                registration_id,
            } => {
                let prev = (*source, *registration_id);
                *source = None;
                *registration_id = 0;
                prev
            }
            _ => return Ok(false),
        };
        let Some(cts_ref) = src else {
            return Ok(false);
        };
        if reg_id == 0 {
            return Ok(false);
        }
        if let Ok(HeapObject::CancellationTokenSource { callbacks, .. }) =
            self.heap.get_mut(cts_ref)
        {
            let before = callbacks.len();
            callbacks.retain(|&(id, _)| id != reg_id);
            return Ok(callbacks.len() != before);
        }
        Ok(false)
    }

    pub(super) fn register_cts_cancel_waiter(
        &mut self,
        cts_ref: GcRef,
        task_ref: GcRef,
    ) -> Result<()> {
        if let HeapObject::CancellationTokenSource {
            cancel_waiter_tasks,
            ..
        } = self.heap.get_mut(cts_ref)?
        {
            cancel_waiter_tasks.push(task_ref);
        }
        Ok(())
    }

    /// Ensures `state.heap` settles the `completion_task` and any remaining empty-channel
    /// readers when a completed channel has been completely drained.
    fn finalize_drained_channel_locked(
        &mut self,
        chan_ref: GcRef,
        threads: &ThreadRegistry,
    ) -> Result<Vec<PendingContinuation>> {
        let (should_finalize, comp_task, comp_err, readers, wait_readers) =
            match self.heap.get_mut(chan_ref)? {
                HeapObject::Channel {
                    completed,
                    buffer,
                    completion_task,
                    completion_error,
                    pending_readers,
                    pending_wait_to_read,
                    ..
                } => {
                    if !*completed || !buffer.is_empty() {
                        return Ok(Vec::new());
                    }
                    let readers: Vec<GcRef> = pending_readers.drain(..).collect();
                    let wtr: Vec<GcRef> = pending_wait_to_read.drain(..).collect();
                    (true, *completion_task, *completion_error, readers, wtr)
                }
                _ => return Ok(Vec::new()),
            };

        if !should_finalize {
            return Ok(Vec::new());
        }

        let mut ready = Vec::new();
        for read_task in readers {
            let is_pending = self
                .heap
                .task_info(read_task)
                .is_ok_and(|(_, st, _, _)| st == TaskState::Pending);
            if is_pending {
                let ex_ref = match comp_err {
                    Some(ex) => ex,
                    None => allocate_exception(
                        &mut self.heap,
                        &self.types,
                        TypeId::CHANNEL_CLOSED_EXCEPTION,
                        Some(BuiltInExceptionKind::ChannelClosedException.default_message()),
                    )?,
                };
                if self.heap.try_fault_task(read_task, ex_ref)? {
                    ready.extend(
                        self.settle_task_and_collect_continuations(read_task, threads, None)?,
                    );
                }
            }
        }

        for wtr_task in wait_readers {
            let is_pending = self
                .heap
                .task_info(wtr_task)
                .is_ok_and(|(_, st, _, _)| st == TaskState::Pending);
            if is_pending {
                let transitioned = match comp_err {
                    Some(ex) => self.heap.try_fault_task(wtr_task, ex)?,
                    None => self
                        .heap
                        .try_complete_task(wtr_task, ManagedValue::Bool(false))?,
                };
                if transitioned {
                    ready.extend(
                        self.settle_task_and_collect_continuations(wtr_task, threads, None)?,
                    );
                }
            }
        }

        let comp_transitioned = match comp_err {
            Some(ex) => self.heap.try_fault_task(comp_task, ex)?,
            None => self.heap.try_complete_task(comp_task, ManagedValue::Null)?,
        };
        if comp_transitioned {
            ready.extend(self.settle_task_and_collect_continuations(comp_task, threads, None)?);
        }

        Ok(ready)
    }
}

impl<'a, 'scope, 'env> ThreadRunner<'a, 'scope, 'env>
where
    'a: 'env,
    'env: 'scope,
{
    pub(super) fn spawn_continuations(&self, conts: Vec<(ManagedThreadId, PendingContinuation)>) {
        for (worker_tid, cont) in conts {
            let pes = self.pes;
            let metadatas = self.metadatas;
            let config = self.config;
            let shared = Arc::clone(&self.shared);
            let monitors = self.monitors.clone();
            let thread_ids = Arc::clone(&self.thread_ids);
            let threads = Arc::clone(&self.threads);
            let scope = self.scope;

            scope.spawn(move || {
                let mut worker = ThreadRunner::new(
                    pes,
                    metadatas,
                    config,
                    Arc::clone(&shared),
                    monitors,
                    thread_ids,
                    Arc::clone(&threads),
                    scope,
                    worker_tid,
                );
                let frame_res = {
                    let mut state = lock_unpoisoned(&shared);
                    let mut exec = StepExec::new(
                        pes,
                        metadatas,
                        config,
                        &mut state,
                        &worker.monitors,
                        &worker.thread_ids,
                        &worker.threads,
                        worker_tid,
                        &mut worker.unwind_stack,
                        &mut worker.pending_constrained,
                        &mut worker.unhandled_exception,
                        None,
                    );
                    let res = exec.prepare_frame_with_generics(
                        cont.move_next_token,
                        vec![Value::ObjectRef(cont.state_machine)],
                        cont.type_args,
                        Vec::new(),
                    );
                    if let Ok(ref frame) = res {
                        let entry = state.pinned_worker_roots.entry(worker_tid).or_default();
                        frame.collect_roots(entry);
                    }
                    res
                };
                match frame_res {
                    Ok(frame) => {
                        worker.call_stack.push(frame);
                        if let Err(err) = worker.run_loop(None, None) {
                            threads.fail_all_pending_tasks(&format!(
                                "async continuation host error: {err}"
                            ));
                        }
                    }
                    Err(err) => {
                        threads.fail_all_pending_tasks(&format!(
                            "async continuation frame setup error: {err}"
                        ));
                    }
                }
                let mut state = lock_unpoisoned(&shared);
                state.pinned_worker_roots.remove(&worker_tid);
                state.active_worker_threads = state.active_worker_threads.saturating_sub(1);
                state.release_thread_cctors(worker_tid, &threads);
            });
        }
    }

    pub(super) fn spawn_task_delay(
        &self,
        worker_tid: ManagedThreadId,
        task_ref: GcRef,
        millis: Option<u64>,
        cts_ref: Option<GcRef>,
        timer_id: u64,
        delay_epoch: Arc<SignalEpoch>,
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
            let deadline = millis.map(|ms| Instant::now() + Duration::from_millis(ms));
            let observed = delay_epoch.snapshot();

            // Check if already canceled or shut down before waiting.
            let already_done = threads.is_shutdown() || {
                let state = lock_unpoisoned(&shared);
                let task_settled = state
                    .heap
                    .task_info(task_ref)
                    .is_ok_and(|(_, st, _, _)| st != TaskState::Pending);
                let cts_canceled = cts_ref.is_some_and(|c| {
                    matches!(
                        state.heap.get(c),
                        Ok(HeapObject::CancellationTokenSource { canceled: true, .. })
                    )
                });
                task_settled || cts_canceled
            };

            if !already_done {
                let _ = delay_epoch.wait_change(observed, deadline);
            }
            threads.unregister_timer_epoch(timer_id);

            let conts_to_spawn = {
                let mut state = lock_unpoisoned(&shared);
                let mut spawned = Vec::new();
                if !threads.is_shutdown() {
                    let is_pending = state
                        .heap
                        .task_info(task_ref)
                        .is_ok_and(|(_, st, _, _)| st == TaskState::Pending);
                    if is_pending {
                        let cts_canceled = cts_ref.is_some_and(|c| {
                            matches!(
                                state.heap.get(c),
                                Ok(HeapObject::CancellationTokenSource { canceled: true, .. })
                            )
                        });
                        let state_mut = &mut *state;
                        let transitioned = if cts_canceled {
                            allocate_exception(
                                &mut state_mut.heap,
                                &state_mut.types,
                                TypeId::TASK_CANCELED_EXCEPTION,
                                Some(BuiltInExceptionKind::TaskCanceledException.default_message()),
                            )
                            .and_then(|ex| state_mut.heap.try_cancel_task(task_ref, Some(ex)))
                            .unwrap_or(false)
                        } else {
                            state_mut
                                .heap
                                .try_complete_task(task_ref, ManagedValue::Null)
                                .unwrap_or(false)
                        };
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

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    pub(super) fn spawn_cts_timer(
        &self,
        worker_tid: ManagedThreadId,
        cts_ref: GcRef,
        millis: u64,
        generation: u64,
        timer_id: u64,
        timer_epoch: Arc<SignalEpoch>,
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
            let deadline = Instant::now() + Duration::from_millis(millis);
            let observed = timer_epoch.snapshot();
            let should_wait = !threads.is_shutdown() && {
                let state = lock_unpoisoned(&shared);
                matches!(
                    state.heap.get(cts_ref),
                    Ok(HeapObject::CancellationTokenSource {
                        canceled: false,
                        disposed: false,
                        timer_generation,
                        ..
                    }) if *timer_generation == generation
                )
            };

            if should_wait {
                let _ = timer_epoch.wait_change(observed, Some(deadline));
            }
            threads.unregister_timer_epoch(timer_id);

            let (callbacks, conts_to_spawn) = {
                let mut state = lock_unpoisoned(&shared);
                let mut cbs = Vec::new();
                let mut spawned = Vec::new();
                let still_valid = !threads.is_shutdown()
                    && matches!(
                        state.heap.get(cts_ref),
                        Ok(HeapObject::CancellationTokenSource {
                            canceled: false,
                            disposed: false,
                            timer_generation,
                            ..
                        }) if *timer_generation == generation
                    );
                if still_valid
                    && let Ok((delegates, ready)) = state.cancel_cts_tree_locked(cts_ref, &threads)
                {
                    cbs = delegates;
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
                if cbs.is_empty() {
                    state.pinned_worker_roots.remove(&worker_tid);
                    state.active_worker_threads = state.active_worker_threads.saturating_sub(1);
                } else {
                    // Keep worker roots pinned while callbacks run.
                    state.pinned_worker_roots.insert(worker_tid, cbs.clone());
                }
                (cbs, spawned)
            };

            if !conts_to_spawn.is_empty() {
                let spawner = ThreadRunner::new(
                    pes,
                    metadatas,
                    config,
                    Arc::clone(&shared),
                    monitors.clone(),
                    Arc::clone(&thread_ids),
                    Arc::clone(&threads),
                    scope,
                    worker_tid,
                );
                spawner.spawn_continuations(conts_to_spawn);
            }

            if !callbacks.is_empty() {
                for cb_ref in callbacks {
                    let mut worker = ThreadRunner::new(
                        pes,
                        metadatas,
                        config,
                        Arc::clone(&shared),
                        monitors.clone(),
                        Arc::clone(&thread_ids),
                        Arc::clone(&threads),
                        scope,
                        worker_tid,
                    );
                    match worker.prepare_delegate_call(cb_ref) {
                        Ok(()) => {
                            if let Err(err) = worker.run_loop(None, None) {
                                threads.fail_all_pending_tasks(&format!(
                                    "cancellation callback host error: {err}"
                                ));
                            }
                        }
                        Err(err) => {
                            threads.fail_all_pending_tasks(&format!(
                                "cancellation callback setup error: {err}"
                            ));
                        }
                    }
                }
                let mut state = lock_unpoisoned(&shared);
                state.pinned_worker_roots.remove(&worker_tid);
                state.active_worker_threads = state.active_worker_threads.saturating_sub(1);
                state.release_thread_cctors(worker_tid, &threads);
            }
        });
    }

    #[allow(clippy::too_many_lines)]
    pub(super) fn perform_semaphore_wait(
        &mut self,
        sem_ref: GcRef,
        timeout_ms: Option<i32>,
        cts_ref: Option<GcRef>,
        returns_bool: bool,
    ) -> Result<()> {
        let deadline = timeout_ms.and_then(|ms| {
            if ms < 0 {
                None
            } else {
                Some(Instant::now() + Duration::from_millis(u64::try_from(ms).unwrap_or(0)))
            }
        });
        let sem_epoch = self.threads.semaphore_epoch(sem_ref);
        if let Some(cts) = cts_ref {
            self.threads.attach_cts_epoch(cts, Arc::clone(&sem_epoch));
        }

        loop {
            let observed = sem_epoch.snapshot();
            {
                let mut state = lock_unpoisoned(&self.shared);
                let is_canceled = cts_ref.is_some_and(|c| {
                    matches!(
                        state.heap.get(c),
                        Ok(HeapObject::CancellationTokenSource { canceled: true, .. })
                    )
                });
                let (disposed, acquired) = match state.heap.get_mut(sem_ref)? {
                    HeapObject::SemaphoreSlim {
                        current_count,
                        disposed,
                        ..
                    } => {
                        if *disposed {
                            (true, false)
                        } else if !is_canceled && *current_count > 0 {
                            *current_count -= 1;
                            (false, true)
                        } else {
                            (false, false)
                        }
                    }
                    other => {
                        return Err(ForgeError::runtime(
                            506,
                            format!(
                                "expected SemaphoreSlim in blocking wait, found type {}",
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
                if acquired {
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
            // Level 1 lock is dropped before blocking on Level 3 SignalEpoch!
            let mut park_roots = vec![sem_ref];
            if let Some(cts) = cts_ref {
                park_roots.push(cts);
            }
            let _ = self.run_parked(&park_roots, || sem_epoch.wait_change(observed, deadline));
        }
    }
}

impl StepExec<'_, '_> {
    pub(super) fn dispatch_settled_continuations(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        conts: Vec<PendingContinuation>,
        prefer_async: bool,
    ) -> Result<()> {
        if conts.is_empty() {
            return Ok(());
        }
        if !prefer_async
            && self.state.active_worker_threads == 0
            && call_stack.len() + conts.len() < self.config.max_call_depth / 2
        {
            for cont in conts.into_iter().rev() {
                let frame = self.prepare_frame_with_generics(
                    cont.move_next_token,
                    vec![Value::ObjectRef(cont.state_machine)],
                    cont.type_args,
                    Vec::new(),
                )?;
                call_stack.push(frame);
            }
            return Ok(());
        }

        let mut spawned = Vec::with_capacity(conts.len());
        for cont in conts {
            let worker_tid = self.thread_ids.allocate()?;
            self.state.active_worker_threads = self.state.active_worker_threads.saturating_add(1);
            self.state
                .pinned_worker_roots
                .insert(worker_tid, vec![cont.state_machine]);
            spawned.push((worker_tid, cont));
        }

        match &mut self.pending_step_override {
            Some(StepOutcome::SpawnContinuations(existing)) => existing.extend(spawned),
            None => {
                self.pending_step_override = Some(StepOutcome::SpawnContinuations(spawned));
            }
            _ => {
                // Rare: another StepOutcome is already pending; run inline fallback.
                for (worker_tid, cont) in spawned.into_iter().rev() {
                    self.state.pinned_worker_roots.remove(&worker_tid);
                    self.state.active_worker_threads =
                        self.state.active_worker_threads.saturating_sub(1);
                    let frame = self.prepare_frame_with_generics(
                        cont.move_next_token,
                        vec![Value::ObjectRef(cont.state_machine)],
                        cont.type_args,
                        Vec::new(),
                    )?;
                    call_stack.push(frame);
                }
            }
        }
        Ok(())
    }

    fn push_delegate_invocation_frame(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        del_ref: GcRef,
    ) -> Result<()> {
        let (_, target, method_handle) = self.state.heap.get_delegate(del_ref)?;
        let resolved = self
            .state
            .method_targets
            .get(usize::try_from(method_handle.raw()).unwrap_or(usize::MAX))
            .cloned()
            .ok_or_else(|| {
                ForgeError::runtime(
                    531,
                    format!("unresolved delegate target handle {method_handle}"),
                )
            })?;
        let mut frame_args = Vec::with_capacity(usize::from(target.is_some()));
        if let Some(t) = target {
            frame_args.push(Value::ObjectRef(t));
        }
        if call_stack.len() >= self.config.max_call_depth {
            return Err(ForgeError::runtime(
                514,
                format!(
                    "maximum call depth ({}) exceeded invoking cancellation callback",
                    self.config.max_call_depth
                ),
            ));
        }
        let frame = self.prepare_frame_with_generics(
            resolved.method_token,
            frame_args,
            resolved.type_args,
            resolved.method_args,
        )?;
        call_stack.push(frame);
        Ok(())
    }

    pub(super) fn resolve_ct_arg(
        &self,
        call_stack: &[CallFrame],
        val: Value,
        offset: usize,
    ) -> Result<(Option<GcRef>, bool, bool)> {
        let resolved = match val {
            Value::LocalRef(_)
            | Value::ArgRef(_)
            | Value::FrameLocalRef(_, _)
            | Value::FrameArgRef(_, _)
            | Value::FieldRef(_, _)
            | Value::StaticFieldRef(_, _)
            | Value::ArrayElemRef(_, _) => self.read_managed_address(call_stack, val, offset)?,
            other => other,
        };
        inspect_cancellation_token(&self.state.heap, resolved.to_core_value()?)
    }

    /// Dispatches `newobj` for `CancellationTokenSource`, `TaskCompletionSource`,
    /// `SemaphoreSlim`, `BoundedChannelOptions`, and `UnboundedChannelOptions`.
    #[allow(clippy::too_many_lines)]
    pub(super) fn try_dispatch_async_newobj(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        namespace: &str,
        type_name: &str,
        sig: &MethodSig,
        offset: usize,
    ) -> Result<bool> {
        match (namespace, type_name) {
            ("System.Threading", "CancellationTokenSource") => match sig.params.len() {
                0 => {
                    self.maybe_collect_garbage(call_stack, &[])?;
                    let cts_ref = self.state.heap.alloc_cancellation_token_source(false)?;
                    current_frame_mut(call_stack)?.push(Value::ObjectRef(cts_ref))?;
                    Ok(true)
                }
                1 => {
                    let delay_val = current_frame_mut(call_stack)?.pop()?;
                    let ms_i64 = extract_delay_millis_from_value(
                        self.state,
                        delay_val,
                        "CancellationTokenSource..ctor",
                    )?;
                    let Some(ms) = validate_delay_millis(ms_i64) else {
                        self.throw_builtin_with_message(
                                call_stack,
                                BuiltInExceptionKind::ArgumentOutOfRangeException,
                                Some("Specified argument was out of the range of valid values. (Parameter 'millisecondsDelay')"),
                            )?;
                        return Ok(true);
                    };
                    self.maybe_collect_garbage(call_stack, &[])?;
                    if ms == 0 {
                        let cts_ref = self.state.heap.alloc_cancellation_token_source(true)?;
                        current_frame_mut(call_stack)?.push(Value::ObjectRef(cts_ref))?;
                        return Ok(true);
                    }
                    let cts_ref = self.state.heap.alloc_cancellation_token_source(false)?;
                    current_frame_mut(call_stack)?.push(Value::ObjectRef(cts_ref))?;
                    if ms > 0 {
                        self.schedule_cts_timer(cts_ref, u64::try_from(ms).unwrap_or(0))?;
                    }
                    Ok(true)
                }
                _ => Ok(false),
            },
            ("System.Threading.Tasks", "TaskCompletionSource") => {
                // Accepts `.ctor()`, `.ctor(TaskCreationOptions)`, `.ctor(object)`,
                // `.ctor(object, TaskCreationOptions)`.
                let _ = pop_core_args(call_stack, sig.params.len())?;
                self.maybe_collect_garbage(call_stack, &[])?;
                let task_ref = self.state.heap.alloc_task(
                    TypeId::TASK,
                    TaskState::Pending,
                    ManagedValue::Null,
                    None,
                )?;
                let tcs_ref = self
                    .state
                    .heap
                    .alloc_task_completion_source(TypeId::TASK_COMPLETION_SOURCE, task_ref)?;
                current_frame_mut(call_stack)?.push(Value::ObjectRef(tcs_ref))?;
                Ok(true)
            }
            ("System.Threading", "SemaphoreSlim") => match sig.params.len() {
                1 => {
                    let initial = current_frame_mut(call_stack)?
                        .pop()?
                        .expect_i32("SemaphoreSlim..ctor(int)")?;
                    if initial < 0 {
                        self.throw_builtin_with_message(
                            call_stack,
                            BuiltInExceptionKind::ArgumentOutOfRangeException,
                            Some("The initialCount argument must be non-negative."),
                        )?;
                        return Ok(true);
                    }
                    self.maybe_collect_garbage(call_stack, &[])?;
                    let sem_ref = self.state.heap.alloc_semaphore_slim(initial, i32::MAX)?;
                    current_frame_mut(call_stack)?.push(Value::ObjectRef(sem_ref))?;
                    Ok(true)
                }
                2 => {
                    let (initial, max_count) = {
                        let frame = current_frame_mut(call_stack)?;
                        let max_c = frame.pop()?.expect_i32("SemaphoreSlim..ctor maxCount")?;
                        let init_c = frame
                            .pop()?
                            .expect_i32("SemaphoreSlim..ctor initialCount")?;
                        (init_c, max_c)
                    };
                    if initial < 0 || max_count <= 0 || initial > max_count {
                        self.throw_builtin_with_message(
                            call_stack,
                            BuiltInExceptionKind::ArgumentOutOfRangeException,
                            Some("The initialCount argument must be non-negative and less than or equal to the maximumCount."),
                        )?;
                        return Ok(true);
                    }
                    self.maybe_collect_garbage(call_stack, &[])?;
                    let sem_ref = self.state.heap.alloc_semaphore_slim(initial, max_count)?;
                    current_frame_mut(call_stack)?.push(Value::ObjectRef(sem_ref))?;
                    Ok(true)
                }
                _ => Ok(false),
            },
            ("System.Threading.Channels", "BoundedChannelOptions") if sig.params.len() == 1 => {
                let cap = current_frame_mut(call_stack)?
                    .pop()?
                    .expect_i32("BoundedChannelOptions..ctor(int)")?;
                if cap <= 0 {
                    self.throw_builtin_with_message(
                        call_stack,
                        BuiltInExceptionKind::ArgumentOutOfRangeException,
                        Some("Specified argument was out of the range of valid values. (Parameter 'capacity')"),
                    )?;
                    return Ok(true);
                }
                self.maybe_collect_garbage(call_stack, &[])?;
                let opt_ref = self.state.heap.alloc_instance(
                    TypeId::BOUNDED_CHANNEL_OPTIONS,
                    vec![ManagedValue::I32(cap)],
                )?;
                current_frame_mut(call_stack)?.push(Value::ObjectRef(opt_ref))?;
                Ok(true)
            }
            ("System.Threading.Channels", "UnboundedChannelOptions") if sig.params.is_empty() => {
                self.maybe_collect_garbage(call_stack, &[])?;
                let opt_ref = self
                    .state
                    .heap
                    .alloc_instance(TypeId::UNBOUNDED_CHANNEL_OPTIONS, Vec::new())?;
                current_frame_mut(call_stack)?.push(Value::ObjectRef(opt_ref))?;
                Ok(true)
            }
            _ => {
                let _ = offset;
                Ok(false)
            }
        }
    }

    fn schedule_cts_timer(&mut self, cts_ref: GcRef, millis: u64) -> Result<()> {
        let generation = match self.state.heap.get_mut(cts_ref)? {
            HeapObject::CancellationTokenSource {
                timer_generation, ..
            } => {
                *timer_generation = timer_generation.wrapping_add(1);
                *timer_generation
            }
            _ => return Ok(()),
        };
        let worker_tid = self.thread_ids.allocate()?;
        let (timer_id, timer_epoch) = self.threads.register_timer_epoch(Some(cts_ref));
        self.state.active_worker_threads = self.state.active_worker_threads.saturating_add(1);
        self.state
            .pinned_worker_roots
            .insert(worker_tid, vec![cts_ref]);
        self.pending_step_override = Some(StepOutcome::SpawnCtsTimer {
            worker_tid,
            cts_ref,
            millis,
            generation,
            timer_id,
            timer_epoch,
        });
        Ok(())
    }

    /// Dispatches `newobj` on generic `TaskCompletionSource<T>`.
    pub(super) fn execute_tcs_of_t_newobj(
        &mut self,
        call_stack: &mut [CallFrame],
        owner_type_id: TypeId,
        sig: &MethodSig,
    ) -> Result<()> {
        let _ = pop_core_args(call_stack, sig.params.len())?;
        let res_ty = self
            .state
            .types
            .get(owner_type_id)?
            .generic_type_args
            .first()
            .cloned()
            .unwrap_or(ElementType::Object);
        let closed_task_id = self
            .state
            .types
            .instantiate_generic_type_by_id_in_assemblies(
                TypeId::TASK_OF_T,
                vec![res_ty.clone()],
                self.metadatas,
            )?;
        let default_res = default_value_for_element_type(&res_ty);
        self.maybe_collect_garbage(call_stack, &[])?;
        let task_ref =
            self.state
                .heap
                .alloc_task(closed_task_id, TaskState::Pending, default_res, None)?;
        let tcs_ref = self
            .state
            .heap
            .alloc_task_completion_source(owner_type_id, task_ref)?;
        current_frame_mut(call_stack)?.push(Value::ObjectRef(tcs_ref))?;
        Ok(())
    }

    /// Dispatches instance methods on `TaskCompletionSource` and `TaskCompletionSource<T>`.
    #[allow(clippy::too_many_lines)]
    pub(super) fn execute_tcs_instance_method(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        method_name: &str,
        result_type: Option<&ElementType>,
        sig: &MethodSig,
    ) -> Result<bool> {
        let (receiver, core_args) = pop_core_receiver_and_args(call_stack, sig.params.len())?;
        let tcs_ref = match receiver {
            CoreValue::Null => {
                self.throw_builtin(call_stack, BuiltInExceptionKind::NullReferenceException)?;
                return Ok(true);
            }
            CoreValue::ObjectRef(r) => r,
            other => {
                return Err(ForgeError::runtime(
                    509,
                    format!("TaskCompletionSource expected object receiver, found {other}"),
                ));
            }
        };
        let (_, task_ref) = self.state.heap.task_completion_source_info(tcs_ref)?;

        match method_name {
            "get_Task" if sig.params.is_empty() => {
                current_frame_mut(call_stack)?.push(Value::ObjectRef(task_ref))?;
                Ok(true)
            }
            "SetResult" | "TrySetResult" => {
                let is_try = method_name == "TrySetResult";
                let managed = match result_type {
                    Some(res_ty) => core_args
                        .first()
                        .copied()
                        .ok_or_else(|| {
                            ForgeError::runtime(
                                511,
                                "TaskCompletionSource<T>.SetResult missing arg",
                            )
                        })?
                        .into_managed(res_ty)?,
                    None => ManagedValue::Null,
                };
                let ok = self.state.heap.try_complete_task(task_ref, managed)?;
                if ok {
                    if is_try {
                        current_frame_mut(call_stack)?.push(Value::I32(1))?;
                    }
                    let conts = self.state.settle_task_and_collect_continuations(
                        task_ref,
                        self.threads,
                        None,
                    )?;
                    self.dispatch_settled_continuations(call_stack, conts, false)?;
                } else if is_try {
                    current_frame_mut(call_stack)?.push(Value::I32(0))?;
                } else {
                    self.throw_builtin_with_message(
                        call_stack,
                        BuiltInExceptionKind::InvalidOperationException,
                        Some("An attempt was made to transition a task to a final state when it had already completed."),
                    )?;
                }
                Ok(true)
            }
            "SetException" | "TrySetException" if sig.params.len() == 1 => {
                let is_try = method_name == "TrySetException";
                let ex_arg = core_args.first().copied().unwrap_or(CoreValue::Null);
                let ex_ref = match ex_arg {
                    CoreValue::ObjectRef(r) => r,
                    CoreValue::Null => {
                        self.throw_builtin_with_message(
                            call_stack,
                            BuiltInExceptionKind::ArgumentNullException,
                            Some("Value cannot be null. (Parameter 'exception')"),
                        )?;
                        return Ok(true);
                    }
                    other => {
                        return Err(ForgeError::runtime(
                            509,
                            format!(
                                "TaskCompletionSource.SetException expected Exception, found {other}"
                            ),
                        ));
                    }
                };
                let ok = self.state.heap.try_fault_task(task_ref, ex_ref)?;
                if ok {
                    if is_try {
                        current_frame_mut(call_stack)?.push(Value::I32(1))?;
                    }
                    let conts = self.state.settle_task_and_collect_continuations(
                        task_ref,
                        self.threads,
                        None,
                    )?;
                    self.dispatch_settled_continuations(call_stack, conts, false)?;
                } else if is_try {
                    current_frame_mut(call_stack)?.push(Value::I32(0))?;
                } else {
                    self.throw_builtin_with_message(
                        call_stack,
                        BuiltInExceptionKind::InvalidOperationException,
                        Some("An attempt was made to transition a task to a final state when it had already completed."),
                    )?;
                }
                Ok(true)
            }
            "SetCanceled" | "TrySetCanceled" if sig.params.len() <= 1 => {
                let is_try = method_name == "TrySetCanceled";
                self.maybe_collect_garbage(call_stack, &[tcs_ref, task_ref])?;
                let ex_ref = allocate_exception(
                    &mut self.state.heap,
                    &self.state.types,
                    TypeId::TASK_CANCELED_EXCEPTION,
                    Some(BuiltInExceptionKind::TaskCanceledException.default_message()),
                )?;
                let ok = self.state.heap.try_cancel_task(task_ref, Some(ex_ref))?;
                if ok {
                    if is_try {
                        current_frame_mut(call_stack)?.push(Value::I32(1))?;
                    }
                    let conts = self.state.settle_task_and_collect_continuations(
                        task_ref,
                        self.threads,
                        None,
                    )?;
                    self.dispatch_settled_continuations(call_stack, conts, false)?;
                } else if is_try {
                    current_frame_mut(call_stack)?.push(Value::I32(0))?;
                } else {
                    self.throw_builtin_with_message(
                        call_stack,
                        BuiltInExceptionKind::InvalidOperationException,
                        Some("An attempt was made to transition a task to a final state when it had already completed."),
                    )?;
                }
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    /// Dispatches static methods on `CancellationTokenSource` (`CreateLinkedTokenSource`).
    pub(super) fn try_dispatch_cts_static(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        method_name: &str,
        sig: &MethodSig,
        offset: usize,
    ) -> Result<bool> {
        if method_name != "CreateLinkedTokenSource" {
            return Ok(false);
        }
        let mut raw_args = Vec::with_capacity(sig.params.len());
        {
            let frame = current_frame_mut(call_stack)?;
            for _ in 0..sig.params.len() {
                raw_args.push(frame.pop()?);
            }
        }
        raw_args.reverse();

        let mut token_vals = Vec::new();
        if raw_args.len() == 1 && matches!(sig.params.first(), Some(ElementType::SzArray(_))) {
            match raw_args[0] {
                Value::Null => {
                    self.throw_builtin_with_message(
                        call_stack,
                        BuiltInExceptionKind::ArgumentNullException,
                        Some("Value cannot be null. (Parameter 'tokens')"),
                    )?;
                    return Ok(true);
                }
                Value::ObjectRef(arr_ref) => {
                    if let HeapObject::Array { elements, .. } = self.state.heap.get(arr_ref)? {
                        for mv in elements.to_managed_vec() {
                            token_vals.push(Value::from_managed(mv));
                        }
                    }
                }
                other => {
                    return Err(ForgeError::runtime(
                        509,
                        format!(
                            "CreateLinkedTokenSource expected CancellationToken[], found {other}"
                        ),
                    ));
                }
            }
        } else {
            token_vals = raw_args;
        }

        let mut parents = Vec::new();
        let mut any_canceled = false;
        for tv in token_vals {
            let (src, canceled, _) = self.resolve_ct_arg(call_stack, tv, offset)?;
            if canceled {
                any_canceled = true;
            }
            if let Some(p) = src
                && !parents.contains(&p)
            {
                parents.push(p);
            }
        }

        self.maybe_collect_garbage(call_stack, &parents)?;
        let child_cts = self
            .state
            .heap
            .alloc_cancellation_token_source(any_canceled)?;
        if !any_canceled {
            for &p in &parents {
                if let Ok(HeapObject::CancellationTokenSource {
                    linked_children, ..
                }) = self.state.heap.get_mut(p)
                {
                    linked_children.push(child_cts);
                }
            }
            if let HeapObject::CancellationTokenSource { linked_parents, .. } =
                self.state.heap.get_mut(child_cts)?
            {
                *linked_parents = parents;
            }
        }
        current_frame_mut(call_stack)?.push(Value::ObjectRef(child_cts))?;
        Ok(true)
    }

    /// Dispatches instance methods on `CancellationTokenSource`, `CancellationToken.Register`,
    /// `CancellationTokenRegistration.Dispose`/`Unregister`, and `SemaphoreSlim`.
    #[allow(clippy::too_many_lines)]
    pub(super) fn try_dispatch_async_instance(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        namespace: &str,
        type_name: &str,
        method_name: &str,
        sig: &MethodSig,
        offset: usize,
    ) -> Result<bool> {
        match (namespace, type_name) {
            ("System.Threading", "CancellationTokenSource") => {
                let mut raw_args = Vec::with_capacity(sig.params.len());
                let receiver = {
                    let frame = current_frame_mut(call_stack)?;
                    for _ in 0..sig.params.len() {
                        raw_args.push(frame.pop()?);
                    }
                    frame.pop()?
                };
                raw_args.reverse();
                let Some(cts_ref) =
                    self.expect_non_null_or_throw(call_stack, receiver, "CancellationTokenSource")?
                else {
                    return Ok(true);
                };

                let (canceled, disposed) = match self.state.heap.get(cts_ref)? {
                    HeapObject::CancellationTokenSource {
                        canceled, disposed, ..
                    } => (*canceled, *disposed),
                    other => {
                        return Err(ForgeError::runtime(
                            506,
                            format!(
                                "expected CancellationTokenSource, found type {}",
                                other.runtime_type_id()
                            ),
                        ));
                    }
                };

                match (method_name, raw_args.as_slice()) {
                    ("get_IsCancellationRequested", []) => {
                        current_frame_mut(call_stack)?.push(Value::I32(i32::from(canceled)))?;
                        Ok(true)
                    }
                    ("get_Token", []) => {
                        if disposed {
                            self.throw_builtin(
                                call_stack,
                                BuiltInExceptionKind::ObjectDisposedException,
                            )?;
                            return Ok(true);
                        }
                        self.maybe_collect_garbage(call_stack, &[cts_ref])?;
                        let token_ref = self
                            .state
                            .heap
                            .alloc_cancellation_token(Some(cts_ref), false)?;
                        current_frame_mut(call_stack)?.push(Value::ObjectRef(token_ref))?;
                        Ok(true)
                    }
                    ("Cancel", [] | [_]) => {
                        if disposed {
                            self.throw_builtin(
                                call_stack,
                                BuiltInExceptionKind::ObjectDisposedException,
                            )?;
                            return Ok(true);
                        }
                        let (callbacks, ready_conts) =
                            self.state.cancel_cts_tree_locked(cts_ref, self.threads)?;
                        let has_callbacks = !callbacks.is_empty();
                        if !ready_conts.is_empty() {
                            self.dispatch_settled_continuations(
                                call_stack,
                                ready_conts,
                                has_callbacks,
                            )?;
                        }
                        for cb_ref in callbacks.into_iter().rev() {
                            self.push_delegate_invocation_frame(call_stack, cb_ref)?;
                        }
                        Ok(true)
                    }
                    ("CancelAfter", [delay_val]) => {
                        if disposed {
                            self.throw_builtin(
                                call_stack,
                                BuiltInExceptionKind::ObjectDisposedException,
                            )?;
                            return Ok(true);
                        }
                        let ms_i64 = extract_delay_millis_from_value(
                            self.state,
                            *delay_val,
                            "CancellationTokenSource.CancelAfter",
                        )?;
                        let Some(ms) = validate_delay_millis(ms_i64) else {
                            self.throw_builtin_with_message(
                                call_stack,
                                BuiltInExceptionKind::ArgumentOutOfRangeException,
                                Some("Specified argument was out of the range of valid values. (Parameter 'millisecondsDelay')"),
                            )?;
                            return Ok(true);
                        };
                        if canceled {
                            return Ok(true);
                        }
                        if ms == 0 {
                            let (callbacks, ready_conts) =
                                self.state.cancel_cts_tree_locked(cts_ref, self.threads)?;
                            let has_callbacks = !callbacks.is_empty();
                            if !ready_conts.is_empty() {
                                self.dispatch_settled_continuations(
                                    call_stack,
                                    ready_conts,
                                    has_callbacks,
                                )?;
                            }
                            for cb_ref in callbacks.into_iter().rev() {
                                self.push_delegate_invocation_frame(call_stack, cb_ref)?;
                            }
                            return Ok(true);
                        }
                        self.threads.notify_cts(cts_ref);
                        if ms > 0 {
                            self.schedule_cts_timer(cts_ref, u64::try_from(ms).unwrap_or(0))?;
                        } else if let HeapObject::CancellationTokenSource {
                            timer_generation, ..
                        } = self.state.heap.get_mut(cts_ref)?
                        {
                            // `-1` cancels any existing scheduled timer.
                            *timer_generation = timer_generation.wrapping_add(1);
                        }
                        Ok(true)
                    }
                    ("Dispose", []) => {
                        self.state.dispose_cts_locked(cts_ref, self.threads)?;
                        Ok(true)
                    }
                    _ => Ok(false),
                }
            }
            ("System.Threading", "CancellationToken")
                if method_name == "Register" && matches!(sig.params.len(), 1 | 2) =>
            {
                let mut raw_args = Vec::with_capacity(sig.params.len());
                let receiver = {
                    let frame = current_frame_mut(call_stack)?;
                    for _ in 0..sig.params.len() {
                        raw_args.push(frame.pop()?);
                    }
                    frame.pop()?
                };
                raw_args.reverse();
                let cb_val = raw_args[0];
                let cb_ref = match cb_val {
                    Value::Null => {
                        self.throw_builtin_with_message(
                            call_stack,
                            BuiltInExceptionKind::ArgumentNullException,
                            Some("Value cannot be null. (Parameter 'callback')"),
                        )?;
                        return Ok(true);
                    }
                    Value::ObjectRef(r) => r,
                    other => {
                        return Err(ForgeError::runtime(
                            509,
                            format!("CancellationToken.Register expected Action, found {other}"),
                        ));
                    }
                };

                let (src, is_canceled, can_be_canceled) =
                    self.resolve_ct_arg(call_stack, receiver, offset)?;

                if !can_be_canceled {
                    self.maybe_collect_garbage(call_stack, &[cb_ref])?;
                    let reg_ref = self
                        .state
                        .heap
                        .alloc_cancellation_token_registration(None, 0)?;
                    current_frame_mut(call_stack)?.push(Value::ObjectRef(reg_ref))?;
                    return Ok(true);
                }

                if is_canceled {
                    self.maybe_collect_garbage(call_stack, &[cb_ref])?;
                    let reg_ref = self
                        .state
                        .heap
                        .alloc_cancellation_token_registration(None, 0)?;
                    // Push return value BEFORE pushing callback frame so caller receives it
                    // once the synchronous callback returns.
                    current_frame_mut(call_stack)?.push(Value::ObjectRef(reg_ref))?;
                    self.push_delegate_invocation_frame(call_stack, cb_ref)?;
                    return Ok(true);
                }

                let Some(cts_ref) = src else {
                    let reg_ref = self
                        .state
                        .heap
                        .alloc_cancellation_token_registration(None, 0)?;
                    current_frame_mut(call_stack)?.push(Value::ObjectRef(reg_ref))?;
                    return Ok(true);
                };

                self.maybe_collect_garbage(call_stack, &[cts_ref, cb_ref])?;
                let reg_id = match self.state.heap.get_mut(cts_ref)? {
                    HeapObject::CancellationTokenSource {
                        disposed,
                        next_registration_id,
                        callbacks,
                        ..
                    } => {
                        if *disposed {
                            self.throw_builtin(
                                call_stack,
                                BuiltInExceptionKind::ObjectDisposedException,
                            )?;
                            return Ok(true);
                        }
                        let id = *next_registration_id;
                        *next_registration_id = next_registration_id.wrapping_add(1);
                        callbacks.push((id, cb_ref));
                        id
                    }
                    _ => 0,
                };
                let reg_ref = self
                    .state
                    .heap
                    .alloc_cancellation_token_registration(Some(cts_ref), reg_id)?;
                current_frame_mut(call_stack)?.push(Value::ObjectRef(reg_ref))?;
                Ok(true)
            }
            ("System.Threading", "CancellationTokenRegistration")
                if matches!(method_name, "Dispose" | "Unregister") && sig.params.is_empty() =>
            {
                let receiver = current_frame_mut(call_stack)?.pop()?;
                let resolved = match receiver {
                    Value::LocalRef(_)
                    | Value::ArgRef(_)
                    | Value::FrameLocalRef(_, _)
                    | Value::FrameArgRef(_, _)
                    | Value::FieldRef(_, _)
                    | Value::StaticFieldRef(_, _)
                    | Value::ArrayElemRef(_, _) => {
                        self.read_managed_address(call_stack, receiver, offset)?
                    }
                    other => other,
                };
                let removed = match resolved {
                    Value::ObjectRef(reg_ref) => {
                        self.state.dispose_cts_registration_locked(reg_ref)?
                    }
                    _ => false,
                };
                if method_name == "Unregister" {
                    current_frame_mut(call_stack)?.push(Value::I32(i32::from(removed)))?;
                }
                Ok(true)
            }
            ("System.Threading.Tasks", "TaskCompletionSource") => {
                self.execute_tcs_instance_method(call_stack, method_name, None, sig)
            }
            ("System.Threading", "SemaphoreSlim") => {
                self.execute_semaphore_slim_instance(call_stack, method_name, sig, offset)
            }
            ("System.Threading.Channels", "BoundedChannelOptions") => {
                let mut raw_args = Vec::with_capacity(sig.params.len());
                let receiver = {
                    let frame = current_frame_mut(call_stack)?;
                    for _ in 0..sig.params.len() {
                        raw_args.push(frame.pop()?);
                    }
                    frame.pop()?
                };
                raw_args.reverse();
                let Some(opt_ref) =
                    self.expect_non_null_or_throw(call_stack, receiver, "BoundedChannelOptions")?
                else {
                    return Ok(true);
                };
                match method_name {
                    "get_Capacity" => {
                        let cap = self.state.heap.get_field(opt_ref, 0)?;
                        current_frame_mut(call_stack)?.push(Value::from_managed(cap))?;
                        Ok(true)
                    }
                    "set_Capacity" if raw_args.len() == 1 => {
                        let cap = raw_args[0].expect_i32("BoundedChannelOptions.set_Capacity")?;
                        if cap <= 0 {
                            self.throw_builtin(
                                call_stack,
                                BuiltInExceptionKind::ArgumentOutOfRangeException,
                            )?;
                            return Ok(true);
                        }
                        self.state
                            .heap
                            .set_field(opt_ref, 0, ManagedValue::I32(cap))?;
                        Ok(true)
                    }
                    "set_FullMode"
                    | "set_SingleReader"
                    | "set_SingleWriter"
                    | "set_AllowSynchronousContinuations" => Ok(true),
                    "get_FullMode"
                    | "get_SingleReader"
                    | "get_SingleWriter"
                    | "get_AllowSynchronousContinuations" => {
                        current_frame_mut(call_stack)?.push(Value::I32(0))?;
                        Ok(true)
                    }
                    _ => Ok(false),
                }
            }
            ("System.Threading.Channels", "UnboundedChannelOptions") => {
                let mut raw_args = Vec::with_capacity(sig.params.len());
                let receiver = {
                    let frame = current_frame_mut(call_stack)?;
                    for _ in 0..sig.params.len() {
                        raw_args.push(frame.pop()?);
                    }
                    frame.pop()?
                };
                let Some(_) =
                    self.expect_non_null_or_throw(call_stack, receiver, "UnboundedChannelOptions")?
                else {
                    return Ok(true);
                };
                match method_name {
                    "set_SingleReader"
                    | "set_SingleWriter"
                    | "set_AllowSynchronousContinuations" => Ok(true),
                    "get_SingleReader"
                    | "get_SingleWriter"
                    | "get_AllowSynchronousContinuations" => {
                        current_frame_mut(call_stack)?.push(Value::I32(0))?;
                        Ok(true)
                    }
                    _ => Ok(false),
                }
            }
            _ => Ok(false),
        }
    }

    #[allow(clippy::too_many_lines)]
    fn execute_semaphore_slim_instance(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        method_name: &str,
        sig: &MethodSig,
        offset: usize,
    ) -> Result<bool> {
        let mut raw_args = Vec::with_capacity(sig.params.len());
        let receiver = {
            let frame = current_frame_mut(call_stack)?;
            for _ in 0..sig.params.len() {
                raw_args.push(frame.pop()?);
            }
            frame.pop()?
        };
        raw_args.reverse();

        let Some(sem_ref) = self.expect_non_null_or_throw(call_stack, receiver, "SemaphoreSlim")?
        else {
            return Ok(true);
        };

        let (current_count, max_count, disposed) = match self.state.heap.get(sem_ref)? {
            HeapObject::SemaphoreSlim {
                current_count,
                max_count,
                disposed,
                ..
            } => (*current_count, *max_count, *disposed),
            other => {
                return Err(ForgeError::runtime(
                    506,
                    format!(
                        "expected SemaphoreSlim, found type {}",
                        other.runtime_type_id()
                    ),
                ));
            }
        };

        match method_name {
            "get_CurrentCount" if raw_args.is_empty() => {
                current_frame_mut(call_stack)?.push(Value::I32(current_count))?;
                Ok(true)
            }
            "Dispose" if raw_args.is_empty() => {
                if let HeapObject::SemaphoreSlim { disposed, .. } =
                    self.state.heap.get_mut(sem_ref)?
                {
                    *disposed = true;
                }
                self.threads.notify_semaphore(sem_ref);
                Ok(true)
            }
            "Wait" => {
                if disposed {
                    self.throw_builtin(call_stack, BuiltInExceptionKind::ObjectDisposedException)?;
                    return Ok(true);
                }
                let (timeout_ms, ct_arg, returns_bool) =
                    match (raw_args.as_slice(), sig.params.as_slice()) {
                        ([], []) => (None, None, false),
                        ([arg], [ElementType::I4]) => {
                            let ms = arg.expect_i32("SemaphoreSlim.Wait(int)")?;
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
                                let ms_i64 = extract_delay_millis_from_value(
                                    self.state,
                                    *arg,
                                    "SemaphoreSlim.Wait",
                                )?;
                                let Some(ms) = validate_delay_millis(ms_i64) else {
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
                            let ms_i64 = extract_delay_millis_from_value(
                                self.state,
                                *t_arg,
                                "SemaphoreSlim.Wait",
                            )?;
                            let Some(ms) = validate_delay_millis(ms_i64) else {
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

                if current_count > 0 {
                    if let HeapObject::SemaphoreSlim { current_count, .. } =
                        self.state.heap.get_mut(sem_ref)?
                    {
                        *current_count -= 1;
                    }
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
                    Some(StepOutcome::Block(BlockingAction::SemaphoreWait {
                        sem_ref,
                        timeout_ms,
                        cts_ref,
                        returns_bool,
                    }));
                Ok(true)
            }
            "WaitAsync" => {
                if disposed {
                    self.throw_builtin(call_stack, BuiltInExceptionKind::ObjectDisposedException)?;
                    return Ok(true);
                }
                let (timeout_ms, ct_arg, returns_bool) =
                    match (raw_args.as_slice(), sig.params.as_slice()) {
                        ([], []) => (None, None, false),
                        ([arg], [ElementType::I4]) => {
                            let ms = arg.expect_i32("SemaphoreSlim.WaitAsync(int)")?;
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
                                let ms_i64 = extract_delay_millis_from_value(
                                    self.state,
                                    *arg,
                                    "SemaphoreSlim.WaitAsync",
                                )?;
                                let Some(ms) = validate_delay_millis(ms_i64) else {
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
                            let ms_i64 = extract_delay_millis_from_value(
                                self.state,
                                *t_arg,
                                "SemaphoreSlim.WaitAsync",
                            )?;
                            let Some(ms) = validate_delay_millis(ms_i64) else {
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

                let task_type_id = if returns_bool {
                    self.state
                        .types
                        .instantiate_generic_type_by_id_in_assemblies(
                            TypeId::TASK_OF_T,
                            vec![ElementType::Boolean],
                            self.metadatas,
                        )?
                } else {
                    TypeId::TASK
                };

                let mut roots = vec![sem_ref];
                if let Some(c) = cts_ref {
                    roots.push(c);
                }
                self.maybe_collect_garbage(call_stack, &roots)?;

                if is_canceled {
                    let ex_ref = allocate_exception(
                        &mut self.state.heap,
                        &self.state.types,
                        TypeId::TASK_CANCELED_EXCEPTION,
                        Some(BuiltInExceptionKind::TaskCanceledException.default_message()),
                    )?;
                    let task_ref = self.state.heap.alloc_task(
                        task_type_id,
                        TaskState::Canceled,
                        ManagedValue::Null,
                        Some(ex_ref),
                    )?;
                    current_frame_mut(call_stack)?.push(Value::ObjectRef(task_ref))?;
                    return Ok(true);
                }

                let can_acquire_now = match self.state.heap.get_mut(sem_ref)? {
                    HeapObject::SemaphoreSlim {
                        current_count,
                        async_waiters,
                        ..
                    } if *current_count > 0 && async_waiters.is_empty() => {
                        *current_count -= 1;
                        true
                    }
                    _ => false,
                };

                if can_acquire_now {
                    let res = if returns_bool {
                        ManagedValue::Bool(true)
                    } else {
                        ManagedValue::Null
                    };
                    let task_ref = self.state.heap.alloc_task(
                        task_type_id,
                        TaskState::Completed,
                        res,
                        None,
                    )?;
                    current_frame_mut(call_stack)?.push(Value::ObjectRef(task_ref))?;
                    return Ok(true);
                }

                if timeout_ms == Some(0) {
                    let task_ref = self.state.heap.alloc_task(
                        task_type_id,
                        TaskState::Completed,
                        ManagedValue::Bool(false),
                        None,
                    )?;
                    current_frame_mut(call_stack)?.push(Value::ObjectRef(task_ref))?;
                    return Ok(true);
                }

                let waiter_task = self.state.heap.alloc_task(
                    task_type_id,
                    TaskState::Pending,
                    if returns_bool {
                        ManagedValue::Bool(false)
                    } else {
                        ManagedValue::Null
                    },
                    None,
                )?;
                if let HeapObject::SemaphoreSlim { async_waiters, .. } =
                    self.state.heap.get_mut(sem_ref)?
                {
                    async_waiters.push_back(waiter_task);
                }
                if let Some(cts) = cts_ref {
                    self.state.register_cts_cancel_waiter(cts, waiter_task)?;
                }
                current_frame_mut(call_stack)?.push(Value::ObjectRef(waiter_task))?;
                Ok(true)
            }
            "Release" if raw_args.len() <= 1 => {
                if disposed {
                    self.throw_builtin(call_stack, BuiltInExceptionKind::ObjectDisposedException)?;
                    return Ok(true);
                }
                let release_count = if let Some(arg) = raw_args.first() {
                    arg.expect_i32("SemaphoreSlim.Release(int)")?
                } else {
                    1
                };
                if release_count < 1 {
                    self.throw_builtin_with_message(
                        call_stack,
                        BuiltInExceptionKind::ArgumentOutOfRangeException,
                        Some("The releaseCount argument must be greater than zero."),
                    )?;
                    return Ok(true);
                }
                if max_count - current_count < release_count {
                    self.throw_builtin(call_stack, BuiltInExceptionKind::SemaphoreFullException)?;
                    return Ok(true);
                }

                let prev_count = current_count;
                let mut remaining = release_count;
                let mut ready_conts = Vec::new();

                while remaining > 0 {
                    let next_waiter = match self.state.heap.get_mut(sem_ref)? {
                        HeapObject::SemaphoreSlim { async_waiters, .. } => {
                            async_waiters.pop_front()
                        }
                        _ => None,
                    };
                    let Some(waiter_task) = next_waiter else {
                        break;
                    };
                    let (w_ty, w_state, _, _) = self.state.heap.task_info(waiter_task)?;
                    if w_state != TaskState::Pending {
                        continue;
                    }
                    let val = if w_ty == TypeId::TASK {
                        ManagedValue::Null
                    } else {
                        ManagedValue::Bool(true)
                    };
                    if self.state.heap.try_complete_task(waiter_task, val)? {
                        remaining -= 1;
                        ready_conts.extend(self.state.settle_task_and_collect_continuations(
                            waiter_task,
                            self.threads,
                            None,
                        )?);
                    }
                }

                if remaining > 0 {
                    if let HeapObject::SemaphoreSlim { current_count, .. } =
                        self.state.heap.get_mut(sem_ref)?
                    {
                        *current_count += remaining;
                    }
                    self.threads.notify_semaphore(sem_ref);
                }

                current_frame_mut(call_stack)?.push(Value::I32(prev_count))?;
                if !ready_conts.is_empty() {
                    self.dispatch_settled_continuations(call_stack, ready_conts, true)?;
                }
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    /// Executes `Task.Delay(int)`, `Task.Delay(int, CancellationToken)`, `Task.Delay(TimeSpan)`,
    /// and `Task.Delay(TimeSpan, CancellationToken)`.
    pub(super) fn execute_task_delay(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        param_count: usize,
        offset: usize,
    ) -> Result<()> {
        let (delay_val, ct_val) = {
            let frame = current_frame_mut(call_stack)?;
            if param_count == 2 {
                let ct = frame.pop()?;
                let d = frame.pop()?;
                (d, Some(ct))
            } else {
                let d = frame.pop()?;
                (d, None)
            }
        };

        let ms_i64 = extract_delay_millis_from_value(self.state, delay_val, "Task.Delay")?;
        let Some(ms) = validate_delay_millis(ms_i64) else {
            return self.throw_builtin_with_message(
                call_stack,
                BuiltInExceptionKind::ArgumentOutOfRangeException,
                Some("The value needs to be either -1 (signifying an infinite timeout), 0 or a positive integer."),
            );
        };

        let (cts_ref, is_canceled) = if let Some(ct) = ct_val {
            let (src, canc, _) = self.resolve_ct_arg(call_stack, ct, offset)?;
            (src, canc)
        } else {
            (None, false)
        };

        let extra_roots: Vec<GcRef> = cts_ref.into_iter().collect();
        self.maybe_collect_garbage(call_stack, &extra_roots)?;

        if is_canceled {
            let ex_ref = allocate_exception(
                &mut self.state.heap,
                &self.state.types,
                TypeId::TASK_CANCELED_EXCEPTION,
                Some(BuiltInExceptionKind::TaskCanceledException.default_message()),
            )?;
            let task_ref = self.state.heap.alloc_task(
                TypeId::TASK,
                TaskState::Canceled,
                ManagedValue::Null,
                Some(ex_ref),
            )?;
            current_frame_mut(call_stack)?.push(Value::ObjectRef(task_ref))?;
            return Ok(());
        }

        if ms == 0 {
            let task_ref = self.state.heap.alloc_task(
                TypeId::TASK,
                TaskState::Completed,
                ManagedValue::Null,
                None,
            )?;
            current_frame_mut(call_stack)?.push(Value::ObjectRef(task_ref))?;
            return Ok(());
        }

        let task_ref = self.state.heap.alloc_task(
            TypeId::TASK,
            TaskState::Pending,
            ManagedValue::Null,
            None,
        )?;
        if let Some(cts) = cts_ref {
            self.state.register_cts_cancel_waiter(cts, task_ref)?;
        }
        let worker_tid = self.thread_ids.allocate()?;
        let (timer_id, delay_epoch) = self.threads.register_timer_epoch(cts_ref);
        self.state.active_worker_threads = self.state.active_worker_threads.saturating_add(1);
        let mut pinned = vec![task_ref];
        if let Some(cts) = cts_ref {
            pinned.push(cts);
        }
        self.state.pinned_worker_roots.insert(worker_tid, pinned);
        current_frame_mut(call_stack)?.push(Value::ObjectRef(task_ref))?;
        self.pending_step_override = Some(StepOutcome::SpawnTaskDelay {
            worker_tid,
            task_ref,
            millis: if ms < 0 {
                None
            } else {
                Some(u64::try_from(ms).unwrap_or(0))
            },
            cts_ref,
            timer_id,
            delay_epoch,
        });
        Ok(())
    }

    /// Executes `Task.WhenAny(Task[])`, `Task.WhenAny(Task, Task)`,
    /// `Task.WhenAny<T>(Task<T>[])`, and `Task.WhenAny<T>(Task<T>, Task<T>)`.
    #[allow(clippy::too_many_lines)]
    pub(super) fn execute_task_when_any(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        param_count: usize,
        result_element_type: Option<&ElementType>,
        offset: usize,
    ) -> Result<()> {
        let mut input_tasks = Vec::new();
        if param_count == 2 {
            let (t1, t2) = {
                let frame = current_frame_mut(call_stack)?;
                let second = frame.pop()?;
                let first = frame.pop()?;
                (first, second)
            };
            for (idx, tv) in [t1, t2].into_iter().enumerate() {
                match tv {
                    Value::Null => {
                        let param = if idx == 0 { "task1" } else { "task2" };
                        return self.throw_builtin_with_message(
                            call_stack,
                            BuiltInExceptionKind::ArgumentNullException,
                            Some(&format!("Value cannot be null. (Parameter '{param}')")),
                        );
                    }
                    Value::ObjectRef(r) => input_tasks.push(r),
                    other => {
                        return Err(ForgeError::runtime(
                            509,
                            format!("Task.WhenAny expected Task, found {other}"),
                        )
                        .with_context(format!("offset=0x{offset:04X}")));
                    }
                }
            }
        } else {
            let tasks_val = current_frame_mut(call_stack)?.pop()?;
            let Some(raw_items) =
                extract_task_list_from_arg(self.state, tasks_val, "Task.WhenAny")?
            else {
                return self.throw_builtin_with_message(
                    call_stack,
                    BuiltInExceptionKind::ArgumentNullException,
                    Some("Value cannot be null. (Parameter 'tasks')"),
                );
            };
            if raw_items.is_empty() {
                return self.throw_builtin_with_message(
                    call_stack,
                    BuiltInExceptionKind::ArgumentException,
                    Some("The tasks argument contains no tasks."),
                );
            }
            for mv in raw_items {
                match mv {
                    ManagedValue::Null => {
                        return self.throw_builtin_with_message(
                            call_stack,
                            BuiltInExceptionKind::ArgumentException,
                            Some("The tasks array included at least one null element."),
                        );
                    }
                    ManagedValue::Object(r) => input_tasks.push(r),
                    other => {
                        return Err(ForgeError::runtime(
                            509,
                            format!("Task.WhenAny element must be a Task, found {other}"),
                        )
                        .with_context(format!("offset=0x{offset:04X}")));
                    }
                }
            }
        }

        let mut already_completed = None;
        for &t_ref in &input_tasks {
            let (_, st, _, _) = self.state.heap.task_info(t_ref)?;
            if st != TaskState::Pending && already_completed.is_none() {
                already_completed = Some(t_ref);
            }
        }

        let _ = result_element_type;
        let closed_outer_task_id = self
            .state
            .types
            .instantiate_generic_type_by_id_in_assemblies(
                TypeId::TASK_OF_T,
                vec![ElementType::Object],
                self.metadatas,
            )?;

        self.maybe_collect_garbage(call_stack, &input_tasks)?;

        if let Some(winner) = already_completed {
            let outer = self.state.heap.alloc_task(
                closed_outer_task_id,
                TaskState::Completed,
                ManagedValue::Object(winner),
                None,
            )?;
            current_frame_mut(call_stack)?.push(Value::ObjectRef(outer))?;
            return Ok(());
        }

        let outer = self.state.heap.alloc_task(
            closed_outer_task_id,
            TaskState::Pending,
            ManagedValue::Null,
            None,
        )?;
        for &t_ref in &input_tasks {
            self.state
                .when_any_waiters
                .entry(t_ref)
                .or_default()
                .push(outer);
        }
        current_frame_mut(call_stack)?.push(Value::ObjectRef(outer))?;
        Ok(())
    }

    /// Executes `Channel.CreateUnbounded<T>()` and `Channel.CreateBounded<T>(int | BoundedChannelOptions)`.
    pub(super) fn execute_channel_factory(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        method_name: &str,
        elem_ty: &ElementType,
        sig: &MethodSig,
    ) -> Result<bool> {
        let mut raw_args = Vec::with_capacity(sig.params.len());
        {
            let frame = current_frame_mut(call_stack)?;
            for _ in 0..sig.params.len() {
                raw_args.push(frame.pop()?);
            }
        }
        raw_args.reverse();

        let capacity: Option<usize> = match method_name {
            "CreateUnbounded" if raw_args.len() <= 1 => None,
            "CreateBounded" if raw_args.len() == 1 => {
                let cap_i32 = match raw_args[0] {
                    Value::I32(c) => c,
                    Value::Null => {
                        self.throw_builtin_with_message(
                            call_stack,
                            BuiltInExceptionKind::ArgumentNullException,
                            Some("Value cannot be null. (Parameter 'options')"),
                        )?;
                        return Ok(true);
                    }
                    Value::ObjectRef(opt_ref) => match self.state.heap.get_field(opt_ref, 0)? {
                        ManagedValue::I32(c) => c,
                        _ => 0,
                    },
                    other => {
                        return Err(ForgeError::runtime(
                            509,
                            format!(
                                "Channel.CreateBounded expected int or BoundedChannelOptions, found {other}"
                            ),
                        ));
                    }
                };
                if cap_i32 < 0 {
                    self.throw_builtin_with_message(
                        call_stack,
                        BuiltInExceptionKind::ArgumentOutOfRangeException,
                        Some("Specified argument was out of the range of valid values. (Parameter 'capacity')"),
                    )?;
                    return Ok(true);
                }
                Some(usize::try_from(cap_i32).unwrap_or(0))
            }
            _ => return Ok(false),
        };

        let elem_kind = element_type_to_array_kind_in_table_multi(
            &mut self.state.types,
            self.metadatas,
            elem_ty,
        )?;
        let closed_channel_id = self
            .state
            .types
            .instantiate_generic_type_by_id_in_assemblies(
                TypeId::CHANNEL_OF_T,
                vec![elem_ty.clone()],
                self.metadatas,
            )?;
        self.maybe_collect_garbage(call_stack, &[])?;
        let completion_task = self.state.heap.alloc_task(
            TypeId::TASK,
            TaskState::Pending,
            ManagedValue::Null,
            None,
        )?;
        let chan_ref = self.state.heap.alloc_channel(
            closed_channel_id,
            elem_kind,
            capacity,
            completion_task,
        )?;
        current_frame_mut(call_stack)?.push(Value::ObjectRef(chan_ref))?;
        Ok(true)
    }

    /// Dispatches instance/conversion methods on `Channel<T>` / `Channel<TWrite, TRead>`.
    pub(super) fn execute_channel_method(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        owner_type_id: TypeId,
        method_name: &str,
        sig: &MethodSig,
    ) -> Result<bool> {
        let elem_ty = self
            .state
            .types
            .get(owner_type_id)?
            .generic_type_args
            .first()
            .cloned()
            .unwrap_or(ElementType::Object);
        let receiver = if sig.has_this || sig.params.len() == 1 {
            current_frame_mut(call_stack)?.pop()?
        } else {
            return Ok(false);
        };
        let Some(chan_ref) = self.expect_non_null_or_throw(call_stack, receiver, "Channel<T>")?
        else {
            return Ok(true);
        };
        let is_reader = match method_name {
            "get_Reader" => true,
            "get_Writer" => false,
            "op_Implicit" => match &sig.return_type {
                ElementType::GenericInst { generic_type, .. } => {
                    let asm_idx = self.current_asm_idx(call_stack);
                    self.state
                        .types
                        .resolve_type_token_in_assemblies(asm_idx, *generic_type, self.metadatas)
                        .ok()
                        == Some(TypeId::CHANNEL_READER_OF_T)
                }
                _ => false,
            },
            _ => return Ok(false),
        };
        if is_reader {
            let reader_id = self
                .state
                .types
                .instantiate_generic_type_by_id_in_assemblies(
                    TypeId::CHANNEL_READER_OF_T,
                    vec![elem_ty],
                    self.metadatas,
                )?;
            self.maybe_collect_garbage(call_stack, &[chan_ref])?;
            let reader_ref = self.state.heap.alloc_channel_reader(reader_id, chan_ref)?;
            current_frame_mut(call_stack)?.push(Value::ObjectRef(reader_ref))?;
            Ok(true)
        } else {
            let writer_id = self
                .state
                .types
                .instantiate_generic_type_by_id_in_assemblies(
                    TypeId::CHANNEL_WRITER_OF_T,
                    vec![elem_ty],
                    self.metadatas,
                )?;
            self.maybe_collect_garbage(call_stack, &[chan_ref])?;
            let writer_ref = self.state.heap.alloc_channel_writer(writer_id, chan_ref)?;
            current_frame_mut(call_stack)?.push(Value::ObjectRef(writer_ref))?;
            Ok(true)
        }
    }

    /// Dispatches methods on `System.Threading.Channels.ChannelWriter<T>`.
    #[allow(clippy::too_many_lines)]
    pub(super) fn execute_channel_writer_method(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        owner_type_id: TypeId,
        method_name: &str,
        sig: &MethodSig,
        offset: usize,
    ) -> Result<bool> {
        let elem_ty = self
            .state
            .types
            .get(owner_type_id)?
            .generic_type_args
            .first()
            .cloned()
            .unwrap_or(ElementType::Object);
        let mut raw_args = Vec::with_capacity(sig.params.len());
        let receiver = {
            let frame = current_frame_mut(call_stack)?;
            for _ in 0..sig.params.len() {
                raw_args.push(frame.pop()?);
            }
            frame.pop()?
        };
        raw_args.reverse();

        let Some(writer_ref) =
            self.expect_non_null_or_throw(call_stack, receiver, "ChannelWriter<T>")?
        else {
            return Ok(true);
        };
        let chan_ref = match self.state.heap.get(writer_ref)? {
            HeapObject::ChannelWriter { channel, .. } => *channel,
            HeapObject::Channel { .. } => writer_ref,
            other => {
                return Err(ForgeError::runtime(
                    506,
                    format!(
                        "expected ChannelWriter<T>, found type {}",
                        other.runtime_type_id()
                    ),
                ));
            }
        };

        match method_name {
            "TryWrite" if raw_args.len() == 1 => {
                let item_mv = raw_args[0].into_managed(&elem_ty)?;
                let (wrote, ready_conts) = self.try_write_channel_locked(chan_ref, item_mv)?;
                current_frame_mut(call_stack)?.push(Value::I32(i32::from(wrote)))?;
                if !ready_conts.is_empty() {
                    self.dispatch_settled_continuations(call_stack, ready_conts, true)?;
                }
                Ok(true)
            }
            "WriteAsync" if matches!(raw_args.len(), 1 | 2) => {
                let item_mv = raw_args[0].into_managed(&elem_ty)?;
                let (cts_ref, is_canceled) = if let Some(&ct_val) = raw_args.get(1) {
                    let (src, canc, _) = self.resolve_ct_arg(call_stack, ct_val, offset)?;
                    (src, canc)
                } else {
                    (None, false)
                };

                let mut roots = vec![chan_ref];
                if let ManagedValue::Object(r) = item_mv {
                    roots.push(r);
                }
                if let Some(c) = cts_ref {
                    roots.push(c);
                }
                self.maybe_collect_garbage(call_stack, &roots)?;

                if is_canceled {
                    let ex_ref = allocate_exception(
                        &mut self.state.heap,
                        &self.state.types,
                        TypeId::TASK_CANCELED_EXCEPTION,
                        Some(BuiltInExceptionKind::TaskCanceledException.default_message()),
                    )?;
                    let task_ref = self.state.heap.alloc_task(
                        TypeId::TASK,
                        TaskState::Canceled,
                        ManagedValue::Null,
                        Some(ex_ref),
                    )?;
                    current_frame_mut(call_stack)?.push(Value::ObjectRef(task_ref))?;
                    return Ok(true);
                }

                let is_completed = matches!(
                    self.state.heap.get(chan_ref)?,
                    HeapObject::Channel {
                        completed: true,
                        ..
                    }
                );
                if is_completed {
                    let ex_ref = allocate_exception(
                        &mut self.state.heap,
                        &self.state.types,
                        TypeId::CHANNEL_CLOSED_EXCEPTION,
                        Some(BuiltInExceptionKind::ChannelClosedException.default_message()),
                    )?;
                    let task_ref = self.state.heap.alloc_task(
                        TypeId::TASK,
                        TaskState::Faulted,
                        ManagedValue::Null,
                        Some(ex_ref),
                    )?;
                    current_frame_mut(call_stack)?.push(Value::ObjectRef(task_ref))?;
                    return Ok(true);
                }

                let (wrote, ready_conts) = self.try_write_channel_locked(chan_ref, item_mv)?;
                if wrote {
                    let done_task = self.state.heap.alloc_task(
                        TypeId::TASK,
                        TaskState::Completed,
                        ManagedValue::Null,
                        None,
                    )?;
                    current_frame_mut(call_stack)?.push(Value::ObjectRef(done_task))?;
                    if !ready_conts.is_empty() {
                        self.dispatch_settled_continuations(call_stack, ready_conts, true)?;
                    }
                    return Ok(true);
                }

                // Bounded channel is full: enqueue backpressure writer task.
                let write_task = self.state.heap.alloc_task(
                    TypeId::TASK,
                    TaskState::Pending,
                    ManagedValue::Null,
                    None,
                )?;
                if let HeapObject::Channel {
                    pending_writers, ..
                } = self.state.heap.get_mut(chan_ref)?
                {
                    pending_writers.push_back((item_mv, write_task));
                }
                if let Some(cts) = cts_ref {
                    self.state.register_cts_cancel_waiter(cts, write_task)?;
                }
                current_frame_mut(call_stack)?.push(Value::ObjectRef(write_task))?;
                Ok(true)
            }
            "TryComplete" | "Complete" if raw_args.len() <= 1 => {
                let is_try = method_name == "TryComplete";
                let err_ref = match raw_args.first().copied() {
                    Some(Value::ObjectRef(r)) => Some(r),
                    _ => None,
                };
                let (was_already_completed, pending_writers) =
                    match self.state.heap.get_mut(chan_ref)? {
                        HeapObject::Channel {
                            completed,
                            completion_error,
                            pending_writers,
                            ..
                        } => {
                            if *completed {
                                (true, Vec::new())
                            } else {
                                *completed = true;
                                *completion_error = err_ref;
                                let writers: Vec<(ManagedValue, GcRef)> =
                                    pending_writers.drain(..).collect();
                                (false, writers)
                            }
                        }
                        _ => (true, Vec::new()),
                    };

                if was_already_completed {
                    if is_try {
                        current_frame_mut(call_stack)?.push(Value::I32(0))?;
                    } else {
                        self.throw_builtin(
                            call_stack,
                            BuiltInExceptionKind::ChannelClosedException,
                        )?;
                    }
                    return Ok(true);
                }

                let mut ready_conts = Vec::new();
                for (_, write_task) in pending_writers {
                    let is_pending = self
                        .state
                        .heap
                        .task_info(write_task)
                        .is_ok_and(|(_, st, _, _)| st == TaskState::Pending);
                    if is_pending {
                        let ex_ref = match err_ref {
                            Some(ex) => ex,
                            None => allocate_exception(
                                &mut self.state.heap,
                                &self.state.types,
                                TypeId::CHANNEL_CLOSED_EXCEPTION,
                                Some(
                                    BuiltInExceptionKind::ChannelClosedException.default_message(),
                                ),
                            )?,
                        };
                        if self.state.heap.try_fault_task(write_task, ex_ref)? {
                            ready_conts.extend(self.state.settle_task_and_collect_continuations(
                                write_task,
                                self.threads,
                                None,
                            )?);
                        }
                    }
                }
                ready_conts.extend(
                    self.state
                        .finalize_drained_channel_locked(chan_ref, self.threads)?,
                );

                if is_try {
                    current_frame_mut(call_stack)?.push(Value::I32(1))?;
                }
                if !ready_conts.is_empty() {
                    self.dispatch_settled_continuations(call_stack, ready_conts, true)?;
                }
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    fn try_write_channel_locked(
        &mut self,
        chan_ref: GcRef,
        item_mv: ManagedValue,
    ) -> Result<(bool, Vec<PendingContinuation>)> {
        let is_completed = matches!(
            self.state.heap.get(chan_ref)?,
            HeapObject::Channel {
                completed: true,
                ..
            }
        );
        if is_completed {
            return Ok((false, Vec::new()));
        }

        // Fast path 1: Direct handoff to a waiting `ReadAsync` reader (when buffer is empty).
        loop {
            let reader_task = match self.state.heap.get_mut(chan_ref)? {
                HeapObject::Channel {
                    buffer,
                    pending_readers,
                    ..
                } if buffer.is_empty() => pending_readers.pop_front(),
                _ => None,
            };
            let Some(rt) = reader_task else {
                break;
            };
            if self.state.heap.try_complete_task(rt, item_mv)? {
                let conts =
                    self.state
                        .settle_task_and_collect_continuations(rt, self.threads, None)?;
                return Ok((true, conts));
            }
        }

        // Fast path 2: Enqueue into buffer if unbounded or below capacity.
        let wait_to_read_tasks = match self.state.heap.get_mut(chan_ref)? {
            HeapObject::Channel {
                capacity,
                buffer,
                pending_wait_to_read,
                ..
            } => {
                if let Some(cap) = *capacity
                    && buffer.len() >= cap
                {
                    return Ok((false, Vec::new()));
                }
                buffer.push_back(item_mv);
                pending_wait_to_read.drain(..).collect::<Vec<GcRef>>()
            }
            _ => return Ok((false, Vec::new())),
        };

        let mut ready_conts = Vec::new();
        for wtr_task in wait_to_read_tasks {
            if self
                .state
                .heap
                .try_complete_task(wtr_task, ManagedValue::Bool(true))?
            {
                ready_conts.extend(self.state.settle_task_and_collect_continuations(
                    wtr_task,
                    self.threads,
                    None,
                )?);
            }
        }
        Ok((true, ready_conts))
    }

    /// Promotes a pending bounded writer into `buffer` (after an item was removed) and wakes
    /// any `WaitToReadAsync` waiters.
    fn promote_pending_writer_locked(
        &mut self,
        chan_ref: GcRef,
    ) -> Result<Vec<PendingContinuation>> {
        let mut ready_conts = Vec::new();
        loop {
            let next_writer = match self.state.heap.get_mut(chan_ref)? {
                HeapObject::Channel {
                    capacity,
                    buffer,
                    pending_writers,
                    ..
                } => {
                    if let Some(cap) = *capacity
                        && buffer.len() >= cap
                    {
                        None
                    } else {
                        pending_writers.pop_front()
                    }
                }
                _ => None,
            };
            let Some((item_mv, write_task)) = next_writer else {
                break;
            };
            if self
                .state
                .heap
                .try_complete_task(write_task, ManagedValue::Null)?
            {
                let wtr_tasks = match self.state.heap.get_mut(chan_ref)? {
                    HeapObject::Channel {
                        buffer,
                        pending_wait_to_read,
                        ..
                    } => {
                        buffer.push_back(item_mv);
                        pending_wait_to_read.drain(..).collect::<Vec<GcRef>>()
                    }
                    _ => Vec::new(),
                };
                ready_conts.extend(self.state.settle_task_and_collect_continuations(
                    write_task,
                    self.threads,
                    None,
                )?);
                for wtr_task in wtr_tasks {
                    if self
                        .state
                        .heap
                        .try_complete_task(wtr_task, ManagedValue::Bool(true))?
                    {
                        ready_conts.extend(self.state.settle_task_and_collect_continuations(
                            wtr_task,
                            self.threads,
                            None,
                        )?);
                    }
                }
                break;
            }
        }
        Ok(ready_conts)
    }

    /// Dispatches methods on `System.Threading.Channels.ChannelReader<T>`.
    #[allow(clippy::too_many_lines)]
    pub(super) fn execute_channel_reader_method(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        owner_type_id: TypeId,
        method_name: &str,
        sig: &MethodSig,
        offset: usize,
    ) -> Result<bool> {
        let elem_ty = self
            .state
            .types
            .get(owner_type_id)?
            .generic_type_args
            .first()
            .cloned()
            .unwrap_or(ElementType::Object);
        let mut raw_args = Vec::with_capacity(sig.params.len());
        let receiver = {
            let frame = current_frame_mut(call_stack)?;
            for _ in 0..sig.params.len() {
                raw_args.push(frame.pop()?);
            }
            frame.pop()?
        };
        raw_args.reverse();

        let Some(reader_ref) =
            self.expect_non_null_or_throw(call_stack, receiver, "ChannelReader<T>")?
        else {
            return Ok(true);
        };
        let chan_ref = match self.state.heap.get(reader_ref)? {
            HeapObject::ChannelReader { channel, .. } => *channel,
            HeapObject::Channel { .. } => reader_ref,
            other => {
                return Err(ForgeError::runtime(
                    506,
                    format!(
                        "expected ChannelReader<T>, found type {}",
                        other.runtime_type_id()
                    ),
                ));
            }
        };

        match method_name {
            "get_Completion" if raw_args.is_empty() => {
                let comp_task = match self.state.heap.get(chan_ref)? {
                    HeapObject::Channel {
                        completion_task, ..
                    } => *completion_task,
                    _ => unreachable!(),
                };
                current_frame_mut(call_stack)?.push(Value::ObjectRef(comp_task))?;
                Ok(true)
            }
            "get_CanCount" if raw_args.is_empty() => {
                current_frame_mut(call_stack)?.push(Value::I32(1))?;
                Ok(true)
            }
            "get_Count" if raw_args.is_empty() => {
                let count = match self.state.heap.get(chan_ref)? {
                    HeapObject::Channel { buffer, .. } => {
                        i32::try_from(buffer.len()).unwrap_or(i32::MAX)
                    }
                    _ => 0,
                };
                current_frame_mut(call_stack)?.push(Value::I32(count))?;
                Ok(true)
            }
            "TryRead" if raw_args.len() == 1 => {
                let out_addr = raw_args[0];
                let popped = match self.state.heap.get_mut(chan_ref)? {
                    HeapObject::Channel { buffer, .. } => buffer.pop_front(),
                    _ => None,
                };
                if let Some(item_mv) = popped {
                    self.write_managed_address(
                        call_stack,
                        out_addr,
                        Value::from_managed(item_mv),
                        offset,
                    )?;
                    let mut ready_conts = self.promote_pending_writer_locked(chan_ref)?;
                    ready_conts.extend(
                        self.state
                            .finalize_drained_channel_locked(chan_ref, self.threads)?,
                    );
                    current_frame_mut(call_stack)?.push(Value::I32(1))?;
                    if !ready_conts.is_empty() {
                        self.dispatch_settled_continuations(call_stack, ready_conts, true)?;
                    }
                } else {
                    // Rendezvous channel (`capacity == Some(0)`) direct handoff from pending writer.
                    let mut direct = None;
                    loop {
                        let next_w = match self.state.heap.get_mut(chan_ref)? {
                            HeapObject::Channel {
                                capacity: Some(0),
                                pending_writers,
                                ..
                            } => pending_writers.pop_front(),
                            _ => None,
                        };
                        let Some((item_mv, wt)) = next_w else {
                            break;
                        };
                        if self.state.heap.try_complete_task(wt, ManagedValue::Null)? {
                            direct = Some((item_mv, wt));
                            break;
                        }
                    }
                    if let Some((item_mv, wt)) = direct {
                        self.write_managed_address(
                            call_stack,
                            out_addr,
                            Value::from_managed(item_mv),
                            offset,
                        )?;
                        let mut ready_conts = self.state.settle_task_and_collect_continuations(
                            wt,
                            self.threads,
                            None,
                        )?;
                        ready_conts.extend(
                            self.state
                                .finalize_drained_channel_locked(chan_ref, self.threads)?,
                        );
                        current_frame_mut(call_stack)?.push(Value::I32(1))?;
                        if !ready_conts.is_empty() {
                            self.dispatch_settled_continuations(call_stack, ready_conts, true)?;
                        }
                    } else {
                        let def_val = self.default_value_for_element_type_alloc(&elem_ty)?;
                        self.write_managed_address(call_stack, out_addr, def_val, offset)?;
                        current_frame_mut(call_stack)?.push(Value::I32(0))?;
                    }
                }
                Ok(true)
            }
            "ReadAsync" if raw_args.len() <= 1 => {
                let (cts_ref, is_canceled) = if let Some(&ct_val) = raw_args.first() {
                    let (src, canc, _) = self.resolve_ct_arg(call_stack, ct_val, offset)?;
                    (src, canc)
                } else {
                    (None, false)
                };
                let closed_task_id = self
                    .state
                    .types
                    .instantiate_generic_type_by_id_in_assemblies(
                        TypeId::TASK_OF_T,
                        vec![elem_ty.clone()],
                        self.metadatas,
                    )?;
                let mut roots = vec![chan_ref];
                if let Some(c) = cts_ref {
                    roots.push(c);
                }
                self.maybe_collect_garbage(call_stack, &roots)?;

                if is_canceled {
                    let ex_ref = allocate_exception(
                        &mut self.state.heap,
                        &self.state.types,
                        TypeId::TASK_CANCELED_EXCEPTION,
                        Some(BuiltInExceptionKind::TaskCanceledException.default_message()),
                    )?;
                    let task_ref = self.state.heap.alloc_task(
                        closed_task_id,
                        TaskState::Canceled,
                        ManagedValue::Null,
                        Some(ex_ref),
                    )?;
                    current_frame_mut(call_stack)?.push(Value::ObjectRef(task_ref))?;
                    return Ok(true);
                }

                let popped = match self.state.heap.get_mut(chan_ref)? {
                    HeapObject::Channel { buffer, .. } => buffer.pop_front(),
                    _ => None,
                };
                if let Some(item_mv) = popped {
                    let mut ready_conts = self.promote_pending_writer_locked(chan_ref)?;
                    ready_conts.extend(
                        self.state
                            .finalize_drained_channel_locked(chan_ref, self.threads)?,
                    );
                    let done_task = self.state.heap.alloc_task(
                        closed_task_id,
                        TaskState::Completed,
                        item_mv,
                        None,
                    )?;
                    current_frame_mut(call_stack)?.push(Value::ObjectRef(done_task))?;
                    if !ready_conts.is_empty() {
                        self.dispatch_settled_continuations(call_stack, ready_conts, true)?;
                    }
                    return Ok(true);
                }

                let (is_completed, comp_err) = match self.state.heap.get(chan_ref)? {
                    HeapObject::Channel {
                        completed,
                        completion_error,
                        ..
                    } => (*completed, *completion_error),
                    _ => (true, None),
                };
                if is_completed {
                    let ex_ref = match comp_err {
                        Some(ex) => ex,
                        None => allocate_exception(
                            &mut self.state.heap,
                            &self.state.types,
                            TypeId::CHANNEL_CLOSED_EXCEPTION,
                            Some(BuiltInExceptionKind::ChannelClosedException.default_message()),
                        )?,
                    };
                    let fault_task = self.state.heap.alloc_task(
                        closed_task_id,
                        TaskState::Faulted,
                        ManagedValue::Null,
                        Some(ex_ref),
                    )?;
                    current_frame_mut(call_stack)?.push(Value::ObjectRef(fault_task))?;
                    return Ok(true);
                }

                let read_task = self.state.heap.alloc_task(
                    closed_task_id,
                    TaskState::Pending,
                    default_value_for_element_type(&elem_ty),
                    None,
                )?;
                if let HeapObject::Channel {
                    pending_readers, ..
                } = self.state.heap.get_mut(chan_ref)?
                {
                    pending_readers.push_back(read_task);
                }
                if let Some(cts) = cts_ref {
                    self.state.register_cts_cancel_waiter(cts, read_task)?;
                }
                current_frame_mut(call_stack)?.push(Value::ObjectRef(read_task))?;
                Ok(true)
            }
            "WaitToReadAsync" if raw_args.len() <= 1 => {
                let (cts_ref, is_canceled) = if let Some(&ct_val) = raw_args.first() {
                    let (src, canc, _) = self.resolve_ct_arg(call_stack, ct_val, offset)?;
                    (src, canc)
                } else {
                    (None, false)
                };
                let bool_task_id = self
                    .state
                    .types
                    .instantiate_generic_type_by_id_in_assemblies(
                        TypeId::TASK_OF_T,
                        vec![ElementType::Boolean],
                        self.metadatas,
                    )?;
                let mut roots = vec![chan_ref];
                if let Some(c) = cts_ref {
                    roots.push(c);
                }
                self.maybe_collect_garbage(call_stack, &roots)?;

                if is_canceled {
                    let ex_ref = allocate_exception(
                        &mut self.state.heap,
                        &self.state.types,
                        TypeId::TASK_CANCELED_EXCEPTION,
                        Some(BuiltInExceptionKind::TaskCanceledException.default_message()),
                    )?;
                    let task_ref = self.state.heap.alloc_task(
                        bool_task_id,
                        TaskState::Canceled,
                        ManagedValue::Null,
                        Some(ex_ref),
                    )?;
                    current_frame_mut(call_stack)?.push(Value::ObjectRef(task_ref))?;
                    return Ok(true);
                }

                let (has_items, is_completed, comp_err) = match self.state.heap.get(chan_ref)? {
                    HeapObject::Channel {
                        buffer,
                        completed,
                        completion_error,
                        ..
                    } => (!buffer.is_empty(), *completed, *completion_error),
                    _ => (false, true, None),
                };

                if has_items {
                    let done_task = self.state.heap.alloc_task(
                        bool_task_id,
                        TaskState::Completed,
                        ManagedValue::Bool(true),
                        None,
                    )?;
                    current_frame_mut(call_stack)?.push(Value::ObjectRef(done_task))?;
                    return Ok(true);
                }
                if is_completed {
                    let task_ref = if let Some(ex) = comp_err {
                        self.state.heap.alloc_task(
                            bool_task_id,
                            TaskState::Faulted,
                            ManagedValue::Null,
                            Some(ex),
                        )?
                    } else {
                        self.state.heap.alloc_task(
                            bool_task_id,
                            TaskState::Completed,
                            ManagedValue::Bool(false),
                            None,
                        )?
                    };
                    current_frame_mut(call_stack)?.push(Value::ObjectRef(task_ref))?;
                    return Ok(true);
                }

                let wait_task = self.state.heap.alloc_task(
                    bool_task_id,
                    TaskState::Pending,
                    ManagedValue::Bool(false),
                    None,
                )?;
                if let HeapObject::Channel {
                    pending_wait_to_read,
                    ..
                } = self.state.heap.get_mut(chan_ref)?
                {
                    pending_wait_to_read.push_back(wait_task);
                }
                if let Some(cts) = cts_ref {
                    self.state.register_cts_cancel_waiter(cts, wait_task)?;
                }
                current_frame_mut(call_stack)?.push(Value::ObjectRef(wait_task))?;
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    // ========================================================================
    // System.IO.Pipelines.PipeWriter & PipeReader Async Backpressure Streaming
    // ========================================================================

    fn alloc_pipe_read_result_snapshot(
        &mut self,
        pipe_ref: GcRef,
        is_canceled: bool,
        is_completed: bool,
    ) -> Result<GcRef> {
        let bytes: Vec<u8> = match self.state.heap.get(pipe_ref)? {
            HeapObject::Pipe { unread_bytes, .. } => unread_bytes.iter().copied().collect(),
            _ => return Err(ForgeError::runtime(506, "expected Pipe object")),
        };
        let len = bytes.len();
        let seq_type_id = self
            .state
            .types
            .instantiate_generic_type_by_id_in_assemblies(
                TypeId::READONLY_SEQUENCE_OF_T,
                vec![ElementType::U1],
                self.metadatas,
            )?;
        let data_opt = if len == 0 {
            None
        } else {
            Some(
                self.state
                    .heap
                    .alloc_array_with_storage(ArrayElementKind::U8, ArrayStorage::U8(bytes))?,
            )
        };
        let seq_ref = self.state.heap.alloc_readonly_sequence(
            seq_type_id,
            ArrayElementKind::U8,
            data_opt,
            0,
            len,
        )?;
        if let HeapObject::Pipe {
            reading_in_progress,
            snapshot_data,
            snapshot_len,
            ..
        } = self.state.heap.get_mut(pipe_ref)?
        {
            *reading_in_progress = true;
            *snapshot_data = data_opt;
            *snapshot_len = len;
        }
        self.state
            .heap
            .alloc_pipe_read_result(seq_ref, is_canceled, is_completed)
    }

    fn wake_pipe_pending_reader_locked(
        &mut self,
        pipe_ref: GcRef,
    ) -> Result<Vec<PendingContinuation>> {
        let wake_info = match self.state.heap.get_mut(pipe_ref)? {
            HeapObject::Pipe {
                unread_bytes,
                last_examined_rel,
                writer_completed,
                writer_exception,
                read_canceled,
                pending_read,
                ..
            } => {
                let has_new_data = unread_bytes.len() > *last_examined_rel;
                if pending_read.is_some() && (has_new_data || *writer_completed || *read_canceled) {
                    let rt = pending_read.take();
                    let was_canceled = core::mem::replace(read_canceled, false);
                    rt.map(|t| (t, was_canceled, *writer_completed, *writer_exception))
                } else {
                    None
                }
            }
            _ => None,
        };
        let Some((read_task, was_canceled, is_completed, writer_ex)) = wake_info else {
            return Ok(Vec::new());
        };
        let is_pending = self
            .state
            .heap
            .task_info(read_task)
            .is_ok_and(|(_, st, _, _)| st == TaskState::Pending);
        if !is_pending {
            return Ok(Vec::new());
        }
        let transitioned = if let Some(ex_ref) = writer_ex {
            self.state.heap.try_fault_task(read_task, ex_ref)?
        } else {
            let rr = self.alloc_pipe_read_result_snapshot(pipe_ref, was_canceled, is_completed)?;
            self.state
                .heap
                .try_complete_task(read_task, ManagedValue::Object(rr))?
        };
        if transitioned {
            self.state
                .settle_task_and_collect_continuations(read_task, self.threads, None)
        } else {
            Ok(Vec::new())
        }
    }

    fn resume_pipe_pending_flushes_locked(
        &mut self,
        pipe_ref: GcRef,
        force_canceled: bool,
        force_completed: bool,
    ) -> Result<Vec<PendingContinuation>> {
        let (tasks, reader_completed, reader_ex) = match self.state.heap.get_mut(pipe_ref)? {
            HeapObject::Pipe {
                pause_writer_threshold,
                resume_writer_threshold,
                unread_bytes,
                reader_completed,
                reader_exception,
                pending_flushes,
                ..
            } => {
                if pending_flushes.is_empty() {
                    return Ok(Vec::new());
                }
                let below_resume = *pause_writer_threshold == 0
                    || unread_bytes.len() < *resume_writer_threshold
                    || (*resume_writer_threshold == 0 && unread_bytes.is_empty());
                if !force_canceled && !force_completed && !*reader_completed && !below_resume {
                    return Ok(Vec::new());
                }
                let drained: Vec<GcRef> = pending_flushes.drain(..).collect();
                (
                    drained,
                    *reader_completed || force_completed,
                    *reader_exception,
                )
            }
            _ => return Ok(Vec::new()),
        };

        let mut ready = Vec::new();
        for flush_task in tasks {
            let is_pending = self
                .state
                .heap
                .task_info(flush_task)
                .is_ok_and(|(_, st, _, _)| st == TaskState::Pending);
            if !is_pending {
                continue;
            }
            let transitioned = if let Some(ex_ref) = reader_ex {
                self.state.heap.try_fault_task(flush_task, ex_ref)?
            } else {
                let fr = self
                    .state
                    .heap
                    .alloc_pipe_flush_result(force_canceled, reader_completed)?;
                self.state
                    .heap
                    .try_complete_task(flush_task, ManagedValue::Object(fr))?
            };
            if transitioned {
                ready.extend(self.state.settle_task_and_collect_continuations(
                    flush_task,
                    self.threads,
                    None,
                )?);
            }
        }
        Ok(ready)
    }

    #[allow(clippy::too_many_lines)]
    fn perform_pipe_flush_async(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        pipe_ref: GcRef,
        ct_opt: Option<Value>,
        offset: usize,
    ) -> Result<()> {
        let (cts_ref, is_canceled) = if let Some(ct_val) = ct_opt {
            let (src, canc, _) = self.resolve_ct_arg(call_stack, ct_val, offset)?;
            (src, canc)
        } else {
            (None, false)
        };
        let flush_task_type = self
            .state
            .types
            .instantiate_generic_type_by_id_in_assemblies(
                TypeId::TASK_OF_T,
                vec![ElementType::Object],
                self.metadatas,
            )?;

        let mut roots = vec![pipe_ref];
        if let Some(c) = cts_ref {
            roots.push(c);
        }
        self.maybe_collect_garbage(call_stack, &roots)?;

        if is_canceled {
            let ex_ref = allocate_exception(
                &mut self.state.heap,
                &self.state.types,
                TypeId::TASK_CANCELED_EXCEPTION,
                Some(BuiltInExceptionKind::TaskCanceledException.default_message()),
            )?;
            let task_ref = self.state.heap.alloc_task(
                flush_task_type,
                TaskState::Canceled,
                ManagedValue::Null,
                Some(ex_ref),
            )?;
            current_frame_mut(call_stack)?.push(Value::ObjectRef(task_ref))?;
            return Ok(());
        }

        let (writer_completed, reader_completed, reader_ex, flush_canceled, should_pause) =
            match self.state.heap.get_mut(pipe_ref)? {
                HeapObject::Pipe {
                    pause_writer_threshold,
                    active_write_buffer,
                    active_write_offset,
                    uncommitted_bytes,
                    unread_bytes,
                    writer_completed,
                    reader_completed,
                    reader_exception,
                    flush_canceled,
                    ..
                } => {
                    if *writer_completed {
                        (true, *reader_completed, *reader_exception, false, false)
                    } else {
                        if *reader_completed {
                            uncommitted_bytes.clear();
                        } else {
                            unread_bytes.extend(uncommitted_bytes.drain(..));
                        }
                        *active_write_buffer = None;
                        *active_write_offset = 0;
                        let fc = core::mem::replace(flush_canceled, false);
                        let pause = !fc
                            && !*reader_completed
                            && *pause_writer_threshold > 0
                            && unread_bytes.len() >= *pause_writer_threshold;
                        (false, *reader_completed, *reader_exception, fc, pause)
                    }
                }
                _ => return Err(ForgeError::runtime(506, "expected Pipe object")),
            };

        if writer_completed {
            return self.throw_builtin_with_message(
                call_stack,
                BuiltInExceptionKind::InvalidOperationException,
                Some("Writing is not allowed after writer was completed."),
            );
        }

        let ready_conts = self.wake_pipe_pending_reader_locked(pipe_ref)?;

        if let Some(ex_ref) = reader_ex {
            let fault_task = self.state.heap.alloc_task(
                flush_task_type,
                TaskState::Faulted,
                ManagedValue::Null,
                Some(ex_ref),
            )?;
            current_frame_mut(call_stack)?.push(Value::ObjectRef(fault_task))?;
            if !ready_conts.is_empty() {
                self.dispatch_settled_continuations(call_stack, ready_conts, true)?;
            }
            return Ok(());
        }

        if should_pause {
            let pending_task = self.state.heap.alloc_task(
                flush_task_type,
                TaskState::Pending,
                ManagedValue::Null,
                None,
            )?;
            if let HeapObject::Pipe {
                pending_flushes, ..
            } = self.state.heap.get_mut(pipe_ref)?
            {
                pending_flushes.push_back(pending_task);
            }
            if let Some(cts) = cts_ref {
                self.state.register_cts_cancel_waiter(cts, pending_task)?;
            }
            current_frame_mut(call_stack)?.push(Value::ObjectRef(pending_task))?;
            if !ready_conts.is_empty() {
                self.dispatch_settled_continuations(call_stack, ready_conts, true)?;
            }
            return Ok(());
        }

        let fr = self
            .state
            .heap
            .alloc_pipe_flush_result(flush_canceled, reader_completed)?;
        let done_task = self.state.heap.alloc_task(
            flush_task_type,
            TaskState::Completed,
            ManagedValue::Object(fr),
            None,
        )?;
        current_frame_mut(call_stack)?.push(Value::ObjectRef(done_task))?;
        if !ready_conts.is_empty() {
            self.dispatch_settled_continuations(call_stack, ready_conts, true)?;
        }
        Ok(())
    }

    /// Dispatches all methods on `System.IO.Pipelines.PipeWriter` (and `IBufferWriter<byte>`
    /// calls routed to a `PipeWriter`).
    #[allow(clippy::too_many_lines)]
    pub(super) fn execute_pipe_writer_method(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        method_name: &str,
        sig: &MethodSig,
        offset: usize,
    ) -> Result<bool> {
        if matches!(
            method_name,
            "GetMemory" | "GetSpan" | "Advance" | "get_UnflushedBytes"
        ) {
            let mem_byte_ty = self
                .state
                .types
                .instantiate_generic_type_by_id_in_assemblies(
                    TypeId::MEMORY_OF_T,
                    vec![ElementType::U1],
                    self.metadatas,
                )?;
            let span_byte_ty = self
                .state
                .types
                .instantiate_generic_type_by_id_in_assemblies(
                    TypeId::SPAN_OF_T,
                    vec![ElementType::U1],
                    self.metadatas,
                )?;
            let (receiver, core_args) = pop_core_receiver_and_args(call_stack, sig.params.len())?;
            let outcome = self.run_corelib(call_stack, |ctx| {
                dispatch_pipe_writer_buffer_method(
                    ctx,
                    mem_byte_ty,
                    span_byte_ty,
                    method_name,
                    sig,
                    receiver,
                    &core_args,
                )
            })?;
            return self.apply_corelib_outcome(call_stack, outcome);
        }

        let mut raw_args = Vec::with_capacity(sig.params.len());
        let receiver = {
            let frame = current_frame_mut(call_stack)?;
            for _ in 0..sig.params.len() {
                raw_args.push(frame.pop()?);
            }
            frame.pop()?
        };
        raw_args.reverse();

        let Some(writer_ref) = self.expect_non_null_or_throw(call_stack, receiver, "PipeWriter")?
        else {
            return Ok(true);
        };
        let pipe_ref = match self.state.heap.get(writer_ref)? {
            HeapObject::PipeWriter { pipe } => *pipe,
            other => {
                return Err(ForgeError::runtime(
                    506,
                    format!("expected PipeWriter, found {}", other.runtime_type_id()),
                ));
            }
        };

        match method_name {
            "FlushAsync" if raw_args.len() <= 1 => {
                self.perform_pipe_flush_async(
                    call_stack,
                    pipe_ref,
                    raw_args.first().copied(),
                    offset,
                )?;
                Ok(true)
            }
            "WriteAsync" if matches!(raw_args.len(), 1 | 2) => {
                let src_core = raw_args[0].to_core_value()?;
                let bytes = extract_memory_bytes_heap(&self.state.heap, src_core)?;
                let max_temp = self.config.resources.max_temp_alloc_bytes;
                if let Err(outcome) = append_bytes_to_pipe_uncommitted(
                    &mut self.state.heap,
                    pipe_ref,
                    &bytes,
                    max_temp,
                )? {
                    let _ = self.apply_corelib_outcome(call_stack, outcome)?;
                    return Ok(true);
                }
                self.perform_pipe_flush_async(
                    call_stack,
                    pipe_ref,
                    raw_args.get(1).copied(),
                    offset,
                )?;
                Ok(true)
            }
            "Complete" | "CompleteAsync" if raw_args.len() <= 1 => {
                let err_ref = match raw_args.first().copied() {
                    Some(Value::ObjectRef(r)) => Some(r),
                    _ => None,
                };
                if let HeapObject::Pipe {
                    writer_completed,
                    writer_exception,
                    active_write_buffer,
                    active_write_offset,
                    ..
                } = self.state.heap.get_mut(pipe_ref)?
                    && !*writer_completed
                {
                    *writer_completed = true;
                    *writer_exception = err_ref;
                    *active_write_buffer = None;
                    *active_write_offset = 0;
                }
                let ready_conts = self.wake_pipe_pending_reader_locked(pipe_ref)?;
                if method_name == "CompleteAsync" {
                    self.maybe_collect_garbage(call_stack, &[pipe_ref])?;
                    let done = self.state.heap.alloc_task(
                        TypeId::TASK,
                        TaskState::Completed,
                        ManagedValue::Null,
                        None,
                    )?;
                    current_frame_mut(call_stack)?.push(Value::ObjectRef(done))?;
                }
                if !ready_conts.is_empty() {
                    self.dispatch_settled_continuations(call_stack, ready_conts, true)?;
                }
                Ok(true)
            }
            "CancelPendingFlush" if raw_args.is_empty() => {
                let ready_conts = self.resume_pipe_pending_flushes_locked(pipe_ref, true, false)?;
                if ready_conts.is_empty()
                    && let HeapObject::Pipe { flush_canceled, .. } =
                        self.state.heap.get_mut(pipe_ref)?
                {
                    *flush_canceled = true;
                }
                if !ready_conts.is_empty() {
                    self.dispatch_settled_continuations(call_stack, ready_conts, true)?;
                }
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    /// Dispatches all methods on `System.IO.Pipelines.PipeReader`.
    #[allow(clippy::too_many_lines)]
    pub(super) fn execute_pipe_reader_method(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        method_name: &str,
        sig: &MethodSig,
        offset: usize,
    ) -> Result<bool> {
        let mut raw_args = Vec::with_capacity(sig.params.len());
        let receiver = {
            let frame = current_frame_mut(call_stack)?;
            for _ in 0..sig.params.len() {
                raw_args.push(frame.pop()?);
            }
            frame.pop()?
        };
        raw_args.reverse();

        let Some(reader_ref) = self.expect_non_null_or_throw(call_stack, receiver, "PipeReader")?
        else {
            return Ok(true);
        };
        let pipe_ref = match self.state.heap.get(reader_ref)? {
            HeapObject::PipeReader { pipe } => *pipe,
            other => {
                return Err(ForgeError::runtime(
                    506,
                    format!("expected PipeReader, found {}", other.runtime_type_id()),
                ));
            }
        };

        match method_name {
            "TryRead" if raw_args.len() == 1 => {
                let out_addr = raw_args[0];
                let (
                    reader_completed,
                    reading_in_progress,
                    writer_ex,
                    has_ready,
                    was_canceled,
                    writer_completed,
                ) = match self.state.heap.get_mut(pipe_ref)? {
                    HeapObject::Pipe {
                        unread_bytes,
                        last_examined_rel,
                        reading_in_progress,
                        writer_completed,
                        writer_exception,
                        reader_completed,
                        read_canceled,
                        ..
                    } => {
                        let ready = unread_bytes.len() > *last_examined_rel
                            || *writer_completed
                            || *read_canceled;
                        let canc = if ready {
                            core::mem::replace(read_canceled, false)
                        } else {
                            false
                        };
                        (
                            *reader_completed,
                            *reading_in_progress,
                            *writer_exception,
                            ready,
                            canc,
                            *writer_completed,
                        )
                    }
                    _ => return Err(ForgeError::runtime(506, "expected Pipe object")),
                };
                if reader_completed || reading_in_progress {
                    self.throw_builtin_with_message(
                        call_stack,
                        BuiltInExceptionKind::InvalidOperationException,
                        Some("Reading is not allowed after reader was completed or while a read is already in progress."),
                    )?;
                    return Ok(true);
                }
                if let Some(ex_ref) = writer_ex {
                    self.dispatch_managed_exception(call_stack, ex_ref)?;
                    return Ok(true);
                }
                self.maybe_collect_garbage(call_stack, &[pipe_ref])?;
                if has_ready {
                    let rr = self.alloc_pipe_read_result_snapshot(
                        pipe_ref,
                        was_canceled,
                        writer_completed,
                    )?;
                    self.write_managed_address(call_stack, out_addr, Value::ObjectRef(rr), offset)?;
                    current_frame_mut(call_stack)?.push(Value::I32(1))?;
                } else {
                    let seq_ty = self
                        .state
                        .types
                        .instantiate_generic_type_by_id_in_assemblies(
                            TypeId::READONLY_SEQUENCE_OF_T,
                            vec![ElementType::U1],
                            self.metadatas,
                        )?;
                    let empty_seq = self.state.heap.alloc_readonly_sequence(
                        seq_ty,
                        ArrayElementKind::U8,
                        None,
                        0,
                        0,
                    )?;
                    let empty_rr = self
                        .state
                        .heap
                        .alloc_pipe_read_result(empty_seq, false, false)?;
                    self.write_managed_address(
                        call_stack,
                        out_addr,
                        Value::ObjectRef(empty_rr),
                        offset,
                    )?;
                    current_frame_mut(call_stack)?.push(Value::I32(0))?;
                }
                Ok(true)
            }
            "ReadAsync" if raw_args.len() <= 1 => {
                let (cts_ref, is_canceled) = if let Some(&ct_val) = raw_args.first() {
                    let (src, canc, _) = self.resolve_ct_arg(call_stack, ct_val, offset)?;
                    (src, canc)
                } else {
                    (None, false)
                };
                let read_task_type = self
                    .state
                    .types
                    .instantiate_generic_type_by_id_in_assemblies(
                        TypeId::TASK_OF_T,
                        vec![ElementType::Object],
                        self.metadatas,
                    )?;
                let mut roots = vec![pipe_ref];
                if let Some(c) = cts_ref {
                    roots.push(c);
                }
                self.maybe_collect_garbage(call_stack, &roots)?;

                if is_canceled {
                    let ex_ref = allocate_exception(
                        &mut self.state.heap,
                        &self.state.types,
                        TypeId::TASK_CANCELED_EXCEPTION,
                        Some(BuiltInExceptionKind::TaskCanceledException.default_message()),
                    )?;
                    let task_ref = self.state.heap.alloc_task(
                        read_task_type,
                        TaskState::Canceled,
                        ManagedValue::Null,
                        Some(ex_ref),
                    )?;
                    current_frame_mut(call_stack)?.push(Value::ObjectRef(task_ref))?;
                    return Ok(true);
                }

                let (
                    reader_completed,
                    reading_in_progress,
                    writer_ex,
                    has_ready,
                    was_canceled,
                    writer_completed,
                ) = match self.state.heap.get_mut(pipe_ref)? {
                    HeapObject::Pipe {
                        unread_bytes,
                        last_examined_rel,
                        reading_in_progress,
                        writer_completed,
                        writer_exception,
                        reader_completed,
                        read_canceled,
                        ..
                    } => {
                        let ready = unread_bytes.len() > *last_examined_rel
                            || *writer_completed
                            || *read_canceled;
                        let canc = if ready {
                            core::mem::replace(read_canceled, false)
                        } else {
                            false
                        };
                        (
                            *reader_completed,
                            *reading_in_progress,
                            *writer_exception,
                            ready,
                            canc,
                            *writer_completed,
                        )
                    }
                    _ => return Err(ForgeError::runtime(506, "expected Pipe object")),
                };

                if reader_completed || reading_in_progress {
                    self.throw_builtin_with_message(
                        call_stack,
                        BuiltInExceptionKind::InvalidOperationException,
                        Some("Reading is not allowed after reader was completed or while a read is already in progress."),
                    )?;
                    return Ok(true);
                }
                if let Some(ex_ref) = writer_ex {
                    let fault_task = self.state.heap.alloc_task(
                        read_task_type,
                        TaskState::Faulted,
                        ManagedValue::Null,
                        Some(ex_ref),
                    )?;
                    current_frame_mut(call_stack)?.push(Value::ObjectRef(fault_task))?;
                    return Ok(true);
                }
                if has_ready {
                    let rr = self.alloc_pipe_read_result_snapshot(
                        pipe_ref,
                        was_canceled,
                        writer_completed,
                    )?;
                    let done_task = self.state.heap.alloc_task(
                        read_task_type,
                        TaskState::Completed,
                        ManagedValue::Object(rr),
                        None,
                    )?;
                    current_frame_mut(call_stack)?.push(Value::ObjectRef(done_task))?;
                    return Ok(true);
                }

                let pending_task = self.state.heap.alloc_task(
                    read_task_type,
                    TaskState::Pending,
                    ManagedValue::Null,
                    None,
                )?;
                if let HeapObject::Pipe { pending_read, .. } = self.state.heap.get_mut(pipe_ref)? {
                    *pending_read = Some(pending_task);
                }
                if let Some(cts) = cts_ref {
                    self.state.register_cts_cancel_waiter(cts, pending_task)?;
                }
                current_frame_mut(call_stack)?.push(Value::ObjectRef(pending_task))?;
                Ok(true)
            }
            "AdvanceTo" if matches!(raw_args.len(), 1 | 2) => {
                let consumed_core = raw_args[0].to_core_value()?;
                let examined_core = raw_args
                    .get(1)
                    .copied()
                    .unwrap_or(raw_args[0])
                    .to_core_value()?;
                let (c_obj, c_int) = read_sequence_position_heap(&self.state.heap, consumed_core)?;
                let (e_obj, e_int) = read_sequence_position_heap(&self.state.heap, examined_core)?;

                let (reading_in_progress, snap_data, snap_len) =
                    match self.state.heap.get(pipe_ref)? {
                        HeapObject::Pipe {
                            reading_in_progress,
                            snapshot_data,
                            snapshot_len,
                            ..
                        } => (*reading_in_progress, *snapshot_data, *snapshot_len),
                        _ => return Err(ForgeError::runtime(506, "expected Pipe object")),
                    };
                if !reading_in_progress {
                    self.throw_builtin_with_message(
                        call_stack,
                        BuiltInExceptionKind::InvalidOperationException,
                        Some("No reading operation to complete."),
                    )?;
                    return Ok(true);
                }

                let validate_pos = |obj: Option<GcRef>, int: i32| -> Option<usize> {
                    let u = usize::try_from(int).ok()?;
                    if snap_len == 0 {
                        (u == 0 && (obj.is_none() || obj == snap_data)).then_some(0)
                    } else if obj == snap_data && u <= snap_len {
                        Some(u)
                    } else {
                        None
                    }
                };
                let (Some(c_rel), Some(e_rel)) =
                    (validate_pos(c_obj, c_int), validate_pos(e_obj, e_int))
                else {
                    self.throw_builtin(
                        call_stack,
                        BuiltInExceptionKind::ArgumentOutOfRangeException,
                    )?;
                    return Ok(true);
                };
                if c_rel > e_rel {
                    self.throw_builtin(
                        call_stack,
                        BuiltInExceptionKind::ArgumentOutOfRangeException,
                    )?;
                    return Ok(true);
                }

                if let HeapObject::Pipe {
                    unread_bytes,
                    last_examined_rel,
                    reading_in_progress,
                    snapshot_data,
                    snapshot_len,
                    ..
                } = self.state.heap.get_mut(pipe_ref)?
                {
                    let drain_n = c_rel.min(unread_bytes.len());
                    unread_bytes.drain(..drain_n);
                    *last_examined_rel = e_rel.saturating_sub(drain_n).min(unread_bytes.len());
                    *reading_in_progress = false;
                    *snapshot_data = None;
                    *snapshot_len = 0;
                }

                let ready_conts =
                    self.resume_pipe_pending_flushes_locked(pipe_ref, false, false)?;
                if !ready_conts.is_empty() {
                    self.dispatch_settled_continuations(call_stack, ready_conts, true)?;
                }
                Ok(true)
            }
            "Complete" | "CompleteAsync" if raw_args.len() <= 1 => {
                let err_ref = match raw_args.first().copied() {
                    Some(Value::ObjectRef(r)) => Some(r),
                    _ => None,
                };
                if let HeapObject::Pipe {
                    unread_bytes,
                    last_examined_rel,
                    reading_in_progress,
                    snapshot_data,
                    snapshot_len,
                    reader_completed,
                    reader_exception,
                    ..
                } = self.state.heap.get_mut(pipe_ref)?
                    && !*reader_completed
                {
                    *reader_completed = true;
                    *reader_exception = err_ref;
                    unread_bytes.clear();
                    *last_examined_rel = 0;
                    *reading_in_progress = false;
                    *snapshot_data = None;
                    *snapshot_len = 0;
                }
                let ready_conts = self.resume_pipe_pending_flushes_locked(pipe_ref, false, true)?;
                if method_name == "CompleteAsync" {
                    self.maybe_collect_garbage(call_stack, &[pipe_ref])?;
                    let done = self.state.heap.alloc_task(
                        TypeId::TASK,
                        TaskState::Completed,
                        ManagedValue::Null,
                        None,
                    )?;
                    current_frame_mut(call_stack)?.push(Value::ObjectRef(done))?;
                }
                if !ready_conts.is_empty() {
                    self.dispatch_settled_continuations(call_stack, ready_conts, true)?;
                }
                Ok(true)
            }
            "CancelPendingRead" if raw_args.is_empty() => {
                if let HeapObject::Pipe { read_canceled, .. } = self.state.heap.get_mut(pipe_ref)? {
                    *read_canceled = true;
                }
                let ready_conts = self.wake_pipe_pending_reader_locked(pipe_ref)?;
                if !ready_conts.is_empty() {
                    self.dispatch_settled_continuations(call_stack, ready_conts, true)?;
                }
                Ok(true)
            }
            _ => Ok(false),
        }
    }
}
