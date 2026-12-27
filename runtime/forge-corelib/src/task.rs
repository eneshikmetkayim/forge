//! `System.Threading.Tasks.Task`, `Task<T>`, `TaskAwaiter`, `TaskAwaiter<T>`,
//! `AsyncTaskMethodBuilder`, and `AsyncTaskMethodBuilder<T>` intrinsics (`Phase 11A`).
//!
//! All `Task` objects live on [`forge_gc::GcHeap`] as [`forge_gc::HeapObject::Task`] so
//! both completed object results and captured managed exceptions are precisely traced
//! across garbage collection cycles.

use forge_cts::default_value_for_element_type;
use forge_eh::{BuiltInExceptionKind, allocate_exception, exception_message};
use forge_foundation::{ForgeError, Result};
use forge_gc::{GcHeap, GcRef, HeapObject, ManagedValue, TaskState, TypeId};
use forge_metadata::{ElementType, MethodSig};

use crate::{CoreLibContext, CoreLibOutcome, CoreValue, collect_roots, require_arg};

/// Inspects a managed `CancellationToken` value (`ObjectRef`, `ByRef`, or `Null`) and
/// returns `(source_cts_ref, is_canceled, can_be_canceled)`.
///
/// # Errors
///
/// Returns a [`ForgeError`] if `val` is neither null nor a valid `CancellationToken` handle.
pub fn inspect_cancellation_token(
    heap: &GcHeap,
    val: CoreValue,
) -> Result<(Option<GcRef>, bool, bool)> {
    match val {
        CoreValue::Null => Ok((None, false, false)),
        CoreValue::ObjectRef(r) => match heap.get(r)? {
            HeapObject::CancellationToken {
                source,
                always_canceled,
            } => {
                if *always_canceled {
                    return Ok((None, true, true));
                }
                if let Some(cts_ref) = *source {
                    let canceled = matches!(
                        heap.get(cts_ref)?,
                        HeapObject::CancellationTokenSource { canceled: true, .. }
                    );
                    Ok((Some(cts_ref), canceled, true))
                } else {
                    Ok((None, false, false))
                }
            }
            other => Err(ForgeError::runtime(
                509,
                format!(
                    "expected System.Threading.CancellationToken, found type {}",
                    other.runtime_type_id()
                ),
            )),
        },
        other => Err(ForgeError::runtime(
            509,
            format!("expected System.Threading.CancellationToken value, found {other}"),
        )),
    }
}

fn resolve_cancellation_token_value(
    ctx: &CoreLibContext<'_>,
    val: CoreValue,
) -> Result<(Option<GcRef>, bool, bool)> {
    let raw = match val {
        CoreValue::ByRef(target) => ctx.load_byref(target)?,
        other => other,
    };
    inspect_cancellation_token(ctx.heap, raw)
}

fn resolve_task_handle(
    ctx: &CoreLibContext<'_>,
    val: CoreValue,
    context: &str,
) -> Result<Option<GcRef>> {
    let raw = match val {
        CoreValue::ByRef(target) => ctx.load_byref(target)?,
        other => other,
    };
    match raw {
        CoreValue::ObjectRef(r) => Ok(Some(r)),
        CoreValue::Null => Ok(None),
        other => Err(ForgeError::runtime(
            509,
            format!("expected Task/TaskAwaiter handle in {context}, found {other}"),
        )),
    }
}

fn resolve_or_init_builder_task(
    ctx: &mut CoreLibContext<'_>,
    receiver: CoreValue,
    task_type_id: TypeId,
    default_result: ManagedValue,
    context: &str,
) -> Result<GcRef> {
    match receiver {
        CoreValue::ByRef(target) => {
            let current = ctx.load_byref(target)?;
            match current {
                CoreValue::ObjectRef(r) => Ok(r),
                CoreValue::Null => {
                    let roots = collect_roots(Some(receiver), &[]);
                    ctx.maybe_gc(&roots)?;
                    let task_ref = ctx.heap.alloc_task(
                        task_type_id,
                        TaskState::Pending,
                        default_result,
                        None,
                    )?;
                    ctx.store_byref(target, CoreValue::ObjectRef(task_ref))?;
                    Ok(task_ref)
                }
                other => Err(ForgeError::runtime(
                    509,
                    format!("expected AsyncTaskMethodBuilder handle in {context}, found {other}"),
                )),
            }
        }
        CoreValue::ObjectRef(r) => Ok(r),
        other => Err(ForgeError::runtime(
            509,
            format!("expected AsyncTaskMethodBuilder receiver in {context}, found {other}"),
        )),
    }
}

fn aggregate_exception_outcome(ctx: &CoreLibContext<'_>, ex_ref: GcRef) -> Result<CoreLibOutcome> {
    let inner_msg = exception_message(ctx.heap, ctx.types, ex_ref)?;
    Ok(CoreLibOutcome::throw_with_message(
        BuiltInExceptionKind::AggregateException,
        format!("One or more errors occurred. ({inner_msg})"),
    ))
}

fn pending_task_block_error() -> CoreLibOutcome {
    CoreLibOutcome::throw_with_message(
        BuiltInExceptionKind::InvalidOperationException,
        "Cannot synchronously complete a pending Task in deterministic single-threaded execution.",
    )
}

/// Dispatches non-generic static methods on `System.Threading.Tasks.Task`:
/// - `Task.CompletedTask` (`get_CompletedTask`)
/// - `Task.FromException(Exception)`
/// - `Task.FromCanceled(CancellationToken)`
pub(crate) fn dispatch_task_static(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    match (method_name, sig.params.as_slice()) {
        ("get_CompletedTask", []) => {
            ctx.maybe_gc(&[])?;
            let task_ref = ctx.heap.alloc_task(
                TypeId::TASK,
                TaskState::Completed,
                ManagedValue::Null,
                None,
            )?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                task_ref,
            ))))
        }
        ("FromException", [_]) => {
            let ex_arg = require_arg(args, 0)?;
            let ex_ref = match ex_arg {
                CoreValue::ObjectRef(r) => r,
                CoreValue::Null => {
                    return Ok(CoreLibOutcome::throw_with_message(
                        BuiltInExceptionKind::ArgumentNullException,
                        "Value cannot be null. (Parameter 'exception')",
                    ));
                }
                other => {
                    return Err(ForgeError::runtime(
                        509,
                        format!("Task.FromException expected Exception object, found {other}"),
                    ));
                }
            };
            ctx.maybe_gc(&[ex_ref])?;
            let task_ref = ctx.heap.alloc_task(
                TypeId::TASK,
                TaskState::Faulted,
                ManagedValue::Null,
                Some(ex_ref),
            )?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                task_ref,
            ))))
        }
        ("FromCanceled", [_]) => {
            let ct_arg = require_arg(args, 0)?;
            let (_, is_canceled, _) = resolve_cancellation_token_value(ctx, ct_arg)?;
            if !is_canceled {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                    "Specified argument was out of the range of valid values. (Parameter 'cancellationToken')",
                ));
            }
            let roots = collect_roots(None, args);
            ctx.maybe_gc(&roots)?;
            let ex_ref = allocate_exception(
                ctx.heap,
                ctx.types,
                TypeId::TASK_CANCELED_EXCEPTION,
                Some(BuiltInExceptionKind::TaskCanceledException.default_message()),
            )?;
            let task_ref = ctx.heap.alloc_task(
                TypeId::TASK,
                TaskState::Canceled,
                ManagedValue::Null,
                Some(ex_ref),
            )?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                task_ref,
            ))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

/// Dispatches generic static methods on `System.Threading.Tasks.Task` and `ValueTask`:
/// - `Task.FromResult<T>(T)` / `ValueTask.FromResult<T>(T)`
/// - `Task.FromException<T>(Exception)` / `ValueTask.FromException<T>(Exception)`
/// - `Task.FromCanceled<T>(CancellationToken)` / `ValueTask.FromCanceled<T>(CancellationToken)`
///
/// # Errors
///
/// Returns a [`ForgeError`] if argument conversion or managed heap allocation fails.
pub fn dispatch_task_generic_static(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    closed_task_type_id: TypeId,
    result_type: &ElementType,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    match method_name {
        "FromResult" => {
            let val = require_arg(args, 0)?;
            let managed = val.into_managed(result_type)?;
            let roots = collect_roots(None, args);
            ctx.maybe_gc(&roots)?;
            let task_ref =
                ctx.heap
                    .alloc_task(closed_task_type_id, TaskState::Completed, managed, None)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                task_ref,
            ))))
        }
        "FromException" => {
            let ex_arg = require_arg(args, 0)?;
            let ex_ref = match ex_arg {
                CoreValue::ObjectRef(r) => r,
                CoreValue::Null => {
                    return Ok(CoreLibOutcome::throw_with_message(
                        BuiltInExceptionKind::ArgumentNullException,
                        "Value cannot be null. (Parameter 'exception')",
                    ));
                }
                other => {
                    return Err(ForgeError::runtime(
                        509,
                        format!("Task.FromException<T> expected Exception object, found {other}"),
                    ));
                }
            };
            ctx.maybe_gc(&[ex_ref])?;
            let task_ref = ctx.heap.alloc_task(
                closed_task_type_id,
                TaskState::Faulted,
                ManagedValue::Null,
                Some(ex_ref),
            )?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                task_ref,
            ))))
        }
        "FromCanceled" => {
            let ct_arg = require_arg(args, 0)?;
            let (_, is_canceled, _) = resolve_cancellation_token_value(ctx, ct_arg)?;
            if !is_canceled {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                    "Specified argument was out of the range of valid values. (Parameter 'cancellationToken')",
                ));
            }
            let roots = collect_roots(None, args);
            ctx.maybe_gc(&roots)?;
            let ex_ref = allocate_exception(
                ctx.heap,
                ctx.types,
                TypeId::TASK_CANCELED_EXCEPTION,
                Some(BuiltInExceptionKind::TaskCanceledException.default_message()),
            )?;
            let task_ref = ctx.heap.alloc_task(
                closed_task_type_id,
                TaskState::Canceled,
                ManagedValue::Null,
                Some(ex_ref),
            )?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                task_ref,
            ))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

/// Dispatches instance methods on non-generic `System.Threading.Tasks.Task` (and inherited
/// `Task` members invoked on `Task<T>` receivers).
pub(crate) fn dispatch_task_instance(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    receiver: CoreValue,
) -> Result<CoreLibOutcome> {
    if !sig.params.is_empty() {
        return Ok(CoreLibOutcome::NotHandled);
    }
    let Some(task_ref) = resolve_task_handle(ctx, receiver, "System.Threading.Tasks.Task")? else {
        return Ok(CoreLibOutcome::throw(
            BuiltInExceptionKind::NullReferenceException,
        ));
    };
    let (_, state, _, exception) = ctx.heap.task_info(task_ref)?;

    match method_name {
        "get_IsCompleted" => Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
            state != TaskState::Pending,
        ))))),
        "get_IsCompletedSuccessfully" => Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(
            i32::from(state == TaskState::Completed),
        )))),
        "get_IsFaulted" => Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
            state == TaskState::Faulted,
        ))))),
        "get_IsCanceled" => Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
            state == TaskState::Canceled,
        ))))),
        "GetAwaiter" | "AsTask" => Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
            task_ref,
        )))),
        "Wait" => match state {
            TaskState::Completed => Ok(CoreLibOutcome::Returned(None)),
            TaskState::Faulted => match exception {
                Some(ex_ref) => aggregate_exception_outcome(ctx, ex_ref),
                None => Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::AggregateException,
                )),
            },
            TaskState::Canceled => match exception {
                Some(ex_ref) => aggregate_exception_outcome(ctx, ex_ref),
                None => Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::AggregateException,
                    format!(
                        "One or more errors occurred. ({})",
                        BuiltInExceptionKind::TaskCanceledException.default_message()
                    ),
                )),
            },
            TaskState::Pending => Ok(pending_task_block_error()),
        },
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

/// Dispatches instance methods on closed `System.Threading.Tasks.Task<T>` and `ValueTask<T>`.
///
/// # Errors
///
/// Returns a [`ForgeError`] if the receiver handle is invalid or not a managed `Task`.
pub fn dispatch_task_of_t_instance(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    receiver: CoreValue,
) -> Result<CoreLibOutcome> {
    if !sig.params.is_empty() {
        return Ok(CoreLibOutcome::NotHandled);
    }
    let Some(task_ref) = resolve_task_handle(ctx, receiver, "System.Threading.Tasks.Task<T>")?
    else {
        return Ok(CoreLibOutcome::throw(
            BuiltInExceptionKind::NullReferenceException,
        ));
    };
    let (_, state, result, exception) = ctx.heap.task_info(task_ref)?;

    match method_name {
        "GetAwaiter" | "AsTask" => Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
            task_ref,
        )))),
        "get_Result" => match state {
            TaskState::Completed => Ok(CoreLibOutcome::Returned(Some(CoreValue::from_managed(
                result,
            )))),
            TaskState::Faulted => match exception {
                Some(ex_ref) => aggregate_exception_outcome(ctx, ex_ref),
                None => Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::AggregateException,
                )),
            },
            TaskState::Canceled => match exception {
                Some(ex_ref) => aggregate_exception_outcome(ctx, ex_ref),
                None => Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::AggregateException,
                    format!(
                        "One or more errors occurred. ({})",
                        BuiltInExceptionKind::TaskCanceledException.default_message()
                    ),
                )),
            },
            TaskState::Pending => Ok(pending_task_block_error()),
        },
        "get_IsCompleted"
        | "get_IsCompletedSuccessfully"
        | "get_IsFaulted"
        | "get_IsCanceled"
        | "Wait" => dispatch_task_instance(ctx, method_name, sig, receiver),
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

/// Dispatches instance methods on `System.Runtime.CompilerServices.TaskAwaiter`,
/// `TaskAwaiter<T>`, `ValueTaskAwaiter`, and `ValueTaskAwaiter<T>`.
///
/// # Errors
///
/// Returns a [`ForgeError`] if the awaiter handle is invalid or does not reference a `Task`.
pub fn dispatch_task_awaiter_instance(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    is_generic: bool,
    sig: &MethodSig,
    receiver: CoreValue,
) -> Result<CoreLibOutcome> {
    if !sig.params.is_empty() {
        return Ok(CoreLibOutcome::NotHandled);
    }
    let Some(task_ref) = resolve_task_handle(ctx, receiver, "TaskAwaiter")? else {
        return Ok(CoreLibOutcome::throw(
            BuiltInExceptionKind::NullReferenceException,
        ));
    };
    let (_, state, result, exception) = ctx.heap.task_info(task_ref)?;

    match method_name {
        "get_IsCompleted" => Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
            state != TaskState::Pending,
        ))))),
        "GetResult" => match state {
            TaskState::Completed => {
                if is_generic {
                    Ok(CoreLibOutcome::Returned(Some(CoreValue::from_managed(
                        result,
                    ))))
                } else {
                    Ok(CoreLibOutcome::Returned(None))
                }
            }
            TaskState::Faulted => match exception {
                Some(ex_ref) => Ok(CoreLibOutcome::RethrowObject(ex_ref)),
                None => Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::InvalidOperationException,
                )),
            },
            TaskState::Canceled => match exception {
                Some(ex_ref) => Ok(CoreLibOutcome::RethrowObject(ex_ref)),
                None => Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::TaskCanceledException,
                )),
            },
            TaskState::Pending => Ok(pending_task_block_error()),
        },
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

/// Dispatches instance methods on `System.Threading.Tasks.ValueTask` (supporting default
/// `null` `ValueTask` as a completed task).
pub(crate) fn dispatch_value_task_instance(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    receiver: CoreValue,
) -> Result<CoreLibOutcome> {
    if !sig.params.is_empty() {
        return Ok(CoreLibOutcome::NotHandled);
    }
    let Some(task_ref) = resolve_task_handle(ctx, receiver, "System.Threading.Tasks.ValueTask")?
    else {
        return match method_name {
            "get_IsCompleted" | "get_IsCompletedSuccessfully" => {
                Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(1))))
            }
            "get_IsFaulted" | "get_IsCanceled" => {
                Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(0))))
            }
            "GetAwaiter" | "AsTask" => {
                ctx.maybe_gc(&[])?;
                let completed = ctx.heap.alloc_task(
                    TypeId::TASK,
                    TaskState::Completed,
                    ManagedValue::Null,
                    None,
                )?;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                    completed,
                ))))
            }
            _ => Ok(CoreLibOutcome::NotHandled),
        };
    };
    dispatch_task_instance(ctx, method_name, sig, CoreValue::ObjectRef(task_ref))
}

/// Dispatches `newobj` on `System.Threading.Tasks.ValueTask` (`.ctor(Task)`).
pub(crate) fn dispatch_value_task_ctor(
    ctx: &mut CoreLibContext<'_>,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    if sig.params.len() != 1 {
        return Ok(CoreLibOutcome::NotHandled);
    }
    match require_arg(args, 0)? {
        CoreValue::ObjectRef(task_ref) => {
            let _ = ctx.heap.task_info(task_ref)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                task_ref,
            ))))
        }
        CoreValue::Null => Ok(CoreLibOutcome::throw_with_message(
            BuiltInExceptionKind::ArgumentNullException,
            "Value cannot be null. (Parameter 'task')",
        )),
        other => Err(ForgeError::runtime(
            509,
            format!("ValueTask..ctor expected Task, found {other}"),
        )),
    }
}

/// Dispatches `newobj` on `System.Threading.Tasks.ValueTask<T>` (`.ctor(T)` or `.ctor(Task<T>)`).
///
/// # Errors
///
/// Returns a [`ForgeError`] if argument conversion or heap allocation fails.
pub fn dispatch_value_task_of_t_ctor(
    ctx: &mut CoreLibContext<'_>,
    closed_task_type_id: TypeId,
    result_type: &ElementType,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    if sig.params.len() != 1 {
        return Ok(CoreLibOutcome::NotHandled);
    }
    let arg = require_arg(args, 0)?;
    if let CoreValue::ObjectRef(r) = arg
        && matches!(ctx.heap.get(r), Ok(HeapObject::Task { .. }))
        && !matches!(result_type, ElementType::Class(_) | ElementType::GenericInst { .. } if ctx.heap.object_type_id(r).ok() == Some(closed_task_type_id))
    {
        // Note: `new ValueTask<T>(Task<T> task)` passes a Task<T>.
        return Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))));
    }
    let managed = arg.into_managed(result_type)?;
    let roots = collect_roots(None, args);
    ctx.maybe_gc(&roots)?;
    let task_ref = ctx
        .heap
        .alloc_task(closed_task_type_id, TaskState::Completed, managed, None)?;
    Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
        task_ref,
    ))))
}

/// Dispatches static methods on `System.Threading.CancellationToken` (`get_None`,
/// `op_Equality`, `op_Inequality`).
pub(crate) fn dispatch_cancellation_token_static(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    match (method_name, sig.params.as_slice()) {
        ("get_None", []) => {
            ctx.maybe_gc(&[])?;
            let ct_ref = ctx.heap.alloc_cancellation_token(None, false)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(ct_ref))))
        }
        ("op_Equality" | "op_Inequality", [_, _]) => {
            let lhs = resolve_cancellation_token_value(ctx, require_arg(args, 0)?)?;
            let rhs = resolve_cancellation_token_value(ctx, require_arg(args, 1)?)?;
            let eq = lhs.0 == rhs.0 && (lhs.0.is_some() || lhs.1 == rhs.1);
            let res = if method_name == "op_Equality" {
                eq
            } else {
                !eq
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                res,
            )))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

/// Dispatches `newobj` on `System.Threading.CancellationToken` (`.ctor(bool canceled)`).
pub(crate) fn dispatch_cancellation_token_ctor(
    ctx: &mut CoreLibContext<'_>,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    if sig.params.len() != 1 {
        return Ok(CoreLibOutcome::NotHandled);
    }
    let canceled = require_arg(args, 0)?.expect_i32("CancellationToken..ctor(bool)")? != 0;
    ctx.maybe_gc(&[])?;
    let ct_ref = ctx.heap.alloc_cancellation_token(None, canceled)?;
    Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(ct_ref))))
}

/// Dispatches pure read/query instance methods on `System.Threading.CancellationToken`
/// (`get_IsCancellationRequested`, `get_CanBeCanceled`, `ThrowIfCancellationRequested`,
/// `Equals`). (`Register` is dispatched in `forge-interpreter` because it may invoke an
/// `Action` delegate immediately.)
pub(crate) fn dispatch_cancellation_token_instance(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    receiver: CoreValue,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let (source, is_canceled, can_be_canceled) = resolve_cancellation_token_value(ctx, receiver)?;
    match (method_name, sig.params.as_slice()) {
        ("get_IsCancellationRequested", []) => Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(
            i32::from(is_canceled),
        )))),
        ("get_CanBeCanceled", []) => Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
            can_be_canceled,
        ))))),
        ("ThrowIfCancellationRequested", []) => {
            if is_canceled {
                Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::OperationCanceledException,
                ))
            } else {
                Ok(CoreLibOutcome::Returned(None))
            }
        }
        ("Equals", [_]) => {
            let rhs = resolve_cancellation_token_value(ctx, require_arg(args, 0)?)?;
            let eq = source == rhs.0 && (source.is_some() || is_canceled == rhs.1);
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                eq,
            )))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

/// Dispatches static methods on `System.Runtime.CompilerServices.AsyncTaskMethodBuilder`
/// (`Create()`).
pub(crate) fn dispatch_builder_static(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
) -> Result<CoreLibOutcome> {
    if method_name == "Create" && sig.params.is_empty() {
        ctx.maybe_gc(&[])?;
        let task_ref =
            ctx.heap
                .alloc_task(TypeId::TASK, TaskState::Pending, ManagedValue::Null, None)?;
        return Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
            task_ref,
        ))));
    }
    Ok(CoreLibOutcome::NotHandled)
}

/// Dispatches static methods on `AsyncTaskMethodBuilder<T>` (`Create()`).
///
/// # Errors
///
/// Returns a [`ForgeError`] if managed `Task` allocation fails.
pub fn dispatch_builder_of_t_static(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    closed_task_type_id: TypeId,
    default_result: ManagedValue,
    sig: &MethodSig,
) -> Result<CoreLibOutcome> {
    if method_name == "Create" && sig.params.is_empty() {
        ctx.maybe_gc(&[])?;
        let task_ref = ctx.heap.alloc_task(
            closed_task_type_id,
            TaskState::Pending,
            default_result,
            None,
        )?;
        return Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
            task_ref,
        ))));
    }
    Ok(CoreLibOutcome::NotHandled)
}

/// Dispatches non-generic instance methods on `AsyncTaskMethodBuilder` (`get_Task`,
/// `SetResult()`, `SetException(Exception)`, `SetStateMachine(IAsyncStateMachine)`).
pub(crate) fn dispatch_builder_instance(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    receiver: CoreValue,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    match (method_name, sig.params.as_slice()) {
        ("get_Task", []) => {
            let task_ref = resolve_or_init_builder_task(
                ctx,
                receiver,
                TypeId::TASK,
                ManagedValue::Null,
                "AsyncTaskMethodBuilder::get_Task",
            )?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                task_ref,
            ))))
        }
        ("SetResult", []) => {
            let task_ref = resolve_or_init_builder_task(
                ctx,
                receiver,
                TypeId::TASK,
                ManagedValue::Null,
                "AsyncTaskMethodBuilder::SetResult",
            )?;
            ctx.heap.complete_task(task_ref, ManagedValue::Null)?;
            Ok(CoreLibOutcome::TaskSettled(task_ref))
        }
        ("SetException", [_]) => {
            let ex_arg = require_arg(args, 0)?;
            let ex_ref = match ex_arg {
                CoreValue::ObjectRef(r) => r,
                CoreValue::Null => {
                    return Ok(CoreLibOutcome::throw_with_message(
                        BuiltInExceptionKind::ArgumentNullException,
                        "Value cannot be null. (Parameter 'exception')",
                    ));
                }
                other => {
                    return Err(ForgeError::runtime(
                        509,
                        format!(
                            "AsyncTaskMethodBuilder.SetException expected Exception, found {other}"
                        ),
                    ));
                }
            };
            let task_ref = resolve_or_init_builder_task(
                ctx,
                receiver,
                TypeId::TASK,
                ManagedValue::Null,
                "AsyncTaskMethodBuilder::SetException",
            )?;
            let ex_ty = ctx.heap.object_type_id(ex_ref)?;
            if ctx
                .types
                .is_subtype_of(ex_ty, TypeId::OPERATION_CANCELED_EXCEPTION)
            {
                ctx.heap.cancel_task(task_ref, Some(ex_ref))?;
            } else {
                ctx.heap.fault_task(task_ref, ex_ref)?;
            }
            Ok(CoreLibOutcome::TaskSettled(task_ref))
        }
        ("SetStateMachine", [_]) => Ok(CoreLibOutcome::Returned(None)),
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

/// Dispatches non-generic instance methods on `AsyncTaskMethodBuilder<T>` (`get_Task`,
/// `SetResult(T)`, `SetException(Exception)`, `SetStateMachine(IAsyncStateMachine)`).
///
/// # Errors
///
/// Returns a [`ForgeError`] if the builder handle, result type conversion, or heap mutation fails.
pub fn dispatch_builder_of_t_instance(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    closed_task_type_id: TypeId,
    result_type: &ElementType,
    sig: &MethodSig,
    receiver: CoreValue,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let default_result = default_value_for_element_type(result_type);
    match (method_name, sig.params.as_slice()) {
        ("get_Task", []) => {
            let task_ref = resolve_or_init_builder_task(
                ctx,
                receiver,
                closed_task_type_id,
                default_result,
                "AsyncTaskMethodBuilder<T>::get_Task",
            )?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                task_ref,
            ))))
        }
        ("SetResult", [_]) => {
            let val = require_arg(args, 0)?;
            let managed = val.into_managed(result_type)?;
            let task_ref = resolve_or_init_builder_task(
                ctx,
                receiver,
                closed_task_type_id,
                default_result,
                "AsyncTaskMethodBuilder<T>::SetResult",
            )?;
            ctx.heap.complete_task(task_ref, managed)?;
            Ok(CoreLibOutcome::TaskSettled(task_ref))
        }
        ("SetException", [_]) => {
            let ex_arg = require_arg(args, 0)?;
            let ex_ref = match ex_arg {
                CoreValue::ObjectRef(r) => r,
                CoreValue::Null => {
                    return Ok(CoreLibOutcome::throw_with_message(
                        BuiltInExceptionKind::ArgumentNullException,
                        "Value cannot be null. (Parameter 'exception')",
                    ));
                }
                other => {
                    return Err(ForgeError::runtime(
                        509,
                        format!(
                            "AsyncTaskMethodBuilder<T>.SetException expected Exception, found {other}"
                        ),
                    ));
                }
            };
            let task_ref = resolve_or_init_builder_task(
                ctx,
                receiver,
                closed_task_type_id,
                default_result,
                "AsyncTaskMethodBuilder<T>::SetException",
            )?;
            let ex_ty = ctx.heap.object_type_id(ex_ref)?;
            if ctx
                .types
                .is_subtype_of(ex_ty, TypeId::OPERATION_CANCELED_EXCEPTION)
            {
                ctx.heap.cancel_task(task_ref, Some(ex_ref))?;
            } else {
                ctx.heap.fault_task(task_ref, ex_ref)?;
            }
            Ok(CoreLibOutcome::TaskSettled(task_ref))
        }
        ("SetStateMachine", [_]) => Ok(CoreLibOutcome::Returned(None)),
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

/// Dispatches `new System.Threading.Tasks.ParallelOptions()`.
pub(crate) fn dispatch_parallel_options_ctor(
    ctx: &mut CoreLibContext<'_>,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    if !sig.params.is_empty() {
        return Ok(CoreLibOutcome::NotHandled);
    }
    let roots = collect_roots(None, args);
    ctx.maybe_gc(&roots)?;
    let r = ctx.heap.alloc_parallel_options(-1, None)?;
    Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
}

/// Dispatches instance members on `System.Threading.Tasks.ParallelOptions`.
pub(crate) fn dispatch_parallel_options_instance(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    receiver: CoreValue,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let CoreValue::ObjectRef(opts_ref) = receiver else {
        return Ok(CoreLibOutcome::throw(
            BuiltInExceptionKind::NullReferenceException,
        ));
    };
    let roots = collect_roots(Some(receiver), args);
    match (method_name, sig.params.as_slice()) {
        ("get_MaxDegreeOfParallelism", []) => {
            let (dop, _) = ctx.heap.get_parallel_options(opts_ref)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(dop))))
        }
        ("set_MaxDegreeOfParallelism", [ElementType::I4]) => {
            let value =
                require_arg(args, 0)?.expect_i32("ParallelOptions.set_MaxDegreeOfParallelism")?;
            if value == 0 || value < -1 {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            }
            if let HeapObject::ParallelOptions {
                max_degree_of_parallelism,
                ..
            } = ctx.heap.get_mut(opts_ref)?
            {
                *max_degree_of_parallelism = value;
            }
            Ok(CoreLibOutcome::Returned(None))
        }
        ("get_CancellationToken", []) => {
            let (_, ct) = ctx.heap.get_parallel_options(opts_ref)?;
            if let Some(ct_ref) = ct {
                Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(ct_ref))))
            } else {
                ctx.maybe_gc(&roots)?;
                let none_ct = ctx.heap.alloc_cancellation_token(None, false)?;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                    none_ct,
                ))))
            }
        }
        ("set_CancellationToken", [ElementType::ValueType(_)]) => {
            let raw = match require_arg(args, 0)? {
                CoreValue::ByRef(target) => ctx.load_byref(target)?,
                other => other,
            };
            let ct_ref = match raw {
                CoreValue::Null => None,
                CoreValue::ObjectRef(r) => Some(r),
                other => {
                    return Err(ForgeError::runtime(
                        509,
                        format!(
                            "ParallelOptions.set_CancellationToken expected CancellationToken, found {other}"
                        ),
                    ));
                }
            };
            if let HeapObject::ParallelOptions {
                cancellation_token, ..
            } = ctx.heap.get_mut(opts_ref)?
            {
                *cancellation_token = ct_ref;
            }
            Ok(CoreLibOutcome::Returned(None))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

/// Dispatches instance members on `System.Threading.Tasks.ParallelLoopResult`.
pub(crate) fn dispatch_parallel_loop_result_instance(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    receiver: CoreValue,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let raw = match receiver {
        CoreValue::ByRef(target) => ctx.load_byref(target)?,
        other => other,
    };
    let (is_completed, lowest_break) = match raw {
        CoreValue::Null => (false, None),
        CoreValue::ObjectRef(r) => ctx.heap.get_parallel_loop_result(r)?,
        other => {
            return Err(ForgeError::runtime(
                509,
                format!("expected ParallelLoopResult receiver, found {other}"),
            ));
        }
    };
    let roots = collect_roots(Some(receiver), args);
    match (method_name, sig.params.as_slice()) {
        ("get_IsCompleted", []) => Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
            is_completed,
        ))))),
        ("get_LowestBreakIteration", []) => {
            ctx.maybe_gc(&roots)?;
            let r = match lowest_break {
                Some(v) => {
                    ctx.heap
                        .alloc_nullable(TypeId::NULLABLE_OF_T, true, ManagedValue::I64(v))?
                }
                None => {
                    ctx.heap
                        .alloc_nullable(TypeId::NULLABLE_OF_T, false, ManagedValue::I64(0))?
                }
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}
