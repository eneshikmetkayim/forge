//! `System.Threading.Tasks.Task`, `Task<T>`, `TaskAwaiter`, `TaskAwaiter<T>`,
//! `AsyncTaskMethodBuilder`, and `AsyncTaskMethodBuilder<T>` intrinsics (`Phase 11A`).
//!
//! All `Task` objects live on [`forge_gc::GcHeap`] as [`forge_gc::HeapObject::Task`] so
//! both completed object results and captured managed exceptions are precisely traced
//! across garbage collection cycles.

use forge_cts::default_value_for_element_type;
use forge_eh::{BuiltInExceptionKind, exception_message};
use forge_foundation::{ForgeError, Result};
use forge_gc::{GcRef, ManagedValue, TaskState, TypeId};
use forge_metadata::{ElementType, MethodSig};

use crate::{CoreLibContext, CoreLibOutcome, CoreValue, collect_roots, require_arg};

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
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

/// Dispatches generic static methods on `System.Threading.Tasks.Task`:
/// - `Task.FromResult<T>(T)`
/// - `Task.FromException<T>(Exception)`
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
        "GetAwaiter" => Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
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
            TaskState::Pending => Ok(pending_task_block_error()),
        },
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

/// Dispatches instance methods on closed `System.Threading.Tasks.Task<T>`.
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
        "GetAwaiter" => Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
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
            TaskState::Pending => Ok(pending_task_block_error()),
        },
        "get_IsCompleted" | "get_IsCompletedSuccessfully" | "get_IsFaulted" | "Wait" => {
            dispatch_task_instance(ctx, method_name, sig, receiver)
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

/// Dispatches instance methods on `System.Runtime.CompilerServices.TaskAwaiter` and
/// `TaskAwaiter<T>`.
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
            TaskState::Pending => Ok(pending_task_block_error()),
        },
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
            ctx.heap.fault_task(task_ref, ex_ref)?;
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
            ctx.heap.fault_task(task_ref, ex_ref)?;
            Ok(CoreLibOutcome::TaskSettled(task_ref))
        }
        ("SetStateMachine", [_]) => Ok(CoreLibOutcome::Returned(None)),
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}
