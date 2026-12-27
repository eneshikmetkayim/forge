//! Clean-room GC-traced managed collection intrinsics for `ForgeCLR` (`Phase 15C`):
//!
//! - `System.Collections.Generic.HashSet<T>`
//! - `System.Collections.Generic.Queue<T>`
//! - `System.Collections.Generic.Stack<T>`
//! - `System.Collections.Concurrent.ConcurrentDictionary<TKey, TValue>`

use core::cmp::Ordering;

use forge_cts::default_value_for_element_type;
use forge_eh::BuiltInExceptionKind;
use forge_foundation::{ForgeError, Result};
use forge_gc::{ArrayElementKind, EnumeratorKind, GcHeap, GcRef, ManagedValue, TypeId};
use forge_metadata::{ElementType, MethodSig};

use crate::enumerable::compare_managed_values;
use crate::object::managed_values_equal_with_types;
use crate::string_comparer::managed_values_equal_with_comparer;
use crate::{CoreLibContext, CoreLibOutcome, CoreValue, collect_roots, require_arg};

/// Set-algebra bulk operations on `System.Collections.Generic.HashSet<T>` accepting an
/// arbitrary `IEnumerable<T>` (driven via the interpreter's `LinqTask` materializer).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashSetBulkOp {
    /// `HashSet<T>.UnionWith(IEnumerable<T>)`.
    UnionWith,
    /// `HashSet<T>.IntersectWith(IEnumerable<T>)`.
    IntersectWith,
    /// `HashSet<T>.ExceptWith(IEnumerable<T>)`.
    ExceptWith,
    /// `HashSet<T>.IsSubsetOf(IEnumerable<T>)`.
    IsSubsetOf,
    /// `HashSet<T>.SetEquals(IEnumerable<T>)`.
    SetEquals,
}

// ============================================================================
// System.Collections.Generic.HashSet<T>
// ============================================================================

/// Dispatches `newobj` targeting `System.Collections.Generic.HashSet<T>` (0-arg & capacity).
///
/// # Errors
///
/// Returns a [`ForgeError`] if argument types mismatch or heap allocation fails.
pub fn dispatch_hash_set_newobj(
    ctx: &mut CoreLibContext<'_>,
    set_type_id: TypeId,
    elem_kind: ArrayElementKind,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(None, args);
    match sig.params.as_slice() {
        [] => {
            ctx.maybe_gc(&roots)?;
            let set_ref = ctx.heap.alloc_hash_set(set_type_id, elem_kind, 0)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                set_ref,
            ))))
        }
        [ElementType::I4] => {
            let cap = require_arg(args, 0)?.expect_i32("HashSet<T>..ctor(int)")?;
            let Ok(cap_usize) = usize::try_from(cap) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            ctx.maybe_gc(&roots)?;
            let set_ref = ctx.heap.alloc_hash_set(set_type_id, elem_kind, cap_usize)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                set_ref,
            ))))
        }
        [ElementType::GenericInst { .. } | ElementType::Class(_)] => {
            let comparer = match require_arg(args, 0)? {
                CoreValue::Null => None,
                CoreValue::ObjectRef(r) => Some(r),
                other => {
                    return Err(ForgeError::runtime(
                        509,
                        format!(
                            "HashSet<T>..ctor(IEqualityComparer<T>) expected object ref or null, found {other}"
                        ),
                    ));
                }
            };
            ctx.maybe_gc(&roots)?;
            let set_ref =
                ctx.heap
                    .alloc_hash_set_with_comparer(set_type_id, elem_kind, 0, comparer)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                set_ref,
            ))))
        }
        [
            ElementType::I4,
            ElementType::GenericInst { .. } | ElementType::Class(_),
        ] => {
            let cap =
                require_arg(args, 0)?.expect_i32("HashSet<T>..ctor(int, IEqualityComparer<T>)")?;
            let Ok(cap_usize) = usize::try_from(cap) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            let comparer = match require_arg(args, 1)? {
                CoreValue::Null => None,
                CoreValue::ObjectRef(r) => Some(r),
                other => {
                    return Err(ForgeError::runtime(
                        509,
                        format!(
                            "HashSet<T>..ctor(int, IEqualityComparer<T>) expected object ref or null, found {other}"
                        ),
                    ));
                }
            };
            ctx.maybe_gc(&roots)?;
            let set_ref = ctx.heap.alloc_hash_set_with_comparer(
                set_type_id,
                elem_kind,
                cap_usize,
                comparer,
            )?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                set_ref,
            ))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

/// Dispatches synchronous instance methods on `System.Collections.Generic.HashSet<T>`
/// (`Add`, `Remove`, `Contains`, `get_Count`, `Clear`).
///
/// # Errors
///
/// Returns a [`ForgeError`] if receiver/argument types mismatch or heap access fails.
pub fn dispatch_hash_set_method(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    elem_type: &ElementType,
    sig: &MethodSig,
    receiver: CoreValue,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let CoreValue::ObjectRef(set_ref) = receiver else {
        if receiver == CoreValue::Null {
            return Ok(CoreLibOutcome::throw(
                BuiltInExceptionKind::NullReferenceException,
            ));
        }
        return Err(ForgeError::runtime(
            509,
            format!("HashSet<T>::{method_name} requires object receiver, found {receiver}"),
        ));
    };

    match (method_name, sig.params.len()) {
        ("Add", 1) => {
            let item = require_arg(args, 0)?.into_managed(elem_type)?;
            let exists = hash_set_contains_value(ctx.heap, ctx.types, set_ref, item)?;
            if exists {
                return Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(0))));
            }
            let (_, items) = ctx.heap.hash_set_items_mut(set_ref)?;
            items.push(item);
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(1))))
        }
        ("Remove", 1) if sig.return_type == ElementType::Boolean => {
            let needle = require_arg(args, 0)?.into_managed(elem_type)?;
            let comparer = ctx.heap.hash_set_comparer(set_ref)?;
            let idx = find_in_slice_with_comparer(
                ctx.heap,
                ctx.types,
                comparer,
                ctx.heap.hash_set_items(set_ref)?.1,
                needle,
            );
            if let Some(i) = idx {
                let (_, items) = ctx.heap.hash_set_items_mut(set_ref)?;
                let _ = items.remove(i);
                Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(1))))
            } else {
                Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(0))))
            }
        }
        ("Contains", 1) if sig.return_type == ElementType::Boolean => {
            let needle = require_arg(args, 0)?.into_managed(elem_type)?;
            let found = hash_set_contains_value(ctx.heap, ctx.types, set_ref, needle)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                found,
            )))))
        }
        ("get_Comparer", 0) => {
            if let Some(cmp) = ctx.heap.hash_set_comparer(set_ref)? {
                Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(cmp))))
            } else {
                ctx.maybe_gc(&[set_ref])?;
                let cmp = ctx
                    .heap
                    .alloc_string_comparer(forge_gc::StringComparerKind::Default)?;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(cmp))))
            }
        }
        ("get_Count", 0) if sig.return_type == ElementType::I4 => {
            let (_, _, count) = ctx.heap.hash_set_info(set_ref)?;
            let count_i32 = i32::try_from(count)
                .map_err(|_| ForgeError::runtime(541, "HashSet<T> count exceeds int32"))?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(count_i32))))
        }
        ("Clear", 0) if sig.return_type == ElementType::Void => {
            let (_, items) = ctx.heap.hash_set_items_mut(set_ref)?;
            items.clear();
            Ok(CoreLibOutcome::Returned(None))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

/// Applies a materialized `HashSetBulkOp` (`UnionWith`, `IntersectWith`, `ExceptWith`,
/// `IsSubsetOf`, `SetEquals`) on `set_ref` against `other_items`.
///
/// Returns `Some(bool)` for predicate operations (`IsSubsetOf`, `SetEquals`) and `None`
/// for mutating void operations (`UnionWith`, `IntersectWith`, `ExceptWith`).
///
/// # Errors
///
/// Returns a [`ForgeError`] if `set_ref` is invalid.
pub fn apply_hash_set_bulk_op(
    heap: &mut GcHeap,
    types: &forge_cts::TypeTable,
    set_ref: GcRef,
    op: HashSetBulkOp,
    other_items: &[ManagedValue],
) -> Result<Option<bool>> {
    let comparer = heap.hash_set_comparer(set_ref)?;
    match op {
        HashSetBulkOp::UnionWith => {
            let mut to_add = Vec::new();
            {
                let (_, existing) = heap.hash_set_items(set_ref)?;
                for &item in other_items {
                    if find_in_slice_with_comparer(heap, types, comparer, existing, item).is_none()
                        && find_in_slice_with_comparer(heap, types, comparer, &to_add, item)
                            .is_none()
                    {
                        to_add.push(item);
                    }
                }
            }
            let (_, items) = heap.hash_set_items_mut(set_ref)?;
            items.extend(to_add);
            Ok(None)
        }
        HashSetBulkOp::IntersectWith => {
            let kept: Vec<ManagedValue> = {
                let (_, existing) = heap.hash_set_items(set_ref)?;
                existing
                    .iter()
                    .copied()
                    .filter(|&item| {
                        find_in_slice_with_comparer(heap, types, comparer, other_items, item)
                            .is_some()
                    })
                    .collect()
            };
            let (_, items) = heap.hash_set_items_mut(set_ref)?;
            *items = kept;
            Ok(None)
        }
        HashSetBulkOp::ExceptWith => {
            let kept: Vec<ManagedValue> = {
                let (_, existing) = heap.hash_set_items(set_ref)?;
                existing
                    .iter()
                    .copied()
                    .filter(|&item| {
                        find_in_slice_with_comparer(heap, types, comparer, other_items, item)
                            .is_none()
                    })
                    .collect()
            };
            let (_, items) = heap.hash_set_items_mut(set_ref)?;
            *items = kept;
            Ok(None)
        }
        HashSetBulkOp::IsSubsetOf => {
            let (_, existing) = heap.hash_set_items(set_ref)?;
            let is_subset = existing.iter().all(|&item| {
                find_in_slice_with_comparer(heap, types, comparer, other_items, item).is_some()
            });
            Ok(Some(is_subset))
        }
        HashSetBulkOp::SetEquals => {
            let (_, existing) = heap.hash_set_items(set_ref)?;
            let all_self_in_other = existing.iter().all(|&item| {
                find_in_slice_with_comparer(heap, types, comparer, other_items, item).is_some()
            });
            let all_other_in_self = all_self_in_other
                && other_items.iter().all(|&item| {
                    find_in_slice_with_comparer(heap, types, comparer, existing, item).is_some()
                });
            Ok(Some(all_other_in_self))
        }
    }
}

fn hash_set_contains_value(
    heap: &GcHeap,
    types: &forge_cts::TypeTable,
    set_ref: GcRef,
    needle: ManagedValue,
) -> Result<bool> {
    let comparer = heap.hash_set_comparer(set_ref)?;
    let (_, items) = heap.hash_set_items(set_ref)?;
    Ok(find_in_slice_with_comparer(heap, types, comparer, items, needle).is_some())
}

fn find_in_slice_with_comparer(
    heap: &GcHeap,
    types: &forge_cts::TypeTable,
    comparer: Option<GcRef>,
    slice: &[ManagedValue],
    needle: ManagedValue,
) -> Option<usize> {
    for (idx, &item) in slice.iter().enumerate() {
        if managed_values_equal_with_comparer(heap, types, comparer, item, needle) {
            return Some(idx);
        }
    }
    None
}

fn find_in_slice_with_types(
    heap: &GcHeap,
    types: &forge_cts::TypeTable,
    slice: &[ManagedValue],
    needle: ManagedValue,
) -> Option<usize> {
    for (idx, &item) in slice.iter().enumerate() {
        if managed_values_equal_with_types(heap, types, item, needle) {
            return Some(idx);
        }
    }
    None
}

// ============================================================================
// System.Collections.Generic.Queue<T>
// ============================================================================

/// Dispatches `newobj` targeting `System.Collections.Generic.Queue<T>` (0-arg & capacity).
///
/// # Errors
///
/// Returns a [`ForgeError`] if argument types mismatch or heap allocation fails.
pub fn dispatch_queue_newobj(
    ctx: &mut CoreLibContext<'_>,
    queue_type_id: TypeId,
    elem_kind: ArrayElementKind,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(None, args);
    match sig.params.as_slice() {
        [] => {
            ctx.maybe_gc(&roots)?;
            let q_ref = ctx.heap.alloc_queue(queue_type_id, elem_kind, 0)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(q_ref))))
        }
        [ElementType::I4] => {
            let cap = require_arg(args, 0)?.expect_i32("Queue<T>..ctor(int)")?;
            let Ok(cap_usize) = usize::try_from(cap) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            ctx.maybe_gc(&roots)?;
            let q_ref = ctx.heap.alloc_queue(queue_type_id, elem_kind, cap_usize)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(q_ref))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

/// Dispatches instance methods on `System.Collections.Generic.Queue<T>`.
///
/// # Errors
///
/// Returns a [`ForgeError`] if receiver/argument types mismatch or heap access fails.
#[allow(clippy::too_many_lines)]
pub fn dispatch_queue_method(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    elem_type: &ElementType,
    sig: &MethodSig,
    receiver: CoreValue,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let CoreValue::ObjectRef(q_ref) = receiver else {
        if receiver == CoreValue::Null {
            return Ok(CoreLibOutcome::throw(
                BuiltInExceptionKind::NullReferenceException,
            ));
        }
        return Err(ForgeError::runtime(
            509,
            format!("Queue<T>::{method_name} requires object receiver, found {receiver}"),
        ));
    };

    match (method_name, sig.params.len()) {
        ("Enqueue", 1) if sig.return_type == ElementType::Void => {
            let item = require_arg(args, 0)?.into_managed(elem_type)?;
            let (_, items) = ctx.heap.queue_items_mut(q_ref)?;
            items.push_back(item);
            Ok(CoreLibOutcome::Returned(None))
        }
        ("Dequeue", 0) => {
            let (_, items) = ctx.heap.queue_items_mut(q_ref)?;
            if let Some(item) = items.pop_front() {
                Ok(CoreLibOutcome::Returned(Some(CoreValue::from_managed(
                    item,
                ))))
            } else {
                Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::InvalidOperationException,
                    "Queue empty.",
                ))
            }
        }
        ("Peek", 0) => {
            let (_, items) = ctx.heap.queue_items(q_ref)?;
            if let Some(&item) = items.front() {
                Ok(CoreLibOutcome::Returned(Some(CoreValue::from_managed(
                    item,
                ))))
            } else {
                Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::InvalidOperationException,
                    "Queue empty.",
                ))
            }
        }
        ("TryDequeue", 1) if sig.return_type == ElementType::Boolean => {
            let out_target = require_arg(args, 0)?.expect_byref("Queue<T>::TryDequeue(out T)")?;
            let popped = ctx.heap.queue_items_mut(q_ref)?.1.pop_front();
            if let Some(item) = popped {
                ctx.store_byref(out_target, CoreValue::from_managed(item))?;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(1))))
            } else {
                let def = default_value_for_element_type(elem_type);
                ctx.store_byref(out_target, CoreValue::from_managed(def))?;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(0))))
            }
        }
        ("TryPeek", 1) if sig.return_type == ElementType::Boolean => {
            let out_target = require_arg(args, 0)?.expect_byref("Queue<T>::TryPeek(out T)")?;
            let front = ctx.heap.queue_items(q_ref)?.1.front().copied();
            if let Some(item) = front {
                ctx.store_byref(out_target, CoreValue::from_managed(item))?;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(1))))
            } else {
                let def = default_value_for_element_type(elem_type);
                ctx.store_byref(out_target, CoreValue::from_managed(def))?;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(0))))
            }
        }
        ("get_Count", 0) if sig.return_type == ElementType::I4 => {
            let (_, _, count) = ctx.heap.queue_info(q_ref)?;
            let count_i32 = i32::try_from(count)
                .map_err(|_| ForgeError::runtime(541, "Queue<T> count exceeds int32"))?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(count_i32))))
        }
        ("Contains", 1) if sig.return_type == ElementType::Boolean => {
            let needle = require_arg(args, 0)?.into_managed(elem_type)?;
            let snapshot: Vec<_> = ctx.heap.queue_items(q_ref)?.1.iter().copied().collect();
            let found = find_in_slice_with_types(ctx.heap, ctx.types, &snapshot, needle).is_some();
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                found,
            )))))
        }
        ("Clear", 0) if sig.return_type == ElementType::Void => {
            ctx.heap.queue_items_mut(q_ref)?.1.clear();
            Ok(CoreLibOutcome::Returned(None))
        }
        ("ToArray", 0) => {
            let (elem_kind, snapshot): (ArrayElementKind, Vec<_>) = {
                let (k, items) = ctx.heap.queue_items(q_ref)?;
                (k, items.iter().copied().collect())
            };
            let roots = collect_roots(Some(receiver), args);
            ctx.maybe_gc(&roots)?;
            let arr_ref = ctx.heap.alloc_array_with_elements(elem_kind, snapshot)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                arr_ref,
            ))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

// ============================================================================
// System.Collections.Generic.Stack<T>
// ============================================================================

/// Dispatches `newobj` targeting `System.Collections.Generic.Stack<T>` (0-arg & capacity).
///
/// # Errors
///
/// Returns a [`ForgeError`] if argument types mismatch or heap allocation fails.
pub fn dispatch_stack_newobj(
    ctx: &mut CoreLibContext<'_>,
    stack_type_id: TypeId,
    elem_kind: ArrayElementKind,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(None, args);
    match sig.params.as_slice() {
        [] => {
            ctx.maybe_gc(&roots)?;
            let s_ref = ctx.heap.alloc_stack(stack_type_id, elem_kind, 0)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(s_ref))))
        }
        [ElementType::I4] => {
            let cap = require_arg(args, 0)?.expect_i32("Stack<T>..ctor(int)")?;
            let Ok(cap_usize) = usize::try_from(cap) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            ctx.maybe_gc(&roots)?;
            let s_ref = ctx.heap.alloc_stack(stack_type_id, elem_kind, cap_usize)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(s_ref))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

/// Dispatches instance methods on `System.Collections.Generic.Stack<T>`.
///
/// # Errors
///
/// Returns a [`ForgeError`] if receiver/argument types mismatch or heap access fails.
#[allow(clippy::too_many_lines)]
pub fn dispatch_stack_method(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    elem_type: &ElementType,
    sig: &MethodSig,
    receiver: CoreValue,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let CoreValue::ObjectRef(s_ref) = receiver else {
        if receiver == CoreValue::Null {
            return Ok(CoreLibOutcome::throw(
                BuiltInExceptionKind::NullReferenceException,
            ));
        }
        return Err(ForgeError::runtime(
            509,
            format!("Stack<T>::{method_name} requires object receiver, found {receiver}"),
        ));
    };

    match (method_name, sig.params.len()) {
        ("Push", 1) if sig.return_type == ElementType::Void => {
            let item = require_arg(args, 0)?.into_managed(elem_type)?;
            ctx.heap.stack_items_mut(s_ref)?.1.push(item);
            Ok(CoreLibOutcome::Returned(None))
        }
        ("Pop", 0) => {
            if let Some(item) = ctx.heap.stack_items_mut(s_ref)?.1.pop() {
                Ok(CoreLibOutcome::Returned(Some(CoreValue::from_managed(
                    item,
                ))))
            } else {
                Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::InvalidOperationException,
                    "Stack empty.",
                ))
            }
        }
        ("Peek", 0) => {
            if let Some(&item) = ctx.heap.stack_items(s_ref)?.1.last() {
                Ok(CoreLibOutcome::Returned(Some(CoreValue::from_managed(
                    item,
                ))))
            } else {
                Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::InvalidOperationException,
                    "Stack empty.",
                ))
            }
        }
        ("TryPop", 1) if sig.return_type == ElementType::Boolean => {
            let out_target = require_arg(args, 0)?.expect_byref("Stack<T>::TryPop(out T)")?;
            let popped = ctx.heap.stack_items_mut(s_ref)?.1.pop();
            if let Some(item) = popped {
                ctx.store_byref(out_target, CoreValue::from_managed(item))?;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(1))))
            } else {
                let def = default_value_for_element_type(elem_type);
                ctx.store_byref(out_target, CoreValue::from_managed(def))?;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(0))))
            }
        }
        ("TryPeek", 1) if sig.return_type == ElementType::Boolean => {
            let out_target = require_arg(args, 0)?.expect_byref("Stack<T>::TryPeek(out T)")?;
            let top = ctx.heap.stack_items(s_ref)?.1.last().copied();
            if let Some(item) = top {
                ctx.store_byref(out_target, CoreValue::from_managed(item))?;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(1))))
            } else {
                let def = default_value_for_element_type(elem_type);
                ctx.store_byref(out_target, CoreValue::from_managed(def))?;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(0))))
            }
        }
        ("get_Count", 0) if sig.return_type == ElementType::I4 => {
            let (_, _, count) = ctx.heap.stack_info(s_ref)?;
            let count_i32 = i32::try_from(count)
                .map_err(|_| ForgeError::runtime(541, "Stack<T> count exceeds int32"))?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(count_i32))))
        }
        ("Contains", 1) if sig.return_type == ElementType::Boolean => {
            let needle = require_arg(args, 0)?.into_managed(elem_type)?;
            let snapshot: Vec<_> = ctx.heap.stack_items(s_ref)?.1.to_vec();
            let found = find_in_slice_with_types(ctx.heap, ctx.types, &snapshot, needle).is_some();
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                found,
            )))))
        }
        ("Clear", 0) if sig.return_type == ElementType::Void => {
            ctx.heap.stack_items_mut(s_ref)?.1.clear();
            Ok(CoreLibOutcome::Returned(None))
        }
        ("ToArray", 0) => {
            // `.NET` `Stack<T>.ToArray()` returns elements in LIFO pop order (top at index 0).
            let (elem_kind, snapshot): (ArrayElementKind, Vec<_>) = {
                let (k, items) = ctx.heap.stack_items(s_ref)?;
                (k, items.iter().rev().copied().collect())
            };
            let roots = collect_roots(Some(receiver), args);
            ctx.maybe_gc(&roots)?;
            let arr_ref = ctx.heap.alloc_array_with_elements(elem_kind, snapshot)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                arr_ref,
            ))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

// ============================================================================
// System.Collections.Concurrent.ConcurrentDictionary<TKey, TValue>
// ============================================================================

/// Dispatches `newobj` targeting `System.Collections.Concurrent.ConcurrentDictionary<K, V>`.
///
/// # Errors
///
/// Returns a [`ForgeError`] if argument types mismatch or heap allocation fails.
pub fn dispatch_concurrent_dict_newobj(
    ctx: &mut CoreLibContext<'_>,
    dict_type_id: TypeId,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(None, args);
    match sig.params.as_slice() {
        [] => {
            ctx.maybe_gc(&roots)?;
            let dict_ref = ctx.heap.alloc_concurrent_dictionary(dict_type_id, 0)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                dict_ref,
            ))))
        }
        [ElementType::I4, ElementType::I4] => {
            let concurrency =
                require_arg(args, 0)?.expect_i32("ConcurrentDictionary<K, V>..ctor(int, int)")?;
            let capacity =
                require_arg(args, 1)?.expect_i32("ConcurrentDictionary<K, V>..ctor(int, int)")?;
            if concurrency < 1 || capacity < 0 {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            }
            let cap_usize = usize::try_from(capacity).unwrap_or(0);
            ctx.maybe_gc(&roots)?;
            let dict_ref = ctx
                .heap
                .alloc_concurrent_dictionary(dict_type_id, cap_usize)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                dict_ref,
            ))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

/// Allocates a snapshot enumerator (`EnumeratorKind::SnapshotKvp`) for
/// `ConcurrentDictionary<K, V>.GetEnumerator()`.
///
/// # Errors
///
/// Returns a [`ForgeError`] if receiver is invalid or heap allocation fails.
pub fn dispatch_concurrent_dict_get_enumerator(
    ctx: &mut CoreLibContext<'_>,
    kvp_type_id: TypeId,
    receiver: CoreValue,
) -> Result<CoreLibOutcome> {
    let CoreValue::ObjectRef(dict_ref) = receiver else {
        if receiver == CoreValue::Null {
            return Ok(CoreLibOutcome::throw(
                BuiltInExceptionKind::NullReferenceException,
            ));
        }
        return Err(ForgeError::runtime(
            509,
            format!(
                "ConcurrentDictionary.GetEnumerator requires object receiver, found {receiver}"
            ),
        ));
    };
    let snapshot: Vec<(ManagedValue, ManagedValue)> = ctx
        .heap
        .concurrent_dictionary_entries(dict_ref)?
        .iter()
        .map(|&(k, v, _)| (k, v))
        .collect();
    ctx.maybe_gc(&[dict_ref])?;
    let enum_ref = ctx.heap.alloc_enumerator(
        TypeId::LINQ_ENUMERATOR,
        EnumeratorKind::SnapshotKvp {
            entries: snapshot,
            kvp_type_id,
            index: 0,
            current: ManagedValue::Null,
        },
    )?;
    Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
        enum_ref,
    ))))
}

/// Allocates a snapshot `List<K>` or `List<V>` for `ConcurrentDictionary<K, V>.Keys` / `Values`.
///
/// # Errors
///
/// Returns a [`ForgeError`] if receiver is invalid or heap allocation fails.
pub fn dispatch_concurrent_dict_keys_or_values(
    ctx: &mut CoreLibContext<'_>,
    list_type_id: TypeId,
    elem_kind: ArrayElementKind,
    is_values: bool,
    receiver: CoreValue,
) -> Result<CoreLibOutcome> {
    let CoreValue::ObjectRef(dict_ref) = receiver else {
        if receiver == CoreValue::Null {
            return Ok(CoreLibOutcome::throw(
                BuiltInExceptionKind::NullReferenceException,
            ));
        }
        return Err(ForgeError::runtime(
            509,
            format!("ConcurrentDictionary.Keys/Values requires object receiver, found {receiver}"),
        ));
    };
    let snapshot: Vec<ManagedValue> = ctx
        .heap
        .concurrent_dictionary_entries(dict_ref)?
        .iter()
        .map(|&(k, v, _)| if is_values { v } else { k })
        .collect();
    ctx.maybe_gc(&[dict_ref])?;
    let list_ref = ctx
        .heap
        .alloc_list(list_type_id, elem_kind, snapshot.len())?;
    ctx.heap.list_items_mut(list_ref)?.1.extend(snapshot);
    Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
        list_ref,
    ))))
}

/// Finds the entry index of `needle` inside `ConcurrentDictionary<K, V>`.
///
/// # Errors
///
/// Returns a [`ForgeError`] if `dict_ref` is invalid.
pub fn find_concurrent_dict_key(
    heap: &GcHeap,
    types: &forge_cts::TypeTable,
    dict_ref: GcRef,
    needle: ManagedValue,
) -> Result<Option<usize>> {
    let entries = heap.concurrent_dictionary_entries(dict_ref)?;
    for (idx, &(k, _, _)) in entries.iter().enumerate() {
        if managed_values_equal_with_types(heap, types, k, needle) {
            return Ok(Some(idx));
        }
    }
    Ok(None)
}

/// Dispatches synchronous instance methods on `ConcurrentDictionary<TKey, TValue>`
/// (`TryAdd`, `TryGetValue`, `TryRemove`, `TryUpdate`, `GetOrAdd(K, V)`, `ContainsKey`,
/// `get_Count`, `get_IsEmpty`, `get_Item`, `set_Item`, `Clear`).
///
/// # Errors
///
/// Returns a [`ForgeError`] if receiver/argument types mismatch or heap access fails.
#[allow(clippy::too_many_lines)]
pub fn dispatch_concurrent_dict_method(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    key_type: &ElementType,
    val_type: &ElementType,
    sig: &MethodSig,
    receiver: CoreValue,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let CoreValue::ObjectRef(dict_ref) = receiver else {
        if receiver == CoreValue::Null {
            return Ok(CoreLibOutcome::throw(
                BuiltInExceptionKind::NullReferenceException,
            ));
        }
        return Err(ForgeError::runtime(
            509,
            format!(
                "ConcurrentDictionary<K, V>::{method_name} requires object receiver, found {receiver}"
            ),
        ));
    };

    match (method_name, sig.params.len()) {
        ("TryAdd", 2) if sig.return_type == ElementType::Boolean => {
            let key = require_arg(args, 0)?.into_managed(key_type)?;
            if key.is_null() {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            }
            let val = require_arg(args, 1)?.into_managed(val_type)?;
            if find_concurrent_dict_key(ctx.heap, ctx.types, dict_ref, key)?.is_some() {
                return Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(0))));
            }
            let (entries, next_ver) = ctx.heap.concurrent_dictionary_entries_mut(dict_ref)?;
            let ver = *next_ver;
            *next_ver = next_ver.wrapping_add(1).max(1);
            entries.push((key, val, ver));
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(1))))
        }
        ("TryGetValue", 2) if sig.return_type == ElementType::Boolean => {
            let key = require_arg(args, 0)?.into_managed(key_type)?;
            if key.is_null() {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            }
            let out_target = require_arg(args, 1)?
                .expect_byref("ConcurrentDictionary<K, V>::TryGetValue(K, out V)")?;
            if let Some(idx) = find_concurrent_dict_key(ctx.heap, ctx.types, dict_ref, key)? {
                let (_, val, _) = ctx.heap.concurrent_dictionary_entries(dict_ref)?[idx];
                ctx.store_byref(out_target, CoreValue::from_managed(val))?;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(1))))
            } else {
                let def = default_value_for_element_type(val_type);
                ctx.store_byref(out_target, CoreValue::from_managed(def))?;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(0))))
            }
        }
        ("TryRemove", 2) if sig.return_type == ElementType::Boolean => {
            let key = require_arg(args, 0)?.into_managed(key_type)?;
            if key.is_null() {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            }
            let out_target = require_arg(args, 1)?
                .expect_byref("ConcurrentDictionary<K, V>::TryRemove(K, out V)")?;
            if let Some(idx) = find_concurrent_dict_key(ctx.heap, ctx.types, dict_ref, key)? {
                let (_, val, _) = ctx
                    .heap
                    .concurrent_dictionary_entries_mut(dict_ref)?
                    .0
                    .remove(idx);
                ctx.store_byref(out_target, CoreValue::from_managed(val))?;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(1))))
            } else {
                let def = default_value_for_element_type(val_type);
                ctx.store_byref(out_target, CoreValue::from_managed(def))?;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(0))))
            }
        }
        ("TryUpdate", 3) if sig.return_type == ElementType::Boolean => {
            let key = require_arg(args, 0)?.into_managed(key_type)?;
            if key.is_null() {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            }
            let new_val = require_arg(args, 1)?.into_managed(val_type)?;
            let cmp_val = require_arg(args, 2)?.into_managed(val_type)?;
            if let Some(idx) = find_concurrent_dict_key(ctx.heap, ctx.types, dict_ref, key)? {
                let (_, cur_val, _) = ctx.heap.concurrent_dictionary_entries(dict_ref)?[idx];
                if managed_values_equal_with_types(ctx.heap, ctx.types, cur_val, cmp_val) {
                    let (entries, next_ver) =
                        ctx.heap.concurrent_dictionary_entries_mut(dict_ref)?;
                    let ver = *next_ver;
                    *next_ver = next_ver.wrapping_add(1).max(1);
                    entries[idx].1 = new_val;
                    entries[idx].2 = ver;
                    return Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(1))));
                }
            }
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(0))))
        }
        ("GetOrAdd", 2) => {
            let key = require_arg(args, 0)?.into_managed(key_type)?;
            if key.is_null() {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            }
            let add_val = require_arg(args, 1)?.into_managed(val_type)?;
            if let Some(idx) = find_concurrent_dict_key(ctx.heap, ctx.types, dict_ref, key)? {
                let (_, existing, _) = ctx.heap.concurrent_dictionary_entries(dict_ref)?[idx];
                return Ok(CoreLibOutcome::Returned(Some(CoreValue::from_managed(
                    existing,
                ))));
            }
            let (entries, next_ver) = ctx.heap.concurrent_dictionary_entries_mut(dict_ref)?;
            let ver = *next_ver;
            *next_ver = next_ver.wrapping_add(1).max(1);
            entries.push((key, add_val, ver));
            Ok(CoreLibOutcome::Returned(Some(CoreValue::from_managed(
                add_val,
            ))))
        }
        ("ContainsKey", 1) if sig.return_type == ElementType::Boolean => {
            let key = require_arg(args, 0)?.into_managed(key_type)?;
            if key.is_null() {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            }
            let found = find_concurrent_dict_key(ctx.heap, ctx.types, dict_ref, key)?.is_some();
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                found,
            )))))
        }
        ("get_Item", 1) => {
            let key = require_arg(args, 0)?.into_managed(key_type)?;
            if key.is_null() {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            }
            if let Some(idx) = find_concurrent_dict_key(ctx.heap, ctx.types, dict_ref, key)? {
                let (_, val, _) = ctx.heap.concurrent_dictionary_entries(dict_ref)?[idx];
                Ok(CoreLibOutcome::Returned(Some(CoreValue::from_managed(val))))
            } else {
                Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::KeyNotFoundException,
                ))
            }
        }
        ("set_Item", 2) if sig.return_type == ElementType::Void => {
            let key = require_arg(args, 0)?.into_managed(key_type)?;
            if key.is_null() {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            }
            let val = require_arg(args, 1)?.into_managed(val_type)?;
            if let Some(idx) = find_concurrent_dict_key(ctx.heap, ctx.types, dict_ref, key)? {
                let (entries, next_ver) = ctx.heap.concurrent_dictionary_entries_mut(dict_ref)?;
                let ver = *next_ver;
                *next_ver = next_ver.wrapping_add(1).max(1);
                entries[idx].1 = val;
                entries[idx].2 = ver;
            } else {
                let (entries, next_ver) = ctx.heap.concurrent_dictionary_entries_mut(dict_ref)?;
                let ver = *next_ver;
                *next_ver = next_ver.wrapping_add(1).max(1);
                entries.push((key, val, ver));
            }
            Ok(CoreLibOutcome::Returned(None))
        }
        ("get_Count", 0) if sig.return_type == ElementType::I4 => {
            let (_, count) = ctx.heap.concurrent_dictionary_info(dict_ref)?;
            let count_i32 = i32::try_from(count).map_err(|_| {
                ForgeError::runtime(541, "ConcurrentDictionary<K, V> count exceeds int32")
            })?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(count_i32))))
        }
        ("get_IsEmpty", 0) if sig.return_type == ElementType::Boolean => {
            let (_, count) = ctx.heap.concurrent_dictionary_info(dict_ref)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                count == 0,
            )))))
        }
        ("Clear", 0) if sig.return_type == ElementType::Void => {
            let (entries, next_ver) = ctx.heap.concurrent_dictionary_entries_mut(dict_ref)?;
            entries.clear();
            *next_ver = next_ver.wrapping_add(1).max(1);
            Ok(CoreLibOutcome::Returned(None))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

// ============================================================================
// System.Collections.Generic.PriorityQueue<TElement, TPriority> (Phase 20C)
// ============================================================================

fn compare_priorities(
    heap: &GcHeap,
    priority_type: &ElementType,
    lhs: ManagedValue,
    rhs: ManagedValue,
) -> Result<Ordering> {
    match (priority_type, lhs, rhs) {
        (ElementType::U4, ManagedValue::I32(a), ManagedValue::I32(b)) => {
            Ok(a.cast_unsigned().cmp(&b.cast_unsigned()))
        }
        (ElementType::U8 | ElementType::UIntPtr, ManagedValue::I64(a), ManagedValue::I64(b)) => {
            Ok(a.cast_unsigned().cmp(&b.cast_unsigned()))
        }
        _ => compare_managed_values(heap, lhs, rhs),
    }
}

fn heap_sift_up(
    heap: &GcHeap,
    priority_type: &ElementType,
    nodes: &mut [(ManagedValue, ManagedValue)],
    mut idx: usize,
) -> Result<()> {
    while idx > 0 {
        let parent = (idx - 1) / 2;
        if compare_priorities(heap, priority_type, nodes[idx].1, nodes[parent].1)? == Ordering::Less
        {
            nodes.swap(idx, parent);
            idx = parent;
        } else {
            break;
        }
    }
    Ok(())
}

fn heap_sift_down(
    heap: &GcHeap,
    priority_type: &ElementType,
    nodes: &mut [(ManagedValue, ManagedValue)],
    mut idx: usize,
) -> Result<()> {
    let len = nodes.len();
    loop {
        let left = 2 * idx + 1;
        let right = left + 1;
        let mut smallest = idx;
        if left < len
            && compare_priorities(heap, priority_type, nodes[left].1, nodes[smallest].1)?
                == Ordering::Less
        {
            smallest = left;
        }
        if right < len
            && compare_priorities(heap, priority_type, nodes[right].1, nodes[smallest].1)?
                == Ordering::Less
        {
            smallest = right;
        }
        if smallest == idx {
            break;
        }
        nodes.swap(idx, smallest);
        idx = smallest;
    }
    Ok(())
}

/// Dispatches `newobj` targeting `System.Collections.Generic.PriorityQueue<TElement, TPriority>`.
///
/// # Errors
///
/// Returns a [`ForgeError`] if argument types mismatch or heap allocation fails.
pub fn dispatch_priority_queue_newobj(
    ctx: &mut CoreLibContext<'_>,
    pq_type_id: TypeId,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(None, args);
    match sig.params.as_slice() {
        [] => {
            ctx.maybe_gc(&roots)?;
            let pq_ref = ctx.heap.alloc_priority_queue(pq_type_id, 0)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(pq_ref))))
        }
        [ElementType::I4] => {
            let cap = require_arg(args, 0)?
                .expect_i32("PriorityQueue<TElement, TPriority>..ctor(int)")?;
            let Ok(cap_usize) = usize::try_from(cap) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            ctx.maybe_gc(&roots)?;
            let pq_ref = ctx.heap.alloc_priority_queue(pq_type_id, cap_usize)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(pq_ref))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

/// Dispatches instance methods on `System.Collections.Generic.PriorityQueue<TElement, TPriority>`.
///
/// # Errors
///
/// Returns a [`ForgeError`] if receiver/argument types mismatch or heap access fails.
#[allow(clippy::too_many_lines)]
pub fn dispatch_priority_queue_method(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    elem_type: &ElementType,
    priority_type: &ElementType,
    sig: &MethodSig,
    receiver: CoreValue,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let CoreValue::ObjectRef(pq_ref) = receiver else {
        if receiver == CoreValue::Null {
            return Ok(CoreLibOutcome::throw(
                BuiltInExceptionKind::NullReferenceException,
            ));
        }
        return Err(ForgeError::runtime(
            509,
            format!("PriorityQueue::{method_name} requires object receiver, found {receiver}"),
        ));
    };

    match (method_name, sig.params.len()) {
        ("Enqueue", 2) if sig.return_type == ElementType::Void => {
            let elem = require_arg(args, 0)?.into_managed(elem_type)?;
            let prio = require_arg(args, 1)?.into_managed(priority_type)?;
            let mut nodes = core::mem::take(ctx.heap.priority_queue_nodes_mut(pq_ref)?);
            let idx = nodes.len();
            nodes.push((elem, prio));
            let res = heap_sift_up(ctx.heap, priority_type, &mut nodes, idx);
            *ctx.heap.priority_queue_nodes_mut(pq_ref)? = nodes;
            res?;
            Ok(CoreLibOutcome::Returned(None))
        }
        ("Dequeue", 0) => {
            let mut nodes = core::mem::take(ctx.heap.priority_queue_nodes_mut(pq_ref)?);
            if nodes.is_empty() {
                *ctx.heap.priority_queue_nodes_mut(pq_ref)? = nodes;
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::InvalidOperationException,
                    "The queue is empty.",
                ));
            }
            let (root_elem, _) = nodes.swap_remove(0);
            let res = if nodes.is_empty() {
                Ok(())
            } else {
                heap_sift_down(ctx.heap, priority_type, &mut nodes, 0)
            };
            *ctx.heap.priority_queue_nodes_mut(pq_ref)? = nodes;
            res?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::from_managed(
                root_elem,
            ))))
        }
        ("Peek", 0) => {
            let nodes = ctx.heap.priority_queue_nodes(pq_ref)?;
            if let Some(&(elem, _)) = nodes.first() {
                Ok(CoreLibOutcome::Returned(Some(CoreValue::from_managed(
                    elem,
                ))))
            } else {
                Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::InvalidOperationException,
                    "The queue is empty.",
                ))
            }
        }
        ("TryDequeue", 2) if sig.return_type == ElementType::Boolean => {
            let elem_out =
                require_arg(args, 0)?.expect_byref("PriorityQueue::TryDequeue(out, out)")?;
            let prio_out =
                require_arg(args, 1)?.expect_byref("PriorityQueue::TryDequeue(out, out)")?;
            let mut nodes = core::mem::take(ctx.heap.priority_queue_nodes_mut(pq_ref)?);
            if nodes.is_empty() {
                *ctx.heap.priority_queue_nodes_mut(pq_ref)? = nodes;
                ctx.store_byref(
                    elem_out,
                    CoreValue::from_managed(default_value_for_element_type(elem_type)),
                )?;
                ctx.store_byref(
                    prio_out,
                    CoreValue::from_managed(default_value_for_element_type(priority_type)),
                )?;
                return Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(0))));
            }
            let (root_elem, root_prio) = nodes.swap_remove(0);
            let res = if nodes.is_empty() {
                Ok(())
            } else {
                heap_sift_down(ctx.heap, priority_type, &mut nodes, 0)
            };
            *ctx.heap.priority_queue_nodes_mut(pq_ref)? = nodes;
            res?;
            ctx.store_byref(elem_out, CoreValue::from_managed(root_elem))?;
            ctx.store_byref(prio_out, CoreValue::from_managed(root_prio))?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(1))))
        }
        ("TryPeek", 2) if sig.return_type == ElementType::Boolean => {
            let elem_out =
                require_arg(args, 0)?.expect_byref("PriorityQueue::TryPeek(out, out)")?;
            let prio_out =
                require_arg(args, 1)?.expect_byref("PriorityQueue::TryPeek(out, out)")?;
            let first = ctx.heap.priority_queue_nodes(pq_ref)?.first().copied();
            if let Some((root_elem, root_prio)) = first {
                ctx.store_byref(elem_out, CoreValue::from_managed(root_elem))?;
                ctx.store_byref(prio_out, CoreValue::from_managed(root_prio))?;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(1))))
            } else {
                ctx.store_byref(
                    elem_out,
                    CoreValue::from_managed(default_value_for_element_type(elem_type)),
                )?;
                ctx.store_byref(
                    prio_out,
                    CoreValue::from_managed(default_value_for_element_type(priority_type)),
                )?;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(0))))
            }
        }
        ("EnqueueDequeue", 2) => {
            let elem = require_arg(args, 0)?.into_managed(elem_type)?;
            let prio = require_arg(args, 1)?.into_managed(priority_type)?;
            let mut nodes = core::mem::take(ctx.heap.priority_queue_nodes_mut(pq_ref)?);
            if nodes.is_empty() {
                *ctx.heap.priority_queue_nodes_mut(pq_ref)? = nodes;
                return Ok(CoreLibOutcome::Returned(Some(CoreValue::from_managed(
                    elem,
                ))));
            }
            let cmp = compare_priorities(ctx.heap, priority_type, prio, nodes[0].1);
            let cmp = match cmp {
                Ok(c) => c,
                Err(e) => {
                    *ctx.heap.priority_queue_nodes_mut(pq_ref)? = nodes;
                    return Err(e);
                }
            };
            if matches!(cmp, Ordering::Less | Ordering::Equal) {
                *ctx.heap.priority_queue_nodes_mut(pq_ref)? = nodes;
                return Ok(CoreLibOutcome::Returned(Some(CoreValue::from_managed(
                    elem,
                ))));
            }
            let root_elem = nodes[0].0;
            nodes[0] = (elem, prio);
            let res = heap_sift_down(ctx.heap, priority_type, &mut nodes, 0);
            *ctx.heap.priority_queue_nodes_mut(pq_ref)? = nodes;
            res?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::from_managed(
                root_elem,
            ))))
        }
        ("get_Count", 0) if sig.return_type == ElementType::I4 => {
            let (_, count) = ctx.heap.priority_queue_info(pq_ref)?;
            let count_i32 = i32::try_from(count)
                .map_err(|_| ForgeError::runtime(541, "PriorityQueue count exceeds int32"))?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(count_i32))))
        }
        ("Clear", 0) if sig.return_type == ElementType::Void => {
            ctx.heap.priority_queue_nodes_mut(pq_ref)?.clear();
            Ok(CoreLibOutcome::Returned(None))
        }
        ("EnsureCapacity", 1) if sig.return_type == ElementType::I4 => {
            let cap = require_arg(args, 0)?.expect_i32("PriorityQueue::EnsureCapacity(int)")?;
            let Ok(cap_usize) = usize::try_from(cap) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            let nodes = ctx.heap.priority_queue_nodes_mut(pq_ref)?;
            if cap_usize > nodes.capacity() {
                nodes.reserve(cap_usize - nodes.len());
            }
            let new_cap = i32::try_from(nodes.capacity()).unwrap_or(i32::MAX);
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(new_cap))))
        }
        ("TrimExcess", 0) if sig.return_type == ElementType::Void => {
            ctx.heap.priority_queue_nodes_mut(pq_ref)?.shrink_to_fit();
            Ok(CoreLibOutcome::Returned(None))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

// ============================================================================
// System.Collections.Concurrent.ConcurrentQueue<T> (Phase 27C)
// ============================================================================

/// Dispatches `newobj` targeting `System.Collections.Concurrent.ConcurrentQueue<T>` (0-arg).
///
/// # Errors
///
/// Returns a [`ForgeError`] if heap allocation fails.
pub fn dispatch_concurrent_queue_newobj(
    ctx: &mut CoreLibContext<'_>,
    queue_type_id: TypeId,
    elem_kind: ArrayElementKind,
    sig: &MethodSig,
) -> Result<CoreLibOutcome> {
    if !sig.params.is_empty() {
        return Ok(CoreLibOutcome::NotHandled);
    }
    ctx.maybe_gc(&[])?;
    let q_ref = ctx.heap.alloc_concurrent_queue(
        queue_type_id,
        elem_kind,
        std::collections::VecDeque::new(),
    )?;
    Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(q_ref))))
}

/// Dispatches instance methods on `System.Collections.Concurrent.ConcurrentQueue<T>`.
///
/// # Errors
///
/// Returns a [`ForgeError`] if receiver/argument types mismatch or heap access fails.
#[allow(clippy::too_many_lines)]
pub fn dispatch_concurrent_queue_method(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    elem_type: &ElementType,
    sig: &MethodSig,
    receiver: CoreValue,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let CoreValue::ObjectRef(q_ref) = receiver else {
        if receiver == CoreValue::Null {
            return Ok(CoreLibOutcome::throw(
                BuiltInExceptionKind::NullReferenceException,
            ));
        }
        return Err(ForgeError::runtime(
            509,
            format!("ConcurrentQueue<T>::{method_name} requires object receiver, found {receiver}"),
        ));
    };

    match (method_name, sig.params.len()) {
        ("Enqueue", 1) => {
            let item = require_arg(args, 0)?.into_managed(elem_type)?;
            if let forge_gc::HeapObject::ConcurrentQueue { items, .. } = ctx.heap.get_mut(q_ref)? {
                items.push_back(item);
                Ok(CoreLibOutcome::Returned(None))
            } else {
                Err(ForgeError::runtime(506, "expected ConcurrentQueue<T>"))
            }
        }
        ("TryDequeue", 1) => {
            let out_target =
                require_arg(args, 0)?.expect_byref("ConcurrentQueue<T>::TryDequeue(out T)")?;
            let popped = if let forge_gc::HeapObject::ConcurrentQueue { items, .. } =
                ctx.heap.get_mut(q_ref)?
            {
                items.pop_front()
            } else {
                return Err(ForgeError::runtime(506, "expected ConcurrentQueue<T>"));
            };
            if let Some(val) = popped {
                ctx.store_byref(out_target, CoreValue::from_managed(val))?;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(1))))
            } else {
                let def = default_value_for_element_type(elem_type);
                ctx.store_byref(out_target, CoreValue::from_managed(def))?;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(0))))
            }
        }
        ("TryPeek", 1) => {
            let out_target =
                require_arg(args, 0)?.expect_byref("ConcurrentQueue<T>::TryPeek(out T)")?;
            let peeked =
                if let forge_gc::HeapObject::ConcurrentQueue { items, .. } = ctx.heap.get(q_ref)? {
                    items.front().copied()
                } else {
                    return Err(ForgeError::runtime(506, "expected ConcurrentQueue<T>"));
                };
            if let Some(val) = peeked {
                ctx.store_byref(out_target, CoreValue::from_managed(val))?;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(1))))
            } else {
                let def = default_value_for_element_type(elem_type);
                ctx.store_byref(out_target, CoreValue::from_managed(def))?;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(0))))
            }
        }
        ("get_Count", 0) => {
            let count =
                if let forge_gc::HeapObject::ConcurrentQueue { items, .. } = ctx.heap.get(q_ref)? {
                    items.len()
                } else {
                    return Err(ForgeError::runtime(506, "expected ConcurrentQueue<T>"));
                };
            let count_i32 = i32::try_from(count)
                .map_err(|_| ForgeError::runtime(541, "ConcurrentQueue<T> count exceeds int32"))?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(count_i32))))
        }
        ("get_IsEmpty", 0) => {
            let empty =
                if let forge_gc::HeapObject::ConcurrentQueue { items, .. } = ctx.heap.get(q_ref)? {
                    items.is_empty()
                } else {
                    return Err(ForgeError::runtime(506, "expected ConcurrentQueue<T>"));
                };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                empty,
            )))))
        }
        ("Clear", 0) => {
            if let forge_gc::HeapObject::ConcurrentQueue { items, .. } = ctx.heap.get_mut(q_ref)? {
                items.clear();
                Ok(CoreLibOutcome::Returned(None))
            } else {
                Err(ForgeError::runtime(506, "expected ConcurrentQueue<T>"))
            }
        }
        ("ToArray", 0) => {
            let (kind, snapshot): (ArrayElementKind, Vec<ManagedValue>) =
                if let forge_gc::HeapObject::ConcurrentQueue {
                    element_kind,
                    items,
                    ..
                } = ctx.heap.get(q_ref)?
                {
                    (*element_kind, items.iter().copied().collect())
                } else {
                    return Err(ForgeError::runtime(506, "expected ConcurrentQueue<T>"));
                };
            ctx.maybe_gc(&[q_ref])?;
            let arr = ctx.heap.alloc_array_with_elements(kind, snapshot)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(arr))))
        }
        ("GetEnumerator", 0) => {
            let snapshot: Vec<ManagedValue> =
                if let forge_gc::HeapObject::ConcurrentQueue { items, .. } = ctx.heap.get(q_ref)? {
                    items.iter().copied().collect()
                } else {
                    return Err(ForgeError::runtime(506, "expected ConcurrentQueue<T>"));
                };
            let def = default_value_for_element_type(elem_type);
            ctx.maybe_gc(&[q_ref])?;
            let e_ref = ctx.heap.alloc_enumerator(
                TypeId::IENUMERATOR_OF_T,
                EnumeratorKind::Snapshot {
                    items: snapshot,
                    index: 0,
                    current: def,
                },
            )?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(e_ref))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

// ============================================================================
// System.Collections.Concurrent.ConcurrentBag<T> (Phase 27C)
// ============================================================================

/// Dispatches `newobj` targeting `System.Collections.Concurrent.ConcurrentBag<T>` (0-arg).
///
/// # Errors
///
/// Returns a [`ForgeError`] if heap allocation fails.
pub fn dispatch_concurrent_bag_newobj(
    ctx: &mut CoreLibContext<'_>,
    bag_type_id: TypeId,
    elem_kind: ArrayElementKind,
    sig: &MethodSig,
) -> Result<CoreLibOutcome> {
    if !sig.params.is_empty() {
        return Ok(CoreLibOutcome::NotHandled);
    }
    ctx.maybe_gc(&[])?;
    let b_ref = ctx
        .heap
        .alloc_concurrent_bag(bag_type_id, elem_kind, Vec::new())?;
    Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(b_ref))))
}

/// Dispatches instance methods on `System.Collections.Concurrent.ConcurrentBag<T>`.
///
/// # Errors
///
/// Returns a [`ForgeError`] if receiver/argument types mismatch or heap access fails.
#[allow(clippy::too_many_lines)]
pub fn dispatch_concurrent_bag_method(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    elem_type: &ElementType,
    sig: &MethodSig,
    receiver: CoreValue,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let CoreValue::ObjectRef(b_ref) = receiver else {
        if receiver == CoreValue::Null {
            return Ok(CoreLibOutcome::throw(
                BuiltInExceptionKind::NullReferenceException,
            ));
        }
        return Err(ForgeError::runtime(
            509,
            format!("ConcurrentBag<T>::{method_name} requires object receiver, found {receiver}"),
        ));
    };

    match (method_name, sig.params.len()) {
        ("Add", 1) => {
            let item = require_arg(args, 0)?.into_managed(elem_type)?;
            if let forge_gc::HeapObject::ConcurrentBag { items, .. } = ctx.heap.get_mut(b_ref)? {
                items.push(item);
                Ok(CoreLibOutcome::Returned(None))
            } else {
                Err(ForgeError::runtime(506, "expected ConcurrentBag<T>"))
            }
        }
        ("TryTake", 1) => {
            let out_target =
                require_arg(args, 0)?.expect_byref("ConcurrentBag<T>::TryTake(out T)")?;
            let popped = if let forge_gc::HeapObject::ConcurrentBag { items, .. } =
                ctx.heap.get_mut(b_ref)?
            {
                items.pop()
            } else {
                return Err(ForgeError::runtime(506, "expected ConcurrentBag<T>"));
            };
            if let Some(val) = popped {
                ctx.store_byref(out_target, CoreValue::from_managed(val))?;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(1))))
            } else {
                let def = default_value_for_element_type(elem_type);
                ctx.store_byref(out_target, CoreValue::from_managed(def))?;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(0))))
            }
        }
        ("TryPeek", 1) => {
            let out_target =
                require_arg(args, 0)?.expect_byref("ConcurrentBag<T>::TryPeek(out T)")?;
            let peeked =
                if let forge_gc::HeapObject::ConcurrentBag { items, .. } = ctx.heap.get(b_ref)? {
                    items.last().copied()
                } else {
                    return Err(ForgeError::runtime(506, "expected ConcurrentBag<T>"));
                };
            if let Some(val) = peeked {
                ctx.store_byref(out_target, CoreValue::from_managed(val))?;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(1))))
            } else {
                let def = default_value_for_element_type(elem_type);
                ctx.store_byref(out_target, CoreValue::from_managed(def))?;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(0))))
            }
        }
        ("get_Count", 0) => {
            let count =
                if let forge_gc::HeapObject::ConcurrentBag { items, .. } = ctx.heap.get(b_ref)? {
                    items.len()
                } else {
                    return Err(ForgeError::runtime(506, "expected ConcurrentBag<T>"));
                };
            let count_i32 = i32::try_from(count)
                .map_err(|_| ForgeError::runtime(541, "ConcurrentBag<T> count exceeds int32"))?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(count_i32))))
        }
        ("get_IsEmpty", 0) => {
            let empty =
                if let forge_gc::HeapObject::ConcurrentBag { items, .. } = ctx.heap.get(b_ref)? {
                    items.is_empty()
                } else {
                    return Err(ForgeError::runtime(506, "expected ConcurrentBag<T>"));
                };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                empty,
            )))))
        }
        ("Clear", 0) => {
            if let forge_gc::HeapObject::ConcurrentBag { items, .. } = ctx.heap.get_mut(b_ref)? {
                items.clear();
                Ok(CoreLibOutcome::Returned(None))
            } else {
                Err(ForgeError::runtime(506, "expected ConcurrentBag<T>"))
            }
        }
        ("ToArray", 0) => {
            let (kind, snapshot): (ArrayElementKind, Vec<ManagedValue>) =
                if let forge_gc::HeapObject::ConcurrentBag {
                    element_kind,
                    items,
                    ..
                } = ctx.heap.get(b_ref)?
                {
                    let mut rev = items.clone();
                    rev.reverse();
                    (*element_kind, rev)
                } else {
                    return Err(ForgeError::runtime(506, "expected ConcurrentBag<T>"));
                };
            ctx.maybe_gc(&[b_ref])?;
            let arr = ctx.heap.alloc_array_with_elements(kind, snapshot)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(arr))))
        }
        ("GetEnumerator", 0) => {
            let snapshot: Vec<ManagedValue> =
                if let forge_gc::HeapObject::ConcurrentBag { items, .. } = ctx.heap.get(b_ref)? {
                    let mut rev = items.clone();
                    rev.reverse();
                    rev
                } else {
                    return Err(ForgeError::runtime(506, "expected ConcurrentBag<T>"));
                };
            let def = default_value_for_element_type(elem_type);
            ctx.maybe_gc(&[b_ref])?;
            let e_ref = ctx.heap.alloc_enumerator(
                TypeId::IENUMERATOR_OF_T,
                EnumeratorKind::Snapshot {
                    items: snapshot,
                    index: 0,
                    current: def,
                },
            )?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(e_ref))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

// ============================================================================
// System.Collections.Concurrent.BlockingCollection<T> (Phase 27C)
// ============================================================================

/// Dispatches `newobj` targeting `System.Collections.Concurrent.BlockingCollection<T>`
/// (`()` and `(int boundedCapacity)`).
///
/// # Errors
///
/// Returns a [`ForgeError`] if argument types mismatch or heap allocation fails.
pub fn dispatch_blocking_collection_newobj(
    ctx: &mut CoreLibContext<'_>,
    bc_type_id: TypeId,
    elem_kind: ArrayElementKind,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(None, args);
    match sig.params.as_slice() {
        [] => {
            ctx.maybe_gc(&roots)?;
            let bc = ctx
                .heap
                .alloc_blocking_collection(bc_type_id, elem_kind, -1)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(bc))))
        }
        [ElementType::I4] => {
            let cap = require_arg(args, 0)?.expect_i32("BlockingCollection<T>..ctor(int)")?;
            if cap <= 0 {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                    "The boundedCapacity argument must be positive.",
                ));
            }
            ctx.maybe_gc(&roots)?;
            let bc = ctx
                .heap
                .alloc_blocking_collection(bc_type_id, elem_kind, cap)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(bc))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

/// Dispatches non-blocking property getters on `BlockingCollection<T>` (`BoundedCapacity`,
/// `Count`, `IsAddingCompleted`, `IsCompleted`, `ToArray`).
///
/// # Errors
///
/// Returns a [`ForgeError`] if receiver is invalid or heap access fails.
pub fn dispatch_blocking_collection_sync_method(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    receiver: CoreValue,
) -> Result<CoreLibOutcome> {
    let CoreValue::ObjectRef(bc_ref) = receiver else {
        if receiver == CoreValue::Null {
            return Ok(CoreLibOutcome::throw(
                BuiltInExceptionKind::NullReferenceException,
            ));
        }
        return Err(ForgeError::runtime(
            509,
            format!(
                "BlockingCollection<T>::{method_name} requires object receiver, found {receiver}"
            ),
        ));
    };
    let (bounded_capacity, count, adding_completed, disposed, elem_kind) =
        match ctx.heap.get(bc_ref)? {
            forge_gc::HeapObject::BlockingCollection {
                bounded_capacity,
                items,
                adding_completed,
                disposed,
                element_kind,
                ..
            } => (
                *bounded_capacity,
                items.len(),
                *adding_completed,
                *disposed,
                *element_kind,
            ),
            _ => return Err(ForgeError::runtime(506, "expected BlockingCollection<T>")),
        };
    if disposed {
        return Ok(CoreLibOutcome::throw(
            BuiltInExceptionKind::ObjectDisposedException,
        ));
    }
    match (method_name, sig.params.len()) {
        ("get_BoundedCapacity", 0) => Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(
            bounded_capacity,
        )))),
        ("get_Count", 0) => {
            let count_i32 = i32::try_from(count).map_err(|_| {
                ForgeError::runtime(541, "BlockingCollection<T> count exceeds int32")
            })?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(count_i32))))
        }
        ("get_IsAddingCompleted", 0) => Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(
            i32::from(adding_completed),
        )))),
        ("get_IsCompleted", 0) => Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
            adding_completed && count == 0,
        ))))),
        ("ToArray", 0) => {
            let snapshot: Vec<ManagedValue> = match ctx.heap.get(bc_ref)? {
                forge_gc::HeapObject::BlockingCollection { items, .. } => {
                    items.iter().copied().collect()
                }
                _ => return Err(ForgeError::runtime(506, "expected BlockingCollection<T>")),
            };
            ctx.maybe_gc(&[bc_ref])?;
            let arr = ctx.heap.alloc_array_with_elements(elem_kind, snapshot)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(arr))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

#[cfg(test)]
mod priority_queue_tests {
    use forge_gc::{GcHeap, GcPolicy, ManagedValue};
    use forge_metadata::ElementType;

    use super::{heap_sift_down, heap_sift_up};

    #[test]
    fn binary_min_heap_extracts_elements_in_ascending_priority_order()
    -> forge_foundation::Result<()> {
        let heap = GcHeap::new(GcPolicy::default());
        let mut nodes: Vec<(ManagedValue, ManagedValue)> = Vec::new();
        for &(elem, prio) in &[(1, 40), (2, 10), (3, 30), (4, 5), (5, 20), (6, 1)] {
            let idx = nodes.len();
            nodes.push((ManagedValue::I32(elem), ManagedValue::I32(prio)));
            heap_sift_up(&heap, &ElementType::I4, &mut nodes, idx)?;
        }

        let mut drained = Vec::new();
        while !nodes.is_empty() {
            let (elem, prio) = nodes.swap_remove(0);
            if !nodes.is_empty() {
                heap_sift_down(&heap, &ElementType::I4, &mut nodes, 0)?;
            }
            drained.push((elem, prio));
        }

        assert_eq!(
            drained,
            vec![
                (ManagedValue::I32(6), ManagedValue::I32(1)),
                (ManagedValue::I32(4), ManagedValue::I32(5)),
                (ManagedValue::I32(2), ManagedValue::I32(10)),
                (ManagedValue::I32(5), ManagedValue::I32(20)),
                (ManagedValue::I32(3), ManagedValue::I32(30)),
                (ManagedValue::I32(1), ManagedValue::I32(40)),
            ]
        );
        Ok(())
    }
}
