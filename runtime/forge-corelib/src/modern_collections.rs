//! Clean-room GC-traced `.NET 8–10` modern collections and search primitives for `ForgeCLR`
//! (`Phase 27A`, `#![forbid(unsafe_code)]`):
//!
//! - `System.Collections.Generic.OrderedDictionary<TKey, TValue>` (+ `KeyCollection`,
//!   `ValueCollection`, `Enumerator`)
//! - `System.Collections.Frozen.FrozenDictionary<TKey, TValue>` (+ `Enumerator`, `FrozenDictionary`)
//! - `System.Collections.Frozen.FrozenSet<T>` (+ `Enumerator`, `FrozenSet`)
//! - `System.Buffers.SearchValues<T>` & `System.Buffers.SearchValues` (`char` and `byte`)

use forge_cts::default_value_for_element_type;
use forge_eh::BuiltInExceptionKind;
use forge_foundation::{ForgeError, Result};
use forge_gc::{
    ArrayElementKind, GcHeap, GcRef, HeapObject, ManagedValue, SearchValuesKind, TypeId,
};
use forge_metadata::{ElementType, MethodSig};

use crate::object::managed_values_equal_with_types;
use crate::span::snapshot_span_elements;
use crate::string_comparer::managed_values_equal_with_comparer;
use crate::{ByRefTarget, CoreLibContext, CoreLibOutcome, CoreValue, collect_roots, require_arg};

fn wrap_readonly_ref_if_needed(
    ctx: &mut CoreLibContext<'_>,
    sig: &MethodSig,
    mv: ManagedValue,
    roots: &[GcRef],
) -> Result<CoreValue> {
    if matches!(sig.return_type, ElementType::ByRef(_)) {
        let mut all_roots = roots.to_vec();
        if let ManagedValue::Object(r) = mv {
            all_roots.push(r);
        }
        ctx.maybe_gc(&all_roots)?;
        let kind = match mv {
            ManagedValue::Bool(_) => ArrayElementKind::Bool,
            ManagedValue::I32(_) => ArrayElementKind::I32,
            ManagedValue::I64(_) => ArrayElementKind::I64,
            ManagedValue::F32(_) => ArrayElementKind::F32,
            ManagedValue::F64(_) => ArrayElementKind::F64,
            ManagedValue::Null | ManagedValue::Object(_) => {
                ArrayElementKind::Object(TypeId::OBJECT)
            }
        };
        let cell = ctx.heap.alloc_array_with_elements(kind, vec![mv])?;
        Ok(CoreValue::ByRef(ByRefTarget::ArrayElem(cell, 0)))
    } else {
        Ok(CoreValue::from_managed(mv))
    }
}

// ============================================================================
// System.Collections.Generic.OrderedDictionary<TKey, TValue> (.NET 9 / .NET 10)
// ============================================================================

/// Dispatches synchronous `newobj` overloads for
/// `System.Collections.Generic.OrderedDictionary<TKey, TValue>`:
/// `()`, `(int capacity)`, `(IEqualityComparer<TKey>)`, `(int capacity, IEqualityComparer<TKey>)`.
///
/// Overloads taking `IEnumerable<KeyValuePair<TKey, TValue>>` are materialized via the
/// interpreter's `LinqTask` driver and finalized with [`populate_ordered_dictionary`].
///
/// # Errors
///
/// Returns a [`ForgeError`] if arguments mismatch or heap allocation fails.
pub fn dispatch_ordered_dict_newobj(
    ctx: &mut CoreLibContext<'_>,
    dict_type_id: TypeId,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(None, args);
    match sig.params.as_slice() {
        [] => {
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_ordered_dictionary(dict_type_id, 0, None)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        [ElementType::I4] => {
            let cap = require_arg(args, 0)?.expect_i32("OrderedDictionary<K, V>..ctor(int)")?;
            let Ok(cap_usize) = usize::try_from(cap) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            ctx.maybe_gc(&roots)?;
            let r = ctx
                .heap
                .alloc_ordered_dictionary(dict_type_id, cap_usize, None)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        [ElementType::GenericInst { .. } | ElementType::Class(_)] => {
            let comparer = match require_arg(args, 0)? {
                CoreValue::Null => None,
                CoreValue::ObjectRef(r) => Some(r),
                other => {
                    return Err(ForgeError::runtime(
                        509,
                        format!(
                            "OrderedDictionary<K, V>..ctor(IEqualityComparer<K>) expected object ref or null, found {other}"
                        ),
                    ));
                }
            };
            ctx.maybe_gc(&roots)?;
            let r = ctx
                .heap
                .alloc_ordered_dictionary(dict_type_id, 0, comparer)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        [
            ElementType::I4,
            ElementType::GenericInst { .. } | ElementType::Class(_),
        ] => {
            let cap = require_arg(args, 0)?
                .expect_i32("OrderedDictionary<K, V>..ctor(int, IEqualityComparer<K>)")?;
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
                            "OrderedDictionary<K, V>..ctor(int, IEqualityComparer<K>) expected object ref or null, found {other}"
                        ),
                    ));
                }
            };
            ctx.maybe_gc(&roots)?;
            let r = ctx
                .heap
                .alloc_ordered_dictionary(dict_type_id, cap_usize, comparer)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

/// Inserts a materialized slice of `(key, value)` pairs into an `OrderedDictionary<K, V>`,
/// returning `Ok(None)` on success or `Ok(Some((kind, msg)))` if a null or duplicate key is
/// encountered (matching `.NET 9 / .NET 10`).
///
/// # Errors
///
/// Returns a [`ForgeError`] if `dict_ref` is invalid.
pub fn populate_ordered_dictionary(
    heap: &mut GcHeap,
    types: &forge_cts::TypeTable,
    dict_ref: GcRef,
    pairs: &[(ManagedValue, ManagedValue)],
) -> Result<Option<(BuiltInExceptionKind, &'static str)>> {
    let (_, comparer, _) = heap.ordered_dictionary_info(dict_ref)?;
    let mut validated: Vec<(ManagedValue, ManagedValue)> = Vec::with_capacity(pairs.len());
    for &(k, v) in pairs {
        if k.is_null() {
            return Ok(Some((
                BuiltInExceptionKind::ArgumentNullException,
                "Value cannot be null. (Parameter 'key')",
            )));
        }
        if validated
            .iter()
            .any(|&(ek, _)| managed_values_equal_with_comparer(heap, types, comparer, ek, k))
        {
            return Ok(Some((
                BuiltInExceptionKind::ArgumentException,
                "An item with the same key has already been added.",
            )));
        }
        validated.push((k, v));
    }
    heap.ordered_dictionary_entries_mut(dict_ref)?
        .extend(validated);
    Ok(None)
}

fn find_ordered_dict_key_index(
    ctx: &CoreLibContext<'_>,
    dict_ref: GcRef,
    needle: ManagedValue,
) -> Result<Option<usize>> {
    let (_, comparer, _) = ctx.heap.ordered_dictionary_info(dict_ref)?;
    let entries = ctx.heap.ordered_dictionary_entries(dict_ref)?;
    for (idx, &(k, _)) in entries.iter().enumerate() {
        if managed_values_equal_with_comparer(ctx.heap, ctx.types, comparer, k, needle) {
            return Ok(Some(idx));
        }
    }
    Ok(None)
}

/// Dispatches synchronous instance methods on
/// `System.Collections.Generic.OrderedDictionary<TKey, TValue>`.
///
/// # Errors
///
/// Returns a [`ForgeError`] if arguments mismatch or heap access fails.
#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
pub fn dispatch_ordered_dict_method(
    ctx: &mut CoreLibContext<'_>,
    kvp_type_id: TypeId,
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
                "OrderedDictionary<K, V>::{method_name} requires object receiver, found {receiver}"
            ),
        ));
    };

    let roots = collect_roots(Some(receiver), args);
    match (method_name, sig.params.len()) {
        ("get_Count", 0) if sig.return_type == ElementType::I4 => {
            let (_, _, count) = ctx.heap.ordered_dictionary_info(dict_ref)?;
            let count_i32 = i32::try_from(count).map_err(|_| {
                ForgeError::runtime(541, "OrderedDictionary<K, V> count exceeds int32")
            })?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(count_i32))))
        }
        ("get_Capacity", 0) if sig.return_type == ElementType::I4 => {
            let cap = ctx.heap.ordered_dictionary_entries(dict_ref)?.len();
            let cap_i32 = i32::try_from(cap).unwrap_or(i32::MAX);
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(cap_i32))))
        }
        ("get_Comparer", 0) => {
            let (_, cmp_opt, _) = ctx.heap.ordered_dictionary_info(dict_ref)?;
            if let Some(cmp) = cmp_opt {
                Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(cmp))))
            } else {
                ctx.maybe_gc(&roots)?;
                let cmp = ctx
                    .heap
                    .alloc_string_comparer(forge_gc::StringComparerKind::Default)?;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(cmp))))
            }
        }
        ("get_Item", 1) => {
            let key = require_arg(args, 0)?.into_managed(key_type)?;
            if key.is_null() {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            }
            if let Some(idx) = find_ordered_dict_key_index(ctx, dict_ref, key)? {
                let (_, val) = ctx.heap.ordered_dictionary_entries(dict_ref)?[idx];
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
            if let Some(idx) = find_ordered_dict_key_index(ctx, dict_ref, key)? {
                ctx.heap.ordered_dictionary_entries_mut(dict_ref)?[idx].1 = val;
            } else {
                ctx.heap
                    .ordered_dictionary_entries_mut(dict_ref)?
                    .push((key, val));
            }
            Ok(CoreLibOutcome::Returned(None))
        }
        ("Add", 2) if sig.return_type == ElementType::Void => {
            let key = require_arg(args, 0)?.into_managed(key_type)?;
            if key.is_null() {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            }
            let val = require_arg(args, 1)?.into_managed(val_type)?;
            if find_ordered_dict_key_index(ctx, dict_ref, key)?.is_some() {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentException,
                    "An item with the same key has already been added.",
                ));
            }
            ctx.heap
                .ordered_dictionary_entries_mut(dict_ref)?
                .push((key, val));
            Ok(CoreLibOutcome::Returned(None))
        }
        ("TryAdd", 2) if sig.return_type == ElementType::Boolean => {
            let key = require_arg(args, 0)?.into_managed(key_type)?;
            if key.is_null() {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            }
            let val = require_arg(args, 1)?.into_managed(val_type)?;
            if find_ordered_dict_key_index(ctx, dict_ref, key)?.is_some() {
                return Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(0))));
            }
            ctx.heap
                .ordered_dictionary_entries_mut(dict_ref)?
                .push((key, val));
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(1))))
        }
        ("TryAdd", 3) if sig.return_type == ElementType::Boolean => {
            let key = require_arg(args, 0)?.into_managed(key_type)?;
            if key.is_null() {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            }
            let val = require_arg(args, 1)?.into_managed(val_type)?;
            let out_idx = require_arg(args, 2)?
                .expect_byref("OrderedDictionary<K, V>::TryAdd(K, V, out int)")?;
            if let Some(existing_idx) = find_ordered_dict_key_index(ctx, dict_ref, key)? {
                let idx_i32 = i32::try_from(existing_idx).unwrap_or(i32::MAX);
                ctx.store_byref(out_idx, CoreValue::I32(idx_i32))?;
                return Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(0))));
            }
            let entries = ctx.heap.ordered_dictionary_entries_mut(dict_ref)?;
            let new_idx = i32::try_from(entries.len()).unwrap_or(i32::MAX);
            entries.push((key, val));
            ctx.store_byref(out_idx, CoreValue::I32(new_idx))?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(1))))
        }
        ("Remove", 1) if sig.return_type == ElementType::Boolean => {
            let key = require_arg(args, 0)?.into_managed(key_type)?;
            if key.is_null() {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            }
            if let Some(idx) = find_ordered_dict_key_index(ctx, dict_ref, key)? {
                let _ = ctx
                    .heap
                    .ordered_dictionary_entries_mut(dict_ref)?
                    .remove(idx);
                Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(1))))
            } else {
                Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(0))))
            }
        }
        ("Remove", 2) if sig.return_type == ElementType::Boolean => {
            let key = require_arg(args, 0)?.into_managed(key_type)?;
            if key.is_null() {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            }
            let out_target = require_arg(args, 1)?
                .expect_byref("OrderedDictionary<K, V>::Remove(TKey, out TValue)")?;
            if let Some(idx) = find_ordered_dict_key_index(ctx, dict_ref, key)? {
                let (_, removed_val) = ctx
                    .heap
                    .ordered_dictionary_entries_mut(dict_ref)?
                    .remove(idx);
                ctx.store_byref(out_target, CoreValue::from_managed(removed_val))?;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(1))))
            } else {
                let default_val = default_value_for_element_type(val_type);
                ctx.store_byref(out_target, CoreValue::from_managed(default_val))?;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(0))))
            }
        }
        ("ContainsKey", 1) if sig.return_type == ElementType::Boolean => {
            let key = require_arg(args, 0)?.into_managed(key_type)?;
            if key.is_null() {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            }
            let found = find_ordered_dict_key_index(ctx, dict_ref, key)?.is_some();
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                found,
            )))))
        }
        ("ContainsValue", 1) if sig.return_type == ElementType::Boolean => {
            let needle = require_arg(args, 0)?.into_managed(val_type)?;
            let entries = ctx.heap.ordered_dictionary_entries(dict_ref)?;
            let found = entries
                .iter()
                .any(|&(_, v)| managed_values_equal_with_types(ctx.heap, ctx.types, v, needle));
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                found,
            )))))
        }
        ("TryGetValue", 2) if sig.return_type == ElementType::Boolean => {
            let key = require_arg(args, 0)?.into_managed(key_type)?;
            if key.is_null() {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            }
            let out_target = require_arg(args, 1)?
                .expect_byref("OrderedDictionary<K, V>::TryGetValue(TKey, out TValue)")?;
            if let Some(idx) = find_ordered_dict_key_index(ctx, dict_ref, key)? {
                let (_, val) = ctx.heap.ordered_dictionary_entries(dict_ref)?[idx];
                ctx.store_byref(out_target, CoreValue::from_managed(val))?;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(1))))
            } else {
                let default_val = default_value_for_element_type(val_type);
                ctx.store_byref(out_target, CoreValue::from_managed(default_val))?;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(0))))
            }
        }
        ("Clear", 0) if sig.return_type == ElementType::Void => {
            ctx.heap.ordered_dictionary_entries_mut(dict_ref)?.clear();
            Ok(CoreLibOutcome::Returned(None))
        }
        ("GetAt", 1) => {
            let index = require_arg(args, 0)?.expect_i32("OrderedDictionary<K, V>::GetAt(int)")?;
            let entries = ctx.heap.ordered_dictionary_entries(dict_ref)?;
            let Ok(idx) = usize::try_from(index) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            let Some(&(k, v)) = entries.get(idx) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            ctx.maybe_gc(&roots)?;
            let kvp_ref = ctx.heap.alloc_instance(kvp_type_id, vec![k, v])?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                kvp_ref,
            ))))
        }
        ("SetAt", 2) if sig.return_type == ElementType::Void => {
            let index =
                require_arg(args, 0)?.expect_i32("OrderedDictionary<K, V>::SetAt(int, TValue)")?;
            let val = require_arg(args, 1)?.into_managed(val_type)?;
            let entries = ctx.heap.ordered_dictionary_entries_mut(dict_ref)?;
            let Ok(idx) = usize::try_from(index) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            let Some(slot) = entries.get_mut(idx) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            slot.1 = val;
            Ok(CoreLibOutcome::Returned(None))
        }
        ("SetAt", 3) if sig.return_type == ElementType::Void => {
            let index = require_arg(args, 0)?
                .expect_i32("OrderedDictionary<K, V>::SetAt(int, TKey, TValue)")?;
            let key = require_arg(args, 1)?.into_managed(key_type)?;
            let val = require_arg(args, 2)?.into_managed(val_type)?;
            let len = ctx.heap.ordered_dictionary_entries(dict_ref)?.len();
            let Ok(idx) = usize::try_from(index) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            if idx >= len {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            }
            if key.is_null() {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            }
            if let Some(existing_idx) = find_ordered_dict_key_index(ctx, dict_ref, key)?
                && existing_idx != idx
            {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentException,
                    "An item with the same key has already been added.",
                ));
            }
            ctx.heap.ordered_dictionary_entries_mut(dict_ref)?[idx] = (key, val);
            Ok(CoreLibOutcome::Returned(None))
        }
        ("Insert", 3) if sig.return_type == ElementType::Void => {
            let index = require_arg(args, 0)?
                .expect_i32("OrderedDictionary<K, V>::Insert(int, TKey, TValue)")?;
            let key = require_arg(args, 1)?.into_managed(key_type)?;
            let val = require_arg(args, 2)?.into_managed(val_type)?;
            let len = ctx.heap.ordered_dictionary_entries(dict_ref)?.len();
            let Ok(idx) = usize::try_from(index) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            if idx > len {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            }
            if key.is_null() {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            }
            if find_ordered_dict_key_index(ctx, dict_ref, key)?.is_some() {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentException,
                    "An item with the same key has already been added.",
                ));
            }
            ctx.heap
                .ordered_dictionary_entries_mut(dict_ref)?
                .insert(idx, (key, val));
            Ok(CoreLibOutcome::Returned(None))
        }
        ("RemoveAt", 1) if sig.return_type == ElementType::Void => {
            let index =
                require_arg(args, 0)?.expect_i32("OrderedDictionary<K, V>::RemoveAt(int)")?;
            let entries = ctx.heap.ordered_dictionary_entries_mut(dict_ref)?;
            let Ok(idx) = usize::try_from(index) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            if idx >= entries.len() {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            }
            let _ = entries.remove(idx);
            Ok(CoreLibOutcome::Returned(None))
        }
        ("IndexOf", 1) if sig.return_type == ElementType::I4 => {
            let key = require_arg(args, 0)?.into_managed(key_type)?;
            if key.is_null() {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            }
            let idx_i32 = find_ordered_dict_key_index(ctx, dict_ref, key)?
                .and_then(|i| i32::try_from(i).ok())
                .unwrap_or(-1);
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(idx_i32))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

/// Dispatches extra `IList<T>` members on `OrderedDictionary<K, V>.KeyCollection` and
/// `ValueCollection` (`get_Item(int)`, `Contains(T)`, `IndexOf(T)`).
///
/// # Errors
///
/// Returns a [`ForgeError`] if receiver/arguments mismatch or heap access fails.
pub fn dispatch_ordered_dict_projection_collection(
    ctx: &mut CoreLibContext<'_>,
    elem_type: &ElementType,
    method_name: &str,
    sig: &MethodSig,
    receiver: CoreValue,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let CoreValue::ObjectRef(coll_ref) = receiver else {
        if receiver == CoreValue::Null {
            return Ok(CoreLibOutcome::throw(
                BuiltInExceptionKind::NullReferenceException,
            ));
        }
        return Err(ForgeError::runtime(
            509,
            format!("OrderedDictionary projection::{method_name} requires receiver"),
        ));
    };
    let (dict_ref, is_values) = match ctx.heap.linq_sequence(coll_ref)? {
        (_, forge_gc::LinqSequenceKind::DictionaryKeys { dict }) => (*dict, false),
        (_, forge_gc::LinqSequenceKind::DictionaryValues { dict }) => (*dict, true),
        _ => return Ok(CoreLibOutcome::NotHandled),
    };
    let (_, comparer, _) = ctx.heap.ordered_dictionary_info(dict_ref)?;
    let entries = ctx.heap.ordered_dictionary_entries(dict_ref)?;
    match (method_name, sig.params.len()) {
        ("get_Item", 1) => {
            let idx = require_arg(args, 0)?.expect_i32("OrderedDictionary projection::get_Item")?;
            let Ok(u) = usize::try_from(idx) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            let Some(&(k, v)) = entries.get(u) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            let mv = if is_values { v } else { k };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::from_managed(mv))))
        }
        ("Contains", 1) => {
            let needle = require_arg(args, 0)?.into_managed(elem_type)?;
            if !is_values && needle.is_null() {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            }
            let found = if is_values {
                entries
                    .iter()
                    .any(|&(_, v)| managed_values_equal_with_types(ctx.heap, ctx.types, v, needle))
            } else {
                entries.iter().any(|&(k, _)| {
                    managed_values_equal_with_comparer(ctx.heap, ctx.types, comparer, k, needle)
                })
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                found,
            )))))
        }
        ("IndexOf", 1) => {
            let needle = require_arg(args, 0)?.into_managed(elem_type)?;
            if !is_values && needle.is_null() {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            }
            let pos = if is_values {
                entries.iter().position(|&(_, v)| {
                    managed_values_equal_with_types(ctx.heap, ctx.types, v, needle)
                })
            } else {
                entries.iter().position(|&(k, _)| {
                    managed_values_equal_with_comparer(ctx.heap, ctx.types, comparer, k, needle)
                })
            };
            let idx_i32 = pos.and_then(|i| i32::try_from(i).ok()).unwrap_or(-1);
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(idx_i32))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

// ============================================================================
// System.Collections.Frozen.FrozenDictionary<TKey, TValue> (.NET 8–10)
// ============================================================================

/// Dispatches static methods on closed `System.Collections.Frozen.FrozenDictionary<K, V>`
/// (`get_Empty`).
///
/// # Errors
///
/// Returns a [`ForgeError`] if heap allocation fails.
pub fn dispatch_frozen_dict_static(
    ctx: &mut CoreLibContext<'_>,
    dict_type_id: TypeId,
    method_name: &str,
    sig: &MethodSig,
) -> Result<CoreLibOutcome> {
    match (method_name, sig.params.len()) {
        ("get_Empty", 0) => {
            ctx.maybe_gc(&[])?;
            let r = ctx
                .heap
                .alloc_frozen_dictionary(dict_type_id, None, Vec::new())?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

/// Dispatches instance methods on `System.Collections.Frozen.FrozenDictionary<TKey, TValue>`.
///
/// # Errors
///
/// Returns a [`ForgeError`] if arguments mismatch or heap access fails.
#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
pub fn dispatch_frozen_dict_method(
    ctx: &mut CoreLibContext<'_>,
    keys_imm_arr_type_id: TypeId,
    keys_elem_kind: ArrayElementKind,
    vals_imm_arr_type_id: TypeId,
    vals_elem_kind: ArrayElementKind,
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
                "FrozenDictionary<K, V>::{method_name} requires object receiver, found {receiver}"
            ),
        ));
    };

    let roots = collect_roots(Some(receiver), args);
    match (method_name, sig.params.len()) {
        ("get_Count", 0) if sig.return_type == ElementType::I4 => {
            let (_, _, entries) = ctx.heap.frozen_dictionary_info(dict_ref)?;
            let count_i32 = i32::try_from(entries.len()).map_err(|_| {
                ForgeError::runtime(541, "FrozenDictionary<K, V> count exceeds int32")
            })?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(count_i32))))
        }
        ("get_Comparer", 0) => {
            let (_, cmp_opt, _) = ctx.heap.frozen_dictionary_info(dict_ref)?;
            if let Some(cmp) = cmp_opt {
                Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(cmp))))
            } else {
                ctx.maybe_gc(&roots)?;
                let cmp = ctx
                    .heap
                    .alloc_string_comparer(forge_gc::StringComparerKind::Default)?;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(cmp))))
            }
        }
        ("get_Keys", 0) => {
            let keys: Vec<ManagedValue> = ctx
                .heap
                .frozen_dictionary_info(dict_ref)?
                .2
                .iter()
                .map(|&(k, _)| k)
                .collect();
            ctx.maybe_gc(&roots)?;
            let arr_ref = ctx.heap.alloc_array_with_elements(keys_elem_kind, keys)?;
            let imm_ref = ctx.heap.alloc_immutable_array(
                keys_imm_arr_type_id,
                keys_elem_kind,
                Some(arr_ref),
            )?;
            let val = wrap_readonly_ref_if_needed(ctx, sig, ManagedValue::Object(imm_ref), &roots)?;
            Ok(CoreLibOutcome::Returned(Some(val)))
        }
        ("get_Values", 0) => {
            let vals: Vec<ManagedValue> = ctx
                .heap
                .frozen_dictionary_info(dict_ref)?
                .2
                .iter()
                .map(|&(_, v)| v)
                .collect();
            ctx.maybe_gc(&roots)?;
            let arr_ref = ctx.heap.alloc_array_with_elements(vals_elem_kind, vals)?;
            let imm_ref = ctx.heap.alloc_immutable_array(
                vals_imm_arr_type_id,
                vals_elem_kind,
                Some(arr_ref),
            )?;
            let val = wrap_readonly_ref_if_needed(ctx, sig, ManagedValue::Object(imm_ref), &roots)?;
            Ok(CoreLibOutcome::Returned(Some(val)))
        }
        ("ContainsKey", 1) if sig.return_type == ElementType::Boolean => {
            let key = require_arg(args, 0)?.into_managed(key_type)?;
            if key.is_null() {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            }
            let (_, comparer, entries) = ctx.heap.frozen_dictionary_info(dict_ref)?;
            let found = entries.iter().any(|&(k, _)| {
                managed_values_equal_with_comparer(ctx.heap, ctx.types, comparer, k, key)
            });
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                found,
            )))))
        }
        ("TryGetValue", 2) if sig.return_type == ElementType::Boolean => {
            let key = require_arg(args, 0)?.into_managed(key_type)?;
            if key.is_null() {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            }
            let out_target = require_arg(args, 1)?
                .expect_byref("FrozenDictionary<K, V>::TryGetValue(TKey, out TValue)")?;
            let (_, comparer, entries) = ctx.heap.frozen_dictionary_info(dict_ref)?;
            let found_val = entries
                .iter()
                .find(|&&(k, _)| {
                    managed_values_equal_with_comparer(ctx.heap, ctx.types, comparer, k, key)
                })
                .map(|&(_, v)| v);
            if let Some(val) = found_val {
                ctx.store_byref(out_target, CoreValue::from_managed(val))?;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(1))))
            } else {
                let default_val = default_value_for_element_type(val_type);
                ctx.store_byref(out_target, CoreValue::from_managed(default_val))?;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(0))))
            }
        }
        ("get_Item", 1) => {
            let key = require_arg(args, 0)?.into_managed(key_type)?;
            if key.is_null() {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            }
            let (_, comparer, entries) = ctx.heap.frozen_dictionary_info(dict_ref)?;
            if let Some(&(_, val)) = entries.iter().find(|&&(k, _)| {
                managed_values_equal_with_comparer(ctx.heap, ctx.types, comparer, k, key)
            }) {
                let out_val = wrap_readonly_ref_if_needed(ctx, sig, val, &roots)?;
                Ok(CoreLibOutcome::Returned(Some(out_val)))
            } else {
                Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::KeyNotFoundException,
                ))
            }
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

// ============================================================================
// System.Collections.Frozen.FrozenSet<T> (.NET 8–10)
// ============================================================================

/// Set-algebra predicate operations on `System.Collections.Frozen.FrozenSet<T>` accepting an
/// arbitrary `IEnumerable<T>` (driven via the interpreter's `LinqTask` materializer).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrozenSetBulkOp {
    /// `FrozenSet<T>.IsSubsetOf(IEnumerable<T>)`.
    IsSubsetOf,
    /// `FrozenSet<T>.IsSupersetOf(IEnumerable<T>)`.
    IsSupersetOf,
    /// `FrozenSet<T>.IsProperSubsetOf(IEnumerable<T>)`.
    IsProperSubsetOf,
    /// `FrozenSet<T>.IsProperSupersetOf(IEnumerable<T>)`.
    IsProperSupersetOf,
    /// `FrozenSet<T>.Overlaps(IEnumerable<T>)`.
    Overlaps,
    /// `FrozenSet<T>.SetEquals(IEnumerable<T>)`.
    SetEquals,
}

/// Dispatches static methods on closed `System.Collections.Frozen.FrozenSet<T>` (`get_Empty`).
///
/// # Errors
///
/// Returns a [`ForgeError`] if heap allocation fails.
pub fn dispatch_frozen_set_static(
    ctx: &mut CoreLibContext<'_>,
    set_type_id: TypeId,
    elem_kind: ArrayElementKind,
    method_name: &str,
    sig: &MethodSig,
) -> Result<CoreLibOutcome> {
    match (method_name, sig.params.len()) {
        ("get_Empty", 0) => {
            ctx.maybe_gc(&[])?;
            let r = ctx
                .heap
                .alloc_frozen_set(set_type_id, elem_kind, None, Vec::new())?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

/// Dispatches synchronous instance methods on `System.Collections.Frozen.FrozenSet<T>`.
///
/// # Errors
///
/// Returns a [`ForgeError`] if arguments mismatch or heap access fails.
#[allow(clippy::too_many_arguments)]
pub fn dispatch_frozen_set_method(
    ctx: &mut CoreLibContext<'_>,
    items_imm_arr_type_id: TypeId,
    elem_type: &ElementType,
    elem_kind: ArrayElementKind,
    method_name: &str,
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
            format!("FrozenSet<T>::{method_name} requires object receiver, found {receiver}"),
        ));
    };

    let roots = collect_roots(Some(receiver), args);
    match (method_name, sig.params.len()) {
        ("get_Count", 0) if sig.return_type == ElementType::I4 => {
            let (_, _, _, items) = ctx.heap.frozen_set_info(set_ref)?;
            let count_i32 = i32::try_from(items.len())
                .map_err(|_| ForgeError::runtime(541, "FrozenSet<T> count exceeds int32"))?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(count_i32))))
        }
        ("get_Comparer", 0) => {
            let (_, _, cmp_opt, _) = ctx.heap.frozen_set_info(set_ref)?;
            if let Some(cmp) = cmp_opt {
                Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(cmp))))
            } else {
                ctx.maybe_gc(&roots)?;
                let cmp = ctx
                    .heap
                    .alloc_string_comparer(forge_gc::StringComparerKind::Default)?;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(cmp))))
            }
        }
        ("get_Items", 0) => {
            let items = ctx.heap.frozen_set_info(set_ref)?.3.to_vec();
            ctx.maybe_gc(&roots)?;
            let arr_ref = ctx.heap.alloc_array_with_elements(elem_kind, items)?;
            let imm_ref =
                ctx.heap
                    .alloc_immutable_array(items_imm_arr_type_id, elem_kind, Some(arr_ref))?;
            let val = wrap_readonly_ref_if_needed(ctx, sig, ManagedValue::Object(imm_ref), &roots)?;
            Ok(CoreLibOutcome::Returned(Some(val)))
        }
        ("Contains", 1) if sig.return_type == ElementType::Boolean => {
            let needle = require_arg(args, 0)?.into_managed(elem_type)?;
            let (_, _, comparer, items) = ctx.heap.frozen_set_info(set_ref)?;
            let found = items.iter().any(|&existing| {
                managed_values_equal_with_comparer(ctx.heap, ctx.types, comparer, existing, needle)
            });
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                found,
            )))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

/// Evaluates a materialized [`FrozenSetBulkOp`] (`IsSubsetOf`, `IsSupersetOf`,
/// `IsProperSubsetOf`, `IsProperSupersetOf`, `Overlaps`, `SetEquals`) on `set_ref`.
///
/// # Errors
///
/// Returns a [`ForgeError`] if `set_ref` is invalid.
pub fn apply_frozen_set_bulk_op(
    heap: &GcHeap,
    types: &forge_cts::TypeTable,
    set_ref: GcRef,
    op: FrozenSetBulkOp,
    other_items: &[ManagedValue],
) -> Result<bool> {
    let (_, _, comparer, items) = heap.frozen_set_info(set_ref)?;
    let contains_in_self = |v: ManagedValue| {
        items
            .iter()
            .any(|&e| managed_values_equal_with_comparer(heap, types, comparer, e, v))
    };
    let contains_in_other = |v: ManagedValue| {
        other_items
            .iter()
            .any(|&e| managed_values_equal_with_comparer(heap, types, comparer, e, v))
    };

    Ok(match op {
        FrozenSetBulkOp::IsSubsetOf => items.iter().all(|&e| contains_in_other(e)),
        FrozenSetBulkOp::IsSupersetOf => other_items.iter().all(|&e| contains_in_self(e)),
        FrozenSetBulkOp::IsProperSubsetOf => {
            items.iter().all(|&e| contains_in_other(e))
                && other_items.iter().any(|&e| !contains_in_self(e))
        }
        FrozenSetBulkOp::IsProperSupersetOf => {
            other_items.iter().all(|&e| contains_in_self(e))
                && items.iter().any(|&e| !contains_in_other(e))
        }
        FrozenSetBulkOp::Overlaps => other_items.iter().any(|&e| contains_in_self(e)),
        FrozenSetBulkOp::SetEquals => {
            items.iter().all(|&e| contains_in_other(e))
                && other_items.iter().all(|&e| contains_in_self(e))
        }
    })
}

// ============================================================================
// System.Buffers.SearchValues<T> (.NET 8–10)
// ============================================================================

/// Dispatches static methods on `System.Buffers.SearchValues` (`Create`).
///
/// Supports `Create(ReadOnlySpan<char>)`, `Create(string)`, `Create(ReadOnlySpan<byte>)`,
/// and `Create(byte[])` (plus `Span<char>` / `Span<byte>` / `char[]`).
///
/// # Errors
///
/// Returns a [`ForgeError`] if arguments mismatch or heap allocation fails.
#[allow(clippy::too_many_lines)]
pub fn dispatch_search_values_static(
    ctx: &mut CoreLibContext<'_>,
    char_sv_type_id: TypeId,
    byte_sv_type_id: TypeId,
    is_char_overload: bool,
    method_name: &str,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    if method_name != "Create" || sig.params.len() != 1 {
        return Ok(CoreLibOutcome::NotHandled);
    }
    let roots = collect_roots(None, args);
    let arg = match require_arg(args, 0)? {
        CoreValue::ByRef(t) => ctx.load_byref(t)?,
        other => other,
    };

    if is_char_overload {
        let units: Vec<u16> = match arg {
            CoreValue::Null => Vec::new(),
            CoreValue::ObjectRef(r) => match ctx.heap.get(r)? {
                HeapObject::String(s) => s.encode_utf16().collect(),
                HeapObject::Span {
                    backing,
                    offset,
                    length,
                    ..
                } => {
                    let elems = snapshot_span_elements(ctx.heap, *backing, *offset, *length)?;
                    elems
                        .into_iter()
                        .map(|mv| match mv {
                            ManagedValue::I32(v) => {
                                let b = (v & 0xFFFF).to_le_bytes();
                                u16::from_le_bytes([b[0], b[1]])
                            }
                            _ => 0,
                        })
                        .collect()
                }
                HeapObject::Array { elements, .. } => (0..elements.len())
                    .map(|i| match elements.get(i) {
                        Some(ManagedValue::I32(v)) => {
                            let b = (v & 0xFFFF).to_le_bytes();
                            u16::from_le_bytes([b[0], b[1]])
                        }
                        _ => 0,
                    })
                    .collect(),
                other => {
                    return Err(ForgeError::runtime(
                        509,
                        format!(
                            "SearchValues.Create(char) expected ReadOnlySpan<char> or string, found {}",
                            other.runtime_type_id()
                        ),
                    ));
                }
            },
            other => {
                return Err(ForgeError::runtime(
                    509,
                    format!(
                        "SearchValues.Create(char) expected ReadOnlySpan<char> or string, found {other}"
                    ),
                ));
            }
        };
        ctx.maybe_gc(&roots)?;
        let sv_ref = ctx
            .heap
            .alloc_search_values(char_sv_type_id, SearchValuesKind::from_utf16(&units))?;
        Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(sv_ref))))
    } else {
        let bytes: Vec<u8> = match arg {
            CoreValue::Null => Vec::new(),
            CoreValue::ObjectRef(r) => match ctx.heap.get(r)? {
                HeapObject::Span {
                    backing,
                    offset,
                    length,
                    ..
                } => {
                    let elems = snapshot_span_elements(ctx.heap, *backing, *offset, *length)?;
                    elems
                        .into_iter()
                        .map(|mv| match mv {
                            ManagedValue::I32(v) => (v & 0xFF).to_le_bytes()[0],
                            _ => 0,
                        })
                        .collect()
                }
                HeapObject::Array { elements, .. } => (0..elements.len())
                    .map(|i| match elements.get(i) {
                        Some(ManagedValue::I32(v)) => (v & 0xFF).to_le_bytes()[0],
                        _ => 0,
                    })
                    .collect(),
                other => {
                    return Err(ForgeError::runtime(
                        509,
                        format!(
                            "SearchValues.Create(byte) expected ReadOnlySpan<byte> or byte[], found {}",
                            other.runtime_type_id()
                        ),
                    ));
                }
            },
            other => {
                return Err(ForgeError::runtime(
                    509,
                    format!(
                        "SearchValues.Create(byte) expected ReadOnlySpan<byte> or byte[], found {other}"
                    ),
                ));
            }
        };
        ctx.maybe_gc(&roots)?;
        let sv_ref = ctx
            .heap
            .alloc_search_values(byte_sv_type_id, SearchValuesKind::from_bytes(&bytes))?;
        Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(sv_ref))))
    }
}

/// Dispatches instance methods on `System.Buffers.SearchValues<T>` (`Contains`).
///
/// # Errors
///
/// Returns a [`ForgeError`] if arguments mismatch or heap access fails.
pub fn dispatch_search_values_instance(
    ctx: &mut CoreLibContext<'_>,
    elem_type: &ElementType,
    method_name: &str,
    sig: &MethodSig,
    receiver: CoreValue,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let CoreValue::ObjectRef(sv_ref) = receiver else {
        if receiver == CoreValue::Null {
            return Ok(CoreLibOutcome::throw(
                BuiltInExceptionKind::NullReferenceException,
            ));
        }
        return Err(ForgeError::runtime(
            509,
            format!("SearchValues<T>::{method_name} requires object receiver, found {receiver}"),
        ));
    };
    match (method_name, sig.params.len()) {
        ("Contains", 1) => {
            let val = require_arg(args, 0)?.into_managed(elem_type)?;
            let (_, kind) = ctx.heap.search_values_info(sv_ref)?;
            let found = kind.contains_managed(val);
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                found,
            )))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}
