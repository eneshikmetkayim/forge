//! Clean-room GC-traced sorted and linked generic collection intrinsics for `ForgeCLR`
//! (`Phase 25A`):
//!
//! - `System.Collections.Generic.SortedDictionary<TKey, TValue>` (+ `KeyCollection`, `ValueCollection`, `Enumerator`)
//! - `System.Collections.Generic.SortedSet<T>` (+ `Enumerator`, `GetViewBetween`, `Reverse`, set algebra)
//! - `System.Collections.Generic.LinkedList<T>` & `LinkedListNode<T>` (+ `Enumerator`)
//! - `System.Collections.Generic.Comparer<T>` (`Default`, `Create`)

use core::cmp::Ordering;

use forge_cts::default_value_for_element_type;
use forge_eh::BuiltInExceptionKind;
use forge_foundation::{ForgeError, Result};
use forge_gc::{
    ArrayElementKind, EnumeratorKind, GcHeap, GcRef, HeapObject, LinqSequenceKind, ManagedValue,
    StringComparerKind, TypeId,
};
use forge_metadata::{ElementType, MethodSig};

use crate::enumerable::compare_managed_values;
use crate::object::managed_values_equal_with_types;
use crate::string_comparer::{cmp_ordinal, cmp_ordinal_ignore_case, comparer_kind};
use crate::{CoreLibContext, CoreLibOutcome, CoreValue, collect_roots, require_arg};

/// Set-algebra bulk operations on `System.Collections.Generic.SortedSet<T>` accepting an
/// arbitrary `IEnumerable<T>` (driven via the interpreter's `LinqTask` materializer).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SortedSetBulkOp {
    /// `SortedSet<T>.UnionWith(IEnumerable<T>)`.
    UnionWith,
    /// `SortedSet<T>.IntersectWith(IEnumerable<T>)`.
    IntersectWith,
    /// `SortedSet<T>.ExceptWith(IEnumerable<T>)`.
    ExceptWith,
    /// `SortedSet<T>.SymmetricExceptWith(IEnumerable<T>)`.
    SymmetricExceptWith,
    /// `SortedSet<T>.IsSubsetOf(IEnumerable<T>)`.
    IsSubsetOf,
    /// `SortedSet<T>.IsSupersetOf(IEnumerable<T>)`.
    IsSupersetOf,
    /// `SortedSet<T>.IsProperSubsetOf(IEnumerable<T>)`.
    IsProperSubsetOf,
    /// `SortedSet<T>.IsProperSupersetOf(IEnumerable<T>)`.
    IsProperSupersetOf,
    /// `SortedSet<T>.Overlaps(IEnumerable<T>)`.
    Overlaps,
    /// `SortedSet<T>.SetEquals(IEnumerable<T>)`.
    SetEquals,
}

/// Returns `true` if `comparer` can be evaluated natively without invoking a managed
/// `IComparer<T>.Compare` method or `Comparison<T>` delegate.
pub fn is_builtin_comparer(heap: &GcHeap, comparer: Option<GcRef>) -> bool {
    let Some(r) = comparer else {
        return true;
    };
    matches!(
        heap.get(r),
        Ok(HeapObject::StringComparer { .. }
            | HeapObject::Comparer {
                comparison: None,
                ..
            })
    )
}

/// Compares two [`ManagedValue`]s honoring an optional built-in `IComparer<T>` handle
/// (`StringComparer.Ordinal`, `StringComparer.OrdinalIgnoreCase`, `Comparer<T>.Default`,
/// or `None`).
///
/// # Errors
///
/// Returns a [`ForgeError`] if the two values cannot be compared.
pub fn compare_managed_values_with_comparer(
    heap: &GcHeap,
    comparer: Option<GcRef>,
    lhs: ManagedValue,
    rhs: ManagedValue,
) -> Result<Ordering> {
    let kind = comparer_kind(heap, comparer);
    if matches!(
        kind,
        StringComparerKind::Ordinal | StringComparerKind::OrdinalIgnoreCase
    ) {
        match (lhs, rhs) {
            (ManagedValue::Null, ManagedValue::Null) => return Ok(Ordering::Equal),
            (ManagedValue::Null, _) => return Ok(Ordering::Less),
            (_, ManagedValue::Null) => return Ok(Ordering::Greater),
            (ManagedValue::Object(a), ManagedValue::Object(b)) => {
                if let (Ok(HeapObject::String(s1)), Ok(HeapObject::String(s2))) =
                    (heap.get(a), heap.get(b))
                {
                    let diff = match kind {
                        StringComparerKind::OrdinalIgnoreCase => cmp_ordinal_ignore_case(s1, s2),
                        StringComparerKind::Ordinal | StringComparerKind::Default => {
                            cmp_ordinal(s1, s2)
                        }
                    };
                    return Ok(diff.cmp(&0));
                }
            }
            _ => {}
        }
    }
    compare_managed_values(heap, lhs, rhs)
}

fn binary_search_entries(
    heap: &GcHeap,
    comparer: Option<GcRef>,
    entries: &[(ManagedValue, ManagedValue)],
    key: ManagedValue,
) -> Result<core::result::Result<usize, usize>> {
    let mut lo = 0usize;
    let mut hi = entries.len();
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        match compare_managed_values_with_comparer(heap, comparer, entries[mid].0, key)? {
            Ordering::Less => lo = mid + 1,
            Ordering::Greater => hi = mid,
            Ordering::Equal => return Ok(Ok(mid)),
        }
    }
    Ok(Err(lo))
}

fn binary_search_items(
    heap: &GcHeap,
    comparer: Option<GcRef>,
    items: &[ManagedValue],
    needle: ManagedValue,
) -> Result<core::result::Result<usize, usize>> {
    let mut lo = 0usize;
    let mut hi = items.len();
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        match compare_managed_values_with_comparer(heap, comparer, items[mid], needle)? {
            Ordering::Less => lo = mid + 1,
            Ordering::Greater => hi = mid,
            Ordering::Equal => return Ok(Ok(mid)),
        }
    }
    Ok(Err(lo))
}

// ============================================================================
// System.Collections.Generic.Comparer<T>
// ============================================================================

/// Dispatches static methods/properties on `System.Collections.Generic.Comparer<T>`
/// (`get_Default`, `Create`).
///
/// # Errors
///
/// Returns a [`ForgeError`] if arguments mismatch or heap allocation fails.
pub fn dispatch_comparer_static(
    ctx: &mut CoreLibContext<'_>,
    comparer_type_id: TypeId,
    method_name: &str,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(None, args);
    match (method_name, sig.params.len()) {
        ("get_Default", 0) => {
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_comparer(comparer_type_id, None)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("Create", 1) => {
            let CoreValue::ObjectRef(del_ref) = require_arg(args, 0)? else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentNullException,
                    "Value cannot be null. (Parameter 'comparison')",
                ));
            };
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_comparer(comparer_type_id, Some(del_ref))?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

/// Dispatches synchronous `Compare(T, T)` on a built-in `Comparer<T>.Default` handle.
///
/// # Errors
///
/// Returns a [`ForgeError`] if receiver/arguments mismatch or comparison fails.
pub fn dispatch_comparer_instance(
    ctx: &mut CoreLibContext<'_>,
    elem_type: &ElementType,
    method_name: &str,
    sig: &MethodSig,
    receiver: CoreValue,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let CoreValue::ObjectRef(cmp_ref) = receiver else {
        if receiver == CoreValue::Null {
            return Ok(CoreLibOutcome::throw(
                BuiltInExceptionKind::NullReferenceException,
            ));
        }
        return Err(ForgeError::runtime(
            509,
            format!("Comparer<T>::{method_name} requires object receiver, found {receiver}"),
        ));
    };
    if method_name == "Compare" && sig.params.len() == 2 {
        let lhs = require_arg(args, 0)?.into_managed(elem_type)?;
        let rhs = require_arg(args, 1)?.into_managed(elem_type)?;
        if is_builtin_comparer(ctx.heap, Some(cmp_ref)) {
            let ord = compare_managed_values_with_comparer(ctx.heap, Some(cmp_ref), lhs, rhs)?;
            let code = match ord {
                Ordering::Less => -1,
                Ordering::Equal => 0,
                Ordering::Greater => 1,
            };
            return Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(code))));
        }
    }
    Ok(CoreLibOutcome::NotHandled)
}

// ============================================================================
// System.Collections.Generic.SortedDictionary<TKey, TValue>
// ============================================================================

/// Dispatches `newobj` targeting `System.Collections.Generic.SortedDictionary<TKey, TValue>`.
///
/// # Errors
///
/// Returns a [`ForgeError`] if argument types mismatch or heap allocation fails.
pub fn dispatch_sorted_dict_newobj(
    ctx: &mut CoreLibContext<'_>,
    dict_type_id: TypeId,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(None, args);
    match sig.params.as_slice() {
        [] => {
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_sorted_dictionary(dict_type_id, None)?;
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
                            "SortedDictionary<K, V>..ctor(IComparer<K>) expected object ref or null, found {other}"
                        ),
                    ));
                }
            };
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_sorted_dictionary(dict_type_id, comparer)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

/// Dispatches instance methods on `System.Collections.Generic.SortedDictionary<TKey, TValue>`
/// when using a built-in comparer (`Default`, `StringComparer.Ordinal`,
/// `StringComparer.OrdinalIgnoreCase`).
///
/// # Errors
///
/// Returns a [`ForgeError`] if receiver/arguments mismatch or heap access fails.
#[allow(clippy::too_many_lines)]
pub fn dispatch_sorted_dict_method(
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
                "SortedDictionary<K, V>::{method_name} requires object receiver, found {receiver}"
            ),
        ));
    };

    let (_, comparer, count) = ctx.heap.sorted_dictionary_info(dict_ref)?;

    match (method_name, sig.params.len()) {
        ("get_Count", 0) => {
            let count_i32 = i32::try_from(count)
                .map_err(|_| ForgeError::runtime(541, "SortedDictionary count exceeds int32"))?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(count_i32))))
        }
        ("Clear", 0) => {
            ctx.heap.sorted_dictionary_entries_mut(dict_ref)?.clear();
            Ok(CoreLibOutcome::Returned(None))
        }
        ("get_Comparer", 0) => {
            if let Some(c) = comparer {
                Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(c))))
            } else {
                ctx.maybe_gc(&[dict_ref])?;
                let c = ctx.heap.alloc_comparer(TypeId::COMPARER_OF_T, None)?;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(c))))
            }
        }
        ("ContainsValue", 1) => {
            let needle = require_arg(args, 0)?.into_managed(val_type)?;
            let found = ctx
                .heap
                .sorted_dictionary_entries(dict_ref)?
                .iter()
                .any(|&(_, v)| managed_values_equal_with_types(ctx.heap, ctx.types, v, needle));
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                found,
            )))))
        }
        ("Add", 2) => {
            let key = require_arg(args, 0)?.into_managed(key_type)?;
            if key.is_null() {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentNullException,
                    "Value cannot be null. (Parameter 'key')",
                ));
            }
            let val = require_arg(args, 1)?.into_managed(val_type)?;
            let entries = ctx.heap.sorted_dictionary_entries(dict_ref)?;
            match binary_search_entries(ctx.heap, comparer, entries, key)? {
                Ok(_) => Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentException,
                    "An item with the same key has already been added.",
                )),
                Err(pos) => {
                    ctx.heap
                        .sorted_dictionary_entries_mut(dict_ref)?
                        .insert(pos, (key, val));
                    Ok(CoreLibOutcome::Returned(None))
                }
            }
        }
        ("TryAdd", 2) => {
            let key = require_arg(args, 0)?.into_managed(key_type)?;
            if key.is_null() {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentNullException,
                    "Value cannot be null. (Parameter 'key')",
                ));
            }
            let val = require_arg(args, 1)?.into_managed(val_type)?;
            let entries = ctx.heap.sorted_dictionary_entries(dict_ref)?;
            match binary_search_entries(ctx.heap, comparer, entries, key)? {
                Ok(_) => Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(0)))),
                Err(pos) => {
                    ctx.heap
                        .sorted_dictionary_entries_mut(dict_ref)?
                        .insert(pos, (key, val));
                    Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(1))))
                }
            }
        }
        ("get_Item", 1) => {
            let key = require_arg(args, 0)?.into_managed(key_type)?;
            if key.is_null() {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentNullException,
                    "Value cannot be null. (Parameter 'key')",
                ));
            }
            let entries = ctx.heap.sorted_dictionary_entries(dict_ref)?;
            match binary_search_entries(ctx.heap, comparer, entries, key)? {
                Ok(idx) => Ok(CoreLibOutcome::Returned(Some(CoreValue::from_managed(
                    entries[idx].1,
                )))),
                Err(_) => Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::KeyNotFoundException,
                    "The given key was not present in the dictionary.",
                )),
            }
        }
        ("set_Item", 2) => {
            let key = require_arg(args, 0)?.into_managed(key_type)?;
            if key.is_null() {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentNullException,
                    "Value cannot be null. (Parameter 'key')",
                ));
            }
            let val = require_arg(args, 1)?.into_managed(val_type)?;
            let entries = ctx.heap.sorted_dictionary_entries(dict_ref)?;
            match binary_search_entries(ctx.heap, comparer, entries, key)? {
                Ok(idx) => {
                    ctx.heap.sorted_dictionary_entries_mut(dict_ref)?[idx].1 = val;
                }
                Err(pos) => {
                    ctx.heap
                        .sorted_dictionary_entries_mut(dict_ref)?
                        .insert(pos, (key, val));
                }
            }
            Ok(CoreLibOutcome::Returned(None))
        }
        ("ContainsKey", 1) => {
            let key = require_arg(args, 0)?.into_managed(key_type)?;
            if key.is_null() {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentNullException,
                    "Value cannot be null. (Parameter 'key')",
                ));
            }
            let entries = ctx.heap.sorted_dictionary_entries(dict_ref)?;
            let found = binary_search_entries(ctx.heap, comparer, entries, key)?.is_ok();
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                found,
            )))))
        }
        ("Remove", 1) => {
            let key = require_arg(args, 0)?.into_managed(key_type)?;
            if key.is_null() {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentNullException,
                    "Value cannot be null. (Parameter 'key')",
                ));
            }
            let entries = ctx.heap.sorted_dictionary_entries(dict_ref)?;
            match binary_search_entries(ctx.heap, comparer, entries, key)? {
                Ok(idx) => {
                    let _ = ctx
                        .heap
                        .sorted_dictionary_entries_mut(dict_ref)?
                        .remove(idx);
                    Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(1))))
                }
                Err(_) => Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(0)))),
            }
        }
        ("Remove", 2) => {
            let key = require_arg(args, 0)?.into_managed(key_type)?;
            if key.is_null() {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentNullException,
                    "Value cannot be null. (Parameter 'key')",
                ));
            }
            let out_target =
                require_arg(args, 1)?.expect_byref("SortedDictionary.Remove(K, out V)")?;
            let entries = ctx.heap.sorted_dictionary_entries(dict_ref)?;
            if let Ok(idx) = binary_search_entries(ctx.heap, comparer, entries, key)? {
                let (_, val) = ctx
                    .heap
                    .sorted_dictionary_entries_mut(dict_ref)?
                    .remove(idx);
                ctx.store_byref(out_target, CoreValue::from_managed(val))?;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(1))))
            } else {
                let def = default_value_for_element_type(val_type);
                ctx.store_byref(out_target, CoreValue::from_managed(def))?;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(0))))
            }
        }
        ("TryGetValue", 2) => {
            let key = require_arg(args, 0)?.into_managed(key_type)?;
            if key.is_null() {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentNullException,
                    "Value cannot be null. (Parameter 'key')",
                ));
            }
            let out_target =
                require_arg(args, 1)?.expect_byref("SortedDictionary.TryGetValue(K, out V)")?;
            let entries = ctx.heap.sorted_dictionary_entries(dict_ref)?;
            if let Ok(idx) = binary_search_entries(ctx.heap, comparer, entries, key)? {
                let val = entries[idx].1;
                ctx.store_byref(out_target, CoreValue::from_managed(val))?;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(1))))
            } else {
                let def = default_value_for_element_type(val_type);
                ctx.store_byref(out_target, CoreValue::from_managed(def))?;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(0))))
            }
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

// ============================================================================
// System.Collections.Generic.SortedSet<T>
// ============================================================================

/// Dispatches `newobj` targeting `System.Collections.Generic.SortedSet<T>` (`()`, `(IComparer<T>)`).
///
/// # Errors
///
/// Returns a [`ForgeError`] if arguments mismatch or heap allocation fails.
pub fn dispatch_sorted_set_newobj(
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
            let r = ctx.heap.alloc_sorted_set(set_type_id, elem_kind, None)?;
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
                            "SortedSet<T>..ctor(IComparer<T>) expected object ref or null, found {other}"
                        ),
                    ));
                }
            };
            ctx.maybe_gc(&roots)?;
            let r = ctx
                .heap
                .alloc_sorted_set(set_type_id, elem_kind, comparer)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

/// Dispatches synchronous instance methods on `System.Collections.Generic.SortedSet<T>`
/// when using a built-in comparer.
///
/// # Errors
///
/// Returns a [`ForgeError`] if receiver/arguments mismatch or heap access fails.
#[allow(clippy::too_many_lines)]
pub fn dispatch_sorted_set_method(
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
            format!("SortedSet<T>::{method_name} requires object receiver, found {receiver}"),
        ));
    };

    let (set_type_id, elem_kind, comparer, count) = ctx.heap.sorted_set_info(set_ref)?;

    match (method_name, sig.params.len()) {
        ("get_Count", 0) => {
            let count_i32 = i32::try_from(count)
                .map_err(|_| ForgeError::runtime(541, "SortedSet<T> count exceeds int32"))?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(count_i32))))
        }
        ("get_Min", 0) => {
            let val = ctx
                .heap
                .sorted_set_items(set_ref)?
                .1
                .first()
                .copied()
                .unwrap_or_else(|| default_value_for_element_type(elem_type));
            Ok(CoreLibOutcome::Returned(Some(CoreValue::from_managed(val))))
        }
        ("get_Max", 0) => {
            let val = ctx
                .heap
                .sorted_set_items(set_ref)?
                .1
                .last()
                .copied()
                .unwrap_or_else(|| default_value_for_element_type(elem_type));
            Ok(CoreLibOutcome::Returned(Some(CoreValue::from_managed(val))))
        }
        ("get_Comparer", 0) => {
            if let Some(c) = comparer {
                Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(c))))
            } else {
                ctx.maybe_gc(&[set_ref])?;
                let c = ctx.heap.alloc_comparer(TypeId::COMPARER_OF_T, None)?;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(c))))
            }
        }
        ("Clear", 0) => {
            ctx.heap.sorted_set_items_mut(set_ref)?.1.clear();
            Ok(CoreLibOutcome::Returned(None))
        }
        ("Add", 1) => {
            let item = require_arg(args, 0)?.into_managed(elem_type)?;
            let (_, items) = ctx.heap.sorted_set_items(set_ref)?;
            match binary_search_items(ctx.heap, comparer, items, item)? {
                Ok(_) => Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(0)))),
                Err(pos) => {
                    ctx.heap.sorted_set_items_mut(set_ref)?.1.insert(pos, item);
                    Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(1))))
                }
            }
        }
        ("Remove", 1) => {
            let item = require_arg(args, 0)?.into_managed(elem_type)?;
            let (_, items) = ctx.heap.sorted_set_items(set_ref)?;
            match binary_search_items(ctx.heap, comparer, items, item)? {
                Ok(idx) => {
                    let _ = ctx.heap.sorted_set_items_mut(set_ref)?.1.remove(idx);
                    Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(1))))
                }
                Err(_) => Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(0)))),
            }
        }
        ("Contains", 1) => {
            let item = require_arg(args, 0)?.into_managed(elem_type)?;
            let (_, items) = ctx.heap.sorted_set_items(set_ref)?;
            let found = binary_search_items(ctx.heap, comparer, items, item)?.is_ok();
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                found,
            )))))
        }
        ("TryGetValue", 2) => {
            let needle = require_arg(args, 0)?.into_managed(elem_type)?;
            let out_target =
                require_arg(args, 1)?.expect_byref("SortedSet<T>.TryGetValue(T, out T)")?;
            let (_, items) = ctx.heap.sorted_set_items(set_ref)?;
            if let Ok(idx) = binary_search_items(ctx.heap, comparer, items, needle)? {
                let found_val = items[idx];
                ctx.store_byref(out_target, CoreValue::from_managed(found_val))?;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(1))))
            } else {
                let def = default_value_for_element_type(elem_type);
                ctx.store_byref(out_target, CoreValue::from_managed(def))?;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(0))))
            }
        }
        ("GetViewBetween", 2) => {
            let lower = require_arg(args, 0)?.into_managed(elem_type)?;
            let upper = require_arg(args, 1)?.into_managed(elem_type)?;
            if compare_managed_values_with_comparer(ctx.heap, comparer, lower, upper)?
                == Ordering::Greater
            {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentException,
                    "Lower bound is greater than upper bound.",
                ));
            }
            let mut sub_items = Vec::new();
            {
                let (_, items) = ctx.heap.sorted_set_items(set_ref)?;
                for &it in items {
                    if compare_managed_values_with_comparer(ctx.heap, comparer, it, lower)?
                        != Ordering::Less
                        && compare_managed_values_with_comparer(ctx.heap, comparer, it, upper)?
                            != Ordering::Greater
                    {
                        sub_items.push(it);
                    }
                }
            }
            let roots = collect_roots(Some(receiver), args);
            ctx.maybe_gc(&roots)?;
            let view_ref = ctx
                .heap
                .alloc_sorted_set(set_type_id, elem_kind, comparer)?;
            *ctx.heap.sorted_set_items_mut(view_ref)?.1 = sub_items;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                view_ref,
            ))))
        }
        ("Reverse", 0) => {
            ctx.maybe_gc(&[set_ref])?;
            let reversed_seq = ctx.heap.alloc_linq_sequence(
                TypeId::LINQ_SEQUENCE,
                LinqSequenceKind::Reverse { source: set_ref },
            )?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                reversed_seq,
            ))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

/// Inserts a slice of `raw_items` into `set_ref` in strictly sorted deduplicated order
/// using `set_ref`'s built-in comparer.
///
/// # Errors
///
/// Returns a [`ForgeError`] if `set_ref` is invalid or comparison fails.
pub fn populate_sorted_set_builtin(
    heap: &mut GcHeap,
    set_ref: GcRef,
    raw_items: &[ManagedValue],
) -> Result<()> {
    let (_, _, comparer, _) = heap.sorted_set_info(set_ref)?;
    let mut sorted = Vec::with_capacity(raw_items.len());
    for &item in raw_items {
        if let Err(pos) = binary_search_items(heap, comparer, &sorted, item)? {
            sorted.insert(pos, item);
        }
    }
    *heap.sorted_set_items_mut(set_ref)?.1 = sorted;
    Ok(())
}

/// Applies a materialized [`SortedSetBulkOp`] (`UnionWith`, `IntersectWith`, `ExceptWith`,
/// `SymmetricExceptWith`, `IsSubsetOf`, `IsSupersetOf`, `IsProperSubsetOf`,
/// `IsProperSupersetOf`, `Overlaps`, `SetEquals`) on `set_ref` against `other_items`.
///
/// Returns `Some(bool)` for predicate operations and `None` for mutating void operations.
///
/// # Errors
///
/// Returns a [`ForgeError`] if `set_ref` is invalid or comparison fails.
#[allow(clippy::too_many_lines)]
pub fn apply_sorted_set_bulk_op(
    heap: &mut GcHeap,
    set_ref: GcRef,
    op: SortedSetBulkOp,
    other_items: &[ManagedValue],
) -> Result<Option<bool>> {
    let (_, _, comparer, _) = heap.sorted_set_info(set_ref)?;
    // Deduplicate & sort `other_items` under `set_ref`'s comparer for clean O(n log m) ops.
    let mut other_sorted = Vec::with_capacity(other_items.len());
    for &item in other_items {
        if let Err(pos) = binary_search_items(heap, comparer, &other_sorted, item)? {
            other_sorted.insert(pos, item);
        }
    }

    match op {
        SortedSetBulkOp::UnionWith => {
            let mut merged = heap.sorted_set_items(set_ref)?.1.to_vec();
            for item in other_sorted {
                if let Err(pos) = binary_search_items(heap, comparer, &merged, item)? {
                    merged.insert(pos, item);
                }
            }
            *heap.sorted_set_items_mut(set_ref)?.1 = merged;
            Ok(None)
        }
        SortedSetBulkOp::IntersectWith => {
            let mut kept = Vec::new();
            for &item in heap.sorted_set_items(set_ref)?.1 {
                if binary_search_items(heap, comparer, &other_sorted, item)?.is_ok() {
                    kept.push(item);
                }
            }
            *heap.sorted_set_items_mut(set_ref)?.1 = kept;
            Ok(None)
        }
        SortedSetBulkOp::ExceptWith => {
            let mut kept = Vec::new();
            for &item in heap.sorted_set_items(set_ref)?.1 {
                if binary_search_items(heap, comparer, &other_sorted, item)?.is_err() {
                    kept.push(item);
                }
            }
            *heap.sorted_set_items_mut(set_ref)?.1 = kept;
            Ok(None)
        }
        SortedSetBulkOp::SymmetricExceptWith => {
            let current = heap.sorted_set_items(set_ref)?.1.to_vec();
            let mut result = Vec::new();
            for &item in &current {
                if binary_search_items(heap, comparer, &other_sorted, item)?.is_err() {
                    result.push(item);
                }
            }
            for item in other_sorted {
                if binary_search_items(heap, comparer, &current, item)?.is_err()
                    && let Err(pos) = binary_search_items(heap, comparer, &result, item)?
                {
                    result.insert(pos, item);
                }
            }
            *heap.sorted_set_items_mut(set_ref)?.1 = result;
            Ok(None)
        }
        SortedSetBulkOp::IsSubsetOf => {
            let mut all_in = true;
            for &item in heap.sorted_set_items(set_ref)?.1 {
                if binary_search_items(heap, comparer, &other_sorted, item)?.is_err() {
                    all_in = false;
                    break;
                }
            }
            Ok(Some(all_in))
        }
        SortedSetBulkOp::IsProperSubsetOf => {
            let current = heap.sorted_set_items(set_ref)?.1;
            let mut is_proper = current.len() < other_sorted.len();
            if is_proper {
                for &item in current {
                    if binary_search_items(heap, comparer, &other_sorted, item)?.is_err() {
                        is_proper = false;
                        break;
                    }
                }
            }
            Ok(Some(is_proper))
        }
        SortedSetBulkOp::IsSupersetOf => {
            let current = heap.sorted_set_items(set_ref)?.1;
            let mut all_in = true;
            for &item in &other_sorted {
                if binary_search_items(heap, comparer, current, item)?.is_err() {
                    all_in = false;
                    break;
                }
            }
            Ok(Some(all_in))
        }
        SortedSetBulkOp::IsProperSupersetOf => {
            let current = heap.sorted_set_items(set_ref)?.1;
            let mut is_proper = current.len() > other_sorted.len();
            if is_proper {
                for &item in &other_sorted {
                    if binary_search_items(heap, comparer, current, item)?.is_err() {
                        is_proper = false;
                        break;
                    }
                }
            }
            Ok(Some(is_proper))
        }
        SortedSetBulkOp::Overlaps => {
            let current = heap.sorted_set_items(set_ref)?.1;
            let mut overlaps = false;
            for &item in current {
                if binary_search_items(heap, comparer, &other_sorted, item)?.is_ok() {
                    overlaps = true;
                    break;
                }
            }
            Ok(Some(overlaps))
        }
        SortedSetBulkOp::SetEquals => {
            let current = heap.sorted_set_items(set_ref)?.1;
            let mut eq = current.len() == other_sorted.len();
            if eq {
                for &item in current {
                    if binary_search_items(heap, comparer, &other_sorted, item)?.is_err() {
                        eq = false;
                        break;
                    }
                }
            }
            Ok(Some(eq))
        }
    }
}

// ============================================================================
// System.Collections.Generic.LinkedList<T> & LinkedListNode<T>
// ============================================================================

/// Dispatches `newobj` targeting `System.Collections.Generic.LinkedList<T>` (`()`).
///
/// # Errors
///
/// Returns a [`ForgeError`] if arguments mismatch or heap allocation fails.
pub fn dispatch_linked_list_newobj(
    ctx: &mut CoreLibContext<'_>,
    list_type_id: TypeId,
    node_type_id: TypeId,
    elem_kind: ArrayElementKind,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    if sig.params.is_empty() {
        let roots = collect_roots(None, args);
        ctx.maybe_gc(&roots)?;
        let r = ctx
            .heap
            .alloc_linked_list(list_type_id, node_type_id, elem_kind)?;
        return Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))));
    }
    Ok(CoreLibOutcome::NotHandled)
}

/// Dispatches `newobj` targeting `System.Collections.Generic.LinkedListNode<T>(T value)`.
///
/// # Errors
///
/// Returns a [`ForgeError`] if arguments mismatch or heap allocation fails.
pub fn dispatch_linked_list_node_newobj(
    ctx: &mut CoreLibContext<'_>,
    node_type_id: TypeId,
    elem_type: &ElementType,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    if sig.params.len() == 1 {
        let val = require_arg(args, 0)?.into_managed(elem_type)?;
        let roots = collect_roots(None, args);
        ctx.maybe_gc(&roots)?;
        let node = ctx
            .heap
            .alloc_linked_list_node(node_type_id, None, None, None, val)?;
        return Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(node))));
    }
    Ok(CoreLibOutcome::NotHandled)
}

/// Dispatches instance methods/properties on `System.Collections.Generic.LinkedListNode<T>`.
///
/// # Errors
///
/// Returns a [`ForgeError`] if receiver/arguments mismatch or heap access fails.
pub fn dispatch_linked_list_node_method(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    elem_type: &ElementType,
    sig: &MethodSig,
    receiver: CoreValue,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let CoreValue::ObjectRef(node_ref) = receiver else {
        if receiver == CoreValue::Null {
            return Ok(CoreLibOutcome::throw(
                BuiltInExceptionKind::NullReferenceException,
            ));
        }
        return Err(ForgeError::runtime(
            509,
            format!("LinkedListNode<T>::{method_name} requires object receiver, found {receiver}"),
        ));
    };

    match (method_name, sig.params.len()) {
        ("get_Value", 0) => {
            let val = match ctx.heap.get(node_ref)? {
                HeapObject::LinkedListNode { value, .. } => *value,
                other => {
                    return Err(ForgeError::runtime(
                        506,
                        format!(
                            "expected LinkedListNode<T>, found {}",
                            other.runtime_type_id()
                        ),
                    ));
                }
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::from_managed(val))))
        }
        ("set_Value", 1) => {
            let new_val = require_arg(args, 0)?.into_managed(elem_type)?;
            match ctx.heap.get_mut(node_ref)? {
                HeapObject::LinkedListNode { value, .. } => {
                    *value = new_val;
                    Ok(CoreLibOutcome::Returned(None))
                }
                other => Err(ForgeError::runtime(
                    506,
                    format!(
                        "expected LinkedListNode<T>, found {}",
                        other.runtime_type_id()
                    ),
                )),
            }
        }
        ("get_Next", 0) => {
            let next = match ctx.heap.get(node_ref)? {
                HeapObject::LinkedListNode { next, .. } => *next,
                other => {
                    return Err(ForgeError::runtime(
                        506,
                        format!(
                            "expected LinkedListNode<T>, found {}",
                            other.runtime_type_id()
                        ),
                    ));
                }
            };
            Ok(CoreLibOutcome::Returned(Some(
                next.map_or(CoreValue::Null, CoreValue::ObjectRef),
            )))
        }
        ("get_Previous", 0) => {
            let prev = match ctx.heap.get(node_ref)? {
                HeapObject::LinkedListNode { prev, .. } => *prev,
                other => {
                    return Err(ForgeError::runtime(
                        506,
                        format!(
                            "expected LinkedListNode<T>, found {}",
                            other.runtime_type_id()
                        ),
                    ));
                }
            };
            Ok(CoreLibOutcome::Returned(Some(
                prev.map_or(CoreValue::Null, CoreValue::ObjectRef),
            )))
        }
        ("get_List", 0) => {
            let list = match ctx.heap.get(node_ref)? {
                HeapObject::LinkedListNode { list, .. } => *list,
                other => {
                    return Err(ForgeError::runtime(
                        506,
                        format!(
                            "expected LinkedListNode<T>, found {}",
                            other.runtime_type_id()
                        ),
                    ));
                }
            };
            Ok(CoreLibOutcome::Returned(Some(
                list.map_or(CoreValue::Null, CoreValue::ObjectRef),
            )))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

fn linked_list_info(
    heap: &GcHeap,
    list_ref: GcRef,
) -> Result<(TypeId, Option<GcRef>, Option<GcRef>, usize)> {
    match heap.get(list_ref)? {
        HeapObject::LinkedList {
            node_type_id,
            head,
            tail,
            count,
            ..
        } => Ok((*node_type_id, *head, *tail, *count)),
        other => Err(ForgeError::runtime(
            506,
            format!("expected LinkedList<T>, found {}", other.runtime_type_id()),
        )),
    }
}

fn validate_detached_node(heap: &GcHeap, node_ref: GcRef) -> Result<Option<CoreLibOutcome>> {
    match heap.get(node_ref)? {
        HeapObject::LinkedListNode { list: Some(_), .. } => {
            Ok(Some(CoreLibOutcome::throw_with_message(
                BuiltInExceptionKind::InvalidOperationException,
                "The LinkedList node already belongs to a LinkedList.",
            )))
        }
        HeapObject::LinkedListNode { list: None, .. } => Ok(None),
        other => Err(ForgeError::runtime(
            506,
            format!(
                "expected LinkedListNode<T>, found {}",
                other.runtime_type_id()
            ),
        )),
    }
}

fn validate_owned_node(
    heap: &GcHeap,
    list_ref: GcRef,
    node_ref: GcRef,
) -> Result<Option<CoreLibOutcome>> {
    match heap.get(node_ref)? {
        HeapObject::LinkedListNode { list, .. } => {
            if *list == Some(list_ref) {
                Ok(None)
            } else {
                Ok(Some(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::InvalidOperationException,
                    "The LinkedList node does not belong to current LinkedList.",
                )))
            }
        }
        other => Err(ForgeError::runtime(
            506,
            format!(
                "expected LinkedListNode<T>, found {}",
                other.runtime_type_id()
            ),
        )),
    }
}

/// Appends `value` as a new tail node on `list_ref`, returning the allocated `LinkedListNode<T>`.
///
/// # Errors
///
/// Returns a [`ForgeError`] if `list_ref` is invalid or allocation fails.
pub fn linked_list_append_value(
    heap: &mut GcHeap,
    list_ref: GcRef,
    value: ManagedValue,
) -> Result<GcRef> {
    let (node_type_id, _, _, _) = linked_list_info(heap, list_ref)?;
    let node_ref = heap.alloc_linked_list_node(node_type_id, None, None, None, value)?;
    link_node_last(heap, list_ref, node_ref)?;
    Ok(node_ref)
}

fn link_node_first(heap: &mut GcHeap, list_ref: GcRef, new_node: GcRef) -> Result<()> {
    let (_, old_head, _, _) = linked_list_info(heap, list_ref)?;
    if let HeapObject::LinkedListNode {
        list, prev, next, ..
    } = heap.get_mut(new_node)?
    {
        *list = Some(list_ref);
        *prev = None;
        *next = old_head;
    }
    if let Some(h) = old_head
        && let HeapObject::LinkedListNode { prev, .. } = heap.get_mut(h)?
    {
        *prev = Some(new_node);
    }
    if let HeapObject::LinkedList {
        head, tail, count, ..
    } = heap.get_mut(list_ref)?
    {
        *head = Some(new_node);
        if tail.is_none() {
            *tail = Some(new_node);
        }
        *count += 1;
    }
    Ok(())
}

fn link_node_last(heap: &mut GcHeap, list_ref: GcRef, new_node: GcRef) -> Result<()> {
    let (_, _, old_tail, _) = linked_list_info(heap, list_ref)?;
    if let HeapObject::LinkedListNode {
        list, prev, next, ..
    } = heap.get_mut(new_node)?
    {
        *list = Some(list_ref);
        *prev = old_tail;
        *next = None;
    }
    if let Some(t) = old_tail
        && let HeapObject::LinkedListNode { next, .. } = heap.get_mut(t)?
    {
        *next = Some(new_node);
    }
    if let HeapObject::LinkedList {
        head, tail, count, ..
    } = heap.get_mut(list_ref)?
    {
        *tail = Some(new_node);
        if head.is_none() {
            *head = Some(new_node);
        }
        *count += 1;
    }
    Ok(())
}

fn link_node_before(
    heap: &mut GcHeap,
    list_ref: GcRef,
    anchor: GcRef,
    new_node: GcRef,
) -> Result<()> {
    let anchor_prev = match heap.get(anchor)? {
        HeapObject::LinkedListNode { prev, .. } => *prev,
        _ => None,
    };
    if let HeapObject::LinkedListNode {
        list, prev, next, ..
    } = heap.get_mut(new_node)?
    {
        *list = Some(list_ref);
        *prev = anchor_prev;
        *next = Some(anchor);
    }
    if let Some(p) = anchor_prev
        && let HeapObject::LinkedListNode { next, .. } = heap.get_mut(p)?
    {
        *next = Some(new_node);
    }
    if let HeapObject::LinkedListNode { prev, .. } = heap.get_mut(anchor)? {
        *prev = Some(new_node);
    }
    if let HeapObject::LinkedList { head, count, .. } = heap.get_mut(list_ref)? {
        if *head == Some(anchor) {
            *head = Some(new_node);
        }
        *count += 1;
    }
    Ok(())
}

fn link_node_after(
    heap: &mut GcHeap,
    list_ref: GcRef,
    anchor: GcRef,
    new_node: GcRef,
) -> Result<()> {
    let anchor_next = match heap.get(anchor)? {
        HeapObject::LinkedListNode { next, .. } => *next,
        _ => None,
    };
    if let HeapObject::LinkedListNode {
        list, prev, next, ..
    } = heap.get_mut(new_node)?
    {
        *list = Some(list_ref);
        *prev = Some(anchor);
        *next = anchor_next;
    }
    if let Some(n) = anchor_next
        && let HeapObject::LinkedListNode { prev, .. } = heap.get_mut(n)?
    {
        *prev = Some(new_node);
    }
    if let HeapObject::LinkedListNode { next, .. } = heap.get_mut(anchor)? {
        *next = Some(new_node);
    }
    if let HeapObject::LinkedList { tail, count, .. } = heap.get_mut(list_ref)? {
        if *tail == Some(anchor) {
            *tail = Some(new_node);
        }
        *count += 1;
    }
    Ok(())
}

fn unlink_node(heap: &mut GcHeap, list_ref: GcRef, node: GcRef) -> Result<()> {
    let (node_prev, node_next) = match heap.get(node)? {
        HeapObject::LinkedListNode { prev, next, .. } => (*prev, *next),
        _ => (None, None),
    };
    if let Some(p) = node_prev
        && let HeapObject::LinkedListNode { next, .. } = heap.get_mut(p)?
    {
        *next = node_next;
    }
    if let Some(n) = node_next
        && let HeapObject::LinkedListNode { prev, .. } = heap.get_mut(n)?
    {
        *prev = node_prev;
    }
    if let HeapObject::LinkedListNode {
        list, prev, next, ..
    } = heap.get_mut(node)?
    {
        *list = None;
        *prev = None;
        *next = None;
    }
    if let HeapObject::LinkedList {
        head, tail, count, ..
    } = heap.get_mut(list_ref)?
    {
        if *head == Some(node) {
            *head = node_next;
        }
        if *tail == Some(node) {
            *tail = node_prev;
        }
        *count = count.saturating_sub(1);
    }
    Ok(())
}

fn find_linked_list_node(
    heap: &GcHeap,
    types: &forge_cts::TypeTable,
    list_ref: GcRef,
    needle: ManagedValue,
    from_last: bool,
) -> Result<Option<GcRef>> {
    let (_, first_node, last_node, _) = linked_list_info(heap, list_ref)?;
    let mut cursor = if from_last { last_node } else { first_node };
    while let Some(node_ref) = cursor {
        let (val, next_cur) = match heap.get(node_ref)? {
            HeapObject::LinkedListNode {
                value, prev, next, ..
            } => (*value, if from_last { *prev } else { *next }),
            _ => break,
        };
        if managed_values_equal_with_types(heap, types, val, needle) {
            return Ok(Some(node_ref));
        }
        cursor = next_cur;
    }
    Ok(None)
}

/// Allocates a `LinkedList<T>.Enumerator` starting at `head`.
///
/// # Errors
///
/// Returns a [`ForgeError`] if `receiver` is invalid or heap allocation fails.
pub fn dispatch_linked_list_get_enumerator(
    ctx: &mut CoreLibContext<'_>,
    enum_type_id: TypeId,
    elem_type: &ElementType,
    receiver: CoreValue,
) -> Result<CoreLibOutcome> {
    let CoreValue::ObjectRef(list_ref) = receiver else {
        if receiver == CoreValue::Null {
            return Ok(CoreLibOutcome::throw(
                BuiltInExceptionKind::NullReferenceException,
            ));
        }
        return Err(ForgeError::runtime(
            509,
            format!("LinkedList<T>.GetEnumerator requires object receiver, found {receiver}"),
        ));
    };
    let (_, head, _, _) = linked_list_info(ctx.heap, list_ref)?;
    ctx.maybe_gc(&[list_ref])?;
    let default_val = default_value_for_element_type(elem_type);
    let enum_ref = ctx.heap.alloc_enumerator(
        enum_type_id,
        EnumeratorKind::LinkedList {
            next_node: head,
            current: default_val,
        },
    )?;
    Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
        enum_ref,
    ))))
}

/// Dispatches instance methods/properties on `System.Collections.Generic.LinkedList<T>`.
///
/// # Errors
///
/// Returns a [`ForgeError`] if receiver/arguments mismatch or heap access fails.
#[allow(clippy::too_many_lines)]
pub fn dispatch_linked_list_method(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    elem_type: &ElementType,
    sig: &MethodSig,
    receiver: CoreValue,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let CoreValue::ObjectRef(list_ref) = receiver else {
        if receiver == CoreValue::Null {
            return Ok(CoreLibOutcome::throw(
                BuiltInExceptionKind::NullReferenceException,
            ));
        }
        return Err(ForgeError::runtime(
            509,
            format!("LinkedList<T>::{method_name} requires object receiver, found {receiver}"),
        ));
    };

    let (node_type_id, head, tail, count) = linked_list_info(ctx.heap, list_ref)?;
    let roots = collect_roots(Some(receiver), args);

    match (method_name, sig.params.len()) {
        ("get_Count", 0) => {
            let count_i32 = i32::try_from(count)
                .map_err(|_| ForgeError::runtime(541, "LinkedList<T> count exceeds int32"))?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(count_i32))))
        }
        ("get_First", 0) => Ok(CoreLibOutcome::Returned(Some(
            head.map_or(CoreValue::Null, CoreValue::ObjectRef),
        ))),
        ("get_Last", 0) => Ok(CoreLibOutcome::Returned(Some(
            tail.map_or(CoreValue::Null, CoreValue::ObjectRef),
        ))),
        ("AddFirst", 1) if sig.return_type == ElementType::Void => {
            let CoreValue::ObjectRef(node_ref) = require_arg(args, 0)? else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentNullException,
                    "Value cannot be null. (Parameter 'node')",
                ));
            };
            if let Some(ex) = validate_detached_node(ctx.heap, node_ref)? {
                return Ok(ex);
            }
            link_node_first(ctx.heap, list_ref, node_ref)?;
            Ok(CoreLibOutcome::Returned(None))
        }
        ("AddFirst", 1) => {
            let val = require_arg(args, 0)?.into_managed(elem_type)?;
            ctx.maybe_gc(&roots)?;
            let node_ref = ctx
                .heap
                .alloc_linked_list_node(node_type_id, None, None, None, val)?;
            link_node_first(ctx.heap, list_ref, node_ref)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                node_ref,
            ))))
        }
        ("AddLast", 1) if sig.return_type == ElementType::Void => {
            let CoreValue::ObjectRef(node_ref) = require_arg(args, 0)? else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentNullException,
                    "Value cannot be null. (Parameter 'node')",
                ));
            };
            if let Some(ex) = validate_detached_node(ctx.heap, node_ref)? {
                return Ok(ex);
            }
            link_node_last(ctx.heap, list_ref, node_ref)?;
            Ok(CoreLibOutcome::Returned(None))
        }
        ("AddLast", 1) => {
            let val = require_arg(args, 0)?.into_managed(elem_type)?;
            ctx.maybe_gc(&roots)?;
            let node_ref = ctx
                .heap
                .alloc_linked_list_node(node_type_id, None, None, None, val)?;
            link_node_last(ctx.heap, list_ref, node_ref)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                node_ref,
            ))))
        }
        ("AddBefore", 2) if sig.return_type == ElementType::Void => {
            let CoreValue::ObjectRef(anchor_ref) = require_arg(args, 0)? else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentNullException,
                    "Value cannot be null. (Parameter 'node')",
                ));
            };
            let CoreValue::ObjectRef(new_node) = require_arg(args, 1)? else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentNullException,
                    "Value cannot be null. (Parameter 'newNode')",
                ));
            };
            if let Some(ex) = validate_owned_node(ctx.heap, list_ref, anchor_ref)? {
                return Ok(ex);
            }
            if let Some(ex) = validate_detached_node(ctx.heap, new_node)? {
                return Ok(ex);
            }
            link_node_before(ctx.heap, list_ref, anchor_ref, new_node)?;
            Ok(CoreLibOutcome::Returned(None))
        }
        ("AddBefore", 2) => {
            let CoreValue::ObjectRef(anchor_ref) = require_arg(args, 0)? else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentNullException,
                    "Value cannot be null. (Parameter 'node')",
                ));
            };
            if let Some(ex) = validate_owned_node(ctx.heap, list_ref, anchor_ref)? {
                return Ok(ex);
            }
            let val = require_arg(args, 1)?.into_managed(elem_type)?;
            ctx.maybe_gc(&roots)?;
            let new_node = ctx
                .heap
                .alloc_linked_list_node(node_type_id, None, None, None, val)?;
            link_node_before(ctx.heap, list_ref, anchor_ref, new_node)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                new_node,
            ))))
        }
        ("AddAfter", 2) if sig.return_type == ElementType::Void => {
            let CoreValue::ObjectRef(anchor_ref) = require_arg(args, 0)? else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentNullException,
                    "Value cannot be null. (Parameter 'node')",
                ));
            };
            let CoreValue::ObjectRef(new_node) = require_arg(args, 1)? else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentNullException,
                    "Value cannot be null. (Parameter 'newNode')",
                ));
            };
            if let Some(ex) = validate_owned_node(ctx.heap, list_ref, anchor_ref)? {
                return Ok(ex);
            }
            if let Some(ex) = validate_detached_node(ctx.heap, new_node)? {
                return Ok(ex);
            }
            link_node_after(ctx.heap, list_ref, anchor_ref, new_node)?;
            Ok(CoreLibOutcome::Returned(None))
        }
        ("AddAfter", 2) => {
            let CoreValue::ObjectRef(anchor_ref) = require_arg(args, 0)? else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentNullException,
                    "Value cannot be null. (Parameter 'node')",
                ));
            };
            if let Some(ex) = validate_owned_node(ctx.heap, list_ref, anchor_ref)? {
                return Ok(ex);
            }
            let val = require_arg(args, 1)?.into_managed(elem_type)?;
            ctx.maybe_gc(&roots)?;
            let new_node = ctx
                .heap
                .alloc_linked_list_node(node_type_id, None, None, None, val)?;
            link_node_after(ctx.heap, list_ref, anchor_ref, new_node)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                new_node,
            ))))
        }
        ("Remove", 1) if sig.return_type == ElementType::Void => {
            let CoreValue::ObjectRef(node_ref) = require_arg(args, 0)? else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentNullException,
                    "Value cannot be null. (Parameter 'node')",
                ));
            };
            if let Some(ex) = validate_owned_node(ctx.heap, list_ref, node_ref)? {
                return Ok(ex);
            }
            unlink_node(ctx.heap, list_ref, node_ref)?;
            Ok(CoreLibOutcome::Returned(None))
        }
        ("Remove", 1) if sig.return_type == ElementType::Boolean => {
            let needle = require_arg(args, 0)?.into_managed(elem_type)?;
            if let Some(found_node) =
                find_linked_list_node(ctx.heap, ctx.types, list_ref, needle, false)?
            {
                unlink_node(ctx.heap, list_ref, found_node)?;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(1))))
            } else {
                Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(0))))
            }
        }
        ("RemoveFirst", 0) => {
            if let Some(h) = head {
                unlink_node(ctx.heap, list_ref, h)?;
                Ok(CoreLibOutcome::Returned(None))
            } else {
                Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::InvalidOperationException,
                    "The LinkedList is empty.",
                ))
            }
        }
        ("RemoveLast", 0) => {
            if let Some(t) = tail {
                unlink_node(ctx.heap, list_ref, t)?;
                Ok(CoreLibOutcome::Returned(None))
            } else {
                Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::InvalidOperationException,
                    "The LinkedList is empty.",
                ))
            }
        }
        ("Find", 1) => {
            let needle = require_arg(args, 0)?.into_managed(elem_type)?;
            let found = find_linked_list_node(ctx.heap, ctx.types, list_ref, needle, false)?;
            Ok(CoreLibOutcome::Returned(Some(
                found.map_or(CoreValue::Null, CoreValue::ObjectRef),
            )))
        }
        ("FindLast", 1) => {
            let needle = require_arg(args, 0)?.into_managed(elem_type)?;
            let found = find_linked_list_node(ctx.heap, ctx.types, list_ref, needle, true)?;
            Ok(CoreLibOutcome::Returned(Some(
                found.map_or(CoreValue::Null, CoreValue::ObjectRef),
            )))
        }
        ("Contains", 1) => {
            let needle = require_arg(args, 0)?.into_managed(elem_type)?;
            let found =
                find_linked_list_node(ctx.heap, ctx.types, list_ref, needle, false)?.is_some();
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                found,
            )))))
        }
        ("Clear", 0) => {
            let mut cursor = head;
            while let Some(node_ref) = cursor {
                let next_cur = match ctx.heap.get_mut(node_ref)? {
                    HeapObject::LinkedListNode {
                        list, prev, next, ..
                    } => {
                        let n = *next;
                        *list = None;
                        *prev = None;
                        *next = None;
                        n
                    }
                    _ => None,
                };
                cursor = next_cur;
            }
            if let HeapObject::LinkedList {
                head: h,
                tail: t,
                count: c,
                ..
            } = ctx.heap.get_mut(list_ref)?
            {
                *h = None;
                *t = None;
                *c = 0;
            }
            Ok(CoreLibOutcome::Returned(None))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}
