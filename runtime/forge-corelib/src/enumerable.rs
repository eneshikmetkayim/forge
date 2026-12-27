//! Built-in collection enumerators, `KeyValuePair<TKey, TValue>`, `CharEnumerator`,
//! `Enumerable` generators (`Range`, `Repeat`, `Empty`), and `.NET 10` default comparison
//! helpers (`Comparer<T>.Default`).

use core::cmp::Ordering;

use forge_cts::default_value_for_element_type;
use forge_eh::BuiltInExceptionKind;
use forge_foundation::{ForgeError, Result};
use forge_gc::{
    ArrayElementKind, EnumeratorKind, GcHeap, HeapObject, LinqSequenceKind, ManagedValue, TypeId,
};
use forge_metadata::{ElementType, MethodSig};

use crate::object::format_core_value_to_string;
use crate::{ByRefTarget, CoreLibContext, CoreLibOutcome, CoreValue, collect_roots, require_arg};

/// Compares two [`ManagedValue`]s according to `.NET 10` `Comparer<T>.Default` ordering
/// (`null < non-null`, `NaN < non-NaN` for floating-point, ordinal UTF-16 for strings).
///
/// # Errors
///
/// Returns a [`ForgeError`] if the two values are of incomparable types.
pub fn compare_managed_values(
    heap: &GcHeap,
    lhs: ManagedValue,
    rhs: ManagedValue,
) -> Result<Ordering> {
    match (lhs, rhs) {
        (ManagedValue::Null, ManagedValue::Null) => Ok(Ordering::Equal),
        (ManagedValue::Null, _) => Ok(Ordering::Less),
        (_, ManagedValue::Null) => Ok(Ordering::Greater),
        (ManagedValue::I32(a), ManagedValue::I32(b)) => Ok(a.cmp(&b)),
        (ManagedValue::I64(a), ManagedValue::I64(b)) => Ok(a.cmp(&b)),
        (ManagedValue::Bool(a), ManagedValue::Bool(b)) => Ok(a.cmp(&b)),
        (ManagedValue::F32(a_bits), ManagedValue::F32(b_bits)) => {
            let (a, b) = (f32::from_bits(a_bits), f32::from_bits(b_bits));
            Ok(match (a.is_nan(), b.is_nan()) {
                (true, true) => Ordering::Equal,
                (true, false) => Ordering::Less,
                (false, true) => Ordering::Greater,
                (false, false) => a.partial_cmp(&b).unwrap_or(Ordering::Equal),
            })
        }
        (ManagedValue::F64(a_bits), ManagedValue::F64(b_bits)) => {
            let (a, b) = (f64::from_bits(a_bits), f64::from_bits(b_bits));
            Ok(match (a.is_nan(), b.is_nan()) {
                (true, true) => Ordering::Equal,
                (true, false) => Ordering::Less,
                (false, true) => Ordering::Greater,
                (false, false) => a.partial_cmp(&b).unwrap_or(Ordering::Equal),
            })
        }
        (ManagedValue::Object(a), ManagedValue::Object(b)) => {
            if a == b {
                return Ok(Ordering::Equal);
            }
            if let (Ok(s1), Ok(s2)) = (heap.get_string(a), heap.get_string(b)) {
                return Ok(s1.encode_utf16().cmp(s2.encode_utf16()));
            }
            if let (Ok((l1, m1, h1, f1)), Ok((l2, m2, h2, f2))) =
                (heap.get_decimal(a), heap.get_decimal(b))
            {
                return Ok(crate::decimal::ForgeDecimal::from_raw(l1, m1, h1, f1)
                    .cmp_exact(crate::decimal::ForgeDecimal::from_raw(l2, m2, h2, f2)));
            }
            if let (Ok((s1, l1)), Ok((s2, l2))) = (heap.get_bigint(a), heap.get_bigint(b)) {
                return Ok(crate::bigint::ForgeBigInt::from_parts(s1, l1.to_vec())
                    .cmp_exact(&crate::bigint::ForgeBigInt::from_parts(s2, l2.to_vec())));
            }
            if let (Ok((t1, _)), Ok((t2, _))) = (heap.get_datetime(a), heap.get_datetime(b)) {
                return Ok(t1.cmp(&t2));
            }
            if let (Ok(t1), Ok(t2)) = (heap.get_timespan(a), heap.get_timespan(b)) {
                return Ok(t1.cmp(&t2));
            }
            if let (Ok(d1), Ok(d2)) = (heap.get_dateonly(a), heap.get_dateonly(b)) {
                return Ok(d1.cmp(&d2));
            }
            if let (Ok(t1), Ok(t2)) = (heap.get_timeonly(a), heap.get_timeonly(b)) {
                return Ok(t1.cmp(&t2));
            }
            if let (Ok((u1, _)), Ok((u2, _))) =
                (heap.get_datetime_offset(a), heap.get_datetime_offset(b))
            {
                return Ok(u1.cmp(&u2));
            }
            if let (Ok(g1), Ok(g2)) = (heap.get_guid(a), heap.get_guid(b)) {
                return Ok(crate::guid::compare_guid(g1, g2));
            }
            if let (Ok((_, v1)), Ok((_, v2))) = (heap.get_boxed(a), heap.get_boxed(b)) {
                return compare_managed_values(heap, v1, v2);
            }
            Err(ForgeError::runtime(
                509,
                format!("cannot compare managed objects {a} and {b} with default comparer"),
            ))
        }
        (a, b) => Err(ForgeError::runtime(
            509,
            format!("cannot compare incompatible managed values {a} and {b}"),
        )),
    }
}

/// Dispatches `newobj` targeting a closed `System.Collections.Generic.KeyValuePair<TKey, TValue>`.
///
/// # Errors
///
/// Returns a [`ForgeError`] if arguments mismatch or heap allocation fails.
pub fn dispatch_kvp_newobj(
    ctx: &mut CoreLibContext<'_>,
    kvp_type_id: TypeId,
    key_type: &ElementType,
    val_type: &ElementType,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    if sig.params.len() != 2 {
        return Ok(CoreLibOutcome::NotHandled);
    }
    let key = require_arg(args, 0)?.into_managed(key_type)?;
    let val = require_arg(args, 1)?.into_managed(val_type)?;
    let roots = collect_roots(None, args);
    ctx.maybe_gc(&roots)?;
    let kvp_ref = ctx.heap.alloc_instance(kvp_type_id, vec![key, val])?;
    Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
        kvp_ref,
    ))))
}

/// Dispatches instance methods on `System.Collections.Generic.KeyValuePair<TKey, TValue>`
/// (`.ctor`, `get_Key`, `get_Value`, `Deconstruct`, `ToString`).
///
/// # Errors
///
/// Returns a [`ForgeError`] if arguments mismatch or heap access fails.
#[allow(clippy::too_many_arguments)]
pub fn dispatch_kvp_instance(
    ctx: &mut CoreLibContext<'_>,
    kvp_type_id: TypeId,
    key_type: &ElementType,
    val_type: &ElementType,
    method_name: &str,
    sig: &MethodSig,
    receiver: CoreValue,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    if method_name == ".ctor" && sig.params.len() == 2 {
        let target = receiver.expect_byref("KeyValuePair<K, V>..ctor")?;
        let outcome = dispatch_kvp_newobj(ctx, kvp_type_id, key_type, val_type, sig, args)?;
        return match outcome {
            CoreLibOutcome::Returned(Some(val)) => {
                ctx.store_byref(target, val)?;
                Ok(CoreLibOutcome::Returned(None))
            }
            other => Ok(other),
        };
    }

    let resolved = match receiver {
        CoreValue::ByRef(target) => ctx.load_byref(target)?,
        other => other,
    };
    let (key_mv, val_mv) = match resolved {
        CoreValue::Null => (
            default_value_for_element_type(key_type),
            default_value_for_element_type(val_type),
        ),
        CoreValue::ObjectRef(kvp_ref) => (
            ctx.heap.get_field(kvp_ref, 0)?,
            ctx.heap.get_field(kvp_ref, 1)?,
        ),
        other => {
            return Err(ForgeError::runtime(
                509,
                format!("KeyValuePair<K, V>::{method_name} expected instance, found {other}"),
            ));
        }
    };

    match (method_name, sig.params.len()) {
        ("get_Key", 0) => Ok(CoreLibOutcome::Returned(Some(CoreValue::from_managed(
            key_mv,
        )))),
        ("get_Value", 0) => Ok(CoreLibOutcome::Returned(Some(CoreValue::from_managed(
            val_mv,
        )))),
        ("Deconstruct", 2) => {
            let key_out = require_arg(args, 0)?
                .expect_byref("KeyValuePair<K, V>::Deconstruct(out K, out V)")?;
            let val_out = require_arg(args, 1)?
                .expect_byref("KeyValuePair<K, V>::Deconstruct(out K, out V)")?;
            ctx.store_byref(key_out, CoreValue::from_managed(key_mv))?;
            ctx.store_byref(val_out, CoreValue::from_managed(val_mv))?;
            Ok(CoreLibOutcome::Returned(None))
        }
        ("ToString", 0) => {
            let k_str = format_core_value_to_string(ctx, CoreValue::from_managed(key_mv))?;
            let v_str = format_core_value_to_string(ctx, CoreValue::from_managed(val_mv))?;
            let roots = collect_roots(Some(receiver), args);
            ctx.maybe_gc(&roots)?;
            let s_ref = ctx.heap.alloc_string(format!("[{k_str}, {v_str}]"))?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(s_ref))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

/// Allocates a built-in enumerator for a `List<T>` or 1D array (`Collection` enumerator).
///
/// # Errors
///
/// Returns a [`ForgeError`] if `source` is invalid or heap allocation fails.
pub fn dispatch_collection_get_enumerator(
    ctx: &mut CoreLibContext<'_>,
    enum_type_id: TypeId,
    elem_type: &ElementType,
    receiver: CoreValue,
) -> Result<CoreLibOutcome> {
    let CoreValue::ObjectRef(source_ref) = receiver else {
        if receiver == CoreValue::Null {
            return Ok(CoreLibOutcome::throw(
                BuiltInExceptionKind::NullReferenceException,
            ));
        }
        return Err(ForgeError::runtime(
            509,
            format!("GetEnumerator requires object receiver, found {receiver}"),
        ));
    };
    ctx.maybe_gc(&[source_ref])?;
    let default_val = default_value_for_element_type(elem_type);
    let enum_ref = ctx.heap.alloc_enumerator(
        enum_type_id,
        EnumeratorKind::Collection {
            source: source_ref,
            index: 0,
            current: default_val,
        },
    )?;
    Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
        enum_ref,
    ))))
}

/// Allocates a `Dictionary<K, V>.Enumerator` yielding closed `KeyValuePair<K, V>` structs.
///
/// # Errors
///
/// Returns a [`ForgeError`] if `receiver` is invalid or heap allocation fails.
pub fn dispatch_dictionary_get_enumerator(
    ctx: &mut CoreLibContext<'_>,
    enum_type_id: TypeId,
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
            format!("Dictionary.GetEnumerator requires object receiver, found {receiver}"),
        ));
    };
    ctx.maybe_gc(&[dict_ref])?;
    let enum_ref = ctx.heap.alloc_enumerator(
        enum_type_id,
        EnumeratorKind::Dictionary {
            dict: dict_ref,
            kvp_type_id,
            index: 0,
            current: ManagedValue::Null,
        },
    )?;
    Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
        enum_ref,
    ))))
}

/// Allocates a `Dictionary<K, V>.KeyCollection` or `ValueCollection` live view.
///
/// # Errors
///
/// Returns a [`ForgeError`] if `receiver` is invalid or heap allocation fails.
pub fn dispatch_dictionary_keys_or_values(
    ctx: &mut CoreLibContext<'_>,
    collection_type_id: TypeId,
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
            format!("Dictionary.Keys/Values requires object receiver, found {receiver}"),
        ));
    };
    ctx.maybe_gc(&[dict_ref])?;
    let kind = if is_values {
        LinqSequenceKind::DictionaryValues { dict: dict_ref }
    } else {
        LinqSequenceKind::DictionaryKeys { dict: dict_ref }
    };
    let coll_ref = ctx.heap.alloc_linq_sequence(collection_type_id, kind)?;
    Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
        coll_ref,
    ))))
}

/// Dispatches instance methods on `Dictionary<K, V>.KeyCollection` or `ValueCollection`
/// (`GetEnumerator`, `get_Count`).
///
/// # Errors
///
/// Returns a [`ForgeError`] if `receiver` is invalid or heap access fails.
pub fn dispatch_dictionary_projection_collection(
    ctx: &mut CoreLibContext<'_>,
    enum_type_id: TypeId,
    elem_type: &ElementType,
    method_name: &str,
    sig: &MethodSig,
    receiver: CoreValue,
) -> Result<CoreLibOutcome> {
    let CoreValue::ObjectRef(coll_ref) = receiver else {
        if receiver == CoreValue::Null {
            return Ok(CoreLibOutcome::throw(
                BuiltInExceptionKind::NullReferenceException,
            ));
        }
        return Err(ForgeError::runtime(
            509,
            format!(
                "KeyCollection/ValueCollection::{method_name} requires receiver, found {receiver}"
            ),
        ));
    };
    let (dict_ref, is_values) = match ctx.heap.linq_sequence(coll_ref)? {
        (_, LinqSequenceKind::DictionaryKeys { dict }) => (*dict, false),
        (_, LinqSequenceKind::DictionaryValues { dict }) => (*dict, true),
        _ => {
            return Err(ForgeError::runtime(
                506,
                "expected Dictionary KeyCollection or ValueCollection",
            ));
        }
    };
    match (method_name, sig.params.len()) {
        ("get_Count", 0) => {
            let count = match ctx.heap.get(dict_ref)? {
                HeapObject::Dictionary { entries, .. }
                | HeapObject::SortedDictionary { entries, .. }
                | HeapObject::OrderedDictionary { entries, .. }
                | HeapObject::FrozenDictionary { entries, .. }
                | HeapObject::ImmutableDictionary { entries, .. }
                | HeapObject::ImmutableDictionaryBuilder { entries, .. } => entries.len(),
                HeapObject::ConcurrentDictionary { entries, .. } => entries.len(),
                _ => ctx.heap.dictionary_info(dict_ref)?.1,
            };
            let count_i32 = i32::try_from(count)
                .map_err(|_| ForgeError::runtime(541, "Dictionary count exceeds int32"))?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(count_i32))))
        }
        ("GetEnumerator", 0) => {
            ctx.maybe_gc(&[coll_ref, dict_ref])?;
            let default_val = default_value_for_element_type(elem_type);
            let enum_ref = ctx.heap.alloc_enumerator(
                enum_type_id,
                EnumeratorKind::DictionaryProjection {
                    dict: dict_ref,
                    is_values,
                    index: 0,
                    current: default_val,
                },
            )?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                enum_ref,
            ))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

/// Dispatches synchronous `MoveNext()`, `get_Current()`, and `Dispose()` on built-in
/// non-LINQ enumerators (`Collection`, `Dictionary`, `DictionaryProjection`, `StringChars`,
/// `Range`, `Repeat`, `Empty`).
///
/// Returns `CoreLibOutcome::NotHandled` for `EnumeratorKind::LinqOperator`, which is driven
/// by the interpreter's deferred continuation engine.
///
/// # Errors
///
/// Returns a [`ForgeError`] if receiver or heap state is invalid.
#[allow(clippy::too_many_lines)]
pub fn dispatch_builtin_enumerator_instance(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    receiver: CoreValue,
) -> Result<CoreLibOutcome> {
    let resolved = match receiver {
        CoreValue::ByRef(target) => ctx.load_byref(target)?,
        other => other,
    };
    let CoreValue::ObjectRef(enum_ref) = resolved else {
        if resolved == CoreValue::Null {
            return match method_name {
                "Dispose" if sig.params.is_empty() => Ok(CoreLibOutcome::Returned(None)),
                "MoveNext" if sig.params.is_empty() => {
                    Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(0))))
                }
                _ => Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::NullReferenceException,
                )),
            };
        }
        return Err(ForgeError::runtime(
            509,
            format!("Enumerator::{method_name} expected enumerator object, found {resolved}"),
        ));
    };

    // Let the interpreter handle `LinqOperator` enumerators and non-builtin enumerators.
    let Ok((_, kind_ref)) = ctx.heap.enumerator(enum_ref) else {
        return Ok(CoreLibOutcome::NotHandled);
    };
    if matches!(kind_ref, EnumeratorKind::LinqOperator(_)) {
        return Ok(CoreLibOutcome::NotHandled);
    }
    if matches!(kind_ref, EnumeratorKind::BlockingCollectionConsuming { .. })
        && method_name == "MoveNext"
    {
        return Ok(CoreLibOutcome::NotHandled);
    }

    match (method_name, sig.params.len()) {
        ("Dispose", 0) => Ok(CoreLibOutcome::Returned(None)),
        ("MoveNext", 0) => {
            let snapshot = kind_ref.clone();
            match snapshot {
                EnumeratorKind::Collection { source, index, .. } => {
                    let next_item = match ctx.heap.get(source)? {
                        HeapObject::List { items, .. }
                        | HeapObject::HashSet { items, .. }
                        | HeapObject::SortedSet { items, .. }
                        | HeapObject::FrozenSet { items, .. }
                        | HeapObject::ImmutableArrayBuilder { items, .. }
                        | HeapObject::ImmutableList { items, .. }
                        | HeapObject::ImmutableListBuilder { items, .. } => {
                            items.get(index).copied()
                        }
                        HeapObject::ImmutableArray { backing, .. } => match *backing {
                            Some(arr_ref) => {
                                if let HeapObject::Array { elements, .. } = ctx.heap.get(arr_ref)? {
                                    elements.get(index)
                                } else {
                                    None
                                }
                            }
                            None => None,
                        },
                        HeapObject::ArraySegment {
                            array,
                            offset,
                            count,
                            ..
                        } => {
                            if index < *count
                                && let Some(arr_ref) = *array
                                && let HeapObject::Array { elements, .. } = ctx.heap.get(arr_ref)?
                            {
                                elements.get(*offset + index)
                            } else {
                                None
                            }
                        }
                        HeapObject::Array { elements, .. } => elements.get(index),
                        HeapObject::Queue { items, .. }
                        | HeapObject::ConcurrentQueue { items, .. }
                        | HeapObject::BlockingCollection { items, .. } => items.get(index).copied(),
                        HeapObject::ConcurrentBag { items, .. } => items.get(index).copied(),
                        HeapObject::Stack { items, .. } => {
                            if index < items.len() {
                                Some(items[items.len() - 1 - index])
                            } else {
                                None
                            }
                        }
                        HeapObject::RegexMatchCollection { matches } => {
                            matches.get(index).copied().map(ManagedValue::Object)
                        }
                        other => {
                            return Err(ForgeError::runtime(
                                506,
                                format!(
                                    "Collection enumerator backing is unsupported: {}",
                                    other.runtime_type_id()
                                ),
                            ));
                        }
                    };
                    let (_, kind_mut) = ctx.heap.enumerator_mut(enum_ref)?;
                    if let EnumeratorKind::Collection {
                        index: idx_mut,
                        current,
                        ..
                    } = kind_mut
                    {
                        if let Some(item) = next_item {
                            *idx_mut = index + 1;
                            *current = item;
                            return Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(1))));
                        }
                        return Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(0))));
                    }
                    Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(0))))
                }
                EnumeratorKind::Dictionary {
                    dict,
                    kvp_type_id,
                    index,
                    ..
                } => {
                    let entry = match ctx.heap.get(dict)? {
                        HeapObject::Dictionary { entries, .. }
                        | HeapObject::SortedDictionary { entries, .. }
                        | HeapObject::OrderedDictionary { entries, .. }
                        | HeapObject::FrozenDictionary { entries, .. }
                        | HeapObject::ImmutableDictionary { entries, .. }
                        | HeapObject::ImmutableDictionaryBuilder { entries, .. } => {
                            entries.get(index).copied()
                        }
                        _ => ctx.heap.dictionary_entries(dict)?.get(index).copied(),
                    };
                    if let Some((k, v)) = entry {
                        let mut roots = vec![enum_ref, dict];
                        if let ManagedValue::Object(r) = k {
                            roots.push(r);
                        }
                        if let ManagedValue::Object(r) = v {
                            roots.push(r);
                        }
                        ctx.maybe_gc(&roots)?;
                        let kvp_ref = ctx.heap.alloc_instance(kvp_type_id, vec![k, v])?;
                        let (_, kind_mut) = ctx.heap.enumerator_mut(enum_ref)?;
                        if let EnumeratorKind::Dictionary {
                            index: idx_mut,
                            current,
                            ..
                        } = kind_mut
                        {
                            *idx_mut = index + 1;
                            *current = ManagedValue::Object(kvp_ref);
                        }
                        Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(1))))
                    } else {
                        Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(0))))
                    }
                }
                EnumeratorKind::DictionaryProjection {
                    dict,
                    is_values,
                    index,
                    ..
                } => {
                    let entry = match ctx.heap.get(dict)? {
                        HeapObject::Dictionary { entries, .. }
                        | HeapObject::SortedDictionary { entries, .. }
                        | HeapObject::OrderedDictionary { entries, .. }
                        | HeapObject::FrozenDictionary { entries, .. }
                        | HeapObject::ImmutableDictionary { entries, .. }
                        | HeapObject::ImmutableDictionaryBuilder { entries, .. } => {
                            entries.get(index).copied()
                        }
                        _ => ctx.heap.dictionary_entries(dict)?.get(index).copied(),
                    };
                    let (_, kind_mut) = ctx.heap.enumerator_mut(enum_ref)?;
                    if let EnumeratorKind::DictionaryProjection {
                        index: idx_mut,
                        current,
                        ..
                    } = kind_mut
                    {
                        if let Some((k, v)) = entry {
                            *idx_mut = index + 1;
                            *current = if is_values { v } else { k };
                            return Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(1))));
                        }
                        return Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(0))));
                    }
                    Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(0))))
                }
                EnumeratorKind::StringChars {
                    string_ref, index, ..
                } => {
                    let ch_opt = ctx.heap.get_string(string_ref)?.encode_utf16().nth(index);
                    let (_, kind_mut) = ctx.heap.enumerator_mut(enum_ref)?;
                    if let EnumeratorKind::StringChars {
                        index: idx_mut,
                        current,
                        ..
                    } = kind_mut
                    {
                        if let Some(unit) = ch_opt {
                            *idx_mut = index + 1;
                            *current = ManagedValue::I32(i32::from(unit));
                            return Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(1))));
                        }
                        return Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(0))));
                    }
                    Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(0))))
                }
                EnumeratorKind::Range { .. } => {
                    let (_, kind_mut) = ctx.heap.enumerator_mut(enum_ref)?;
                    if let EnumeratorKind::Range {
                        next_val,
                        remaining,
                        current,
                    } = kind_mut
                    {
                        if *remaining > 0 {
                            *current = ManagedValue::I32(*next_val);
                            *next_val = next_val.wrapping_add(1);
                            *remaining -= 1;
                            return Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(1))));
                        }
                        return Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(0))));
                    }
                    Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(0))))
                }
                EnumeratorKind::Repeat { .. } => {
                    let (_, kind_mut) = ctx.heap.enumerator_mut(enum_ref)?;
                    if let EnumeratorKind::Repeat {
                        element,
                        remaining,
                        current,
                    } = kind_mut
                    {
                        if *remaining > 0 {
                            *current = *element;
                            *remaining -= 1;
                            return Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(1))));
                        }
                        return Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(0))));
                    }
                    Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(0))))
                }
                EnumeratorKind::Empty => Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(0)))),
                EnumeratorKind::Snapshot { .. } => {
                    let (_, kind_mut) = ctx.heap.enumerator_mut(enum_ref)?;
                    if let EnumeratorKind::Snapshot {
                        items,
                        index,
                        current,
                    } = kind_mut
                    {
                        if let Some(&item) = items.get(*index) {
                            *index += 1;
                            *current = item;
                            return Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(1))));
                        }
                        return Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(0))));
                    }
                    Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(0))))
                }
                EnumeratorKind::SnapshotKvp {
                    entries,
                    kvp_type_id,
                    index,
                    ..
                } => {
                    if let Some(&(k, v)) = entries.get(index) {
                        let mut roots = vec![enum_ref];
                        if let ManagedValue::Object(r) = k {
                            roots.push(r);
                        }
                        if let ManagedValue::Object(r) = v {
                            roots.push(r);
                        }
                        ctx.maybe_gc(&roots)?;
                        let kvp_ref = ctx.heap.alloc_instance(kvp_type_id, vec![k, v])?;
                        let (_, kind_mut) = ctx.heap.enumerator_mut(enum_ref)?;
                        if let EnumeratorKind::SnapshotKvp {
                            index: idx_mut,
                            current,
                            ..
                        } = kind_mut
                        {
                            *idx_mut = index + 1;
                            *current = ManagedValue::Object(kvp_ref);
                        }
                        Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(1))))
                    } else {
                        Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(0))))
                    }
                }
                EnumeratorKind::LinkedList { next_node, .. } => {
                    if let Some(node_ref) = next_node {
                        let (val, next_after) = match ctx.heap.get(node_ref)? {
                            HeapObject::LinkedListNode { value, next, .. } => (*value, *next),
                            other => {
                                return Err(ForgeError::runtime(
                                    506,
                                    format!(
                                        "LinkedList enumerator expected LinkedListNode, found {}",
                                        other.runtime_type_id()
                                    ),
                                ));
                            }
                        };
                        let (_, kind_mut) = ctx.heap.enumerator_mut(enum_ref)?;
                        if let EnumeratorKind::LinkedList {
                            next_node: cur_next,
                            current,
                        } = kind_mut
                        {
                            *cur_next = next_after;
                            *current = val;
                        }
                        Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(1))))
                    } else {
                        Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(0))))
                    }
                }
                EnumeratorKind::Span { .. }
                | EnumeratorKind::LinqOperator(_)
                | EnumeratorKind::BlockingCollectionConsuming { .. } => {
                    Ok(CoreLibOutcome::NotHandled)
                }
            }
        }
        ("get_Current", 0) => {
            let current_mv = match kind_ref {
                EnumeratorKind::Collection { current, .. }
                | EnumeratorKind::Dictionary { current, .. }
                | EnumeratorKind::DictionaryProjection { current, .. }
                | EnumeratorKind::StringChars { current, .. }
                | EnumeratorKind::Range { current, .. }
                | EnumeratorKind::Repeat { current, .. }
                | EnumeratorKind::Snapshot { current, .. }
                | EnumeratorKind::SnapshotKvp { current, .. }
                | EnumeratorKind::LinkedList { current, .. }
                | EnumeratorKind::BlockingCollectionConsuming { current, .. } => *current,
                EnumeratorKind::Empty => ManagedValue::Null,
                EnumeratorKind::Span { .. } | EnumeratorKind::LinqOperator(_) => {
                    return Ok(CoreLibOutcome::NotHandled);
                }
            };
            // If `IEnumerator.get_Current()` (non-generic returning `object`) is invoked on a
            // primitive value, box it cleanly!
            if sig.return_type == ElementType::Object {
                let boxed = box_managed_if_primitive(ctx, current_mv, &[enum_ref])?;
                return Ok(CoreLibOutcome::Returned(Some(boxed)));
            }
            if matches!(sig.return_type, ElementType::ByRef(_)) {
                let mut roots = vec![enum_ref];
                if let ManagedValue::Object(r) = current_mv {
                    roots.push(r);
                }
                ctx.maybe_gc(&roots)?;
                let kind = match current_mv {
                    ManagedValue::Bool(_) => ArrayElementKind::Bool,
                    ManagedValue::I32(_) => ArrayElementKind::I32,
                    ManagedValue::I64(_) => ArrayElementKind::I64,
                    ManagedValue::F32(_) => ArrayElementKind::F32,
                    ManagedValue::F64(_) => ArrayElementKind::F64,
                    ManagedValue::Null | ManagedValue::Object(_) => {
                        ArrayElementKind::Object(TypeId::OBJECT)
                    }
                };
                let cell = ctx.heap.alloc_array_with_elements(kind, vec![current_mv])?;
                return Ok(CoreLibOutcome::Returned(Some(CoreValue::ByRef(
                    ByRefTarget::ArrayElem(cell, 0),
                ))));
            }
            Ok(CoreLibOutcome::Returned(Some(CoreValue::from_managed(
                current_mv,
            ))))
        }
        ("Reset", 0) => Ok(CoreLibOutcome::throw(
            BuiltInExceptionKind::NotSupportedException,
        )),
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

fn box_managed_if_primitive(
    ctx: &mut CoreLibContext<'_>,
    mv: ManagedValue,
    roots: &[forge_gc::GcRef],
) -> Result<CoreValue> {
    match mv {
        ManagedValue::Null => Ok(CoreValue::Null),
        ManagedValue::Object(r) => Ok(CoreValue::ObjectRef(r)),
        ManagedValue::Bool(_) => {
            ctx.maybe_gc(roots)?;
            Ok(CoreValue::ObjectRef(
                ctx.heap.alloc_boxed(TypeId::BOOLEAN, mv)?,
            ))
        }
        ManagedValue::I32(_) => {
            ctx.maybe_gc(roots)?;
            Ok(CoreValue::ObjectRef(
                ctx.heap.alloc_boxed(TypeId::INT32, mv)?,
            ))
        }
        ManagedValue::I64(_) => {
            ctx.maybe_gc(roots)?;
            Ok(CoreValue::ObjectRef(
                ctx.heap.alloc_boxed(TypeId::INT64, mv)?,
            ))
        }
        ManagedValue::F32(_) => {
            ctx.maybe_gc(roots)?;
            Ok(CoreValue::ObjectRef(
                ctx.heap.alloc_boxed(TypeId::SINGLE, mv)?,
            ))
        }
        ManagedValue::F64(_) => {
            ctx.maybe_gc(roots)?;
            Ok(CoreValue::ObjectRef(
                ctx.heap.alloc_boxed(TypeId::DOUBLE, mv)?,
            ))
        }
    }
}

/// Dispatches `System.Linq.Enumerable::Range(int start, int count)`.
///
/// # Errors
///
/// Returns a [`ForgeError`] if arguments mismatch or heap allocation fails.
pub fn dispatch_enumerable_range(
    ctx: &mut CoreLibContext<'_>,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let start = require_arg(args, 0)?.expect_i32("Enumerable.Range(int, int)")?;
    let count = require_arg(args, 1)?.expect_i32("Enumerable.Range(int, int)")?;
    if count < 0 || (i64::from(start) + i64::from(count) - 1) > i64::from(i32::MAX) {
        return Ok(CoreLibOutcome::throw(
            BuiltInExceptionKind::ArgumentOutOfRangeException,
        ));
    }
    let count_usize = usize::try_from(count).unwrap_or(0);
    ctx.maybe_gc(&[])?;
    let seq_ref = ctx.heap.alloc_linq_sequence(
        TypeId::LINQ_SEQUENCE,
        LinqSequenceKind::Range {
            start,
            count: count_usize,
        },
    )?;
    Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
        seq_ref,
    ))))
}

/// Dispatches `System.Linq.Enumerable::Repeat<T>(T element, int count)`.
///
/// # Errors
///
/// Returns a [`ForgeError`] if arguments mismatch or heap allocation fails.
pub fn dispatch_enumerable_repeat(
    ctx: &mut CoreLibContext<'_>,
    elem_type: &ElementType,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let elem = require_arg(args, 0)?.into_managed(elem_type)?;
    let count = require_arg(args, 1)?.expect_i32("Enumerable.Repeat<T>(T, int)")?;
    if count < 0 {
        return Ok(CoreLibOutcome::throw(
            BuiltInExceptionKind::ArgumentOutOfRangeException,
        ));
    }
    let count_usize = usize::try_from(count).unwrap_or(0);
    let roots = collect_roots(None, args);
    ctx.maybe_gc(&roots)?;
    let seq_ref = ctx.heap.alloc_linq_sequence(
        TypeId::LINQ_SEQUENCE,
        LinqSequenceKind::Repeat {
            element: elem,
            count: count_usize,
        },
    )?;
    Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
        seq_ref,
    ))))
}

/// Dispatches `System.Linq.Enumerable::Empty<T>()`.
///
/// # Errors
///
/// Returns a [`ForgeError`] if heap allocation fails.
pub fn dispatch_enumerable_empty(ctx: &mut CoreLibContext<'_>) -> Result<CoreLibOutcome> {
    ctx.maybe_gc(&[])?;
    let seq_ref = ctx
        .heap
        .alloc_linq_sequence(TypeId::LINQ_SEQUENCE, LinqSequenceKind::Empty)?;
    Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
        seq_ref,
    ))))
}
