//! `System.Collections.Generic.Dictionary<TKey, TValue>` GC-traced managed dictionary
//! intrinsics.

use forge_cts::default_value_for_element_type;
use forge_eh::BuiltInExceptionKind;
use forge_foundation::{ForgeError, Result};
use forge_gc::TypeId;
use forge_metadata::{ElementType, MethodSig};

use crate::string_comparer::managed_values_equal_with_comparer;
use crate::{CoreLibContext, CoreLibOutcome, CoreValue, collect_roots, require_arg};

pub(crate) fn dispatch_ctor(
    ctx: &mut CoreLibContext<'_>,
    dict_type_id: TypeId,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(None, args);
    match sig.params.as_slice() {
        [] => {
            ctx.maybe_gc(&roots)?;
            let dict_ref = ctx.heap.alloc_dictionary(dict_type_id, 0)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                dict_ref,
            ))))
        }
        [ElementType::I4] => {
            let cap = require_arg(args, 0)?.expect_i32("Dictionary<K, V>..ctor(int)")?;
            let Ok(cap_usize) = usize::try_from(cap) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            ctx.maybe_gc(&roots)?;
            let dict_ref = ctx.heap.alloc_dictionary(dict_type_id, cap_usize)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                dict_ref,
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
                            "Dictionary<K, V>..ctor(IEqualityComparer<K>) expected object ref or null, found {other}"
                        ),
                    ));
                }
            };
            ctx.maybe_gc(&roots)?;
            let dict_ref = ctx
                .heap
                .alloc_dictionary_with_comparer(dict_type_id, 0, comparer)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                dict_ref,
            ))))
        }
        [
            ElementType::I4,
            ElementType::GenericInst { .. } | ElementType::Class(_),
        ] => {
            let cap = require_arg(args, 0)?
                .expect_i32("Dictionary<K, V>..ctor(int, IEqualityComparer)")?;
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
                            "Dictionary<K, V>..ctor(int, IEqualityComparer<K>) expected object ref or null, found {other}"
                        ),
                    ));
                }
            };
            ctx.maybe_gc(&roots)?;
            let dict_ref =
                ctx.heap
                    .alloc_dictionary_with_comparer(dict_type_id, cap_usize, comparer)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                dict_ref,
            ))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

#[allow(clippy::too_many_lines)]
pub(crate) fn dispatch_instance(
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
            format!("Dictionary<K, V>::{method_name} requires object receiver, found {receiver}"),
        ));
    };

    match (method_name, sig.params.len()) {
        ("Add", 2) if sig.return_type == ElementType::Void => {
            let key = require_arg(args, 0)?.into_managed(key_type)?;
            if key.is_null() {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            }
            let val = require_arg(args, 1)?.into_managed(val_type)?;
            let existing = find_key_index(ctx, dict_ref, key)?;
            if existing.is_some() {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentException,
                    "An item with the same key has already been added.",
                ));
            }
            ctx.heap.dictionary_entries_mut(dict_ref)?.push((key, val));
            Ok(CoreLibOutcome::Returned(None))
        }
        ("get_Item", 1) => {
            let key = require_arg(args, 0)?.into_managed(key_type)?;
            if key.is_null() {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            }
            if let Some(idx) = find_key_index(ctx, dict_ref, key)? {
                let (_, val) = ctx.heap.dictionary_entries(dict_ref)?[idx];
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
            if let Some(idx) = find_key_index(ctx, dict_ref, key)? {
                ctx.heap.dictionary_entries_mut(dict_ref)?[idx].1 = val;
            } else {
                ctx.heap.dictionary_entries_mut(dict_ref)?.push((key, val));
            }
            Ok(CoreLibOutcome::Returned(None))
        }
        ("ContainsKey", 1) if sig.return_type == ElementType::Boolean => {
            let key = require_arg(args, 0)?.into_managed(key_type)?;
            if key.is_null() {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            }
            let found = find_key_index(ctx, dict_ref, key)?.is_some();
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
                .expect_byref("Dictionary<K, V>::TryGetValue(TKey, out TValue)")?;
            if let Some(idx) = find_key_index(ctx, dict_ref, key)? {
                let (_, val) = ctx.heap.dictionary_entries(dict_ref)?[idx];
                ctx.store_byref(out_target, CoreValue::from_managed(val))?;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(1))))
            } else {
                let default_val = default_value_for_element_type(val_type);
                ctx.store_byref(out_target, CoreValue::from_managed(default_val))?;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(0))))
            }
        }
        ("Remove", 1) if sig.return_type == ElementType::Boolean => {
            let key = require_arg(args, 0)?.into_managed(key_type)?;
            if key.is_null() {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            }
            if let Some(idx) = find_key_index(ctx, dict_ref, key)? {
                let _ = ctx.heap.dictionary_entries_mut(dict_ref)?.remove(idx);
                Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(1))))
            } else {
                Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(0))))
            }
        }
        ("get_Count", 0) if sig.return_type == ElementType::I4 => {
            let (_, count) = ctx.heap.dictionary_info(dict_ref)?;
            let count_i32 = i32::try_from(count)
                .map_err(|_| ForgeError::runtime(541, "Dictionary<K, V> count exceeds int32"))?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(count_i32))))
        }
        ("TryAdd", 2) if sig.return_type == ElementType::Boolean => {
            let key = require_arg(args, 0)?.into_managed(key_type)?;
            if key.is_null() {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            }
            let val = require_arg(args, 1)?.into_managed(val_type)?;
            if find_key_index(ctx, dict_ref, key)?.is_some() {
                return Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(0))));
            }
            ctx.heap.dictionary_entries_mut(dict_ref)?.push((key, val));
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(1))))
        }
        ("get_Comparer", 0) => {
            if let Some(cmp) = ctx.heap.dictionary_comparer(dict_ref)? {
                Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(cmp))))
            } else {
                ctx.maybe_gc(&[dict_ref])?;
                let cmp = ctx
                    .heap
                    .alloc_string_comparer(forge_gc::StringComparerKind::Default)?;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(cmp))))
            }
        }
        ("Clear", 0) if sig.return_type == ElementType::Void => {
            ctx.heap.dictionary_entries_mut(dict_ref)?.clear();
            Ok(CoreLibOutcome::Returned(None))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

fn find_key_index(
    ctx: &CoreLibContext<'_>,
    dict_ref: forge_gc::GcRef,
    needle: forge_gc::ManagedValue,
) -> Result<Option<usize>> {
    let comparer = ctx.heap.dictionary_comparer(dict_ref)?;
    let entries = ctx.heap.dictionary_entries(dict_ref)?;
    for (idx, &(k, _)) in entries.iter().enumerate() {
        if managed_values_equal_with_comparer(ctx.heap, ctx.types, comparer, k, needle) {
            return Ok(Some(idx));
        }
    }
    Ok(None)
}
