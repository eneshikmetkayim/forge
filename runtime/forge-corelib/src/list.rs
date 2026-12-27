//! `System.Collections.Generic.List<T>` GC-traced managed list intrinsics.

use forge_eh::BuiltInExceptionKind;
use forge_foundation::{ForgeError, Result};
use forge_gc::{ArrayElementKind, TypeId};
use forge_metadata::{ElementType, MethodSig};

use crate::object::managed_values_equal_with_types;
use crate::{CoreLibContext, CoreLibOutcome, CoreValue, collect_roots, require_arg};

pub(crate) fn dispatch_ctor(
    ctx: &mut CoreLibContext<'_>,
    list_type_id: TypeId,
    elem_kind: ArrayElementKind,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(None, args);
    match sig.params.as_slice() {
        [] => {
            ctx.maybe_gc(&roots)?;
            let list_ref = ctx.heap.alloc_list(list_type_id, elem_kind, 0)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                list_ref,
            ))))
        }
        [ElementType::I4] => {
            let cap = require_arg(args, 0)?.expect_i32("List<T>..ctor(int)")?;
            let Ok(cap_usize) = usize::try_from(cap) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            ctx.maybe_gc(&roots)?;
            let list_ref = ctx.heap.alloc_list(list_type_id, elem_kind, cap_usize)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                list_ref,
            ))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

#[allow(clippy::too_many_lines)]
pub(crate) fn dispatch_instance(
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
            format!("List<T>::{method_name} requires object receiver, found {receiver}"),
        ));
    };

    match (method_name, sig.params.len()) {
        ("Add", 1) if sig.return_type == ElementType::Void => {
            let mv = require_arg(args, 0)?.into_managed(elem_type)?;
            let (_, items) = ctx.heap.list_items_mut(list_ref)?;
            items.push(mv);
            Ok(CoreLibOutcome::Returned(None))
        }
        ("get_Count", 0) if sig.return_type == ElementType::I4 => {
            let (_, _, count) = ctx.heap.list_info(list_ref)?;
            let count_i32 = i32::try_from(count)
                .map_err(|_| ForgeError::runtime(541, "List<T> count exceeds int32"))?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(count_i32))))
        }
        ("get_Item", 1) => {
            let index = require_arg(args, 0)?.expect_i32("List<T>::get_Item(int)")?;
            let (_, items) = ctx.heap.list_items(list_ref)?;
            let Ok(idx) = usize::try_from(index) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            let Some(&mv) = items.get(idx) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::from_managed(mv))))
        }
        ("set_Item", 2) if sig.return_type == ElementType::Void => {
            let index = require_arg(args, 0)?.expect_i32("List<T>::set_Item(int, T)")?;
            let mv = require_arg(args, 1)?.into_managed(elem_type)?;
            let (_, items) = ctx.heap.list_items_mut(list_ref)?;
            let Ok(idx) = usize::try_from(index) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            let Some(slot) = items.get_mut(idx) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            *slot = mv;
            Ok(CoreLibOutcome::Returned(None))
        }
        ("Contains", 1) if sig.return_type == ElementType::Boolean => {
            let needle = require_arg(args, 0)?.into_managed(elem_type)?;
            let snapshot: Vec<_> = {
                let (_, items) = ctx.heap.list_items(list_ref)?;
                items.to_vec()
            };
            let mut found = false;
            for item in snapshot {
                if managed_values_equal_with_types(ctx.heap, ctx.types, item, needle) {
                    found = true;
                    break;
                }
            }
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                found,
            )))))
        }
        ("RemoveAt", 1) if sig.return_type == ElementType::Void => {
            let index = require_arg(args, 0)?.expect_i32("List<T>::RemoveAt(int)")?;
            let (_, items) = ctx.heap.list_items_mut(list_ref)?;
            let Ok(idx) = usize::try_from(index) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            if idx >= items.len() {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            }
            let _ = items.remove(idx);
            Ok(CoreLibOutcome::Returned(None))
        }
        ("Clear", 0) if sig.return_type == ElementType::Void => {
            let (_, items) = ctx.heap.list_items_mut(list_ref)?;
            items.clear();
            Ok(CoreLibOutcome::Returned(None))
        }
        ("ToArray", 0) => {
            let (elem_kind, snapshot) = {
                let (k, items) = ctx.heap.list_items(list_ref)?;
                (k, items.to_vec())
            };
            let roots = collect_roots(Some(receiver), args);
            ctx.maybe_gc(&roots)?;
            let arr_ref = ctx.heap.alloc_array_with_elements(elem_kind, snapshot)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                arr_ref,
            ))))
        }
        ("Sort", 0) if sig.return_type == ElementType::Void => {
            let mut snapshot = ctx.heap.list_items(list_ref)?.1.to_vec();
            snapshot.sort_by(|&a, &b| {
                crate::enumerable::compare_managed_values(ctx.heap, a, b)
                    .unwrap_or(core::cmp::Ordering::Equal)
            });
            *ctx.heap.list_items_mut(list_ref)?.1 = snapshot;
            Ok(CoreLibOutcome::Returned(None))
        }
        ("Sort", 1) if sig.return_type == ElementType::Void => {
            let comparer = match require_arg(args, 0)? {
                CoreValue::ObjectRef(r) => Some(r),
                _ => None,
            };
            let mut snapshot = ctx.heap.list_items(list_ref)?.1.to_vec();
            snapshot.sort_by(|&a, &b| {
                crate::sorted_collections::compare_managed_values_with_comparer(
                    ctx.heap, comparer, a, b,
                )
                .unwrap_or(core::cmp::Ordering::Equal)
            });
            *ctx.heap.list_items_mut(list_ref)?.1 = snapshot;
            Ok(CoreLibOutcome::Returned(None))
        }
        ("Reverse", 0) if sig.return_type == ElementType::Void => {
            ctx.heap.list_items_mut(list_ref)?.1.reverse();
            Ok(CoreLibOutcome::Returned(None))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}
