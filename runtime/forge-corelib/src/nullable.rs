//! `System.Nullable<T>`, `System.Nullable`, and `System.Collections.Generic.EqualityComparer<T>`
//! intrinsics for `ForgeCLR`.

use forge_eh::BuiltInExceptionKind;
use forge_foundation::{ForgeError, Result};
use forge_gc::{GcHeap, GcRef, HeapObject, ManagedValue, TypeId};
use forge_metadata::{ElementType, MethodSig};

use crate::object::{
    default_object_to_string, format_boxed_value, format_core_value_to_string,
    managed_value_hash_code, managed_values_equal_with_types,
};
use crate::{CoreLibContext, CoreLibOutcome, CoreValue, collect_roots, require_arg};

/// Computes the default zero/null [`ManagedValue`] for `elem_type`.
pub(crate) fn default_managed_for_type(elem_type: &ElementType) -> ManagedValue {
    match elem_type {
        ElementType::Boolean => ManagedValue::Bool(false),
        ElementType::Char
        | ElementType::I1
        | ElementType::U1
        | ElementType::I2
        | ElementType::U2
        | ElementType::I4
        | ElementType::U4 => ManagedValue::I32(0),
        ElementType::I8 | ElementType::U8 | ElementType::IntPtr | ElementType::UIntPtr => {
            ManagedValue::I64(0)
        }
        ElementType::R4 => ManagedValue::F32(0),
        ElementType::R8 => ManagedValue::F64(0),
        _ => ManagedValue::Null,
    }
}

/// Resolves a `Nullable<T>` receiver (which may be a `ByRef` to a local/arg/field/element
/// or a direct `ObjectRef`, or `Null` for an uninitialized slot) into `(has_value, value)`.
pub(crate) fn read_nullable_state(
    ctx: &CoreLibContext<'_>,
    receiver: CoreValue,
    elem_type: &ElementType,
) -> Result<(bool, ManagedValue)> {
    let raw = match receiver {
        CoreValue::ByRef(target) => ctx.load_byref(target)?,
        other => other,
    };
    match raw {
        CoreValue::Null => Ok((false, default_managed_for_type(elem_type))),
        CoreValue::ObjectRef(r) => {
            let (_, has_value, value) = ctx.heap.get_nullable(r)?;
            Ok((has_value, value))
        }
        other => Err(ForgeError::runtime(
            509,
            format!("expected System.Nullable<T> receiver, found {other}"),
        )),
    }
}

/// Dispatches `newobj System.Nullable<T>::.ctor(T)`.
///
/// # Errors
///
/// Returns a [`ForgeError`] if argument conversion or heap allocation fails.
pub fn dispatch_nullable_newobj(
    ctx: &mut CoreLibContext<'_>,
    nullable_type_id: TypeId,
    elem_type: &ElementType,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    if sig.params.len() != 1 {
        return Ok(CoreLibOutcome::NotHandled);
    }
    let val = require_arg(args, 0)?;
    let managed = val.into_managed(elem_type)?;
    let roots = collect_roots(None, args);
    ctx.maybe_gc(&roots)?;
    let gc_ref = ctx.heap.alloc_nullable(nullable_type_id, true, managed)?;
    Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(gc_ref))))
}

/// Dispatches instance methods and `.ctor` calls on closed `System.Nullable<T>`.
///
/// # Errors
///
/// Returns a [`ForgeError`] if argument types mismatch or heap/byref access fails.
#[allow(clippy::too_many_lines)]
pub fn dispatch_nullable_instance(
    ctx: &mut CoreLibContext<'_>,
    nullable_type_id: TypeId,
    elem_type: &ElementType,
    method_name: &str,
    sig: &MethodSig,
    receiver: CoreValue,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    match (method_name, sig.params.len()) {
        (".ctor", 1) => {
            let val = require_arg(args, 0)?;
            let managed = val.into_managed(elem_type)?;
            let roots = collect_roots(Some(receiver), args);
            ctx.maybe_gc(&roots)?;
            let gc_ref = ctx.heap.alloc_nullable(nullable_type_id, true, managed)?;
            match receiver {
                CoreValue::ByRef(target) => {
                    ctx.store_byref(target, CoreValue::ObjectRef(gc_ref))?;
                    Ok(CoreLibOutcome::Returned(None))
                }
                CoreValue::ObjectRef(r) => {
                    if let HeapObject::Nullable {
                        has_value, value, ..
                    } = ctx.heap.get_mut(r)?
                    {
                        *has_value = true;
                        *value = managed;
                    }
                    Ok(CoreLibOutcome::Returned(None))
                }
                other => Err(ForgeError::runtime(
                    509,
                    format!("Nullable<T>..ctor requires byref/object receiver, found {other}"),
                )),
            }
        }
        ("get_HasValue", 0) => {
            let (has_value, _) = read_nullable_state(ctx, receiver, elem_type)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                has_value,
            )))))
        }
        ("get_Value", 0) => {
            let (has_value, value) = read_nullable_state(ctx, receiver, elem_type)?;
            if !has_value {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::InvalidOperationException,
                    "Nullable object must have a value.",
                ));
            }
            Ok(CoreLibOutcome::Returned(Some(CoreValue::from_managed(
                value,
            ))))
        }
        ("GetValueOrDefault", 0) => {
            let (has_value, value) = read_nullable_state(ctx, receiver, elem_type)?;
            if has_value {
                Ok(CoreLibOutcome::Returned(Some(CoreValue::from_managed(
                    value,
                ))))
            } else {
                let def = default_managed_for_type(elem_type);
                Ok(CoreLibOutcome::Returned(Some(CoreValue::from_managed(def))))
            }
        }
        ("GetValueOrDefault", 1) => {
            let default_val = require_arg(args, 0)?;
            let (has_value, value) = read_nullable_state(ctx, receiver, elem_type)?;
            if has_value {
                Ok(CoreLibOutcome::Returned(Some(CoreValue::from_managed(
                    value,
                ))))
            } else {
                Ok(CoreLibOutcome::Returned(Some(default_val)))
            }
        }
        ("ToString", 0) => {
            let (has_value, value) = read_nullable_state(ctx, receiver, elem_type)?;
            let roots = collect_roots(Some(receiver), args);
            ctx.maybe_gc(&roots)?;
            if !has_value {
                let s = ctx.heap.alloc_string(String::new())?;
                return Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(s))));
            }
            let text = format_nullable_inner(ctx, elem_type, value)?;
            let s = ctx.heap.alloc_string(text)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(s))))
        }
        ("Equals", 1) => {
            let (has_value, value) = read_nullable_state(ctx, receiver, elem_type)?;
            let other = require_arg(args, 0)?;
            let eq = nullable_equals_object(ctx.heap, ctx.types, has_value, value, other);
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                eq,
            )))))
        }
        ("GetHashCode", 0) => {
            let (has_value, value) = read_nullable_state(ctx, receiver, elem_type)?;
            let hash = if has_value {
                managed_value_hash_code(ctx.heap, ctx.types, value)
            } else {
                0
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(hash))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

/// Dispatches static methods on `System.Nullable<T>` (`op_Implicit`, `op_Explicit`).
///
/// # Errors
///
/// Returns a [`ForgeError`] if argument conversion or heap allocation fails.
pub fn dispatch_nullable_static(
    ctx: &mut CoreLibContext<'_>,
    nullable_type_id: TypeId,
    elem_type: &ElementType,
    method_name: &str,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    match (method_name, sig.params.len()) {
        ("op_Implicit", 1) => {
            let val = require_arg(args, 0)?;
            let managed = val.into_managed(elem_type)?;
            let roots = collect_roots(None, args);
            ctx.maybe_gc(&roots)?;
            let gc_ref = ctx.heap.alloc_nullable(nullable_type_id, true, managed)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(gc_ref))))
        }
        ("op_Explicit", 1) => {
            let arg = require_arg(args, 0)?;
            let (has_value, value) = read_nullable_state(ctx, arg, elem_type)?;
            if !has_value {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::InvalidOperationException,
                    "Nullable object must have a value.",
                ));
            }
            Ok(CoreLibOutcome::Returned(Some(CoreValue::from_managed(
                value,
            ))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

/// Dispatches static generic methods on non-generic `System.Nullable` (`Equals<T>`, `Compare<T>`).
///
/// # Errors
///
/// Returns a [`ForgeError`] if argument extraction fails.
pub fn dispatch_nullable_helper_generic(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    elem_type: &ElementType,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    match method_name {
        "Equals" if args.len() == 2 => {
            let (h1, v1) = read_nullable_state(ctx, require_arg(args, 0)?, elem_type)?;
            let (h2, v2) = read_nullable_state(ctx, require_arg(args, 1)?, elem_type)?;
            let eq = match (h1, h2) {
                (false, false) => true,
                (true, true) => managed_values_equal_with_types(ctx.heap, ctx.types, v1, v2),
                _ => false,
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                eq,
            )))))
        }
        "Compare" if args.len() == 2 => {
            let (h1, v1) = read_nullable_state(ctx, require_arg(args, 0)?, elem_type)?;
            let (h2, v2) = read_nullable_state(ctx, require_arg(args, 1)?, elem_type)?;
            let ord = match (h1, h2) {
                (false, false) => 0,
                (false, true) => -1,
                (true, false) => 1,
                (true, true) => {
                    let c = crate::enumerable::compare_managed_values(ctx.heap, v1, v2)?;
                    match c {
                        core::cmp::Ordering::Less => -1,
                        core::cmp::Ordering::Equal => 0,
                        core::cmp::Ordering::Greater => 1,
                    }
                }
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(ord))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

/// Dispatches static and instance calls on `System.Collections.Generic.EqualityComparer<T>`
/// (used by C# `record struct` / `record class` compiler-synthesized `Equals`/`GetHashCode`).
///
/// # Errors
///
/// Returns a [`ForgeError`] if heap allocation or argument conversion fails.
pub fn dispatch_equality_comparer(
    ctx: &mut CoreLibContext<'_>,
    comparer_type_id: TypeId,
    elem_type: &ElementType,
    method_name: &str,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    if !sig.has_this && method_name == "get_Default" && sig.params.is_empty() {
        ctx.maybe_gc(&[])?;
        let obj = ctx.heap.alloc_instance(comparer_type_id, Vec::new())?;
        return Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(obj))));
    }
    if sig.has_this {
        match (method_name, sig.params.len()) {
            ("Equals", 2) => {
                let lhs = require_arg(args, 0)?.into_managed(elem_type)?;
                let rhs = require_arg(args, 1)?.into_managed(elem_type)?;
                let eq = managed_values_equal_with_types(ctx.heap, ctx.types, lhs, rhs);
                return Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                    eq,
                )))));
            }
            ("GetHashCode", 1) => {
                let val = require_arg(args, 0)?.into_managed(elem_type)?;
                let hash = managed_value_hash_code(ctx.heap, ctx.types, val);
                return Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(hash))));
            }
            _ => {}
        }
    }
    Ok(CoreLibOutcome::NotHandled)
}

pub(crate) fn format_nullable_inner(
    ctx: &mut CoreLibContext<'_>,
    elem_type: &ElementType,
    value: ManagedValue,
) -> Result<String> {
    match (elem_type, value) {
        (ElementType::Boolean, ManagedValue::Bool(b)) => {
            Ok(String::from(if b { "True" } else { "False" }))
        }
        (ElementType::Char, ManagedValue::I32(_)) => Ok(format_boxed_value(TypeId::CHAR, value)),
        (ElementType::U4, ManagedValue::I32(_)) => Ok(format_boxed_value(TypeId::UINT32, value)),
        (ElementType::U8 | ElementType::UIntPtr, ManagedValue::I64(_)) => {
            Ok(format_boxed_value(TypeId::UINT64, value))
        }
        (_, ManagedValue::Object(r)) => {
            let s = default_object_to_string(ctx, r)?;
            Ok(ctx.heap.get_string(s)?.to_owned())
        }
        _ => format_core_value_to_string(ctx, CoreValue::from_managed(value)),
    }
}

pub(crate) fn nullable_equals_object(
    heap: &GcHeap,
    types: &forge_cts::TypeTable,
    has_value: bool,
    value: ManagedValue,
    other: CoreValue,
) -> bool {
    if !has_value {
        return match other {
            CoreValue::Null => true,
            CoreValue::ObjectRef(r) => {
                matches!(
                    heap.get(r),
                    Ok(HeapObject::Nullable {
                        has_value: false,
                        ..
                    })
                )
            }
            _ => false,
        };
    }
    match other {
        CoreValue::Null => false,
        CoreValue::ObjectRef(other_ref) => {
            if let Ok((_, other_has, other_val)) = heap.get_nullable(other_ref) {
                return other_has && managed_values_equal_with_types(heap, types, value, other_val);
            }
            if let Ok((_, boxed_val)) = heap.get_boxed(other_ref) {
                return managed_values_equal_with_types(heap, types, value, boxed_val);
            }
            managed_values_equal_with_types(heap, types, value, ManagedValue::Object(other_ref))
        }
        other_core => {
            let other_mv = match other_core {
                CoreValue::I32(v) => match value {
                    ManagedValue::Bool(_) => ManagedValue::Bool(v != 0),
                    _ => ManagedValue::I32(v),
                },
                CoreValue::I64(v) => ManagedValue::I64(v),
                CoreValue::F32(b) => ManagedValue::F32(b),
                CoreValue::F64(b) => ManagedValue::F64(b),
                _ => return false,
            };
            managed_values_equal_with_types(heap, types, value, other_mv)
        }
    }
}

/// Checks if a [`GcRef`] is a `HeapObject::Nullable` with `has_value == false`.
pub fn is_null_nullable(heap: &GcHeap, r: GcRef) -> bool {
    matches!(
        heap.get(r),
        Ok(HeapObject::Nullable {
            has_value: false,
            ..
        })
    )
}
