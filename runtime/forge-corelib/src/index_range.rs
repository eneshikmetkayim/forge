//! `System.Index`, `System.Range`, `System.ValueTuple<T1, T2>`, and
//! `System.Runtime.CompilerServices.RuntimeHelpers.GetSubArray<T>` intrinsics
//! (`#![forbid(unsafe_code)]`, `.NET 10` exact semantics).

use forge_eh::BuiltInExceptionKind;
use forge_foundation::{ForgeError, Result};
use forge_gc::{ArrayElementKind, HeapObject, ManagedValue, TypeId};
use forge_metadata::{ElementType, MethodSig};

use crate::object::{
    format_core_value_to_string, managed_value_hash_code, managed_values_equal_with_types,
};
use crate::{CoreLibContext, CoreLibOutcome, CoreValue, collect_roots, require_arg};

/// Reads `(value, from_end)` from a [`CoreValue`] representing `System.Index`
/// (dereferencing `ByRef` if passed by address, and treating `Null` as `default(Index)` = `0`).
///
/// # Errors
///
/// Returns a [`ForgeError`] if `val` is neither `Null` nor a [`HeapObject::Index`].
pub(crate) fn read_index_value(ctx: &CoreLibContext<'_>, val: CoreValue) -> Result<(i32, bool)> {
    let resolved = match val {
        CoreValue::ByRef(target) => ctx.load_byref(target)?,
        other => other,
    };
    match resolved {
        CoreValue::Null => Ok((0, false)),
        CoreValue::ObjectRef(r) => ctx.heap.get_index(r),
        other => Err(ForgeError::runtime(
            509,
            format!("expected System.Index, found {other}"),
        )),
    }
}

/// Reads `(start_value, start_from_end, end_value, end_from_end)` from a [`CoreValue`]
/// representing `System.Range` (dereferencing `ByRef` if passed by address, and treating
/// `Null` as `default(Range)` = `0..0`).
///
/// # Errors
///
/// Returns a [`ForgeError`] if `val` is neither `Null` nor a [`HeapObject::Range`].
pub(crate) fn read_range_value(
    ctx: &CoreLibContext<'_>,
    val: CoreValue,
) -> Result<(i32, bool, i32, bool)> {
    let resolved = match val {
        CoreValue::ByRef(target) => ctx.load_byref(target)?,
        other => other,
    };
    match resolved {
        CoreValue::Null => Ok((0, false, 0, false)),
        CoreValue::ObjectRef(r) => ctx.heap.get_range(r),
        other => Err(ForgeError::runtime(
            509,
            format!("expected System.Range, found {other}"),
        )),
    }
}

/// Computes `Index.GetOffset(int length)` matching `.NET 10` exact semantics (no bounds check).
pub(crate) const fn index_get_offset(value: i32, from_end: bool, length: i32) -> i32 {
    if from_end {
        length.wrapping_sub(value)
    } else {
        value
    }
}

/// Computes `Range.GetOffsetAndLength(int length)` matching `.NET 10` exact bounds checking:
/// returns `None` (caller throws `ArgumentOutOfRangeException`) if `length < 0`, `start < 0`,
/// `end < 0`, `start > end`, or `end > length`.
pub(crate) fn compute_range_offset_and_length(
    length: i32,
    start_value: i32,
    start_from_end: bool,
    end_value: i32,
    end_from_end: bool,
) -> Option<(i32, i32)> {
    if length < 0 {
        return None;
    }
    let start = index_get_offset(start_value, start_from_end, length);
    let end = index_get_offset(end_value, end_from_end, length);
    let len_u = length.cast_unsigned();
    let start_u = start.cast_unsigned();
    let end_u = end.cast_unsigned();
    if end_u > len_u || start_u > end_u {
        return None;
    }
    Some((start, end - start))
}

/// Formats a `System.Index` according to `.NET 10` `Index.ToString()` (`^n` or `n`).
pub(crate) fn format_index_to_string(value: i32, from_end: bool) -> String {
    if from_end {
        format!("^{value}")
    } else {
        value.to_string()
    }
}

/// Formats a `System.Range` according to `.NET 10` `Range.ToString()` (`start..end`).
pub(crate) fn format_range_to_string(
    start_value: i32,
    start_from_end: bool,
    end_value: i32,
    end_from_end: bool,
) -> String {
    format!(
        "{}..{}",
        format_index_to_string(start_value, start_from_end),
        format_index_to_string(end_value, end_from_end)
    )
}

/// Computes the `.NET` raw `_value` encoding for `Index` (`!value` when `from_end`, else `value`).
pub(crate) const fn index_raw_value(value: i32, from_end: bool) -> i32 {
    if from_end { !value } else { value }
}

/// Dispatches `newobj System.Index..ctor(...)`.
pub(crate) fn dispatch_index_newobj(
    ctx: &mut CoreLibContext<'_>,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(None, args);
    match sig.params.as_slice() {
        [ElementType::I4] => {
            let value = require_arg(args, 0)?.expect_i32("Index..ctor(int)")?;
            if value < 0 {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            }
            ctx.maybe_gc(&roots)?;
            let idx_ref = ctx.heap.alloc_index(value, false)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                idx_ref,
            ))))
        }
        [ElementType::I4, ElementType::Boolean] => {
            let value = require_arg(args, 0)?.expect_i32("Index..ctor(int, bool)")?;
            if value < 0 {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            }
            let from_end = require_arg(args, 1)?.expect_i32("Index..ctor(int, bool)")? != 0;
            ctx.maybe_gc(&roots)?;
            let idx_ref = ctx.heap.alloc_index(value, from_end)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                idx_ref,
            ))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

/// Dispatches static methods on `System.Index` (`get_Start`, `get_End`, `FromStart`, `FromEnd`, `op_Implicit`).
pub(crate) fn dispatch_index_static(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(None, args);
    match (method_name, sig.params.as_slice()) {
        ("get_Start", []) => {
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_index(0, false)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("get_End", []) => {
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_index(0, true)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("FromStart" | "op_Implicit", [ElementType::I4]) => {
            let value = require_arg(args, 0)?.expect_i32("Index.FromStart(int)")?;
            if value < 0 {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            }
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_index(value, false)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("FromEnd", [ElementType::I4]) => {
            let value = require_arg(args, 0)?.expect_i32("Index.FromEnd(int)")?;
            if value < 0 {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            }
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_index(value, true)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

/// Dispatches instance methods on `System.Index`.
pub(crate) fn dispatch_index_instance(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    receiver: CoreValue,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    if method_name == ".ctor" {
        let target = receiver.expect_byref("Index..ctor")?;
        let outcome = dispatch_index_newobj(ctx, sig, args)?;
        return match outcome {
            CoreLibOutcome::Returned(Some(val)) => {
                ctx.store_byref(target, val)?;
                Ok(CoreLibOutcome::Returned(None))
            }
            other => Ok(other),
        };
    }

    let roots = collect_roots(Some(receiver), args);
    let (value, from_end) = read_index_value(ctx, receiver)?;
    match (method_name, sig.params.len()) {
        ("get_Value", 0) => Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(value)))),
        ("get_IsFromEnd", 0) => Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
            from_end,
        ))))),
        ("GetOffset", 1) => {
            let length = require_arg(args, 0)?.expect_i32("Index::GetOffset(int)")?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(
                index_get_offset(value, from_end, length),
            ))))
        }
        ("Equals", 1) => {
            let other_arg = require_arg(args, 0)?;
            let eq = if let Some(ElementType::Object) = sig.params.first() {
                match other_arg {
                    CoreValue::ObjectRef(r) => match ctx.heap.get(r)? {
                        HeapObject::Index {
                            value: ov,
                            from_end: ofe,
                        } => value == *ov && from_end == *ofe,
                        _ => false,
                    },
                    _ => false,
                }
            } else {
                let (ov, ofe) = read_index_value(ctx, other_arg)?;
                value == ov && from_end == ofe
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                eq,
            )))))
        }
        ("GetHashCode", 0) => Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(
            index_raw_value(value, from_end),
        )))),
        ("ToString", 0) => {
            ctx.maybe_gc(&roots)?;
            let s = ctx
                .heap
                .alloc_string(format_index_to_string(value, from_end))?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(s))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

/// Dispatches `newobj System.Range..ctor(Index, Index)`.
pub(crate) fn dispatch_range_newobj(
    ctx: &mut CoreLibContext<'_>,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    if sig.params.len() != 2 {
        return Ok(CoreLibOutcome::NotHandled);
    }
    let roots = collect_roots(None, args);
    let (sv, sfe) = read_index_value(ctx, require_arg(args, 0)?)?;
    let (ev, efe) = read_index_value(ctx, require_arg(args, 1)?)?;
    ctx.maybe_gc(&roots)?;
    let r = ctx.heap.alloc_range(sv, sfe, ev, efe)?;
    Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
}

/// Dispatches static methods on `System.Range` (`get_All`, `StartAt`, `EndAt`).
pub(crate) fn dispatch_range_static(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(None, args);
    match (method_name, sig.params.len()) {
        ("get_All", 0) => {
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_range(0, false, 0, true)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("StartAt", 1) => {
            let (sv, sfe) = read_index_value(ctx, require_arg(args, 0)?)?;
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_range(sv, sfe, 0, true)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("EndAt", 1) => {
            let (ev, efe) = read_index_value(ctx, require_arg(args, 0)?)?;
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_range(0, false, ev, efe)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

/// Dispatches instance methods on `System.Range` (`.ctor`, `get_Start`, `get_End`,
/// `GetOffsetAndLength`, `Equals`, `GetHashCode`, `ToString`).
///
/// # Errors
///
/// Returns a [`ForgeError`] if arguments mismatch or heap operations fail.
pub fn dispatch_range_instance(
    ctx: &mut CoreLibContext<'_>,
    vt_int_int_type_id: TypeId,
    method_name: &str,
    sig: &MethodSig,
    receiver: CoreValue,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    if method_name == ".ctor" {
        let target = receiver.expect_byref("Range..ctor")?;
        let outcome = dispatch_range_newobj(ctx, sig, args)?;
        return match outcome {
            CoreLibOutcome::Returned(Some(val)) => {
                ctx.store_byref(target, val)?;
                Ok(CoreLibOutcome::Returned(None))
            }
            other => Ok(other),
        };
    }

    let roots = collect_roots(Some(receiver), args);
    let (sv, sfe, ev, efe) = read_range_value(ctx, receiver)?;
    match (method_name, sig.params.len()) {
        ("get_Start", 0) => {
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_index(sv, sfe)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("get_End", 0) => {
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_index(ev, efe)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("GetOffsetAndLength", 1) => {
            let length = require_arg(args, 0)?.expect_i32("Range::GetOffsetAndLength(int)")?;
            let Some((offset, slice_len)) =
                compute_range_offset_and_length(length, sv, sfe, ev, efe)
            else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            ctx.maybe_gc(&roots)?;
            let tuple_ref = ctx.heap.alloc_instance(
                vt_int_int_type_id,
                vec![ManagedValue::I32(offset), ManagedValue::I32(slice_len)],
            )?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                tuple_ref,
            ))))
        }
        ("Equals", 1) => {
            let other_arg = require_arg(args, 0)?;
            let eq = if let Some(ElementType::Object) = sig.params.first() {
                match other_arg {
                    CoreValue::ObjectRef(r) => match ctx.heap.get(r)? {
                        HeapObject::Range {
                            start_value,
                            start_from_end,
                            end_value,
                            end_from_end,
                        } => {
                            sv == *start_value
                                && sfe == *start_from_end
                                && ev == *end_value
                                && efe == *end_from_end
                        }
                        _ => false,
                    },
                    _ => false,
                }
            } else {
                let rhs = read_range_value(ctx, other_arg)?;
                (sv, sfe, ev, efe) == rhs
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                eq,
            )))))
        }
        ("GetHashCode", 0) => {
            let h1 = index_raw_value(sv, sfe);
            let h2 = index_raw_value(ev, efe);
            let hash = h1.wrapping_mul(31).wrapping_add(h2);
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(hash))))
        }
        ("ToString", 0) => {
            ctx.maybe_gc(&roots)?;
            let s = ctx
                .heap
                .alloc_string(format_range_to_string(sv, sfe, ev, efe))?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(s))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

/// Dispatches `newobj System.ValueTuple<T1, T2>..ctor(T1, T2)`.
///
/// # Errors
///
/// Returns a [`ForgeError`] if arguments mismatch or heap allocation fails.
pub fn dispatch_value_tuple2_newobj(
    ctx: &mut CoreLibContext<'_>,
    tuple_type_id: TypeId,
    t1: &ElementType,
    t2: &ElementType,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    if sig.params.len() != 2 {
        return Ok(CoreLibOutcome::NotHandled);
    }
    let v1 = require_arg(args, 0)?.into_managed(t1)?;
    let v2 = require_arg(args, 1)?.into_managed(t2)?;
    let roots = collect_roots(None, args);
    ctx.maybe_gc(&roots)?;
    let tuple_ref = ctx.heap.alloc_instance(tuple_type_id, vec![v1, v2])?;
    Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
        tuple_ref,
    ))))
}

/// Dispatches instance methods on `System.ValueTuple<T1, T2>` (`.ctor`, `Equals`,
/// `GetHashCode`, `ToString`).
///
/// # Errors
///
/// Returns a [`ForgeError`] if arguments mismatch or heap access fails.
#[allow(clippy::too_many_arguments)]
pub fn dispatch_value_tuple2_instance(
    ctx: &mut CoreLibContext<'_>,
    tuple_type_id: TypeId,
    t1: &ElementType,
    t2: &ElementType,
    method_name: &str,
    sig: &MethodSig,
    receiver: CoreValue,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    if method_name == ".ctor" && sig.params.len() == 2 {
        let target = receiver.expect_byref("ValueTuple<T1, T2>..ctor")?;
        let outcome = dispatch_value_tuple2_newobj(ctx, tuple_type_id, t1, t2, sig, args)?;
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
    let (v1, v2) = match resolved {
        CoreValue::Null => (
            forge_cts::default_value_for_element_type(t1),
            forge_cts::default_value_for_element_type(t2),
        ),
        CoreValue::ObjectRef(r) => (ctx.heap.get_field(r, 0)?, ctx.heap.get_field(r, 1)?),
        other => {
            return Err(ForgeError::runtime(
                509,
                format!("ValueTuple<T1, T2>::{method_name} expected instance, found {other}"),
            ));
        }
    };

    match (method_name, sig.params.len()) {
        ("Equals", 1) => {
            let other = match require_arg(args, 0)? {
                CoreValue::ByRef(t) => ctx.load_byref(t)?,
                o => o,
            };
            let eq = match other {
                CoreValue::ObjectRef(or) => match ctx.heap.get(or)? {
                    HeapObject::Instance { type_id, fields }
                        if *type_id == tuple_type_id && fields.len() == 2 =>
                    {
                        managed_values_equal_with_types(ctx.heap, ctx.types, v1, fields[0])
                            && managed_values_equal_with_types(ctx.heap, ctx.types, v2, fields[1])
                    }
                    _ => false,
                },
                _ => false,
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                eq,
            )))))
        }
        ("GetHashCode", 0) => {
            let h1 = managed_value_hash_code(ctx.heap, ctx.types, v1);
            let h2 = managed_value_hash_code(ctx.heap, ctx.types, v2);
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(
                h1.wrapping_mul(31).wrapping_add(h2),
            ))))
        }
        ("ToString", 0) => {
            let s1 = format_core_value_to_string(ctx, CoreValue::from_managed(v1))?;
            let s2 = format_core_value_to_string(ctx, CoreValue::from_managed(v2))?;
            let roots = collect_roots(Some(receiver), args);
            ctx.maybe_gc(&roots)?;
            let s_ref = ctx.heap.alloc_string(format!("({s1}, {s2})"))?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(s_ref))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

/// Dispatches `System.Runtime.CompilerServices.RuntimeHelpers.GetSubArray<T>(T[] array, Range range)`.
///
/// # Errors
///
/// Returns a [`ForgeError`] if arguments mismatch or heap operations fail.
pub fn dispatch_runtime_helpers_get_sub_array(
    ctx: &mut CoreLibContext<'_>,
    elem_kind: ArrayElementKind,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(None, args);
    let arr_val = require_arg(args, 0)?;
    let range_val = require_arg(args, 1)?;
    let CoreValue::ObjectRef(arr_ref) = arr_val else {
        if arr_val == CoreValue::Null {
            return Ok(CoreLibOutcome::throw(
                BuiltInExceptionKind::ArgumentNullException,
            ));
        }
        return Err(ForgeError::runtime(
            509,
            format!("RuntimeHelpers.GetSubArray<T> expected T[], found {arr_val}"),
        ));
    };
    let (actual_kind, arr_len) = ctx.heap.array_info(arr_ref)?;
    let arr_len_i32 = i32::try_from(arr_len).map_err(|_| {
        ForgeError::runtime(541, "RuntimeHelpers.GetSubArray array length exceeds int32")
    })?;
    let (sv, sfe, ev, efe) = read_range_value(ctx, range_val)?;
    let Some((offset_i32, slice_len_i32)) =
        compute_range_offset_and_length(arr_len_i32, sv, sfe, ev, efe)
    else {
        return Ok(CoreLibOutcome::throw(
            BuiltInExceptionKind::ArgumentOutOfRangeException,
        ));
    };
    let offset = usize::try_from(offset_i32).unwrap_or(0);
    let slice_len = usize::try_from(slice_len_i32).unwrap_or(0);
    let mut elements = Vec::with_capacity(slice_len);
    for i in 0..slice_len {
        let (_, mv) = ctx.heap.get_array_element(arr_ref, offset + i)?;
        elements.push(mv);
    }
    let _ = elem_kind;
    ctx.maybe_gc(&roots)?;
    let sub_arr = ctx.heap.alloc_array_with_elements(actual_kind, elements)?;
    Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
        sub_arr,
    ))))
}
