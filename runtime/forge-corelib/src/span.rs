//! Safe, bounds-checked, GC-rooted `System.Span<T>`, `System.ReadOnlySpan<T>`, and
//! `System.MemoryExtensions` intrinsics (`#![forbid(unsafe_code)]`).

use forge_eh::BuiltInExceptionKind;
use forge_foundation::{ForgeError, Result};
use forge_gc::{
    ArrayElementKind, EnumeratorKind, GcHeap, GcRef, ManagedValue, SpanBacking, TypeId,
};
use forge_metadata::{ElementType, MethodSig};

use crate::index_range::{
    compute_range_offset_and_length, index_get_offset, read_index_value, read_range_value,
};
use crate::memory::{
    construct_memory_from_array, construct_memory_from_array_segment,
    construct_readonly_char_memory_from_string,
};
use crate::object::managed_values_equal;
use crate::{ByRefTarget, CoreLibContext, CoreLibOutcome, CoreValue, collect_roots, require_arg};

/// Extracts `(is_readonly, element_kind, backing, offset, length)` from a `CoreValue`
/// representing a `Span<T>` or `ReadOnlySpan<T>` (resolving `ByRef` if passed by address,
/// and treating `Null` as an empty default span).
fn read_span_value(
    ctx: &CoreLibContext<'_>,
    val: CoreValue,
    default_readonly: bool,
    default_elem_kind: ArrayElementKind,
) -> Result<(bool, ArrayElementKind, SpanBacking, usize, usize)> {
    let resolved = match val {
        CoreValue::ByRef(target) => ctx.load_byref(target)?,
        other => other,
    };
    match resolved {
        CoreValue::Null => Ok((
            default_readonly,
            default_elem_kind,
            SpanBacking::Empty,
            0,
            0,
        )),
        CoreValue::ObjectRef(span_ref) => {
            let (_, is_ro, kind, backing, offset, length) = ctx.heap.span_info(span_ref)?;
            Ok((is_ro, kind, backing, offset, length))
        }
        other => Err(ForgeError::runtime(
            509,
            format!("expected Span<T> or ReadOnlySpan<T>, found {other}"),
        )),
    }
}

/// Reads all elements of a span into a `Vec<ManagedValue>` (handling empty, array, and
/// UTF-16 string backings uniformly).
pub(crate) fn snapshot_span_elements(
    heap: &GcHeap,
    backing: SpanBacking,
    offset: usize,
    length: usize,
) -> Result<Vec<ManagedValue>> {
    if length == 0 {
        return Ok(Vec::new());
    }
    match backing {
        SpanBacking::Empty => Ok(Vec::new()),
        SpanBacking::Array(arr_ref) => {
            let mut out = Vec::with_capacity(length);
            for i in 0..length {
                let (_, mv) = heap.get_array_element(arr_ref, offset + i)?;
                out.push(mv);
            }
            Ok(out)
        }
        SpanBacking::String(str_ref) => {
            let units: Vec<u16> = heap.get_string(str_ref)?.encode_utf16().collect();
            let end = offset.checked_add(length).ok_or_else(|| {
                ForgeError::runtime(541, "ReadOnlySpan<char> slice range overflow")
            })?;
            let slice = units.get(offset..end).ok_or_else(|| {
                ForgeError::runtime(542, "ReadOnlySpan<char> slice exceeds backing string")
            })?;
            Ok(slice
                .iter()
                .map(|&u| ManagedValue::I32(i32::from(u)))
                .collect())
        }
    }
}

pub(crate) fn validate_slice_range(
    total_len: usize,
    start: i32,
    length: Option<i32>,
) -> Option<(usize, usize)> {
    let start_u = usize::try_from(start).ok()?;
    if start_u > total_len {
        return None;
    }
    match length {
        None => Some((start_u, total_len - start_u)),
        Some(len) => {
            let len_u = usize::try_from(len).ok()?;
            let end = start_u.checked_add(len_u)?;
            if end > total_len {
                None
            } else {
                Some((start_u, len_u))
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn construct_span_from_array(
    ctx: &mut CoreLibContext<'_>,
    span_type_id: TypeId,
    is_readonly: bool,
    elem_kind: ArrayElementKind,
    arr_val: CoreValue,
    start_opt: Option<i32>,
    length_opt: Option<i32>,
    roots: &[GcRef],
) -> Result<CoreLibOutcome> {
    match arr_val {
        CoreValue::Null => {
            if let Some(s) = start_opt
                && s != 0
            {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            }
            if let Some(l) = length_opt
                && l != 0
            {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            }
            ctx.maybe_gc(roots)?;
            let span_ref = ctx.heap.alloc_span(
                span_type_id,
                is_readonly,
                elem_kind,
                SpanBacking::Empty,
                0,
                0,
            )?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                span_ref,
            ))))
        }
        CoreValue::ObjectRef(arr_ref) => {
            let (actual_kind, arr_len) = ctx.heap.array_info(arr_ref)?;
            let (offset, len) = match (start_opt, length_opt) {
                (None, None) => (0, arr_len),
                (Some(s), l_opt) => {
                    let Some(range) = validate_slice_range(arr_len, s, l_opt) else {
                        return Ok(CoreLibOutcome::throw(
                            BuiltInExceptionKind::ArgumentOutOfRangeException,
                        ));
                    };
                    range
                }
                (None, Some(_)) => {
                    return Ok(CoreLibOutcome::throw(
                        BuiltInExceptionKind::ArgumentOutOfRangeException,
                    ));
                }
            };
            ctx.maybe_gc(roots)?;
            let span_ref = ctx.heap.alloc_span(
                span_type_id,
                is_readonly,
                actual_kind,
                SpanBacking::Array(arr_ref),
                offset,
                len,
            )?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                span_ref,
            ))))
        }
        other => Err(ForgeError::runtime(
            509,
            format!("Span<T> constructor expected T[] or null, found {other}"),
        )),
    }
}

/// Dispatches `newobj` targeting a closed `System.Span<T>` or `System.ReadOnlySpan<T>`.
///
/// # Errors
///
/// Returns a [`ForgeError`] if arguments mismatch or heap allocation fails.
pub fn dispatch_span_newobj(
    ctx: &mut CoreLibContext<'_>,
    span_type_id: TypeId,
    is_readonly: bool,
    elem_kind: ArrayElementKind,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(None, args);
    match sig.params.len() {
        1 => {
            let arr_val = require_arg(args, 0)?;
            construct_span_from_array(
                ctx,
                span_type_id,
                is_readonly,
                elem_kind,
                arr_val,
                None,
                None,
                &roots,
            )
        }
        3 => {
            let arr_val = require_arg(args, 0)?;
            let start = require_arg(args, 1)?.expect_i32("Span<T>..ctor(T[], int, int)")?;
            let length = require_arg(args, 2)?.expect_i32("Span<T>..ctor(T[], int, int)")?;
            construct_span_from_array(
                ctx,
                span_type_id,
                is_readonly,
                elem_kind,
                arr_val,
                Some(start),
                Some(length),
                &roots,
            )
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

/// Dispatches static methods on closed `System.Span<T>` / `System.ReadOnlySpan<T>`
/// (`get_Empty`, `op_Implicit`, `op_Equality`, `op_Inequality`).
///
/// # Errors
///
/// Returns a [`ForgeError`] if arguments mismatch or heap allocation fails.
#[allow(clippy::too_many_arguments)]
pub fn dispatch_span_static(
    ctx: &mut CoreLibContext<'_>,
    owner_type_id: TypeId,
    is_readonly: bool,
    ro_span_type_id: TypeId,
    elem_kind: ArrayElementKind,
    method_name: &str,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(None, args);
    match (method_name, sig.params.len()) {
        ("get_Empty", 0) => {
            ctx.maybe_gc(&roots)?;
            let span_ref = ctx.heap.alloc_span(
                owner_type_id,
                is_readonly,
                elem_kind,
                SpanBacking::Empty,
                0,
                0,
            )?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                span_ref,
            ))))
        }
        ("op_Implicit", 1) => {
            let arg = require_arg(args, 0)?;
            // `Span<T> -> ReadOnlySpan<T>` (declared on `Span<T>`!)
            if !is_readonly && matches!(sig.params.first(), Some(ElementType::GenericInst { .. })) {
                let (_, actual_kind, backing, offset, length) =
                    read_span_value(ctx, arg, false, elem_kind)?;
                ctx.maybe_gc(&roots)?;
                let ro_ref = ctx.heap.alloc_span(
                    ro_span_type_id,
                    true,
                    actual_kind,
                    backing,
                    offset,
                    length,
                )?;
                return Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(ro_ref))));
            }
            // `string -> ReadOnlySpan<char>` (when emitted via `ReadOnlySpan<char>.op_Implicit`)
            if is_readonly && matches!(sig.params.first(), Some(ElementType::String)) {
                return construct_readonly_char_span_from_string(
                    ctx,
                    owner_type_id,
                    arg,
                    None,
                    None,
                    &roots,
                );
            }
            // `T[] -> Span<T>` or `T[] -> ReadOnlySpan<T>`
            construct_span_from_array(
                ctx,
                owner_type_id,
                is_readonly,
                elem_kind,
                arg,
                None,
                None,
                &roots,
            )
        }
        ("op_Equality" | "op_Inequality", 2) => {
            let (_, _, b1, o1, l1) =
                read_span_value(ctx, require_arg(args, 0)?, is_readonly, elem_kind)?;
            let (_, _, b2, o2, l2) =
                read_span_value(ctx, require_arg(args, 1)?, is_readonly, elem_kind)?;
            let eq = b1 == b2 && o1 == o2 && l1 == l2;
            let res = if method_name == "op_Inequality" {
                !eq
            } else {
                eq
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                res,
            )))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

/// Dispatches instance methods on closed `System.Span<T>` or `System.ReadOnlySpan<T>`.
///
/// # Errors
///
/// Returns a [`ForgeError`] if arguments mismatch or heap operations fail.
#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
pub fn dispatch_span_instance(
    ctx: &mut CoreLibContext<'_>,
    span_type_id: TypeId,
    is_readonly: bool,
    enum_type_id: TypeId,
    elem_type: &ElementType,
    elem_kind: ArrayElementKind,
    method_name: &str,
    sig: &MethodSig,
    receiver: CoreValue,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(Some(receiver), args);

    // Struct constructor invoked via `call instance void Span<T>::.ctor(...)` on a `ByRef` local/field.
    if method_name == ".ctor" {
        let target = receiver.expect_byref("Span<T>..ctor")?;
        let outcome = dispatch_span_newobj(ctx, span_type_id, is_readonly, elem_kind, sig, args)?;
        return match outcome {
            CoreLibOutcome::Returned(Some(val)) => {
                ctx.store_byref(target, val)?;
                Ok(CoreLibOutcome::Returned(None))
            }
            other => Ok(other),
        };
    }

    let (_, actual_kind, backing, offset, length) =
        read_span_value(ctx, receiver, is_readonly, elem_kind)?;

    match (method_name, sig.params.len()) {
        ("get_Length", 0) => {
            let len_i32 = i32::try_from(length)
                .map_err(|_| ForgeError::runtime(541, "Span<T>.Length exceeds int32"))?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(len_i32))))
        }
        ("get_IsEmpty", 0) => Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
            length == 0,
        ))))),
        ("get_Item", 1) => {
            let index_arg = require_arg(args, 0)?;
            let index = if matches!(sig.params.first(), Some(ElementType::I4)) {
                index_arg.expect_i32("Span<T>::get_Item(int)")?
            } else {
                let len_i32 = i32::try_from(length)
                    .map_err(|_| ForgeError::runtime(541, "Span<T>.Length exceeds int32"))?;
                let (v, fe) = read_index_value(ctx, index_arg)?;
                index_get_offset(v, fe, len_i32)
            };
            let Ok(idx) = usize::try_from(index) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::IndexOutOfRangeException,
                ));
            };
            if idx >= length {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::IndexOutOfRangeException,
                ));
            }
            match backing {
                SpanBacking::Array(arr_ref) => Ok(CoreLibOutcome::Returned(Some(
                    CoreValue::ByRef(ByRefTarget::ArrayElem(arr_ref, offset + idx)),
                ))),
                SpanBacking::String(str_ref) => Ok(CoreLibOutcome::Returned(Some(
                    CoreValue::ByRef(ByRefTarget::StringChar(str_ref, offset + idx)),
                ))),
                SpanBacking::Empty => Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::IndexOutOfRangeException,
                )),
            }
        }
        ("Slice", 1) => {
            let slice_arg = require_arg(args, 0)?;
            let (rel_start, new_len) = if matches!(sig.params.first(), Some(ElementType::I4)) {
                let start = slice_arg.expect_i32("Span<T>::Slice(int)")?;
                let Some(pair) = validate_slice_range(length, start, None) else {
                    return Ok(CoreLibOutcome::throw(
                        BuiltInExceptionKind::ArgumentOutOfRangeException,
                    ));
                };
                pair
            } else {
                let len_i32 = i32::try_from(length)
                    .map_err(|_| ForgeError::runtime(541, "Span<T>.Length exceeds int32"))?;
                let (sv, sfe, ev, efe) = read_range_value(ctx, slice_arg)?;
                let Some((off_i32, sl_i32)) =
                    compute_range_offset_and_length(len_i32, sv, sfe, ev, efe)
                else {
                    return Ok(CoreLibOutcome::throw(
                        BuiltInExceptionKind::ArgumentOutOfRangeException,
                    ));
                };
                (
                    usize::try_from(off_i32).unwrap_or(0),
                    usize::try_from(sl_i32).unwrap_or(0),
                )
            };
            ctx.maybe_gc(&roots)?;
            let sliced = ctx.heap.alloc_span(
                span_type_id,
                is_readonly,
                actual_kind,
                backing,
                offset + rel_start,
                new_len,
            )?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(sliced))))
        }
        ("Slice", 2) => {
            let start = require_arg(args, 0)?.expect_i32("Span<T>::Slice(int, int)")?;
            let slice_len = require_arg(args, 1)?.expect_i32("Span<T>::Slice(int, int)")?;
            let Some((rel_start, new_len)) = validate_slice_range(length, start, Some(slice_len))
            else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            ctx.maybe_gc(&roots)?;
            let sliced = ctx.heap.alloc_span(
                span_type_id,
                is_readonly,
                actual_kind,
                backing,
                offset + rel_start,
                new_len,
            )?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(sliced))))
        }
        ("Clear", 0) if !is_readonly => {
            if length > 0
                && let SpanBacking::Array(arr_ref) = backing
            {
                let default_val = actual_kind.default_value();
                for i in 0..length {
                    ctx.heap
                        .set_array_element(arr_ref, offset + i, default_val)?;
                }
            }
            Ok(CoreLibOutcome::Returned(None))
        }
        ("Fill", 1) if !is_readonly => {
            let fill_mv = require_arg(args, 0)?.into_managed(elem_type)?;
            if length > 0
                && let SpanBacking::Array(arr_ref) = backing
            {
                for i in 0..length {
                    ctx.heap.set_array_element(arr_ref, offset + i, fill_mv)?;
                }
            }
            Ok(CoreLibOutcome::Returned(None))
        }
        ("CopyTo", 1) => {
            let dst_arg = require_arg(args, 0)?;
            let (_, _, dst_backing, dst_offset, dst_len) =
                read_span_value(ctx, dst_arg, false, elem_kind)?;
            if length > dst_len {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentException,
                    "Destination is too short.",
                ));
            }
            if length > 0 {
                // Snapshot first to preserve exact memmove semantics on overlapping slices!
                let snapshot = snapshot_span_elements(ctx.heap, backing, offset, length)?;
                if let SpanBacking::Array(dst_arr) = dst_backing {
                    for (i, mv) in snapshot.into_iter().enumerate() {
                        ctx.heap.set_array_element(dst_arr, dst_offset + i, mv)?;
                    }
                }
            }
            Ok(CoreLibOutcome::Returned(None))
        }
        ("TryCopyTo", 1) => {
            let dst_arg = require_arg(args, 0)?;
            let (_, _, dst_backing, dst_offset, dst_len) =
                read_span_value(ctx, dst_arg, false, elem_kind)?;
            if length > dst_len {
                return Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(0))));
            }
            if length > 0 {
                let snapshot = snapshot_span_elements(ctx.heap, backing, offset, length)?;
                if let SpanBacking::Array(dst_arr) = dst_backing {
                    for (i, mv) in snapshot.into_iter().enumerate() {
                        ctx.heap.set_array_element(dst_arr, dst_offset + i, mv)?;
                    }
                }
            }
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(1))))
        }
        ("ToArray", 0) => {
            let elements = snapshot_span_elements(ctx.heap, backing, offset, length)?;
            ctx.maybe_gc(&roots)?;
            let arr_ref = ctx.heap.alloc_array_with_elements(actual_kind, elements)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                arr_ref,
            ))))
        }
        ("ToString", 0) => {
            let text = format_span_to_string(ctx, is_readonly, elem_type, backing, offset, length)?;
            ctx.maybe_gc(&roots)?;
            let str_ref = ctx.heap.alloc_string(text)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                str_ref,
            ))))
        }
        ("GetEnumerator", 0) => {
            ctx.maybe_gc(&roots)?;
            let enum_ref = ctx.heap.alloc_enumerator(
                enum_type_id,
                EnumeratorKind::Span {
                    backing,
                    offset,
                    length,
                    cursor: -1,
                },
            )?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                enum_ref,
            ))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

/// Dispatches `Span<T>.Enumerator` / `ReadOnlySpan<T>.Enumerator` instance methods
/// (`MoveNext`, `get_Current`).
///
/// # Errors
///
/// Returns a [`ForgeError`] if receiver or heap state is invalid.
pub fn dispatch_span_enumerator_instance(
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
                "MoveNext" => Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(0)))),
                _ => Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::IndexOutOfRangeException,
                )),
            };
        }
        return Err(ForgeError::runtime(
            509,
            format!("Span<T>.Enumerator::{method_name} expected enumerator, found {resolved}"),
        ));
    };

    match (method_name, sig.params.len()) {
        ("MoveNext", 0) => {
            let (_, kind) = ctx.heap.enumerator_mut(enum_ref)?;
            let EnumeratorKind::Span { length, cursor, .. } = kind else {
                return Err(ForgeError::runtime(
                    506,
                    "expected Span enumerator payload on heap",
                ));
            };
            let next = *cursor + 1;
            let len_isize = isize::try_from(*length).unwrap_or(isize::MAX);
            if next < len_isize {
                *cursor = next;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(1))))
            } else {
                Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(0))))
            }
        }
        ("get_Current", 0) => {
            let (_, kind) = ctx.heap.enumerator(enum_ref)?;
            let EnumeratorKind::Span {
                backing,
                offset,
                length,
                cursor,
            } = *kind
            else {
                return Err(ForgeError::runtime(
                    506,
                    "expected Span enumerator payload on heap",
                ));
            };
            let Ok(idx) = usize::try_from(cursor) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::IndexOutOfRangeException,
                ));
            };
            if idx >= length {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::IndexOutOfRangeException,
                ));
            }
            match backing {
                SpanBacking::Array(arr_ref) => Ok(CoreLibOutcome::Returned(Some(
                    CoreValue::ByRef(ByRefTarget::ArrayElem(arr_ref, offset + idx)),
                ))),
                SpanBacking::String(str_ref) => Ok(CoreLibOutcome::Returned(Some(
                    CoreValue::ByRef(ByRefTarget::StringChar(str_ref, offset + idx)),
                ))),
                SpanBacking::Empty => Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::IndexOutOfRangeException,
                )),
            }
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

fn construct_readonly_char_span_from_string(
    ctx: &mut CoreLibContext<'_>,
    ro_char_span_type_id: TypeId,
    str_val: CoreValue,
    start_opt: Option<i32>,
    length_opt: Option<i32>,
    roots: &[GcRef],
) -> Result<CoreLibOutcome> {
    match str_val {
        CoreValue::Null => {
            if let Some(s) = start_opt
                && s != 0
            {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            }
            if let Some(l) = length_opt
                && l != 0
            {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            }
            ctx.maybe_gc(roots)?;
            let span_ref = ctx.heap.alloc_span(
                ro_char_span_type_id,
                true,
                ArrayElementKind::U16,
                SpanBacking::Empty,
                0,
                0,
            )?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                span_ref,
            ))))
        }
        CoreValue::ObjectRef(str_ref) => {
            let utf16_len = ctx.heap.get_string(str_ref)?.encode_utf16().count();
            let (offset, len) = match (start_opt, length_opt) {
                (None, None) => (0, utf16_len),
                (Some(s), l_opt) => {
                    let Some(range) = validate_slice_range(utf16_len, s, l_opt) else {
                        return Ok(CoreLibOutcome::throw(
                            BuiltInExceptionKind::ArgumentOutOfRangeException,
                        ));
                    };
                    range
                }
                (None, Some(_)) => {
                    return Ok(CoreLibOutcome::throw(
                        BuiltInExceptionKind::ArgumentOutOfRangeException,
                    ));
                }
            };
            ctx.maybe_gc(roots)?;
            let span_ref = ctx.heap.alloc_span(
                ro_char_span_type_id,
                true,
                ArrayElementKind::U16,
                SpanBacking::String(str_ref),
                offset,
                len,
            )?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                span_ref,
            ))))
        }
        other => Err(ForgeError::runtime(
            509,
            format!("MemoryExtensions.AsSpan(string) expected string or null, found {other}"),
        )),
    }
}

/// Dispatches non-generic static methods on `System.MemoryExtensions` (`AsSpan(string, ...)`,
/// `AsMemory(string, ...)`, `Equals`).
///
/// # Errors
///
/// Returns a [`ForgeError`] if arguments mismatch or heap allocation fails.
#[allow(clippy::too_many_lines)]
pub fn dispatch_memory_extensions_static(
    ctx: &mut CoreLibContext<'_>,
    ro_char_span_type_id: TypeId,
    ro_char_mem_type_id: TypeId,
    method_name: &str,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(None, args);
    match (method_name, sig.params.as_slice()) {
        ("AsSpan", [ElementType::String]) => construct_readonly_char_span_from_string(
            ctx,
            ro_char_span_type_id,
            require_arg(args, 0)?,
            None,
            None,
            &roots,
        ),
        ("AsSpan", [ElementType::String, ElementType::I4]) => {
            let start = require_arg(args, 1)?.expect_i32("MemoryExtensions.AsSpan(string, int)")?;
            construct_readonly_char_span_from_string(
                ctx,
                ro_char_span_type_id,
                require_arg(args, 0)?,
                Some(start),
                None,
                &roots,
            )
        }
        ("AsSpan", [ElementType::String, ElementType::I4, ElementType::I4]) => {
            let start =
                require_arg(args, 1)?.expect_i32("MemoryExtensions.AsSpan(string, int, int)")?;
            let length =
                require_arg(args, 2)?.expect_i32("MemoryExtensions.AsSpan(string, int, int)")?;
            construct_readonly_char_span_from_string(
                ctx,
                ro_char_span_type_id,
                require_arg(args, 0)?,
                Some(start),
                Some(length),
                &roots,
            )
        }
        ("AsSpan", [ElementType::String, ElementType::ValueType(_)]) => {
            let str_val = require_arg(args, 0)?;
            let range_or_idx = require_arg(args, 1)?;
            let utf16_len = match str_val {
                CoreValue::Null => 0usize,
                CoreValue::ObjectRef(s) => ctx.heap.get_string(s)?.encode_utf16().count(),
                other => {
                    return Err(ForgeError::runtime(
                        509,
                        format!(
                            "MemoryExtensions.AsSpan(string, Range/Index) expected string, found {other}"
                        ),
                    ));
                }
            };
            let len_i32 = i32::try_from(utf16_len).unwrap_or(i32::MAX);
            let resolved_arg = match range_or_idx {
                CoreValue::ByRef(t) => ctx.load_byref(t)?,
                o => o,
            };
            let is_index = matches!(
                resolved_arg,
                CoreValue::ObjectRef(r) if matches!(ctx.heap.get(r)?, forge_gc::HeapObject::Index { .. })
            );
            if is_index {
                let (v, fe) = read_index_value(ctx, range_or_idx)?;
                let start = index_get_offset(v, fe, len_i32);
                construct_readonly_char_span_from_string(
                    ctx,
                    ro_char_span_type_id,
                    str_val,
                    Some(start),
                    None,
                    &roots,
                )
            } else {
                let (sv, sfe, ev, efe) = read_range_value(ctx, range_or_idx)?;
                let Some((start, slice_len)) =
                    compute_range_offset_and_length(len_i32, sv, sfe, ev, efe)
                else {
                    return Ok(CoreLibOutcome::throw(
                        BuiltInExceptionKind::ArgumentOutOfRangeException,
                    ));
                };
                construct_readonly_char_span_from_string(
                    ctx,
                    ro_char_span_type_id,
                    str_val,
                    Some(start),
                    Some(slice_len),
                    &roots,
                )
            }
        }
        ("AsMemory", [ElementType::String]) => construct_readonly_char_memory_from_string(
            ctx,
            ro_char_mem_type_id,
            require_arg(args, 0)?,
            None,
            None,
            &roots,
        ),
        ("AsMemory", [ElementType::String, ElementType::I4]) => {
            let start =
                require_arg(args, 1)?.expect_i32("MemoryExtensions.AsMemory(string, int)")?;
            construct_readonly_char_memory_from_string(
                ctx,
                ro_char_mem_type_id,
                require_arg(args, 0)?,
                Some(start),
                None,
                &roots,
            )
        }
        ("AsMemory", [ElementType::String, ElementType::I4, ElementType::I4]) => {
            let start =
                require_arg(args, 1)?.expect_i32("MemoryExtensions.AsMemory(string, int, int)")?;
            let length =
                require_arg(args, 2)?.expect_i32("MemoryExtensions.AsMemory(string, int, int)")?;
            construct_readonly_char_memory_from_string(
                ctx,
                ro_char_mem_type_id,
                require_arg(args, 0)?,
                Some(start),
                Some(length),
                &roots,
            )
        }
        ("AsMemory", [ElementType::String, ElementType::ValueType(_)]) => {
            let str_val = require_arg(args, 0)?;
            let range_or_idx = require_arg(args, 1)?;
            let utf16_len = match str_val {
                CoreValue::Null => 0usize,
                CoreValue::ObjectRef(s) => ctx.heap.get_string(s)?.encode_utf16().count(),
                other => {
                    return Err(ForgeError::runtime(
                        509,
                        format!(
                            "MemoryExtensions.AsMemory(string, Range/Index) expected string, found {other}"
                        ),
                    ));
                }
            };
            let len_i32 = i32::try_from(utf16_len).unwrap_or(i32::MAX);
            let resolved_arg = match range_or_idx {
                CoreValue::ByRef(t) => ctx.load_byref(t)?,
                o => o,
            };
            let is_index = matches!(
                resolved_arg,
                CoreValue::ObjectRef(r) if matches!(ctx.heap.get(r)?, forge_gc::HeapObject::Index { .. })
            );
            if is_index {
                let (v, fe) = read_index_value(ctx, range_or_idx)?;
                let start = index_get_offset(v, fe, len_i32);
                construct_readonly_char_memory_from_string(
                    ctx,
                    ro_char_mem_type_id,
                    str_val,
                    Some(start),
                    None,
                    &roots,
                )
            } else {
                let (sv, sfe, ev, efe) = read_range_value(ctx, range_or_idx)?;
                let Some((start, slice_len)) =
                    compute_range_offset_and_length(len_i32, sv, sfe, ev, efe)
                else {
                    return Ok(CoreLibOutcome::throw(
                        BuiltInExceptionKind::ArgumentOutOfRangeException,
                    ));
                };
                construct_readonly_char_memory_from_string(
                    ctx,
                    ro_char_mem_type_id,
                    str_val,
                    Some(start),
                    Some(slice_len),
                    &roots,
                )
            }
        }
        ("Equals", [_, _, ElementType::I4]) => {
            // `MemoryExtensions.Equals(ReadOnlySpan<char>, ReadOnlySpan<char>, StringComparison)`
            let (_, _, b1, o1, l1) =
                read_span_value(ctx, require_arg(args, 0)?, true, ArrayElementKind::U16)?;
            let (_, _, b2, o2, l2) =
                read_span_value(ctx, require_arg(args, 1)?, true, ArrayElementKind::U16)?;
            let cmp = require_arg(args, 2)?.expect_i32("MemoryExtensions.Equals")?;
            let e1 = snapshot_span_elements(ctx.heap, b1, o1, l1)?;
            let e2 = snapshot_span_elements(ctx.heap, b2, o2, l2)?;
            let ignore_case = matches!(cmp, 1 | 3 | 5);
            let eq = if ignore_case {
                let s1 = String::from_utf16_lossy(
                    &e1.iter()
                        .map(|m| match m {
                            ManagedValue::I32(v) => u16::try_from(*v & 0xFFFF).unwrap_or(0),
                            _ => 0,
                        })
                        .collect::<Vec<_>>(),
                );
                let s2 = String::from_utf16_lossy(
                    &e2.iter()
                        .map(|m| match m {
                            ManagedValue::I32(v) => u16::try_from(*v & 0xFFFF).unwrap_or(0),
                            _ => 0,
                        })
                        .collect::<Vec<_>>(),
                );
                s1.eq_ignore_ascii_case(&s2)
            } else {
                e1.len() == e2.len()
                    && e1
                        .iter()
                        .zip(&e2)
                        .all(|(&a, &b)| managed_values_equal(ctx.heap, a, b))
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                eq,
            )))))
        }
        (
            "IndexOfAny"
            | "IndexOfAnyExcept"
            | "LastIndexOfAny"
            | "LastIndexOfAnyExcept"
            | "ContainsAny"
            | "ContainsAnyExcept",
            [_, _],
        ) => {
            dispatch_memory_extensions_search_values(ctx, ArrayElementKind::U16, method_name, args)
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

/// Dispatches generic static methods on `System.MemoryExtensions` (`AsSpan<T>`, `AsMemory<T>`,
/// `SequenceEqual<T>`, `IndexOf<T>`, `LastIndexOf<T>`, `StartsWith<T>`, `EndsWith<T>`,
/// `Contains<T>`, `Reverse<T>`).
///
/// # Errors
///
/// Returns a [`ForgeError`] if arguments mismatch or heap operations fail.
#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
pub fn dispatch_memory_extensions_generic(
    ctx: &mut CoreLibContext<'_>,
    span_type_id: TypeId,
    mem_type_id: TypeId,
    elem_type: &ElementType,
    elem_kind: ArrayElementKind,
    method_name: &str,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(None, args);
    match (method_name, sig.params.len()) {
        ("AsSpan", 1) => {
            let target_val = require_arg(args, 0)?;
            if let CoreValue::ObjectRef(r) = target_val
                && matches!(ctx.heap.get(r)?, forge_gc::HeapObject::ArraySegment { .. })
            {
                let (_, actual_kind, arr_opt, off, cnt) = ctx.heap.array_segment_info(r)?;
                let backing = arr_opt.map_or(SpanBacking::Empty, SpanBacking::Array);
                ctx.maybe_gc(&roots)?;
                let span_ref =
                    ctx.heap
                        .alloc_span(span_type_id, false, actual_kind, backing, off, cnt)?;
                return Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                    span_ref,
                ))));
            }
            construct_span_from_array(
                ctx,
                span_type_id,
                false,
                elem_kind,
                target_val,
                None,
                None,
                &roots,
            )
        }
        ("AsSpan", 2) => {
            let arr_val = require_arg(args, 0)?;
            let range_or_idx = require_arg(args, 1)?;
            if matches!(sig.params.get(1), Some(ElementType::I4)) {
                let start = range_or_idx.expect_i32("MemoryExtensions.AsSpan<T>(T[], int)")?;
                construct_span_from_array(
                    ctx,
                    span_type_id,
                    false,
                    elem_kind,
                    arr_val,
                    Some(start),
                    None,
                    &roots,
                )
            } else {
                let arr_len = match arr_val {
                    CoreValue::Null => 0usize,
                    CoreValue::ObjectRef(r) => ctx.heap.array_info(r)?.1,
                    other => {
                        return Err(ForgeError::runtime(
                            509,
                            format!(
                                "MemoryExtensions.AsSpan<T>(T[], Range/Index) expected array, found {other}"
                            ),
                        ));
                    }
                };
                let len_i32 = i32::try_from(arr_len).unwrap_or(i32::MAX);
                let resolved_arg = match range_or_idx {
                    CoreValue::ByRef(t) => ctx.load_byref(t)?,
                    o => o,
                };
                let is_index = matches!(
                    resolved_arg,
                    CoreValue::ObjectRef(r) if matches!(ctx.heap.get(r)?, forge_gc::HeapObject::Index { .. })
                );
                if is_index {
                    let (v, fe) = read_index_value(ctx, range_or_idx)?;
                    let start = index_get_offset(v, fe, len_i32);
                    construct_span_from_array(
                        ctx,
                        span_type_id,
                        false,
                        elem_kind,
                        arr_val,
                        Some(start),
                        None,
                        &roots,
                    )
                } else {
                    let (sv, sfe, ev, efe) = read_range_value(ctx, range_or_idx)?;
                    let Some((start, slice_len)) =
                        compute_range_offset_and_length(len_i32, sv, sfe, ev, efe)
                    else {
                        return Ok(CoreLibOutcome::throw(
                            BuiltInExceptionKind::ArgumentOutOfRangeException,
                        ));
                    };
                    construct_span_from_array(
                        ctx,
                        span_type_id,
                        false,
                        elem_kind,
                        arr_val,
                        Some(start),
                        Some(slice_len),
                        &roots,
                    )
                }
            }
        }
        ("AsSpan", 3) => {
            let arr_val = require_arg(args, 0)?;
            let start =
                require_arg(args, 1)?.expect_i32("MemoryExtensions.AsSpan<T>(T[], int, int)")?;
            let length =
                require_arg(args, 2)?.expect_i32("MemoryExtensions.AsSpan<T>(T[], int, int)")?;
            construct_span_from_array(
                ctx,
                span_type_id,
                false,
                elem_kind,
                arr_val,
                Some(start),
                Some(length),
                &roots,
            )
        }
        ("AsMemory", 1) => {
            let target_val = require_arg(args, 0)?;
            if let CoreValue::ObjectRef(r) = target_val
                && matches!(ctx.heap.get(r)?, forge_gc::HeapObject::ArraySegment { .. })
            {
                return construct_memory_from_array_segment(
                    ctx,
                    mem_type_id,
                    false,
                    elem_kind,
                    target_val,
                    None,
                    None,
                    &roots,
                );
            }
            construct_memory_from_array(
                ctx,
                mem_type_id,
                false,
                elem_kind,
                target_val,
                None,
                None,
                &roots,
            )
        }
        ("AsMemory", 2) => {
            let arr_val = require_arg(args, 0)?;
            let range_or_idx = require_arg(args, 1)?;
            if let CoreValue::ObjectRef(r) = arr_val
                && matches!(ctx.heap.get(r)?, forge_gc::HeapObject::ArraySegment { .. })
            {
                let start =
                    range_or_idx.expect_i32("MemoryExtensions.AsMemory<T>(ArraySegment, int)")?;
                return construct_memory_from_array_segment(
                    ctx,
                    mem_type_id,
                    false,
                    elem_kind,
                    arr_val,
                    Some(start),
                    None,
                    &roots,
                );
            }
            if matches!(sig.params.get(1), Some(ElementType::I4)) {
                let start = range_or_idx.expect_i32("MemoryExtensions.AsMemory<T>(T[], int)")?;
                construct_memory_from_array(
                    ctx,
                    mem_type_id,
                    false,
                    elem_kind,
                    arr_val,
                    Some(start),
                    None,
                    &roots,
                )
            } else {
                let arr_len = match arr_val {
                    CoreValue::Null => 0usize,
                    CoreValue::ObjectRef(r) => ctx.heap.array_info(r)?.1,
                    other => {
                        return Err(ForgeError::runtime(
                            509,
                            format!(
                                "MemoryExtensions.AsMemory<T>(T[], Range/Index) expected array, found {other}"
                            ),
                        ));
                    }
                };
                let len_i32 = i32::try_from(arr_len).unwrap_or(i32::MAX);
                let resolved_arg = match range_or_idx {
                    CoreValue::ByRef(t) => ctx.load_byref(t)?,
                    o => o,
                };
                let is_index = matches!(
                    resolved_arg,
                    CoreValue::ObjectRef(r) if matches!(ctx.heap.get(r)?, forge_gc::HeapObject::Index { .. })
                );
                if is_index {
                    let (v, fe) = read_index_value(ctx, range_or_idx)?;
                    let start = index_get_offset(v, fe, len_i32);
                    construct_memory_from_array(
                        ctx,
                        mem_type_id,
                        false,
                        elem_kind,
                        arr_val,
                        Some(start),
                        None,
                        &roots,
                    )
                } else {
                    let (sv, sfe, ev, efe) = read_range_value(ctx, range_or_idx)?;
                    let Some((start, slice_len)) =
                        compute_range_offset_and_length(len_i32, sv, sfe, ev, efe)
                    else {
                        return Ok(CoreLibOutcome::throw(
                            BuiltInExceptionKind::ArgumentOutOfRangeException,
                        ));
                    };
                    construct_memory_from_array(
                        ctx,
                        mem_type_id,
                        false,
                        elem_kind,
                        arr_val,
                        Some(start),
                        Some(slice_len),
                        &roots,
                    )
                }
            }
        }
        ("AsMemory", 3) => {
            let arr_val = require_arg(args, 0)?;
            let start =
                require_arg(args, 1)?.expect_i32("MemoryExtensions.AsMemory<T>(T[], int, int)")?;
            let length =
                require_arg(args, 2)?.expect_i32("MemoryExtensions.AsMemory<T>(T[], int, int)")?;
            if let CoreValue::ObjectRef(r) = arr_val
                && matches!(ctx.heap.get(r)?, forge_gc::HeapObject::ArraySegment { .. })
            {
                return construct_memory_from_array_segment(
                    ctx,
                    mem_type_id,
                    false,
                    elem_kind,
                    arr_val,
                    Some(start),
                    Some(length),
                    &roots,
                );
            }
            construct_memory_from_array(
                ctx,
                mem_type_id,
                false,
                elem_kind,
                arr_val,
                Some(start),
                Some(length),
                &roots,
            )
        }
        ("SequenceEqual", 2) => {
            let (_, _, b1, o1, l1) = read_span_value(ctx, require_arg(args, 0)?, true, elem_kind)?;
            let (_, _, b2, o2, l2) = read_span_value(ctx, require_arg(args, 1)?, true, elem_kind)?;
            if l1 != l2 {
                return Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(0))));
            }
            let e1 = snapshot_span_elements(ctx.heap, b1, o1, l1)?;
            let e2 = snapshot_span_elements(ctx.heap, b2, o2, l2)?;
            let eq = e1
                .iter()
                .zip(&e2)
                .all(|(&a, &b)| managed_values_equal(ctx.heap, a, b));
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                eq,
            )))))
        }
        ("IndexOf", 2) => {
            let (_, _, b1, o1, l1) = read_span_value(ctx, require_arg(args, 0)?, true, elem_kind)?;
            let haystack = snapshot_span_elements(ctx.heap, b1, o1, l1)?;
            let is_subspan = matches!(sig.params.get(1), Some(ElementType::GenericInst { .. }));
            let idx = if is_subspan {
                let (_, _, b2, o2, l2) =
                    read_span_value(ctx, require_arg(args, 1)?, true, elem_kind)?;
                let needle = snapshot_span_elements(ctx.heap, b2, o2, l2)?;
                if needle.is_empty() {
                    0
                } else if needle.len() > haystack.len() {
                    -1
                } else {
                    haystack
                        .windows(needle.len())
                        .position(|w| {
                            w.iter()
                                .zip(&needle)
                                .all(|(&a, &b)| managed_values_equal(ctx.heap, a, b))
                        })
                        .and_then(|pos| i32::try_from(pos).ok())
                        .unwrap_or(-1)
                }
            } else {
                let needle = require_arg(args, 1)?.into_managed(elem_type)?;
                haystack
                    .iter()
                    .position(|&a| managed_values_equal(ctx.heap, a, needle))
                    .and_then(|pos| i32::try_from(pos).ok())
                    .unwrap_or(-1)
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(idx))))
        }
        ("LastIndexOf", 2) => {
            let (_, _, b1, o1, l1) = read_span_value(ctx, require_arg(args, 0)?, true, elem_kind)?;
            let haystack = snapshot_span_elements(ctx.heap, b1, o1, l1)?;
            let is_subspan = matches!(sig.params.get(1), Some(ElementType::GenericInst { .. }));
            let idx = if is_subspan {
                let (_, _, b2, o2, l2) =
                    read_span_value(ctx, require_arg(args, 1)?, true, elem_kind)?;
                let needle = snapshot_span_elements(ctx.heap, b2, o2, l2)?;
                if needle.is_empty() {
                    i32::try_from(haystack.len()).unwrap_or(-1)
                } else if needle.len() > haystack.len() {
                    -1
                } else {
                    haystack
                        .windows(needle.len())
                        .rposition(|w| {
                            w.iter()
                                .zip(&needle)
                                .all(|(&a, &b)| managed_values_equal(ctx.heap, a, b))
                        })
                        .and_then(|pos| i32::try_from(pos).ok())
                        .unwrap_or(-1)
                }
            } else {
                let needle = require_arg(args, 1)?.into_managed(elem_type)?;
                haystack
                    .iter()
                    .rposition(|&a| managed_values_equal(ctx.heap, a, needle))
                    .and_then(|pos| i32::try_from(pos).ok())
                    .unwrap_or(-1)
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(idx))))
        }
        ("Contains", 2) => {
            let (_, _, b1, o1, l1) = read_span_value(ctx, require_arg(args, 0)?, true, elem_kind)?;
            let haystack = snapshot_span_elements(ctx.heap, b1, o1, l1)?;
            let needle = require_arg(args, 1)?.into_managed(elem_type)?;
            let found = haystack
                .iter()
                .any(|&a| managed_values_equal(ctx.heap, a, needle));
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                found,
            )))))
        }
        ("StartsWith", 2) => {
            let (_, _, b1, o1, l1) = read_span_value(ctx, require_arg(args, 0)?, true, elem_kind)?;
            let haystack = snapshot_span_elements(ctx.heap, b1, o1, l1)?;
            let is_subspan = matches!(sig.params.get(1), Some(ElementType::GenericInst { .. }));
            let matched = if is_subspan {
                let (_, _, b2, o2, l2) =
                    read_span_value(ctx, require_arg(args, 1)?, true, elem_kind)?;
                let prefix = snapshot_span_elements(ctx.heap, b2, o2, l2)?;
                prefix.len() <= haystack.len()
                    && haystack
                        .iter()
                        .zip(&prefix)
                        .all(|(&a, &b)| managed_values_equal(ctx.heap, a, b))
            } else {
                let first_needle = require_arg(args, 1)?.into_managed(elem_type)?;
                haystack
                    .first()
                    .is_some_and(|&a| managed_values_equal(ctx.heap, a, first_needle))
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                matched,
            )))))
        }
        ("EndsWith", 2) => {
            let (_, _, b1, o1, l1) = read_span_value(ctx, require_arg(args, 0)?, true, elem_kind)?;
            let haystack = snapshot_span_elements(ctx.heap, b1, o1, l1)?;
            let is_subspan = matches!(sig.params.get(1), Some(ElementType::GenericInst { .. }));
            let matched = if is_subspan {
                let (_, _, b2, o2, l2) =
                    read_span_value(ctx, require_arg(args, 1)?, true, elem_kind)?;
                let suffix = snapshot_span_elements(ctx.heap, b2, o2, l2)?;
                suffix.len() <= haystack.len()
                    && haystack[haystack.len() - suffix.len()..]
                        .iter()
                        .zip(&suffix)
                        .all(|(&a, &b)| managed_values_equal(ctx.heap, a, b))
            } else {
                let last_needle = require_arg(args, 1)?.into_managed(elem_type)?;
                haystack
                    .last()
                    .is_some_and(|&a| managed_values_equal(ctx.heap, a, last_needle))
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                matched,
            )))))
        }
        ("Reverse", 1) => {
            let (_, _, backing, offset, length) =
                read_span_value(ctx, require_arg(args, 0)?, false, elem_kind)?;
            if length > 1
                && let SpanBacking::Array(arr_ref) = backing
            {
                let mut elements = snapshot_span_elements(ctx.heap, backing, offset, length)?;
                elements.reverse();
                for (i, mv) in elements.into_iter().enumerate() {
                    ctx.heap.set_array_element(arr_ref, offset + i, mv)?;
                }
            }
            Ok(CoreLibOutcome::Returned(None))
        }
        (
            "IndexOfAny"
            | "IndexOfAnyExcept"
            | "LastIndexOfAny"
            | "LastIndexOfAnyExcept"
            | "ContainsAny"
            | "ContainsAnyExcept",
            2,
        ) => dispatch_memory_extensions_search_values(ctx, elem_kind, method_name, args),
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

fn dispatch_memory_extensions_search_values(
    ctx: &CoreLibContext<'_>,
    elem_kind: ArrayElementKind,
    method_name: &str,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let sv_arg = match require_arg(args, 1)? {
        CoreValue::ByRef(t) => ctx.load_byref(t)?,
        other => other,
    };
    let CoreValue::ObjectRef(sv_ref) = sv_arg else {
        if sv_arg == CoreValue::Null {
            return Ok(CoreLibOutcome::throw_with_message(
                BuiltInExceptionKind::ArgumentNullException,
                "Value cannot be null. (Parameter 'values')",
            ));
        }
        return Ok(CoreLibOutcome::NotHandled);
    };
    let Ok((_, sv_kind)) = ctx.heap.search_values_info(sv_ref) else {
        return Ok(CoreLibOutcome::NotHandled);
    };
    let (_, _, backing, offset, length) =
        read_span_value(ctx, require_arg(args, 0)?, true, elem_kind)?;
    let haystack = snapshot_span_elements(ctx.heap, backing, offset, length)?;

    match method_name {
        "IndexOfAny" => {
            let idx = haystack
                .iter()
                .position(|&mv| sv_kind.contains_managed(mv))
                .and_then(|pos| i32::try_from(pos).ok())
                .unwrap_or(-1);
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(idx))))
        }
        "IndexOfAnyExcept" => {
            let idx = haystack
                .iter()
                .position(|&mv| !sv_kind.contains_managed(mv))
                .and_then(|pos| i32::try_from(pos).ok())
                .unwrap_or(-1);
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(idx))))
        }
        "LastIndexOfAny" => {
            let idx = haystack
                .iter()
                .rposition(|&mv| sv_kind.contains_managed(mv))
                .and_then(|pos| i32::try_from(pos).ok())
                .unwrap_or(-1);
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(idx))))
        }
        "LastIndexOfAnyExcept" => {
            let idx = haystack
                .iter()
                .rposition(|&mv| !sv_kind.contains_managed(mv))
                .and_then(|pos| i32::try_from(pos).ok())
                .unwrap_or(-1);
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(idx))))
        }
        "ContainsAny" => {
            let found = haystack.iter().any(|&mv| sv_kind.contains_managed(mv));
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                found,
            )))))
        }
        "ContainsAnyExcept" => {
            let found = haystack.iter().any(|&mv| !sv_kind.contains_managed(mv));
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                found,
            )))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

/// Formats a `HeapObject::Span` according to `.NET 10` `Span<T>.ToString()` /
/// `ReadOnlySpan<T>.ToString()` semantics (returning the actual UTF-16 string contents
/// for `Span<char>` / `ReadOnlySpan<char>`, and `"System.[ReadOnly]Span<T>[len]"` otherwise).
pub(crate) fn format_span_to_string(
    ctx: &CoreLibContext<'_>,
    is_readonly: bool,
    elem_type: &ElementType,
    backing: SpanBacking,
    offset: usize,
    length: usize,
) -> Result<String> {
    if *elem_type == ElementType::Char {
        let elements = snapshot_span_elements(ctx.heap, backing, offset, length)?;
        let units: Vec<u16> = elements
            .into_iter()
            .map(|mv| match mv {
                ManagedValue::I32(v) => u16::try_from(v & 0xFFFF).unwrap_or(0),
                _ => 0,
            })
            .collect();
        Ok(String::from_utf16_lossy(&units))
    } else {
        let prefix = if is_readonly {
            "System.ReadOnlySpan"
        } else {
            "System.Span"
        };
        let elem_name = format_elem_type_for_span(ctx, elem_type);
        Ok(format!("{prefix}<{elem_name}>[{length}]"))
    }
}

pub(crate) fn format_elem_type_for_span(ctx: &CoreLibContext<'_>, ty: &ElementType) -> String {
    match ty {
        ElementType::Boolean => String::from("System.Boolean"),
        ElementType::Char => String::from("System.Char"),
        ElementType::I1 => String::from("System.SByte"),
        ElementType::U1 => String::from("System.Byte"),
        ElementType::I2 => String::from("System.Int16"),
        ElementType::U2 => String::from("System.UInt16"),
        ElementType::I4 => String::from("System.Int32"),
        ElementType::U4 => String::from("System.UInt32"),
        ElementType::I8 => String::from("System.Int64"),
        ElementType::U8 => String::from("System.UInt64"),
        ElementType::R4 => String::from("System.Single"),
        ElementType::R8 => String::from("System.Double"),
        ElementType::IntPtr => String::from("System.IntPtr"),
        ElementType::UIntPtr => String::from("System.UIntPtr"),
        ElementType::String => String::from("System.String"),
        ElementType::Class(tok) | ElementType::ValueType(tok) => ctx
            .types
            .resolve_type_def(*tok)
            .map_or_else(|_| String::from("System.Object"), |d| d.full_name.clone()),
        _ => String::from("System.Object"),
    }
}
