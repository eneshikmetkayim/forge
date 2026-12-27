//! Safe, bounds-checked, GC-traced `System.Memory<T>`, `System.ReadOnlyMemory<T>`,
//! `System.ArraySegment<T>`, and `System.Buffers.ArrayPool<T>` intrinsics
//! (`#![forbid(unsafe_code)]`).

use forge_eh::BuiltInExceptionKind;
use forge_foundation::{ForgeError, Result};
use forge_gc::{ArrayElementKind, GcHeap, GcRef, ManagedValue, SpanBacking, TypeId};
use forge_metadata::{ElementType, MethodSig};

use crate::index_range::{compute_range_offset_and_length, read_range_value};
use crate::span::{format_elem_type_for_span, snapshot_span_elements, validate_slice_range};
use crate::{CoreLibContext, CoreLibOutcome, CoreValue, collect_roots, require_arg};

/// Maximum array length that `ArrayPool<T>` will allocate or pool (mirrors interpreter limit).
const MAX_POOLED_ARRAY_LEN: usize = 4_194_304;

/// Maximum number of cached arrays kept per power-of-2 bucket inside `ArrayPool<T>`.
const MAX_ARRAYS_PER_BUCKET: usize = 64;

/// Reads `(is_readonly, element_kind, backing, offset, length)` from a [`CoreValue`]
/// representing `Memory<T>` or `ReadOnlyMemory<T>`.
pub(crate) fn read_memory_value(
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
        CoreValue::ObjectRef(mem_ref) => {
            let (_, is_ro, kind, backing, offset, length) = ctx.heap.memory_info(mem_ref)?;
            Ok((is_ro, kind, backing, offset, length))
        }
        other => Err(ForgeError::runtime(
            509,
            format!("expected Memory<T> or ReadOnlyMemory<T>, found {other}"),
        )),
    }
}

/// Constructs a `Memory<T>` or `ReadOnlyMemory<T>` from a `T[]` (or `null`), validating bounds.
#[allow(clippy::too_many_arguments)]
pub(crate) fn construct_memory_from_array(
    ctx: &mut CoreLibContext<'_>,
    mem_type_id: TypeId,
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
            let mem_ref = ctx.heap.alloc_memory(
                mem_type_id,
                is_readonly,
                elem_kind,
                SpanBacking::Empty,
                0,
                0,
            )?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                mem_ref,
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
            let mem_ref = ctx.heap.alloc_memory(
                mem_type_id,
                is_readonly,
                actual_kind,
                SpanBacking::Array(arr_ref),
                offset,
                len,
            )?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                mem_ref,
            ))))
        }
        other => Err(ForgeError::runtime(
            509,
            format!("Memory<T> constructor expected T[] or null, found {other}"),
        )),
    }
}

/// Constructs a `ReadOnlyMemory<char>` from a `System.String` (or `null`), validating bounds.
pub(crate) fn construct_readonly_char_memory_from_string(
    ctx: &mut CoreLibContext<'_>,
    ro_char_mem_type_id: TypeId,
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
            let mem_ref = ctx.heap.alloc_memory(
                ro_char_mem_type_id,
                true,
                ArrayElementKind::I32,
                SpanBacking::Empty,
                0,
                0,
            )?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                mem_ref,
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
            let mem_ref = ctx.heap.alloc_memory(
                ro_char_mem_type_id,
                true,
                ArrayElementKind::I32,
                SpanBacking::String(str_ref),
                offset,
                len,
            )?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                mem_ref,
            ))))
        }
        other => Err(ForgeError::runtime(
            509,
            format!("MemoryExtensions.AsMemory(string) expected string or null, found {other}"),
        )),
    }
}

/// Constructs a `Memory<T>` or `ReadOnlyMemory<T>` from an `ArraySegment<T>`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn construct_memory_from_array_segment(
    ctx: &mut CoreLibContext<'_>,
    mem_type_id: TypeId,
    is_readonly: bool,
    elem_kind: ArrayElementKind,
    seg_val: CoreValue,
    start_opt: Option<i32>,
    length_opt: Option<i32>,
    roots: &[GcRef],
) -> Result<CoreLibOutcome> {
    let resolved = match seg_val {
        CoreValue::ByRef(t) => ctx.load_byref(t)?,
        o => o,
    };
    let (actual_kind, arr_opt, base_offset, base_count) = match resolved {
        CoreValue::Null => (elem_kind, None, 0, 0),
        CoreValue::ObjectRef(seg_ref) => {
            let (_, kind, arr_opt, off, cnt) = ctx.heap.array_segment_info(seg_ref)?;
            (kind, arr_opt, off, cnt)
        }
        other => {
            return Err(ForgeError::runtime(
                509,
                format!("expected ArraySegment<T>, found {other}"),
            ));
        }
    };
    let (rel_start, new_len) = match (start_opt, length_opt) {
        (None, None) => (0, base_count),
        (Some(s), l_opt) => {
            let Some(range) = validate_slice_range(base_count, s, l_opt) else {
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
    let backing = arr_opt.map_or(SpanBacking::Empty, SpanBacking::Array);
    ctx.maybe_gc(roots)?;
    let mem_ref = ctx.heap.alloc_memory(
        mem_type_id,
        is_readonly,
        actual_kind,
        backing,
        base_offset + rel_start,
        new_len,
    )?;
    Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
        mem_ref,
    ))))
}

/// Dispatches `newobj` targeting a closed `System.Memory<T>` or `System.ReadOnlyMemory<T>`.
///
/// # Errors
///
/// Returns a [`ForgeError`] if arguments mismatch or heap allocation fails.
pub fn dispatch_memory_newobj(
    ctx: &mut CoreLibContext<'_>,
    mem_type_id: TypeId,
    is_readonly: bool,
    elem_kind: ArrayElementKind,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(None, args);
    match sig.params.len() {
        1 => {
            let arg = require_arg(args, 0)?;
            construct_memory_from_array(
                ctx,
                mem_type_id,
                is_readonly,
                elem_kind,
                arg,
                None,
                None,
                &roots,
            )
        }
        3 => {
            let arr_val = require_arg(args, 0)?;
            let start = require_arg(args, 1)?.expect_i32("Memory<T>..ctor(T[], int, int)")?;
            let length = require_arg(args, 2)?.expect_i32("Memory<T>..ctor(T[], int, int)")?;
            construct_memory_from_array(
                ctx,
                mem_type_id,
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

/// Dispatches static methods on closed `System.Memory<T>` or `System.ReadOnlyMemory<T>`
/// (`get_Empty`, `op_Implicit`).
///
/// # Errors
///
/// Returns a [`ForgeError`] if arguments mismatch or heap allocation fails.
#[allow(clippy::too_many_arguments)]
pub fn dispatch_memory_static(
    ctx: &mut CoreLibContext<'_>,
    owner_type_id: TypeId,
    is_readonly: bool,
    ro_mem_type_id: TypeId,
    elem_kind: ArrayElementKind,
    method_name: &str,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(None, args);
    match (method_name, sig.params.len()) {
        ("get_Empty", 0) => {
            ctx.maybe_gc(&roots)?;
            let mem_ref = ctx.heap.alloc_memory(
                owner_type_id,
                is_readonly,
                elem_kind,
                SpanBacking::Empty,
                0,
                0,
            )?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                mem_ref,
            ))))
        }
        ("op_Implicit", 1) => {
            let arg = require_arg(args, 0)?;
            // `Memory<T> -> ReadOnlyMemory<T>` (declared on `Memory<T>`)
            if !is_readonly && matches!(sig.params.first(), Some(ElementType::GenericInst { .. })) {
                let is_array_seg = match arg {
                    CoreValue::ObjectRef(r) => {
                        matches!(ctx.heap.get(r)?, forge_gc::HeapObject::ArraySegment { .. })
                    }
                    _ => false,
                };
                if is_array_seg {
                    return construct_memory_from_array_segment(
                        ctx,
                        owner_type_id,
                        false,
                        elem_kind,
                        arg,
                        None,
                        None,
                        &roots,
                    );
                }
                let (_, actual_kind, backing, offset, length) =
                    read_memory_value(ctx, arg, false, elem_kind)?;
                ctx.maybe_gc(&roots)?;
                let ro_ref = ctx.heap.alloc_memory(
                    ro_mem_type_id,
                    true,
                    actual_kind,
                    backing,
                    offset,
                    length,
                )?;
                return Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(ro_ref))));
            }
            // `ArraySegment<T> -> ReadOnlyMemory<T>`
            if is_readonly && matches!(sig.params.first(), Some(ElementType::GenericInst { .. })) {
                return construct_memory_from_array_segment(
                    ctx,
                    owner_type_id,
                    true,
                    elem_kind,
                    arg,
                    None,
                    None,
                    &roots,
                );
            }
            // `string -> ReadOnlyMemory<char>`
            if is_readonly && matches!(sig.params.first(), Some(ElementType::String)) {
                return construct_readonly_char_memory_from_string(
                    ctx,
                    owner_type_id,
                    arg,
                    None,
                    None,
                    &roots,
                );
            }
            // `T[] -> Memory<T>` or `T[] -> ReadOnlyMemory<T>`
            construct_memory_from_array(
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
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

/// Dispatches instance methods on closed `System.Memory<T>` or `System.ReadOnlyMemory<T>`.
///
/// # Errors
///
/// Returns a [`ForgeError`] if arguments mismatch or heap operations fail.
#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
pub fn dispatch_memory_instance(
    ctx: &mut CoreLibContext<'_>,
    mem_type_id: TypeId,
    is_readonly: bool,
    span_type_id: TypeId,
    elem_type: &ElementType,
    elem_kind: ArrayElementKind,
    method_name: &str,
    sig: &MethodSig,
    receiver: CoreValue,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(Some(receiver), args);

    if method_name == ".ctor" {
        let target = receiver.expect_byref("Memory<T>..ctor")?;
        let outcome = dispatch_memory_newobj(ctx, mem_type_id, is_readonly, elem_kind, sig, args)?;
        return match outcome {
            CoreLibOutcome::Returned(Some(val)) => {
                ctx.store_byref(target, val)?;
                Ok(CoreLibOutcome::Returned(None))
            }
            other => Ok(other),
        };
    }

    let (_, actual_kind, backing, offset, length) =
        read_memory_value(ctx, receiver, is_readonly, elem_kind)?;

    match (method_name, sig.params.len()) {
        ("get_Length", 0) => {
            let len_i32 = i32::try_from(length)
                .map_err(|_| ForgeError::runtime(541, "Memory<T>.Length exceeds int32"))?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(len_i32))))
        }
        ("get_IsEmpty", 0) => Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
            length == 0,
        ))))),
        ("get_Span", 0) => {
            ctx.maybe_gc(&roots)?;
            let span_ref = ctx.heap.alloc_span(
                span_type_id,
                is_readonly,
                actual_kind,
                backing,
                offset,
                length,
            )?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                span_ref,
            ))))
        }
        ("Slice", 1) => {
            let first_arg = require_arg(args, 0)?;
            let (rel_start, new_len) = if matches!(sig.params.first(), Some(ElementType::I4)) {
                let start = first_arg.expect_i32("Memory<T>::Slice(int)")?;
                let Some(pair) = validate_slice_range(length, start, None) else {
                    return Ok(CoreLibOutcome::throw(
                        BuiltInExceptionKind::ArgumentOutOfRangeException,
                    ));
                };
                pair
            } else {
                let len_i32 = i32::try_from(length)
                    .map_err(|_| ForgeError::runtime(541, "Memory<T>.Length exceeds int32"))?;
                let (sv, sfe, ev, efe) = read_range_value(ctx, first_arg)?;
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
            let sliced = ctx.heap.alloc_memory(
                mem_type_id,
                is_readonly,
                actual_kind,
                backing,
                offset + rel_start,
                new_len,
            )?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(sliced))))
        }
        ("Slice", 2) => {
            let start = require_arg(args, 0)?.expect_i32("Memory<T>::Slice(int, int)")?;
            let slice_len = require_arg(args, 1)?.expect_i32("Memory<T>::Slice(int, int)")?;
            let Some((rel_start, new_len)) = validate_slice_range(length, start, Some(slice_len))
            else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            ctx.maybe_gc(&roots)?;
            let sliced = ctx.heap.alloc_memory(
                mem_type_id,
                is_readonly,
                actual_kind,
                backing,
                offset + rel_start,
                new_len,
            )?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(sliced))))
        }
        ("CopyTo", 1) => {
            let dst_arg = require_arg(args, 0)?;
            let (_, _, dst_backing, dst_offset, dst_len) =
                read_memory_value(ctx, dst_arg, false, elem_kind)?;
            if length > dst_len {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentException,
                    "Destination is too short.",
                ));
            }
            if length > 0 {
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
                read_memory_value(ctx, dst_arg, false, elem_kind)?;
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
            let text =
                format_memory_to_string(ctx, is_readonly, elem_type, backing, offset, length)?;
            ctx.maybe_gc(&roots)?;
            let str_ref = ctx.heap.alloc_string(text)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                str_ref,
            ))))
        }
        ("Equals", 1) => {
            let other_arg = require_arg(args, 0)?;
            let eq = if let Some(ElementType::Object) = sig.params.first() {
                match other_arg {
                    CoreValue::ObjectRef(r) => match ctx.heap.memory_info(r) {
                        Ok((_, _, _, b2, o2, l2)) => backing == b2 && offset == o2 && length == l2,
                        Err(_) => false,
                    },
                    _ => false,
                }
            } else {
                let (_, _, b2, o2, l2) = read_memory_value(ctx, other_arg, is_readonly, elem_kind)?;
                backing == b2 && offset == o2 && length == l2
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                eq,
            )))))
        }
        ("GetHashCode", 0) => {
            let h = hash_memory_view(backing, offset, length);
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(h))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

#[allow(clippy::cast_possible_truncation)]
pub(crate) const fn hash_memory_view(backing: SpanBacking, offset: usize, length: usize) -> i32 {
    let b_hash: u32 = match backing {
        SpanBacking::Empty => 0,
        SpanBacking::Array(r) | SpanBacking::String(r) => r.order_key() as u32,
    };
    b_hash
        .wrapping_mul(31)
        .wrapping_add(offset as u32)
        .wrapping_mul(31)
        .wrapping_add(length as u32)
        .cast_signed()
}

/// Formats a `HeapObject::Memory` according to `.NET 10` `Memory<T>.ToString()` /
/// `ReadOnlyMemory<T>.ToString()` semantics (returning the exact UTF-16 substring for
/// `Memory<char>` / `ReadOnlyMemory<char>`, and `"System.[ReadOnly]Memory<T>[len]"` otherwise).
pub(crate) fn format_memory_to_string(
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
            "System.ReadOnlyMemory"
        } else {
            "System.Memory"
        };
        let elem_name = format_elem_type_for_span(ctx, elem_type);
        Ok(format!("{prefix}<{elem_name}>[{length}]"))
    }
}

/// Dispatches `newobj System.ArraySegment<T>..ctor(...)`.
///
/// # Errors
///
/// Returns a [`ForgeError`] if arguments mismatch or heap allocation fails.
pub fn dispatch_array_segment_newobj(
    ctx: &mut CoreLibContext<'_>,
    seg_type_id: TypeId,
    elem_kind: ArrayElementKind,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(None, args);
    match sig.params.len() {
        1 => {
            let CoreValue::ObjectRef(arr_ref) = require_arg(args, 0)? else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            };
            let (actual_kind, len) = ctx.heap.array_info(arr_ref)?;
            ctx.maybe_gc(&roots)?;
            let r =
                ctx.heap
                    .alloc_array_segment(seg_type_id, actual_kind, Some(arr_ref), 0, len)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        3 => {
            let CoreValue::ObjectRef(arr_ref) = require_arg(args, 0)? else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            };
            let start = require_arg(args, 1)?.expect_i32("ArraySegment<T>..ctor(T[], int, int)")?;
            let count = require_arg(args, 2)?.expect_i32("ArraySegment<T>..ctor(T[], int, int)")?;
            let (actual_kind, arr_len) = ctx.heap.array_info(arr_ref)?;
            let Some((off, cnt)) = validate_slice_range(arr_len, start, Some(count)) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            ctx.maybe_gc(&roots)?;
            let r =
                ctx.heap
                    .alloc_array_segment(seg_type_id, actual_kind, Some(arr_ref), off, cnt)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        _ => {
            let _ = elem_kind;
            Ok(CoreLibOutcome::NotHandled)
        }
    }
}

/// Dispatches static methods on `System.ArraySegment<T>` (`get_Empty`, `op_Implicit`).
///
/// # Errors
///
/// Returns a [`ForgeError`] if arguments mismatch or heap allocation fails.
pub fn dispatch_array_segment_static(
    ctx: &mut CoreLibContext<'_>,
    seg_type_id: TypeId,
    elem_kind: ArrayElementKind,
    method_name: &str,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(None, args);
    match (method_name, sig.params.len()) {
        ("get_Empty", 0) => {
            ctx.maybe_gc(&roots)?;
            let empty_arr = ctx.heap.alloc_array(elem_kind, 0)?;
            let r = ctx
                .heap
                .alloc_array_segment(seg_type_id, elem_kind, Some(empty_arr), 0, 0)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("op_Implicit", 1) => match require_arg(args, 0)? {
            CoreValue::Null => {
                ctx.maybe_gc(&roots)?;
                let r = ctx
                    .heap
                    .alloc_array_segment(seg_type_id, elem_kind, None, 0, 0)?;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
            }
            CoreValue::ObjectRef(arr_ref) => {
                let (actual_kind, len) = ctx.heap.array_info(arr_ref)?;
                ctx.maybe_gc(&roots)?;
                let r = ctx.heap.alloc_array_segment(
                    seg_type_id,
                    actual_kind,
                    Some(arr_ref),
                    0,
                    len,
                )?;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
            }
            other => Err(ForgeError::runtime(
                509,
                format!("ArraySegment<T>.op_Implicit expected T[], found {other}"),
            )),
        },
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

/// Dispatches instance methods on `System.ArraySegment<T>`.
///
/// # Errors
///
/// Returns a [`ForgeError`] if arguments mismatch or heap operations fail.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub fn dispatch_array_segment_instance(
    ctx: &mut CoreLibContext<'_>,
    seg_type_id: TypeId,
    elem_type: &ElementType,
    elem_kind: ArrayElementKind,
    method_name: &str,
    sig: &MethodSig,
    receiver: CoreValue,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    if method_name == ".ctor" {
        let target = receiver.expect_byref("ArraySegment<T>..ctor")?;
        let outcome = dispatch_array_segment_newobj(ctx, seg_type_id, elem_kind, sig, args)?;
        return match outcome {
            CoreLibOutcome::Returned(Some(val)) => {
                ctx.store_byref(target, val)?;
                Ok(CoreLibOutcome::Returned(None))
            }
            other => Ok(other),
        };
    }

    let resolved = match receiver {
        CoreValue::ByRef(t) => ctx.load_byref(t)?,
        o => o,
    };
    let (actual_kind, arr_opt, offset, count) = match resolved {
        CoreValue::Null => (elem_kind, None, 0, 0),
        CoreValue::ObjectRef(seg_ref) => {
            let (_, kind, arr_opt, off, cnt) = ctx.heap.array_segment_info(seg_ref)?;
            (kind, arr_opt, off, cnt)
        }
        other => {
            return Err(ForgeError::runtime(
                509,
                format!("ArraySegment<T>::{method_name} expected ArraySegment<T>, found {other}"),
            ));
        }
    };
    let roots = collect_roots(Some(receiver), args);

    match (method_name, sig.params.len()) {
        ("get_Array", 0) => Ok(CoreLibOutcome::Returned(Some(
            arr_opt.map_or(CoreValue::Null, CoreValue::ObjectRef),
        ))),
        ("get_Offset", 0) => Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(
            i32::try_from(offset).unwrap_or(i32::MAX),
        )))),
        ("get_Count", 0) => Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(
            i32::try_from(count).unwrap_or(i32::MAX),
        )))),
        ("get_Item", 1) => {
            let Some(arr_ref) = arr_opt else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::InvalidOperationException,
                ));
            };
            let idx = require_arg(args, 0)?.expect_i32("ArraySegment<T>::get_Item")?;
            let Ok(idx_u) = usize::try_from(idx) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            if idx_u >= count {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            }
            let (_, mv) = ctx.heap.get_array_element(arr_ref, offset + idx_u)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::from_managed(mv))))
        }
        ("set_Item", 2) => {
            let Some(arr_ref) = arr_opt else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::InvalidOperationException,
                ));
            };
            let idx = require_arg(args, 0)?.expect_i32("ArraySegment<T>::set_Item")?;
            let Ok(idx_u) = usize::try_from(idx) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            if idx_u >= count {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            }
            let mv = require_arg(args, 1)?.into_managed(elem_type)?;
            ctx.heap.set_array_element(arr_ref, offset + idx_u, mv)?;
            Ok(CoreLibOutcome::Returned(None))
        }
        ("Slice", 1) => {
            let Some(arr_ref) = arr_opt else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::InvalidOperationException,
                ));
            };
            let start = require_arg(args, 0)?.expect_i32("ArraySegment<T>::Slice(int)")?;
            let Some((rel, new_cnt)) = validate_slice_range(count, start, None) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_array_segment(
                seg_type_id,
                actual_kind,
                Some(arr_ref),
                offset + rel,
                new_cnt,
            )?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("Slice", 2) => {
            let Some(arr_ref) = arr_opt else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::InvalidOperationException,
                ));
            };
            let start = require_arg(args, 0)?.expect_i32("ArraySegment<T>::Slice(int, int)")?;
            let slice_cnt = require_arg(args, 1)?.expect_i32("ArraySegment<T>::Slice(int, int)")?;
            let Some((rel, new_cnt)) = validate_slice_range(count, start, Some(slice_cnt)) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_array_segment(
                seg_type_id,
                actual_kind,
                Some(arr_ref),
                offset + rel,
                new_cnt,
            )?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("ToArray", 0) => {
            let backing = arr_opt.map_or(SpanBacking::Empty, SpanBacking::Array);
            let elements = snapshot_span_elements(ctx.heap, backing, offset, count)?;
            ctx.maybe_gc(&roots)?;
            let arr = ctx.heap.alloc_array_with_elements(actual_kind, elements)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(arr))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

/// Computes `(bucket_index, bucket_length)` for `ArrayPool<T>` using `.NET` power-of-2
/// bucket sizing starting at 16 (`16, 32, 64, 128, ...`).
fn array_pool_bucket_for_length(min_len: usize) -> Option<(usize, usize)> {
    if min_len == 0 || min_len > MAX_POOLED_ARRAY_LEN {
        return None;
    }
    let bucket_len = min_len.max(16).next_power_of_two();
    if bucket_len > MAX_POOLED_ARRAY_LEN {
        return None;
    }
    let bucket_idx = (bucket_len / 16).trailing_zeros() as usize;
    Some((bucket_idx, bucket_len))
}

/// Returns the exact bucket index for a returned array length (only power-of-2 lengths >= 16).
fn array_pool_exact_bucket(arr_len: usize) -> Option<usize> {
    if !(16..=MAX_POOLED_ARRAY_LEN).contains(&arr_len) || !arr_len.is_power_of_two() {
        return None;
    }
    Some((arr_len / 16).trailing_zeros() as usize)
}

/// Clears every element of `arr_ref` back to `default(T)`.
fn clear_managed_array(heap: &mut GcHeap, arr_ref: GcRef) -> Result<()> {
    let (elem_kind, len) = heap.array_info(arr_ref)?;
    let def = elem_kind.default_value();
    for idx in 0..len {
        heap.set_array_element(arr_ref, idx, def)?;
    }
    Ok(())
}

/// Dispatches instance methods on `System.Buffers.ArrayPool<T>` (`Rent`, `Return`).
///
/// # Errors
///
/// Returns a [`ForgeError`] if arguments mismatch or heap operations fail.
pub fn dispatch_array_pool_instance(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    receiver: CoreValue,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let CoreValue::ObjectRef(pool_ref) = receiver else {
        if receiver == CoreValue::Null {
            return Ok(CoreLibOutcome::throw(
                BuiltInExceptionKind::NullReferenceException,
            ));
        }
        return Err(ForgeError::runtime(
            509,
            format!("ArrayPool<T>::{method_name} requires pool receiver, found {receiver}"),
        ));
    };
    let roots = collect_roots(Some(receiver), args);

    match (method_name, sig.params.len()) {
        ("Rent", 1) => {
            let min_len_i32 = require_arg(args, 0)?.expect_i32("ArrayPool<T>::Rent(int)")?;
            let Ok(min_len) = usize::try_from(min_len_i32) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            let (elem_kind, _) = ctx.heap.array_pool_mut(pool_ref)?;
            if min_len == 0 {
                ctx.maybe_gc(&roots)?;
                let empty = ctx.heap.alloc_array(elem_kind, 0)?;
                return Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(empty))));
            }
            if let Some((bucket_idx, bucket_len)) = array_pool_bucket_for_length(min_len) {
                let reused = {
                    let (_, buckets) = ctx.heap.array_pool_mut(pool_ref)?;
                    buckets.get_mut(bucket_idx).and_then(Vec::pop)
                };
                if let Some(arr_ref) = reused {
                    return Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                        arr_ref,
                    ))));
                }
                ctx.maybe_gc(&roots)?;
                let fresh = ctx.heap.alloc_array(elem_kind, bucket_len)?;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(fresh))))
            } else {
                if min_len > MAX_POOLED_ARRAY_LEN {
                    return Ok(CoreLibOutcome::throw(
                        BuiltInExceptionKind::ArgumentOutOfRangeException,
                    ));
                }
                ctx.maybe_gc(&roots)?;
                let fresh = ctx.heap.alloc_array(elem_kind, min_len)?;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(fresh))))
            }
        }
        ("Return", 1 | 2) => {
            let arr_arg = require_arg(args, 0)?;
            let CoreValue::ObjectRef(arr_ref) = arr_arg else {
                if arr_arg == CoreValue::Null {
                    return Ok(CoreLibOutcome::throw(
                        BuiltInExceptionKind::ArgumentNullException,
                    ));
                }
                return Err(ForgeError::runtime(
                    509,
                    format!("ArrayPool<T>::Return expected T[], found {arr_arg}"),
                ));
            };
            let clear_array = if sig.params.len() == 2 {
                require_arg(args, 1)?.expect_i32("ArrayPool<T>::Return(T[], bool)")? != 0
            } else {
                false
            };
            let (_, arr_len) = ctx.heap.array_info(arr_ref)?;
            if arr_len == 0 {
                return Ok(CoreLibOutcome::Returned(None));
            }
            if clear_array {
                clear_managed_array(ctx.heap, arr_ref)?;
            }
            if let Some(bucket_idx) = array_pool_exact_bucket(arr_len) {
                let (_, buckets) = ctx.heap.array_pool_mut(pool_ref)?;
                if buckets.len() <= bucket_idx {
                    buckets.resize_with(bucket_idx + 1, Vec::new);
                }
                let bucket = &mut buckets[bucket_idx];
                if bucket.len() < MAX_ARRAYS_PER_BUCKET && !bucket.contains(&arr_ref) {
                    bucket.push(arr_ref);
                }
            }
            Ok(CoreLibOutcome::Returned(None))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}
