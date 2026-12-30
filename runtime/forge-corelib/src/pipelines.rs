//! Pure-safe `System.IO.Pipelines` (`Pipe`, `PipeOptions`, `PipeWriter`, `PipeReader`,
//! `ReadResult`, `FlushResult`), `System.Buffers.ReadOnlySequence<T>`,
//! `System.Buffers.BuffersExtensions`, and `System.SequencePosition` intrinsics
//! (`#![forbid(unsafe_code)]`).
//!
//! Async task settlement (`FlushAsync`, `WriteAsync`, `ReadAsync`, `AdvanceTo` wakeup,
//! `Complete` wakeup) is coordinated with `forge-interpreter`'s `async_runtime` module
//! while all GC-traced state lives on [`forge_gc::GcHeap`].

use forge_eh::BuiltInExceptionKind;
use forge_foundation::{ForgeError, Result};
use forge_gc::{
    ArrayElementKind, ArrayStorage, GcHeap, GcRef, HeapObject, ManagedValue, SpanBacking, TypeId,
};
use forge_metadata::{ElementType, MethodSig};

use crate::span::snapshot_span_elements;
use crate::{CoreLibContext, CoreLibOutcome, CoreValue, collect_roots, require_arg};

/// Default `.NET 10` `PipeOptions.PauseWriterThreshold` (64 KiB).
pub const DEFAULT_PAUSE_WRITER_THRESHOLD: i64 = 65_536;
/// Default `.NET 10` `PipeOptions.ResumeWriterThreshold` (32 KiB).
pub const DEFAULT_RESUME_WRITER_THRESHOLD: i64 = 32_768;
/// Default `.NET 10` `PipeOptions.MinimumSegmentSize` (4 KiB).
pub const DEFAULT_MINIMUM_SEGMENT_SIZE: i32 = 4_096;

/// Extracts `(object, integer)` from a `System.SequencePosition` [`CoreValue`].
fn read_sequence_position(
    ctx: &CoreLibContext<'_>,
    val: CoreValue,
) -> Result<(Option<GcRef>, i32)> {
    let resolved = match val {
        CoreValue::ByRef(t) => ctx.load_byref(t)?,
        other => other,
    };
    read_sequence_position_heap(ctx.heap, resolved)
}

/// Extracts `(object, integer)` from a resolved `System.SequencePosition` value using `heap`.
///
/// # Errors
///
/// Returns a [`ForgeError`] if `val` is neither `Null` nor a [`HeapObject::SequencePosition`].
pub fn read_sequence_position_heap(heap: &GcHeap, val: CoreValue) -> Result<(Option<GcRef>, i32)> {
    match val {
        CoreValue::Null => Ok((None, 0)),
        CoreValue::ObjectRef(r) => match heap.get(r)? {
            HeapObject::SequencePosition { object, integer } => Ok((*object, *integer)),
            other => Err(ForgeError::runtime(
                506,
                format!(
                    "expected System.SequencePosition, found {}",
                    other.runtime_type_id()
                ),
            )),
        },
        other => Err(ForgeError::runtime(
            509,
            format!("expected System.SequencePosition, found {other}"),
        )),
    }
}

/// Extracts `(element_kind, data_array_opt, start, length)` from a `ReadOnlySequence<T>`.
fn read_readonly_sequence(
    ctx: &CoreLibContext<'_>,
    val: CoreValue,
    default_kind: ArrayElementKind,
) -> Result<(ArrayElementKind, Option<GcRef>, usize, usize)> {
    let resolved = match val {
        CoreValue::ByRef(t) => ctx.load_byref(t)?,
        other => other,
    };
    match resolved {
        CoreValue::Null => Ok((default_kind, None, 0, 0)),
        CoreValue::ObjectRef(r) => match ctx.heap.get(r)? {
            HeapObject::ReadOnlySequence {
                element_kind,
                data,
                start,
                length,
                ..
            } => Ok((*element_kind, *data, *start, *length)),
            other => Err(ForgeError::runtime(
                506,
                format!(
                    "expected System.Buffers.ReadOnlySequence<T>, found {}",
                    other.runtime_type_id()
                ),
            )),
        },
        other => Err(ForgeError::runtime(
            509,
            format!("expected System.Buffers.ReadOnlySequence<T>, found {other}"),
        )),
    }
}

/// Reads the raw bytes of a `ReadOnlySequence<byte>` handle (used by `Encoding.GetString`
/// and `BuffersExtensions`).
///
/// # Errors
///
/// Returns a [`ForgeError`] if `seq_ref` is invalid or does not hold a byte sequence.
pub(crate) fn snapshot_readonly_sequence_bytes(heap: &GcHeap, seq_ref: GcRef) -> Result<Vec<u8>> {
    let (data_opt, start, length) = match heap.get(seq_ref)? {
        HeapObject::ReadOnlySequence {
            data,
            start,
            length,
            ..
        } => (*data, *start, *length),
        other => {
            return Err(ForgeError::runtime(
                506,
                format!(
                    "expected ReadOnlySequence<byte>, found {}",
                    other.runtime_type_id()
                ),
            ));
        }
    };
    if length == 0 {
        return Ok(Vec::new());
    }
    let Some(arr_ref) = data_opt else {
        return Ok(Vec::new());
    };
    match heap.get(arr_ref)? {
        HeapObject::Array { elements, .. } => {
            let end = start.saturating_add(length).min(elements.len());
            if let Some(bytes) = elements.as_u8_slice() {
                Ok(bytes[start.min(end)..end].to_vec())
            } else {
                let mut out = Vec::with_capacity(end.saturating_sub(start));
                for mv in elements.slice_to_managed_vec(start, end) {
                    let b = match mv {
                        ManagedValue::I32(v) => v.to_le_bytes()[0],
                        _ => 0,
                    };
                    out.push(b);
                }
                Ok(out)
            }
        }
        other => Err(ForgeError::runtime(
            506,
            format!(
                "expected byte[] backing ReadOnlySequence, found {}",
                other.runtime_type_id()
            ),
        )),
    }
}

/// Extracts raw bytes from a `ReadOnlyMemory<byte>` or `Memory<byte>` [`CoreValue`].
///
/// # Errors
///
/// Returns a [`ForgeError`] if `val` is not a valid byte memory handle.
pub fn extract_memory_bytes_heap(heap: &GcHeap, val: CoreValue) -> Result<Vec<u8>> {
    match val {
        CoreValue::Null => Ok(Vec::new()),
        CoreValue::ObjectRef(mem_ref) => {
            let (_, _, _, backing, offset, length) = heap.memory_info(mem_ref)?;
            if length == 0 {
                return Ok(Vec::new());
            }
            match backing {
                SpanBacking::Empty => Ok(Vec::new()),
                SpanBacking::Array(arr_ref) => match heap.get(arr_ref)? {
                    HeapObject::Array { elements, .. } => {
                        let end = offset.saturating_add(length).min(elements.len());
                        if let Some(slice) = elements.as_u8_slice() {
                            Ok(slice[offset.min(end)..end].to_vec())
                        } else {
                            let mut out = Vec::with_capacity(end.saturating_sub(offset));
                            for mv in elements.slice_to_managed_vec(offset, end) {
                                let b = match mv {
                                    ManagedValue::I32(v) => v.to_le_bytes()[0],
                                    _ => 0,
                                };
                                out.push(b);
                            }
                            Ok(out)
                        }
                    }
                    other => Err(ForgeError::runtime(
                        506,
                        format!(
                            "expected byte[] backing ReadOnlyMemory<byte>, found {}",
                            other.runtime_type_id()
                        ),
                    )),
                },
                SpanBacking::String(_) => Err(ForgeError::runtime(
                    509,
                    "ReadOnlyMemory<byte> cannot be backed by System.String",
                )),
            }
        }
        other => Err(ForgeError::runtime(
            509,
            format!("expected ReadOnlyMemory<byte>, found {other}"),
        )),
    }
}

// ============================================================================
// System.SequencePosition
// ============================================================================

/// Dispatches `newobj` for `System.SequencePosition`.
pub(crate) fn dispatch_sequence_position_ctor(
    ctx: &mut CoreLibContext<'_>,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    if sig.params.len() != 2 {
        return Ok(CoreLibOutcome::NotHandled);
    }
    let obj = match require_arg(args, 0)? {
        CoreValue::Null => None,
        CoreValue::ObjectRef(r) => Some(r),
        other => {
            return Err(ForgeError::runtime(
                509,
                format!("SequencePosition..ctor expected object?, found {other}"),
            ));
        }
    };
    let integer = require_arg(args, 1)?.expect_i32("SequencePosition..ctor(object?, int)")?;
    let roots = collect_roots(None, args);
    ctx.maybe_gc(&roots)?;
    let pos_ref = ctx.heap.alloc_sequence_position(obj, integer)?;
    Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
        pos_ref,
    ))))
}

/// Dispatches instance methods on `System.SequencePosition`.
pub(crate) fn dispatch_sequence_position_instance(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    receiver: CoreValue,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    if method_name == ".ctor" && sig.params.len() == 2 {
        let target = receiver.expect_byref("SequencePosition..ctor")?;
        let outcome = dispatch_sequence_position_ctor(ctx, sig, args)?;
        return match outcome {
            CoreLibOutcome::Returned(Some(val)) => {
                ctx.store_byref(target, val)?;
                Ok(CoreLibOutcome::Returned(None))
            }
            other => Ok(other),
        };
    }

    let (obj, integer) = read_sequence_position(ctx, receiver)?;
    match (method_name, sig.params.len()) {
        ("GetObject", 0) => Ok(CoreLibOutcome::Returned(Some(
            obj.map_or(CoreValue::Null, CoreValue::ObjectRef),
        ))),
        ("GetInteger", 0) => Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(integer)))),
        ("Equals", 1) => {
            let other_val = require_arg(args, 0)?;
            let eq = match other_val {
                CoreValue::Null => obj.is_none() && integer == 0,
                CoreValue::ObjectRef(r) => match ctx.heap.get(r)? {
                    HeapObject::SequencePosition {
                        object: o2,
                        integer: i2,
                    } => obj == *o2 && integer == *i2,
                    _ => false,
                },
                _ => false,
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                eq,
            )))))
        }
        ("GetHashCode", 0) => {
            let obj_hash = obj.map_or(0u64, GcRef::order_key);
            let folded = (obj_hash ^ (obj_hash >> 32)).to_le_bytes();
            let obj_i32 = i32::from_le_bytes([folded[0], folded[1], folded[2], folded[3]]);
            let combined = obj_i32 ^ integer.wrapping_mul(397);
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(combined))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

// ============================================================================
// System.Buffers.ReadOnlySequence<T> & BuffersExtensions
// ============================================================================

/// Dispatches `newobj` for closed `System.Buffers.ReadOnlySequence<T>`.
///
/// # Errors
///
/// Returns a [`ForgeError`] if arguments mismatch or heap allocation fails.
pub fn dispatch_readonly_sequence_newobj(
    ctx: &mut CoreLibContext<'_>,
    seq_type_id: TypeId,
    elem_kind: ArrayElementKind,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(None, args);
    match sig.params.as_slice() {
        [ElementType::SzArray(_)] => match require_arg(args, 0)? {
            CoreValue::Null => {
                ctx.maybe_gc(&roots)?;
                let r = ctx
                    .heap
                    .alloc_readonly_sequence(seq_type_id, elem_kind, None, 0, 0)?;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
            }
            CoreValue::ObjectRef(arr_ref) => {
                let (actual_kind, len) = ctx.heap.array_info(arr_ref)?;
                ctx.maybe_gc(&roots)?;
                let r = ctx.heap.alloc_readonly_sequence(
                    seq_type_id,
                    actual_kind,
                    Some(arr_ref),
                    0,
                    len,
                )?;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
            }
            other => Err(ForgeError::runtime(
                509,
                format!("ReadOnlySequence<T>..ctor(T[]) expected array, found {other}"),
            )),
        },
        [ElementType::SzArray(_), ElementType::I4, ElementType::I4] => {
            let arr_val = require_arg(args, 0)?;
            let start = require_arg(args, 1)?.expect_i32("ReadOnlySequence<T>..ctor")?;
            let length = require_arg(args, 2)?.expect_i32("ReadOnlySequence<T>..ctor")?;
            match arr_val {
                CoreValue::Null => {
                    if start != 0 || length != 0 {
                        return Ok(CoreLibOutcome::throw(
                            BuiltInExceptionKind::ArgumentOutOfRangeException,
                        ));
                    }
                    ctx.maybe_gc(&roots)?;
                    let r = ctx
                        .heap
                        .alloc_readonly_sequence(seq_type_id, elem_kind, None, 0, 0)?;
                    Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
                }
                CoreValue::ObjectRef(arr_ref) => {
                    let (actual_kind, arr_len) = ctx.heap.array_info(arr_ref)?;
                    let (Ok(s), Ok(l)) = (usize::try_from(start), usize::try_from(length)) else {
                        return Ok(CoreLibOutcome::throw(
                            BuiltInExceptionKind::ArgumentOutOfRangeException,
                        ));
                    };
                    if s.checked_add(l).is_none_or(|end| end > arr_len) {
                        return Ok(CoreLibOutcome::throw(
                            BuiltInExceptionKind::ArgumentOutOfRangeException,
                        ));
                    }
                    ctx.maybe_gc(&roots)?;
                    let r = ctx.heap.alloc_readonly_sequence(
                        seq_type_id,
                        actual_kind,
                        Some(arr_ref),
                        s,
                        l,
                    )?;
                    Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
                }
                other => Err(ForgeError::runtime(
                    509,
                    format!("ReadOnlySequence<T>..ctor expected array, found {other}"),
                )),
            }
        }
        [ElementType::GenericInst { .. }] => {
            // `new ReadOnlySequence<T>(ReadOnlyMemory<T>)`
            let mem_val = require_arg(args, 0)?;
            let (_, actual_kind, backing, offset, length) =
                crate::memory::read_memory_value(ctx, mem_val, true, elem_kind)?;
            let data = match backing {
                SpanBacking::Empty => None,
                SpanBacking::Array(r) => Some(r),
                SpanBacking::String(_) => {
                    return Ok(CoreLibOutcome::throw(
                        BuiltInExceptionKind::NotSupportedException,
                    ));
                }
            };
            ctx.maybe_gc(&roots)?;
            let r =
                ctx.heap
                    .alloc_readonly_sequence(seq_type_id, actual_kind, data, offset, length)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

/// Dispatches instance methods on closed `System.Buffers.ReadOnlySequence<T>`.
///
/// # Errors
///
/// Returns a [`ForgeError`] if arguments mismatch or heap allocation fails.
#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
pub fn dispatch_readonly_sequence_instance(
    ctx: &mut CoreLibContext<'_>,
    seq_type_id: TypeId,
    ro_mem_type_id: TypeId,
    ro_span_type_id: TypeId,
    elem_kind: ArrayElementKind,
    method_name: &str,
    sig: &MethodSig,
    receiver: CoreValue,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(Some(receiver), args);
    if method_name == ".ctor" {
        let target = receiver.expect_byref("ReadOnlySequence<T>..ctor")?;
        let outcome = dispatch_readonly_sequence_newobj(ctx, seq_type_id, elem_kind, sig, args)?;
        return match outcome {
            CoreLibOutcome::Returned(Some(val)) => {
                ctx.store_byref(target, val)?;
                Ok(CoreLibOutcome::Returned(None))
            }
            other => Ok(other),
        };
    }

    let (actual_kind, data_opt, start, length) = read_readonly_sequence(ctx, receiver, elem_kind)?;
    let end_abs = start.saturating_add(length);

    let resolve_pos_in_seq = |ctx: &CoreLibContext<'_>, val: CoreValue| -> Result<Option<usize>> {
        let (pos_obj, pos_int) = read_sequence_position(ctx, val)?;
        let Ok(abs) = usize::try_from(pos_int) else {
            return Ok(None);
        };
        if length == 0 && pos_obj.is_none() && abs == 0 {
            return Ok(Some(start));
        }
        if pos_obj != data_opt {
            return Ok(None);
        }
        if abs < start || abs > end_abs {
            return Ok(None);
        }
        Ok(Some(abs))
    };

    match (method_name, sig.params.as_slice()) {
        ("get_Length", []) => Ok(CoreLibOutcome::Returned(Some(CoreValue::I64(
            i64::try_from(length).unwrap_or(i64::MAX),
        )))),
        ("get_IsEmpty", []) => Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
            length == 0,
        ))))),
        ("get_IsSingleSegment", []) => Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(1)))),
        ("get_Start", []) => {
            ctx.maybe_gc(&roots)?;
            let pos = ctx
                .heap
                .alloc_sequence_position(data_opt, i32::try_from(start).unwrap_or(i32::MAX))?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(pos))))
        }
        ("get_End", []) => {
            ctx.maybe_gc(&roots)?;
            let pos = ctx
                .heap
                .alloc_sequence_position(data_opt, i32::try_from(end_abs).unwrap_or(i32::MAX))?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(pos))))
        }
        ("get_First", []) => {
            let backing = data_opt.map_or(SpanBacking::Empty, SpanBacking::Array);
            ctx.maybe_gc(&roots)?;
            let mem =
                ctx.heap
                    .alloc_memory(ro_mem_type_id, true, actual_kind, backing, start, length)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(mem))))
        }
        ("get_FirstSpan", []) => {
            let backing = data_opt.map_or(SpanBacking::Empty, SpanBacking::Array);
            ctx.maybe_gc(&roots)?;
            let sp =
                ctx.heap
                    .alloc_span(ro_span_type_id, true, actual_kind, backing, start, length)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(sp))))
        }
        ("GetPosition", [ElementType::I8]) => {
            let offset = require_arg(args, 0)?.expect_i64("ReadOnlySequence.GetPosition(long)")?;
            let Ok(off) = usize::try_from(offset) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            if off > length {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            }
            let target_abs = start + off;
            ctx.maybe_gc(&roots)?;
            let pos = ctx
                .heap
                .alloc_sequence_position(data_opt, i32::try_from(target_abs).unwrap_or(i32::MAX))?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(pos))))
        }
        ("GetPosition", [ElementType::I8, _]) => {
            let offset = require_arg(args, 0)?
                .expect_i64("ReadOnlySequence.GetPosition(long, SequencePosition)")?;
            let Some(origin_abs) = resolve_pos_in_seq(ctx, require_arg(args, 1)?)? else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            let Ok(off) = usize::try_from(offset) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            let Some(target_abs) = origin_abs.checked_add(off) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            if target_abs > end_abs {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            }
            ctx.maybe_gc(&roots)?;
            let pos = ctx
                .heap
                .alloc_sequence_position(data_opt, i32::try_from(target_abs).unwrap_or(i32::MAX))?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(pos))))
        }
        ("Slice", [ElementType::I8 | ElementType::I4]) => {
            let off_i64 = match require_arg(args, 0)? {
                CoreValue::I64(v) => v,
                CoreValue::I32(v) => i64::from(v),
                other => {
                    return Err(ForgeError::runtime(
                        509,
                        format!("ReadOnlySequence.Slice expected integer start, found {other}"),
                    ));
                }
            };
            let Ok(off) = usize::try_from(off_i64) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            if off > length {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            }
            ctx.maybe_gc(&roots)?;
            let sliced = ctx.heap.alloc_readonly_sequence(
                seq_type_id,
                actual_kind,
                data_opt,
                start + off,
                length - off,
            )?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(sliced))))
        }
        ("Slice", [_]) => {
            // `Slice(SequencePosition start)`
            let Some(s_abs) = resolve_pos_in_seq(ctx, require_arg(args, 0)?)? else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            ctx.maybe_gc(&roots)?;
            let sliced = ctx.heap.alloc_readonly_sequence(
                seq_type_id,
                actual_kind,
                data_opt,
                s_abs,
                end_abs - s_abs,
            )?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(sliced))))
        }
        ("Slice", [p0, p1]) => {
            let s_abs = match p0 {
                ElementType::I8 | ElementType::I4 => {
                    let off_i64 = match require_arg(args, 0)? {
                        CoreValue::I64(v) => v,
                        CoreValue::I32(v) => i64::from(v),
                        other => {
                            return Err(ForgeError::runtime(
                                509,
                                format!("ReadOnlySequence.Slice expected start, found {other}"),
                            ));
                        }
                    };
                    let Ok(off) = usize::try_from(off_i64) else {
                        return Ok(CoreLibOutcome::throw(
                            BuiltInExceptionKind::ArgumentOutOfRangeException,
                        ));
                    };
                    if off > length {
                        return Ok(CoreLibOutcome::throw(
                            BuiltInExceptionKind::ArgumentOutOfRangeException,
                        ));
                    }
                    start + off
                }
                _ => {
                    let Some(abs) = resolve_pos_in_seq(ctx, require_arg(args, 0)?)? else {
                        return Ok(CoreLibOutcome::throw(
                            BuiltInExceptionKind::ArgumentOutOfRangeException,
                        ));
                    };
                    abs
                }
            };
            let new_len = match p1 {
                ElementType::I8 | ElementType::I4 => {
                    let len_i64 = match require_arg(args, 1)? {
                        CoreValue::I64(v) => v,
                        CoreValue::I32(v) => i64::from(v),
                        other => {
                            return Err(ForgeError::runtime(
                                509,
                                format!("ReadOnlySequence.Slice expected length, found {other}"),
                            ));
                        }
                    };
                    let Ok(l) = usize::try_from(len_i64) else {
                        return Ok(CoreLibOutcome::throw(
                            BuiltInExceptionKind::ArgumentOutOfRangeException,
                        ));
                    };
                    if s_abs.checked_add(l).is_none_or(|e| e > end_abs) {
                        return Ok(CoreLibOutcome::throw(
                            BuiltInExceptionKind::ArgumentOutOfRangeException,
                        ));
                    }
                    l
                }
                _ => {
                    let Some(e_abs) = resolve_pos_in_seq(ctx, require_arg(args, 1)?)? else {
                        return Ok(CoreLibOutcome::throw(
                            BuiltInExceptionKind::ArgumentOutOfRangeException,
                        ));
                    };
                    if e_abs < s_abs {
                        return Ok(CoreLibOutcome::throw(
                            BuiltInExceptionKind::ArgumentOutOfRangeException,
                        ));
                    }
                    e_abs - s_abs
                }
            };
            ctx.maybe_gc(&roots)?;
            let sliced = ctx.heap.alloc_readonly_sequence(
                seq_type_id,
                actual_kind,
                data_opt,
                s_abs,
                new_len,
            )?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(sliced))))
        }
        ("TryGet", [_, _, ElementType::Boolean]) => {
            let pos_target =
                require_arg(args, 0)?.expect_byref("ReadOnlySequence.TryGet(ref pos)")?;
            let mem_target =
                require_arg(args, 1)?.expect_byref("ReadOnlySequence.TryGet(out mem)")?;
            let advance =
                require_arg(args, 2)?.expect_i32("ReadOnlySequence.TryGet(advance)")? != 0;
            let cur_pos = ctx.load_byref(pos_target)?;
            let (pos_obj, pos_int) = read_sequence_position(ctx, cur_pos)?;
            if pos_obj.is_none() || length == 0 {
                ctx.maybe_gc(&roots)?;
                let empty_mem = ctx.heap.alloc_memory(
                    ro_mem_type_id,
                    true,
                    actual_kind,
                    SpanBacking::Empty,
                    0,
                    0,
                )?;
                ctx.store_byref(mem_target, CoreValue::ObjectRef(empty_mem))?;
                return Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(0))));
            }
            let Ok(cur_abs) = usize::try_from(pos_int) else {
                return Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(0))));
            };
            if cur_abs >= end_abs {
                ctx.maybe_gc(&roots)?;
                let empty_mem = ctx.heap.alloc_memory(
                    ro_mem_type_id,
                    true,
                    actual_kind,
                    SpanBacking::Empty,
                    0,
                    0,
                )?;
                ctx.store_byref(mem_target, CoreValue::ObjectRef(empty_mem))?;
                return Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(0))));
            }
            ctx.maybe_gc(&roots)?;
            let mem = ctx.heap.alloc_memory(
                ro_mem_type_id,
                true,
                actual_kind,
                data_opt.map_or(SpanBacking::Empty, SpanBacking::Array),
                cur_abs,
                end_abs - cur_abs,
            )?;
            ctx.store_byref(mem_target, CoreValue::ObjectRef(mem))?;
            if advance {
                let done_pos = ctx.heap.alloc_sequence_position(None, 0)?;
                ctx.store_byref(pos_target, CoreValue::ObjectRef(done_pos))?;
            }
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(1))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

/// Dispatches generic static extension methods on `System.Buffers.BuffersExtensions`:
/// - `ToArray<T>(in ReadOnlySequence<T>)`
/// - `PositionOf<T>(in ReadOnlySequence<T>, T value)` -> `Nullable<SequencePosition>`
/// - `CopyTo<T>(in ReadOnlySequence<T>, Span<T> destination)`
/// - `Write<T>(IBufferWriter<T> writer, ReadOnlySpan<T> value)`
///
/// # Errors
///
/// Returns a [`ForgeError`] if arguments mismatch or heap operations fail.
#[allow(clippy::too_many_lines)]
pub fn dispatch_buffers_extensions_generic(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    elem_ty: &ElementType,
    elem_kind: ArrayElementKind,
    nullable_seq_pos_type_id: TypeId,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(None, args);
    match method_name {
        "ToArray" if args.len() == 1 => {
            let (actual_kind, data_opt, start, length) =
                read_readonly_sequence(ctx, require_arg(args, 0)?, elem_kind)?;
            ctx.maybe_gc(&roots)?;
            let Some(src_arr) = data_opt else {
                let empty = ctx.heap.alloc_array(actual_kind, 0)?;
                return Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(empty))));
            };
            if actual_kind == ArrayElementKind::U8 {
                let bytes = match ctx.heap.get(src_arr)? {
                    HeapObject::Array { elements, .. } => {
                        let end = start.saturating_add(length).min(elements.len());
                        if let Some(s) = elements.as_u8_slice() {
                            s[start.min(end)..end].to_vec()
                        } else {
                            elements
                                .slice_to_managed_vec(start, end)
                                .into_iter()
                                .map(|mv| match mv {
                                    ManagedValue::I32(v) => v.to_le_bytes()[0],
                                    _ => 0,
                                })
                                .collect()
                        }
                    }
                    _ => Vec::new(),
                };
                let dst = ctx
                    .heap
                    .alloc_array_with_storage(ArrayElementKind::U8, ArrayStorage::U8(bytes))?;
                return Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(dst))));
            }
            let elems = match ctx.heap.get(src_arr)? {
                HeapObject::Array { elements, .. } => {
                    let end = start.saturating_add(length).min(elements.len());
                    elements.slice_to_managed_vec(start, end)
                }
                _ => Vec::new(),
            };
            let dst = ctx.heap.alloc_array_with_elements(actual_kind, elems)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(dst))))
        }
        "PositionOf" if args.len() == 2 => {
            let (_, data_opt, start, length) =
                read_readonly_sequence(ctx, require_arg(args, 0)?, elem_kind)?;
            let needle = require_arg(args, 1)?.into_managed(elem_ty)?;
            let found_abs = if length == 0 {
                None
            } else if let Some(src_arr) = data_opt {
                match ctx.heap.get(src_arr)? {
                    HeapObject::Array { elements, .. } => {
                        let end = start.saturating_add(length).min(elements.len());
                        if let (Some(bytes), ManagedValue::I32(v)) =
                            (elements.as_u8_slice(), needle)
                        {
                            let b = v.to_le_bytes()[0];
                            bytes[start.min(end)..end]
                                .iter()
                                .position(|&x| x == b)
                                .map(|rel| start + rel)
                        } else {
                            let slice = elements.slice_to_managed_vec(start, end);
                            slice
                                .iter()
                                .position(|&x| x == needle)
                                .map(|rel| start + rel)
                        }
                    }
                    _ => None,
                }
            } else {
                None
            };
            ctx.maybe_gc(&roots)?;
            let nullable_ref = match found_abs {
                Some(abs) => {
                    let pos_ref = ctx.heap.alloc_sequence_position(
                        data_opt,
                        i32::try_from(abs).unwrap_or(i32::MAX),
                    )?;
                    ctx.heap.alloc_nullable(
                        nullable_seq_pos_type_id,
                        true,
                        ManagedValue::Object(pos_ref),
                    )?
                }
                None => {
                    ctx.heap
                        .alloc_nullable(nullable_seq_pos_type_id, false, ManagedValue::Null)?
                }
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                nullable_ref,
            ))))
        }
        "CopyTo" if args.len() == 2 => {
            let (_, data_opt, start, length) =
                read_readonly_sequence(ctx, require_arg(args, 0)?, elem_kind)?;
            let dst_val = require_arg(args, 1)?;
            let dst_resolved = match dst_val {
                CoreValue::ByRef(t) => ctx.load_byref(t)?,
                other => other,
            };
            let (dst_backing, dst_offset, dst_len) = match dst_resolved {
                CoreValue::Null => (SpanBacking::Empty, 0, 0),
                CoreValue::ObjectRef(r) => {
                    let (_, _, _, b, off, len) = ctx.heap.span_info(r)?;
                    (b, off, len)
                }
                other => {
                    return Err(ForgeError::runtime(
                        509,
                        format!("BuffersExtensions.CopyTo expected Span<T>, found {other}"),
                    ));
                }
            };
            if length > dst_len {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                    "Destination span is too short.",
                ));
            }
            if length > 0
                && let Some(src_arr) = data_opt
            {
                let elems = match ctx.heap.get(src_arr)? {
                    HeapObject::Array { elements, .. } => {
                        elements.slice_to_managed_vec(start, start + length)
                    }
                    _ => Vec::new(),
                };
                if let SpanBacking::Array(dst_arr) = dst_backing {
                    for (i, mv) in elems.into_iter().enumerate() {
                        ctx.heap.set_array_element(dst_arr, dst_offset + i, mv)?;
                    }
                }
            }
            Ok(CoreLibOutcome::Returned(None))
        }
        "Write" if args.len() == 2 => {
            let writer_val = require_arg(args, 0)?;
            let span_val = require_arg(args, 1)?;
            let CoreValue::ObjectRef(writer_ref) = writer_val else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentNullException,
                    "Value cannot be null. (Parameter 'writer')",
                ));
            };
            let pipe_ref = match ctx.heap.get(writer_ref)? {
                HeapObject::PipeWriter { pipe } => *pipe,
                other => {
                    return Err(ForgeError::runtime(
                        506,
                        format!(
                            "BuffersExtensions.Write expected PipeWriter, found {}",
                            other.runtime_type_id()
                        ),
                    ));
                }
            };
            let span_resolved = match span_val {
                CoreValue::ByRef(t) => ctx.load_byref(t)?,
                other => other,
            };
            let bytes: Vec<u8> = match span_resolved {
                CoreValue::Null => Vec::new(),
                CoreValue::ObjectRef(sp_ref) => {
                    let (_, _, _, backing, offset, length) = ctx.heap.span_info(sp_ref)?;
                    snapshot_span_elements(ctx.heap, backing, offset, length)?
                        .into_iter()
                        .map(|mv| match mv {
                            ManagedValue::I32(v) => v.to_le_bytes()[0],
                            _ => 0,
                        })
                        .collect()
                }
                other => {
                    return Err(ForgeError::runtime(
                        509,
                        format!(
                            "BuffersExtensions.Write expected ReadOnlySpan<byte>, found {other}"
                        ),
                    ));
                }
            };
            let max_temp = ctx.resource_limits().max_temp_alloc_bytes;
            if let Err(outcome) =
                append_bytes_to_pipe_uncommitted(ctx.heap, pipe_ref, &bytes, max_temp)?
            {
                return Ok(outcome);
            }
            Ok(CoreLibOutcome::Returned(None))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

// ============================================================================
// System.IO.Pipelines: PipeOptions, Pipe, PipeWriter (sync), ReadResult, FlushResult
// ============================================================================

/// Validates and normalizes `PipeOptions` thresholds according to `.NET 10` rules,
/// clamping internal allocations to `max_temp_alloc_bytes`.
fn normalize_pipe_options(
    pause_raw: i64,
    resume_raw: i64,
    min_seg_raw: i32,
) -> core::result::Result<(i64, i64, i32), CoreLibOutcome> {
    if pause_raw < -1 {
        return Err(CoreLibOutcome::throw_with_message(
            BuiltInExceptionKind::ArgumentOutOfRangeException,
            "Specified argument was out of the range of valid values. (Parameter 'pauseWriterThreshold')",
        ));
    }
    if resume_raw < -1 {
        return Err(CoreLibOutcome::throw_with_message(
            BuiltInExceptionKind::ArgumentOutOfRangeException,
            "Specified argument was out of the range of valid values. (Parameter 'resumeWriterThreshold')",
        ));
    }
    let pause = if pause_raw == -1 {
        DEFAULT_PAUSE_WRITER_THRESHOLD
    } else {
        pause_raw
    };
    let resume = if resume_raw == -1 {
        if pause == DEFAULT_PAUSE_WRITER_THRESHOLD {
            DEFAULT_RESUME_WRITER_THRESHOLD
        } else {
            pause / 2
        }
    } else {
        resume_raw
    };
    if pause > 0 && resume > pause {
        return Err(CoreLibOutcome::throw_with_message(
            BuiltInExceptionKind::ArgumentOutOfRangeException,
            "resumeWriterThreshold must be less than or equal to pauseWriterThreshold.",
        ));
    }
    let min_seg = if min_seg_raw <= 0 {
        DEFAULT_MINIMUM_SEGMENT_SIZE
    } else {
        min_seg_raw
    };
    Ok((pause, resume, min_seg))
}

/// Dispatches `newobj` for `System.IO.Pipelines.PipeOptions`.
pub(crate) fn dispatch_pipe_options_ctor(
    ctx: &mut CoreLibContext<'_>,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(None, args);
    let (pause_raw, resume_raw, min_seg_raw, use_sync) = match sig.params.len() {
        0 => (
            DEFAULT_PAUSE_WRITER_THRESHOLD,
            DEFAULT_RESUME_WRITER_THRESHOLD,
            DEFAULT_MINIMUM_SEGMENT_SIZE,
            true,
        ),
        3 => (
            require_arg(args, 0)?.expect_i64("PipeOptions..ctor")?,
            require_arg(args, 1)?.expect_i64("PipeOptions..ctor")?,
            require_arg(args, 2)?.expect_i32("PipeOptions..ctor")?,
            true,
        ),
        7 => (
            require_arg(args, 3)?.expect_i64("PipeOptions..ctor(pauseWriterThreshold)")?,
            require_arg(args, 4)?.expect_i64("PipeOptions..ctor(resumeWriterThreshold)")?,
            require_arg(args, 5)?.expect_i32("PipeOptions..ctor(minimumSegmentSize)")?,
            require_arg(args, 6)?.expect_i32("PipeOptions..ctor(useSynchronizationContext)")? != 0,
        ),
        _ => return Ok(CoreLibOutcome::NotHandled),
    };
    let (pause, resume, min_seg) = match normalize_pipe_options(pause_raw, resume_raw, min_seg_raw)
    {
        Ok(t) => t,
        Err(outcome) => return Ok(outcome),
    };
    ctx.maybe_gc(&roots)?;
    let opt_ref = ctx
        .heap
        .alloc_pipe_options(pause, resume, min_seg, use_sync)?;
    Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
        opt_ref,
    ))))
}

/// Dispatches static methods on `System.IO.Pipelines.PipeOptions`.
pub(crate) fn dispatch_pipe_options_static(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
) -> Result<CoreLibOutcome> {
    match (method_name, sig.params.as_slice()) {
        ("get_Default", []) => {
            ctx.maybe_gc(&[])?;
            let opt_ref = ctx.heap.alloc_pipe_options(
                DEFAULT_PAUSE_WRITER_THRESHOLD,
                DEFAULT_RESUME_WRITER_THRESHOLD,
                DEFAULT_MINIMUM_SEGMENT_SIZE,
                true,
            )?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                opt_ref,
            ))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

/// Dispatches instance methods on `System.IO.Pipelines.PipeOptions`.
pub(crate) fn dispatch_pipe_options_instance(
    ctx: &CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    receiver: CoreValue,
) -> Result<CoreLibOutcome> {
    let CoreValue::ObjectRef(opt_ref) = receiver else {
        if receiver == CoreValue::Null {
            return Ok(CoreLibOutcome::throw(
                BuiltInExceptionKind::NullReferenceException,
            ));
        }
        return Err(ForgeError::runtime(
            509,
            format!("PipeOptions::{method_name} expected object receiver, found {receiver}"),
        ));
    };
    let HeapObject::PipeOptions {
        pause_writer_threshold,
        resume_writer_threshold,
        minimum_segment_size,
        use_synchronization_context,
    } = ctx.heap.get(opt_ref)?
    else {
        return Err(ForgeError::runtime(506, "expected PipeOptions object"));
    };
    match (method_name, sig.params.as_slice()) {
        ("get_PauseWriterThreshold", []) => Ok(CoreLibOutcome::Returned(Some(CoreValue::I64(
            *pause_writer_threshold,
        )))),
        ("get_ResumeWriterThreshold", []) => Ok(CoreLibOutcome::Returned(Some(CoreValue::I64(
            *resume_writer_threshold,
        )))),
        ("get_MinimumSegmentSize", []) => Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(
            *minimum_segment_size,
        )))),
        ("get_UseSynchronizationContext", []) => Ok(CoreLibOutcome::Returned(Some(
            CoreValue::I32(i32::from(*use_synchronization_context)),
        ))),
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

/// Dispatches `newobj` for `System.IO.Pipelines.Pipe`.
pub(crate) fn dispatch_pipe_ctor(
    ctx: &mut CoreLibContext<'_>,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(None, args);
    let max_temp = ctx.resource_limits().max_temp_alloc_bytes;
    let (pause, resume, min_seg) = match sig.params.len() {
        0 => (
            usize::try_from(DEFAULT_PAUSE_WRITER_THRESHOLD).unwrap_or(65_536),
            usize::try_from(DEFAULT_RESUME_WRITER_THRESHOLD).unwrap_or(32_768),
            usize::try_from(DEFAULT_MINIMUM_SEGMENT_SIZE).unwrap_or(4_096),
        ),
        1 => {
            let CoreValue::ObjectRef(opt_ref) = require_arg(args, 0)? else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentNullException,
                    "Value cannot be null. (Parameter 'options')",
                ));
            };
            let HeapObject::PipeOptions {
                pause_writer_threshold,
                resume_writer_threshold,
                minimum_segment_size,
                ..
            } = ctx.heap.get(opt_ref)?
            else {
                return Err(ForgeError::runtime(506, "Pipe..ctor expected PipeOptions"));
            };
            let p = usize::try_from(*pause_writer_threshold)
                .unwrap_or(max_temp)
                .min(max_temp);
            let r = usize::try_from(*resume_writer_threshold)
                .unwrap_or(p / 2)
                .min(p);
            let m = usize::try_from(*minimum_segment_size)
                .unwrap_or(4_096)
                .clamp(1, max_temp);
            (p, r, m)
        }
        _ => return Ok(CoreLibOutcome::NotHandled),
    };
    ctx.maybe_gc(&roots)?;
    let pipe_ref = ctx.heap.alloc_pipe(pause, resume, min_seg)?;
    let reader_ref = ctx.heap.alloc_pipe_reader(pipe_ref)?;
    let writer_ref = ctx.heap.alloc_pipe_writer(pipe_ref)?;
    if let HeapObject::Pipe {
        reader_ref: rr,
        writer_ref: wr,
        ..
    } = ctx.heap.get_mut(pipe_ref)?
    {
        *rr = Some(reader_ref);
        *wr = Some(writer_ref);
    }
    Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
        pipe_ref,
    ))))
}

/// Dispatches instance methods on `System.IO.Pipelines.Pipe` (`Writer`, `Reader`, `Reset`).
#[allow(clippy::too_many_lines)]
pub(crate) fn dispatch_pipe_instance(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    receiver: CoreValue,
) -> Result<CoreLibOutcome> {
    let CoreValue::ObjectRef(pipe_ref) = receiver else {
        if receiver == CoreValue::Null {
            return Ok(CoreLibOutcome::throw(
                BuiltInExceptionKind::NullReferenceException,
            ));
        }
        return Err(ForgeError::runtime(
            509,
            format!("Pipe::{method_name} expected object receiver, found {receiver}"),
        ));
    };
    match (method_name, sig.params.as_slice()) {
        ("get_Writer", []) => {
            let writer_ref = match ctx.heap.get(pipe_ref)? {
                HeapObject::Pipe { writer_ref, .. } => *writer_ref,
                _ => return Err(ForgeError::runtime(506, "expected Pipe object")),
            };
            let wr = if let Some(r) = writer_ref {
                r
            } else {
                ctx.maybe_gc(&[pipe_ref])?;
                let r = ctx.heap.alloc_pipe_writer(pipe_ref)?;
                if let HeapObject::Pipe { writer_ref, .. } = ctx.heap.get_mut(pipe_ref)? {
                    *writer_ref = Some(r);
                }
                r
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(wr))))
        }
        ("get_Reader", []) => {
            let reader_ref = match ctx.heap.get(pipe_ref)? {
                HeapObject::Pipe { reader_ref, .. } => *reader_ref,
                _ => return Err(ForgeError::runtime(506, "expected Pipe object")),
            };
            let rr = if let Some(r) = reader_ref {
                r
            } else {
                ctx.maybe_gc(&[pipe_ref])?;
                let r = ctx.heap.alloc_pipe_reader(pipe_ref)?;
                if let HeapObject::Pipe { reader_ref, .. } = ctx.heap.get_mut(pipe_ref)? {
                    *reader_ref = Some(r);
                }
                r
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(rr))))
        }
        ("Reset", []) => {
            let can_reset = match ctx.heap.get(pipe_ref)? {
                HeapObject::Pipe {
                    writer_completed,
                    reader_completed,
                    ..
                } => *writer_completed && *reader_completed,
                _ => return Err(ForgeError::runtime(506, "expected Pipe object")),
            };
            if !can_reset {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::InvalidOperationException,
                    "Pipe cannot be reset until both reader and writer have completed.",
                ));
            }
            if let HeapObject::Pipe {
                active_write_buffer,
                active_write_offset,
                uncommitted_bytes,
                unread_bytes,
                last_examined_rel,
                snapshot_data,
                snapshot_len,
                reading_in_progress,
                writer_completed,
                writer_exception,
                reader_completed,
                reader_exception,
                read_canceled,
                flush_canceled,
                pending_read,
                pending_flushes,
                ..
            } = ctx.heap.get_mut(pipe_ref)?
            {
                *active_write_buffer = None;
                *active_write_offset = 0;
                uncommitted_bytes.clear();
                unread_bytes.clear();
                *last_examined_rel = 0;
                *snapshot_data = None;
                *snapshot_len = 0;
                *reading_in_progress = false;
                *writer_completed = false;
                *writer_exception = None;
                *reader_completed = false;
                *reader_exception = None;
                *read_canceled = false;
                *flush_canceled = false;
                *pending_read = None;
                pending_flushes.clear();
            }
            Ok(CoreLibOutcome::Returned(None))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

/// Appends `bytes` into `pipe`'s `uncommitted_bytes` staging buffer while enforcing
/// `RuntimeResourcePolicy` byte budgets (`try_reserve_exact`).
///
/// # Errors
///
/// Returns a [`ForgeError`] if `pipe_ref` is invalid or `max_temp_alloc_bytes` is exceeded.
pub fn append_bytes_to_pipe_uncommitted(
    heap: &mut GcHeap,
    pipe_ref: GcRef,
    bytes: &[u8],
    max_temp_alloc_bytes: usize,
) -> Result<core::result::Result<(), CoreLibOutcome>> {
    let HeapObject::Pipe {
        writer_completed,
        uncommitted_bytes,
        unread_bytes,
        ..
    } = heap.get_mut(pipe_ref)?
    else {
        return Err(ForgeError::runtime(506, "expected Pipe object"));
    };
    if *writer_completed {
        return Ok(Err(CoreLibOutcome::throw_with_message(
            BuiltInExceptionKind::InvalidOperationException,
            "Writing is not allowed after writer was completed.",
        )));
    }
    let total = uncommitted_bytes
        .len()
        .saturating_add(unread_bytes.len())
        .saturating_add(bytes.len());
    if total > max_temp_alloc_bytes {
        return Err(ForgeError::runtime(
            503,
            format!(
                "Pipe buffered byte count {total} exceeds max_temp_alloc_bytes ({max_temp_alloc_bytes})"
            ),
        ));
    }
    uncommitted_bytes
        .try_reserve(bytes.len())
        .map_err(|_| ForgeError::runtime(503, "Pipe uncommitted buffer reservation failed"))?;
    uncommitted_bytes.extend_from_slice(bytes);
    Ok(Ok(()))
}

/// Dispatches synchronous buffer methods on `System.IO.Pipelines.PipeWriter`:
/// `GetMemory(int sizeHint)`, `GetSpan(int sizeHint)`, `Advance(int bytes)`.
///
/// # Errors
///
/// Returns a [`ForgeError`] if arguments mismatch or heap allocation fails.
#[allow(clippy::too_many_lines)]
pub fn dispatch_pipe_writer_buffer_method(
    ctx: &mut CoreLibContext<'_>,
    mem_byte_type_id: TypeId,
    span_byte_type_id: TypeId,
    method_name: &str,
    sig: &MethodSig,
    receiver: CoreValue,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let CoreValue::ObjectRef(writer_ref) = receiver else {
        if receiver == CoreValue::Null {
            return Ok(CoreLibOutcome::throw(
                BuiltInExceptionKind::NullReferenceException,
            ));
        }
        return Err(ForgeError::runtime(
            509,
            format!("PipeWriter::{method_name} expected object receiver, found {receiver}"),
        ));
    };
    let pipe_ref = match ctx.heap.get(writer_ref)? {
        HeapObject::PipeWriter { pipe } => *pipe,
        other => {
            return Err(ForgeError::runtime(
                506,
                format!("expected PipeWriter, found {}", other.runtime_type_id()),
            ));
        }
    };
    let roots = collect_roots(Some(receiver), args);

    match (method_name, sig.params.as_slice()) {
        ("GetMemory" | "GetSpan", [] | [ElementType::I4]) => {
            let size_hint = if let Some(&arg) = args.first() {
                arg.expect_i32("PipeWriter.GetMemory/GetSpan(int)")?
            } else {
                0
            };
            if size_hint < 0 {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            }
            let (writer_completed, min_seg, existing_buf, existing_off) =
                match ctx.heap.get(pipe_ref)? {
                    HeapObject::Pipe {
                        writer_completed,
                        minimum_segment_size,
                        active_write_buffer,
                        active_write_offset,
                        ..
                    } => (
                        *writer_completed,
                        *minimum_segment_size,
                        *active_write_buffer,
                        *active_write_offset,
                    ),
                    _ => return Err(ForgeError::runtime(506, "expected Pipe object")),
                };
            if writer_completed {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::InvalidOperationException,
                    "Writing is not allowed after writer was completed.",
                ));
            }
            let min_needed = usize::try_from(size_hint).unwrap_or(0).max(1);
            let max_temp = ctx.resource_limits().max_temp_alloc_bytes;
            let max_arr = ctx.resource_limits().max_array_elements;
            let alloc_len = min_needed.max(min_seg);
            if alloc_len > max_temp || alloc_len > max_arr {
                return Err(ForgeError::runtime(
                    503,
                    format!(
                        "PipeWriter buffer request {alloc_len} exceeds RuntimeResourcePolicy limit"
                    ),
                ));
            }

            // Reuse existing active segment if it has enough remaining capacity.
            let (buf_ref, offset, avail_len) = if let Some(b_ref) = existing_buf {
                let (_, b_len) = ctx.heap.array_info(b_ref)?;
                let rem = b_len.saturating_sub(existing_off);
                if rem >= min_needed {
                    (b_ref, existing_off, rem)
                } else {
                    ctx.maybe_gc(&roots)?;
                    let fresh = ctx.heap.alloc_array(ArrayElementKind::U8, alloc_len)?;
                    if let HeapObject::Pipe {
                        active_write_buffer,
                        active_write_offset,
                        ..
                    } = ctx.heap.get_mut(pipe_ref)?
                    {
                        *active_write_buffer = Some(fresh);
                        *active_write_offset = 0;
                    }
                    (fresh, 0, alloc_len)
                }
            } else {
                ctx.maybe_gc(&roots)?;
                let fresh = ctx.heap.alloc_array(ArrayElementKind::U8, alloc_len)?;
                if let HeapObject::Pipe {
                    active_write_buffer,
                    active_write_offset,
                    ..
                } = ctx.heap.get_mut(pipe_ref)?
                {
                    *active_write_buffer = Some(fresh);
                    *active_write_offset = 0;
                }
                (fresh, 0, alloc_len)
            };

            let mut view_roots = roots;
            view_roots.push(buf_ref);
            ctx.maybe_gc(&view_roots)?;
            let out_ref = if method_name == "GetMemory" {
                ctx.heap.alloc_memory(
                    mem_byte_type_id,
                    false,
                    ArrayElementKind::U8,
                    SpanBacking::Array(buf_ref),
                    offset,
                    avail_len,
                )?
            } else {
                ctx.heap.alloc_span(
                    span_byte_type_id,
                    false,
                    ArrayElementKind::U8,
                    SpanBacking::Array(buf_ref),
                    offset,
                    avail_len,
                )?
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                out_ref,
            ))))
        }
        ("Advance", [ElementType::I4]) => {
            let bytes_i32 = require_arg(args, 0)?.expect_i32("PipeWriter.Advance(int)")?;
            let Ok(bytes) = usize::try_from(bytes_i32) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            let (writer_completed, active_buf, active_off) = match ctx.heap.get(pipe_ref)? {
                HeapObject::Pipe {
                    writer_completed,
                    active_write_buffer,
                    active_write_offset,
                    ..
                } => (
                    *writer_completed,
                    *active_write_buffer,
                    *active_write_offset,
                ),
                _ => return Err(ForgeError::runtime(506, "expected Pipe object")),
            };
            if writer_completed {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::InvalidOperationException,
                    "Writing is not allowed after writer was completed.",
                ));
            }
            if bytes == 0 {
                return Ok(CoreLibOutcome::Returned(None));
            }
            let Some(buf_ref) = active_buf else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::InvalidOperationException,
                    "Cannot advance past the end of the buffer, which has a size of 0.",
                ));
            };
            let slice_bytes: Vec<u8> = match ctx.heap.get(buf_ref)? {
                HeapObject::Array { elements, .. } => {
                    let Some(end) = active_off.checked_add(bytes) else {
                        return Ok(CoreLibOutcome::throw(
                            BuiltInExceptionKind::InvalidOperationException,
                        ));
                    };
                    if end > elements.len() {
                        return Ok(CoreLibOutcome::throw_with_message(
                            BuiltInExceptionKind::InvalidOperationException,
                            "Cannot advance past the end of the buffer.",
                        ));
                    }
                    if let Some(s) = elements.as_u8_slice() {
                        s[active_off..end].to_vec()
                    } else {
                        elements
                            .slice_to_managed_vec(active_off, end)
                            .into_iter()
                            .map(|mv| match mv {
                                ManagedValue::I32(v) => v.to_le_bytes()[0],
                                _ => 0,
                            })
                            .collect()
                    }
                }
                _ => {
                    return Err(ForgeError::runtime(
                        506,
                        "Pipe active write buffer is not a byte[]",
                    ));
                }
            };
            let max_temp = ctx.resource_limits().max_temp_alloc_bytes;
            if let Err(outcome) =
                append_bytes_to_pipe_uncommitted(ctx.heap, pipe_ref, &slice_bytes, max_temp)?
            {
                return Ok(outcome);
            }
            if let HeapObject::Pipe {
                active_write_offset,
                ..
            } = ctx.heap.get_mut(pipe_ref)?
            {
                *active_write_offset = active_off + bytes;
            }
            Ok(CoreLibOutcome::Returned(None))
        }
        ("get_UnflushedBytes", []) => {
            let count = match ctx.heap.get(pipe_ref)? {
                HeapObject::Pipe {
                    uncommitted_bytes, ..
                } => i64::try_from(uncommitted_bytes.len()).unwrap_or(i64::MAX),
                _ => 0,
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I64(count))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

/// Dispatches `newobj` and instance methods for `System.IO.Pipelines.ReadResult`.
pub(crate) fn dispatch_pipe_read_result_instance(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    receiver: CoreValue,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(Some(receiver), args);
    if method_name == ".ctor" && sig.params.len() == 3 {
        let target = receiver.expect_byref("ReadResult..ctor")?;
        let buf_ref = match require_arg(args, 0)? {
            CoreValue::ObjectRef(r) => r,
            CoreValue::Null => ctx.heap.alloc_readonly_sequence(
                TypeId::READONLY_SEQUENCE_OF_T,
                ArrayElementKind::U8,
                None,
                0,
                0,
            )?,
            other => {
                return Err(ForgeError::runtime(
                    509,
                    format!("ReadResult..ctor expected ReadOnlySequence<byte>, found {other}"),
                ));
            }
        };
        let is_canceled = require_arg(args, 1)?.expect_i32("ReadResult..ctor")? != 0;
        let is_completed = require_arg(args, 2)?.expect_i32("ReadResult..ctor")? != 0;
        ctx.maybe_gc(&roots)?;
        let res_ref = ctx
            .heap
            .alloc_pipe_read_result(buf_ref, is_canceled, is_completed)?;
        ctx.store_byref(target, CoreValue::ObjectRef(res_ref))?;
        return Ok(CoreLibOutcome::Returned(None));
    }

    let resolved = match receiver {
        CoreValue::ByRef(t) => ctx.load_byref(t)?,
        other => other,
    };
    let (buf_opt, is_canceled, is_completed) = match resolved {
        CoreValue::Null => (None, false, false),
        CoreValue::ObjectRef(r) => match ctx.heap.get(r)? {
            HeapObject::PipeReadResult {
                buffer,
                is_canceled,
                is_completed,
            } => (Some(*buffer), *is_canceled, *is_completed),
            other => {
                return Err(ForgeError::runtime(
                    506,
                    format!(
                        "expected System.IO.Pipelines.ReadResult, found {}",
                        other.runtime_type_id()
                    ),
                ));
            }
        },
        other => {
            return Err(ForgeError::runtime(
                509,
                format!("expected ReadResult, found {other}"),
            ));
        }
    };

    match (method_name, sig.params.as_slice()) {
        ("get_Buffer", []) => {
            if let Some(b) = buf_opt {
                Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(b))))
            } else {
                ctx.maybe_gc(&roots)?;
                let empty = ctx.heap.alloc_readonly_sequence(
                    TypeId::READONLY_SEQUENCE_OF_T,
                    ArrayElementKind::U8,
                    None,
                    0,
                    0,
                )?;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(empty))))
            }
        }
        ("get_IsCanceled", []) => Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
            is_canceled,
        ))))),
        ("get_IsCompleted", []) => Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
            is_completed,
        ))))),
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

/// Dispatches `newobj` and instance methods for `System.IO.Pipelines.FlushResult`.
pub(crate) fn dispatch_pipe_flush_result_instance(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    receiver: CoreValue,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(Some(receiver), args);
    if method_name == ".ctor" && sig.params.len() == 2 {
        let target = receiver.expect_byref("FlushResult..ctor")?;
        let is_canceled = require_arg(args, 0)?.expect_i32("FlushResult..ctor")? != 0;
        let is_completed = require_arg(args, 1)?.expect_i32("FlushResult..ctor")? != 0;
        ctx.maybe_gc(&roots)?;
        let res_ref = ctx
            .heap
            .alloc_pipe_flush_result(is_canceled, is_completed)?;
        ctx.store_byref(target, CoreValue::ObjectRef(res_ref))?;
        return Ok(CoreLibOutcome::Returned(None));
    }

    let resolved = match receiver {
        CoreValue::ByRef(t) => ctx.load_byref(t)?,
        other => other,
    };
    let (is_canceled, is_completed) = match resolved {
        CoreValue::Null => (false, false),
        CoreValue::ObjectRef(r) => match ctx.heap.get(r)? {
            HeapObject::PipeFlushResult {
                is_canceled,
                is_completed,
            } => (*is_canceled, *is_completed),
            other => {
                return Err(ForgeError::runtime(
                    506,
                    format!(
                        "expected System.IO.Pipelines.FlushResult, found {}",
                        other.runtime_type_id()
                    ),
                ));
            }
        },
        other => {
            return Err(ForgeError::runtime(
                509,
                format!("expected FlushResult, found {other}"),
            ));
        }
    };

    match (method_name, sig.params.as_slice()) {
        ("get_IsCanceled", []) => Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
            is_canceled,
        ))))),
        ("get_IsCompleted", []) => Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
            is_completed,
        ))))),
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}
