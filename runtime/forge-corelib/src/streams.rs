//! `System.IO.MemoryStream`, `System.IO.StreamReader`, and `System.IO.StreamWriter`
//! clean-room BCL intrinsics (`Phase 15C`).

use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::path::Path;

use forge_eh::BuiltInExceptionKind;
use forge_foundation::{ForgeError, Result};
use forge_gc::{
    CompressionModeKind, EncodingKind, GcRef, HeapObject, ManagedValue, SpanBacking,
    StreamWriterTarget,
};
use forge_metadata::{ElementType, MethodSig};

use crate::compression::{compress_bytes, decompress_bytes};

use crate::encoding::{alloc_byte_array, decode_text, encode_text, read_byte_array};
use crate::float::{format_f32_invariant, format_f64_invariant};
use crate::object::format_core_value_to_string;
use crate::{
    CoreLibContext, CoreLibOutcome, CoreValue, PLATFORM_NEWLINE, collect_roots, require_arg,
};

fn map_stream_io_error(
    err: &std::io::Error,
    path: &str,
    prefer_dir_not_found: bool,
) -> CoreLibOutcome {
    match err.kind() {
        std::io::ErrorKind::NotFound => {
            if prefer_dir_not_found {
                CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::DirectoryNotFoundException,
                    format!("Could not find a part of the path '{path}'."),
                )
            } else {
                let missing_parent = Path::new(path)
                    .parent()
                    .is_some_and(|p| !p.as_os_str().is_empty() && !p.exists());
                if missing_parent {
                    CoreLibOutcome::throw_with_message(
                        BuiltInExceptionKind::DirectoryNotFoundException,
                        format!("Could not find a part of the path '{path}'."),
                    )
                } else {
                    CoreLibOutcome::throw_with_message(
                        BuiltInExceptionKind::FileNotFoundException,
                        format!("Could not find file '{path}'."),
                    )
                }
            }
        }
        _ => CoreLibOutcome::throw_with_message(BuiltInExceptionKind::IoException, err.to_string()),
    }
}

fn validate_io_buffer_args(
    buf_len: usize,
    offset: i32,
    count: i32,
) -> core::result::Result<(usize, usize), BuiltInExceptionKind> {
    let Ok(off) = usize::try_from(offset) else {
        return Err(BuiltInExceptionKind::ArgumentOutOfRangeException);
    };
    let Ok(cnt) = usize::try_from(count) else {
        return Err(BuiltInExceptionKind::ArgumentOutOfRangeException);
    };
    let Some(end) = off.checked_add(cnt) else {
        return Err(BuiltInExceptionKind::ArgumentException);
    };
    if end > buf_len {
        return Err(BuiltInExceptionKind::ArgumentException);
    }
    Ok((off, cnt))
}

fn write_bytes_to_managed_stream(
    ctx: &mut CoreLibContext<'_>,
    stream_ref: GcRef,
    data: &[u8],
) -> Result<core::result::Result<(), CoreLibOutcome>> {
    match ctx.heap.get_mut(stream_ref)? {
        HeapObject::MemoryStream {
            buffer,
            position,
            writable,
            closed,
        } => {
            if *closed {
                return Ok(Err(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ObjectDisposedException,
                )));
            }
            if !*writable {
                return Ok(Err(CoreLibOutcome::throw(
                    BuiltInExceptionKind::NotSupportedException,
                )));
            }
            let pos = *position;
            let end = pos.saturating_add(data.len());
            if end > buffer.len() {
                buffer.resize(end, 0);
            }
            buffer[pos..end].copy_from_slice(data);
            *position = end;
            Ok(Ok(()))
        }
        HeapObject::CompressionStream {
            mode,
            write_buffer,
            closed,
            ..
        } => {
            if *closed {
                return Ok(Err(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ObjectDisposedException,
                )));
            }
            if *mode != CompressionModeKind::Compress {
                return Ok(Err(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::InvalidOperationException,
                    "Writing to a compression stream opened in Decompress mode is not supported.",
                )));
            }
            write_buffer.extend_from_slice(data);
            Ok(Ok(()))
        }
        other => Err(ForgeError::runtime(
            506,
            format!(
                "expected System.IO.Stream, found {}",
                other.runtime_type_id()
            ),
        )),
    }
}

fn ensure_compression_stream_decoded(
    ctx: &mut CoreLibContext<'_>,
    stream_ref: GcRef,
) -> Result<core::result::Result<(), CoreLibOutcome>> {
    let needs_decode = match ctx.heap.get(stream_ref)? {
        HeapObject::CompressionStream {
            kind,
            mode,
            base_stream,
            decoded_buffer,
            closed,
            ..
        } => {
            if *closed {
                return Ok(Err(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ObjectDisposedException,
                )));
            }
            if *mode != CompressionModeKind::Decompress {
                return Ok(Err(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::InvalidOperationException,
                    "Reading from a compression stream opened in Compress mode is not supported.",
                )));
            }
            if decoded_buffer.is_some() {
                None
            } else {
                Some((*kind, *base_stream))
            }
        }
        other => {
            return Err(ForgeError::runtime(
                506,
                format!(
                    "expected compression stream, found {}",
                    other.runtime_type_id()
                ),
            ));
        }
    };

    if let Some((kind, base_stream)) = needs_decode {
        let compressed = match read_all_from_managed_stream(ctx, base_stream)? {
            Ok(bytes) => bytes,
            Err(outcome) => return Ok(Err(outcome)),
        };
        let decompressed = match decompress_bytes(kind, &compressed) {
            Ok(bytes) => bytes,
            Err(outcome) => return Ok(Err(outcome)),
        };
        if let HeapObject::CompressionStream {
            decoded_buffer,
            read_pos,
            ..
        } = ctx.heap.get_mut(stream_ref)?
        {
            *decoded_buffer = Some(decompressed);
            *read_pos = 0;
        }
    }
    Ok(Ok(()))
}

fn read_bytes_from_managed_stream(
    ctx: &mut CoreLibContext<'_>,
    stream_ref: GcRef,
    max_count: usize,
) -> Result<core::result::Result<Vec<u8>, CoreLibOutcome>> {
    if matches!(
        ctx.heap.get(stream_ref)?,
        HeapObject::CompressionStream { .. }
    ) && let Err(outcome) = ensure_compression_stream_decoded(ctx, stream_ref)?
    {
        return Ok(Err(outcome));
    }

    match ctx.heap.get_mut(stream_ref)? {
        HeapObject::MemoryStream {
            buffer,
            position,
            closed,
            ..
        } => {
            if *closed {
                return Ok(Err(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ObjectDisposedException,
                )));
            }
            if *position >= buffer.len() || max_count == 0 {
                Ok(Ok(Vec::new()))
            } else {
                let n = (buffer.len() - *position).min(max_count);
                let slice = buffer[*position..*position + n].to_vec();
                *position += n;
                Ok(Ok(slice))
            }
        }
        HeapObject::CompressionStream {
            decoded_buffer,
            read_pos,
            closed,
            ..
        } => {
            if *closed {
                return Ok(Err(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ObjectDisposedException,
                )));
            }
            let Some(buf) = decoded_buffer.as_ref() else {
                return Ok(Ok(Vec::new()));
            };
            if *read_pos >= buf.len() || max_count == 0 {
                Ok(Ok(Vec::new()))
            } else {
                let n = (buf.len() - *read_pos).min(max_count);
                let slice = buf[*read_pos..*read_pos + n].to_vec();
                *read_pos += n;
                Ok(Ok(slice))
            }
        }
        other => Err(ForgeError::runtime(
            506,
            format!(
                "expected System.IO.Stream, found {}",
                other.runtime_type_id()
            ),
        )),
    }
}

/// Reads all remaining bytes from a managed stream (`MemoryStream`, `GZipStream`, `DeflateStream`).
pub(crate) fn read_all_from_managed_stream(
    ctx: &mut CoreLibContext<'_>,
    stream_ref: GcRef,
) -> Result<core::result::Result<Vec<u8>, CoreLibOutcome>> {
    if matches!(
        ctx.heap.get(stream_ref)?,
        HeapObject::CompressionStream { .. }
    ) && let Err(outcome) = ensure_compression_stream_decoded(ctx, stream_ref)?
    {
        return Ok(Err(outcome));
    }

    match ctx.heap.get_mut(stream_ref)? {
        HeapObject::MemoryStream {
            buffer,
            position,
            closed,
            ..
        } => {
            if *closed {
                return Ok(Err(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ObjectDisposedException,
                )));
            }
            if *position >= buffer.len() {
                Ok(Ok(Vec::new()))
            } else {
                let slice = buffer[*position..].to_vec();
                *position = buffer.len();
                Ok(Ok(slice))
            }
        }
        HeapObject::CompressionStream {
            decoded_buffer,
            read_pos,
            closed,
            ..
        } => {
            if *closed {
                return Ok(Err(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ObjectDisposedException,
                )));
            }
            let Some(buf) = decoded_buffer.as_ref() else {
                return Ok(Ok(Vec::new()));
            };
            if *read_pos >= buf.len() {
                Ok(Ok(Vec::new()))
            } else {
                let slice = buf[*read_pos..].to_vec();
                *read_pos = buf.len();
                Ok(Ok(slice))
            }
        }
        other => Err(ForgeError::runtime(
            506,
            format!(
                "expected System.IO.Stream, found {}",
                other.runtime_type_id()
            ),
        )),
    }
}

fn read_span_bytes_for_stream(ctx: &CoreLibContext<'_>, span_val: CoreValue) -> Result<Vec<u8>> {
    let resolved = match span_val {
        CoreValue::ByRef(target) => ctx.load_byref(target)?,
        other => other,
    };
    match resolved {
        CoreValue::Null => Ok(Vec::new()),
        CoreValue::ObjectRef(r) => {
            let (_, _, _, backing, offset, length) = ctx.heap.span_info(r)?;
            if length == 0 {
                return Ok(Vec::new());
            }
            match backing {
                SpanBacking::Empty => Ok(Vec::new()),
                SpanBacking::Array(arr_ref) => {
                    let all = read_byte_array(ctx, arr_ref)?;
                    Ok(all[offset..offset + length].to_vec())
                }
                SpanBacking::String(_) => Err(ForgeError::runtime(
                    509,
                    "ReadOnlySpan<byte> cannot be backed by System.String",
                )),
            }
        }
        other => Err(ForgeError::runtime(
            509,
            format!("expected ReadOnlySpan<byte>, found {other}"),
        )),
    }
}

// ============================================================================
// System.IO.MemoryStream
// ============================================================================

pub(crate) fn dispatch_memory_stream_ctor(
    ctx: &mut CoreLibContext<'_>,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(None, args);
    match sig.params.as_slice() {
        [] => {
            ctx.maybe_gc(&roots)?;
            let ms = ctx.heap.alloc_memory_stream(Vec::new(), true)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(ms))))
        }
        [ElementType::I4] => {
            let cap = require_arg(args, 0)?.expect_i32("MemoryStream..ctor(int)")?;
            let Ok(cap_usize) = usize::try_from(cap) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            ctx.maybe_gc(&roots)?;
            let ms = ctx
                .heap
                .alloc_memory_stream(Vec::with_capacity(cap_usize.min(65_536)), true)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(ms))))
        }
        [ElementType::SzArray(_)] => {
            let arg = require_arg(args, 0)?;
            let CoreValue::ObjectRef(arr_ref) = arg else {
                if arg == CoreValue::Null {
                    return Ok(CoreLibOutcome::throw_with_message(
                        BuiltInExceptionKind::ArgumentNullException,
                        "Value cannot be null. (Parameter 'buffer')",
                    ));
                }
                return Err(ForgeError::runtime(
                    509,
                    format!("MemoryStream..ctor(byte[]) expected byte[], found {arg}"),
                ));
            };
            let bytes = read_byte_array(ctx, arr_ref)?;
            ctx.maybe_gc(&roots)?;
            let ms = ctx.heap.alloc_memory_stream(bytes, true)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(ms))))
        }
        [ElementType::SzArray(_), ElementType::Boolean] => {
            let arg = require_arg(args, 0)?;
            let CoreValue::ObjectRef(arr_ref) = arg else {
                if arg == CoreValue::Null {
                    return Ok(CoreLibOutcome::throw_with_message(
                        BuiltInExceptionKind::ArgumentNullException,
                        "Value cannot be null. (Parameter 'buffer')",
                    ));
                }
                return Err(ForgeError::runtime(
                    509,
                    format!("MemoryStream..ctor(byte[], bool) expected byte[], found {arg}"),
                ));
            };
            let writable =
                require_arg(args, 1)?.expect_i32("MemoryStream..ctor(byte[], bool)")? != 0;
            let bytes = read_byte_array(ctx, arr_ref)?;
            ctx.maybe_gc(&roots)?;
            let ms = ctx.heap.alloc_memory_stream(bytes, writable)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(ms))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

#[allow(clippy::too_many_lines)]
pub(crate) fn dispatch_memory_stream_instance(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    receiver: CoreValue,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let CoreValue::ObjectRef(ms_ref) = receiver else {
        if receiver == CoreValue::Null {
            return Ok(CoreLibOutcome::throw(
                BuiltInExceptionKind::NullReferenceException,
            ));
        }
        return Err(ForgeError::runtime(
            509,
            format!("MemoryStream::{method_name} requires object receiver, found {receiver}"),
        ));
    };
    let roots = collect_roots(Some(receiver), args);

    match (method_name, sig.params.as_slice()) {
        ("Write", [ElementType::SzArray(_), ElementType::I4, ElementType::I4]) => {
            let arg = require_arg(args, 0)?;
            let CoreValue::ObjectRef(arr_ref) = arg else {
                if arg == CoreValue::Null {
                    return Ok(CoreLibOutcome::throw_with_message(
                        BuiltInExceptionKind::ArgumentNullException,
                        "Value cannot be null. (Parameter 'buffer')",
                    ));
                }
                return Err(ForgeError::runtime(
                    509,
                    format!("MemoryStream.Write expected byte[], found {arg}"),
                ));
            };
            let offset =
                require_arg(args, 1)?.expect_i32("MemoryStream.Write(byte[], int, int)")?;
            let count = require_arg(args, 2)?.expect_i32("MemoryStream.Write(byte[], int, int)")?;
            let raw = read_byte_array(ctx, arr_ref)?;
            let (off, cnt) = match validate_io_buffer_args(raw.len(), offset, count) {
                Ok(v) => v,
                Err(ex) => return Ok(CoreLibOutcome::throw(ex)),
            };
            match write_bytes_to_managed_stream(ctx, ms_ref, &raw[off..off + cnt])? {
                Ok(()) => Ok(CoreLibOutcome::Returned(None)),
                Err(outcome) => Ok(outcome),
            }
        }
        ("Write", [ElementType::GenericInst { .. }]) => {
            let raw = read_span_bytes_for_stream(ctx, require_arg(args, 0)?)?;
            match write_bytes_to_managed_stream(ctx, ms_ref, &raw)? {
                Ok(()) => Ok(CoreLibOutcome::Returned(None)),
                Err(outcome) => Ok(outcome),
            }
        }
        ("WriteByte", [ElementType::U1]) => {
            let b = require_arg(args, 0)?
                .expect_i32("Stream.WriteByte(byte)")?
                .to_le_bytes()[0];
            match write_bytes_to_managed_stream(ctx, ms_ref, &[b])? {
                Ok(()) => Ok(CoreLibOutcome::Returned(None)),
                Err(outcome) => Ok(outcome),
            }
        }
        ("Read", [ElementType::SzArray(_), ElementType::I4, ElementType::I4]) => {
            let arg = require_arg(args, 0)?;
            let CoreValue::ObjectRef(arr_ref) = arg else {
                if arg == CoreValue::Null {
                    return Ok(CoreLibOutcome::throw_with_message(
                        BuiltInExceptionKind::ArgumentNullException,
                        "Value cannot be null. (Parameter 'buffer')",
                    ));
                }
                return Err(ForgeError::runtime(
                    509,
                    format!("Stream.Read expected byte[], found {arg}"),
                ));
            };
            let offset = require_arg(args, 1)?.expect_i32("Stream.Read(byte[], int, int)")?;
            let count = require_arg(args, 2)?.expect_i32("Stream.Read(byte[], int, int)")?;
            let (_, arr_len) = ctx.heap.array_info(arr_ref)?;
            let (off, cnt) = match validate_io_buffer_args(arr_len, offset, count) {
                Ok(v) => v,
                Err(ex) => return Ok(CoreLibOutcome::throw(ex)),
            };
            let chunk = match read_bytes_from_managed_stream(ctx, ms_ref, cnt)? {
                Ok(c) => c,
                Err(outcome) => return Ok(outcome),
            };
            for (i, &b) in chunk.iter().enumerate() {
                ctx.heap
                    .set_array_element(arr_ref, off + i, ManagedValue::I32(i32::from(b)))?;
            }
            let read_i32 = i32::try_from(chunk.len())
                .map_err(|_| ForgeError::runtime(541, "Stream.Read count exceeds int32"))?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(read_i32))))
        }
        ("Read", [ElementType::GenericInst { .. }]) => {
            let span_arg = require_arg(args, 0)?;
            let resolved = match span_arg {
                CoreValue::ByRef(t) => ctx.load_byref(t)?,
                other => other,
            };
            let (backing, offset, length) = match resolved {
                CoreValue::Null => (SpanBacking::Empty, 0, 0),
                CoreValue::ObjectRef(sr) => {
                    let (_, _, _, b, o, l) = ctx.heap.span_info(sr)?;
                    (b, o, l)
                }
                other => {
                    return Err(ForgeError::runtime(
                        509,
                        format!("Stream.Read(Span<byte>) expected span, found {other}"),
                    ));
                }
            };
            let chunk = match read_bytes_from_managed_stream(ctx, ms_ref, length)? {
                Ok(c) => c,
                Err(outcome) => return Ok(outcome),
            };
            if let SpanBacking::Array(arr_ref) = backing {
                for (i, &b) in chunk.iter().enumerate() {
                    ctx.heap.set_array_element(
                        arr_ref,
                        offset + i,
                        ManagedValue::I32(i32::from(b)),
                    )?;
                }
            }
            let read_i32 = i32::try_from(chunk.len())
                .map_err(|_| ForgeError::runtime(541, "Stream.Read count exceeds int32"))?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(read_i32))))
        }
        ("ReadByte", []) => match read_bytes_from_managed_stream(ctx, ms_ref, 1)? {
            Ok(bytes) => {
                let v = bytes.first().map_or(-1, |&b| i32::from(b));
                Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(v))))
            }
            Err(outcome) => Ok(outcome),
        },
        ("CopyTo", [ElementType::Class(_)] | [ElementType::Class(_), ElementType::I4]) => {
            let dest_arg = require_arg(args, 0)?;
            let CoreValue::ObjectRef(dest_ref) = dest_arg else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentNullException,
                    "Value cannot be null. (Parameter 'destination')",
                ));
            };
            if sig.params.len() == 2 {
                let buf_size = require_arg(args, 1)?.expect_i32("Stream.CopyTo bufferSize")?;
                if buf_size <= 0 {
                    return Ok(CoreLibOutcome::throw(
                        BuiltInExceptionKind::ArgumentOutOfRangeException,
                    ));
                }
            }
            let bytes = match read_all_from_managed_stream(ctx, ms_ref)? {
                Ok(b) => b,
                Err(outcome) => return Ok(outcome),
            };
            match write_bytes_to_managed_stream(ctx, dest_ref, &bytes)? {
                Ok(()) => Ok(CoreLibOutcome::Returned(None)),
                Err(outcome) => Ok(outcome),
            }
        }
        ("get_BaseStream", []) => match ctx.heap.get(ms_ref)? {
            HeapObject::CompressionStream { base_stream, .. } => Ok(CoreLibOutcome::Returned(
                Some(CoreValue::ObjectRef(*base_stream)),
            )),
            _ => Ok(CoreLibOutcome::NotHandled),
        },
        ("get_CanRead", []) => {
            let can = match ctx.heap.get(ms_ref)? {
                HeapObject::MemoryStream { closed, .. } => !*closed,
                HeapObject::CompressionStream { mode, closed, .. } => {
                    !*closed && *mode == CompressionModeKind::Decompress
                }
                _ => false,
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                can,
            )))))
        }
        ("get_CanWrite", []) => {
            let can = match ctx.heap.get(ms_ref)? {
                HeapObject::MemoryStream {
                    writable, closed, ..
                } => !*closed && *writable,
                HeapObject::CompressionStream { mode, closed, .. } => {
                    !*closed && *mode == CompressionModeKind::Compress
                }
                _ => false,
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                can,
            )))))
        }
        ("get_CanSeek", []) => {
            let can = match ctx.heap.get(ms_ref)? {
                HeapObject::MemoryStream { closed, .. } => !*closed,
                _ => false,
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                can,
            )))))
        }
        ("Seek", [ElementType::I8, _]) => {
            let offset = require_arg(args, 0)?.expect_i64("MemoryStream.Seek(long, SeekOrigin)")?;
            let origin = require_arg(args, 1)?.expect_i32("MemoryStream.Seek(long, SeekOrigin)")?;
            match ctx.heap.get_mut(ms_ref)? {
                HeapObject::MemoryStream {
                    buffer,
                    position,
                    closed,
                    ..
                } => {
                    if *closed {
                        return Ok(CoreLibOutcome::throw(
                            BuiltInExceptionKind::ObjectDisposedException,
                        ));
                    }
                    let base: i64 = match origin {
                        0 => 0,
                        1 => i64::try_from(*position).unwrap_or(i64::MAX),
                        2 => i64::try_from(buffer.len()).unwrap_or(i64::MAX),
                        _ => {
                            return Ok(CoreLibOutcome::throw_with_message(
                                BuiltInExceptionKind::ArgumentException,
                                "Invalid seek origin.",
                            ));
                        }
                    };
                    let Some(target) = base.checked_add(offset) else {
                        return Ok(CoreLibOutcome::throw(BuiltInExceptionKind::IoException));
                    };
                    if target < 0 {
                        return Ok(CoreLibOutcome::throw_with_message(
                            BuiltInExceptionKind::IoException,
                            "An attempt was made to move the position before the beginning of the stream.",
                        ));
                    }
                    let Ok(target_usize) = usize::try_from(target) else {
                        return Ok(CoreLibOutcome::throw(
                            BuiltInExceptionKind::ArgumentOutOfRangeException,
                        ));
                    };
                    *position = target_usize;
                    Ok(CoreLibOutcome::Returned(Some(CoreValue::I64(target))))
                }
                other => Err(ForgeError::runtime(
                    506,
                    format!("expected MemoryStream, found {}", other.runtime_type_id()),
                )),
            }
        }
        ("get_Position", []) => match ctx.heap.get(ms_ref)? {
            HeapObject::MemoryStream {
                position, closed, ..
            } => {
                if *closed {
                    return Ok(CoreLibOutcome::throw(
                        BuiltInExceptionKind::ObjectDisposedException,
                    ));
                }
                let pos = i64::try_from(*position).unwrap_or(i64::MAX);
                Ok(CoreLibOutcome::Returned(Some(CoreValue::I64(pos))))
            }
            other => Err(ForgeError::runtime(
                506,
                format!("expected MemoryStream, found {}", other.runtime_type_id()),
            )),
        },
        ("set_Position", [ElementType::I8]) => {
            let new_pos = require_arg(args, 0)?.expect_i64("MemoryStream.set_Position(long)")?;
            let Ok(pos_usize) = usize::try_from(new_pos) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            match ctx.heap.get_mut(ms_ref)? {
                HeapObject::MemoryStream {
                    position, closed, ..
                } => {
                    if *closed {
                        return Ok(CoreLibOutcome::throw(
                            BuiltInExceptionKind::ObjectDisposedException,
                        ));
                    }
                    *position = pos_usize;
                    Ok(CoreLibOutcome::Returned(None))
                }
                other => Err(ForgeError::runtime(
                    506,
                    format!("expected MemoryStream, found {}", other.runtime_type_id()),
                )),
            }
        }
        ("get_Length", []) => match ctx.heap.get(ms_ref)? {
            HeapObject::MemoryStream { buffer, closed, .. } => {
                if *closed {
                    return Ok(CoreLibOutcome::throw(
                        BuiltInExceptionKind::ObjectDisposedException,
                    ));
                }
                let len = i64::try_from(buffer.len()).unwrap_or(i64::MAX);
                Ok(CoreLibOutcome::Returned(Some(CoreValue::I64(len))))
            }
            other => Err(ForgeError::runtime(
                506,
                format!("expected MemoryStream, found {}", other.runtime_type_id()),
            )),
        },
        ("SetLength", [ElementType::I8]) => {
            let new_len = require_arg(args, 0)?.expect_i64("MemoryStream.SetLength(long)")?;
            let Ok(len_usize) = usize::try_from(new_len) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            match ctx.heap.get_mut(ms_ref)? {
                HeapObject::MemoryStream {
                    buffer,
                    position,
                    writable,
                    closed,
                } => {
                    if *closed {
                        return Ok(CoreLibOutcome::throw(
                            BuiltInExceptionKind::ObjectDisposedException,
                        ));
                    }
                    if !*writable {
                        return Ok(CoreLibOutcome::throw(
                            BuiltInExceptionKind::NotSupportedException,
                        ));
                    }
                    buffer.resize(len_usize, 0);
                    if *position > len_usize {
                        *position = len_usize;
                    }
                    Ok(CoreLibOutcome::Returned(None))
                }
                other => Err(ForgeError::runtime(
                    506,
                    format!("expected MemoryStream, found {}", other.runtime_type_id()),
                )),
            }
        }
        ("ToArray", []) => {
            // Note: `.NET` explicitly allows `MemoryStream.ToArray()` even after `Dispose()`.
            let bytes = match ctx.heap.get(ms_ref)? {
                HeapObject::MemoryStream { buffer, .. } => buffer.clone(),
                other => {
                    return Err(ForgeError::runtime(
                        506,
                        format!("expected MemoryStream, found {}", other.runtime_type_id()),
                    ));
                }
            };
            let arr_ref = alloc_byte_array(ctx, &bytes, &roots)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                arr_ref,
            ))))
        }
        ("Flush", []) => match ctx.heap.get(ms_ref)? {
            HeapObject::CompressionStream { closed: true, .. } => Ok(CoreLibOutcome::throw(
                BuiltInExceptionKind::ObjectDisposedException,
            )),
            _ => Ok(CoreLibOutcome::Returned(None)),
        },
        ("Dispose" | "Close", []) => dispose_managed_stream_object(ctx, ms_ref),
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

// ============================================================================
// System.IO.StreamWriter / System.IO.TextWriter
// ============================================================================

fn extract_encoding_arg(
    ctx: &CoreLibContext<'_>,
    val: CoreValue,
) -> Result<core::result::Result<EncodingKind, BuiltInExceptionKind>> {
    match val {
        CoreValue::Null => Ok(Err(BuiltInExceptionKind::ArgumentNullException)),
        CoreValue::ObjectRef(r) => Ok(Ok(ctx.heap.get_encoding(r)?)),
        other => Err(ForgeError::runtime(
            509,
            format!("expected System.Text.Encoding, found {other}"),
        )),
    }
}

#[allow(clippy::too_many_lines)]
pub(crate) fn dispatch_stream_writer_ctor(
    ctx: &mut CoreLibContext<'_>,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(None, args);
    match sig.params.as_slice() {
        // StreamWriter(Stream)
        [ElementType::Class(_)] => {
            let stream_val = require_arg(args, 0)?;
            let CoreValue::ObjectRef(ms_ref) = stream_val else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentNullException,
                    "Value cannot be null. (Parameter 'stream')",
                ));
            };
            ctx.maybe_gc(&roots)?;
            let sw = ctx.heap.alloc_stream_writer(
                StreamWriterTarget::MemoryStream {
                    stream: ms_ref,
                    leave_open: false,
                },
                EncodingKind::Utf8,
            )?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(sw))))
        }
        // StreamWriter(Stream, Encoding)
        [ElementType::Class(_), ElementType::Class(_)] => {
            let stream_val = require_arg(args, 0)?;
            let CoreValue::ObjectRef(ms_ref) = stream_val else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            };
            let enc = match extract_encoding_arg(ctx, require_arg(args, 1)?)? {
                Ok(e) => e,
                Err(ex) => return Ok(CoreLibOutcome::throw(ex)),
            };
            ctx.maybe_gc(&roots)?;
            let sw = ctx.heap.alloc_stream_writer(
                StreamWriterTarget::MemoryStream {
                    stream: ms_ref,
                    leave_open: false,
                },
                enc,
            )?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(sw))))
        }
        // StreamWriter(Stream, Encoding, int bufferSize, bool leaveOpen)
        [
            ElementType::Class(_),
            ElementType::Class(_),
            ElementType::I4,
            ElementType::Boolean,
        ] => {
            let stream_val = require_arg(args, 0)?;
            let CoreValue::ObjectRef(ms_ref) = stream_val else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            };
            let enc = match extract_encoding_arg(ctx, require_arg(args, 1)?)? {
                Ok(e) => e,
                Err(ex) => return Ok(CoreLibOutcome::throw(ex)),
            };
            let leave_open =
                require_arg(args, 3)?.expect_i32("StreamWriter..ctor(..., bool leaveOpen)")? != 0;
            ctx.maybe_gc(&roots)?;
            let sw = ctx.heap.alloc_stream_writer(
                StreamWriterTarget::MemoryStream {
                    stream: ms_ref,
                    leave_open,
                },
                enc,
            )?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(sw))))
        }
        // StreamWriter(string path)
        [ElementType::String] => create_file_stream_writer(
            ctx,
            require_arg(args, 0)?,
            false,
            EncodingKind::Utf8,
            &roots,
        ),
        // StreamWriter(string path, bool append)
        [ElementType::String, ElementType::Boolean] => {
            let append = require_arg(args, 1)?.expect_i32("StreamWriter(string, bool)")? != 0;
            create_file_stream_writer(
                ctx,
                require_arg(args, 0)?,
                append,
                EncodingKind::Utf8,
                &roots,
            )
        }
        // StreamWriter(string path, bool append, Encoding)
        [
            ElementType::String,
            ElementType::Boolean,
            ElementType::Class(_),
        ] => {
            let append =
                require_arg(args, 1)?.expect_i32("StreamWriter(string, bool, Encoding)")? != 0;
            let enc = match extract_encoding_arg(ctx, require_arg(args, 2)?)? {
                Ok(e) => e,
                Err(ex) => return Ok(CoreLibOutcome::throw(ex)),
            };
            create_file_stream_writer(ctx, require_arg(args, 0)?, append, enc, &roots)
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

fn create_file_stream_writer(
    ctx: &mut CoreLibContext<'_>,
    path_val: CoreValue,
    append: bool,
    encoding: EncodingKind,
    roots: &[GcRef],
) -> Result<CoreLibOutcome> {
    let CoreValue::ObjectRef(path_ref) = path_val else {
        return Ok(CoreLibOutcome::throw_with_message(
            BuiltInExceptionKind::ArgumentNullException,
            "Value cannot be null. (Parameter 'path')",
        ));
    };
    let path = ctx.heap.get_string(path_ref)?.to_owned();
    if path.is_empty() {
        return Ok(CoreLibOutcome::throw_with_message(
            BuiltInExceptionKind::ArgumentException,
            "Empty path name is not legal.",
        ));
    }
    let open_res = if append {
        OpenOptions::new().create(true).append(true).open(&path)
    } else {
        OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&path)
    };
    if let Err(err) = open_res {
        return Ok(map_stream_io_error(&err, &path, true));
    }
    ctx.maybe_gc(roots)?;
    let sw = ctx
        .heap
        .alloc_stream_writer(StreamWriterTarget::FilePath { path }, encoding)?;
    Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(sw))))
}

/// Flushes buffered bytes from `StreamWriter` `sw_ref` into its target (`MemoryStream` or file).
pub(crate) fn flush_stream_writer(
    ctx: &mut CoreLibContext<'_>,
    sw_ref: GcRef,
) -> Result<CoreLibOutcome> {
    let (target, pending) = match ctx.heap.get_mut(sw_ref)? {
        HeapObject::StreamWriter {
            target,
            buffer,
            closed,
            ..
        } => {
            if *closed {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ObjectDisposedException,
                ));
            }
            (target.clone(), core::mem::take(buffer))
        }
        other => {
            return Err(ForgeError::runtime(
                506,
                format!("expected StreamWriter, found {}", other.runtime_type_id()),
            ));
        }
    };

    if pending.is_empty() {
        return Ok(CoreLibOutcome::Returned(None));
    }

    match target {
        StreamWriterTarget::MemoryStream { stream, .. } => {
            match write_bytes_to_managed_stream(ctx, stream, &pending)? {
                Ok(()) => Ok(CoreLibOutcome::Returned(None)),
                Err(outcome) => Ok(outcome),
            }
        }
        StreamWriterTarget::FilePath { path } => {
            let res = OpenOptions::new()
                .create(true)
                .append(true)
                .open(&path)
                .and_then(|mut f| f.write_all(&pending));
            match res {
                Ok(()) => Ok(CoreLibOutcome::Returned(None)),
                Err(err) => Ok(map_stream_io_error(&err, &path, true)),
            }
        }
    }
}

/// Disposes a managed `MemoryStream`, `GZipStream`, `DeflateStream`, `StreamWriter`, or
/// `StreamReader`, flushing any buffered `StreamWriter` output or finalizing compressed
/// streams first.
///
/// # Errors
///
/// Returns a [`ForgeError`] if heap inspection fails.
pub fn dispose_managed_stream_object(
    ctx: &mut CoreLibContext<'_>,
    obj_ref: GcRef,
) -> Result<CoreLibOutcome> {
    match ctx.heap.get(obj_ref)? {
        HeapObject::MemoryStream { .. } => {
            if let HeapObject::MemoryStream { closed, .. } = ctx.heap.get_mut(obj_ref)? {
                *closed = true;
            }
            Ok(CoreLibOutcome::Returned(None))
        }
        HeapObject::CompressionStream { closed: true, .. }
        | HeapObject::StreamWriter { closed: true, .. } => Ok(CoreLibOutcome::Returned(None)),
        HeapObject::CompressionStream { closed: false, .. } => {
            let (kind, mode, base_stream, leave_open, pending) = match ctx.heap.get_mut(obj_ref)? {
                HeapObject::CompressionStream {
                    kind,
                    mode,
                    base_stream,
                    leave_open,
                    write_buffer,
                    closed,
                    ..
                } => {
                    *closed = true;
                    (
                        *kind,
                        *mode,
                        *base_stream,
                        *leave_open,
                        core::mem::take(write_buffer),
                    )
                }
                _ => return Ok(CoreLibOutcome::Returned(None)),
            };
            let mut outcome = CoreLibOutcome::Returned(None);
            if mode == CompressionModeKind::Compress {
                let compressed = compress_bytes(kind, &pending);
                if let Err(err_outcome) =
                    write_bytes_to_managed_stream(ctx, base_stream, &compressed)?
                {
                    outcome = err_outcome;
                }
            }
            if !leave_open {
                let base_dispose = dispose_managed_stream_object(ctx, base_stream)?;
                if matches!(outcome, CoreLibOutcome::Returned(_))
                    && matches!(base_dispose, CoreLibOutcome::Thrown { .. })
                {
                    outcome = base_dispose;
                }
            }
            Ok(outcome)
        }
        HeapObject::StreamWriter { closed: false, .. } => {
            let flush_outcome = flush_stream_writer(ctx, obj_ref)?;
            let target_to_close = match ctx.heap.get_mut(obj_ref)? {
                HeapObject::StreamWriter { target, closed, .. } => {
                    *closed = true;
                    match target {
                        StreamWriterTarget::MemoryStream {
                            stream,
                            leave_open: false,
                        } => Some(*stream),
                        _ => None,
                    }
                }
                _ => None,
            };
            if let Some(stream_ref) = target_to_close {
                let _ = dispose_managed_stream_object(ctx, stream_ref)?;
            }
            Ok(flush_outcome)
        }
        HeapObject::StreamReader { .. } => {
            let target_to_close = match ctx.heap.get_mut(obj_ref)? {
                HeapObject::StreamReader {
                    stream,
                    leave_open,
                    closed,
                    ..
                } => {
                    *closed = true;
                    if *leave_open { None } else { *stream }
                }
                _ => None,
            };
            if let Some(stream_ref) = target_to_close {
                let _ = dispose_managed_stream_object(ctx, stream_ref)?;
            }
            Ok(CoreLibOutcome::Returned(None))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

fn format_writer_arg(
    ctx: &mut CoreLibContext<'_>,
    param_ty: &ElementType,
    arg: CoreValue,
) -> Result<String> {
    match param_ty {
        ElementType::String => match arg {
            CoreValue::Null => Ok(String::new()),
            CoreValue::ObjectRef(s) => Ok(ctx.heap.get_string(s)?.to_owned()),
            other => Err(ForgeError::runtime(
                509,
                format!("StreamWriter expected string, found {other}"),
            )),
        },
        ElementType::Char => {
            let raw = arg.expect_i32("StreamWriter.Write(char)")?;
            let ch = char::from_u32(u32::from(u16::try_from(raw & 0xFFFF).unwrap_or(0)))
                .unwrap_or(char::REPLACEMENT_CHARACTER);
            Ok(ch.to_string())
        }
        ElementType::Boolean => {
            let b = arg.expect_i32("StreamWriter.Write(bool)")? != 0;
            Ok(if b {
                String::from("True")
            } else {
                String::from("False")
            })
        }
        ElementType::I4 => Ok(arg.expect_i32("StreamWriter.Write(int)")?.to_string()),
        ElementType::U4 => Ok(arg
            .expect_i32("StreamWriter.Write(uint)")?
            .cast_unsigned()
            .to_string()),
        ElementType::I8 => Ok(arg.expect_i64("StreamWriter.Write(long)")?.to_string()),
        ElementType::U8 => Ok(arg
            .expect_i64("StreamWriter.Write(ulong)")?
            .cast_unsigned()
            .to_string()),
        ElementType::R4 => Ok(format_f32_invariant(
            arg.expect_f32("StreamWriter.Write(float)")?,
        )),
        ElementType::R8 => Ok(format_f64_invariant(
            arg.expect_f64("StreamWriter.Write(double)")?,
        )),
        _ => format_core_value_to_string(ctx, arg),
    }
}

pub(crate) fn dispatch_stream_writer_instance(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    receiver: CoreValue,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let CoreValue::ObjectRef(sw_ref) = receiver else {
        if receiver == CoreValue::Null {
            return Ok(CoreLibOutcome::throw(
                BuiltInExceptionKind::NullReferenceException,
            ));
        }
        return Err(ForgeError::runtime(
            509,
            format!("StreamWriter::{method_name} requires object receiver, found {receiver}"),
        ));
    };

    match (method_name, sig.params.as_slice()) {
        ("Write", [param_ty]) => {
            let text = format_writer_arg(ctx, param_ty, require_arg(args, 0)?)?;
            match ctx.heap.get_mut(sw_ref)? {
                HeapObject::StreamWriter {
                    encoding,
                    buffer,
                    closed,
                    ..
                } => {
                    if *closed {
                        return Ok(CoreLibOutcome::throw(
                            BuiltInExceptionKind::ObjectDisposedException,
                        ));
                    }
                    buffer.extend_from_slice(&encode_text(*encoding, &text));
                    Ok(CoreLibOutcome::Returned(None))
                }
                other => Err(ForgeError::runtime(
                    506,
                    format!("expected StreamWriter, found {}", other.runtime_type_id()),
                )),
            }
        }
        ("WriteLine", []) => match ctx.heap.get_mut(sw_ref)? {
            HeapObject::StreamWriter {
                encoding,
                buffer,
                closed,
                ..
            } => {
                if *closed {
                    return Ok(CoreLibOutcome::throw(
                        BuiltInExceptionKind::ObjectDisposedException,
                    ));
                }
                buffer.extend_from_slice(&encode_text(*encoding, PLATFORM_NEWLINE));
                Ok(CoreLibOutcome::Returned(None))
            }
            other => Err(ForgeError::runtime(
                506,
                format!("expected StreamWriter, found {}", other.runtime_type_id()),
            )),
        },
        ("WriteLine", [param_ty]) => {
            let mut text = format_writer_arg(ctx, param_ty, require_arg(args, 0)?)?;
            text.push_str(PLATFORM_NEWLINE);
            match ctx.heap.get_mut(sw_ref)? {
                HeapObject::StreamWriter {
                    encoding,
                    buffer,
                    closed,
                    ..
                } => {
                    if *closed {
                        return Ok(CoreLibOutcome::throw(
                            BuiltInExceptionKind::ObjectDisposedException,
                        ));
                    }
                    buffer.extend_from_slice(&encode_text(*encoding, &text));
                    Ok(CoreLibOutcome::Returned(None))
                }
                other => Err(ForgeError::runtime(
                    506,
                    format!("expected StreamWriter, found {}", other.runtime_type_id()),
                )),
            }
        }
        ("Flush", []) => flush_stream_writer(ctx, sw_ref),
        ("Dispose" | "Close", []) => dispose_managed_stream_object(ctx, sw_ref),
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

// ============================================================================
// System.IO.StreamReader / System.IO.TextReader
// ============================================================================

pub(crate) fn dispatch_stream_reader_ctor(
    ctx: &mut CoreLibContext<'_>,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(None, args);
    match sig.params.as_slice() {
        // StreamReader(Stream)
        [ElementType::Class(_)] => {
            let stream_val = require_arg(args, 0)?;
            let CoreValue::ObjectRef(ms_ref) = stream_val else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentNullException,
                    "Value cannot be null. (Parameter 'stream')",
                ));
            };
            ctx.maybe_gc(&roots)?;
            let sr = ctx.heap.alloc_stream_reader(
                Some(ms_ref),
                false,
                EncodingKind::Utf8,
                Vec::new(),
            )?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(sr))))
        }
        // StreamReader(Stream, Encoding)
        [ElementType::Class(_), ElementType::Class(_)] => {
            let stream_val = require_arg(args, 0)?;
            let CoreValue::ObjectRef(ms_ref) = stream_val else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            };
            let enc = match extract_encoding_arg(ctx, require_arg(args, 1)?)? {
                Ok(e) => e,
                Err(ex) => return Ok(CoreLibOutcome::throw(ex)),
            };
            ctx.maybe_gc(&roots)?;
            let sr = ctx
                .heap
                .alloc_stream_reader(Some(ms_ref), false, enc, Vec::new())?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(sr))))
        }
        // StreamReader(Stream, bool detectEncodingFromByteOrderMarks)
        [ElementType::Class(_), ElementType::Boolean] => {
            let stream_val = require_arg(args, 0)?;
            let CoreValue::ObjectRef(ms_ref) = stream_val else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            };
            ctx.maybe_gc(&roots)?;
            let sr = ctx.heap.alloc_stream_reader(
                Some(ms_ref),
                false,
                EncodingKind::Utf8,
                Vec::new(),
            )?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(sr))))
        }
        // StreamReader(Stream, Encoding, bool detectBom, int bufferSize, bool leaveOpen)
        [
            ElementType::Class(_),
            ElementType::Class(_),
            ElementType::Boolean,
            ElementType::I4,
            ElementType::Boolean,
        ] => {
            let stream_val = require_arg(args, 0)?;
            let CoreValue::ObjectRef(ms_ref) = stream_val else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            };
            let enc = match extract_encoding_arg(ctx, require_arg(args, 1)?)? {
                Ok(e) => e,
                Err(ex) => return Ok(CoreLibOutcome::throw(ex)),
            };
            let leave_open =
                require_arg(args, 4)?.expect_i32("StreamReader..ctor(..., bool leaveOpen)")? != 0;
            ctx.maybe_gc(&roots)?;
            let sr = ctx
                .heap
                .alloc_stream_reader(Some(ms_ref), leave_open, enc, Vec::new())?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(sr))))
        }
        // StreamReader(string path)
        [ElementType::String] => {
            create_file_stream_reader(ctx, require_arg(args, 0)?, EncodingKind::Utf8, &roots)
        }
        // StreamReader(string path, Encoding)
        [ElementType::String, ElementType::Class(_)] => {
            let enc = match extract_encoding_arg(ctx, require_arg(args, 1)?)? {
                Ok(e) => e,
                Err(ex) => return Ok(CoreLibOutcome::throw(ex)),
            };
            create_file_stream_reader(ctx, require_arg(args, 0)?, enc, &roots)
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

fn create_file_stream_reader(
    ctx: &mut CoreLibContext<'_>,
    path_val: CoreValue,
    encoding: EncodingKind,
    roots: &[GcRef],
) -> Result<CoreLibOutcome> {
    let CoreValue::ObjectRef(path_ref) = path_val else {
        return Ok(CoreLibOutcome::throw_with_message(
            BuiltInExceptionKind::ArgumentNullException,
            "Value cannot be null. (Parameter 'path')",
        ));
    };
    let path = ctx.heap.get_string(path_ref)?.to_owned();
    if path.is_empty() {
        return Ok(CoreLibOutcome::throw_with_message(
            BuiltInExceptionKind::ArgumentException,
            "Empty path name is not legal.",
        ));
    }
    let bytes = match fs::read(&path) {
        Ok(b) => b,
        Err(err) => return Ok(map_stream_io_error(&err, &path, false)),
    };
    ctx.maybe_gc(roots)?;
    let sr = ctx.heap.alloc_stream_reader(None, false, encoding, bytes)?;
    Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(sr))))
}

fn refill_stream_reader(
    ctx: &mut CoreLibContext<'_>,
    sr_ref: GcRef,
) -> Result<core::result::Result<(), CoreLibOutcome>> {
    let (stream_opt, closed) = match ctx.heap.get(sr_ref)? {
        HeapObject::StreamReader { stream, closed, .. } => (*stream, *closed),
        other => {
            return Err(ForgeError::runtime(
                506,
                format!("expected StreamReader, found {}", other.runtime_type_id()),
            ));
        }
    };
    if closed {
        return Ok(Err(CoreLibOutcome::throw(
            BuiltInExceptionKind::ObjectDisposedException,
        )));
    }

    let extra: Vec<u8> = if let Some(stream_ref) = stream_opt {
        match read_all_from_managed_stream(ctx, stream_ref)? {
            Ok(bytes) => bytes,
            Err(outcome) => return Ok(Err(outcome)),
        }
    } else {
        Vec::new()
    };

    if let HeapObject::StreamReader {
        buffer,
        byte_pos,
        bom_checked,
        encoding,
        ..
    } = ctx.heap.get_mut(sr_ref)?
    {
        buffer.extend_from_slice(&extra);
        if !*bom_checked {
            *bom_checked = true;
            if *encoding == EncodingKind::Utf8
                && buffer.len() >= 3
                && buffer[0] == 0xEF
                && buffer[1] == 0xBB
                && buffer[2] == 0xBF
            {
                *byte_pos = 3;
            }
        }
    }
    Ok(Ok(()))
}

#[allow(clippy::too_many_lines)]
pub(crate) fn dispatch_stream_reader_instance(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    receiver: CoreValue,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let CoreValue::ObjectRef(sr_ref) = receiver else {
        if receiver == CoreValue::Null {
            return Ok(CoreLibOutcome::throw(
                BuiltInExceptionKind::NullReferenceException,
            ));
        }
        return Err(ForgeError::runtime(
            509,
            format!("StreamReader::{method_name} requires object receiver, found {receiver}"),
        ));
    };
    let roots = collect_roots(Some(receiver), args);

    match (method_name, sig.params.as_slice()) {
        ("ReadLine", []) => {
            if let Err(outcome) = refill_stream_reader(ctx, sr_ref)? {
                return Ok(outcome);
            }
            let line_opt = match ctx.heap.get_mut(sr_ref)? {
                HeapObject::StreamReader {
                    buffer,
                    byte_pos,
                    encoding,
                    ..
                } => {
                    if *byte_pos >= buffer.len() {
                        None
                    } else {
                        let start = *byte_pos;
                        let mut i = start;
                        while i < buffer.len() && buffer[i] != b'\n' && buffer[i] != b'\r' {
                            i += 1;
                        }
                        let line_bytes = &buffer[start..i];
                        let decoded = decode_text(*encoding, line_bytes);
                        if i < buffer.len() {
                            if buffer[i] == b'\r' {
                                i += 1;
                                if i < buffer.len() && buffer[i] == b'\n' {
                                    i += 1;
                                }
                            } else if buffer[i] == b'\n' {
                                i += 1;
                            }
                        }
                        *byte_pos = i;
                        Some(decoded)
                    }
                }
                other => {
                    return Err(ForgeError::runtime(
                        506,
                        format!("expected StreamReader, found {}", other.runtime_type_id()),
                    ));
                }
            };
            match line_opt {
                Some(line) => {
                    ctx.maybe_gc(&roots)?;
                    let line_ref = ctx.heap.alloc_string(line)?;
                    Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                        line_ref,
                    ))))
                }
                None => Ok(CoreLibOutcome::Returned(Some(CoreValue::Null))),
            }
        }
        ("ReadToEnd", []) => {
            if let Err(outcome) = refill_stream_reader(ctx, sr_ref)? {
                return Ok(outcome);
            }
            let text = match ctx.heap.get_mut(sr_ref)? {
                HeapObject::StreamReader {
                    buffer,
                    byte_pos,
                    encoding,
                    ..
                } => {
                    let s = decode_text(*encoding, &buffer[*byte_pos..]);
                    *byte_pos = buffer.len();
                    s
                }
                other => {
                    return Err(ForgeError::runtime(
                        506,
                        format!("expected StreamReader, found {}", other.runtime_type_id()),
                    ));
                }
            };
            ctx.maybe_gc(&roots)?;
            let text_ref = ctx.heap.alloc_string(text)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                text_ref,
            ))))
        }
        ("get_EndOfStream", []) => {
            if let Err(outcome) = refill_stream_reader(ctx, sr_ref)? {
                return Ok(outcome);
            }
            let eof = match ctx.heap.get(sr_ref)? {
                HeapObject::StreamReader {
                    buffer, byte_pos, ..
                } => *byte_pos >= buffer.len(),
                other => {
                    return Err(ForgeError::runtime(
                        506,
                        format!("expected StreamReader, found {}", other.runtime_type_id()),
                    ));
                }
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                eof,
            )))))
        }
        ("Peek", []) => {
            if let Err(outcome) = refill_stream_reader(ctx, sr_ref)? {
                return Ok(outcome);
            }
            let ch_val = match ctx.heap.get(sr_ref)? {
                HeapObject::StreamReader {
                    buffer,
                    byte_pos,
                    encoding,
                    ..
                } => {
                    if *byte_pos >= buffer.len() {
                        -1
                    } else {
                        let s = decode_text(*encoding, &buffer[*byte_pos..]);
                        s.encode_utf16().next().map_or(-1, i32::from)
                    }
                }
                other => {
                    return Err(ForgeError::runtime(
                        506,
                        format!("expected StreamReader, found {}", other.runtime_type_id()),
                    ));
                }
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(ch_val))))
        }
        ("Dispose" | "Close", []) => dispose_managed_stream_object(ctx, sr_ref),
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}
