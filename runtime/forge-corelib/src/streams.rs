//! `System.IO.MemoryStream`, `System.IO.FileStream`, `System.IO.BinaryReader`,
//! `System.IO.BinaryWriter`, `System.IO.StreamReader`, and `System.IO.StreamWriter`
//! clean-room BCL intrinsics (`Phase 15C` & `Phase 18A`).

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};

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

/// Kind of fixed-width little-endian primitive read performed by `System.IO.BinaryReader`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinaryReadKind {
    /// `ReadBoolean()` (1 byte).
    Bool,
    /// `ReadByte()` (1 byte unsigned).
    Byte,
    /// `ReadSByte()` (1 byte signed).
    SByte,
    /// `ReadInt16()` (2 bytes LE signed).
    Int16,
    /// `ReadUInt16()` (2 bytes LE unsigned).
    UInt16,
    /// `ReadInt32()` (4 bytes LE signed).
    Int32,
    /// `ReadUInt32()` (4 bytes LE unsigned).
    UInt32,
    /// `ReadInt64()` (8 bytes LE signed).
    Int64,
    /// `ReadUInt64()` (8 bytes LE unsigned).
    UInt64,
    /// `ReadSingle()` (4 bytes LE IEEE-754 float32).
    Single,
    /// `ReadDouble()` (8 bytes LE IEEE-754 float64).
    Double,
}

impl BinaryReadKind {
    /// Returns the exact number of bytes required for this primitive read.
    pub const fn byte_len(self) -> usize {
        match self {
            Self::Bool | Self::Byte | Self::SByte => 1,
            Self::Int16 | Self::UInt16 => 2,
            Self::Int32 | Self::UInt32 | Self::Single => 4,
            Self::Int64 | Self::UInt64 | Self::Double => 8,
        }
    }

    /// Decodes `bytes` (whose length MUST equal [`Self::byte_len`]) into a [`CoreValue`].
    pub fn decode(self, bytes: &[u8]) -> CoreValue {
        match self {
            Self::Bool => CoreValue::I32(i32::from(bytes[0] != 0)),
            Self::Byte => CoreValue::I32(i32::from(bytes[0])),
            Self::SByte => CoreValue::I32(i32::from(i8::from_le_bytes([bytes[0]]))),
            Self::Int16 => CoreValue::I32(i32::from(i16::from_le_bytes([bytes[0], bytes[1]]))),
            Self::UInt16 => CoreValue::I32(i32::from(u16::from_le_bytes([bytes[0], bytes[1]]))),
            Self::Int32 => {
                CoreValue::I32(i32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
            }
            Self::UInt32 => CoreValue::I32(
                u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]).cast_signed(),
            ),
            Self::Int64 => CoreValue::I64(i64::from_le_bytes([
                bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
            ])),
            Self::UInt64 => CoreValue::I64(
                u64::from_le_bytes([
                    bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
                ])
                .cast_signed(),
            ),
            Self::Single => {
                CoreValue::F32(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
            }
            Self::Double => CoreValue::F64(u64::from_le_bytes([
                bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
            ])),
        }
    }
}

/// Blocking read operation requested on a `System.Net.Sockets.NetworkStream`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetworkStreamReadOp {
    /// `Stream.Read(byte[], int, int)` into `arr_ref[offset..offset + count]`.
    IntoArray {
        /// Target managed `byte[]` handle.
        arr_ref: GcRef,
        /// Starting element offset.
        offset: usize,
        /// Maximum byte count to read.
        count: usize,
    },
    /// `Stream.Read(Span<byte>)` into `backing[offset..offset + length]`.
    IntoSpan {
        /// Backing array/empty span target.
        backing: SpanBacking,
        /// Starting offset in `backing`.
        offset: usize,
        /// Maximum byte count to read.
        length: usize,
    },
    /// `Stream.ReadByte()` returning byte (`0..=255`) or `-1` on EOF.
    ReadByte,
    /// `BinaryReader.Read*()` fixed-size little-endian primitive read.
    BinaryFixed(BinaryReadKind),
    /// `BinaryReader.ReadBytes(int)` reading up to `count` bytes into a new `byte[]`.
    BinaryBytes {
        /// Maximum byte count to read.
        count: usize,
    },
    /// `BinaryReader.ReadString()` reading a 7-bit length prefix followed by encoded bytes.
    BinaryString {
        /// Character encoding of the `BinaryReader`.
        encoding: EncodingKind,
    },
    /// `Stream.CopyTo(Stream)` reading until EOF and writing into `dest_stream`.
    CopyTo {
        /// Destination managed stream handle.
        dest_stream: GcRef,
    },
    /// `StreamReader.ReadLine()` reading bytes from `NetworkStream` until `\n` or EOF.
    StreamReaderLine {
        /// Owning `StreamReader` handle.
        sr_ref: GcRef,
        /// Character encoding.
        encoding: EncodingKind,
    },
    /// `StreamReader.ReadToEnd()` reading bytes from `NetworkStream` until EOF.
    StreamReaderToEnd {
        /// Owning `StreamReader` handle.
        sr_ref: GcRef,
        /// Character encoding.
        encoding: EncodingKind,
    },
}

/// Encodes `value` using `.NET`'s 7-bit unsigned integer varint format (LEB128) used by
/// `BinaryWriter.Write7BitEncodedInt` and `BinaryWriter.Write(string)`.
pub fn encode_7bit_uint(mut value: u32, out: &mut Vec<u8>) {
    while value >= 0x80 {
        #[allow(clippy::cast_possible_truncation)]
        out.push(((value & 0x7F) as u8) | 0x80);
        value >>= 7;
    }
    #[allow(clippy::cast_possible_truncation)]
    out.push(value as u8);
}

static NEXT_FILE_HANDLE_ID: AtomicU64 = AtomicU64::new(1);
static OPEN_FILE_HANDLES: OnceLock<Mutex<HashMap<u64, File>>> = OnceLock::new();

fn file_table() -> &'static Mutex<HashMap<u64, File>> {
    OPEN_FILE_HANDLES.get_or_init(|| Mutex::new(HashMap::new()))
}

fn register_file_handle(file: File) -> u64 {
    let id = NEXT_FILE_HANDLE_ID.fetch_add(1, Ordering::Relaxed);
    let mut map = file_table()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    map.insert(id, file);
    id
}

fn close_file_handle(id: u64) {
    let mut map = file_table()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let _ = map.remove(&id);
}

fn with_file_handle<R>(id: u64, f: impl FnOnce(&mut File) -> R) -> Option<R> {
    let mut map = file_table()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    map.get_mut(&id).map(f)
}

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

enum StreamWriteResult {
    Done,
    Thrown(CoreLibOutcome),
    NetworkWrite { stream_id: u64, data: Vec<u8> },
}

#[allow(clippy::too_many_lines)]
fn write_bytes_to_managed_stream(
    ctx: &mut CoreLibContext<'_>,
    stream_ref: GcRef,
    data: &[u8],
) -> Result<StreamWriteResult> {
    match ctx.heap.get_mut(stream_ref)? {
        HeapObject::MemoryStream {
            buffer,
            position,
            writable,
            closed,
        } => {
            if *closed {
                return Ok(StreamWriteResult::Thrown(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ObjectDisposedException,
                )));
            }
            if !*writable {
                return Ok(StreamWriteResult::Thrown(CoreLibOutcome::throw(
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
            Ok(StreamWriteResult::Done)
        }
        HeapObject::FileStream {
            handle_id,
            path,
            can_write,
            closed,
            ..
        } => {
            if *closed {
                return Ok(StreamWriteResult::Thrown(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ObjectDisposedException,
                )));
            }
            if !*can_write {
                return Ok(StreamWriteResult::Thrown(CoreLibOutcome::throw(
                    BuiltInExceptionKind::NotSupportedException,
                )));
            }
            let hid = *handle_id;
            let p = path.clone();
            let Some(res) = with_file_handle(hid, |file| file.write_all(data)) else {
                return Ok(StreamWriteResult::Thrown(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ObjectDisposedException,
                )));
            };
            match res {
                Ok(()) => Ok(StreamWriteResult::Done),
                Err(err) => Ok(StreamWriteResult::Thrown(map_stream_io_error(
                    &err, &p, false,
                ))),
            }
        }
        HeapObject::NetworkStream { stream_id, closed } => {
            if *closed {
                return Ok(StreamWriteResult::Thrown(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ObjectDisposedException,
                )));
            }
            Ok(StreamWriteResult::NetworkWrite {
                stream_id: *stream_id,
                data: data.to_vec(),
            })
        }
        HeapObject::CompressionStream {
            mode,
            write_buffer,
            closed,
            ..
        } => {
            if *closed {
                return Ok(StreamWriteResult::Thrown(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ObjectDisposedException,
                )));
            }
            if *mode != CompressionModeKind::Compress {
                return Ok(StreamWriteResult::Thrown(
                    CoreLibOutcome::throw_with_message(
                        BuiltInExceptionKind::InvalidOperationException,
                        "Writing to a compression stream opened in Decompress mode is not supported.",
                    ),
                ));
            }
            write_buffer.extend_from_slice(data);
            Ok(StreamWriteResult::Done)
        }
        HeapObject::ZipEntryStream {
            can_write,
            buffer,
            position,
            dirty,
            closed,
            ..
        } => {
            if *closed {
                return Ok(StreamWriteResult::Thrown(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ObjectDisposedException,
                )));
            }
            if !*can_write {
                return Ok(StreamWriteResult::Thrown(CoreLibOutcome::throw(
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
            *dirty = true;
            Ok(StreamWriteResult::Done)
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

/// Writes `data` directly into a non-network managed stream (`MemoryStream`, `FileStream`,
/// `GZipStream`, `DeflateStream`). Used by `forge-interpreter` when completing `CopyTo` from
/// a `NetworkStream`.
///
/// # Errors
///
/// Returns a [`ForgeError`] if `stream_ref` is invalid or not a stream.
pub fn write_bytes_to_local_stream(
    ctx: &mut CoreLibContext<'_>,
    stream_ref: GcRef,
    data: &[u8],
) -> Result<CoreLibOutcome> {
    Ok(stream_write_to_outcome(write_bytes_to_managed_stream(
        ctx, stream_ref, data,
    )?))
}

fn stream_write_to_outcome(res: StreamWriteResult) -> CoreLibOutcome {
    match res {
        StreamWriteResult::Done => CoreLibOutcome::Returned(None),
        StreamWriteResult::Thrown(outcome) => outcome,
        StreamWriteResult::NetworkWrite { stream_id, data } => CoreLibOutcome::NetworkStreamWrite {
            stream_id,
            data,
            close_stream_id: None,
        },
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

#[allow(clippy::too_many_lines)]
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
        HeapObject::FileStream {
            handle_id,
            path,
            can_read,
            closed,
            ..
        } => {
            if *closed {
                return Ok(Err(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ObjectDisposedException,
                )));
            }
            if !*can_read {
                return Ok(Err(CoreLibOutcome::throw(
                    BuiltInExceptionKind::NotSupportedException,
                )));
            }
            if max_count == 0 {
                return Ok(Ok(Vec::new()));
            }
            let hid = *handle_id;
            let p = path.clone();
            let mut buf = vec![0u8; max_count];
            let Some(res) = with_file_handle(hid, |file| file.read(&mut buf)) else {
                return Ok(Err(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ObjectDisposedException,
                )));
            };
            match res {
                Ok(n) => {
                    buf.truncate(n);
                    Ok(Ok(buf))
                }
                Err(err) => Ok(Err(map_stream_io_error(&err, &p, false))),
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
        HeapObject::ZipEntryStream {
            can_read,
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
            if !*can_read {
                return Ok(Err(CoreLibOutcome::throw(
                    BuiltInExceptionKind::NotSupportedException,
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
#[allow(clippy::too_many_lines)]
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
        HeapObject::FileStream {
            handle_id,
            path,
            can_read,
            closed,
            ..
        } => {
            if *closed {
                return Ok(Err(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ObjectDisposedException,
                )));
            }
            if !*can_read {
                return Ok(Err(CoreLibOutcome::throw(
                    BuiltInExceptionKind::NotSupportedException,
                )));
            }
            let hid = *handle_id;
            let p = path.clone();
            let mut buf = Vec::new();
            let Some(res) = with_file_handle(hid, |file| file.read_to_end(&mut buf)) else {
                return Ok(Err(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ObjectDisposedException,
                )));
            };
            match res {
                Ok(_) => Ok(Ok(buf)),
                Err(err) => Ok(Err(map_stream_io_error(&err, &p, false))),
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
        HeapObject::ZipEntryStream {
            can_read,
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
            if !*can_read {
                return Ok(Err(CoreLibOutcome::throw(
                    BuiltInExceptionKind::NotSupportedException,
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
            Ok(stream_write_to_outcome(write_bytes_to_managed_stream(
                ctx,
                ms_ref,
                &raw[off..off + cnt],
            )?))
        }
        ("Write", [ElementType::GenericInst { .. }]) => {
            let raw = read_span_bytes_for_stream(ctx, require_arg(args, 0)?)?;
            Ok(stream_write_to_outcome(write_bytes_to_managed_stream(
                ctx, ms_ref, &raw,
            )?))
        }
        ("WriteByte", [ElementType::U1]) => {
            let b = require_arg(args, 0)?
                .expect_i32("Stream.WriteByte(byte)")?
                .to_le_bytes()[0];
            Ok(stream_write_to_outcome(write_bytes_to_managed_stream(
                ctx,
                ms_ref,
                &[b],
            )?))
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
            if let HeapObject::NetworkStream { stream_id, closed } = *ctx.heap.get(ms_ref)? {
                if closed {
                    return Ok(CoreLibOutcome::throw(
                        BuiltInExceptionKind::ObjectDisposedException,
                    ));
                }
                if cnt == 0 {
                    return Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(0))));
                }
                return Ok(CoreLibOutcome::NetworkStreamRead {
                    stream_id,
                    op: NetworkStreamReadOp::IntoArray {
                        arr_ref,
                        offset: off,
                        count: cnt,
                    },
                });
            }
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
            if let HeapObject::NetworkStream { stream_id, closed } = *ctx.heap.get(ms_ref)? {
                if closed {
                    return Ok(CoreLibOutcome::throw(
                        BuiltInExceptionKind::ObjectDisposedException,
                    ));
                }
                if length == 0 {
                    return Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(0))));
                }
                return Ok(CoreLibOutcome::NetworkStreamRead {
                    stream_id,
                    op: NetworkStreamReadOp::IntoSpan {
                        backing,
                        offset,
                        length,
                    },
                });
            }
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
        ("ReadByte", []) => {
            if let HeapObject::NetworkStream { stream_id, closed } = *ctx.heap.get(ms_ref)? {
                if closed {
                    return Ok(CoreLibOutcome::throw(
                        BuiltInExceptionKind::ObjectDisposedException,
                    ));
                }
                return Ok(CoreLibOutcome::NetworkStreamRead {
                    stream_id,
                    op: NetworkStreamReadOp::ReadByte,
                });
            }
            match read_bytes_from_managed_stream(ctx, ms_ref, 1)? {
                Ok(bytes) => {
                    let v = bytes.first().map_or(-1, |&b| i32::from(b));
                    Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(v))))
                }
                Err(outcome) => Ok(outcome),
            }
        }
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
            if let HeapObject::NetworkStream { stream_id, closed } = *ctx.heap.get(ms_ref)? {
                if closed {
                    return Ok(CoreLibOutcome::throw(
                        BuiltInExceptionKind::ObjectDisposedException,
                    ));
                }
                return Ok(CoreLibOutcome::NetworkStreamRead {
                    stream_id,
                    op: NetworkStreamReadOp::CopyTo {
                        dest_stream: dest_ref,
                    },
                });
            }
            let bytes = match read_all_from_managed_stream(ctx, ms_ref)? {
                Ok(b) => b,
                Err(outcome) => return Ok(outcome),
            };
            Ok(stream_write_to_outcome(write_bytes_to_managed_stream(
                ctx, dest_ref, &bytes,
            )?))
        }
        ("get_BaseStream", []) => match ctx.heap.get(ms_ref)? {
            HeapObject::CompressionStream { base_stream, .. } => Ok(CoreLibOutcome::Returned(
                Some(CoreValue::ObjectRef(*base_stream)),
            )),
            _ => Ok(CoreLibOutcome::NotHandled),
        },
        ("get_Name", []) => match ctx.heap.get(ms_ref)? {
            HeapObject::FileStream { path, .. } => {
                let p = path.clone();
                ctx.maybe_gc(&roots)?;
                let r = ctx.heap.alloc_string(p)?;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
            }
            _ => Ok(CoreLibOutcome::NotHandled),
        },
        ("get_CanRead", []) => {
            let can = match ctx.heap.get(ms_ref)? {
                HeapObject::MemoryStream { closed, .. }
                | HeapObject::NetworkStream { closed, .. } => !*closed,
                HeapObject::FileStream {
                    can_read, closed, ..
                }
                | HeapObject::ZipEntryStream {
                    can_read, closed, ..
                } => !*closed && *can_read,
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
                HeapObject::FileStream {
                    can_write, closed, ..
                }
                | HeapObject::ZipEntryStream {
                    can_write, closed, ..
                } => !*closed && *can_write,
                HeapObject::NetworkStream { closed, .. } => !*closed,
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
                HeapObject::MemoryStream { closed, .. } | HeapObject::FileStream { closed, .. } => {
                    !*closed
                }
                HeapObject::ZipEntryStream {
                    can_seek, closed, ..
                } => !*closed && *can_seek,
                _ => false,
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                can,
            )))))
        }
        ("Seek", [ElementType::I8, _]) => {
            let offset = require_arg(args, 0)?.expect_i64("Stream.Seek(long, SeekOrigin)")?;
            let origin = require_arg(args, 1)?.expect_i32("Stream.Seek(long, SeekOrigin)")?;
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
                HeapObject::FileStream {
                    handle_id,
                    path,
                    closed,
                    ..
                } => {
                    if *closed {
                        return Ok(CoreLibOutcome::throw(
                            BuiltInExceptionKind::ObjectDisposedException,
                        ));
                    }
                    let hid = *handle_id;
                    let p = path.clone();
                    let seek_from = match origin {
                        0 => {
                            let Ok(u) = u64::try_from(offset) else {
                                return Ok(CoreLibOutcome::throw_with_message(
                                    BuiltInExceptionKind::IoException,
                                    "An attempt was made to move the position before the beginning of the stream.",
                                ));
                            };
                            SeekFrom::Start(u)
                        }
                        1 => SeekFrom::Current(offset),
                        2 => SeekFrom::End(offset),
                        _ => {
                            return Ok(CoreLibOutcome::throw_with_message(
                                BuiltInExceptionKind::ArgumentException,
                                "Invalid seek origin.",
                            ));
                        }
                    };
                    let Some(res) = with_file_handle(hid, |file| file.seek(seek_from)) else {
                        return Ok(CoreLibOutcome::throw(
                            BuiltInExceptionKind::ObjectDisposedException,
                        ));
                    };
                    match res {
                        Ok(pos) => {
                            let pos_i64 = i64::try_from(pos).unwrap_or(i64::MAX);
                            Ok(CoreLibOutcome::Returned(Some(CoreValue::I64(pos_i64))))
                        }
                        Err(err) => Ok(map_stream_io_error(&err, &p, false)),
                    }
                }
                HeapObject::ZipEntryStream {
                    can_seek,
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
                    if !*can_seek {
                        return Ok(CoreLibOutcome::throw(
                            BuiltInExceptionKind::NotSupportedException,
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
                HeapObject::NetworkStream { .. } | HeapObject::CompressionStream { .. } => Ok(
                    CoreLibOutcome::throw(BuiltInExceptionKind::NotSupportedException),
                ),
                other => Err(ForgeError::runtime(
                    506,
                    format!("expected Stream, found {}", other.runtime_type_id()),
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
            HeapObject::FileStream {
                handle_id,
                path,
                closed,
                ..
            } => {
                if *closed {
                    return Ok(CoreLibOutcome::throw(
                        BuiltInExceptionKind::ObjectDisposedException,
                    ));
                }
                let hid = *handle_id;
                let p = path.clone();
                let Some(res) = with_file_handle(hid, std::io::Seek::stream_position) else {
                    return Ok(CoreLibOutcome::throw(
                        BuiltInExceptionKind::ObjectDisposedException,
                    ));
                };
                match res {
                    Ok(pos) => Ok(CoreLibOutcome::Returned(Some(CoreValue::I64(
                        i64::try_from(pos).unwrap_or(i64::MAX),
                    )))),
                    Err(err) => Ok(map_stream_io_error(&err, &p, false)),
                }
            }
            HeapObject::ZipEntryStream {
                can_seek,
                position,
                closed,
                ..
            } => {
                if *closed {
                    return Ok(CoreLibOutcome::throw(
                        BuiltInExceptionKind::ObjectDisposedException,
                    ));
                }
                if !*can_seek {
                    return Ok(CoreLibOutcome::throw(
                        BuiltInExceptionKind::NotSupportedException,
                    ));
                }
                let pos = i64::try_from(*position).unwrap_or(i64::MAX);
                Ok(CoreLibOutcome::Returned(Some(CoreValue::I64(pos))))
            }
            HeapObject::NetworkStream { .. } | HeapObject::CompressionStream { .. } => Ok(
                CoreLibOutcome::throw(BuiltInExceptionKind::NotSupportedException),
            ),
            other => Err(ForgeError::runtime(
                506,
                format!("expected Stream, found {}", other.runtime_type_id()),
            )),
        },
        ("set_Position", [ElementType::I8]) => {
            let new_pos = require_arg(args, 0)?.expect_i64("Stream.set_Position(long)")?;
            let Ok(pos_u64) = u64::try_from(new_pos) else {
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
                    let Ok(pos_usize) = usize::try_from(new_pos) else {
                        return Ok(CoreLibOutcome::throw(
                            BuiltInExceptionKind::ArgumentOutOfRangeException,
                        ));
                    };
                    *position = pos_usize;
                    Ok(CoreLibOutcome::Returned(None))
                }
                HeapObject::ZipEntryStream {
                    can_seek,
                    position,
                    closed,
                    ..
                } => {
                    if *closed {
                        return Ok(CoreLibOutcome::throw(
                            BuiltInExceptionKind::ObjectDisposedException,
                        ));
                    }
                    if !*can_seek {
                        return Ok(CoreLibOutcome::throw(
                            BuiltInExceptionKind::NotSupportedException,
                        ));
                    }
                    let Ok(pos_usize) = usize::try_from(new_pos) else {
                        return Ok(CoreLibOutcome::throw(
                            BuiltInExceptionKind::ArgumentOutOfRangeException,
                        ));
                    };
                    *position = pos_usize;
                    Ok(CoreLibOutcome::Returned(None))
                }
                HeapObject::FileStream {
                    handle_id,
                    path,
                    closed,
                    ..
                } => {
                    if *closed {
                        return Ok(CoreLibOutcome::throw(
                            BuiltInExceptionKind::ObjectDisposedException,
                        ));
                    }
                    let hid = *handle_id;
                    let p = path.clone();
                    let Some(res) =
                        with_file_handle(hid, |file| file.seek(SeekFrom::Start(pos_u64)))
                    else {
                        return Ok(CoreLibOutcome::throw(
                            BuiltInExceptionKind::ObjectDisposedException,
                        ));
                    };
                    match res {
                        Ok(_) => Ok(CoreLibOutcome::Returned(None)),
                        Err(err) => Ok(map_stream_io_error(&err, &p, false)),
                    }
                }
                HeapObject::NetworkStream { .. } | HeapObject::CompressionStream { .. } => Ok(
                    CoreLibOutcome::throw(BuiltInExceptionKind::NotSupportedException),
                ),
                other => Err(ForgeError::runtime(
                    506,
                    format!("expected Stream, found {}", other.runtime_type_id()),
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
            HeapObject::FileStream {
                handle_id,
                path,
                closed,
                ..
            } => {
                if *closed {
                    return Ok(CoreLibOutcome::throw(
                        BuiltInExceptionKind::ObjectDisposedException,
                    ));
                }
                let hid = *handle_id;
                let p = path.clone();
                let Some(res) = with_file_handle(hid, |file| file.metadata().map(|m| m.len()))
                else {
                    return Ok(CoreLibOutcome::throw(
                        BuiltInExceptionKind::ObjectDisposedException,
                    ));
                };
                match res {
                    Ok(len) => Ok(CoreLibOutcome::Returned(Some(CoreValue::I64(
                        i64::try_from(len).unwrap_or(i64::MAX),
                    )))),
                    Err(err) => Ok(map_stream_io_error(&err, &p, false)),
                }
            }
            HeapObject::ZipEntryStream {
                can_seek,
                buffer,
                closed,
                ..
            } => {
                if *closed {
                    return Ok(CoreLibOutcome::throw(
                        BuiltInExceptionKind::ObjectDisposedException,
                    ));
                }
                if !*can_seek {
                    return Ok(CoreLibOutcome::throw(
                        BuiltInExceptionKind::NotSupportedException,
                    ));
                }
                let len = i64::try_from(buffer.len()).unwrap_or(i64::MAX);
                Ok(CoreLibOutcome::Returned(Some(CoreValue::I64(len))))
            }
            HeapObject::NetworkStream { .. } | HeapObject::CompressionStream { .. } => Ok(
                CoreLibOutcome::throw(BuiltInExceptionKind::NotSupportedException),
            ),
            other => Err(ForgeError::runtime(
                506,
                format!("expected Stream, found {}", other.runtime_type_id()),
            )),
        },
        ("SetLength", [ElementType::I8]) => {
            let new_len = require_arg(args, 0)?.expect_i64("Stream.SetLength(long)")?;
            let Ok(len_u64) = u64::try_from(new_len) else {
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
                    let Ok(len_usize) = usize::try_from(new_len) else {
                        return Ok(CoreLibOutcome::throw(
                            BuiltInExceptionKind::ArgumentOutOfRangeException,
                        ));
                    };
                    buffer.resize(len_usize, 0);
                    if *position > len_usize {
                        *position = len_usize;
                    }
                    Ok(CoreLibOutcome::Returned(None))
                }
                HeapObject::ZipEntryStream {
                    can_write,
                    can_seek,
                    buffer,
                    position,
                    dirty,
                    closed,
                    ..
                } => {
                    if *closed {
                        return Ok(CoreLibOutcome::throw(
                            BuiltInExceptionKind::ObjectDisposedException,
                        ));
                    }
                    if !*can_write || !*can_seek {
                        return Ok(CoreLibOutcome::throw(
                            BuiltInExceptionKind::NotSupportedException,
                        ));
                    }
                    let Ok(len_usize) = usize::try_from(new_len) else {
                        return Ok(CoreLibOutcome::throw(
                            BuiltInExceptionKind::ArgumentOutOfRangeException,
                        ));
                    };
                    buffer.resize(len_usize, 0);
                    if *position > len_usize {
                        *position = len_usize;
                    }
                    *dirty = true;
                    Ok(CoreLibOutcome::Returned(None))
                }
                HeapObject::FileStream {
                    handle_id,
                    path,
                    can_write,
                    closed,
                    ..
                } => {
                    if *closed {
                        return Ok(CoreLibOutcome::throw(
                            BuiltInExceptionKind::ObjectDisposedException,
                        ));
                    }
                    if !*can_write {
                        return Ok(CoreLibOutcome::throw(
                            BuiltInExceptionKind::NotSupportedException,
                        ));
                    }
                    let hid = *handle_id;
                    let p = path.clone();
                    let Some(res) = with_file_handle(hid, |file| file.set_len(len_u64)) else {
                        return Ok(CoreLibOutcome::throw(
                            BuiltInExceptionKind::ObjectDisposedException,
                        ));
                    };
                    match res {
                        Ok(()) => Ok(CoreLibOutcome::Returned(None)),
                        Err(err) => Ok(map_stream_io_error(&err, &p, false)),
                    }
                }
                HeapObject::NetworkStream { .. } | HeapObject::CompressionStream { .. } => Ok(
                    CoreLibOutcome::throw(BuiltInExceptionKind::NotSupportedException),
                ),
                other => Err(ForgeError::runtime(
                    506,
                    format!("expected Stream, found {}", other.runtime_type_id()),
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
        ("Flush", [] | [ElementType::Boolean]) => match ctx.heap.get(ms_ref)? {
            HeapObject::CompressionStream { closed: true, .. }
            | HeapObject::FileStream { closed: true, .. }
            | HeapObject::NetworkStream { closed: true, .. }
            | HeapObject::ZipEntryStream { closed: true, .. } => Ok(CoreLibOutcome::throw(
                BuiltInExceptionKind::ObjectDisposedException,
            )),
            HeapObject::ZipEntryStream { closed: false, .. } => {
                crate::zip::commit_zip_entry_stream(ctx, ms_ref)?;
                Ok(CoreLibOutcome::Returned(None))
            }
            HeapObject::FileStream {
                handle_id, path, ..
            } => {
                let hid = *handle_id;
                let p = path.clone();
                if let Some(Err(err)) = with_file_handle(hid, std::io::Write::flush) {
                    return Ok(map_stream_io_error(&err, &p, false));
                }
                Ok(CoreLibOutcome::Returned(None))
            }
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
        StreamWriterTarget::MemoryStream { stream, .. } => Ok(stream_write_to_outcome(
            write_bytes_to_managed_stream(ctx, stream, &pending)?,
        )),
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

/// Disposes a managed `MemoryStream`, `FileStream`, `NetworkStream`, `GZipStream`,
/// `DeflateStream`, `BinaryWriter`, `BinaryReader`, `StreamWriter`, or `StreamReader`,
/// flushing any buffered `StreamWriter` output or finalizing compressed streams first.
///
/// # Errors
///
/// Returns a [`ForgeError`] if heap inspection fails.
#[allow(clippy::too_many_lines)]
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
        HeapObject::ZipEntryStream { .. } => {
            let already_closed = matches!(
                ctx.heap.get(obj_ref)?,
                HeapObject::ZipEntryStream { closed: true, .. }
            );
            if !already_closed {
                crate::zip::commit_zip_entry_stream(ctx, obj_ref)?;
                if let HeapObject::ZipEntryStream { closed, .. } = ctx.heap.get_mut(obj_ref)? {
                    *closed = true;
                }
            }
            Ok(CoreLibOutcome::Returned(None))
        }
        HeapObject::FileStream { .. } => {
            let hid_to_close = match ctx.heap.get_mut(obj_ref)? {
                HeapObject::FileStream {
                    handle_id, closed, ..
                } => {
                    if *closed {
                        None
                    } else {
                        *closed = true;
                        Some(*handle_id)
                    }
                }
                _ => None,
            };
            if let Some(hid) = hid_to_close {
                close_file_handle(hid);
            }
            Ok(CoreLibOutcome::Returned(None))
        }
        HeapObject::NetworkStream { .. } => {
            let sid_to_close = match ctx.heap.get_mut(obj_ref)? {
                HeapObject::NetworkStream { stream_id, closed } => {
                    if *closed {
                        None
                    } else {
                        *closed = true;
                        Some(*stream_id)
                    }
                }
                _ => None,
            };
            if let Some(stream_id) = sid_to_close {
                Ok(CoreLibOutcome::NetworkStreamClose { stream_id })
            } else {
                Ok(CoreLibOutcome::Returned(None))
            }
        }
        HeapObject::BinaryWriter { .. } => {
            let target_to_close = match ctx.heap.get_mut(obj_ref)? {
                HeapObject::BinaryWriter {
                    stream,
                    leave_open,
                    closed,
                    ..
                } => {
                    if *closed {
                        None
                    } else {
                        *closed = true;
                        if *leave_open { None } else { Some(*stream) }
                    }
                }
                _ => None,
            };
            if let Some(stream_ref) = target_to_close {
                dispose_managed_stream_object(ctx, stream_ref)
            } else {
                Ok(CoreLibOutcome::Returned(None))
            }
        }
        HeapObject::BinaryReader { .. } => {
            let target_to_close = match ctx.heap.get_mut(obj_ref)? {
                HeapObject::BinaryReader {
                    stream,
                    leave_open,
                    closed,
                    ..
                } => {
                    if *closed {
                        None
                    } else {
                        *closed = true;
                        if *leave_open { None } else { Some(*stream) }
                    }
                }
                _ => None,
            };
            if let Some(stream_ref) = target_to_close {
                dispose_managed_stream_object(ctx, stream_ref)
            } else {
                Ok(CoreLibOutcome::Returned(None))
            }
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
                outcome = stream_write_to_outcome(write_bytes_to_managed_stream(
                    ctx,
                    base_stream,
                    &compressed,
                )?);
            }
            if !leave_open {
                let base_dispose = dispose_managed_stream_object(ctx, base_stream)?;
                match (&mut outcome, base_dispose) {
                    (
                        CoreLibOutcome::NetworkStreamWrite {
                            close_stream_id, ..
                        },
                        CoreLibOutcome::NetworkStreamClose { stream_id },
                    ) => {
                        *close_stream_id = Some(stream_id);
                    }
                    (CoreLibOutcome::Returned(_), other) => {
                        outcome = other;
                    }
                    _ => {}
                }
            }
            Ok(outcome)
        }
        HeapObject::StreamWriter { closed: false, .. } => {
            let mut flush_outcome = flush_stream_writer(ctx, obj_ref)?;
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
                let close_out = dispose_managed_stream_object(ctx, stream_ref)?;
                match (&mut flush_outcome, close_out) {
                    (
                        CoreLibOutcome::NetworkStreamWrite {
                            close_stream_id, ..
                        },
                        CoreLibOutcome::NetworkStreamClose { stream_id },
                    ) => {
                        *close_stream_id = Some(stream_id);
                    }
                    (
                        CoreLibOutcome::Returned(_),
                        CoreLibOutcome::NetworkStreamClose { stream_id },
                    ) => {
                        flush_outcome = CoreLibOutcome::NetworkStreamClose { stream_id };
                    }
                    _ => {}
                }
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
                dispose_managed_stream_object(ctx, stream_ref)
            } else {
                Ok(CoreLibOutcome::Returned(None))
            }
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
            if let HeapObject::StreamReader {
                stream: Some(st_ref),
                encoding,
                closed,
                ..
            } = *ctx.heap.get(sr_ref)?
            {
                if closed {
                    return Ok(CoreLibOutcome::throw(
                        BuiltInExceptionKind::ObjectDisposedException,
                    ));
                }
                if let HeapObject::NetworkStream {
                    stream_id,
                    closed: ns_closed,
                } = *ctx.heap.get(st_ref)?
                {
                    if ns_closed {
                        return Ok(CoreLibOutcome::throw(
                            BuiltInExceptionKind::ObjectDisposedException,
                        ));
                    }
                    return Ok(CoreLibOutcome::NetworkStreamRead {
                        stream_id,
                        op: NetworkStreamReadOp::StreamReaderLine { sr_ref, encoding },
                    });
                }
            }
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
            if let HeapObject::StreamReader {
                stream: Some(st_ref),
                encoding,
                closed,
                ..
            } = *ctx.heap.get(sr_ref)?
            {
                if closed {
                    return Ok(CoreLibOutcome::throw(
                        BuiltInExceptionKind::ObjectDisposedException,
                    ));
                }
                if let HeapObject::NetworkStream {
                    stream_id,
                    closed: ns_closed,
                } = *ctx.heap.get(st_ref)?
                {
                    if ns_closed {
                        return Ok(CoreLibOutcome::throw(
                            BuiltInExceptionKind::ObjectDisposedException,
                        ));
                    }
                    return Ok(CoreLibOutcome::NetworkStreamRead {
                        stream_id,
                        op: NetworkStreamReadOp::StreamReaderToEnd { sr_ref, encoding },
                    });
                }
            }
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

// ============================================================================
// System.IO.FileStream
// ============================================================================

/// Opens an OS file with `.NET` `FileMode` (`1..=6`) and `FileAccess` (`1..=3`) semantics
/// and allocates a managed [`HeapObject::FileStream`].
pub(crate) fn open_file_stream_for_path(
    ctx: &mut CoreLibContext<'_>,
    path: &str,
    mode: i32,
    access: i32,
    roots: &[GcRef],
) -> Result<CoreLibOutcome> {
    if path.is_empty() {
        return Ok(CoreLibOutcome::throw_with_message(
            BuiltInExceptionKind::ArgumentException,
            "Empty path name is not legal.",
        ));
    }
    if !(1..=6).contains(&mode) || !(1..=3).contains(&access) {
        return Ok(CoreLibOutcome::throw(
            BuiltInExceptionKind::ArgumentOutOfRangeException,
        ));
    }
    let can_read = (access & 1) != 0;
    let can_write = (access & 2) != 0;

    // Validate `.NET` FileMode + FileAccess combinations.
    if (matches!(mode, 1 | 2 | 5) && !can_write) || (mode == 6 && (can_read || !can_write)) {
        return Ok(CoreLibOutcome::throw_with_message(
            BuiltInExceptionKind::ArgumentException,
            "Combining FileMode with incompatible FileAccess is not allowed.",
        ));
    }

    let mut opts = OpenOptions::new();
    match mode {
        // FileMode.CreateNew
        1 => {
            opts.create_new(true).read(can_read).write(true);
        }
        // FileMode.Create
        2 => {
            opts.create(true).truncate(true).read(can_read).write(true);
        }
        // FileMode.Open
        3 => {
            opts.read(can_read).write(can_write);
        }
        // FileMode.OpenOrCreate
        4 => {
            opts.create(true).read(can_read).write(can_write);
        }
        // FileMode.Truncate
        5 => {
            opts.truncate(true).read(can_read).write(true);
        }
        // FileMode.Append
        6 => {
            opts.create(true).append(true);
        }
        _ => unreachable!(),
    }

    let prefer_dir_not_found = matches!(mode, 1 | 2 | 4 | 6);
    let mut file = match opts.open(path) {
        Ok(f) => f,
        Err(err) => return Ok(map_stream_io_error(&err, path, prefer_dir_not_found)),
    };
    if mode == 6 {
        let _ = file.seek(SeekFrom::End(0));
    }
    let handle_id = register_file_handle(file);
    ctx.maybe_gc(roots)?;
    let fs_ref = ctx
        .heap
        .alloc_file_stream(handle_id, path.to_owned(), can_read, can_write)?;
    Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(fs_ref))))
}

pub(crate) fn dispatch_file_stream_ctor(
    ctx: &mut CoreLibContext<'_>,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(None, args);
    match sig.params.as_slice() {
        // FileStream(string path, FileMode mode)
        [ElementType::String, _] => {
            let CoreValue::ObjectRef(p_ref) = require_arg(args, 0)? else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentNullException,
                    "Value cannot be null. (Parameter 'path')",
                ));
            };
            let path = ctx.heap.get_string(p_ref)?.to_owned();
            let mode = require_arg(args, 1)?.expect_i32("FileStream(string, FileMode)")?;
            let access = if mode == 6 { 2 } else { 3 };
            open_file_stream_for_path(ctx, &path, mode, access, &roots)
        }
        // FileStream(string path, FileMode mode, FileAccess access[, FileShare[, int[, bool]]])
        [ElementType::String, _, _]
        | [ElementType::String, _, _, _]
        | [ElementType::String, _, _, _, ElementType::I4]
        | [
            ElementType::String,
            _,
            _,
            _,
            ElementType::I4,
            ElementType::Boolean,
        ] => {
            let CoreValue::ObjectRef(p_ref) = require_arg(args, 0)? else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentNullException,
                    "Value cannot be null. (Parameter 'path')",
                ));
            };
            let path = ctx.heap.get_string(p_ref)?.to_owned();
            let mode = require_arg(args, 1)?.expect_i32("FileStream mode")?;
            let access = require_arg(args, 2)?.expect_i32("FileStream access")?;
            open_file_stream_for_path(ctx, &path, mode, access, &roots)
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

// ============================================================================
// System.IO.BinaryWriter
// ============================================================================

pub(crate) fn stream_read_all_from_start(
    ctx: &mut CoreLibContext<'_>,
    stream_ref: GcRef,
) -> Result<core::result::Result<Vec<u8>, CoreLibOutcome>> {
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
            let bytes = buffer.clone();
            *position = bytes.len();
            Ok(Ok(bytes))
        }
        HeapObject::FileStream {
            handle_id,
            path,
            can_read,
            closed,
            ..
        } => {
            if *closed {
                return Ok(Err(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ObjectDisposedException,
                )));
            }
            if !*can_read {
                return Ok(Err(CoreLibOutcome::throw(
                    BuiltInExceptionKind::NotSupportedException,
                )));
            }
            let hid = *handle_id;
            let p = path.clone();
            let mut buf = Vec::new();
            let Some(res) = with_file_handle(hid, |file| {
                file.seek(SeekFrom::Start(0))?;
                file.read_to_end(&mut buf)?;
                Ok::<(), std::io::Error>(())
            }) else {
                return Ok(Err(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ObjectDisposedException,
                )));
            };
            match res {
                Ok(()) => Ok(Ok(buf)),
                Err(err) => Ok(Err(map_stream_io_error(&err, &p, false))),
            }
        }
        _ => read_all_from_managed_stream(ctx, stream_ref),
    }
}

pub(crate) fn stream_overwrite_all(
    ctx: &mut CoreLibContext<'_>,
    stream_ref: GcRef,
    data: &[u8],
) -> Result<CoreLibOutcome> {
    match ctx.heap.get_mut(stream_ref)? {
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
            buffer.clear();
            buffer.extend_from_slice(data);
            *position = data.len();
            Ok(CoreLibOutcome::Returned(None))
        }
        HeapObject::FileStream {
            handle_id,
            path,
            can_write,
            closed,
            ..
        } => {
            if *closed {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ObjectDisposedException,
                ));
            }
            if !*can_write {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::NotSupportedException,
                ));
            }
            let hid = *handle_id;
            let p = path.clone();
            let Some(res) = with_file_handle(hid, |file| {
                file.seek(SeekFrom::Start(0))?;
                file.set_len(0)?;
                file.write_all(data)?;
                file.flush()?;
                Ok::<(), std::io::Error>(())
            }) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ObjectDisposedException,
                ));
            };
            match res {
                Ok(()) => Ok(CoreLibOutcome::Returned(None)),
                Err(err) => Ok(map_stream_io_error(&err, &p, false)),
            }
        }
        _ => write_bytes_to_local_stream(ctx, stream_ref, data),
    }
}

pub(crate) fn open_file_stream_direct(
    ctx: &mut CoreLibContext<'_>,
    path: &str,
    mode: i32,
    access: i32,
    roots: &[GcRef],
) -> Result<core::result::Result<GcRef, CoreLibOutcome>> {
    if path.is_empty() {
        return Ok(Err(CoreLibOutcome::throw_with_message(
            BuiltInExceptionKind::ArgumentException,
            "Empty path name is not legal.",
        )));
    }
    let can_read = (access & 1) != 0;
    let can_write = (access & 2) != 0;
    let mut opts = OpenOptions::new();
    opts.read(can_read).write(can_write);
    match mode {
        1 => {
            opts.create_new(true).write(true);
        }
        2 => {
            opts.create(true).truncate(true).write(true);
        }
        3 => {}
        4 => {
            opts.create(true);
        }
        5 => {
            opts.truncate(true).write(true);
        }
        6 => {
            opts.create(true).append(true);
        }
        _ => {
            return Ok(Err(CoreLibOutcome::throw(
                BuiltInExceptionKind::ArgumentOutOfRangeException,
            )));
        }
    }
    let file = match opts.open(path) {
        Ok(f) => f,
        Err(err) => return Ok(Err(map_stream_io_error(&err, path, false))),
    };
    let hid = register_file_handle(file);
    ctx.maybe_gc(roots)?;
    let fs_ref = ctx
        .heap
        .alloc_file_stream(hid, path.to_owned(), can_read, can_write)?;
    Ok(Ok(fs_ref))
}

pub(crate) fn check_stream_can_write(
    ctx: &CoreLibContext<'_>,
    stream_ref: GcRef,
) -> Result<core::result::Result<(), CoreLibOutcome>> {
    match ctx.heap.get(stream_ref)? {
        HeapObject::MemoryStream {
            writable, closed, ..
        } => {
            if *closed || !*writable {
                return Ok(Err(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentException,
                    "Stream was not writable.",
                )));
            }
            Ok(Ok(()))
        }
        HeapObject::FileStream {
            can_write, closed, ..
        }
        | HeapObject::ZipEntryStream {
            can_write, closed, ..
        } => {
            if *closed || !*can_write {
                return Ok(Err(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentException,
                    "Stream was not writable.",
                )));
            }
            Ok(Ok(()))
        }
        HeapObject::NetworkStream { closed, .. } => {
            if *closed {
                return Ok(Err(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentException,
                    "Stream was not writable.",
                )));
            }
            Ok(Ok(()))
        }
        HeapObject::CompressionStream { mode, closed, .. } => {
            if *closed || *mode != CompressionModeKind::Compress {
                return Ok(Err(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentException,
                    "Stream was not writable.",
                )));
            }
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

pub(crate) fn check_stream_can_read(
    ctx: &CoreLibContext<'_>,
    stream_ref: GcRef,
) -> Result<core::result::Result<(), CoreLibOutcome>> {
    match ctx.heap.get(stream_ref)? {
        HeapObject::MemoryStream { closed, .. } | HeapObject::NetworkStream { closed, .. } => {
            if *closed {
                return Ok(Err(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentException,
                    "Stream was not readable.",
                )));
            }
            Ok(Ok(()))
        }
        HeapObject::FileStream {
            can_read, closed, ..
        }
        | HeapObject::ZipEntryStream {
            can_read, closed, ..
        } => {
            if *closed || !*can_read {
                return Ok(Err(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentException,
                    "Stream was not readable.",
                )));
            }
            Ok(Ok(()))
        }
        HeapObject::CompressionStream { mode, closed, .. } => {
            if *closed || *mode != CompressionModeKind::Decompress {
                return Ok(Err(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentException,
                    "Stream was not readable.",
                )));
            }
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

pub(crate) fn dispatch_binary_writer_ctor(
    ctx: &mut CoreLibContext<'_>,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(None, args);
    match sig.params.as_slice() {
        [ElementType::Class(_)] => {
            let CoreValue::ObjectRef(st_ref) = require_arg(args, 0)? else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentNullException,
                    "Value cannot be null. (Parameter 'output')",
                ));
            };
            if let Err(outcome) = check_stream_can_write(ctx, st_ref)? {
                return Ok(outcome);
            }
            ctx.maybe_gc(&roots)?;
            let bw = ctx
                .heap
                .alloc_binary_writer(st_ref, EncodingKind::Utf8, false)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(bw))))
        }
        [ElementType::Class(_), ElementType::Class(_)] => {
            let CoreValue::ObjectRef(st_ref) = require_arg(args, 0)? else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentNullException,
                    "Value cannot be null. (Parameter 'output')",
                ));
            };
            if let Err(outcome) = check_stream_can_write(ctx, st_ref)? {
                return Ok(outcome);
            }
            let enc = match extract_encoding_arg(ctx, require_arg(args, 1)?)? {
                Ok(e) => e,
                Err(ex) => return Ok(CoreLibOutcome::throw(ex)),
            };
            ctx.maybe_gc(&roots)?;
            let bw = ctx.heap.alloc_binary_writer(st_ref, enc, false)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(bw))))
        }
        [
            ElementType::Class(_),
            ElementType::Class(_),
            ElementType::Boolean,
        ] => {
            let CoreValue::ObjectRef(st_ref) = require_arg(args, 0)? else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentNullException,
                    "Value cannot be null. (Parameter 'output')",
                ));
            };
            if let Err(outcome) = check_stream_can_write(ctx, st_ref)? {
                return Ok(outcome);
            }
            let enc = match extract_encoding_arg(ctx, require_arg(args, 1)?)? {
                Ok(e) => e,
                Err(ex) => return Ok(CoreLibOutcome::throw(ex)),
            };
            let leave_open =
                require_arg(args, 2)?.expect_i32("BinaryWriter..ctor(..., bool leaveOpen)")? != 0;
            ctx.maybe_gc(&roots)?;
            let bw = ctx.heap.alloc_binary_writer(st_ref, enc, leave_open)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(bw))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

#[allow(clippy::too_many_lines)]
pub(crate) fn dispatch_binary_writer_instance(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    receiver: CoreValue,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let CoreValue::ObjectRef(bw_ref) = receiver else {
        if receiver == CoreValue::Null {
            return Ok(CoreLibOutcome::throw(
                BuiltInExceptionKind::NullReferenceException,
            ));
        }
        return Err(ForgeError::runtime(
            509,
            format!("BinaryWriter::{method_name} requires object receiver, found {receiver}"),
        ));
    };

    let (stream_ref, encoding, closed) = match ctx.heap.get(bw_ref)? {
        HeapObject::BinaryWriter {
            stream,
            encoding,
            closed,
            ..
        } => (*stream, *encoding, *closed),
        other => {
            return Err(ForgeError::runtime(
                506,
                format!("expected BinaryWriter, found {}", other.runtime_type_id()),
            ));
        }
    };

    match (method_name, sig.params.as_slice()) {
        ("Dispose" | "Close", []) => dispose_managed_stream_object(ctx, bw_ref),
        ("get_BaseStream", []) => Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
            stream_ref,
        )))),
        ("Flush", []) => {
            if closed {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ObjectDisposedException,
                ));
            }
            if let HeapObject::FileStream {
                handle_id, path, ..
            } = ctx.heap.get(stream_ref)?
            {
                let hid = *handle_id;
                let p = path.clone();
                if let Some(Err(err)) = with_file_handle(hid, std::io::Write::flush) {
                    return Ok(map_stream_io_error(&err, &p, false));
                }
            }
            Ok(CoreLibOutcome::Returned(None))
        }
        ("Write7BitEncodedInt", [ElementType::I4]) => {
            if closed {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ObjectDisposedException,
                ));
            }
            let v = require_arg(args, 0)?
                .expect_i32("BinaryWriter.Write7BitEncodedInt")?
                .cast_unsigned();
            let mut buf = Vec::with_capacity(5);
            encode_7bit_uint(v, &mut buf);
            Ok(stream_write_to_outcome(write_bytes_to_managed_stream(
                ctx, stream_ref, &buf,
            )?))
        }
        ("Write", [param_ty]) => {
            if closed {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ObjectDisposedException,
                ));
            }
            let val = require_arg(args, 0)?;
            let bytes: Vec<u8> = match param_ty {
                ElementType::Boolean => {
                    let b = val.expect_i32("BinaryWriter.Write(bool)")? != 0;
                    vec![u8::from(b)]
                }
                ElementType::U1 => {
                    let b = val.expect_i32("BinaryWriter.Write(byte)")?.to_le_bytes()[0];
                    vec![b]
                }
                ElementType::I1 => {
                    let b = val.expect_i32("BinaryWriter.Write(sbyte)")?.to_le_bytes()[0];
                    vec![b]
                }
                ElementType::I2 => {
                    let v = val.expect_i32("BinaryWriter.Write(short)")?.to_le_bytes();
                    vec![v[0], v[1]]
                }
                ElementType::U2 => {
                    let v = val.expect_i32("BinaryWriter.Write(ushort)")?.to_le_bytes();
                    vec![v[0], v[1]]
                }
                ElementType::I4 | ElementType::U4 => {
                    let v = val.expect_i32("BinaryWriter.Write(int)")?;
                    v.to_le_bytes().to_vec()
                }
                ElementType::I8 | ElementType::U8 => {
                    let v = val.expect_i64("BinaryWriter.Write(long)")?;
                    v.to_le_bytes().to_vec()
                }
                ElementType::R4 => {
                    let f = val.expect_f32("BinaryWriter.Write(float)")?;
                    f.to_bits().to_le_bytes().to_vec()
                }
                ElementType::R8 => {
                    let f = val.expect_f64("BinaryWriter.Write(double)")?;
                    f.to_bits().to_le_bytes().to_vec()
                }
                ElementType::Char => {
                    let raw = val.expect_i32("BinaryWriter.Write(char)")?;
                    let ch = char::from_u32(u32::from(u16::try_from(raw & 0xFFFF).unwrap_or(0)))
                        .unwrap_or(char::REPLACEMENT_CHARACTER);
                    let mut s = String::new();
                    s.push(ch);
                    encode_text(encoding, &s)
                }
                ElementType::String => {
                    let CoreValue::ObjectRef(str_ref) = val else {
                        return Ok(CoreLibOutcome::throw_with_message(
                            BuiltInExceptionKind::ArgumentNullException,
                            "Value cannot be null. (Parameter 'value')",
                        ));
                    };
                    let text = ctx.heap.get_string(str_ref)?.to_owned();
                    let encoded = encode_text(encoding, &text);
                    let len_u32 = u32::try_from(encoded.len()).map_err(|_| {
                        ForgeError::runtime(541, "BinaryWriter.Write(string) exceeds u32 length")
                    })?;
                    let mut framed = Vec::with_capacity(5 + encoded.len());
                    encode_7bit_uint(len_u32, &mut framed);
                    framed.extend_from_slice(&encoded);
                    framed
                }
                ElementType::SzArray(_) => {
                    let CoreValue::ObjectRef(arr_ref) = val else {
                        return Ok(CoreLibOutcome::throw_with_message(
                            BuiltInExceptionKind::ArgumentNullException,
                            "Value cannot be null. (Parameter 'buffer')",
                        ));
                    };
                    read_byte_array(ctx, arr_ref)?
                }
                ElementType::GenericInst { .. } => read_span_bytes_for_stream(ctx, val)?,
                _ => return Ok(CoreLibOutcome::NotHandled),
            };
            Ok(stream_write_to_outcome(write_bytes_to_managed_stream(
                ctx, stream_ref, &bytes,
            )?))
        }
        ("Write", [ElementType::SzArray(_), ElementType::I4, ElementType::I4]) => {
            if closed {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ObjectDisposedException,
                ));
            }
            let CoreValue::ObjectRef(arr_ref) = require_arg(args, 0)? else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentNullException,
                    "Value cannot be null. (Parameter 'buffer')",
                ));
            };
            let offset =
                require_arg(args, 1)?.expect_i32("BinaryWriter.Write(byte[], int, int)")?;
            let count = require_arg(args, 2)?.expect_i32("BinaryWriter.Write(byte[], int, int)")?;
            let raw = read_byte_array(ctx, arr_ref)?;
            let (off, cnt) = match validate_io_buffer_args(raw.len(), offset, count) {
                Ok(v) => v,
                Err(ex) => return Ok(CoreLibOutcome::throw(ex)),
            };
            Ok(stream_write_to_outcome(write_bytes_to_managed_stream(
                ctx,
                stream_ref,
                &raw[off..off + cnt],
            )?))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

// ============================================================================
// System.IO.BinaryReader
// ============================================================================

pub(crate) fn dispatch_binary_reader_ctor(
    ctx: &mut CoreLibContext<'_>,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(None, args);
    match sig.params.as_slice() {
        [ElementType::Class(_)] => {
            let CoreValue::ObjectRef(st_ref) = require_arg(args, 0)? else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentNullException,
                    "Value cannot be null. (Parameter 'input')",
                ));
            };
            if let Err(outcome) = check_stream_can_read(ctx, st_ref)? {
                return Ok(outcome);
            }
            ctx.maybe_gc(&roots)?;
            let br = ctx
                .heap
                .alloc_binary_reader(st_ref, EncodingKind::Utf8, false)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(br))))
        }
        [ElementType::Class(_), ElementType::Class(_)] => {
            let CoreValue::ObjectRef(st_ref) = require_arg(args, 0)? else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentNullException,
                    "Value cannot be null. (Parameter 'input')",
                ));
            };
            if let Err(outcome) = check_stream_can_read(ctx, st_ref)? {
                return Ok(outcome);
            }
            let enc = match extract_encoding_arg(ctx, require_arg(args, 1)?)? {
                Ok(e) => e,
                Err(ex) => return Ok(CoreLibOutcome::throw(ex)),
            };
            ctx.maybe_gc(&roots)?;
            let br = ctx.heap.alloc_binary_reader(st_ref, enc, false)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(br))))
        }
        [
            ElementType::Class(_),
            ElementType::Class(_),
            ElementType::Boolean,
        ] => {
            let CoreValue::ObjectRef(st_ref) = require_arg(args, 0)? else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentNullException,
                    "Value cannot be null. (Parameter 'input')",
                ));
            };
            if let Err(outcome) = check_stream_can_read(ctx, st_ref)? {
                return Ok(outcome);
            }
            let enc = match extract_encoding_arg(ctx, require_arg(args, 1)?)? {
                Ok(e) => e,
                Err(ex) => return Ok(CoreLibOutcome::throw(ex)),
            };
            let leave_open =
                require_arg(args, 2)?.expect_i32("BinaryReader..ctor(..., bool leaveOpen)")? != 0;
            ctx.maybe_gc(&roots)?;
            let br = ctx.heap.alloc_binary_reader(st_ref, enc, leave_open)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(br))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

fn read_exact_from_local_stream(
    ctx: &mut CoreLibContext<'_>,
    stream_ref: GcRef,
    exact_count: usize,
) -> Result<core::result::Result<Vec<u8>, CoreLibOutcome>> {
    let mut out = Vec::with_capacity(exact_count);
    while out.len() < exact_count {
        let remaining = exact_count - out.len();
        match read_bytes_from_managed_stream(ctx, stream_ref, remaining)? {
            Ok(chunk) if chunk.is_empty() => {
                return Ok(Err(CoreLibOutcome::throw(
                    BuiltInExceptionKind::EndOfStreamException,
                )));
            }
            Ok(chunk) => out.extend_from_slice(&chunk),
            Err(outcome) => return Ok(Err(outcome)),
        }
    }
    Ok(Ok(out))
}

fn read_7bit_uint_from_local_stream(
    ctx: &mut CoreLibContext<'_>,
    stream_ref: GcRef,
) -> Result<core::result::Result<u32, CoreLibOutcome>> {
    let mut result: u32 = 0;
    let mut shift: u32 = 0;
    loop {
        if shift == 35 {
            return Ok(Err(CoreLibOutcome::throw_with_message(
                BuiltInExceptionKind::FormatException,
                "Too many bytes in what should have been a 7-bit encoded Int32.",
            )));
        }
        let b = match read_exact_from_local_stream(ctx, stream_ref, 1)? {
            Ok(v) => v[0],
            Err(outcome) => return Ok(Err(outcome)),
        };
        result |= u32::from(b & 0x7F) << shift;
        if (b & 0x80) == 0 {
            return Ok(Ok(result));
        }
        shift += 7;
    }
}

#[allow(clippy::too_many_lines)]
pub(crate) fn dispatch_binary_reader_instance(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    receiver: CoreValue,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let CoreValue::ObjectRef(br_ref) = receiver else {
        if receiver == CoreValue::Null {
            return Ok(CoreLibOutcome::throw(
                BuiltInExceptionKind::NullReferenceException,
            ));
        }
        return Err(ForgeError::runtime(
            509,
            format!("BinaryReader::{method_name} requires object receiver, found {receiver}"),
        ));
    };
    let roots = collect_roots(Some(receiver), args);

    let (stream_ref, encoding, closed) = match ctx.heap.get(br_ref)? {
        HeapObject::BinaryReader {
            stream,
            encoding,
            closed,
            ..
        } => (*stream, *encoding, *closed),
        other => {
            return Err(ForgeError::runtime(
                506,
                format!("expected BinaryReader, found {}", other.runtime_type_id()),
            ));
        }
    };

    if matches!(method_name, "Dispose" | "Close") && sig.params.is_empty() {
        return dispose_managed_stream_object(ctx, br_ref);
    }
    if method_name == "get_BaseStream" && sig.params.is_empty() {
        return Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
            stream_ref,
        ))));
    }
    if closed {
        return Ok(CoreLibOutcome::throw(
            BuiltInExceptionKind::ObjectDisposedException,
        ));
    }

    let net_stream = match *ctx.heap.get(stream_ref)? {
        HeapObject::NetworkStream {
            stream_id,
            closed: ns_closed,
        } => {
            if ns_closed {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ObjectDisposedException,
                ));
            }
            Some(stream_id)
        }
        _ => None,
    };

    let fixed_kind = match (method_name, sig.params.as_slice()) {
        ("ReadBoolean", []) => Some(BinaryReadKind::Bool),
        ("ReadByte", []) => Some(BinaryReadKind::Byte),
        ("ReadSByte", []) => Some(BinaryReadKind::SByte),
        ("ReadInt16", []) => Some(BinaryReadKind::Int16),
        ("ReadUInt16", []) => Some(BinaryReadKind::UInt16),
        ("ReadInt32", []) => Some(BinaryReadKind::Int32),
        ("ReadUInt32", []) => Some(BinaryReadKind::UInt32),
        ("ReadInt64", []) => Some(BinaryReadKind::Int64),
        ("ReadUInt64", []) => Some(BinaryReadKind::UInt64),
        ("ReadSingle", []) => Some(BinaryReadKind::Single),
        ("ReadDouble", []) => Some(BinaryReadKind::Double),
        _ => None,
    };

    if let Some(kind) = fixed_kind {
        if let Some(stream_id) = net_stream {
            return Ok(CoreLibOutcome::NetworkStreamRead {
                stream_id,
                op: NetworkStreamReadOp::BinaryFixed(kind),
            });
        }
        return match read_exact_from_local_stream(ctx, stream_ref, kind.byte_len())? {
            Ok(bytes) => Ok(CoreLibOutcome::Returned(Some(kind.decode(&bytes)))),
            Err(outcome) => Ok(outcome),
        };
    }

    match (method_name, sig.params.as_slice()) {
        ("ReadString", []) => {
            if let Some(stream_id) = net_stream {
                return Ok(CoreLibOutcome::NetworkStreamRead {
                    stream_id,
                    op: NetworkStreamReadOp::BinaryString { encoding },
                });
            }
            let len_u32 = match read_7bit_uint_from_local_stream(ctx, stream_ref)? {
                Ok(n) => n,
                Err(outcome) => return Ok(outcome),
            };
            if len_u32.cast_signed() < 0 {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::IoException,
                    "BinaryReader encountered an invalid string length.",
                ));
            }
            let raw = match read_exact_from_local_stream(ctx, stream_ref, len_u32 as usize)? {
                Ok(b) => b,
                Err(outcome) => return Ok(outcome),
            };
            let decoded = decode_text(encoding, &raw);
            ctx.maybe_gc(&roots)?;
            let s_ref = ctx.heap.alloc_string(decoded)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(s_ref))))
        }
        ("Read7BitEncodedInt", []) => {
            if net_stream.is_some() {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::NotSupportedException,
                ));
            }
            match read_7bit_uint_from_local_stream(ctx, stream_ref)? {
                Ok(n) => Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(
                    n.cast_signed(),
                )))),
                Err(outcome) => Ok(outcome),
            }
        }
        ("ReadBytes", [ElementType::I4]) => {
            let count = require_arg(args, 0)?.expect_i32("BinaryReader.ReadBytes(int)")?;
            let Ok(cnt) = usize::try_from(count) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            if cnt == 0 {
                let empty = alloc_byte_array(ctx, &[], &roots)?;
                return Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(empty))));
            }
            if let Some(stream_id) = net_stream {
                return Ok(CoreLibOutcome::NetworkStreamRead {
                    stream_id,
                    op: NetworkStreamReadOp::BinaryBytes { count: cnt },
                });
            }
            let mut out = Vec::with_capacity(cnt.min(65_536));
            while out.len() < cnt {
                match read_bytes_from_managed_stream(ctx, stream_ref, cnt - out.len())? {
                    Ok(chunk) if chunk.is_empty() => break,
                    Ok(chunk) => out.extend_from_slice(&chunk),
                    Err(outcome) => return Ok(outcome),
                }
            }
            let arr = alloc_byte_array(ctx, &out, &roots)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(arr))))
        }
        ("Read", [ElementType::SzArray(_), ElementType::I4, ElementType::I4]) => {
            let CoreValue::ObjectRef(arr_ref) = require_arg(args, 0)? else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentNullException,
                    "Value cannot be null. (Parameter 'buffer')",
                ));
            };
            let offset = require_arg(args, 1)?.expect_i32("BinaryReader.Read(byte[], int, int)")?;
            let count = require_arg(args, 2)?.expect_i32("BinaryReader.Read(byte[], int, int)")?;
            let (_, arr_len) = ctx.heap.array_info(arr_ref)?;
            let (off, cnt) = match validate_io_buffer_args(arr_len, offset, count) {
                Ok(v) => v,
                Err(ex) => return Ok(CoreLibOutcome::throw(ex)),
            };
            if let Some(stream_id) = net_stream {
                if cnt == 0 {
                    return Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(0))));
                }
                return Ok(CoreLibOutcome::NetworkStreamRead {
                    stream_id,
                    op: NetworkStreamReadOp::IntoArray {
                        arr_ref,
                        offset: off,
                        count: cnt,
                    },
                });
            }
            let chunk = match read_bytes_from_managed_stream(ctx, stream_ref, cnt)? {
                Ok(c) => c,
                Err(outcome) => return Ok(outcome),
            };
            for (i, &b) in chunk.iter().enumerate() {
                ctx.heap
                    .set_array_element(arr_ref, off + i, ManagedValue::I32(i32::from(b)))?;
            }
            let n_i32 = i32::try_from(chunk.len())
                .map_err(|_| ForgeError::runtime(541, "BinaryReader.Read count exceeds int32"))?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(n_i32))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}
