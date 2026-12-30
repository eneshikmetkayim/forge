//! Clean-room `CoreLib` / Base Class Library (`BCL`) intrinsic runtime for `ForgeCLR`
//! (`Phase 6A`).
//!
//! `forge-corelib` consolidates managed BCL intrinsics into clean, independently testable
//! modules without bloating `forge-interpreter`:
//!
//! - [`System.String`]: `Length`, `Concat`, `Equals`, `op_Equality`/`op_Inequality`,
//!   `Contains`, `StartsWith`, `EndsWith`, `Substring` (UTF-16 bounds-checked),
//!   `ToUpperInvariant`, `ToLowerInvariant`, `Trim`, `IndexOf`, `get_Chars`,
//!   `IsNullOrEmpty`, and `IsNullOrWhiteSpace`.
//! - [`System.Text.StringBuilder`]: GC-heap-backed mutable builder (`.ctor()`,
//!   `.ctor(string)`, `.ctor(int)`, `Append` overloads, `AppendLine`, `get_Length`,
//!   `Clear`, `ToString`).
//! - [`System.Collections.Generic.List<T>`]: GC-traced growable generic list (`.ctor()`,
//!   `.ctor(int)`, `Add`, `get_Count`, `get_Item`, `set_Item`, `Contains`, `RemoveAt`,
//!   `Clear`).
//! - [`System.Threading.Monitor`]: Re-entrant object monitor synchronization wired to
//!   [`forge_threading::MonitorTable`] (`Enter(object)`, `Enter(object, ref bool)`,
//!   `Exit(object)`, `IsEntered(object)`).
//! - [`System.Math`]: `Abs`, `Min`, `Max`, and `Clamp` for `int` and `long`.
//! - [`System.Environment`]: `NewLine` and `CurrentManagedThreadId`.
//! - [`System.Console`] & [`System.Object`]: `Write`/`WriteLine` overloads,
//!   `Object.ToString`, `Object.ReferenceEquals`, and `Object.Equals`.
//!
//! All runtime faults (such as `ArgumentNullException`, `ArgumentOutOfRangeException`,
//! `SynchronizationLockException`, `NullReferenceException`, and `OverflowException`)
//! are returned via [`CoreLibOutcome::Thrown`] so the interpreter dispatches them through
//! `forge-eh`'s genuine two-pass managed exception engine.
//!
//! # Examples
//!
//! ```
//! use forge_corelib::{CoreValue, PLATFORM_NEWLINE};
//! use forge_gc::ManagedValue;
//!
//! assert!(!PLATFORM_NEWLINE.is_empty());
//! assert_eq!(CoreValue::from_managed(ManagedValue::Bool(true)), CoreValue::I32(1));
//! assert_eq!(CoreValue::from_managed(ManagedValue::I32(42)), CoreValue::I32(42));
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod aes_gcm;
mod base64url_rune;
mod bigint;
mod bitops;
mod calendar;
mod chacha20_poly1305;
mod collections;
mod compression;
mod console;
mod crypto;
mod datetime;
mod decimal;
mod diagnostics;
mod dictionary;
mod encoding;
mod enum_ops;
mod enumerable;
mod environment;
mod float;
mod guid;
mod http;
mod immutable;
mod index_range;
mod interlocked;
mod interpolated;
mod io;
mod json;
mod json_nodes;
mod list;
mod math;
mod memory;
mod metrics;
mod modern_collections;
mod monitor;
mod net;
mod nullable;
mod numerics;
mod object;
mod pipelines;
mod reflection;
mod regex;
mod sorted_collections;
mod span;
mod stopwatch;
mod streams;
mod string;
mod string_builder;
mod string_comparer;
mod task;
mod time_provider;
mod uri;
mod websocket;
mod xml;
mod zip;

#[cfg(test)]
mod tests;

use core::fmt;

use forge_cts::TypeTable;
use forge_eh::BuiltInExceptionKind;
use forge_foundation::{ForgeError, Result};
use forge_gc::{ArrayElementKind, GcHeap, GcRef, ManagedValue, TypeId};
use forge_metadata::{ElementType, MetadataToken, MethodSig};
use forge_threading::{ManagedThreadId, MonitorTable};

pub use aes_gcm::{
    AES_GCM_MAX_TAG_LEN, AES_GCM_MIN_TAG_LEN, AES_GCM_NONCE_LEN, AesGcmKeySchedule,
    aes_gcm_decrypt_into, aes_gcm_encrypt_into,
};
pub use base64url_rune::format_rune;
pub use bigint::ForgeBigInt;
pub use calendar::{
    MAX_DATEONLY_DAY_NUMBER, MAX_TIMEONLY_TICKS, MIN_DATEONLY_DAY_NUMBER, MIN_TIMEONLY_TICKS,
    date_to_day_number, dateonly_add_months, datetime_offset_from_local, datetime_offset_from_utc,
    datetime_offset_local_ticks, decompose_day_number, decompose_timeonly_ticks, format_dateonly,
    format_datetime_offset, format_timeonly, parse_dateonly, parse_datetime_offset, parse_timeonly,
    time_to_ticks, timeonly_add_ticks, timeonly_is_between, validate_offset_ticks,
};
pub use chacha20_poly1305::{
    CHACHA20_POLY1305_KEY_LEN, CHACHA20_POLY1305_NONCE_LEN, CHACHA20_POLY1305_TAG_LEN,
    chacha20_poly1305_decrypt_into, chacha20_poly1305_encrypt_into,
};
pub use collections::{
    HashSetBulkOp, apply_hash_set_bulk_op, dispatch_blocking_collection_newobj,
    dispatch_blocking_collection_sync_method, dispatch_concurrent_bag_method,
    dispatch_concurrent_bag_newobj, dispatch_concurrent_dict_get_enumerator,
    dispatch_concurrent_dict_keys_or_values, dispatch_concurrent_dict_method,
    dispatch_concurrent_dict_newobj, dispatch_concurrent_queue_method,
    dispatch_concurrent_queue_newobj, dispatch_hash_set_method, dispatch_hash_set_newobj,
    dispatch_priority_queue_method, dispatch_priority_queue_newobj, dispatch_queue_method,
    dispatch_queue_newobj, dispatch_stack_method, dispatch_stack_newobj, find_concurrent_dict_key,
};
pub use compression::{
    crc32, deflate_raw, dispatch_compression_stream_newobj, gzip_compress, gzip_decompress,
    inflate_raw,
};
pub use crypto::{
    CryptoHashKind, dispatch_random_generic_instance, dispatch_rng_generic_static,
    dispose_crypto_object, fill_secure_random_bytes, fill_secure_random_bytes_with_entropy,
    fixed_time_equals, hkdf_derive_key, hkdf_expand, hkdf_extract, hmac_sha256, hmac_sha384,
    hmac_sha512, pbkdf2, sha256, sha384, sha512,
};
pub use datetime::{
    MAX_DATETIME_TICKS, MIN_DATETIME_TICKS, UNIX_EPOCH_TICKS, format_datetime, format_timespan,
};
pub use decimal::{ForgeDecimal, MidpointRounding};
pub use diagnostics::{
    ZERO_SPAN_ID, ZERO_TRACE_ID, current_utc_ticks, dispatch_activity_creation_options_instance,
    format_w3c_activity_id, generate_span_id_hex, generate_trace_id_hex,
};
pub use enum_ops::{dispatch_enum_generic_static, dispatch_enum_instance, dispatch_enum_static};
pub use enumerable::{
    compare_managed_values, dispatch_builtin_enumerator_instance,
    dispatch_collection_get_enumerator, dispatch_dictionary_get_enumerator,
    dispatch_dictionary_keys_or_values, dispatch_dictionary_projection_collection,
    dispatch_enumerable_empty, dispatch_enumerable_range, dispatch_enumerable_repeat,
    dispatch_kvp_instance, dispatch_kvp_newobj,
};
pub use float::{format_f32_invariant, format_f64_invariant};
pub use guid::format_guid;
pub use http::{
    dispatch_http_client_get_from_json_async, dispatch_http_client_instance,
    dispatch_http_client_post_as_json_async, dispatch_http_content_instance,
    dispatch_http_content_read_from_json_async, dispatch_json_content_create,
};
pub use immutable::{
    dispatch_immutable_array_builder_instance, dispatch_immutable_array_instance,
    dispatch_immutable_array_static_generic, dispatch_immutable_dict_builder_instance,
    dispatch_immutable_dict_instance, dispatch_immutable_dict_static_generic,
    dispatch_immutable_list_builder_instance, dispatch_immutable_list_instance,
    dispatch_immutable_list_static_generic,
};
pub use index_range::{
    dispatch_range_instance, dispatch_runtime_helpers_get_sub_array,
    dispatch_value_tuple2_instance, dispatch_value_tuple2_newobj,
};
pub use interpolated::{
    apply_alignment, dispatch_interpolated_append_generic, format_value_with_spec,
};
pub use io::write_lines_to_path;
pub use json::{dispatch_json_deserialize, dispatch_json_serialize, dispose_utf8_json_writer};
pub use json_nodes::{
    dispatch_json_node_generic_instance, dispatch_json_value_generic_static,
    format_json_node_to_string,
};
pub use math::dispatch_math_divrem_tuple;
pub use memory::{
    dispatch_array_pool_instance, dispatch_array_segment_instance, dispatch_array_segment_newobj,
    dispatch_array_segment_static, dispatch_memory_instance, dispatch_memory_newobj,
    dispatch_memory_static,
};
pub use metrics::{
    dispatch_instrument_instance, dispatch_meter_listener_set_callback,
    element_type_to_metric_value_kind,
};
pub use modern_collections::{
    FrozenSetBulkOp, apply_frozen_set_bulk_op, dispatch_frozen_dict_method,
    dispatch_frozen_dict_static, dispatch_frozen_set_method, dispatch_frozen_set_static,
    dispatch_ordered_dict_method, dispatch_ordered_dict_newobj,
    dispatch_ordered_dict_projection_collection, dispatch_search_values_instance,
    dispatch_search_values_static, populate_ordered_dictionary,
};
pub use net::{
    connect_validated_loopback_addrs, connect_validated_loopback_tcp,
    resolve_validated_loopback_addrs, validate_loopback_ip, validate_resolved_loopback_addrs,
};
pub use nullable::{
    dispatch_equality_comparer, dispatch_nullable_helper_generic, dispatch_nullable_instance,
    dispatch_nullable_newobj, dispatch_nullable_static, is_null_nullable,
};
pub use numerics::{ForgeComplex, ForgeMat4, ForgeQuat, ForgeVec2, ForgeVec3, ForgeVec4};
pub use object::{
    default_object_to_string, format_boxed_value, managed_value_hash_code, managed_values_equal,
    managed_values_equal_with_types,
};
pub use pipelines::{
    DEFAULT_MINIMUM_SEGMENT_SIZE, DEFAULT_PAUSE_WRITER_THRESHOLD, DEFAULT_RESUME_WRITER_THRESHOLD,
    append_bytes_to_pipe_uncommitted, dispatch_buffers_extensions_generic,
    dispatch_pipe_writer_buffer_method, dispatch_readonly_sequence_instance,
    dispatch_readonly_sequence_newobj, extract_memory_bytes_heap, read_sequence_position_heap,
};
pub use reflection::{
    dispatch_reflection_instance, dispatch_reflection_static, runtime_type_for_id,
};
pub use sorted_collections::{
    SortedSetBulkOp, apply_sorted_set_bulk_op, compare_managed_values_with_comparer,
    dispatch_comparer_instance, dispatch_comparer_static, dispatch_linked_list_get_enumerator,
    dispatch_linked_list_method, dispatch_linked_list_newobj, dispatch_linked_list_node_method,
    dispatch_linked_list_node_newobj, dispatch_sorted_dict_method, dispatch_sorted_dict_newobj,
    dispatch_sorted_set_method, dispatch_sorted_set_newobj, is_builtin_comparer,
    linked_list_append_value, populate_sorted_set_builtin,
};
pub use span::{
    dispatch_memory_extensions_generic, dispatch_memory_extensions_static,
    dispatch_span_enumerator_instance, dispatch_span_instance, dispatch_span_newobj,
    dispatch_span_static,
};
pub use stopwatch::{STOPWATCH_FREQUENCY, stopwatch_get_timestamp};
pub use streams::{
    BinaryReadKind, NetworkStreamReadOp, dispose_managed_stream_object, encode_7bit_uint,
    write_bytes_to_local_stream,
};
pub use string::dispatch_string_format_composite_generic;
pub use string_comparer::{
    comparer_kind, dispatch_instance as dispatch_string_comparer_instance,
    dispatch_static as dispatch_string_comparer_static, managed_values_equal_with_comparer,
};
pub use task::{
    dispatch_builder_of_t_instance, dispatch_builder_of_t_static, dispatch_task_awaiter_instance,
    dispatch_task_generic_static, dispatch_task_of_t_instance, dispatch_value_task_of_t_ctor,
    inspect_cancellation_token,
};
pub use time_provider::{
    TIME_PROVIDER_TICKS_PER_SECOND, alloc_current_utc_datetime_offset, alloc_elapsed_timespan,
    compute_elapsed_ticks, default_get_timestamp, default_timestamp_frequency,
};
pub use uri::{ParsedUri, escape_data_string, parse_uri, unescape_data_string};
pub use websocket::{
    RFC6455_GUID, WS_MSG_BINARY, WS_MSG_CLOSE, WS_MSG_TEXT, WS_STATE_ABORTED,
    WS_STATE_CLOSE_RECEIVED, WS_STATE_CLOSE_SENT, WS_STATE_CLOSED, WS_STATE_CONNECTING,
    WS_STATE_NONE, WS_STATE_OPEN, WsClientConnection, WsReceiveOutcome, base64_encode,
    compute_sec_websocket_accept, encode_client_frame, encode_client_frame_with_mask,
    is_safe_loopback_host, sha1,
};
pub use zip::{
    ParsedZipEntry, ZipWriteEntry, decompress_zip_entry, dispose_zip_archive,
    encode_zip_entry_payload, parse_zip_archive, serialize_zip_archive,
};

/// Platform-native line terminator matching `.NET 10 LTS` (`System.Environment.NewLine`):
/// `"\r\n"` on Windows and `"\n"` on Unix-like platforms.
pub const PLATFORM_NEWLINE: &str = if cfg!(windows) { "\r\n" } else { "\n" };

/// Managed address target for byref intrinsic parameters (for example `ref bool lockTaken`
/// in `System.Threading.Monitor::Enter(object, ref bool)`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ByRefTarget {
    /// Local variable slot in the active call frame (`ldloca` / `ldloca.s`).
    Local(u16),
    /// Argument slot in the active call frame (`ldarga` / `ldarga.s`).
    Arg(u16),
    /// Local variable slot in a specific call frame (`frame_index`, `local_index`).
    FrameLocal(usize, u16),
    /// Argument slot in a specific call frame (`frame_index`, `arg_index`).
    FrameArg(usize, u16),
    /// Instance field slot on a managed heap object (`ldflda`).
    Field(GcRef, usize),
    /// Static field slot on a runtime type (`ldsflda`).
    StaticField(TypeId, usize),
    /// Array element slot on a managed 1D array (`ldelema`).
    ArrayElem(GcRef, usize),
    /// Read-only UTF-16 character slot inside an immutable `System.String` (returned by
    /// `ReadOnlySpan<char>.get_Item(int)`).
    StringChar(GcRef, usize),
}

/// Evaluation-stack value passed across the `forge-interpreter` <-> `forge-corelib` boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CoreValue {
    /// 32-bit integer value (`int32`, `uint32`, `bool`, `char`, and narrower integers).
    I32(i32),
    /// 64-bit integer value (`int64`, `uint64`, `nint`, `nuint`).
    I64(i64),
    /// 32-bit IEEE-754 floating-point value (`System.Single`), stored as raw bits.
    F32(u32),
    /// 64-bit IEEE-754 floating-point value (`System.Double`), stored as raw bits.
    F64(u64),
    /// Null managed object reference.
    Null,
    /// Live managed heap object handle.
    ObjectRef(GcRef),
    /// Managed byref pointer to a local or argument slot in the active frame.
    ByRef(ByRefTarget),
}

impl CoreValue {
    /// Constructs a [`CoreValue::F32`] from an IEEE-754 `f32`.
    pub const fn from_f32(v: f32) -> Self {
        Self::F32(v.to_bits())
    }

    /// Constructs a [`CoreValue::F64`] from an IEEE-754 `f64`.
    pub const fn from_f64(v: f64) -> Self {
        Self::F64(v.to_bits())
    }

    /// Converts a [`ManagedValue`] to its stack [`CoreValue`] representation.
    pub const fn from_managed(value: ManagedValue) -> Self {
        match value {
            ManagedValue::Null => Self::Null,
            ManagedValue::I32(v) => Self::I32(v),
            ManagedValue::I64(v) => Self::I64(v),
            ManagedValue::F32(bits) => Self::F32(bits),
            ManagedValue::F64(bits) => Self::F64(bits),
            ManagedValue::Bool(b) => Self::I32(if b { 1 } else { 0 }),
            ManagedValue::Object(r) => Self::ObjectRef(r),
        }
    }

    /// Converts this [`CoreValue`] into a [`ManagedValue`] for storage in a slot of `element_type`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `self` is incompatible with `element_type`.
    pub fn into_managed(self, element_type: &ElementType) -> Result<ManagedValue> {
        match (self, element_type) {
            (Self::I32(v), ElementType::Boolean) => Ok(ManagedValue::Bool(v != 0)),
            (Self::I32(v), ElementType::I1) => {
                let b = v.to_le_bytes()[0];
                Ok(ManagedValue::I32(i32::from(i8::from_le_bytes([b]))))
            }
            (Self::I32(v), ElementType::U1) => Ok(ManagedValue::I32(v & 0xFF)),
            (Self::I32(v), ElementType::I2) => {
                let bytes = v.to_le_bytes();
                Ok(ManagedValue::I32(i32::from(i16::from_le_bytes([
                    bytes[0], bytes[1],
                ]))))
            }
            (Self::I32(v), ElementType::U2 | ElementType::Char) => {
                Ok(ManagedValue::I32(v & 0xFFFF))
            }
            (Self::I32(v), ElementType::I4 | ElementType::U4 | ElementType::ValueType(_)) => {
                Ok(ManagedValue::I32(v))
            }
            (
                Self::I64(v),
                ElementType::I8
                | ElementType::U8
                | ElementType::IntPtr
                | ElementType::UIntPtr
                | ElementType::ValueType(_),
            ) => Ok(ManagedValue::I64(v)),
            (Self::I32(v), ElementType::IntPtr | ElementType::UIntPtr) => {
                Ok(ManagedValue::I64(i64::from(v)))
            }
            (Self::F32(bits), ElementType::R4) => Ok(ManagedValue::F32(bits)),
            #[allow(clippy::cast_possible_truncation)]
            (Self::F64(bits), ElementType::R4) => {
                Ok(ManagedValue::from_f32(f64::from_bits(bits) as f32))
            }
            (Self::F64(bits), ElementType::R8) => Ok(ManagedValue::F64(bits)),
            (Self::F32(bits), ElementType::R8) => {
                Ok(ManagedValue::from_f64(f64::from(f32::from_bits(bits))))
            }
            (
                Self::Null,
                ElementType::String
                | ElementType::Object
                | ElementType::Class(_)
                | ElementType::ValueType(_)
                | ElementType::SzArray(_)
                | ElementType::GenericInst { .. },
            ) => Ok(ManagedValue::Null),
            (
                Self::ObjectRef(r),
                ElementType::String
                | ElementType::Object
                | ElementType::Class(_)
                | ElementType::ValueType(_)
                | ElementType::SzArray(_)
                | ElementType::GenericInst { .. },
            ) => Ok(ManagedValue::Object(r)),
            (other, ty) => Err(ForgeError::runtime(
                509,
                format!("value {other} is incompatible with CoreLib element type {ty:?}"),
            )),
        }
    }

    /// Extracts an `i32` value or returns a structured type mismatch error.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `self` is not [`CoreValue::I32`].
    pub fn expect_i32(self, context: &str) -> Result<i32> {
        match self {
            Self::I32(v) => Ok(v),
            other => Err(ForgeError::runtime(
                509,
                format!("expected int32 value in {context}, found {other}"),
            )),
        }
    }

    /// Extracts an `i64` value or returns a structured type mismatch error.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `self` is not [`CoreValue::I64`].
    pub fn expect_i64(self, context: &str) -> Result<i64> {
        match self {
            Self::I64(v) => Ok(v),
            other => Err(ForgeError::runtime(
                509,
                format!("expected int64 value in {context}, found {other}"),
            )),
        }
    }

    /// Extracts an `f32` value or returns a structured type mismatch error.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `self` is not a floating-point [`CoreValue`].
    pub fn expect_f32(self, context: &str) -> Result<f32> {
        match self {
            Self::F32(bits) => Ok(f32::from_bits(bits)),
            #[allow(clippy::cast_possible_truncation)]
            Self::F64(bits) => Ok(f64::from_bits(bits) as f32),
            other => Err(ForgeError::runtime(
                509,
                format!("expected float32 value in {context}, found {other}"),
            )),
        }
    }

    /// Extracts an `f64` value or returns a structured type mismatch error.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `self` is not a floating-point [`CoreValue`].
    pub fn expect_f64(self, context: &str) -> Result<f64> {
        match self {
            Self::F64(bits) => Ok(f64::from_bits(bits)),
            Self::F32(bits) => Ok(f64::from(f32::from_bits(bits))),
            other => Err(ForgeError::runtime(
                509,
                format!("expected float64 value in {context}, found {other}"),
            )),
        }
    }

    /// Extracts a [`ByRefTarget`] or returns a structured type mismatch error.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `self` is not [`CoreValue::ByRef`].
    pub fn expect_byref(self, context: &str) -> Result<ByRefTarget> {
        match self {
            Self::ByRef(target) => Ok(target),
            other => Err(ForgeError::runtime(
                509,
                format!("expected managed byref pointer in {context}, found {other}"),
            )),
        }
    }

    /// Returns the referenced [`GcRef`] if `self` is [`CoreValue::ObjectRef`].
    pub const fn as_gc_ref(self) -> Option<GcRef> {
        match self {
            Self::ObjectRef(r) => Some(r),
            Self::I32(_)
            | Self::I64(_)
            | Self::F32(_)
            | Self::F64(_)
            | Self::Null
            | Self::ByRef(_) => None,
        }
    }
}

impl fmt::Display for CoreValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::I32(v) => write!(f, "i32({v})"),
            Self::I64(v) => write!(f, "i64({v})"),
            Self::F32(bits) => write!(f, "f32({})", f32::from_bits(*bits)),
            Self::F64(bits) => write!(f, "f64({})", f64::from_bits(*bits)),
            Self::Null => f.write_str("null"),
            Self::ObjectRef(r) => write!(f, "ref({r})"),
            Self::ByRef(ByRefTarget::Local(idx)) => write!(f, "&loc({idx})"),
            Self::ByRef(ByRefTarget::Arg(idx)) => write!(f, "&arg({idx})"),
            Self::ByRef(ByRefTarget::FrameLocal(frame, idx)) => {
                write!(f, "&frame({frame}).loc({idx})")
            }
            Self::ByRef(ByRefTarget::FrameArg(frame, idx)) => {
                write!(f, "&frame({frame}).arg({idx})")
            }
            Self::ByRef(ByRefTarget::Field(obj, slot)) => write!(f, "&field({obj}#{slot})"),
            Self::ByRef(ByRefTarget::StaticField(ty, slot)) => write!(f, "&sfield({ty}#{slot})"),
            Self::ByRef(ByRefTarget::ArrayElem(arr, idx)) => write!(f, "&elem({arr}[{idx}])"),
            Self::ByRef(ByRefTarget::StringChar(s, idx)) => write!(f, "&char({s}[{idx}])"),
        }
    }
}

/// Result returned by a `CoreLib` intrinsic dispatch function.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CoreLibOutcome {
    /// No `CoreLib` intrinsic matched the requested type, method name, and signature.
    NotHandled,
    /// The intrinsic completed normally with an optional return value (`None` for `void`).
    Returned(Option<CoreValue>),
    /// The intrinsic raised a managed CLR exception to be dispatched via `forge-eh`.
    Thrown {
        /// Built-in exception kind to allocate and throw.
        kind: BuiltInExceptionKind,
        /// Optional custom exception message (`None` uses the canonical `.NET 10` default).
        message: Option<String>,
    },
    /// `System.Console::Write(object)` / `WriteLine(object)` requires invoking an overridden
    /// managed `ToString()` method on `receiver` and printing its returned string.
    InvokeToStringAndPrint {
        /// Target managed receiver object.
        receiver: GcRef,
        /// `MethodDef` token of the overridden `ToString()` method.
        method_token: MetadataToken,
        /// Whether to append [`PLATFORM_NEWLINE`] after printing.
        newline: bool,
    },
    /// `DefaultInterpolatedStringHandler.AppendFormatted` requires invoking an overridden
    /// managed `ToString()` method on `receiver` and appending the aligned result to `handler_ref`.
    InvokeToStringAndAppend {
        /// Target `DefaultInterpolatedStringHandler` handle.
        handler_ref: GcRef,
        /// Target managed receiver object.
        receiver: GcRef,
        /// `MethodDef` token of the overridden `ToString()` method.
        method_token: MetadataToken,
        /// Optional composite alignment (`0` for none).
        alignment: i32,
    },
    /// Re-throws an existing managed exception object (for example when awaiting a faulted
    /// `Task` via `TaskAwaiter::GetResult()`).
    RethrowObject(GcRef),
    /// Signals that the managed `Task` referenced by the inner [`GcRef`] has transitioned
    /// to a terminal state (`Completed` or `Faulted`) so any registered async continuations
    /// should be resumed.
    TaskSettled(GcRef),
    /// `System.Reflection.MethodBase::Invoke` (or property getter invocation) requests that
    /// the interpreter invoke `method_token` with the unboxed `args` and box its return value
    /// back into `System.Object`.
    InvokeReflectedMethod {
        /// Target `MethodDef` metadata token.
        method_token: MetadataToken,
        /// Optional instance receiver (`None` for static methods).
        receiver: Option<GcRef>,
        /// Unboxed formal parameter values matching the method signature.
        args: Vec<CoreValue>,
        /// Declared return [`ElementType`] of the invoked method (used to box primitives).
        return_type: ElementType,
    },
    /// `System.Reflection.PropertyInfo::SetValue` requests invoking a property setter
    /// `MethodDef` without pushing a return value.
    InvokeReflectedVoidMethod {
        /// Target setter `MethodDef` metadata token.
        method_token: MetadataToken,
        /// Optional instance receiver (`None` for static setters).
        receiver: Option<GcRef>,
        /// Unboxed formal parameter values matching the setter signature.
        args: Vec<CoreValue>,
    },
    /// `ConstructorInfo::Invoke` or `Activator::CreateInstance` requests allocating an
    /// instance of `target_type` and invoking `ctor_token` with `args`, returning the
    /// constructed object.
    InvokeReflectedConstructor {
        /// Concrete managed type to instantiate.
        target_type: TypeId,
        /// Optional `.ctor` `MethodDef` token (`None` for default-initialized value types).
        ctor_token: Option<MetadataToken>,
        /// Unboxed formal arguments to pass to `ctor_token`.
        args: Vec<CoreValue>,
    },
    /// `MemberInfo::GetCustomAttributes(...)` requests instantiating the matched
    /// `ECMA-335` custom attribute instances (running each attribute's constructor and
    /// named property/field setters) and returning an `object[]` array.
    BuildCustomAttributes {
        /// Ordered custom attributes to instantiate.
        attributes: Vec<forge_reflection::ReflectedCustomAttribute>,
    },
    /// Blocking write to a `System.Net.Sockets.NetworkStream` executed in `forge-interpreter`
    /// AFTER releasing the Level 1 runtime lock.
    NetworkStreamWrite {
        /// Active TCP stream handle ID in `SocketRegistry`.
        stream_id: u64,
        /// Bytes to transmit via `write_all`.
        data: Vec<u8>,
        /// Optional stream handle ID to shut down/close after writing finishes.
        close_stream_id: Option<u64>,
    },
    /// Blocking read from a `System.Net.Sockets.NetworkStream` executed in `forge-interpreter`
    /// AFTER releasing the Level 1 runtime lock.
    NetworkStreamRead {
        /// Active TCP stream handle ID in `SocketRegistry`.
        stream_id: u64,
        /// Specific read/decode operation to perform on the stream.
        op: NetworkStreamReadOp,
    },
    /// Closes and shuts down the underlying OS TCP stream in `SocketRegistry`.
    NetworkStreamClose {
        /// Active TCP stream handle ID to close.
        stream_id: u64,
    },
}

impl CoreLibOutcome {
    /// Helper for constructing a [`Self::Thrown`] outcome with the default exception message.
    pub const fn throw(kind: BuiltInExceptionKind) -> Self {
        Self::Thrown {
            kind,
            message: None,
        }
    }

    /// Helper for constructing a [`Self::Thrown`] outcome with a custom exception message.
    pub fn throw_with_message(kind: BuiltInExceptionKind, message: impl Into<String>) -> Self {
        Self::Thrown {
            kind,
            message: Some(message.into()),
        }
    }
}

/// Configurable allocation guardrails enforced by `forge-corelib` intrinsics (`OD-03`, `F-06`, `F-12`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CoreLibResourceLimits {
    /// Maximum element count permitted for any single managed array allocation (default: 4,194,304).
    pub max_array_elements: usize,
    /// Maximum byte size permitted for temporary scratch allocations (default: 16 MiB).
    pub max_temp_alloc_bytes: usize,
    /// Maximum byte output length permitted for cryptographic RNG/KDF operations (default: 1 MiB).
    pub max_crypto_output_bytes: usize,
}

impl Default for CoreLibResourceLimits {
    fn default() -> Self {
        Self {
            max_array_elements: 4_194_304,
            max_temp_alloc_bytes: 16 * 1024 * 1024,
            max_crypto_output_bytes: 1024 * 1024,
        }
    }
}

/// Host callback interface provided by `forge-interpreter` when invoking `CoreLib` intrinsics.
pub trait CoreLibHost {
    /// Writes `text` to managed standard output without appending a newline.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if writing to the host I/O sink fails.
    fn write_stdout(&mut self, text: &str) -> Result<()>;

    /// Writes `text` followed by [`PLATFORM_NEWLINE`] to managed standard output.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if writing to the host I/O sink fails.
    fn write_stdout_line(&mut self, text: &str) -> Result<()>;

    /// Reads the current [`CoreValue`] stored at the active frame's `target` slot.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the local or argument index is out of bounds.
    fn load_byref(&self, target: ByRefTarget) -> Result<CoreValue>;

    /// Writes `value` into the active frame's `target` slot.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the local or argument index is out of bounds.
    fn store_byref(&mut self, target: ByRefTarget, value: CoreValue) -> Result<()>;

    /// Triggers a GC safepoint check on `heap`, ensuring `extra_roots` are included in the
    /// precise root set alongside all active frames, statics, and interned strings.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if garbage collection encounters a corrupt handle.
    fn maybe_collect_garbage(&mut self, heap: &mut GcHeap, extra_roots: &[GcRef]) -> Result<()>;

    /// Returns an interned `System.Type` ([`forge_gc::HeapObject::RuntimeType`]) handle for
    /// `type_id`, allocating and caching one on first lookup.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if heap allocation fails.
    fn intern_runtime_type(
        &mut self,
        heap: &mut GcHeap,
        type_id: TypeId,
        full_name: &str,
    ) -> Result<GcRef> {
        heap.alloc_runtime_type(type_id, full_name)
    }

    /// Returns the singleton `System.Random.Shared` handle, allocating and caching it on first
    /// lookup so `Object.ReferenceEquals(Random.Shared, Random.Shared)` holds across GC cycles.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if heap allocation fails.
    fn shared_random_instance(&mut self, heap: &mut GcHeap) -> Result<GcRef> {
        heap.alloc_random(forge_gc::RandomStateKind::Shared)
    }

    /// Returns the 0-based assembly index of the currently executing call frame (`0` = entry
    /// assembly).
    fn current_assembly_index(&self) -> usize {
        0
    }

    /// Returns the 0-based assembly index of the calling frame (`0` = entry assembly).
    fn calling_assembly_index(&self) -> usize {
        0
    }

    /// Returns the active resource allocation limits enforced by `CoreLib` intrinsics.
    fn resource_limits(&self) -> CoreLibResourceLimits {
        CoreLibResourceLimits::default()
    }

    /// Returns the active operating-system CSPRNG entropy provider used by cryptographic
    /// `CoreLib` intrinsics (`RandomNumberGenerator`, default `HMACSHA*` key generation).
    ///
    /// Defaults to [`forge_foundation::OsEntropySource`]; custom implementations are
    /// intended for fail-closed error-propagation tests.
    fn entropy_source(&self) -> &dyn forge_foundation::EntropySource {
        &forge_foundation::OsEntropySource
    }
}

/// Mutable execution context passed to `CoreLib` intrinsic handlers.
pub struct CoreLibContext<'a> {
    /// Managed garbage-collected heap.
    pub heap: &'a mut GcHeap,
    /// Loaded Common Type System table.
    pub types: &'a TypeTable,
    /// Managed monitor lock table.
    pub monitors: &'a MonitorTable,
    /// Active managed thread identifier.
    pub thread_id: ManagedThreadId,
    /// Host callbacks for stdout, byref slot access, and GC safepoints.
    pub host: &'a mut dyn CoreLibHost,
}

impl CoreLibContext<'_> {
    pub(crate) fn maybe_gc(&mut self, extra_roots: &[GcRef]) -> Result<()> {
        self.host.maybe_collect_garbage(self.heap, extra_roots)
    }

    pub(crate) fn resource_limits(&self) -> CoreLibResourceLimits {
        self.host.resource_limits()
    }

    pub(crate) fn entropy_source(&self) -> &dyn forge_foundation::EntropySource {
        self.host.entropy_source()
    }

    /// Reads the current [`CoreValue`] stored at `target` (local, argument, or instance field).
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the slot or field handle is invalid.
    pub fn load_byref(&self, target: ByRefTarget) -> Result<CoreValue> {
        match target {
            ByRefTarget::Local(_)
            | ByRefTarget::Arg(_)
            | ByRefTarget::FrameLocal(_, _)
            | ByRefTarget::FrameArg(_, _)
            | ByRefTarget::StaticField(_, _) => self.host.load_byref(target),
            ByRefTarget::Field(obj_ref, slot) => {
                let mv = self.heap.get_field(obj_ref, slot)?;
                Ok(CoreValue::from_managed(mv))
            }
            ByRefTarget::ArrayElem(arr_ref, idx) => {
                let (_, mv) = self.heap.get_array_element(arr_ref, idx)?;
                Ok(CoreValue::from_managed(mv))
            }
            ByRefTarget::StringChar(str_ref, idx) => {
                let unit = self
                    .heap
                    .get_string(str_ref)?
                    .encode_utf16()
                    .nth(idx)
                    .ok_or_else(|| {
                        ForgeError::runtime(
                            542,
                            format!("string char ref index {idx} out of bounds"),
                        )
                    })?;
                Ok(CoreValue::I32(i32::from(unit)))
            }
        }
    }

    /// Writes `value` into `target` (local, argument, instance field, or array element).
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the slot, field handle, or field type conversion fails.
    pub fn store_byref(&mut self, target: ByRefTarget, value: CoreValue) -> Result<()> {
        match target {
            ByRefTarget::Local(_)
            | ByRefTarget::Arg(_)
            | ByRefTarget::FrameLocal(_, _)
            | ByRefTarget::FrameArg(_, _)
            | ByRefTarget::StaticField(_, _) => self.host.store_byref(target, value),
            ByRefTarget::Field(obj_ref, slot) => {
                let obj_ty = self.heap.object_type_id(obj_ref)?;
                let field_ty = self
                    .types
                    .get(obj_ty)?
                    .instance_fields
                    .get(slot)
                    .ok_or_else(|| {
                        ForgeError::runtime(
                            507,
                            format!("field slot {slot} out of bounds on {obj_ty}"),
                        )
                    })?
                    .field_type
                    .clone();
                let mv = value.into_managed(&field_ty)?;
                self.heap.set_field(obj_ref, slot, mv)
            }
            ByRefTarget::ArrayElem(arr_ref, idx) => {
                let (elem_kind, _) = self.heap.array_info(arr_ref)?;
                let elem_ty = match elem_kind {
                    ArrayElementKind::Bool => ElementType::Boolean,
                    ArrayElementKind::U8 => ElementType::U1,
                    ArrayElementKind::U16 => ElementType::U2,
                    ArrayElementKind::I32 => ElementType::I4,
                    ArrayElementKind::I64 => ElementType::I8,
                    ArrayElementKind::F32 => ElementType::R4,
                    ArrayElementKind::F64 => ElementType::R8,
                    ArrayElementKind::String => ElementType::String,
                    ArrayElementKind::Object(_) => ElementType::Object,
                };
                let mv = value.into_managed(&elem_ty)?;
                self.heap.set_array_element(arr_ref, idx, mv)
            }
            ByRefTarget::StringChar(_, _) => Err(ForgeError::runtime(
                509,
                "cannot mutate immutable System.String via ReadOnlySpan<char> reference",
            )),
        }
    }
}

pub(crate) fn require_arg(args: &[CoreValue], index: usize) -> Result<CoreValue> {
    args.get(index)
        .copied()
        .ok_or_else(|| ForgeError::runtime(511, "evaluation stack underflow invoking CoreLib call"))
}

pub(crate) fn collect_roots(receiver: Option<CoreValue>, args: &[CoreValue]) -> Vec<GcRef> {
    let mut roots = Vec::with_capacity(args.len() + usize::from(receiver.is_some()));
    if let Some(
        CoreValue::ObjectRef(r)
        | CoreValue::ByRef(
            ByRefTarget::Field(r, _) | ByRefTarget::ArrayElem(r, _) | ByRefTarget::StringChar(r, _),
        ),
    ) = receiver
    {
        roots.push(r);
    }
    for arg in args {
        match *arg {
            CoreValue::ObjectRef(r)
            | CoreValue::ByRef(
                ByRefTarget::Field(r, _)
                | ByRefTarget::ArrayElem(r, _)
                | ByRefTarget::StringChar(r, _),
            ) => {
                roots.push(r);
            }
            _ => {}
        }
    }
    roots
}

/// Dispatches a `newobj` targeting a `CoreLib` non-generic type (`System.Text.StringBuilder`).
///
/// # Errors
///
/// Returns a [`ForgeError`] if argument types mismatch or heap allocation fails.
#[allow(clippy::too_many_lines)]
pub fn dispatch_newobj(
    ctx: &mut CoreLibContext<'_>,
    namespace: &str,
    type_name: &str,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    match (namespace, type_name) {
        ("System", "String") => string::dispatch_ctor(ctx, sig, args),
        ("System.Text", "StringBuilder") => string_builder::dispatch_ctor(ctx, sig, args),
        ("System.Net.Http", "HttpClient") => http::dispatch_http_client_ctor(ctx, sig, args),
        ("System.Net.Http", "StringContent") => http::dispatch_string_content_ctor(ctx, sig, args),
        ("System.Net.Http.Headers", "MediaTypeHeaderValue") => {
            http::dispatch_media_type_header_value_ctor(ctx, sig, args)
        }
        ("System.Diagnostics.Metrics", "Meter") => metrics::dispatch_meter_newobj(ctx, sig, args),
        ("System.Diagnostics.Metrics", "MeterListener") => {
            metrics::dispatch_meter_listener_newobj(ctx, sig)
        }
        ("System", "Decimal") => decimal::dispatch_ctor(ctx, sig, args),
        ("System", "Index") => index_range::dispatch_index_newobj(ctx, sig, args),
        ("System", "Range") => index_range::dispatch_range_newobj(ctx, sig, args),
        ("System", "TimeSpan") => datetime::dispatch_timespan_ctor(ctx, sig, args),
        ("System", "DateTime") => datetime::dispatch_datetime_ctor(ctx, sig, args),
        ("System", "DateOnly") => calendar::dispatch_dateonly_ctor(ctx, sig, args),
        ("System", "TimeOnly") => calendar::dispatch_timeonly_ctor(ctx, sig, args),
        ("System", "DateTimeOffset") => calendar::dispatch_datetime_offset_ctor(ctx, sig, args),
        ("System", "Guid") => guid::dispatch_ctor(ctx, sig, args),
        ("System.Text", "Rune") => base64url_rune::dispatch_rune_ctor(ctx, sig, args),
        ("System.Runtime.CompilerServices", "DefaultInterpolatedStringHandler") => {
            interpolated::dispatch_ctor(ctx, sig, args)
        }
        ("System.IO", "MemoryStream") => streams::dispatch_memory_stream_ctor(ctx, sig, args),
        ("System.IO", "FileStream") => streams::dispatch_file_stream_ctor(ctx, sig, args),
        ("System.IO", "BinaryWriter") => streams::dispatch_binary_writer_ctor(ctx, sig, args),
        ("System.IO", "BinaryReader") => streams::dispatch_binary_reader_ctor(ctx, sig, args),
        ("System.IO", "StreamWriter") => streams::dispatch_stream_writer_ctor(ctx, sig, args),
        ("System.IO", "StreamReader") => streams::dispatch_stream_reader_ctor(ctx, sig, args),
        ("System", "Uri") => uri::dispatch_uri_ctor(ctx, sig, args),
        ("System", "UriBuilder") => uri::dispatch_uri_builder_ctor(ctx, sig, args),
        ("System.Net", "IPEndPoint") => net::dispatch_ip_endpoint_ctor(ctx, sig, args),
        ("System.Diagnostics", "Stopwatch") => stopwatch::dispatch_ctor(ctx, sig, args),
        ("System.Text.RegularExpressions", "Regex") => regex::dispatch_regex_ctor(ctx, sig, args),
        ("System.Threading", "CancellationToken") => {
            task::dispatch_cancellation_token_ctor(ctx, sig, args)
        }
        ("System.Threading.Tasks", "ValueTask") => task::dispatch_value_task_ctor(ctx, sig, args),
        ("System.Threading.Tasks", "ParallelOptions") => {
            task::dispatch_parallel_options_ctor(ctx, sig, args)
        }
        ("System.Numerics", "BigInteger") => bigint::dispatch_ctor(ctx, sig, args),
        ("System.Numerics", "Complex") => numerics::dispatch_complex_ctor(ctx, sig, args),
        ("System.Numerics", "Vector2") => numerics::dispatch_vec2_ctor(ctx, sig, args),
        ("System.Numerics", "Vector3") => numerics::dispatch_vec3_ctor(ctx, sig, args),
        ("System.Numerics", "Vector4") => numerics::dispatch_vec4_ctor(ctx, sig, args),
        ("System.Numerics", "Matrix4x4") => numerics::dispatch_mat4_ctor(ctx, sig, args),
        ("System.Numerics", "Quaternion") => numerics::dispatch_quat_ctor(ctx, sig, args),
        ("System.Security.Cryptography", "HMACSHA256") => {
            crypto::dispatch_hmac_sha256_ctor(ctx, sig, args)
        }
        ("System.Security.Cryptography", "HMACSHA384") => {
            crypto::dispatch_hmac_sha384_ctor(ctx, sig, args)
        }
        ("System.Security.Cryptography", "HMACSHA512") => {
            crypto::dispatch_hmac_sha512_ctor(ctx, sig, args)
        }
        ("System.Security.Cryptography", "HashAlgorithmName") => {
            crypto::dispatch_hash_algorithm_name_ctor(ctx, sig, args)
        }
        ("System.Security.Cryptography", "AesGcm") => {
            aes_gcm::dispatch_aes_gcm_ctor(ctx, sig, args)
        }
        ("System.Security.Cryptography", "ChaCha20Poly1305") => {
            chacha20_poly1305::dispatch_chacha20_poly1305_ctor(ctx, sig, args)
        }
        ("System.Security.Cryptography", "KeySizes") => {
            aes_gcm::dispatch_key_sizes_ctor(ctx, sig, args)
        }
        ("System", "Random") => crypto::dispatch_random_ctor(ctx, sig, args),
        ("System.IO.Compression", "GZipStream") => dispatch_compression_stream_newobj(
            ctx,
            forge_gc::CompressionStreamKind::GZip,
            false,
            sig,
            args,
        ),
        ("System.IO.Compression", "DeflateStream") => dispatch_compression_stream_newobj(
            ctx,
            forge_gc::CompressionStreamKind::Deflate,
            false,
            sig,
            args,
        ),
        ("System.IO.Compression", "ZipArchive") => zip::dispatch_zip_archive_ctor(ctx, sig, args),
        ("System.Xml.Linq", "XAttribute") => xml::dispatch_xattribute_ctor(ctx, sig, args),
        ("System.Xml.Linq", "XElement") => xml::dispatch_xelement_ctor(ctx, sig, args),
        ("System.Xml.Linq", "XDocument") => xml::dispatch_xdocument_ctor(ctx, sig, args),
        ("System.Text.Json", "JsonSerializerOptions") => {
            json::dispatch_json_serializer_options_ctor(ctx, sig, args)
        }
        ("System.Text.Json", "Utf8JsonWriter") => {
            json::dispatch_utf8_json_writer_ctor(ctx, sig, args)
        }
        ("System.Text.Json.Nodes", "JsonObject") => {
            json_nodes::dispatch_json_object_ctor(ctx, sig, args)
        }
        ("System.Text.Json.Nodes", "JsonArray") => {
            json_nodes::dispatch_json_array_ctor(ctx, sig, args)
        }
        ("System", "SequencePosition") => {
            pipelines::dispatch_sequence_position_ctor(ctx, sig, args)
        }
        ("System.IO.Pipelines", "PipeOptions") => {
            pipelines::dispatch_pipe_options_ctor(ctx, sig, args)
        }
        ("System.IO.Pipelines", "Pipe") => pipelines::dispatch_pipe_ctor(ctx, sig, args),
        ("System.Diagnostics", "ActivitySource") => {
            diagnostics::dispatch_activity_source_newobj(ctx, sig, args)
        }
        ("System.Diagnostics", "ActivityListener") => {
            diagnostics::dispatch_activity_listener_newobj(ctx, sig)
        }
        ("System.Diagnostics", "Activity") => diagnostics::dispatch_activity_newobj(ctx, sig, args),
        ("System.Diagnostics", "ActivityEvent") => {
            diagnostics::dispatch_activity_event_newobj(ctx, sig, args)
        }
        ("System.Net.WebSockets", "ClientWebSocket") => {
            websocket::dispatch_client_web_socket_newobj(ctx, sig)
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

/// Dispatches a `newobj` targeting a closed `System.Collections.Generic.List<T>` instantiation.
///
/// # Errors
///
/// Returns a [`ForgeError`] if argument types mismatch or heap allocation fails.
pub fn dispatch_list_newobj(
    ctx: &mut CoreLibContext<'_>,
    list_type_id: TypeId,
    elem_kind: ArrayElementKind,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    list::dispatch_ctor(ctx, list_type_id, elem_kind, sig, args)
}

/// Dispatches an instance method call targeting a closed `System.Collections.Generic.List<T>`.
///
/// # Errors
///
/// Returns a [`ForgeError`] if argument types mismatch or heap inspection fails.
pub fn dispatch_list_method(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    elem_type: &ElementType,
    sig: &MethodSig,
    receiver: CoreValue,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    list::dispatch_instance(ctx, method_name, elem_type, sig, receiver, args)
}

/// Dispatches a `newobj` targeting a closed
/// `System.Collections.Generic.Dictionary<TKey, TValue>` instantiation.
///
/// # Errors
///
/// Returns a [`ForgeError`] if argument types mismatch or heap allocation fails.
pub fn dispatch_dictionary_newobj(
    ctx: &mut CoreLibContext<'_>,
    dict_type_id: TypeId,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    dictionary::dispatch_ctor(ctx, dict_type_id, sig, args)
}

/// Dispatches an instance method call targeting a closed
/// `System.Collections.Generic.Dictionary<TKey, TValue>`.
///
/// # Errors
///
/// Returns a [`ForgeError`] if argument types mismatch or heap inspection fails.
pub fn dispatch_dictionary_method(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    key_type: &ElementType,
    val_type: &ElementType,
    sig: &MethodSig,
    receiver: CoreValue,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    dictionary::dispatch_instance(ctx, method_name, key_type, val_type, sig, receiver, args)
}

/// Dispatches an instance method call on a `CoreLib` non-generic `TypeRef` (`System.String`,
/// `System.Text.StringBuilder`).
///
/// # Errors
///
/// Returns a [`ForgeError`] if argument types mismatch or heap operations fail.
#[allow(clippy::too_many_lines)]
pub fn dispatch_instance_method(
    ctx: &mut CoreLibContext<'_>,
    namespace: &str,
    type_name: &str,
    method_name: &str,
    sig: &MethodSig,
    receiver: CoreValue,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    if !sig.has_this || sig.generic_param_count != 0 {
        return Ok(CoreLibOutcome::NotHandled);
    }
    match (namespace, type_name) {
        ("System", "String") => string::dispatch_instance(ctx, method_name, sig, receiver, args),
        ("System", "CharEnumerator") => {
            dispatch_builtin_enumerator_instance(ctx, method_name, sig, receiver)
        }
        ("System.Text", "StringBuilder") => {
            string_builder::dispatch_instance(ctx, method_name, sig, receiver, args)
        }
        ("System.Threading.Tasks", "Task") => {
            task::dispatch_task_instance(ctx, method_name, sig, receiver)
        }
        ("System.Threading.Tasks", "ValueTask") => {
            task::dispatch_value_task_instance(ctx, method_name, sig, receiver)
        }
        ("System.Threading.Tasks", "ParallelOptions") => {
            task::dispatch_parallel_options_instance(ctx, method_name, sig, receiver, args)
        }
        ("System.Threading.Tasks", "ParallelLoopResult") => {
            task::dispatch_parallel_loop_result_instance(ctx, method_name, sig, receiver, args)
        }
        ("System.Runtime.CompilerServices", "TaskAwaiter" | "ValueTaskAwaiter") => {
            dispatch_task_awaiter_instance(ctx, method_name, false, sig, receiver)
        }
        (
            "System.Runtime.CompilerServices",
            "AsyncTaskMethodBuilder" | "AsyncValueTaskMethodBuilder",
        ) => task::dispatch_builder_instance(ctx, method_name, sig, receiver, args),
        ("System.Threading", "CancellationToken") => {
            task::dispatch_cancellation_token_instance(ctx, method_name, sig, receiver, args)
        }
        ("System.Net.Http", "HttpResponseMessage") => {
            http::dispatch_http_response_instance(ctx, method_name, sig, receiver)
        }
        ("System.Net.Http.Headers", "HttpContentHeaders") => {
            http::dispatch_http_content_headers_instance(ctx, method_name, sig, receiver, args)
        }
        ("System.Net.Http.Headers", "MediaTypeHeaderValue") => {
            http::dispatch_media_type_header_value_instance(ctx, method_name, sig, receiver, args)
        }
        ("System.Diagnostics.Metrics", "Meter") => {
            metrics::dispatch_meter_instance(ctx, method_name, sig, receiver)
        }
        ("System.Diagnostics.Metrics", "Instrument") => {
            dispatch_instrument_instance(ctx, method_name, sig, receiver)
        }
        ("System.Diagnostics.Metrics", "MeterListener") => {
            metrics::dispatch_meter_listener_instance(ctx, method_name, sig, receiver, args)
        }
        ("System.Net.Http", "HttpMessageInvoker")
            if method_name == "Dispose" && sig.params.is_empty() =>
        {
            Ok(CoreLibOutcome::Returned(None))
        }
        ("System", "IDisposable") if method_name == "Dispose" && sig.params.is_empty() => {
            match receiver {
                CoreValue::Null => Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::NullReferenceException,
                )),
                CoreValue::ObjectRef(r)
                    if matches!(
                        ctx.heap.get(r)?,
                        forge_gc::HeapObject::MemoryStream { .. }
                            | forge_gc::HeapObject::FileStream { .. }
                            | forge_gc::HeapObject::NetworkStream { .. }
                            | forge_gc::HeapObject::CompressionStream { .. }
                            | forge_gc::HeapObject::ZipEntryStream { .. }
                            | forge_gc::HeapObject::BinaryWriter { .. }
                            | forge_gc::HeapObject::BinaryReader { .. }
                            | forge_gc::HeapObject::StreamWriter { .. }
                            | forge_gc::HeapObject::StreamReader { .. }
                    ) =>
                {
                    dispose_managed_stream_object(ctx, r)
                }
                CoreValue::ObjectRef(r)
                    if matches!(ctx.heap.get(r)?, forge_gc::HeapObject::ZipArchive { .. }) =>
                {
                    dispose_zip_archive(ctx, r)
                }
                CoreValue::ObjectRef(r)
                    if matches!(ctx.heap.get(r)?, forge_gc::HeapObject::JsonDocument { .. }) =>
                {
                    if let forge_gc::HeapObject::JsonDocument { disposed, .. } =
                        ctx.heap.get_mut(r)?
                    {
                        *disposed = true;
                    }
                    Ok(CoreLibOutcome::Returned(None))
                }
                CoreValue::ObjectRef(r)
                    if matches!(
                        ctx.heap.get(r)?,
                        forge_gc::HeapObject::Utf8JsonWriter { .. }
                    ) =>
                {
                    dispose_utf8_json_writer(ctx, r)
                }
                CoreValue::ObjectRef(r)
                    if matches!(
                        ctx.heap.get(r)?,
                        forge_gc::HeapObject::Sha256 { .. }
                            | forge_gc::HeapObject::Sha384 { .. }
                            | forge_gc::HeapObject::Sha512 { .. }
                            | forge_gc::HeapObject::HmacSha256 { .. }
                            | forge_gc::HeapObject::HmacSha384 { .. }
                            | forge_gc::HeapObject::HmacSha512 { .. }
                            | forge_gc::HeapObject::AesGcm { .. }
                            | forge_gc::HeapObject::ChaCha20Poly1305 { .. }
                            | forge_gc::HeapObject::RandomNumberGenerator { .. }
                    ) =>
                {
                    dispose_crypto_object(ctx, r)?;
                    Ok(CoreLibOutcome::Returned(None))
                }
                CoreValue::ObjectRef(r)
                    if matches!(
                        ctx.heap.get(r)?,
                        forge_gc::HeapObject::JsonArrayEnumerator { .. }
                            | forge_gc::HeapObject::JsonObjectEnumerator { .. }
                            | forge_gc::HeapObject::StringRuneEnumerator { .. }
                            | forge_gc::HeapObject::HttpClient { .. }
                            | forge_gc::HeapObject::HttpResponseMessage { .. }
                            | forge_gc::HeapObject::HttpContent { .. }
                            | forge_gc::HeapObject::Instance {
                                type_id: TypeId::HTTP_CONTENT,
                                ..
                            }
                    ) =>
                {
                    Ok(CoreLibOutcome::Returned(None))
                }
                _ => Ok(CoreLibOutcome::NotHandled),
            }
        }
        ("System", "Single" | "Double") => {
            float::dispatch_float_instance(ctx, type_name, method_name, sig, receiver, args)
        }
        ("System", "Decimal") => decimal::dispatch_instance(ctx, method_name, sig, receiver, args),
        ("System", "Index") => {
            index_range::dispatch_index_instance(ctx, method_name, sig, receiver, args)
        }
        ("System", "TimeSpan") => {
            datetime::dispatch_timespan_instance(ctx, method_name, sig, receiver, args)
        }
        ("System", "DateTime") => {
            datetime::dispatch_datetime_instance(ctx, method_name, sig, receiver, args)
        }
        ("System", "DateOnly") => {
            calendar::dispatch_dateonly_instance(ctx, method_name, sig, receiver, args)
        }
        ("System", "TimeOnly") => {
            calendar::dispatch_timeonly_instance(ctx, method_name, sig, receiver, args)
        }
        ("System", "DateTimeOffset") => {
            calendar::dispatch_datetime_offset_instance(ctx, method_name, sig, receiver, args)
        }
        ("System", "Guid") => guid::dispatch_instance(ctx, method_name, sig, receiver, args),
        ("System.Text", "Rune") => {
            base64url_rune::dispatch_rune_instance(ctx, method_name, sig, receiver, args)
        }
        ("System.Text", "StringRuneEnumerator") => {
            base64url_rune::dispatch_string_rune_enumerator_instance(
                ctx,
                method_name,
                sig,
                receiver,
                args,
            )
        }
        ("System.Runtime.CompilerServices", "DefaultInterpolatedStringHandler") => {
            interpolated::dispatch_instance(ctx, method_name, sig, receiver, args)
        }
        ("System.Text", "Encoding" | "UTF8Encoding" | "ASCIIEncoding") => {
            encoding::dispatch_encoding_instance(ctx, method_name, sig, receiver, args)
        }
        ("System.IO", "MemoryStream" | "FileStream" | "Stream")
        | ("System.Net.Sockets", "NetworkStream")
        | ("System.IO.Compression", "GZipStream" | "DeflateStream" | "ZipEntryStream") => {
            streams::dispatch_memory_stream_instance(ctx, method_name, sig, receiver, args)
        }
        ("System.IO.Compression", "ZipArchive") => {
            zip::dispatch_zip_archive_instance(ctx, method_name, sig, receiver, args)
        }
        ("System.IO.Compression", "ZipArchiveEntry") => {
            zip::dispatch_zip_archive_entry_instance(ctx, method_name, sig, receiver, args)
        }
        ("System.IO", "BinaryWriter") => {
            streams::dispatch_binary_writer_instance(ctx, method_name, sig, receiver, args)
        }
        ("System.IO", "BinaryReader") => {
            streams::dispatch_binary_reader_instance(ctx, method_name, sig, receiver, args)
        }
        ("System", "Uri") => uri::dispatch_uri_instance(ctx, method_name, sig, receiver, args),
        ("System", "UriBuilder") => {
            uri::dispatch_uri_builder_instance(ctx, method_name, sig, receiver, args)
        }
        ("System.Net", "IPAddress") => {
            net::dispatch_ip_address_instance(ctx, method_name, sig, receiver, args)
        }
        ("System.Net", "IPEndPoint" | "EndPoint") => {
            net::dispatch_ip_endpoint_instance(ctx, method_name, sig, receiver, args)
        }
        ("System.Numerics", "BigInteger") => {
            bigint::dispatch_instance(ctx, method_name, sig, receiver, args)
        }
        ("System.Numerics", "Complex") => {
            numerics::dispatch_complex_instance(ctx, method_name, sig, receiver, args)
        }
        ("System.Numerics", "Vector2") => {
            numerics::dispatch_vec2_instance(ctx, method_name, sig, receiver, args)
        }
        ("System.Numerics", "Vector3") => {
            numerics::dispatch_vec3_instance(ctx, method_name, sig, receiver, args)
        }
        ("System.Numerics", "Vector4") => {
            numerics::dispatch_vec4_instance(ctx, method_name, sig, receiver, args)
        }
        ("System.Numerics", "Matrix4x4") => {
            numerics::dispatch_mat4_instance(ctx, method_name, sig, receiver, args)
        }
        ("System.Numerics", "Quaternion") => {
            numerics::dispatch_quat_instance(ctx, method_name, sig, receiver, args)
        }
        ("System.Text.Json", "JsonDocument") => {
            json::dispatch_json_document_instance(ctx, method_name, sig, receiver, args)
        }
        ("System.Text.Json", "JsonElement") => {
            json::dispatch_json_element_instance(ctx, method_name, sig, receiver, args)
        }
        ("System.Text.Json", "JsonProperty") => {
            json::dispatch_json_property_instance(ctx, method_name, sig, receiver, args)
        }
        ("System.Text.Json", "JsonElement+ArrayEnumerator") => {
            json::dispatch_json_array_enumerator_instance(ctx, method_name, sig, receiver)
        }
        ("System.Text.Json", "JsonElement+ObjectEnumerator") => {
            json::dispatch_json_object_enumerator_instance(ctx, method_name, sig, receiver)
        }
        ("System.Text.Json", "JsonSerializerOptions") => {
            json::dispatch_json_serializer_options_instance(ctx, method_name, sig, receiver, args)
        }
        ("System.Text.Json", "JsonNamingPolicy") => {
            json::dispatch_json_naming_policy_instance(ctx, method_name, sig, receiver, args)
        }
        ("System.Text.Json", "JsonWriterOptions") => {
            json::dispatch_json_writer_options_instance(ctx, method_name, sig, receiver, args)
        }
        ("System.Text.Json", "Utf8JsonWriter") => {
            json::dispatch_utf8_json_writer_instance(ctx, method_name, sig, receiver, args)
        }
        ("System.Text.Json.Nodes", "JsonNode" | "JsonObject" | "JsonArray" | "JsonValue") => {
            json_nodes::dispatch_json_node_instance(ctx, method_name, sig, receiver, args)
        }
        ("System.Text.Json.Nodes", "JsonNodeOptions") => {
            json_nodes::dispatch_json_node_options_instance(ctx, method_name, sig, receiver, args)
        }
        ("System", "SequencePosition") => {
            pipelines::dispatch_sequence_position_instance(ctx, method_name, sig, receiver, args)
        }
        ("System.IO.Pipelines", "PipeOptions") => {
            pipelines::dispatch_pipe_options_instance(ctx, method_name, sig, receiver)
        }
        ("System.IO.Pipelines", "Pipe") => {
            pipelines::dispatch_pipe_instance(ctx, method_name, sig, receiver)
        }
        ("System.IO.Pipelines", "ReadResult") => {
            pipelines::dispatch_pipe_read_result_instance(ctx, method_name, sig, receiver, args)
        }
        ("System.IO.Pipelines", "FlushResult") => {
            pipelines::dispatch_pipe_flush_result_instance(ctx, method_name, sig, receiver, args)
        }
        ("System.Xml.Linq", "XName") => {
            xml::dispatch_xname_instance(ctx, method_name, sig, receiver, args)
        }
        ("System.Xml.Linq", "XAttribute") => {
            xml::dispatch_xattribute_instance(ctx, method_name, sig, receiver, args)
        }
        ("System.Xml.Linq", "XElement" | "XDocument" | "XContainer" | "XNode" | "XObject") => {
            xml::dispatch_xcontainer_or_element_instance(ctx, method_name, sig, receiver, args)
        }
        (
            "System.Security.Cryptography",
            "SHA256" | "SHA384" | "SHA512" | "HMACSHA256" | "HMACSHA384" | "HMACSHA512" | "HMAC"
            | "KeyedHashAlgorithm" | "HashAlgorithm",
        ) => crypto::dispatch_hash_algorithm_instance(ctx, method_name, sig, receiver, args),
        ("System.Security.Cryptography", "HashAlgorithmName") => {
            crypto::dispatch_hash_algorithm_name_instance(ctx, method_name, sig, receiver, args)
        }
        ("System.Security.Cryptography", "AesGcm") => {
            aes_gcm::dispatch_aes_gcm_instance(ctx, method_name, sig, receiver, args)
        }
        ("System.Security.Cryptography", "ChaCha20Poly1305") => {
            chacha20_poly1305::dispatch_chacha20_poly1305_instance(
                ctx,
                method_name,
                sig,
                receiver,
                args,
            )
        }
        ("System.Security.Cryptography", "KeySizes") => {
            aes_gcm::dispatch_key_sizes_instance(ctx, method_name, sig, receiver)
        }
        ("System.Security.Cryptography", "RandomNumberGenerator") => {
            crypto::dispatch_rng_instance(ctx, method_name, sig, receiver, args)
        }
        ("System.Text", "CompositeFormat") => {
            interpolated::dispatch_composite_format_instance(ctx, method_name, sig, receiver, args)
        }
        ("System", "Random") => {
            crypto::dispatch_random_instance(ctx, method_name, sig, receiver, args)
        }
        ("System", "Array") if method_name == "Clone" && sig.params.is_empty() => match receiver {
            CoreValue::Null => Ok(CoreLibOutcome::throw(
                BuiltInExceptionKind::NullReferenceException,
            )),
            CoreValue::ObjectRef(arr_ref) => {
                let (kind, cloned_elems) = match ctx.heap.get(arr_ref)? {
                    forge_gc::HeapObject::Array {
                        element_kind,
                        elements,
                    } => (*element_kind, elements.clone()),
                    other => {
                        return Err(ForgeError::runtime(
                            506,
                            format!(
                                "System.Array::Clone expected array, found {}",
                                other.runtime_type_id()
                            ),
                        ));
                    }
                };
                ctx.maybe_gc(&[arr_ref])?;
                let copy = ctx.heap.alloc_array_with_storage(kind, cloned_elems)?;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(copy))))
            }
            other => Err(ForgeError::runtime(
                509,
                format!("System.Array::Clone expected array ref, found {other}"),
            )),
        },
        ("System.IO", "StreamWriter" | "TextWriter") => {
            streams::dispatch_stream_writer_instance(ctx, method_name, sig, receiver, args)
        }
        ("System.IO", "StreamReader" | "TextReader") => {
            streams::dispatch_stream_reader_instance(ctx, method_name, sig, receiver, args)
        }
        ("System.Diagnostics", "Stopwatch") => {
            stopwatch::dispatch_instance(ctx, method_name, sig, receiver, args)
        }
        ("System.Diagnostics", "ActivitySource") => {
            diagnostics::dispatch_activity_source_instance(ctx, method_name, sig, receiver)
        }
        ("System.Diagnostics", "ActivityListener") => {
            diagnostics::dispatch_activity_listener_instance(ctx, method_name, sig, receiver, args)
        }
        ("System.Diagnostics", "Activity") => {
            diagnostics::dispatch_activity_instance(ctx, method_name, sig, receiver, args)
        }
        ("System.Diagnostics", "ActivityEvent") => {
            diagnostics::dispatch_activity_event_instance(ctx, method_name, sig, receiver, args)
        }
        ("System.Diagnostics", "ActivityTraceId") => {
            diagnostics::dispatch_activity_trace_id_instance(ctx, method_name, sig, receiver, args)
        }
        ("System.Diagnostics", "ActivitySpanId") => {
            diagnostics::dispatch_activity_span_id_instance(ctx, method_name, sig, receiver, args)
        }
        ("System.Diagnostics", "ActivityContext") => {
            diagnostics::dispatch_activity_context_instance(ctx, method_name, sig, receiver)
        }
        ("System.Net.WebSockets", "ClientWebSocket" | "WebSocket") => {
            websocket::dispatch_client_web_socket_instance(ctx, method_name, sig, receiver)
        }
        ("System.Net.WebSockets", "WebSocketReceiveResult") => {
            websocket::dispatch_web_socket_receive_result_instance(ctx, method_name, sig, receiver)
        }
        ("System.Text.RegularExpressions", "Regex") => {
            regex::dispatch_regex_instance(ctx, method_name, sig, receiver, args)
        }
        ("System.Text.RegularExpressions", "Match" | "Group" | "Capture") => {
            regex::dispatch_match_or_group_instance(ctx, method_name, sig, receiver, args)
        }
        ("System.Text.RegularExpressions", "GroupCollection") => {
            regex::dispatch_group_collection_instance(ctx, method_name, sig, receiver, args)
        }
        ("System.Text.RegularExpressions", "MatchCollection") => {
            regex::dispatch_match_collection_instance(ctx, method_name, sig, receiver, args)
        }
        ("System", "ValueType") => {
            object::dispatch_valuetype_instance(ctx, method_name, sig, receiver, args)
        }
        ("System", "Enum") => dispatch_enum_instance(ctx, method_name, sig, receiver, args),
        ("System", "StringComparer") => {
            string_comparer::dispatch_instance(ctx, method_name, sig, receiver, args)
        }
        (
            "System",
            "Int32" | "UInt32" | "Int64" | "UInt64" | "Boolean" | "Char" | "Byte" | "SByte"
            | "Int16" | "UInt16",
        ) if method_name == "ToString"
            && sig.return_type == ElementType::String
            && sig.params.len() <= 2 =>
        {
            let raw = match receiver {
                CoreValue::ByRef(target) => ctx.load_byref(target)?,
                other => other,
            };
            let fmt = if sig.params.first() == Some(&ElementType::String) {
                match args.first().copied() {
                    Some(CoreValue::ObjectRef(s)) => Some(ctx.heap.get_string(s)?.to_owned()),
                    _ => None,
                }
            } else {
                None
            };
            let hint = match type_name {
                "Boolean" => ElementType::Boolean,
                "Char" => ElementType::Char,
                "SByte" => ElementType::I1,
                "Byte" => ElementType::U1,
                "Int16" => ElementType::I2,
                "UInt16" => ElementType::U2,
                "Int32" => ElementType::I4,
                "UInt32" => ElementType::U4,
                "Int64" => ElementType::I8,
                "UInt64" => ElementType::U8,
                _ => return Ok(CoreLibOutcome::NotHandled),
            };
            let text = format_value_with_spec(ctx, raw, Some(&hint), fmt.as_deref())?;
            let roots = collect_roots(Some(receiver), args);
            ctx.maybe_gc(&roots)?;
            let str_ref = ctx.heap.alloc_string(text)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                str_ref,
            ))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

/// Dispatches a static method call on a `CoreLib` `TypeRef` (`System.String`,
/// `System.Threading.Monitor`, `System.Math`, `System.Environment`, `System.Console`,
/// `System.Object`).
///
/// # Errors
///
/// Returns a [`ForgeError`] if argument types mismatch or host/heap operations fail.
#[allow(clippy::too_many_lines)]
pub fn dispatch_static_method(
    ctx: &mut CoreLibContext<'_>,
    namespace: &str,
    type_name: &str,
    method_name: &str,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    if sig.has_this || sig.generic_param_count != 0 {
        return Ok(CoreLibOutcome::NotHandled);
    }
    match (namespace, type_name) {
        ("System", "String") => string::dispatch_static(ctx, method_name, sig, args),
        ("System.Threading", "Monitor") => monitor::dispatch_static(ctx, method_name, sig, args),
        ("System.Threading", "Interlocked") => {
            interlocked::dispatch_static(ctx, method_name, sig, args)
        }
        ("System", "Math") => math::dispatch_static(ctx, method_name, sig, args),
        ("System", "MathF") => math::dispatch_mathf_static(ctx, method_name, sig, args),
        ("System", "Decimal") => decimal::dispatch_static(ctx, method_name, sig, args),
        ("System", "Index") => index_range::dispatch_index_static(ctx, method_name, sig, args),
        ("System", "Range") => index_range::dispatch_range_static(ctx, method_name, sig, args),
        ("System", "TimeSpan") => datetime::dispatch_timespan_static(ctx, method_name, sig, args),
        ("System", "DateTime") => datetime::dispatch_datetime_static(ctx, method_name, sig, args),
        ("System", "DateOnly") => calendar::dispatch_dateonly_static(ctx, method_name, sig, args),
        ("System", "TimeOnly") => calendar::dispatch_timeonly_static(ctx, method_name, sig, args),
        ("System", "DateTimeOffset") => {
            calendar::dispatch_datetime_offset_static(ctx, method_name, sig, args)
        }
        ("System", "Guid") => guid::dispatch_static(ctx, method_name, sig, args),
        ("System.Buffers.Text", "Base64Url") => {
            base64url_rune::dispatch_base64url_static(ctx, method_name, sig, args)
        }
        ("System.Text", "Rune") => {
            base64url_rune::dispatch_rune_static(ctx, method_name, sig, args)
        }
        ("System.Globalization", "CultureInfo")
            if method_name == "get_InvariantCulture" && sig.params.is_empty() =>
        {
            Ok(CoreLibOutcome::Returned(Some(CoreValue::Null)))
        }
        ("System", "Single") => float::dispatch_single_static(method_name, sig, args),
        ("System", "Double") => float::dispatch_double_static(method_name, sig, args),
        ("System", "BitConverter") => float::dispatch_bit_converter_static(method_name, sig, args),
        ("System", "Environment") => environment::dispatch_static(ctx, method_name, sig, args),
        ("System", "Console") => console::dispatch_static(ctx, method_name, sig, args),
        ("System", "Object") => object::dispatch_static(ctx, method_name, sig, args),
        ("System", "StringComparer") => {
            string_comparer::dispatch_static(ctx, method_name, sig, args)
        }
        ("System.IO", "Path") => io::dispatch_path_static(ctx, method_name, sig, args),
        ("System.IO", "File") => io::dispatch_file_static(ctx, method_name, sig, args),
        ("System.IO", "Directory") => io::dispatch_directory_static(ctx, method_name, sig, args),
        ("System.IO.Compression", "ZipFile") => {
            zip::dispatch_zip_file_static(ctx, method_name, sig, args)
        }
        ("System.Threading.Tasks", "Task" | "ValueTask") => {
            task::dispatch_task_static(ctx, method_name, sig, args)
        }
        (
            "System.Runtime.CompilerServices",
            "AsyncTaskMethodBuilder" | "AsyncValueTaskMethodBuilder",
        ) => task::dispatch_builder_static(ctx, method_name, sig),
        ("System.Threading", "CancellationToken") => {
            task::dispatch_cancellation_token_static(ctx, method_name, sig, args)
        }
        ("System.Text", "Encoding") => {
            encoding::dispatch_encoding_static(ctx, method_name, sig, args)
        }
        ("System.Text", "CompositeFormat") => {
            interpolated::dispatch_composite_format_static(ctx, method_name, sig, args)
        }
        ("System", "Convert") => encoding::dispatch_convert_static(ctx, method_name, sig, args),
        ("System", "Int32") if method_name == "Parse" && sig.params == [ElementType::String] => {
            match require_arg(args, 0)? {
                CoreValue::Null => Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                )),
                CoreValue::ObjectRef(r) => {
                    match encoding::parse_i32_radix(ctx.heap.get_string(r)?, 10) {
                        Ok(v) => Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(v)))),
                        Err(kind) => Ok(CoreLibOutcome::throw(kind)),
                    }
                }
                other => Err(ForgeError::runtime(
                    509,
                    format!("Int32.Parse expected string, found {other}"),
                )),
            }
        }
        ("System", "Int64") if method_name == "Parse" && sig.params == [ElementType::String] => {
            match require_arg(args, 0)? {
                CoreValue::Null => Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                )),
                CoreValue::ObjectRef(r) => {
                    match encoding::parse_i64_radix(ctx.heap.get_string(r)?, 10) {
                        Ok(v) => Ok(CoreLibOutcome::Returned(Some(CoreValue::I64(v)))),
                        Err(kind) => Ok(CoreLibOutcome::throw(kind)),
                    }
                }
                other => Err(ForgeError::runtime(
                    509,
                    format!("Int64.Parse expected string, found {other}"),
                )),
            }
        }
        ("System.Diagnostics", "Stopwatch") => {
            stopwatch::dispatch_static(ctx, method_name, sig, args)
        }
        ("System.Diagnostics", "ActivityTraceId") => {
            diagnostics::dispatch_activity_trace_id_static(ctx, method_name, sig, args)
        }
        ("System.Diagnostics", "ActivitySpanId") => {
            diagnostics::dispatch_activity_span_id_static(ctx, method_name, sig, args)
        }
        ("System.Net.Http.Headers", "MediaTypeHeaderValue") => {
            http::dispatch_media_type_header_value_static(ctx, method_name, sig, args)
        }
        ("System.Text.RegularExpressions", "Regex") => {
            regex::dispatch_regex_static(ctx, method_name, sig, args)
        }
        ("System.Text.RegularExpressions", "Match") => {
            regex::dispatch_match_static(ctx, method_name, sig)
        }
        ("System.Numerics", "BigInteger") => bigint::dispatch_static(ctx, method_name, sig, args),
        ("System.Numerics", "Complex") => {
            numerics::dispatch_complex_static(ctx, method_name, sig, args)
        }
        ("System.Numerics", "Vector2") => {
            numerics::dispatch_vec2_static(ctx, method_name, sig, args)
        }
        ("System.Numerics", "Vector3") => {
            numerics::dispatch_vec3_static(ctx, method_name, sig, args)
        }
        ("System.Numerics", "Vector4") => {
            numerics::dispatch_vec4_static(ctx, method_name, sig, args)
        }
        ("System.Numerics", "Matrix4x4") => {
            numerics::dispatch_mat4_static(ctx, method_name, sig, args)
        }
        ("System.Numerics", "Quaternion") => {
            numerics::dispatch_quat_static(ctx, method_name, sig, args)
        }
        ("System.Numerics", "BitOperations") => bitops::dispatch_static(method_name, sig, args),
        ("System.Text.Json", "JsonDocument") => {
            json::dispatch_json_document_static(ctx, method_name, sig, args)
        }
        ("System.Text.Json", "JsonNamingPolicy") => {
            json::dispatch_json_naming_policy_static(ctx, method_name, sig)
        }
        ("System.Text.Json.Nodes", "JsonNode") => {
            json_nodes::dispatch_json_node_static(ctx, method_name, sig, args)
        }
        ("System.Text.Json.Nodes", "JsonValue") => {
            json_nodes::dispatch_json_value_static(ctx, method_name, sig, args)
        }
        ("System.IO.Pipelines", "PipeOptions") => {
            pipelines::dispatch_pipe_options_static(ctx, method_name, sig)
        }
        ("System.Xml.Linq", "XName") => xml::dispatch_xname_static(ctx, method_name, sig, args),
        ("System.Xml.Linq", "XAttribute") => {
            xml::dispatch_xattribute_static(ctx, method_name, sig, args)
        }
        ("System.Xml.Linq", "XElement") => {
            xml::dispatch_xelement_static(ctx, method_name, sig, args)
        }
        ("System.Xml.Linq", "XDocument") => {
            xml::dispatch_xdocument_static(ctx, method_name, sig, args)
        }
        ("System.Security.Cryptography", "SHA256") => {
            crypto::dispatch_sha256_static(ctx, method_name, sig, args)
        }
        ("System.Security.Cryptography", "SHA384") => {
            crypto::dispatch_sha384_static(ctx, method_name, sig, args)
        }
        ("System.Security.Cryptography", "SHA512") => {
            crypto::dispatch_sha512_static(ctx, method_name, sig, args)
        }
        ("System.Security.Cryptography", "HMACSHA256") => {
            crypto::dispatch_hmac_sha256_static(ctx, method_name, sig, args)
        }
        ("System.Security.Cryptography", "HMACSHA384") => {
            crypto::dispatch_hmac_sha384_static(ctx, method_name, sig, args)
        }
        ("System.Security.Cryptography", "HMACSHA512") => {
            crypto::dispatch_hmac_sha512_static(ctx, method_name, sig, args)
        }
        ("System.Security.Cryptography", "HashAlgorithmName") => {
            crypto::dispatch_hash_algorithm_name_static(ctx, method_name, sig, args)
        }
        ("System.Security.Cryptography", "Rfc2898DeriveBytes") => {
            crypto::dispatch_rfc2898_static(ctx, method_name, sig, args)
        }
        ("System.Security.Cryptography", "HKDF") => {
            crypto::dispatch_hkdf_static(ctx, method_name, sig, args)
        }
        ("System.Security.Cryptography", "CryptographicOperations") => {
            crypto::dispatch_crypto_ops_static(ctx, method_name, sig, args)
        }
        ("System.Security.Cryptography", "RandomNumberGenerator") => {
            crypto::dispatch_rng_static(ctx, method_name, sig, args)
        }
        ("System.Security.Cryptography", "AesGcm") => {
            aes_gcm::dispatch_aes_gcm_static(ctx, method_name, sig)
        }
        ("System.Security.Cryptography", "ChaCha20Poly1305") => Ok(
            chacha20_poly1305::dispatch_chacha20_poly1305_static(method_name, sig),
        ),
        ("System", "Random") => crypto::dispatch_random_static(ctx, method_name, sig, args),
        ("System", "Uri") => uri::dispatch_uri_static(ctx, method_name, sig, args),
        ("System.Net", "IPAddress") => net::dispatch_ip_address_static(ctx, method_name, sig, args),
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}
