//! `System.Object` static intrinsics and canonical string/equality helpers.

use forge_cts::TypeTable;
use forge_foundation::{ForgeError, Result};
use forge_gc::{ArrayElementKind, GcHeap, GcRef, HeapObject, ManagedValue, TypeId};
use forge_metadata::{ElementType, MethodSig};

use crate::bigint::ForgeBigInt;
use crate::datetime::{format_datetime, format_timespan};
use crate::decimal::ForgeDecimal;
use crate::float::{format_f32_invariant, format_f64_invariant};
use crate::guid::{format_guid, hash_guid};
use crate::index_range::{format_index_to_string, format_range_to_string, index_raw_value};
use crate::interpolated::format_enum_by_type_id;
use crate::json::format_json_element_to_string;
use crate::memory::{format_memory_to_string, hash_memory_view};
use crate::net::{format_ip_address, format_ip_endpoint, ip_addresses_equal, ip_endpoints_equal};
use crate::nullable::format_nullable_inner;
use crate::numerics::format_numerics_instance;
use crate::span::format_span_to_string;
use crate::uri::uris_equal;
use crate::xml::{format_xml_object_to_string, xml_names_equal};
use crate::{CoreLibContext, CoreLibOutcome, CoreValue, require_arg};

/// Formats a boxed primitive [`ManagedValue`] according to `.NET 10` `ToString()` conventions.
pub fn format_boxed_value(type_id: TypeId, value: ManagedValue) -> String {
    if matches!(
        type_id,
        TypeId::DAY_OF_WEEK
            | TypeId::DATE_TIME_KIND
            | TypeId::JSON_VALUE_KIND
            | TypeId::COMPRESSION_MODE
            | TypeId::COMPRESSION_LEVEL
            | TypeId::ACTIVITY_KIND
            | TypeId::ACTIVITY_STATUS_CODE
            | TypeId::ACTIVITY_SAMPLING_RESULT
            | TypeId::ACTIVITY_TRACE_FLAGS
            | TypeId::WEB_SOCKET_STATE
            | TypeId::WEB_SOCKET_MESSAGE_TYPE
            | TypeId::WEB_SOCKET_CLOSE_STATUS
    ) && let ManagedValue::I32(v) = value
    {
        return format_enum_by_type_id(type_id, v);
    }
    match (type_id, value) {
        (TypeId::CHAR, ManagedValue::I32(v)) => {
            char::from_u32(v.cast_unsigned()).map_or_else(|| v.to_string(), |c| c.to_string())
        }
        (TypeId::UINT32, ManagedValue::I32(v)) => v.cast_unsigned().to_string(),
        (TypeId::UINT64 | TypeId::UINT_PTR, ManagedValue::I64(v)) => v.cast_unsigned().to_string(),
        (_, ManagedValue::I32(v)) => v.to_string(),
        (_, ManagedValue::I64(v)) => v.to_string(),
        (_, ManagedValue::F32(bits)) => format_f32_invariant(f32::from_bits(bits)),
        (_, ManagedValue::F64(bits)) => format_f64_invariant(f64::from_bits(bits)),
        (_, ManagedValue::Bool(b)) => {
            if b {
                String::from("True")
            } else {
                String::from("False")
            }
        }
        (_, other) => other.to_string(),
    }
}

/// Computes the default `System.Object::ToString()` result for `receiver`, allocating a
/// new managed `System.String` when required (or returning `receiver` directly if it is
/// already a `System.String`).
///
/// # Errors
///
/// Returns a [`ForgeError`] if `receiver` is invalid or string allocation fails.
#[allow(clippy::too_many_lines)]
pub fn default_object_to_string(ctx: &mut CoreLibContext<'_>, receiver: GcRef) -> Result<GcRef> {
    let display_name = match ctx.heap.get(receiver)? {
        HeapObject::String(_) => return Ok(receiver),
        HeapObject::StringBuilder { buffer } | HeapObject::InterpolatedStringHandler { buffer } => {
            buffer.clone()
        }
        HeapObject::Instance { type_id, fields } => {
            let desc = ctx.types.get(*type_id)?;
            if (desc.generic_def == Some(TypeId::KEY_VALUE_PAIR)
                || *type_id == TypeId::KEY_VALUE_PAIR)
                && fields.len() == 2
            {
                let k = fields[0];
                let v = fields[1];
                let ks = format_core_value_to_string(ctx, CoreValue::from_managed(k))?;
                let vs = format_core_value_to_string(ctx, CoreValue::from_managed(v))?;
                format!("[{ks}, {vs}]")
            } else if desc.generic_def == Some(TypeId::VALUE_TUPLE_2) && fields.len() == 2 {
                let a = fields[0];
                let b = fields[1];
                let s1 = format_core_value_to_string(ctx, CoreValue::from_managed(a))?;
                let s2 = format_core_value_to_string(ctx, CoreValue::from_managed(b))?;
                format!("({s1}, {s2})")
            } else if let Some(formatted) = format_numerics_instance(*type_id, fields) {
                formatted
            } else if *type_id == TypeId::HASH_ALGORITHM_NAME && fields.len() == 1 {
                match fields[0] {
                    ManagedValue::Object(sr) => ctx.heap.get_string(sr)?.to_owned(),
                    _ => String::new(),
                }
            } else {
                desc.full_name.clone()
            }
        }
        HeapObject::Index { value, from_end } => format_index_to_string(*value, *from_end),
        HeapObject::Range {
            start_value,
            start_from_end,
            end_value,
            end_from_end,
        } => format_range_to_string(*start_value, *start_from_end, *end_value, *end_from_end),
        HeapObject::Memory {
            type_id,
            is_readonly,
            backing,
            offset,
            length,
            ..
        } => {
            let elem_type = ctx
                .types
                .get(*type_id)?
                .generic_type_args
                .first()
                .cloned()
                .unwrap_or(ElementType::Object);
            format_memory_to_string(ctx, *is_readonly, &elem_type, *backing, *offset, *length)?
        }
        HeapObject::Span {
            type_id,
            is_readonly,
            backing,
            offset,
            length,
            ..
        } => {
            let elem_type = ctx
                .types
                .get(*type_id)?
                .generic_type_args
                .first()
                .cloned()
                .unwrap_or(ElementType::Object);
            format_span_to_string(ctx, *is_readonly, &elem_type, *backing, *offset, *length)?
        }
        HeapObject::Delegate { type_id, .. }
        | HeapObject::List { type_id, .. }
        | HeapObject::Dictionary { type_id, .. }
        | HeapObject::HashSet { type_id, .. }
        | HeapObject::Queue { type_id, .. }
        | HeapObject::Stack { type_id, .. }
        | HeapObject::ConcurrentDictionary { type_id, .. }
        | HeapObject::PriorityQueue { type_id, .. }
        | HeapObject::ArraySegment { type_id, .. }
        | HeapObject::ArrayPool { type_id, .. }
        | HeapObject::ImmutableArray { type_id, .. }
        | HeapObject::ImmutableArrayBuilder { type_id, .. }
        | HeapObject::ImmutableList { type_id, .. }
        | HeapObject::ImmutableListBuilder { type_id, .. }
        | HeapObject::ImmutableDictionary { type_id, .. }
        | HeapObject::ImmutableDictionaryBuilder { type_id, .. }
        | HeapObject::Comparer { type_id, .. }
        | HeapObject::SortedDictionary { type_id, .. }
        | HeapObject::SortedSet { type_id, .. }
        | HeapObject::LinkedList { type_id, .. }
        | HeapObject::LinkedListNode { type_id, .. }
        | HeapObject::Task { type_id, .. }
        | HeapObject::Enumerator { type_id, .. }
        | HeapObject::LinqSequence { type_id, .. } => ctx.types.get(*type_id)?.full_name.clone(),
        HeapObject::ZipArchive { .. } => String::from("System.IO.Compression.ZipArchive"),
        HeapObject::ZipEntryStream { .. } => String::from("System.IO.Compression.ZipEntryStream"),
        HeapObject::Lazy {
            type_id,
            state,
            value,
            ..
        } => {
            if *state == forge_gc::LazyState::Created {
                let val = *value;
                let elem_ty = ctx
                    .types
                    .get(*type_id)?
                    .generic_type_args
                    .first()
                    .cloned()
                    .unwrap_or(ElementType::Object);
                format_nullable_inner(ctx, &elem_ty, val)?
            } else {
                String::from("Value is not created.")
            }
        }
        HeapObject::Encoding { kind } => match kind {
            forge_gc::EncodingKind::Utf8 => String::from("System.Text.UTF8Encoding"),
            forge_gc::EncodingKind::Ascii => String::from("System.Text.ASCIIEncoding"),
        },
        HeapObject::MemoryStream { .. } => String::from("System.IO.MemoryStream"),
        HeapObject::FileStream { .. } => String::from("System.IO.FileStream"),
        HeapObject::NetworkStream { .. } => String::from("System.Net.Sockets.NetworkStream"),
        HeapObject::BinaryWriter { .. } => String::from("System.IO.BinaryWriter"),
        HeapObject::BinaryReader { .. } => String::from("System.IO.BinaryReader"),
        HeapObject::StreamWriter { .. } => String::from("System.IO.StreamWriter"),
        HeapObject::StreamReader { .. } => String::from("System.IO.StreamReader"),
        HeapObject::Uri { display_string, .. } => display_string.clone(),
        HeapObject::UriBuilder { .. } => String::from("System.UriBuilder"),
        HeapObject::IpAddress { addr } => format_ip_address(*addr),
        HeapObject::IpEndPoint { address, port } => {
            let port_val = *port;
            let addr_ref = *address;
            if let Ok(HeapObject::IpAddress { addr }) = ctx.heap.get(addr_ref) {
                format_ip_endpoint(*addr, port_val)
            } else {
                String::from("System.Net.IPEndPoint")
            }
        }
        HeapObject::TcpListener { .. } => String::from("System.Net.Sockets.TcpListener"),
        HeapObject::TcpClient { .. } => String::from("System.Net.Sockets.TcpClient"),
        HeapObject::Stopwatch { .. } => String::from("System.Diagnostics.Stopwatch"),
        HeapObject::Regex { pattern, .. } => pattern.clone(),
        HeapObject::RegexMatch { groups, .. } => {
            groups.first().map_or_else(String::new, |g| g.value.clone())
        }
        HeapObject::RegexGroup { value, .. } => value.clone(),
        HeapObject::RegexGroupCollection { .. } => {
            String::from("System.Text.RegularExpressions.GroupCollection")
        }
        HeapObject::RegexMatchCollection { .. } => {
            String::from("System.Text.RegularExpressions.MatchCollection")
        }
        HeapObject::Boxed { type_id, value } => {
            if ctx
                .types
                .get(*type_id)
                .is_ok_and(forge_cts::TypeDescriptor::is_enum)
            {
                let raw = match *value {
                    ManagedValue::I32(v) => i64::from(v),
                    ManagedValue::I64(v) => v,
                    _ => 0,
                };
                ctx.types.format_enum_value(*type_id, raw)
            } else {
                format_boxed_value(*type_id, *value)
            }
        }
        HeapObject::Decimal { lo, mid, hi, flags } => {
            ForgeDecimal::from_raw(*lo, *mid, *hi, *flags).format_invariant()
        }
        HeapObject::BigInteger { sign, limbs } => {
            ForgeBigInt::from_parts(*sign, limbs.clone()).to_decimal_string()
        }
        HeapObject::JsonDocument { .. } => String::from("System.Text.Json.JsonDocument"),
        HeapObject::JsonElement { doc, node_index } => {
            format_json_element_to_string(ctx.heap, *doc, *node_index)
        }
        HeapObject::JsonArrayEnumerator { .. } => {
            String::from("System.Text.Json.JsonElement+ArrayEnumerator")
        }
        HeapObject::JsonObjectEnumerator { .. } => {
            String::from("System.Text.Json.JsonElement+ObjectEnumerator")
        }
        HeapObject::Sha256 { .. } => String::from("System.Security.Cryptography.SHA256"),
        HeapObject::Sha384 { .. } => String::from("System.Security.Cryptography.SHA384"),
        HeapObject::Sha512 { .. } => String::from("System.Security.Cryptography.SHA512"),
        HeapObject::HmacSha256 { .. } => String::from("System.Security.Cryptography.HMACSHA256"),
        HeapObject::HmacSha384 { .. } => String::from("System.Security.Cryptography.HMACSHA384"),
        HeapObject::HmacSha512 { .. } => String::from("System.Security.Cryptography.HMACSHA512"),
        HeapObject::RandomNumberGenerator { .. } => {
            String::from("System.Security.Cryptography.RandomNumberGenerator")
        }
        HeapObject::Random { .. } => String::from("System.Random"),
        HeapObject::CompressionStream { kind, .. } => match kind {
            forge_gc::CompressionStreamKind::GZip => {
                String::from("System.IO.Compression.GZipStream")
            }
            forge_gc::CompressionStreamKind::Deflate => {
                String::from("System.IO.Compression.DeflateStream")
            }
        },
        HeapObject::DateTime { ticks, kind } => format_datetime(*ticks, *kind, None),
        HeapObject::TimeSpan { ticks } => format_timespan(*ticks),
        HeapObject::DateOnly { day_number } => crate::format_dateonly(*day_number, None),
        HeapObject::TimeOnly { ticks } => crate::format_timeonly(*ticks, None),
        HeapObject::DateTimeOffset {
            utc_ticks,
            offset_minutes,
        } => crate::format_datetime_offset(*utc_ticks, *offset_minutes, None),
        HeapObject::Guid { bytes } => format_guid(*bytes, None).unwrap_or_default(),
        HeapObject::Rune { value } => crate::format_rune(*value),
        HeapObject::StringRuneEnumerator { .. } => String::from("System.Text.StringRuneEnumerator"),
        HeapObject::JsonObject { .. }
        | HeapObject::JsonArray { .. }
        | HeapObject::JsonValue { .. } => crate::format_json_node_to_string(ctx.heap, receiver),
        HeapObject::JsonNodeOptions { .. } => {
            String::from("System.Text.Json.Nodes.JsonNodeOptions")
        }
        HeapObject::SequencePosition { .. } => String::from("System.SequencePosition"),
        HeapObject::ReadOnlySequence { .. } => String::from("System.Buffers.ReadOnlySequence`1"),
        HeapObject::PipeOptions { .. } => String::from("System.IO.Pipelines.PipeOptions"),
        HeapObject::Pipe { .. } => String::from("System.IO.Pipelines.Pipe"),
        HeapObject::PipeWriter { .. } => String::from("System.IO.Pipelines.PipeWriter"),
        HeapObject::PipeReader { .. } => String::from("System.IO.Pipelines.PipeReader"),
        HeapObject::PipeReadResult { .. } => String::from("System.IO.Pipelines.ReadResult"),
        HeapObject::PipeFlushResult { .. } => String::from("System.IO.Pipelines.FlushResult"),
        HeapObject::Nullable {
            type_id,
            has_value,
            value,
        } => {
            if *has_value {
                let val = *value;
                let elem_ty = ctx
                    .types
                    .get(*type_id)?
                    .generic_type_args
                    .first()
                    .cloned()
                    .unwrap_or(ElementType::Object);
                format_nullable_inner(ctx, &elem_ty, val)?
            } else {
                String::new()
            }
        }
        HeapObject::RuntimeType { full_name, .. }
        | HeapObject::ZipArchiveEntry { full_name, .. } => full_name.clone(),
        HeapObject::RuntimeAssembly { name, .. } | HeapObject::AssemblyName { name } => {
            name.clone()
        }
        HeapObject::StringComparer { kind } => match kind {
            forge_gc::StringComparerKind::OrdinalIgnoreCase => {
                String::from("System.OrdinalIgnoreCaseComparer")
            }
            forge_gc::StringComparerKind::Default | forge_gc::StringComparerKind::Ordinal => {
                String::from("System.OrdinalCaseSensitiveComparer")
            }
        },
        HeapObject::XmlName { .. }
        | HeapObject::XmlAttribute { .. }
        | HeapObject::XmlElement { .. }
        | HeapObject::XmlDocument { .. } => format_xml_object_to_string(ctx.heap, receiver),
        HeapObject::JsonNamingPolicy { .. } => {
            String::from("System.Text.Json.JsonCamelCaseNamingPolicy")
        }
        HeapObject::JsonSerializerOptions { .. } => {
            String::from("System.Text.Json.JsonSerializerOptions")
        }
        HeapObject::JsonWriterOptions { .. } => String::from("System.Text.Json.JsonWriterOptions"),
        HeapObject::Utf8JsonWriter { .. } => String::from("System.Text.Json.Utf8JsonWriter"),
        HeapObject::JsonProperty { name, .. }
        | HeapObject::MethodInfo { name, .. }
        | HeapObject::ConstructorInfo { name, .. }
        | HeapObject::FieldInfo { name, .. }
        | HeapObject::PropertyInfo { name, .. } => name.clone(),
        HeapObject::HttpClient { .. } => String::from("System.Net.Http.HttpClient"),
        HeapObject::HttpResponseMessage { .. } => {
            String::from("System.Net.Http.HttpResponseMessage")
        }
        HeapObject::HttpContentHeaders { .. } => {
            String::from("System.Net.Http.Headers.HttpContentHeaders")
        }
        HeapObject::MediaTypeHeaderValue {
            media_type,
            char_set,
        } => crate::http::format_media_type_header_value(media_type, char_set.as_deref()),
        HeapObject::Meter { .. } => String::from("System.Diagnostics.Metrics.Meter"),
        HeapObject::MeterListener { .. } => {
            String::from("System.Diagnostics.Metrics.MeterListener")
        }
        HeapObject::CancellationTokenSource { .. } => {
            String::from("System.Threading.CancellationTokenSource")
        }
        HeapObject::CancellationToken { .. } => String::from("System.Threading.CancellationToken"),
        HeapObject::CancellationTokenRegistration { .. } => {
            String::from("System.Threading.CancellationTokenRegistration")
        }
        HeapObject::SemaphoreSlim { .. } => String::from("System.Threading.SemaphoreSlim"),
        HeapObject::PeriodicTimer { .. } => String::from("System.Threading.PeriodicTimer"),
        HeapObject::ActivitySource { .. } => String::from("System.Diagnostics.ActivitySource"),
        HeapObject::ActivityListener { .. } => String::from("System.Diagnostics.ActivityListener"),
        HeapObject::Activity { .. } => String::from("System.Diagnostics.Activity"),
        HeapObject::ActivityEvent { .. } => String::from("System.Diagnostics.ActivityEvent"),
        HeapObject::ActivityTraceId { hex } | HeapObject::ActivitySpanId { hex } => hex.clone(),
        HeapObject::ActivityContext { .. } => String::from("System.Diagnostics.ActivityContext"),
        HeapObject::ClientWebSocket { .. } => String::from("System.Net.WebSockets.ClientWebSocket"),
        HeapObject::WebSocketReceiveResult { .. } => {
            String::from("System.Net.WebSockets.WebSocketReceiveResult")
        }
        HeapObject::TaskCompletionSource { type_id, .. }
        | HeapObject::Channel { type_id, .. }
        | HeapObject::ChannelReader { type_id, .. }
        | HeapObject::ChannelWriter { type_id, .. }
        | HeapObject::OrderedDictionary { type_id, .. }
        | HeapObject::FrozenDictionary { type_id, .. }
        | HeapObject::FrozenSet { type_id, .. }
        | HeapObject::SearchValues { type_id, .. }
        | HeapObject::ActivityCreationOptions { type_id, .. }
        | HeapObject::ConcurrentQueue { type_id, .. }
        | HeapObject::ConcurrentBag { type_id, .. }
        | HeapObject::BlockingCollection { type_id, .. }
        | HeapObject::BlockingCollectionConsumingEnumerable { type_id, .. }
        | HeapObject::HttpContent { type_id, .. }
        | HeapObject::MetricInstrument { type_id, .. } => ctx
            .types
            .get(*type_id)
            .map_or("System.Object", |d| d.full_name.as_str())
            .to_owned(),
        HeapObject::ParallelOptions { .. } => {
            String::from("System.Threading.Tasks.ParallelOptions")
        }
        HeapObject::ParallelLoopResult { .. } => {
            String::from("System.Threading.Tasks.ParallelLoopResult")
        }
        HeapObject::CompositeFormat { .. } => String::from("System.Text.CompositeFormat"),
        HeapObject::AesGcm { .. } => String::from("System.Security.Cryptography.AesGcm"),
        HeapObject::KeySizes { .. } => String::from("System.Security.Cryptography.KeySizes"),
        HeapObject::ChaCha20Poly1305 { .. } => {
            String::from("System.Security.Cryptography.ChaCha20Poly1305")
        }
        HeapObject::ThreadingLock { .. } => String::from("System.Threading.Lock"),
        HeapObject::ThreadingLockScope { .. } => String::from("System.Threading.Lock+Scope"),
        HeapObject::ReaderWriterLockSlim { .. } => {
            String::from("System.Threading.ReaderWriterLockSlim")
        }
        HeapObject::CountdownEvent { .. } => String::from("System.Threading.CountdownEvent"),
        HeapObject::Array { element_kind, .. } => match element_kind {
            ArrayElementKind::Bool => String::from("System.Boolean[]"),
            ArrayElementKind::U8 => String::from("System.Byte[]"),
            ArrayElementKind::U16 => String::from("System.Char[]"),
            ArrayElementKind::I32 => String::from("System.Int32[]"),
            ArrayElementKind::I64 => String::from("System.Int64[]"),
            ArrayElementKind::F32 => String::from("System.Single[]"),
            ArrayElementKind::F64 => String::from("System.Double[]"),
            ArrayElementKind::String => String::from("System.String[]"),
            ArrayElementKind::Object(ty) => {
                let elem_name = ctx
                    .types
                    .get(*ty)
                    .map_or("System.Object", |d| d.full_name.as_str());
                format!("{elem_name}[]")
            }
        },
    };
    ctx.maybe_gc(&[receiver])?;
    ctx.heap.alloc_string(display_name)
}

/// Formats any [`CoreValue`] to its Rust [`String`] representation using default object
/// formatting (null maps to empty string, matching `.NET` `String.Concat(object, ...)`).
pub(crate) fn format_core_value_to_string(
    ctx: &mut CoreLibContext<'_>,
    value: CoreValue,
) -> Result<String> {
    match value {
        CoreValue::Null => Ok(String::new()),
        CoreValue::ObjectRef(id) => {
            let str_ref = default_object_to_string(ctx, id)?;
            Ok(ctx.heap.get_string(str_ref)?.to_owned())
        }
        CoreValue::I32(v) => Ok(v.to_string()),
        CoreValue::I64(v) => Ok(v.to_string()),
        CoreValue::F32(bits) => Ok(format_f32_invariant(f32::from_bits(bits))),
        CoreValue::F64(bits) => Ok(format_f64_invariant(f64::from_bits(bits))),
        other @ CoreValue::ByRef(_) => Err(ForgeError::runtime(
            509,
            format!("cannot format value {other} as string"),
        )),
    }
}

/// Compares two [`ManagedValue`] entries using `.NET` `EqualityComparer<T>.Default`
/// semantics (content equality for strings, boxed primitives, built-in value types, and
/// reference equality for reference objects).
#[allow(clippy::float_cmp)]
pub fn managed_values_equal(heap: &GcHeap, lhs: ManagedValue, rhs: ManagedValue) -> bool {
    managed_values_equal_impl(heap, None, lhs, rhs, 0)
}

/// Compares two [`ManagedValue`] entries using full `.NET` `EqualityComparer<T>.Default`
/// and `ValueType.Equals` semantics, including structural field-by-field equality for
/// user-defined `struct` / `record struct` instances.
pub fn managed_values_equal_with_types(
    heap: &GcHeap,
    types: &TypeTable,
    lhs: ManagedValue,
    rhs: ManagedValue,
) -> bool {
    managed_values_equal_impl(heap, Some(types), lhs, rhs, 0)
}

#[allow(clippy::too_many_lines, clippy::float_cmp)]
fn managed_values_equal_impl(
    heap: &GcHeap,
    types: Option<&TypeTable>,
    lhs: ManagedValue,
    rhs: ManagedValue,
    depth: usize,
) -> bool {
    if depth > 64 {
        return false;
    }
    match (lhs, rhs) {
        (ManagedValue::Null, ManagedValue::Null) => true,
        (ManagedValue::I32(a), ManagedValue::I32(b)) => a == b,
        (ManagedValue::I64(a), ManagedValue::I64(b)) => a == b,
        (ManagedValue::F32(a), ManagedValue::F32(b)) => {
            let (fa, fb) = (f32::from_bits(a), f32::from_bits(b));
            (fa.is_nan() && fb.is_nan()) || fa == fb
        }
        (ManagedValue::F64(a), ManagedValue::F64(b)) => {
            let (fa, fb) = (f64::from_bits(a), f64::from_bits(b));
            (fa.is_nan() && fb.is_nan()) || fa == fb
        }
        (ManagedValue::Bool(a), ManagedValue::Bool(b)) => a == b,
        (ManagedValue::Object(a), ManagedValue::Object(b)) => {
            if a == b {
                return true;
            }
            match (heap.get(a), heap.get(b)) {
                (Ok(HeapObject::String(s1)), Ok(HeapObject::String(s2))) => s1 == s2,
                (
                    Ok(HeapObject::Boxed {
                        type_id: t1,
                        value: v1,
                    }),
                    Ok(HeapObject::Boxed {
                        type_id: t2,
                        value: v2,
                    }),
                ) => t1 == t2 && managed_values_equal_impl(heap, types, *v1, *v2, depth + 1),
                (
                    Ok(HeapObject::Decimal {
                        lo: l1,
                        mid: m1,
                        hi: h1,
                        flags: f1,
                    }),
                    Ok(HeapObject::Decimal {
                        lo: l2,
                        mid: m2,
                        hi: h2,
                        flags: f2,
                    }),
                ) => {
                    ForgeDecimal::from_raw(*l1, *m1, *h1, *f1)
                        .cmp_exact(ForgeDecimal::from_raw(*l2, *m2, *h2, *f2))
                        == core::cmp::Ordering::Equal
                }
                (
                    Ok(HeapObject::BigInteger {
                        sign: s1,
                        limbs: l1,
                    }),
                    Ok(HeapObject::BigInteger {
                        sign: s2,
                        limbs: l2,
                    }),
                ) => s1 == s2 && l1 == l2,
                (
                    Ok(HeapObject::DateTime { ticks: t1, .. }),
                    Ok(HeapObject::DateTime { ticks: t2, .. }),
                )
                | (
                    Ok(HeapObject::TimeSpan { ticks: t1 }),
                    Ok(HeapObject::TimeSpan { ticks: t2 }),
                )
                | (
                    Ok(HeapObject::TimeOnly { ticks: t1 }),
                    Ok(HeapObject::TimeOnly { ticks: t2 }),
                )
                | (
                    Ok(HeapObject::DateTimeOffset { utc_ticks: t1, .. }),
                    Ok(HeapObject::DateTimeOffset { utc_ticks: t2, .. }),
                ) => t1 == t2,
                (
                    Ok(HeapObject::DateOnly { day_number: d1 }),
                    Ok(HeapObject::DateOnly { day_number: d2 }),
                ) => d1 == d2,
                (Ok(HeapObject::Guid { bytes: b1 }), Ok(HeapObject::Guid { bytes: b2 })) => {
                    b1 == b2
                }
                (Ok(HeapObject::Rune { value: r1 }), Ok(HeapObject::Rune { value: r2 })) => {
                    r1 == r2
                }
                (Ok(HeapObject::Uri { .. }), Ok(HeapObject::Uri { .. })) => uris_equal(heap, a, b),
                (Ok(HeapObject::IpAddress { .. }), Ok(HeapObject::IpAddress { .. })) => {
                    ip_addresses_equal(heap, a, b)
                }
                (Ok(HeapObject::IpEndPoint { .. }), Ok(HeapObject::IpEndPoint { .. })) => {
                    ip_endpoints_equal(heap, a, b)
                }
                (
                    Ok(HeapObject::Nullable {
                        type_id: t1,
                        has_value: h1,
                        value: v1,
                    }),
                    Ok(HeapObject::Nullable {
                        type_id: t2,
                        has_value: h2,
                        value: v2,
                    }),
                ) => {
                    t1 == t2
                        && h1 == h2
                        && (!*h1 || managed_values_equal_impl(heap, types, *v1, *v2, depth + 1))
                }
                (
                    Ok(HeapObject::RuntimeType { type_id: t1, .. }),
                    Ok(HeapObject::RuntimeType { type_id: t2, .. }),
                ) => t1 == t2,
                (
                    Ok(HeapObject::RuntimeAssembly {
                        assembly_index: a1, ..
                    }),
                    Ok(HeapObject::RuntimeAssembly {
                        assembly_index: a2, ..
                    }),
                ) => a1 == a2,
                (
                    Ok(HeapObject::StringComparer { kind: k1 }),
                    Ok(HeapObject::StringComparer { kind: k2 }),
                ) => k1 == k2,
                (Ok(HeapObject::XmlName { .. }), Ok(HeapObject::XmlName { .. })) => {
                    xml_names_equal(heap, a, b)
                }
                (
                    Ok(HeapObject::JsonNamingPolicy { kind: k1 }),
                    Ok(HeapObject::JsonNamingPolicy { kind: k2 }),
                ) => k1 == k2,
                (
                    Ok(HeapObject::JsonWriterOptions { indented: i1 }),
                    Ok(HeapObject::JsonWriterOptions { indented: i2 }),
                ) => i1 == i2,
                (
                    Ok(HeapObject::Index {
                        value: v1,
                        from_end: f1,
                    }),
                    Ok(HeapObject::Index {
                        value: v2,
                        from_end: f2,
                    }),
                ) => v1 == v2 && f1 == f2,
                (
                    Ok(HeapObject::Range {
                        start_value: sv1,
                        start_from_end: sf1,
                        end_value: ev1,
                        end_from_end: ef1,
                    }),
                    Ok(HeapObject::Range {
                        start_value: sv2,
                        start_from_end: sf2,
                        end_value: ev2,
                        end_from_end: ef2,
                    }),
                ) => sv1 == sv2 && sf1 == sf2 && ev1 == ev2 && ef1 == ef2,
                (
                    Ok(HeapObject::Memory {
                        backing: b1,
                        offset: o1,
                        length: l1,
                        ..
                    }),
                    Ok(HeapObject::Memory {
                        backing: b2,
                        offset: o2,
                        length: l2,
                        ..
                    }),
                ) => b1 == b2 && o1 == o2 && l1 == l2,
                (
                    Ok(HeapObject::ImmutableArray { backing: b1, .. }),
                    Ok(HeapObject::ImmutableArray { backing: b2, .. }),
                ) => b1 == b2,
                (
                    Ok(HeapObject::ActivityTraceId { hex: h1 }),
                    Ok(HeapObject::ActivityTraceId { hex: h2 }),
                )
                | (
                    Ok(HeapObject::ActivitySpanId { hex: h1 }),
                    Ok(HeapObject::ActivitySpanId { hex: h2 }),
                ) => h1 == h2,
                (
                    Ok(HeapObject::ActivityContext {
                        trace_id: t1,
                        span_id: s1,
                        trace_flags: f1,
                        is_remote: r1,
                    }),
                    Ok(HeapObject::ActivityContext {
                        trace_id: t2,
                        span_id: s2,
                        trace_flags: f2,
                        is_remote: r2,
                    }),
                ) => t1 == t2 && s1 == s2 && f1 == f2 && r1 == r2,
                (
                    Ok(HeapObject::Instance {
                        type_id: t1,
                        fields: f1,
                    }),
                    Ok(HeapObject::Instance {
                        type_id: t2,
                        fields: f2,
                    }),
                ) if t1 == t2 && f1.len() == f2.len() => {
                    let is_value_type = types
                        .and_then(|tt| tt.get(*t1).ok())
                        .is_some_and(|d| d.base_type == Some(TypeId::VALUE_TYPE));
                    if !is_value_type {
                        return false;
                    }
                    f1.iter()
                        .zip(f2.iter())
                        .all(|(&x, &y)| managed_values_equal_impl(heap, types, x, y, depth + 1))
                }
                _ => false,
            }
        }
        _ => false,
    }
}

/// Computes a deterministic `.NET`-compatible `GetHashCode()` for any [`ManagedValue`],
/// consistent with [`managed_values_equal_with_types`] (structural hashing for structs).
#[allow(clippy::cast_possible_truncation)]
pub fn managed_value_hash_code(heap: &GcHeap, types: &TypeTable, value: ManagedValue) -> i32 {
    managed_value_hash_code_depth(heap, types, value, 0)
}

#[allow(clippy::cast_possible_truncation)]
fn managed_value_hash_code_depth(
    heap: &GcHeap,
    types: &TypeTable,
    value: ManagedValue,
    depth: usize,
) -> i32 {
    if depth > 64 {
        return 0;
    }
    match value {
        ManagedValue::Null => 0,
        ManagedValue::I32(v) => v,
        ManagedValue::I64(v) => (v as i32) ^ ((v >> 32) as i32),
        ManagedValue::F32(bits) => {
            if f32::from_bits(bits) == 0.0 {
                0
            } else {
                bits.cast_signed()
            }
        }
        ManagedValue::F64(bits) => {
            if f64::from_bits(bits) == 0.0 {
                0
            } else {
                ((bits as u32) ^ ((bits >> 32) as u32)).cast_signed()
            }
        }
        ManagedValue::Bool(b) => i32::from(b),
        ManagedValue::Object(r) => match heap.get(r) {
            Ok(HeapObject::String(s)) => {
                let mut h: u32 = 2_166_136_261;
                for unit in s.encode_utf16() {
                    h ^= u32::from(unit);
                    h = h.wrapping_mul(16_777_619);
                }
                h.cast_signed()
            }
            Ok(HeapObject::Boxed { value, .. }) => {
                managed_value_hash_code_depth(heap, types, *value, depth + 1)
            }
            Ok(HeapObject::Decimal { lo, mid, hi, flags }) => {
                ForgeDecimal::from_raw(*lo, *mid, *hi, *flags).hash_code()
            }
            Ok(HeapObject::BigInteger { sign, limbs }) => {
                ForgeBigInt::from_parts(*sign, limbs.clone()).hash_code()
            }
            Ok(
                HeapObject::DateTime { ticks, .. }
                | HeapObject::TimeSpan { ticks }
                | HeapObject::TimeOnly { ticks }
                | HeapObject::DateTimeOffset {
                    utc_ticks: ticks, ..
                },
            ) => (*ticks as i32) ^ ((*ticks >> 32) as i32),
            Ok(HeapObject::DateOnly { day_number }) => *day_number,
            Ok(HeapObject::Guid { bytes }) => hash_guid(*bytes),
            Ok(HeapObject::Rune { value }) => value.cast_signed(),
            Ok(HeapObject::Index { value, from_end }) => index_raw_value(*value, *from_end),
            Ok(HeapObject::Range {
                start_value,
                start_from_end,
                end_value,
                end_from_end,
            }) => index_raw_value(*start_value, *start_from_end)
                .wrapping_mul(31)
                .wrapping_add(index_raw_value(*end_value, *end_from_end)),
            Ok(HeapObject::Memory {
                backing,
                offset,
                length,
                ..
            }) => hash_memory_view(*backing, *offset, *length),
            Ok(HeapObject::Nullable {
                has_value, value, ..
            }) => {
                if *has_value {
                    managed_value_hash_code_depth(heap, types, *value, depth + 1)
                } else {
                    0
                }
            }
            Ok(HeapObject::Instance { type_id, fields })
                if types
                    .get(*type_id)
                    .is_ok_and(|d| d.base_type == Some(TypeId::VALUE_TYPE)) =>
            {
                let mut h: u32 = type_id.raw().wrapping_mul(16_777_619);
                for &f in fields {
                    let fh =
                        managed_value_hash_code_depth(heap, types, f, depth + 1).cast_unsigned();
                    h = h.wrapping_mul(31).wrapping_add(fh);
                }
                h.cast_signed()
            }
            _ => (r.order_key() as u32).cast_signed(),
        },
    }
}

pub(crate) fn dispatch_valuetype_instance(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    receiver: CoreValue,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let raw = match receiver {
        CoreValue::ByRef(target) => ctx.load_byref(target)?,
        other => other,
    };
    let CoreValue::ObjectRef(this_ref) = raw else {
        if raw == CoreValue::Null {
            return Ok(CoreLibOutcome::throw(
                forge_eh::BuiltInExceptionKind::NullReferenceException,
            ));
        }
        return Ok(CoreLibOutcome::NotHandled);
    };
    match (method_name, sig.params.as_slice()) {
        ("Equals", [ElementType::Object]) => {
            let rhs = match require_arg(args, 0)? {
                CoreValue::Null => ManagedValue::Null,
                CoreValue::ObjectRef(r) => ManagedValue::Object(r),
                other => {
                    return Err(ForgeError::runtime(
                        509,
                        format!("ValueType::Equals expected object ref, found {other}"),
                    ));
                }
            };
            let eq = managed_values_equal_with_types(
                ctx.heap,
                ctx.types,
                ManagedValue::Object(this_ref),
                rhs,
            );
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                eq,
            )))))
        }
        ("GetHashCode", []) => {
            let h = managed_value_hash_code(ctx.heap, ctx.types, ManagedValue::Object(this_ref));
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(h))))
        }
        ("ToString", []) => {
            let s = default_object_to_string(ctx, this_ref)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(s))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

pub(crate) fn dispatch_static(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    match (method_name, sig.params.as_slice(), &sig.return_type) {
        ("ReferenceEquals", [ElementType::Object, ElementType::Object], ElementType::Boolean) => {
            let lhs_arg = require_arg(args, 0)?;
            let rhs_arg = require_arg(args, 1)?;
            let eq = match (lhs_arg, rhs_arg) {
                (CoreValue::Null, CoreValue::Null) => true,
                (CoreValue::ObjectRef(a), CoreValue::ObjectRef(b)) => a == b,
                (CoreValue::Null, CoreValue::ObjectRef(_))
                | (CoreValue::ObjectRef(_), CoreValue::Null) => false,
                (a, b) => {
                    return Err(ForgeError::runtime(
                        509,
                        format!("Object.ReferenceEquals expected object refs, found ({a}, {b})"),
                    ));
                }
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                eq,
            )))))
        }
        ("Equals", [ElementType::Object, ElementType::Object], ElementType::Boolean) => {
            let lhs = match require_arg(args, 0)? {
                CoreValue::Null => ManagedValue::Null,
                CoreValue::ObjectRef(r) => ManagedValue::Object(r),
                other => {
                    return Err(ForgeError::runtime(
                        509,
                        format!("Object.Equals expected object ref, found {other}"),
                    ));
                }
            };
            let rhs = match require_arg(args, 1)? {
                CoreValue::Null => ManagedValue::Null,
                CoreValue::ObjectRef(r) => ManagedValue::Object(r),
                other => {
                    return Err(ForgeError::runtime(
                        509,
                        format!("Object.Equals expected object ref, found {other}"),
                    ));
                }
            };
            let eq = managed_values_equal_with_types(ctx.heap, ctx.types, lhs, rhs);
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                eq,
            )))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}
