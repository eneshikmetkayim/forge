//! `System.Text.Encoding` (`UTF8`, `ASCII`) and `System.Convert` (Base64, Hex, and
//! primitive conversion overloads) pure-safe BCL intrinsics (`Phase 15C`).

use forge_eh::BuiltInExceptionKind;
use forge_foundation::{ForgeError, Result};
use forge_gc::{
    ArrayElementKind, ArrayStorage, EncodingKind, GcRef, HeapObject, ManagedValue, TypeId,
};
use forge_metadata::{ElementType, MethodSig};

use crate::decimal::ForgeDecimal;
use crate::float::{format_f32_invariant, format_f64_invariant};
use crate::object::format_core_value_to_string;
use crate::{CoreLibContext, CoreLibOutcome, CoreValue, collect_roots, require_arg};

const BASE64_TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";
const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

// ============================================================================
// Pure Safe Encoding / Base64 / Hex Helpers
// ============================================================================

/// Encodes `text` into bytes using `kind` (`UTF8` or 7-bit `ASCII` with `'?'` fallback).
pub(crate) fn encode_text(kind: EncodingKind, text: &str) -> Vec<u8> {
    match kind {
        EncodingKind::Utf8 => text.as_bytes().to_vec(),
        EncodingKind::Ascii => text
            .encode_utf16()
            .map(|u| u8::try_from(u).ok().filter(|&b| b <= 0x7F).unwrap_or(b'?'))
            .collect(),
    }
}

/// Decodes `bytes` into a Rust `String` using `kind` (`UTF8` or `ASCII`).
pub(crate) fn decode_text(kind: EncodingKind, bytes: &[u8]) -> String {
    match kind {
        EncodingKind::Utf8 => String::from_utf8_lossy(bytes).into_owned(),
        EncodingKind::Ascii => bytes
            .iter()
            .map(|&b| if b < 0x80 { char::from(b) } else { '?' })
            .collect(),
    }
}

/// Encodes `bytes` into standard RFC 4648 Base64 (matching `.NET` `Convert.ToBase64String`).
pub(crate) fn encode_base64(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return String::new();
    }
    let out_len = bytes.len().div_ceil(3) * 4;
    let mut out = String::with_capacity(out_len);
    let mut i = 0;
    while i + 3 <= bytes.len() {
        let n =
            (u32::from(bytes[i]) << 16) | (u32::from(bytes[i + 1]) << 8) | u32::from(bytes[i + 2]);
        out.push(char::from(BASE64_TABLE[((n >> 18) & 0x3F) as usize]));
        out.push(char::from(BASE64_TABLE[((n >> 12) & 0x3F) as usize]));
        out.push(char::from(BASE64_TABLE[((n >> 6) & 0x3F) as usize]));
        out.push(char::from(BASE64_TABLE[(n & 0x3F) as usize]));
        i += 3;
    }
    let rem = bytes.len() - i;
    if rem == 1 {
        let n = u32::from(bytes[i]) << 16;
        out.push(char::from(BASE64_TABLE[((n >> 18) & 0x3F) as usize]));
        out.push(char::from(BASE64_TABLE[((n >> 12) & 0x3F) as usize]));
        out.push('=');
        out.push('=');
    } else if rem == 2 {
        let n = (u32::from(bytes[i]) << 16) | (u32::from(bytes[i + 1]) << 8);
        out.push(char::from(BASE64_TABLE[((n >> 18) & 0x3F) as usize]));
        out.push(char::from(BASE64_TABLE[((n >> 12) & 0x3F) as usize]));
        out.push(char::from(BASE64_TABLE[((n >> 6) & 0x3F) as usize]));
        out.push('=');
    }
    out
}

const fn base64_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Decodes a Base64 string into bytes matching `.NET` `Convert.FromBase64String`.
///
/// Ignores ASCII whitespace (`' '`, `'\t'`, `'\r'`, `'\n'`) and returns `None` (mapped to
/// `FormatException`) on invalid characters, invalid padding, or non-multiple-of-4 lengths.
pub(crate) fn decode_base64(input: &str) -> Option<Vec<u8>> {
    let mut clean = Vec::with_capacity(input.len());
    for b in input.bytes() {
        if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
            continue;
        }
        clean.push(b);
    }
    if clean.is_empty() {
        return Some(Vec::new());
    }
    if clean.len() % 4 != 0 {
        return None;
    }

    let mut out = Vec::with_capacity((clean.len() / 4) * 3);
    let block_count = clean.len() / 4;
    for block_idx in 0..block_count {
        let base = block_idx * 4;
        let is_last = block_idx + 1 == block_count;
        let c0 = clean[base];
        let c1 = clean[base + 1];
        let c2 = clean[base + 2];
        let c3 = clean[base + 3];

        let v0 = base64_val(c0)?;
        let v1 = base64_val(c1)?;

        if c2 == b'=' {
            if !is_last || c3 != b'=' {
                return None;
            }
            out.push((v0 << 2) | (v1 >> 4));
        } else if c3 == b'=' {
            if !is_last {
                return None;
            }
            let v2 = base64_val(c2)?;
            out.push((v0 << 2) | (v1 >> 4));
            out.push((v1 << 4) | (v2 >> 2));
        } else {
            let v2 = base64_val(c2)?;
            let v3 = base64_val(c3)?;
            out.push((v0 << 2) | (v1 >> 4));
            out.push((v1 << 4) | (v2 >> 2));
            out.push((v2 << 6) | v3);
        }
    }
    Some(out)
}

/// Encodes `bytes` into uppercase hexadecimal (`Convert.ToHexString`).
pub(crate) fn encode_hex_upper(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(char::from(HEX_UPPER[(b >> 4) as usize]));
        out.push(char::from(HEX_UPPER[(b & 0x0F) as usize]));
    }
    out
}

/// Encodes `bytes` into lowercase hexadecimal (`Convert.ToHexStringLower`, `.NET 9/10`).
pub(crate) fn encode_hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(char::from(HEX_LOWER[(b >> 4) as usize]));
        out.push(char::from(HEX_LOWER[(b & 0x0F) as usize]));
    }
    out
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'A'..=b'F' => Some(b - b'A' + 10),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    }
}

/// Decodes a hexadecimal string into bytes (`Convert.FromHexString`).
pub(crate) fn decode_hex(input: &str) -> Option<Vec<u8>> {
    let bytes = input.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let mut i = 0;
    while i < bytes.len() {
        let hi = hex_nibble(bytes[i])?;
        let lo = hex_nibble(bytes[i + 1])?;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Some(out)
}

/// Reads a managed `byte[]` (`HeapObject::Array` of `U8` or `I32`) into a `Vec<u8>`.
pub(crate) fn read_byte_array(ctx: &CoreLibContext<'_>, arr_ref: GcRef) -> Result<Vec<u8>> {
    match ctx.heap.get(arr_ref)? {
        HeapObject::Array {
            elements: ArrayStorage::U8(buf),
            ..
        } => Ok(buf.clone()),
        HeapObject::Array { elements, .. } => {
            let mut out = Vec::with_capacity(elements.len());
            for mv in elements.iter_managed() {
                let b = match mv {
                    ManagedValue::I32(v) => v.to_le_bytes()[0],
                    ManagedValue::Bool(b) => u8::from(b),
                    other => {
                        return Err(ForgeError::runtime(
                            509,
                            format!("expected byte element in byte[], found {other}"),
                        ));
                    }
                };
                out.push(b);
            }
            Ok(out)
        }
        other => Err(ForgeError::runtime(
            506,
            format!("expected byte[] array, found {}", other.runtime_type_id()),
        )),
    }
}

/// Allocates a packed managed `byte[]` (`ArrayElementKind::U8` / [`ArrayStorage::U8`])
/// from a Rust `&[u8]`.
pub(crate) fn alloc_byte_array(
    ctx: &mut CoreLibContext<'_>,
    bytes: &[u8],
    roots: &[GcRef],
) -> Result<GcRef> {
    ctx.maybe_gc(roots)?;
    ctx.heap
        .alloc_array_with_storage(ArrayElementKind::U8, ArrayStorage::U8(bytes.to_vec()))
}

fn check_slice_bounds(
    total_len: usize,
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
        return Err(BuiltInExceptionKind::ArgumentOutOfRangeException);
    };
    if end > total_len {
        return Err(BuiltInExceptionKind::ArgumentOutOfRangeException);
    }
    Ok((off, end))
}

// ============================================================================
// System.Text.Encoding Dispatch
// ============================================================================

pub(crate) fn dispatch_encoding_static(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    _args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    match (method_name, sig.params.as_slice()) {
        ("get_UTF8", []) => {
            ctx.maybe_gc(&[])?;
            let enc = ctx.heap.alloc_encoding(EncodingKind::Utf8)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(enc))))
        }
        ("get_ASCII", []) => {
            ctx.maybe_gc(&[])?;
            let enc = ctx.heap.alloc_encoding(EncodingKind::Ascii)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(enc))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

#[allow(clippy::too_many_lines)]
pub(crate) fn dispatch_encoding_instance(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    receiver: CoreValue,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let CoreValue::ObjectRef(enc_ref) = receiver else {
        if receiver == CoreValue::Null {
            return Ok(CoreLibOutcome::throw(
                BuiltInExceptionKind::NullReferenceException,
            ));
        }
        return Err(ForgeError::runtime(
            509,
            format!("Encoding::{method_name} requires object receiver, found {receiver}"),
        ));
    };
    let kind = ctx.heap.get_encoding(enc_ref)?;
    let roots = collect_roots(Some(receiver), args);

    match (method_name, sig.params.as_slice()) {
        ("GetBytes", [ElementType::String]) => {
            let arg = require_arg(args, 0)?;
            let CoreValue::ObjectRef(str_ref) = arg else {
                if arg == CoreValue::Null {
                    return Ok(CoreLibOutcome::throw_with_message(
                        BuiltInExceptionKind::ArgumentNullException,
                        "Value cannot be null. (Parameter 's')",
                    ));
                }
                return Err(ForgeError::runtime(
                    509,
                    format!("Encoding.GetBytes expected string, found {arg}"),
                ));
            };
            let bytes = encode_text(kind, ctx.heap.get_string(str_ref)?);
            let arr_ref = alloc_byte_array(ctx, &bytes, &roots)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                arr_ref,
            ))))
        }
        ("GetString", [ElementType::SzArray(_)]) => {
            let arg = require_arg(args, 0)?;
            let CoreValue::ObjectRef(arr_ref) = arg else {
                if arg == CoreValue::Null {
                    return Ok(CoreLibOutcome::throw_with_message(
                        BuiltInExceptionKind::ArgumentNullException,
                        "Value cannot be null. (Parameter 'bytes')",
                    ));
                }
                return Err(ForgeError::runtime(
                    509,
                    format!("Encoding.GetString expected byte[], found {arg}"),
                ));
            };
            let raw = read_byte_array(ctx, arr_ref)?;
            let text = decode_text(kind, &raw);
            ctx.maybe_gc(&roots)?;
            let s_ref = ctx.heap.alloc_string(text)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(s_ref))))
        }
        ("GetString", [ElementType::SzArray(_), ElementType::I4, ElementType::I4]) => {
            let arg = require_arg(args, 0)?;
            let CoreValue::ObjectRef(arr_ref) = arg else {
                if arg == CoreValue::Null {
                    return Ok(CoreLibOutcome::throw_with_message(
                        BuiltInExceptionKind::ArgumentNullException,
                        "Value cannot be null. (Parameter 'bytes')",
                    ));
                }
                return Err(ForgeError::runtime(
                    509,
                    format!("Encoding.GetString expected byte[], found {arg}"),
                ));
            };
            let index = require_arg(args, 1)?.expect_i32("Encoding.GetString(byte[], int, int)")?;
            let count = require_arg(args, 2)?.expect_i32("Encoding.GetString(byte[], int, int)")?;
            let raw = read_byte_array(ctx, arr_ref)?;
            let (start, end) = match check_slice_bounds(raw.len(), index, count) {
                Ok(pair) => pair,
                Err(ex) => return Ok(CoreLibOutcome::throw(ex)),
            };
            let text = decode_text(kind, &raw[start..end]);
            ctx.maybe_gc(&roots)?;
            let s_ref = ctx.heap.alloc_string(text)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(s_ref))))
        }
        ("GetBytes", [ElementType::String, ElementType::GenericInst { .. }]) => {
            let str_arg = require_arg(args, 0)?;
            let CoreValue::ObjectRef(str_ref) = str_arg else {
                if str_arg == CoreValue::Null {
                    return Ok(CoreLibOutcome::throw_with_message(
                        BuiltInExceptionKind::ArgumentNullException,
                        "Value cannot be null. (Parameter 's')",
                    ));
                }
                return Err(ForgeError::runtime(
                    509,
                    format!(
                        "Encoding.GetBytes(string, Span<byte>) expected string, found {str_arg}"
                    ),
                ));
            };
            let bytes = encode_text(kind, ctx.heap.get_string(str_ref)?);
            let span_arg = require_arg(args, 1)?;
            let span_resolved = match span_arg {
                CoreValue::ByRef(t) => ctx.load_byref(t)?,
                other => other,
            };
            let (backing, offset, length) = match span_resolved {
                CoreValue::Null => (forge_gc::SpanBacking::Empty, 0, 0),
                CoreValue::ObjectRef(sp_ref) => {
                    let (_, _, _, b, off, len) = ctx.heap.span_info(sp_ref)?;
                    (b, off, len)
                }
                other => {
                    return Err(ForgeError::runtime(
                        509,
                        format!("Encoding.GetBytes expected Span<byte>, found {other}"),
                    ));
                }
            };
            if bytes.len() > length {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentException,
                    "Destination span is too short.",
                ));
            }
            if let forge_gc::SpanBacking::Array(dst_arr) = backing {
                for (i, &b) in bytes.iter().enumerate() {
                    ctx.heap.set_array_element(
                        dst_arr,
                        offset + i,
                        ManagedValue::I32(i32::from(b)),
                    )?;
                }
            }
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(
                i32::try_from(bytes.len()).unwrap_or(i32::MAX),
            ))))
        }
        ("GetString", [ElementType::GenericInst { .. }]) => {
            let arg = require_arg(args, 0)?;
            let resolved = match arg {
                CoreValue::ByRef(t) => ctx.load_byref(t)?,
                other => other,
            };
            let raw: Vec<u8> = match resolved {
                CoreValue::Null => Vec::new(),
                CoreValue::ObjectRef(r) => match ctx.heap.get(r)? {
                    HeapObject::Span {
                        backing,
                        offset,
                        length,
                        ..
                    } => {
                        let (b, off, len) = (*backing, *offset, *length);
                        crate::span::snapshot_span_elements(ctx.heap, b, off, len)?
                            .into_iter()
                            .map(|mv| match mv {
                                ManagedValue::I32(v) => v.to_le_bytes()[0],
                                _ => 0,
                            })
                            .collect()
                    }
                    HeapObject::ReadOnlySequence { .. } => {
                        crate::pipelines::snapshot_readonly_sequence_bytes(ctx.heap, r)?
                    }
                    other => {
                        return Err(ForgeError::runtime(
                            506,
                            format!(
                                "Encoding.GetString expected ReadOnlySpan<byte> or ReadOnlySequence<byte>, found {}",
                                other.runtime_type_id()
                            ),
                        ));
                    }
                },
                other => {
                    return Err(ForgeError::runtime(
                        509,
                        format!("Encoding.GetString expected span/sequence, found {other}"),
                    ));
                }
            };
            let text = decode_text(kind, &raw);
            ctx.maybe_gc(&roots)?;
            let s_ref = ctx.heap.alloc_string(text)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(s_ref))))
        }
        ("GetByteCount", [ElementType::String]) => {
            let arg = require_arg(args, 0)?;
            let CoreValue::ObjectRef(str_ref) = arg else {
                if arg == CoreValue::Null {
                    return Ok(CoreLibOutcome::throw_with_message(
                        BuiltInExceptionKind::ArgumentNullException,
                        "Value cannot be null. (Parameter 's')",
                    ));
                }
                return Err(ForgeError::runtime(
                    509,
                    format!("Encoding.GetByteCount expected string, found {arg}"),
                ));
            };
            let s = ctx.heap.get_string(str_ref)?;
            let count = match kind {
                EncodingKind::Utf8 => s.len(),
                EncodingKind::Ascii => s.encode_utf16().count(),
            };
            let count_i32 = i32::try_from(count)
                .map_err(|_| ForgeError::runtime(541, "Encoding.GetByteCount exceeds int32"))?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(count_i32))))
        }
        ("get_WebName", []) => {
            let name = match kind {
                EncodingKind::Utf8 => "utf-8",
                EncodingKind::Ascii => "us-ascii",
            };
            ctx.maybe_gc(&roots)?;
            let s_ref = ctx.heap.alloc_string(name)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(s_ref))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

// ============================================================================
// System.Convert Dispatch
// ============================================================================

#[allow(clippy::cast_possible_truncation)]
fn round_to_even_f64_to_i32(v: f64) -> core::result::Result<i32, BuiltInExceptionKind> {
    if !v.is_finite() {
        return Err(BuiltInExceptionKind::OverflowException);
    }
    let rounded = v.round_ties_even();
    if rounded < f64::from(i32::MIN) || rounded > f64::from(i32::MAX) {
        return Err(BuiltInExceptionKind::OverflowException);
    }
    Ok(rounded as i32)
}

#[allow(clippy::cast_possible_truncation, clippy::cast_precision_loss)]
fn round_to_even_f64_to_i64(v: f64) -> core::result::Result<i64, BuiltInExceptionKind> {
    if !v.is_finite() {
        return Err(BuiltInExceptionKind::OverflowException);
    }
    let rounded = v.round_ties_even();
    // Exact double bounds for i64: [-2^63, 2^63)
    if rounded < -9_223_372_036_854_775_808.0_f64 || rounded >= 9_223_372_036_854_775_808.0_f64 {
        return Err(BuiltInExceptionKind::OverflowException);
    }
    Ok(rounded as i64)
}

pub(crate) fn parse_i32_radix(
    s: &str,
    from_base: i32,
) -> core::result::Result<i32, BuiltInExceptionKind> {
    if !matches!(from_base, 2 | 8 | 10 | 16) {
        return Err(BuiltInExceptionKind::ArgumentException);
    }
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Err(BuiltInExceptionKind::FormatException);
    }
    let radix = u32::try_from(from_base).unwrap_or(10);
    if from_base == 10 {
        return trimmed.parse::<i32>().map_err(|e| match *e.kind() {
            core::num::IntErrorKind::PosOverflow | core::num::IntErrorKind::NegOverflow => {
                BuiltInExceptionKind::OverflowException
            }
            _ => BuiltInExceptionKind::FormatException,
        });
    }
    let body = if from_base == 16 {
        trimmed
            .strip_prefix("0x")
            .or_else(|| trimmed.strip_prefix("0X"))
            .unwrap_or(trimmed)
    } else {
        trimmed
    };
    u32::from_str_radix(body, radix)
        .map(u32::cast_signed)
        .map_err(|e| match *e.kind() {
            core::num::IntErrorKind::PosOverflow | core::num::IntErrorKind::NegOverflow => {
                BuiltInExceptionKind::OverflowException
            }
            _ => BuiltInExceptionKind::FormatException,
        })
}

pub(crate) fn parse_i64_radix(
    s: &str,
    from_base: i32,
) -> core::result::Result<i64, BuiltInExceptionKind> {
    if !matches!(from_base, 2 | 8 | 10 | 16) {
        return Err(BuiltInExceptionKind::ArgumentException);
    }
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Err(BuiltInExceptionKind::FormatException);
    }
    let radix = u32::try_from(from_base).unwrap_or(10);
    if from_base == 10 {
        return trimmed.parse::<i64>().map_err(|e| match *e.kind() {
            core::num::IntErrorKind::PosOverflow | core::num::IntErrorKind::NegOverflow => {
                BuiltInExceptionKind::OverflowException
            }
            _ => BuiltInExceptionKind::FormatException,
        });
    }
    let body = if from_base == 16 {
        trimmed
            .strip_prefix("0x")
            .or_else(|| trimmed.strip_prefix("0X"))
            .unwrap_or(trimmed)
    } else {
        trimmed
    };
    u64::from_str_radix(body, radix)
        .map(u64::cast_signed)
        .map_err(|e| match *e.kind() {
            core::num::IntErrorKind::PosOverflow | core::num::IntErrorKind::NegOverflow => {
                BuiltInExceptionKind::OverflowException
            }
            _ => BuiltInExceptionKind::FormatException,
        })
}

fn convert_decimal_to_i32(d: ForgeDecimal) -> core::result::Result<i32, BuiltInExceptionKind> {
    let rounded = d.round(0, crate::decimal::MidpointRounding::ToEven)?;
    rounded
        .to_i32()
        .ok_or(BuiltInExceptionKind::OverflowException)
}

fn convert_decimal_to_i64(d: ForgeDecimal) -> core::result::Result<i64, BuiltInExceptionKind> {
    let rounded = d.round(0, crate::decimal::MidpointRounding::ToEven)?;
    rounded
        .to_i64()
        .ok_or(BuiltInExceptionKind::OverflowException)
}

#[allow(clippy::too_many_lines)]
fn convert_object_to_i32(
    ctx: &CoreLibContext<'_>,
    val: CoreValue,
) -> Result<core::result::Result<i32, BuiltInExceptionKind>> {
    match val {
        CoreValue::Null => Ok(Ok(0)),
        CoreValue::I32(v) => Ok(Ok(v)),
        CoreValue::I64(v) => {
            Ok(i32::try_from(v).map_err(|_| BuiltInExceptionKind::OverflowException))
        }
        CoreValue::F32(bits) => Ok(round_to_even_f64_to_i32(f64::from(f32::from_bits(bits)))),
        CoreValue::F64(bits) => Ok(round_to_even_f64_to_i32(f64::from_bits(bits))),
        CoreValue::ObjectRef(r) => match ctx.heap.get(r)? {
            HeapObject::String(s) => Ok(parse_i32_radix(s, 10)),
            HeapObject::Decimal { lo, mid, hi, flags } => Ok(convert_decimal_to_i32(
                ForgeDecimal::from_raw(*lo, *mid, *hi, *flags),
            )),
            HeapObject::Boxed { type_id, value } => match (*type_id, *value) {
                (TypeId::BOOLEAN, ManagedValue::Bool(b)) => Ok(Ok(i32::from(b))),
                (TypeId::UINT32, ManagedValue::I32(v)) => Ok(i32::try_from(v.cast_unsigned())
                    .map_err(|_| BuiltInExceptionKind::OverflowException)),
                (TypeId::UINT64, ManagedValue::I64(v)) => Ok(i32::try_from(v.cast_unsigned())
                    .map_err(|_| BuiltInExceptionKind::OverflowException)),
                (_, mv) => convert_object_to_i32(ctx, CoreValue::from_managed(mv)),
            },
            _ => Ok(Err(BuiltInExceptionKind::InvalidCastException)),
        },
        CoreValue::ByRef(_) => Ok(Err(BuiltInExceptionKind::InvalidCastException)),
    }
}

#[allow(clippy::too_many_lines)]
fn convert_object_to_i64(
    ctx: &CoreLibContext<'_>,
    val: CoreValue,
) -> Result<core::result::Result<i64, BuiltInExceptionKind>> {
    match val {
        CoreValue::Null => Ok(Ok(0)),
        CoreValue::I32(v) => Ok(Ok(i64::from(v))),
        CoreValue::I64(v) => Ok(Ok(v)),
        CoreValue::F32(bits) => Ok(round_to_even_f64_to_i64(f64::from(f32::from_bits(bits)))),
        CoreValue::F64(bits) => Ok(round_to_even_f64_to_i64(f64::from_bits(bits))),
        CoreValue::ObjectRef(r) => match ctx.heap.get(r)? {
            HeapObject::String(s) => Ok(parse_i64_radix(s, 10)),
            HeapObject::Decimal { lo, mid, hi, flags } => Ok(convert_decimal_to_i64(
                ForgeDecimal::from_raw(*lo, *mid, *hi, *flags),
            )),
            HeapObject::Boxed { type_id, value } => match (*type_id, *value) {
                (TypeId::BOOLEAN, ManagedValue::Bool(b)) => Ok(Ok(i64::from(b))),
                (TypeId::UINT32, ManagedValue::I32(v)) => Ok(Ok(i64::from(v.cast_unsigned()))),
                (TypeId::UINT64, ManagedValue::I64(v)) => Ok(i64::try_from(v.cast_unsigned())
                    .map_err(|_| BuiltInExceptionKind::OverflowException)),
                (_, mv) => convert_object_to_i64(ctx, CoreValue::from_managed(mv)),
            },
            _ => Ok(Err(BuiltInExceptionKind::InvalidCastException)),
        },
        CoreValue::ByRef(_) => Ok(Err(BuiltInExceptionKind::InvalidCastException)),
    }
}

#[allow(clippy::cast_precision_loss)]
fn convert_object_to_f64(
    ctx: &CoreLibContext<'_>,
    val: CoreValue,
) -> Result<core::result::Result<f64, BuiltInExceptionKind>> {
    match val {
        CoreValue::Null => Ok(Ok(0.0)),
        CoreValue::I32(v) => Ok(Ok(f64::from(v))),
        CoreValue::I64(v) => Ok(Ok(v as f64)),
        CoreValue::F32(bits) => Ok(Ok(f64::from(f32::from_bits(bits)))),
        CoreValue::F64(bits) => Ok(Ok(f64::from_bits(bits))),
        CoreValue::ObjectRef(r) => match ctx.heap.get(r)? {
            HeapObject::String(s) => {
                let trimmed = s.trim();
                Ok(trimmed
                    .parse::<f64>()
                    .map_err(|_| BuiltInExceptionKind::FormatException))
            }
            HeapObject::Decimal { lo, mid, hi, flags } => {
                Ok(Ok(ForgeDecimal::from_raw(*lo, *mid, *hi, *flags).to_f64()))
            }
            HeapObject::Boxed { type_id, value } => match (*type_id, *value) {
                (TypeId::BOOLEAN, ManagedValue::Bool(b)) => Ok(Ok(if b { 1.0 } else { 0.0 })),
                (TypeId::UINT32, ManagedValue::I32(v)) => Ok(Ok(f64::from(v.cast_unsigned()))),
                (TypeId::UINT64, ManagedValue::I64(v)) => Ok(Ok(v.cast_unsigned() as f64)),
                (_, mv) => convert_object_to_f64(ctx, CoreValue::from_managed(mv)),
            },
            _ => Ok(Err(BuiltInExceptionKind::InvalidCastException)),
        },
        CoreValue::ByRef(_) => Ok(Err(BuiltInExceptionKind::InvalidCastException)),
    }
}

fn convert_object_to_bool(
    ctx: &CoreLibContext<'_>,
    val: CoreValue,
) -> Result<core::result::Result<bool, BuiltInExceptionKind>> {
    match val {
        CoreValue::Null => Ok(Ok(false)),
        CoreValue::I32(v) => Ok(Ok(v != 0)),
        CoreValue::I64(v) => Ok(Ok(v != 0)),
        CoreValue::F32(bits) => Ok(Ok(f32::from_bits(bits) != 0.0)),
        CoreValue::F64(bits) => Ok(Ok(f64::from_bits(bits) != 0.0)),
        CoreValue::ObjectRef(r) => match ctx.heap.get(r)? {
            HeapObject::String(s) => {
                let trimmed = s.trim();
                if trimmed.eq_ignore_ascii_case("true") {
                    Ok(Ok(true))
                } else if trimmed.eq_ignore_ascii_case("false") {
                    Ok(Ok(false))
                } else {
                    Ok(Err(BuiltInExceptionKind::FormatException))
                }
            }
            HeapObject::Decimal { lo, mid, hi, flags } => {
                let d = ForgeDecimal::from_raw(*lo, *mid, *hi, *flags);
                Ok(Ok(
                    d.cmp_exact(ForgeDecimal::ZERO) != core::cmp::Ordering::Equal
                ))
            }
            HeapObject::Boxed { value, .. } => {
                convert_object_to_bool(ctx, CoreValue::from_managed(*value))
            }
            _ => Ok(Err(BuiltInExceptionKind::InvalidCastException)),
        },
        CoreValue::ByRef(_) => Ok(Err(BuiltInExceptionKind::InvalidCastException)),
    }
}

#[allow(clippy::too_many_lines, clippy::cast_precision_loss)]
pub(crate) fn dispatch_convert_static(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(None, args);

    match (method_name, sig.params.as_slice()) {
        // ---- Base64 ----
        ("ToBase64String", [ElementType::SzArray(_)]) => {
            let arg = require_arg(args, 0)?;
            let CoreValue::ObjectRef(arr_ref) = arg else {
                if arg == CoreValue::Null {
                    return Ok(CoreLibOutcome::throw_with_message(
                        BuiltInExceptionKind::ArgumentNullException,
                        "Value cannot be null. (Parameter 'inArray')",
                    ));
                }
                return Err(ForgeError::runtime(
                    509,
                    format!("Convert.ToBase64String expected byte[], found {arg}"),
                ));
            };
            let raw = read_byte_array(ctx, arr_ref)?;
            let encoded = encode_base64(&raw);
            ctx.maybe_gc(&roots)?;
            let s_ref = ctx.heap.alloc_string(encoded)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(s_ref))))
        }
        ("ToBase64String", [ElementType::SzArray(_), ElementType::I4, ElementType::I4]) => {
            let arg = require_arg(args, 0)?;
            let CoreValue::ObjectRef(arr_ref) = arg else {
                if arg == CoreValue::Null {
                    return Ok(CoreLibOutcome::throw_with_message(
                        BuiltInExceptionKind::ArgumentNullException,
                        "Value cannot be null. (Parameter 'inArray')",
                    ));
                }
                return Err(ForgeError::runtime(
                    509,
                    format!("Convert.ToBase64String expected byte[], found {arg}"),
                ));
            };
            let offset =
                require_arg(args, 1)?.expect_i32("Convert.ToBase64String(byte[], int, int)")?;
            let length =
                require_arg(args, 2)?.expect_i32("Convert.ToBase64String(byte[], int, int)")?;
            let raw = read_byte_array(ctx, arr_ref)?;
            let (start, end) = match check_slice_bounds(raw.len(), offset, length) {
                Ok(pair) => pair,
                Err(ex) => return Ok(CoreLibOutcome::throw(ex)),
            };
            let encoded = encode_base64(&raw[start..end]);
            ctx.maybe_gc(&roots)?;
            let s_ref = ctx.heap.alloc_string(encoded)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(s_ref))))
        }
        ("FromBase64String", [ElementType::String]) => {
            let arg = require_arg(args, 0)?;
            let CoreValue::ObjectRef(str_ref) = arg else {
                if arg == CoreValue::Null {
                    return Ok(CoreLibOutcome::throw_with_message(
                        BuiltInExceptionKind::ArgumentNullException,
                        "Value cannot be null. (Parameter 's')",
                    ));
                }
                return Err(ForgeError::runtime(
                    509,
                    format!("Convert.FromBase64String expected string, found {arg}"),
                ));
            };
            let s = ctx.heap.get_string(str_ref)?.to_owned();
            let Some(bytes) = decode_base64(&s) else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::FormatException,
                    "The input is not a valid Base-64 string.",
                ));
            };
            let arr_ref = alloc_byte_array(ctx, &bytes, &roots)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                arr_ref,
            ))))
        }

        // ---- Hex ----
        ("ToHexString" | "ToHexStringLower", [ElementType::SzArray(_)]) => {
            let arg = require_arg(args, 0)?;
            let CoreValue::ObjectRef(arr_ref) = arg else {
                if arg == CoreValue::Null {
                    return Ok(CoreLibOutcome::throw_with_message(
                        BuiltInExceptionKind::ArgumentNullException,
                        "Value cannot be null. (Parameter 'inArray')",
                    ));
                }
                return Err(ForgeError::runtime(
                    509,
                    format!("Convert.{method_name} expected byte[], found {arg}"),
                ));
            };
            let raw = read_byte_array(ctx, arr_ref)?;
            let encoded = if method_name == "ToHexStringLower" {
                encode_hex_lower(&raw)
            } else {
                encode_hex_upper(&raw)
            };
            ctx.maybe_gc(&roots)?;
            let s_ref = ctx.heap.alloc_string(encoded)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(s_ref))))
        }
        (
            "ToHexString" | "ToHexStringLower",
            [ElementType::SzArray(_), ElementType::I4, ElementType::I4],
        ) => {
            let arg = require_arg(args, 0)?;
            let CoreValue::ObjectRef(arr_ref) = arg else {
                if arg == CoreValue::Null {
                    return Ok(CoreLibOutcome::throw_with_message(
                        BuiltInExceptionKind::ArgumentNullException,
                        "Value cannot be null. (Parameter 'inArray')",
                    ));
                }
                return Err(ForgeError::runtime(
                    509,
                    format!("Convert.{method_name} expected byte[], found {arg}"),
                ));
            };
            let offset =
                require_arg(args, 1)?.expect_i32("Convert.ToHexString(byte[], int, int)")?;
            let length =
                require_arg(args, 2)?.expect_i32("Convert.ToHexString(byte[], int, int)")?;
            let raw = read_byte_array(ctx, arr_ref)?;
            let (start, end) = match check_slice_bounds(raw.len(), offset, length) {
                Ok(pair) => pair,
                Err(ex) => return Ok(CoreLibOutcome::throw(ex)),
            };
            let encoded = if method_name == "ToHexStringLower" {
                encode_hex_lower(&raw[start..end])
            } else {
                encode_hex_upper(&raw[start..end])
            };
            ctx.maybe_gc(&roots)?;
            let s_ref = ctx.heap.alloc_string(encoded)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(s_ref))))
        }
        ("ToHexString" | "ToHexStringLower", [ElementType::GenericInst { .. }]) => {
            let resolved = match require_arg(args, 0)? {
                CoreValue::ByRef(target) => ctx.load_byref(target)?,
                other => other,
            };
            let raw = match resolved {
                CoreValue::Null => Vec::new(),
                CoreValue::ObjectRef(span_ref) => {
                    let (_, _, _, backing, offset, length) = ctx.heap.span_info(span_ref)?;
                    if length == 0 {
                        Vec::new()
                    } else {
                        match backing {
                            forge_gc::SpanBacking::Empty => Vec::new(),
                            forge_gc::SpanBacking::Array(arr_ref) => {
                                let all = read_byte_array(ctx, arr_ref)?;
                                all[offset..offset + length].to_vec()
                            }
                            forge_gc::SpanBacking::String(_) => {
                                return Err(ForgeError::runtime(
                                    509,
                                    "Convert.ToHexString*(ReadOnlySpan<byte>) cannot be backed by string",
                                ));
                            }
                        }
                    }
                }
                other => {
                    return Err(ForgeError::runtime(
                        509,
                        format!("Convert.{method_name} expected ReadOnlySpan<byte>, found {other}"),
                    ));
                }
            };
            let encoded = if method_name == "ToHexStringLower" {
                encode_hex_lower(&raw)
            } else {
                encode_hex_upper(&raw)
            };
            ctx.maybe_gc(&roots)?;
            let s_ref = ctx.heap.alloc_string(encoded)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(s_ref))))
        }
        ("FromHexString", [ElementType::GenericInst { .. }]) => {
            let resolved = match require_arg(args, 0)? {
                CoreValue::ByRef(target) => ctx.load_byref(target)?,
                other => other,
            };
            let s = match resolved {
                CoreValue::Null => String::new(),
                CoreValue::ObjectRef(span_ref) => {
                    let (_, _, _, backing, offset, length) = ctx.heap.span_info(span_ref)?;
                    if length == 0 {
                        String::new()
                    } else {
                        match backing {
                            forge_gc::SpanBacking::Empty => String::new(),
                            forge_gc::SpanBacking::String(sr) => {
                                let units: Vec<u16> = ctx
                                    .heap
                                    .get_string(sr)?
                                    .encode_utf16()
                                    .skip(offset)
                                    .take(length)
                                    .collect();
                                String::from_utf16_lossy(&units)
                            }
                            forge_gc::SpanBacking::Array(arr_ref) => {
                                let mut units = Vec::with_capacity(length);
                                for i in 0..length {
                                    let (_, mv) =
                                        ctx.heap.get_array_element(arr_ref, offset + i)?;
                                    let ManagedValue::I32(ch) = mv else {
                                        return Err(ForgeError::runtime(
                                            509,
                                            "expected char in ReadOnlySpan<char>",
                                        ));
                                    };
                                    units.push(u16::try_from(ch & 0xFFFF).unwrap_or(0));
                                }
                                String::from_utf16_lossy(&units)
                            }
                        }
                    }
                }
                other => {
                    return Err(ForgeError::runtime(
                        509,
                        format!("Convert.FromHexString expected ReadOnlySpan<char>, found {other}"),
                    ));
                }
            };
            let Some(bytes) = decode_hex(&s) else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::FormatException,
                    "The input is not a valid hex string.",
                ));
            };
            let arr_ref = alloc_byte_array(ctx, &bytes, &roots)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                arr_ref,
            ))))
        }
        ("FromHexString", [ElementType::String]) => {
            let arg = require_arg(args, 0)?;
            let CoreValue::ObjectRef(str_ref) = arg else {
                if arg == CoreValue::Null {
                    return Ok(CoreLibOutcome::throw_with_message(
                        BuiltInExceptionKind::ArgumentNullException,
                        "Value cannot be null. (Parameter 's')",
                    ));
                }
                return Err(ForgeError::runtime(
                    509,
                    format!("Convert.FromHexString expected string, found {arg}"),
                ));
            };
            let s = ctx.heap.get_string(str_ref)?.to_owned();
            let Some(bytes) = decode_hex(&s) else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::FormatException,
                    "The input is not a valid hex string.",
                ));
            };
            let arr_ref = alloc_byte_array(ctx, &bytes, &roots)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                arr_ref,
            ))))
        }

        // ---- Convert.ToInt32 ----
        ("ToInt32", [ElementType::String, ElementType::I4]) => {
            let s_val = require_arg(args, 0)?;
            let from_base = require_arg(args, 1)?.expect_i32("Convert.ToInt32(string, int)")?;
            if s_val == CoreValue::Null {
                if !matches!(from_base, 2 | 8 | 10 | 16) {
                    return Ok(CoreLibOutcome::throw(
                        BuiltInExceptionKind::ArgumentException,
                    ));
                }
                return Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(0))));
            }
            let CoreValue::ObjectRef(sr) = s_val else {
                return Ok(CoreLibOutcome::throw(BuiltInExceptionKind::FormatException));
            };
            let s = ctx.heap.get_string(sr)?;
            match parse_i32_radix(s, from_base) {
                Ok(v) => Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(v)))),
                Err(ex) => Ok(CoreLibOutcome::throw(ex)),
            }
        }
        ("ToInt32", [param_ty]) => {
            let arg = require_arg(args, 0)?;
            let res = match param_ty {
                ElementType::Boolean => {
                    Ok(i32::from(arg.expect_i32("Convert.ToInt32(bool)")? != 0))
                }
                ElementType::I1
                | ElementType::U1
                | ElementType::I2
                | ElementType::U2
                | ElementType::Char
                | ElementType::I4 => Ok(arg.expect_i32("Convert.ToInt32")?),
                ElementType::U4 => {
                    let u = arg.expect_i32("Convert.ToInt32(uint)")?.cast_unsigned();
                    i32::try_from(u).map_err(|_| BuiltInExceptionKind::OverflowException)
                }
                ElementType::I8 => {
                    let v = arg.expect_i64("Convert.ToInt32(long)")?;
                    i32::try_from(v).map_err(|_| BuiltInExceptionKind::OverflowException)
                }
                ElementType::U8 => {
                    let u = arg.expect_i64("Convert.ToInt32(ulong)")?.cast_unsigned();
                    i32::try_from(u).map_err(|_| BuiltInExceptionKind::OverflowException)
                }
                ElementType::R4 => {
                    round_to_even_f64_to_i32(f64::from(arg.expect_f32("Convert.ToInt32(float)")?))
                }
                ElementType::R8 => {
                    round_to_even_f64_to_i32(arg.expect_f64("Convert.ToInt32(double)")?)
                }
                ElementType::String | ElementType::Object | ElementType::ValueType(_) => {
                    convert_object_to_i32(ctx, arg)?
                }
                _ => return Ok(CoreLibOutcome::NotHandled),
            };
            match res {
                Ok(v) => Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(v)))),
                Err(ex) => Ok(CoreLibOutcome::throw(ex)),
            }
        }

        // ---- Convert.ToInt64 ----
        ("ToInt64", [ElementType::String, ElementType::I4]) => {
            let s_val = require_arg(args, 0)?;
            let from_base = require_arg(args, 1)?.expect_i32("Convert.ToInt64(string, int)")?;
            if s_val == CoreValue::Null {
                if !matches!(from_base, 2 | 8 | 10 | 16) {
                    return Ok(CoreLibOutcome::throw(
                        BuiltInExceptionKind::ArgumentException,
                    ));
                }
                return Ok(CoreLibOutcome::Returned(Some(CoreValue::I64(0))));
            }
            let CoreValue::ObjectRef(sr) = s_val else {
                return Ok(CoreLibOutcome::throw(BuiltInExceptionKind::FormatException));
            };
            let s = ctx.heap.get_string(sr)?;
            match parse_i64_radix(s, from_base) {
                Ok(v) => Ok(CoreLibOutcome::Returned(Some(CoreValue::I64(v)))),
                Err(ex) => Ok(CoreLibOutcome::throw(ex)),
            }
        }
        ("ToInt64", [param_ty]) => {
            let arg = require_arg(args, 0)?;
            let res = match param_ty {
                ElementType::Boolean => {
                    Ok(i64::from(arg.expect_i32("Convert.ToInt64(bool)")? != 0))
                }
                ElementType::I1
                | ElementType::U1
                | ElementType::I2
                | ElementType::U2
                | ElementType::Char
                | ElementType::I4 => Ok(i64::from(arg.expect_i32("Convert.ToInt64")?)),
                ElementType::U4 => Ok(i64::from(
                    arg.expect_i32("Convert.ToInt64(uint)")?.cast_unsigned(),
                )),
                ElementType::I8 => Ok(arg.expect_i64("Convert.ToInt64(long)")?),
                ElementType::U8 => {
                    let u = arg.expect_i64("Convert.ToInt64(ulong)")?.cast_unsigned();
                    i64::try_from(u).map_err(|_| BuiltInExceptionKind::OverflowException)
                }
                ElementType::R4 => {
                    round_to_even_f64_to_i64(f64::from(arg.expect_f32("Convert.ToInt64(float)")?))
                }
                ElementType::R8 => {
                    round_to_even_f64_to_i64(arg.expect_f64("Convert.ToInt64(double)")?)
                }
                ElementType::String | ElementType::Object | ElementType::ValueType(_) => {
                    convert_object_to_i64(ctx, arg)?
                }
                _ => return Ok(CoreLibOutcome::NotHandled),
            };
            match res {
                Ok(v) => Ok(CoreLibOutcome::Returned(Some(CoreValue::I64(v)))),
                Err(ex) => Ok(CoreLibOutcome::throw(ex)),
            }
        }

        // ---- Convert.ToDouble ----
        ("ToDouble", [param_ty]) => {
            let arg = require_arg(args, 0)?;
            let res = match param_ty {
                ElementType::Boolean => Ok(if arg.expect_i32("Convert.ToDouble(bool)")? != 0 {
                    1.0
                } else {
                    0.0
                }),
                ElementType::I1
                | ElementType::U1
                | ElementType::I2
                | ElementType::U2
                | ElementType::I4 => Ok(f64::from(arg.expect_i32("Convert.ToDouble")?)),
                ElementType::U4 => Ok(f64::from(
                    arg.expect_i32("Convert.ToDouble(uint)")?.cast_unsigned(),
                )),
                ElementType::I8 => Ok(arg.expect_i64("Convert.ToDouble(long)")? as f64),
                ElementType::U8 => {
                    Ok(arg.expect_i64("Convert.ToDouble(ulong)")?.cast_unsigned() as f64)
                }
                ElementType::R4 => Ok(f64::from(arg.expect_f32("Convert.ToDouble(float)")?)),
                ElementType::R8 => Ok(arg.expect_f64("Convert.ToDouble(double)")?),
                ElementType::String | ElementType::Object | ElementType::ValueType(_) => {
                    convert_object_to_f64(ctx, arg)?
                }
                _ => return Ok(CoreLibOutcome::NotHandled),
            };
            match res {
                Ok(v) => Ok(CoreLibOutcome::Returned(Some(CoreValue::from_f64(v)))),
                Err(ex) => Ok(CoreLibOutcome::throw(ex)),
            }
        }

        // ---- Convert.ToBoolean ----
        ("ToBoolean", [param_ty]) => {
            let arg = require_arg(args, 0)?;
            let res = match param_ty {
                ElementType::Boolean
                | ElementType::I1
                | ElementType::U1
                | ElementType::I2
                | ElementType::U2
                | ElementType::I4
                | ElementType::U4 => Ok(arg.expect_i32("Convert.ToBoolean")? != 0),
                ElementType::I8 | ElementType::U8 => Ok(arg.expect_i64("Convert.ToBoolean")? != 0),
                ElementType::R4 => Ok(arg.expect_f32("Convert.ToBoolean(float)")? != 0.0),
                ElementType::R8 => Ok(arg.expect_f64("Convert.ToBoolean(double)")? != 0.0),
                ElementType::String | ElementType::Object | ElementType::ValueType(_) => {
                    convert_object_to_bool(ctx, arg)?
                }
                _ => return Ok(CoreLibOutcome::NotHandled),
            };
            match res {
                Ok(b) => Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(b))))),
                Err(ex) => Ok(CoreLibOutcome::throw(ex)),
            }
        }

        // ---- Convert.ToString ----
        ("ToString", [ElementType::I4, ElementType::I4]) => {
            let val = require_arg(args, 0)?.expect_i32("Convert.ToString(int, int)")?;
            let to_base = require_arg(args, 1)?.expect_i32("Convert.ToString(int, int)")?;
            let s = match to_base {
                2 => format!("{:b}", val.cast_unsigned()),
                8 => format!("{:o}", val.cast_unsigned()),
                10 => val.to_string(),
                16 => format!("{:x}", val.cast_unsigned()),
                _ => {
                    return Ok(CoreLibOutcome::throw(
                        BuiltInExceptionKind::ArgumentException,
                    ));
                }
            };
            ctx.maybe_gc(&roots)?;
            let s_ref = ctx.heap.alloc_string(s)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(s_ref))))
        }
        ("ToString", [ElementType::I8, ElementType::I4]) => {
            let val = require_arg(args, 0)?.expect_i64("Convert.ToString(long, int)")?;
            let to_base = require_arg(args, 1)?.expect_i32("Convert.ToString(long, int)")?;
            let s = match to_base {
                2 => format!("{:b}", val.cast_unsigned()),
                8 => format!("{:o}", val.cast_unsigned()),
                10 => val.to_string(),
                16 => format!("{:x}", val.cast_unsigned()),
                _ => {
                    return Ok(CoreLibOutcome::throw(
                        BuiltInExceptionKind::ArgumentException,
                    ));
                }
            };
            ctx.maybe_gc(&roots)?;
            let s_ref = ctx.heap.alloc_string(s)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(s_ref))))
        }
        ("ToString", [param_ty]) => {
            let arg = require_arg(args, 0)?;
            let text = match param_ty {
                ElementType::Boolean => {
                    if arg.expect_i32("Convert.ToString(bool)")? != 0 {
                        String::from("True")
                    } else {
                        String::from("False")
                    }
                }
                ElementType::I4 => arg.expect_i32("Convert.ToString(int)")?.to_string(),
                ElementType::I8 => arg.expect_i64("Convert.ToString(long)")?.to_string(),
                ElementType::R4 => format_f32_invariant(arg.expect_f32("Convert.ToString(float)")?),
                ElementType::R8 => {
                    format_f64_invariant(arg.expect_f64("Convert.ToString(double)")?)
                }
                ElementType::Object | ElementType::String => format_core_value_to_string(ctx, arg)?,
                _ => return Ok(CoreLibOutcome::NotHandled),
            };
            ctx.maybe_gc(&roots)?;
            let s_ref = ctx.heap.alloc_string(text)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(s_ref))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}
