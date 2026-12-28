//! Modern `.NET 9–10` `System.Buffers.Text.Base64Url`, `System.Text.Rune`, and
//! `System.Text.StringRuneEnumerator` clean-room BCL implementations (`#![forbid(unsafe_code)]`).

use forge_eh::BuiltInExceptionKind;
use forge_foundation::{ForgeError, Result};
use forge_gc::{ArrayElementKind, ArrayStorage, GcRef, HeapObject, ManagedValue, SpanBacking};
use forge_metadata::{ElementType, MethodSig};

use crate::{CoreLibContext, CoreLibOutcome, CoreValue, collect_roots, require_arg};

/// `System.Buffers.OperationStatus` numeric discriminants matching `.NET 10`.
const OP_STATUS_DONE: i32 = 0;
const OP_STATUS_NEED_MORE_DATA: i32 = 2;
const OP_STATUS_INVALID_DATA: i32 = 3;

/// Unicode Replacement Character (`U+FFFD`).
const REPLACEMENT_CHAR: u32 = 0xFFFD;

/// RFC 4648 §5 URL-safe Base64 encoding alphabet (`A-Z`, `a-z`, `0-9`, `-`, `_`).
const BASE64URL_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

// ============================================================================
// System.Buffers.Text.Base64Url
// ============================================================================

fn decode_base64url_sextet(ch: u16) -> Option<u8> {
    match ch {
        0x41..=0x5A => u8::try_from(ch - 0x41).ok(), // 'A'..='Z' -> 0..25
        0x61..=0x7A => u8::try_from(ch - 0x61 + 26).ok(), // 'a'..='z' -> 26..51
        0x30..=0x39 => u8::try_from(ch - 0x30 + 52).ok(), // '0'..='9' -> 52..61
        0x2D => Some(62),                            // '-'
        0x5F => Some(63),                            // '_'
        _ => None,
    }
}

const fn is_base64url_ignored_whitespace(ch: u16) -> bool {
    matches!(ch, 0x20 | 0x09 | 0x0D | 0x0A)
}

/// Encodes `input` into an unpadded RFC 4648 §5 URL-safe Base64 string, enforcing
/// `max_temp_alloc_bytes` and fallible `Vec::try_reserve_exact`.
fn encode_base64url_to_string(input: &[u8], max_temp_alloc_bytes: usize) -> Result<String> {
    let full_groups = input.len() / 3;
    let rem = input.len() % 3;
    let out_len = full_groups
        .checked_mul(4)
        .and_then(|n| {
            n.checked_add(match rem {
                0 => 0,
                1 => 2,
                2 => 3,
                _ => unreachable!(),
            })
        })
        .ok_or_else(|| ForgeError::runtime(503, "Base64Url encoded length overflow"))?;
    if out_len > max_temp_alloc_bytes {
        return Err(ForgeError::runtime(
            503,
            format!(
                "Base64Url.EncodeToString output length ({out_len} bytes) exceeds max_temp_alloc_bytes ({max_temp_alloc_bytes})"
            ),
        ));
    }

    let mut out = Vec::<u8>::new();
    out.try_reserve_exact(out_len).map_err(|_| {
        ForgeError::runtime(
            503,
            format!("Base64Url.EncodeToString failed to reserve {out_len} bytes"),
        )
    })?;

    let mut i = 0usize;
    let full_end = full_groups * 3;
    while i < full_end {
        let b0 = input[i];
        let b1 = input[i + 1];
        let b2 = input[i + 2];
        out.push(BASE64URL_ALPHABET[usize::from(b0 >> 2)]);
        out.push(BASE64URL_ALPHABET[usize::from(((b0 & 0x03) << 4) | (b1 >> 4))]);
        out.push(BASE64URL_ALPHABET[usize::from(((b1 & 0x0F) << 2) | (b2 >> 6))]);
        out.push(BASE64URL_ALPHABET[usize::from(b2 & 0x3F)]);
        i += 3;
    }
    match rem {
        1 => {
            let b0 = input[full_end];
            out.push(BASE64URL_ALPHABET[usize::from(b0 >> 2)]);
            out.push(BASE64URL_ALPHABET[usize::from((b0 & 0x03) << 4)]);
        }
        2 => {
            let b0 = input[full_end];
            let b1 = input[full_end + 1];
            out.push(BASE64URL_ALPHABET[usize::from(b0 >> 2)]);
            out.push(BASE64URL_ALPHABET[usize::from(((b0 & 0x03) << 4) | (b1 >> 4))]);
            out.push(BASE64URL_ALPHABET[usize::from((b1 & 0x0F) << 2)]);
        }
        _ => {}
    }

    // SAFETY-FREE: every byte in `BASE64URL_ALPHABET` is pure ASCII (0x2D..=0x7A).
    String::from_utf8(out).map_err(|_| ForgeError::runtime(509, "Base64Url produced invalid UTF-8"))
}

/// Validates and optionally decodes `Base64Url` UTF-16 code units matching `.NET 10.0.405`:
/// - Ignores ASCII whitespace `' '`, `'\t'`, `'\r'`, `'\n'` (rejects `'\v'`, etc.).
/// - Accepts unpadded or validly `=`-padded input (no non-padding data chars after `'='`).
/// - Rejects `data_count % 4 == 1`, invalid padding counts, and non-zero canonical trailing bits.
fn validate_or_decode_base64url(
    units: &[u16],
    decode: bool,
    max_temp_alloc_bytes: usize,
) -> Result<core::result::Result<Vec<u8>, BuiltInExceptionKind>> {
    // Pass 1: validate characters, padding rules, canonical trailing bits, and count data sextets.
    let mut data_count: usize = 0;
    let mut pad_count: usize = 0;
    let mut last_sextet: u8 = 0;
    let mut seen_pad = false;

    for &ch in units {
        if is_base64url_ignored_whitespace(ch) {
            continue;
        }
        if ch == u16::from(b'=') {
            seen_pad = true;
            pad_count = pad_count.saturating_add(1);
            continue;
        }
        if seen_pad {
            return Ok(Err(BuiltInExceptionKind::FormatException));
        }
        let Some(sextet) = decode_base64url_sextet(ch) else {
            return Ok(Err(BuiltInExceptionKind::FormatException));
        };
        data_count += 1;
        last_sextet = sextet;
    }

    let rem = data_count % 4;
    let valid_tail = match rem {
        0 => pad_count == 0,
        1 => false,
        2 => pad_count <= 2 && last_sextet.trailing_zeros() >= 4,
        3 => pad_count <= 1 && last_sextet.trailing_zeros() >= 2,
        _ => unreachable!(),
    };
    if !valid_tail {
        return Ok(Err(BuiltInExceptionKind::FormatException));
    }

    if !decode {
        return Ok(Ok(Vec::new()));
    }

    let out_len = (data_count / 4)
        .checked_mul(3)
        .and_then(|n| {
            n.checked_add(match rem {
                0 => 0,
                2 => 1,
                3 => 2,
                _ => unreachable!(),
            })
        })
        .ok_or_else(|| ForgeError::runtime(503, "Base64Url decoded length overflow"))?;
    if out_len > max_temp_alloc_bytes {
        return Err(ForgeError::runtime(
            503,
            format!(
                "Base64Url.DecodeFromChars output length ({out_len} bytes) exceeds max_temp_alloc_bytes ({max_temp_alloc_bytes})"
            ),
        ));
    }

    let mut out = Vec::<u8>::new();
    out.try_reserve_exact(out_len).map_err(|_| {
        ForgeError::runtime(
            503,
            format!("Base64Url.DecodeFromChars failed to reserve {out_len} bytes"),
        )
    })?;

    let mut quad = [0u8; 4];
    let mut qlen = 0usize;
    for &ch in units {
        if is_base64url_ignored_whitespace(ch) || ch == u16::from(b'=') {
            continue;
        }
        if let Some(s) = decode_base64url_sextet(ch) {
            quad[qlen] = s;
            qlen += 1;
            if qlen == 4 {
                out.push((quad[0] << 2) | (quad[1] >> 4));
                out.push((quad[1] << 4) | (quad[2] >> 2));
                out.push((quad[2] << 6) | quad[3]);
                qlen = 0;
            }
        }
    }
    match qlen {
        2 => {
            out.push((quad[0] << 2) | (quad[1] >> 4));
        }
        3 => {
            out.push((quad[0] << 2) | (quad[1] >> 4));
            out.push((quad[1] << 4) | (quad[2] >> 2));
        }
        _ => {}
    }

    Ok(Ok(out))
}

#[allow(clippy::too_many_lines)]
fn extract_byte_input(
    ctx: &CoreLibContext<'_>,
    val: CoreValue,
    context: &str,
) -> Result<Option<Vec<u8>>> {
    let resolved = match val {
        CoreValue::ByRef(target) => ctx.load_byref(target)?,
        other => other,
    };
    let CoreValue::ObjectRef(r) = resolved else {
        return Ok(None);
    };
    match ctx.heap.get(r)? {
        HeapObject::Array { elements, .. } => {
            if let Some(slice) = elements.as_u8_slice() {
                let mut v = Vec::new();
                v.try_reserve_exact(slice.len()).map_err(|_| {
                    ForgeError::runtime(503, format!("{context} byte buffer reservation failed"))
                })?;
                v.extend_from_slice(slice);
                return Ok(Some(v));
            }
            let len = elements.len();
            let mut v = Vec::new();
            v.try_reserve_exact(len).map_err(|_| {
                ForgeError::runtime(503, format!("{context} byte buffer reservation failed"))
            })?;
            for mv in elements.iter_managed() {
                match mv {
                    ManagedValue::I32(x) => v.push(x.to_le_bytes()[0]),
                    _ => {
                        return Err(ForgeError::runtime(
                            509,
                            format!("{context} expected byte element"),
                        ));
                    }
                }
            }
            Ok(Some(v))
        }
        HeapObject::Span {
            backing,
            offset,
            length,
            ..
        } => {
            let offset = *offset;
            let length = *length;
            if length == 0 {
                return Ok(Some(Vec::new()));
            }
            match *backing {
                SpanBacking::Empty => Ok(Some(Vec::new())),
                SpanBacking::Array(arr_ref) => match ctx.heap.get(arr_ref)? {
                    HeapObject::Array { elements, .. } => {
                        let end = offset.checked_add(length).ok_or_else(|| {
                            ForgeError::runtime(541, format!("{context} span range overflow"))
                        })?;
                        if end > elements.len() {
                            return Err(ForgeError::runtime(
                                542,
                                format!("{context} span exceeds backing array"),
                            ));
                        }
                        if let Some(slice) = elements.as_u8_slice() {
                            let mut v = Vec::new();
                            v.try_reserve_exact(length).map_err(|_| {
                                ForgeError::runtime(
                                    503,
                                    format!("{context} span buffer reservation failed"),
                                )
                            })?;
                            v.extend_from_slice(&slice[offset..end]);
                            return Ok(Some(v));
                        }
                        let mut v = Vec::new();
                        v.try_reserve_exact(length).map_err(|_| {
                            ForgeError::runtime(
                                503,
                                format!("{context} span buffer reservation failed"),
                            )
                        })?;
                        for i in offset..end {
                            if let Some(ManagedValue::I32(x)) = elements.get(i) {
                                v.push(x.to_le_bytes()[0]);
                            } else {
                                return Err(ForgeError::runtime(
                                    509,
                                    format!("{context} expected byte span element"),
                                ));
                            }
                        }
                        Ok(Some(v))
                    }
                    other => Err(ForgeError::runtime(
                        509,
                        format!(
                            "{context} span backing was not an array: {}",
                            other.runtime_type_id()
                        ),
                    )),
                },
                SpanBacking::String(_) => Err(ForgeError::runtime(
                    509,
                    format!("{context} expected ReadOnlySpan<byte>, found string span"),
                )),
            }
        }
        other => Err(ForgeError::runtime(
            509,
            format!(
                "{context} expected byte[] or ReadOnlySpan<byte>, found type {}",
                other.runtime_type_id()
            ),
        )),
    }
}

#[allow(clippy::too_many_lines)]
fn extract_char_input(
    ctx: &CoreLibContext<'_>,
    val: CoreValue,
    context: &str,
) -> Result<Option<Vec<u16>>> {
    let resolved = match val {
        CoreValue::ByRef(target) => ctx.load_byref(target)?,
        other => other,
    };
    let CoreValue::ObjectRef(r) = resolved else {
        return Ok(None);
    };
    match ctx.heap.get(r)? {
        HeapObject::String(s) => Ok(Some(s.encode_utf16().collect())),
        HeapObject::Array { elements, .. } => {
            if let Some(slice) = elements.as_u16_slice() {
                let mut v = Vec::new();
                v.try_reserve_exact(slice.len()).map_err(|_| {
                    ForgeError::runtime(503, format!("{context} char buffer reservation failed"))
                })?;
                v.extend_from_slice(slice);
                return Ok(Some(v));
            }
            let mut v = Vec::new();
            v.try_reserve_exact(elements.len()).map_err(|_| {
                ForgeError::runtime(503, format!("{context} char buffer reservation failed"))
            })?;
            for mv in elements.iter_managed() {
                match mv {
                    ManagedValue::I32(x) => {
                        let b = x.to_le_bytes();
                        v.push(u16::from_le_bytes([b[0], b[1]]));
                    }
                    _ => {
                        return Err(ForgeError::runtime(
                            509,
                            format!("{context} expected char element"),
                        ));
                    }
                }
            }
            Ok(Some(v))
        }
        HeapObject::Span {
            backing,
            offset,
            length,
            ..
        } => {
            let offset = *offset;
            let length = *length;
            if length == 0 {
                return Ok(Some(Vec::new()));
            }
            match *backing {
                SpanBacking::Empty => Ok(Some(Vec::new())),
                SpanBacking::String(str_ref) => {
                    let all: Vec<u16> = ctx.heap.get_string(str_ref)?.encode_utf16().collect();
                    let end = offset.checked_add(length).ok_or_else(|| {
                        ForgeError::runtime(541, format!("{context} char span range overflow"))
                    })?;
                    let slice = all.get(offset..end).ok_or_else(|| {
                        ForgeError::runtime(542, format!("{context} char span exceeds string"))
                    })?;
                    Ok(Some(slice.to_vec()))
                }
                SpanBacking::Array(arr_ref) => match ctx.heap.get(arr_ref)? {
                    HeapObject::Array { elements, .. } => {
                        let end = offset.checked_add(length).ok_or_else(|| {
                            ForgeError::runtime(541, format!("{context} char span range overflow"))
                        })?;
                        if end > elements.len() {
                            return Err(ForgeError::runtime(
                                542,
                                format!("{context} char span exceeds backing array"),
                            ));
                        }
                        if let Some(slice) = elements.as_u16_slice() {
                            return Ok(Some(slice[offset..end].to_vec()));
                        }
                        let mut v = Vec::new();
                        v.try_reserve_exact(length).map_err(|_| {
                            ForgeError::runtime(
                                503,
                                format!("{context} char span buffer reservation failed"),
                            )
                        })?;
                        for i in offset..end {
                            if let Some(ManagedValue::I32(x)) = elements.get(i) {
                                let b = x.to_le_bytes();
                                v.push(u16::from_le_bytes([b[0], b[1]]));
                            } else {
                                return Err(ForgeError::runtime(
                                    509,
                                    format!("{context} expected char span element"),
                                ));
                            }
                        }
                        Ok(Some(v))
                    }
                    other => Err(ForgeError::runtime(
                        509,
                        format!(
                            "{context} span backing was not an array: {}",
                            other.runtime_type_id()
                        ),
                    )),
                },
            }
        }
        other => Err(ForgeError::runtime(
            509,
            format!(
                "{context} expected string, char[], or ReadOnlySpan<char>, found type {}",
                other.runtime_type_id()
            ),
        )),
    }
}

/// Dispatches static methods on `System.Buffers.Text.Base64Url`.
pub(crate) fn dispatch_base64url_static(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(None, args);
    let max_temp = ctx.host.resource_limits().max_temp_alloc_bytes;
    match (method_name, sig.params.as_slice()) {
        ("EncodeToString", [param]) => {
            let arg = require_arg(args, 0)?;
            let bytes = if let Some(b) = extract_byte_input(ctx, arg, "Base64Url.EncodeToString")? {
                b
            } else {
                if matches!(param, ElementType::SzArray(_)) {
                    return Ok(CoreLibOutcome::throw(
                        BuiltInExceptionKind::ArgumentNullException,
                    ));
                }
                Vec::new()
            };
            let encoded = encode_base64url_to_string(&bytes, max_temp)?;
            ctx.maybe_gc(&roots)?;
            let s_ref = ctx.heap.alloc_string(encoded)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(s_ref))))
        }
        ("DecodeFromChars", [param]) => {
            let arg = require_arg(args, 0)?;
            let units = if let Some(u) = extract_char_input(ctx, arg, "Base64Url.DecodeFromChars")?
            {
                u
            } else {
                if matches!(param, ElementType::String | ElementType::SzArray(_)) {
                    return Ok(CoreLibOutcome::throw(
                        BuiltInExceptionKind::ArgumentNullException,
                    ));
                }
                Vec::new()
            };
            match validate_or_decode_base64url(&units, true, max_temp)? {
                Ok(decoded) => {
                    ctx.maybe_gc(&roots)?;
                    let arr_ref = ctx.heap.alloc_array_with_storage(
                        ArrayElementKind::U8,
                        ArrayStorage::U8(decoded),
                    )?;
                    Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                        arr_ref,
                    ))))
                }
                Err(ex) => Ok(CoreLibOutcome::throw(ex)),
            }
        }
        ("IsValid", [param]) => {
            let arg = require_arg(args, 0)?;
            let units = if let Some(u) = extract_char_input(ctx, arg, "Base64Url.IsValid")? {
                u
            } else {
                if matches!(param, ElementType::String | ElementType::SzArray(_)) {
                    return Ok(CoreLibOutcome::throw(
                        BuiltInExceptionKind::ArgumentNullException,
                    ));
                }
                Vec::new()
            };
            let valid = validate_or_decode_base64url(&units, false, max_temp)?.is_ok();
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                valid,
            )))))
        }
        ("GetEncodedLength", [ElementType::I4]) => {
            let input_len = require_arg(args, 0)?.expect_i32("Base64Url.GetEncodedLength")?;
            if input_len < 0 {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            }
            let n = u64::from(input_len.cast_unsigned());
            let enc = (n / 3) * 4
                + match n % 3 {
                    0 => 0,
                    1 => 2,
                    2 => 3,
                    _ => unreachable!(),
                };
            let Ok(enc_i32) = i32::try_from(enc) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(enc_i32))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

// ============================================================================
// System.Text.Rune & System.Text.StringRuneEnumerator
// ============================================================================

/// Returns `true` iff `value` is a valid Unicode scalar value (`0..=0xD7FF | 0xE000..=0x10FFFF`).
pub(crate) const fn is_valid_unicode_scalar(value: u32) -> bool {
    value < 0xD800 || (value > 0xDFFF && value <= 0x10_FFFF)
}

/// Formats a `System.Text.Rune` Unicode scalar value as a `String`.
pub fn format_rune(value: u32) -> String {
    let ch = char::from_u32(value).unwrap_or(char::REPLACEMENT_CHARACTER);
    let mut buf = [0u8; 4];
    ch.encode_utf8(&mut buf).to_owned()
}

/// Exact Unicode General Category `Nd` (`Decimal_Number`) predicate matching `.NET` `Rune.IsDigit`.
/// Distinguishes decimal digits (`0-9`, Arabic-Indic, Devanagari, Fullwidth, etc.) from
/// non-decimal numeric characters (`No`/`Nl` like `'²'`, `'½'`, `'Ⅳ'`).
const fn is_unicode_decimal_digit(cp: u32) -> bool {
    matches!(
        cp,
        0x0030..=0x0039
            | 0x0660..=0x0669
            | 0x06F0..=0x06F9
            | 0x07C0..=0x07C9
            | 0x0966..=0x096F
            | 0x09E6..=0x09EF
            | 0x0A66..=0x0A6F
            | 0x0AE6..=0x0AEF
            | 0x0B66..=0x0B6F
            | 0x0BE6..=0x0BEF
            | 0x0C66..=0x0C6F
            | 0x0CE6..=0x0CEF
            | 0x0D66..=0x0D6F
            | 0x0DE6..=0x0DEF
            | 0x0E50..=0x0E59
            | 0x0ED0..=0x0ED9
            | 0x0F20..=0x0F29
            | 0x1040..=0x1049
            | 0x1090..=0x1099
            | 0x17E0..=0x17E9
            | 0x1810..=0x1819
            | 0x1946..=0x194F
            | 0x19D0..=0x19D9
            | 0x1A80..=0x1A89
            | 0x1A90..=0x1A99
            | 0x1B50..=0x1B59
            | 0x1BB0..=0x1BB9
            | 0x1C40..=0x1C49
            | 0x1C50..=0x1C59
            | 0xA620..=0xA629
            | 0xA8D0..=0xA8D9
            | 0xA900..=0xA909
            | 0xA9D0..=0xA9D9
            | 0xA9F0..=0xA9F9
            | 0xAA50..=0xAA59
            | 0xABF0..=0xABF9
            | 0xFF10..=0xFF19
            | 0x104A0..=0x104A9
            | 0x10D30..=0x10D39
            | 0x11066..=0x1106F
            | 0x110F0..=0x110F9
            | 0x11136..=0x1113F
            | 0x111D0..=0x111D9
            | 0x112F0..=0x112F9
            | 0x11450..=0x11459
            | 0x114D0..=0x114D9
            | 0x11650..=0x11659
            | 0x116C0..=0x116C9
            | 0x11730..=0x11739
            | 0x118E0..=0x118E9
            | 0x11950..=0x11959
            | 0x11C50..=0x11C59
            | 0x11D50..=0x11D59
            | 0x11DA0..=0x11DA9
            | 0x11F50..=0x11F59
            | 0x16A60..=0x16A69
            | 0x16AC0..=0x16AC9
            | 0x16B50..=0x16B59
            | 0x1D7CE..=0x1D7FF
            | 0x1E140..=0x1E149
            | 0x1E2F0..=0x1E2F9
            | 0x1E4F0..=0x1E4F9
            | 0x1E950..=0x1E959
            | 0x1FBF0..=0x1FBF9
    )
}

fn rune_to_upper_invariant(cp: u32) -> u32 {
    if (0x61..=0x7A).contains(&cp) {
        return cp - 32;
    }
    // InvariantCulture in .NET preserves dotless 'ı' (U+0131) rather than mapping to 'I'.
    if cp == 0x0131 {
        return cp;
    }
    let Some(ch) = char::from_u32(cp) else {
        return cp;
    };
    let mut iter = ch.to_uppercase();
    if let Some(first) = iter.next()
        && iter.next().is_none()
    {
        return u32::from(first);
    }
    cp
}

fn rune_to_lower_invariant(cp: u32) -> u32 {
    if (0x41..=0x5A).contains(&cp) {
        return cp + 32;
    }
    // InvariantCulture in .NET preserves dotted 'İ' (U+0130) rather than mapping to 'i'.
    if cp == 0x0130 {
        return cp;
    }
    let Some(ch) = char::from_u32(cp) else {
        return cp;
    };
    let mut iter = ch.to_lowercase();
    if let Some(first) = iter.next()
        && iter.next().is_none()
    {
        return u32::from(first);
    }
    cp
}

/// Decodes a single UTF-8 scalar value from `bytes` matching `.NET 10` `Rune.DecodeFromUtf8`
/// (including Unicode Standard maximal-subpart `bytesConsumed` semantics).
fn decode_rune_from_utf8(bytes: &[u8]) -> (i32, u32, i32) {
    if bytes.is_empty() {
        return (OP_STATUS_NEED_MORE_DATA, REPLACEMENT_CHAR, 0);
    }
    let b0 = bytes[0];
    if b0 < 0x80 {
        return (OP_STATUS_DONE, u32::from(b0), 1);
    }
    if (0xC2..=0xDF).contains(&b0) {
        if bytes.len() < 2 {
            return (OP_STATUS_NEED_MORE_DATA, REPLACEMENT_CHAR, 1);
        }
        let b1 = bytes[1];
        if (b1 & 0xC0) != 0x80 {
            return (OP_STATUS_INVALID_DATA, REPLACEMENT_CHAR, 1);
        }
        let cp = (u32::from(b0 & 0x1F) << 6) | u32::from(b1 & 0x3F);
        return (OP_STATUS_DONE, cp, 2);
    }
    if (0xE0..=0xEF).contains(&b0) {
        if bytes.len() < 2 {
            return (OP_STATUS_NEED_MORE_DATA, REPLACEMENT_CHAR, 1);
        }
        let b1 = bytes[1];
        let b1_ok = match b0 {
            0xE0 => (0xA0..=0xBF).contains(&b1),
            0xED => (0x80..=0x9F).contains(&b1),
            _ => (0x80..=0xBF).contains(&b1),
        };
        if !b1_ok {
            return (OP_STATUS_INVALID_DATA, REPLACEMENT_CHAR, 1);
        }
        if bytes.len() < 3 {
            return (OP_STATUS_NEED_MORE_DATA, REPLACEMENT_CHAR, 2);
        }
        let b2 = bytes[2];
        if (b2 & 0xC0) != 0x80 {
            return (OP_STATUS_INVALID_DATA, REPLACEMENT_CHAR, 2);
        }
        let cp = (u32::from(b0 & 0x0F) << 12) | (u32::from(b1 & 0x3F) << 6) | u32::from(b2 & 0x3F);
        return (OP_STATUS_DONE, cp, 3);
    }
    if (0xF0..=0xF4).contains(&b0) {
        if bytes.len() < 2 {
            return (OP_STATUS_NEED_MORE_DATA, REPLACEMENT_CHAR, 1);
        }
        let b1 = bytes[1];
        let b1_ok = match b0 {
            0xF0 => (0x90..=0xBF).contains(&b1),
            0xF4 => (0x80..=0x8F).contains(&b1),
            _ => (0x80..=0xBF).contains(&b1),
        };
        if !b1_ok {
            return (OP_STATUS_INVALID_DATA, REPLACEMENT_CHAR, 1);
        }
        if bytes.len() < 3 {
            return (OP_STATUS_NEED_MORE_DATA, REPLACEMENT_CHAR, 2);
        }
        let b2 = bytes[2];
        if (b2 & 0xC0) != 0x80 {
            return (OP_STATUS_INVALID_DATA, REPLACEMENT_CHAR, 2);
        }
        if bytes.len() < 4 {
            return (OP_STATUS_NEED_MORE_DATA, REPLACEMENT_CHAR, 3);
        }
        let b3 = bytes[3];
        if (b3 & 0xC0) != 0x80 {
            return (OP_STATUS_INVALID_DATA, REPLACEMENT_CHAR, 3);
        }
        let cp = (u32::from(b0 & 0x07) << 18)
            | (u32::from(b1 & 0x3F) << 12)
            | (u32::from(b2 & 0x3F) << 6)
            | u32::from(b3 & 0x3F);
        return (OP_STATUS_DONE, cp, 4);
    }
    (OP_STATUS_INVALID_DATA, REPLACEMENT_CHAR, 1)
}

fn read_rune_value(ctx: &CoreLibContext<'_>, val: CoreValue) -> Result<u32> {
    let raw = match val {
        CoreValue::ByRef(target) => ctx.load_byref(target)?,
        other => other,
    };
    match raw {
        CoreValue::Null => Ok(0),
        CoreValue::ObjectRef(r) => ctx.heap.get_rune(r),
        other => Err(ForgeError::runtime(
            509,
            format!("expected System.Text.Rune value, found {other}"),
        )),
    }
}

fn construct_rune_scalar(
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<core::result::Result<u32, CoreLibOutcome>> {
    match sig.params.as_slice() {
        [ElementType::Char] => {
            let raw = require_arg(args, 0)?.expect_i32("Rune..ctor(char)")?;
            let unit = u32::from(u16::try_from(raw & 0xFFFF).unwrap_or(0));
            if is_valid_unicode_scalar(unit) {
                Ok(Ok(unit))
            } else {
                Ok(Err(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                )))
            }
        }
        [ElementType::Char, ElementType::Char] => {
            let hi = u32::from(
                u16::try_from(require_arg(args, 0)?.expect_i32("Rune..ctor(char, char)")? & 0xFFFF)
                    .unwrap_or(0),
            );
            let lo = u32::from(
                u16::try_from(require_arg(args, 1)?.expect_i32("Rune..ctor(char, char)")? & 0xFFFF)
                    .unwrap_or(0),
            );
            if !(0xD800..=0xDBFF).contains(&hi) || !(0xDC00..=0xDFFF).contains(&lo) {
                return Ok(Err(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                )));
            }
            let cp = 0x1_0000 + ((hi - 0xD800) << 10) + (lo - 0xDC00);
            Ok(Ok(cp))
        }
        [ElementType::I4 | ElementType::U4] => {
            let raw = require_arg(args, 0)?.expect_i32("Rune..ctor(int/uint)")?;
            let cp = raw.cast_unsigned();
            if is_valid_unicode_scalar(cp) {
                Ok(Ok(cp))
            } else {
                Ok(Err(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                )))
            }
        }
        _ => Ok(Err(CoreLibOutcome::NotHandled)),
    }
}

fn write_bytes_to_span(
    ctx: &mut CoreLibContext<'_>,
    dest_val: CoreValue,
    bytes: &[u8],
) -> Result<bool> {
    let resolved = match dest_val {
        CoreValue::ByRef(target) => ctx.load_byref(target)?,
        other => other,
    };
    let CoreValue::ObjectRef(span_ref) = resolved else {
        return Ok(bytes.is_empty());
    };
    let (_, is_ro, _, backing, offset, length) = ctx.heap.span_info(span_ref)?;
    if is_ro {
        return Err(ForgeError::runtime(
            509,
            "Rune.EncodeToUtf8 requires writable Span<byte>",
        ));
    }
    if length < bytes.len() {
        return Ok(false);
    }
    if bytes.is_empty() {
        return Ok(true);
    }
    match backing {
        SpanBacking::Array(arr_ref) => {
            for (i, &b) in bytes.iter().enumerate() {
                ctx.heap
                    .set_array_element(arr_ref, offset + i, ManagedValue::I32(i32::from(b)))?;
            }
            Ok(true)
        }
        _ => Ok(false),
    }
}

fn write_chars_to_span(
    ctx: &mut CoreLibContext<'_>,
    dest_val: CoreValue,
    units: &[u16],
) -> Result<bool> {
    let resolved = match dest_val {
        CoreValue::ByRef(target) => ctx.load_byref(target)?,
        other => other,
    };
    let CoreValue::ObjectRef(span_ref) = resolved else {
        return Ok(units.is_empty());
    };
    let (_, is_ro, _, backing, offset, length) = ctx.heap.span_info(span_ref)?;
    if is_ro {
        return Err(ForgeError::runtime(
            509,
            "Rune.EncodeToUtf16 requires writable Span<char>",
        ));
    }
    if length < units.len() {
        return Ok(false);
    }
    if units.is_empty() {
        return Ok(true);
    }
    match backing {
        SpanBacking::Array(arr_ref) => {
            for (i, &u) in units.iter().enumerate() {
                ctx.heap
                    .set_array_element(arr_ref, offset + i, ManagedValue::I32(i32::from(u)))?;
            }
            Ok(true)
        }
        _ => Ok(false),
    }
}

pub(crate) fn dispatch_rune_ctor(
    ctx: &mut CoreLibContext<'_>,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    match construct_rune_scalar(sig, args)? {
        Ok(value) => {
            let roots = collect_roots(None, args);
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_rune(value)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        Err(outcome) => Ok(outcome),
    }
}

#[allow(clippy::too_many_lines)]
pub(crate) fn dispatch_rune_instance(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    receiver: CoreValue,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(Some(receiver), args);
    if method_name == ".ctor" {
        return match construct_rune_scalar(sig, args)? {
            Ok(value) => {
                ctx.maybe_gc(&roots)?;
                let r = ctx.heap.alloc_rune(value)?;
                match receiver {
                    CoreValue::ByRef(target) => {
                        ctx.store_byref(target, CoreValue::ObjectRef(r))?;
                        Ok(CoreLibOutcome::Returned(None))
                    }
                    CoreValue::ObjectRef(obj) => {
                        if let HeapObject::Rune { value: slot } = ctx.heap.get_mut(obj)? {
                            *slot = value;
                        }
                        Ok(CoreLibOutcome::Returned(None))
                    }
                    other => Err(ForgeError::runtime(
                        509,
                        format!("Rune..ctor requires byref/object receiver, found {other}"),
                    )),
                }
            }
            Err(outcome) => Ok(outcome),
        };
    }

    let cp = read_rune_value(ctx, receiver)?;
    match (method_name, sig.params.as_slice()) {
        ("get_Value" | "GetHashCode", []) => Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(
            cp.cast_signed(),
        )))),
        ("get_IsAscii", []) => Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
            cp <= 0x7F,
        ))))),
        ("get_IsBmp", []) => Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
            cp <= 0xFFFF,
        ))))),
        ("get_Plane", []) => Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(
            (cp >> 16).cast_signed(),
        )))),
        ("get_Utf8SequenceLength", []) => {
            let len = if cp <= 0x7F {
                1
            } else if cp <= 0x7FF {
                2
            } else if cp <= 0xFFFF {
                3
            } else {
                4
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(len))))
        }
        ("get_Utf16SequenceLength", []) => {
            let len = if cp <= 0xFFFF { 1 } else { 2 };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(len))))
        }
        ("ToString", []) => {
            let text = format_rune(cp);
            ctx.maybe_gc(&roots)?;
            let s = ctx.heap.alloc_string(text)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(s))))
        }
        ("Equals", [ElementType::ValueType(_)]) => {
            let rhs = read_rune_value(ctx, require_arg(args, 0)?)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                cp == rhs,
            )))))
        }
        ("Equals", [ElementType::Object]) => {
            let eq = match require_arg(args, 0)? {
                CoreValue::ObjectRef(r) => ctx.heap.get_rune(r).is_ok_and(|rhs| rhs == cp),
                _ => false,
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                eq,
            )))))
        }
        ("CompareTo", [ElementType::ValueType(_)]) => {
            let rhs = read_rune_value(ctx, require_arg(args, 0)?)?;
            let diff = cp.cast_signed() - rhs.cast_signed();
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(diff))))
        }
        ("CompareTo", [ElementType::Object]) => match require_arg(args, 0)? {
            CoreValue::Null => Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(1)))),
            CoreValue::ObjectRef(r) => match ctx.heap.get_rune(r) {
                Ok(rhs) => {
                    let diff = cp.cast_signed() - rhs.cast_signed();
                    Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(diff))))
                }
                Err(_) => Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentException,
                )),
            },
            _ => Ok(CoreLibOutcome::throw(
                BuiltInExceptionKind::ArgumentException,
            )),
        },
        ("EncodeToUtf8", [_]) => {
            let ch = char::from_u32(cp).unwrap_or(char::REPLACEMENT_CHARACTER);
            let mut buf = [0u8; 4];
            let encoded = ch.encode_utf8(&mut buf).as_bytes();
            if write_bytes_to_span(ctx, require_arg(args, 0)?, encoded)? {
                let len = i32::try_from(encoded.len()).unwrap_or(0);
                Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(len))))
            } else {
                Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentException,
                ))
            }
        }
        ("TryEncodeToUtf8", [_, ElementType::ByRef(_)]) => {
            let out_target = require_arg(args, 1)?.expect_byref("Rune.TryEncodeToUtf8 out")?;
            let ch = char::from_u32(cp).unwrap_or(char::REPLACEMENT_CHARACTER);
            let mut buf = [0u8; 4];
            let encoded = ch.encode_utf8(&mut buf).as_bytes();
            if write_bytes_to_span(ctx, require_arg(args, 0)?, encoded)? {
                let len = i32::try_from(encoded.len()).unwrap_or(0);
                ctx.store_byref(out_target, CoreValue::I32(len))?;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(1))))
            } else {
                ctx.store_byref(out_target, CoreValue::I32(0))?;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(0))))
            }
        }
        ("EncodeToUtf16", [_]) => {
            let ch = char::from_u32(cp).unwrap_or(char::REPLACEMENT_CHARACTER);
            let mut buf = [0u16; 2];
            let encoded = ch.encode_utf16(&mut buf);
            if write_chars_to_span(ctx, require_arg(args, 0)?, encoded)? {
                let len = i32::try_from(encoded.len()).unwrap_or(0);
                Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(len))))
            } else {
                Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentException,
                ))
            }
        }
        ("TryEncodeToUtf16", [_, ElementType::ByRef(_)]) => {
            let out_target = require_arg(args, 1)?.expect_byref("Rune.TryEncodeToUtf16 out")?;
            let ch = char::from_u32(cp).unwrap_or(char::REPLACEMENT_CHARACTER);
            let mut buf = [0u16; 2];
            let encoded = ch.encode_utf16(&mut buf);
            if write_chars_to_span(ctx, require_arg(args, 0)?, encoded)? {
                let len = i32::try_from(encoded.len()).unwrap_or(0);
                ctx.store_byref(out_target, CoreValue::I32(len))?;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(1))))
            } else {
                ctx.store_byref(out_target, CoreValue::I32(0))?;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(0))))
            }
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

#[allow(clippy::too_many_lines)]
pub(crate) fn dispatch_rune_static(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(None, args);
    match (method_name, sig.params.as_slice()) {
        ("get_ReplacementChar", []) => {
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_rune(REPLACEMENT_CHAR)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("IsValid", [ElementType::I4 | ElementType::U4]) => {
            let raw = require_arg(args, 0)?.expect_i32("Rune.IsValid")?;
            let valid = is_valid_unicode_scalar(raw.cast_unsigned());
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                valid,
            )))))
        }
        ("TryCreate", [ElementType::Char, ElementType::ByRef(_)]) => {
            let raw = require_arg(args, 0)?.expect_i32("Rune.TryCreate(char)")?;
            let out_target = require_arg(args, 1)?.expect_byref("Rune.TryCreate out")?;
            let unit = u32::from(u16::try_from(raw & 0xFFFF).unwrap_or(0));
            let ok = is_valid_unicode_scalar(unit);
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_rune(if ok { unit } else { 0 })?;
            ctx.store_byref(out_target, CoreValue::ObjectRef(r))?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                ok,
            )))))
        }
        ("TryCreate", [ElementType::Char, ElementType::Char, ElementType::ByRef(_)]) => {
            let hi = u32::from(
                u16::try_from(require_arg(args, 0)?.expect_i32("Rune.TryCreate(hi, lo)")? & 0xFFFF)
                    .unwrap_or(0),
            );
            let lo = u32::from(
                u16::try_from(require_arg(args, 1)?.expect_i32("Rune.TryCreate(hi, lo)")? & 0xFFFF)
                    .unwrap_or(0),
            );
            let out_target = require_arg(args, 2)?.expect_byref("Rune.TryCreate out")?;
            let ok = (0xD800..=0xDBFF).contains(&hi) && (0xDC00..=0xDFFF).contains(&lo);
            let cp = if ok {
                0x1_0000 + ((hi - 0xD800) << 10) + (lo - 0xDC00)
            } else {
                0
            };
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_rune(cp)?;
            ctx.store_byref(out_target, CoreValue::ObjectRef(r))?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                ok,
            )))))
        }
        ("TryCreate", [ElementType::I4 | ElementType::U4, ElementType::ByRef(_)]) => {
            let cp = require_arg(args, 0)?
                .expect_i32("Rune.TryCreate(int/uint)")?
                .cast_unsigned();
            let out_target = require_arg(args, 1)?.expect_byref("Rune.TryCreate out")?;
            let ok = is_valid_unicode_scalar(cp);
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_rune(if ok { cp } else { 0 })?;
            ctx.store_byref(out_target, CoreValue::ObjectRef(r))?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                ok,
            )))))
        }
        ("IsLetter", [ElementType::ValueType(_)]) => {
            let cp = read_rune_value(ctx, require_arg(args, 0)?)?;
            let is_letter = char::from_u32(cp).is_some_and(char::is_alphabetic);
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                is_letter,
            )))))
        }
        ("IsDigit", [ElementType::ValueType(_)]) => {
            let cp = read_rune_value(ctx, require_arg(args, 0)?)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                is_unicode_decimal_digit(cp),
            )))))
        }
        ("IsWhiteSpace", [ElementType::ValueType(_)]) => {
            let cp = read_rune_value(ctx, require_arg(args, 0)?)?;
            let is_ws = char::from_u32(cp).is_some_and(char::is_whitespace);
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                is_ws,
            )))))
        }
        ("ToUpperInvariant", [ElementType::ValueType(_)]) => {
            let cp = read_rune_value(ctx, require_arg(args, 0)?)?;
            let mapped = rune_to_upper_invariant(cp);
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_rune(mapped)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("ToLowerInvariant", [ElementType::ValueType(_)]) => {
            let cp = read_rune_value(ctx, require_arg(args, 0)?)?;
            let mapped = rune_to_lower_invariant(cp);
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_rune(mapped)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("DecodeFromUtf8", [_, ElementType::ByRef(_), ElementType::ByRef(_)]) => {
            let bytes = extract_byte_input(ctx, require_arg(args, 0)?, "Rune.DecodeFromUtf8")?
                .unwrap_or_default();
            let rune_out = require_arg(args, 1)?.expect_byref("Rune.DecodeFromUtf8 out result")?;
            let consumed_out =
                require_arg(args, 2)?.expect_byref("Rune.DecodeFromUtf8 out bytesConsumed")?;
            let (status, cp, consumed) = decode_rune_from_utf8(&bytes);
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_rune(cp)?;
            ctx.store_byref(rune_out, CoreValue::ObjectRef(r))?;
            ctx.store_byref(consumed_out, CoreValue::I32(consumed))?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(status))))
        }
        ("GetRuneAt", [ElementType::String, ElementType::I4]) => {
            let CoreValue::ObjectRef(s_ref) = require_arg(args, 0)? else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            };
            let idx = require_arg(args, 1)?.expect_i32("Rune.GetRuneAt")?;
            let units: Vec<u16> = ctx.heap.get_string(s_ref)?.encode_utf16().collect();
            let Ok(i) = usize::try_from(idx) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            if i >= units.len() {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            }
            let first = u32::from(units[i]);
            let cp = if (0xD800..=0xDBFF).contains(&first) {
                if let Some(&next) = units.get(i + 1)
                    && (0xDC00..=0xDFFF).contains(&next)
                {
                    0x1_0000 + ((first - 0xD800) << 10) + (u32::from(next) - 0xDC00)
                } else {
                    return Ok(CoreLibOutcome::throw(
                        BuiltInExceptionKind::ArgumentException,
                    ));
                }
            } else if (0xDC00..=0xDFFF).contains(&first) {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentException,
                ));
            } else {
                first
            };
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_rune(cp)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("op_Explicit", [ElementType::Char | ElementType::I4 | ElementType::U4]) => {
            match construct_rune_scalar(sig, args)? {
                Ok(cp) => {
                    ctx.maybe_gc(&roots)?;
                    let r = ctx.heap.alloc_rune(cp)?;
                    Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
                }
                Err(outcome) => Ok(outcome),
            }
        }
        (
            "op_Equality"
            | "op_Inequality"
            | "op_LessThan"
            | "op_LessThanOrEqual"
            | "op_GreaterThan"
            | "op_GreaterThanOrEqual",
            [_, _],
        ) => {
            let a = read_rune_value(ctx, require_arg(args, 0)?)?;
            let b = read_rune_value(ctx, require_arg(args, 1)?)?;
            let res = match method_name {
                "op_Equality" => a == b,
                "op_Inequality" => a != b,
                "op_LessThan" => a < b,
                "op_LessThanOrEqual" => a <= b,
                "op_GreaterThan" => a > b,
                "op_GreaterThanOrEqual" => a >= b,
                _ => unreachable!(),
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                res,
            )))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

/// Dispatches instance methods on `System.Text.StringRuneEnumerator` (`GetEnumerator`,
/// `MoveNext`, `get_Current`, `Reset`, `Dispose`).
#[allow(clippy::too_many_lines)]
pub(crate) fn dispatch_string_rune_enumerator_instance(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    receiver: CoreValue,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(Some(receiver), args);
    let resolved = match receiver {
        CoreValue::ByRef(target) => ctx.load_byref(target)?,
        other => other,
    };
    let CoreValue::ObjectRef(enum_ref) = resolved else {
        return match (method_name, sig.params.as_slice()) {
            ("MoveNext", []) => Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(0)))),
            ("get_Current", []) => {
                ctx.maybe_gc(&roots)?;
                let r = ctx.heap.alloc_rune(0)?;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
            }
            ("GetEnumerator", []) => {
                ctx.maybe_gc(&roots)?;
                let e = ctx.heap.alloc_string_rune_enumerator(None)?;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(e))))
            }
            ("Dispose" | "Reset", []) => Ok(CoreLibOutcome::Returned(None)),
            _ => Ok(CoreLibOutcome::NotHandled),
        };
    };

    match (method_name, sig.params.as_slice()) {
        ("GetEnumerator", []) => {
            let (text, utf16_offset, current) = match ctx.heap.get(enum_ref)? {
                HeapObject::StringRuneEnumerator {
                    text,
                    utf16_offset,
                    current,
                } => (*text, *utf16_offset, *current),
                other => {
                    return Err(ForgeError::runtime(
                        506,
                        format!(
                            "expected StringRuneEnumerator, found type {}",
                            other.runtime_type_id()
                        ),
                    ));
                }
            };
            ctx.maybe_gc(&roots)?;
            let copy_ref = ctx.heap.alloc_string_rune_enumerator(text)?;
            if let HeapObject::StringRuneEnumerator {
                utf16_offset: off_slot,
                current: cur_slot,
                ..
            } = ctx.heap.get_mut(copy_ref)?
            {
                *off_slot = utf16_offset;
                *cur_slot = current;
            }
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                copy_ref,
            ))))
        }
        ("MoveNext", []) => {
            let (text_opt, offset) = match ctx.heap.get(enum_ref)? {
                HeapObject::StringRuneEnumerator {
                    text, utf16_offset, ..
                } => (*text, *utf16_offset),
                other => {
                    return Err(ForgeError::runtime(
                        506,
                        format!(
                            "expected StringRuneEnumerator, found type {}",
                            other.runtime_type_id()
                        ),
                    ));
                }
            };
            let Some(text_ref) = text_opt else {
                return Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(0))));
            };
            let units: Vec<u16> = ctx.heap.get_string(text_ref)?.encode_utf16().collect();
            if offset >= units.len() {
                if let HeapObject::StringRuneEnumerator { current, .. } =
                    ctx.heap.get_mut(enum_ref)?
                {
                    *current = 0;
                }
                return Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(0))));
            }
            let first = u32::from(units[offset]);
            let (cp, step) = if (0xD800..=0xDBFF).contains(&first) {
                if let Some(&second) = units.get(offset + 1)
                    && (0xDC00..=0xDFFF).contains(&second)
                {
                    (
                        0x1_0000 + ((first - 0xD800) << 10) + (u32::from(second) - 0xDC00),
                        2usize,
                    )
                } else {
                    (REPLACEMENT_CHAR, 1usize)
                }
            } else if (0xDC00..=0xDFFF).contains(&first) {
                (REPLACEMENT_CHAR, 1usize)
            } else {
                (first, 1usize)
            };
            if let HeapObject::StringRuneEnumerator {
                utf16_offset,
                current,
                ..
            } = ctx.heap.get_mut(enum_ref)?
            {
                *utf16_offset = offset + step;
                *current = cp;
            }
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(1))))
        }
        ("get_Current", []) => {
            let cur = match ctx.heap.get(enum_ref)? {
                HeapObject::StringRuneEnumerator { current, .. } => *current,
                other => {
                    return Err(ForgeError::runtime(
                        506,
                        format!(
                            "expected StringRuneEnumerator, found type {}",
                            other.runtime_type_id()
                        ),
                    ));
                }
            };
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_rune(cur)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("Reset", []) => {
            if let HeapObject::StringRuneEnumerator {
                utf16_offset,
                current,
                ..
            } = ctx.heap.get_mut(enum_ref)?
            {
                *utf16_offset = 0;
                *current = 0;
            }
            Ok(CoreLibOutcome::Returned(None))
        }
        ("Dispose", []) => Ok(CoreLibOutcome::Returned(None)),
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

/// Helper to construct a `StringRuneEnumerator` for `string.EnumerateRunes()`.
pub(crate) fn alloc_string_rune_enumerator_for_string(
    ctx: &mut CoreLibContext<'_>,
    str_ref: GcRef,
    roots: &[GcRef],
) -> Result<GcRef> {
    ctx.maybe_gc(roots)?;
    ctx.heap.alloc_string_rune_enumerator(Some(str_ref))
}
