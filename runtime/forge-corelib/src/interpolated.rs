//! `System.Runtime.CompilerServices.DefaultInterpolatedStringHandler` and composite
//! `string.Format` engine with alignment and format specifiers matching `.NET 10`.

use forge_cts::{ObjectIntrinsic, VTableTarget};
use forge_eh::BuiltInExceptionKind;
use forge_foundation::{ForgeError, Result};
use forge_gc::{HeapObject, ManagedValue, TypeId};
use forge_metadata::{ElementType, MethodSig};

use crate::datetime::{format_datetime, format_timespan};
use crate::decimal::ForgeDecimal;
use crate::float::{format_f32_invariant, format_f64_invariant};
use crate::guid::format_guid;
use crate::object::{default_object_to_string, format_boxed_value};
use crate::span::format_span_to_string;
use crate::{CoreLibContext, CoreLibOutcome, CoreValue, collect_roots, require_arg};

/// Applies `.NET` composite format alignment (`> 0` right-aligned, `< 0` left-aligned).
pub fn apply_alignment(text: &str, alignment: i32) -> String {
    if alignment == 0 {
        return text.to_owned();
    }
    let target = usize::try_from(alignment.unsigned_abs()).unwrap_or(0);
    let len = text.encode_utf16().count();
    if len >= target {
        return text.to_owned();
    }
    let pad = target - len;
    let mut out = String::with_capacity(text.len() + pad);
    if alignment > 0 {
        for _ in 0..pad {
            out.push(' ');
        }
        out.push_str(text);
    } else {
        out.push_str(text);
        for _ in 0..pad {
            out.push(' ');
        }
    }
    out
}

fn format_i64_with_spec(val: i64, unsigned: bool, format: Option<&str>) -> String {
    let Some(spec_raw) = format else {
        return if unsigned {
            val.cast_unsigned().to_string()
        } else {
            val.to_string()
        };
    };
    let spec = spec_raw.trim();
    if spec.is_empty() || spec.eq_ignore_ascii_case("G") {
        return if unsigned {
            val.cast_unsigned().to_string()
        } else {
            val.to_string()
        };
    }
    let mut chars = spec.chars();
    let Some(code) = chars.next() else {
        return val.to_string();
    };
    let rest = chars.as_str();
    match code {
        'D' | 'd' => {
            let width = rest.parse::<usize>().unwrap_or(0);
            if unsigned {
                format!("{:0width$}", val.cast_unsigned())
            } else if val < 0 {
                let mag = val.unsigned_abs();
                format!("-{mag:0width$}")
            } else {
                format!("{val:0width$}")
            }
        }
        'X' => {
            let width = rest.parse::<usize>().unwrap_or(0);
            format!("{:0width$X}", val.cast_unsigned())
        }
        'x' => {
            let width = rest.parse::<usize>().unwrap_or(0);
            format!("{:0width$x}", val.cast_unsigned())
        }
        'F' | 'f' | 'N' | 'n' => {
            let d = if unsigned {
                ForgeDecimal::from_u64(val.cast_unsigned())
            } else {
                ForgeDecimal::from_i64(val)
            };
            d.format_with_spec(spec)
        }
        _ => {
            if unsigned {
                val.cast_unsigned().to_string()
            } else {
                val.to_string()
            }
        }
    }
}

fn format_f64_with_spec(val: f64, is_f32: bool, format: Option<&str>) -> String {
    let Some(spec_raw) = format else {
        return if is_f32 {
            #[allow(clippy::cast_possible_truncation)]
            format_f32_invariant(val as f32)
        } else {
            format_f64_invariant(val)
        };
    };
    let spec = spec_raw.trim();
    if spec.is_empty() || spec.eq_ignore_ascii_case("G") {
        return if is_f32 {
            #[allow(clippy::cast_possible_truncation)]
            format_f32_invariant(val as f32)
        } else {
            format_f64_invariant(val)
        };
    }
    if val.is_nan() {
        return String::from("NaN");
    }
    if val.is_infinite() {
        return String::from(if val.is_sign_negative() {
            "-Infinity"
        } else {
            "Infinity"
        });
    }
    let mut chars = spec.chars();
    let Some(code) = chars.next() else {
        return format_f64_invariant(val);
    };
    let rest = chars.as_str();
    match code.to_ascii_uppercase() {
        'F' => {
            let prec = if rest.is_empty() {
                2usize
            } else {
                rest.parse::<usize>().unwrap_or(2).min(99)
            };
            let formatted = format!("{val:.prec$}");
            if formatted == "-0"
                || formatted.starts_with("-0.") && formatted[3..].chars().all(|c| c == '0')
            {
                formatted[1..].to_owned()
            } else {
                formatted
            }
        }
        'N' => {
            let prec = if rest.is_empty() {
                2usize
            } else {
                rest.parse::<usize>().unwrap_or(2).min(99)
            };
            let raw = format!("{val:.prec$}");
            let (neg, body) = match raw.strip_prefix('-') {
                Some(b) => (true, b),
                None => (false, raw.as_str()),
            };
            let (int_p, frac_p) = match body.split_once('.') {
                Some((i, f)) => (i, Some(f)),
                None => (body, None),
            };
            let mut grouped = String::with_capacity(int_p.len() + int_p.len() / 3);
            for (idx, ch) in int_p.chars().enumerate() {
                let rem = int_p.len() - idx;
                if idx > 0 && rem % 3 == 0 {
                    grouped.push(',');
                }
                grouped.push(ch);
            }
            let combined = match frac_p {
                Some(f) => format!("{grouped}.{f}"),
                None => grouped,
            };
            if neg {
                format!("-{combined}")
            } else {
                combined
            }
        }
        _ => format_f64_invariant(val),
    }
}

/// Formats a [`CoreValue`] with an optional static [`ElementType`] hint and optional `.NET`
/// format specifier (e.g. `"F2"`, `"D4"`, `"X"`, `"O"`, `"yyyy-MM-dd"`, `"N"`).
///
/// # Errors
///
/// Returns a [`ForgeError`] if heap inspection fails.
#[allow(clippy::too_many_lines)]
pub fn format_value_with_spec(
    ctx: &mut CoreLibContext<'_>,
    value: CoreValue,
    elem_hint: Option<&ElementType>,
    format: Option<&str>,
) -> Result<String> {
    match value {
        CoreValue::Null => Ok(String::new()),
        CoreValue::I32(v) => match elem_hint {
            Some(ElementType::Boolean) => Ok(String::from(if v != 0 { "True" } else { "False" })),
            Some(ElementType::Char) => {
                let ch = char::from_u32(u32::from(u16::try_from(v & 0xFFFF).unwrap_or(0)))
                    .unwrap_or(char::REPLACEMENT_CHARACTER);
                Ok(ch.to_string())
            }
            Some(ElementType::U1 | ElementType::U2 | ElementType::U4) => Ok(format_i64_with_spec(
                i64::from(v.cast_unsigned()),
                true,
                format,
            )),
            Some(ElementType::ValueType(tok)) => {
                if let Ok(desc) = ctx.types.resolve_type_def(*tok)
                    && desc.is_enum()
                {
                    return Ok(ctx.types.format_enum_value_with_spec(
                        desc.id,
                        i64::from(v),
                        format,
                    ));
                }
                Ok(format_i64_with_spec(i64::from(v), false, format))
            }
            _ => Ok(format_i64_with_spec(i64::from(v), false, format)),
        },
        CoreValue::I64(v) => {
            if let Some(ElementType::ValueType(tok)) = elem_hint
                && let Ok(desc) = ctx.types.resolve_type_def(*tok)
                && desc.is_enum()
            {
                return Ok(ctx.types.format_enum_value_with_spec(desc.id, v, format));
            }
            let unsigned = matches!(elem_hint, Some(ElementType::U8 | ElementType::UIntPtr));
            Ok(format_i64_with_spec(v, unsigned, format))
        }
        CoreValue::F32(bits) => Ok(format_f64_with_spec(
            f64::from(f32::from_bits(bits)),
            true,
            format,
        )),
        CoreValue::F64(bits) => Ok(format_f64_with_spec(f64::from_bits(bits), false, format)),
        CoreValue::ObjectRef(r) => match ctx.heap.get(r)?.clone() {
            HeapObject::String(s) => Ok(s),
            HeapObject::Decimal { lo, mid, hi, flags } => {
                let d = ForgeDecimal::from_raw(lo, mid, hi, flags);
                Ok(match format {
                    Some(spec) => d.format_with_spec(spec),
                    None => d.format_invariant(),
                })
            }
            HeapObject::BigInteger { sign, limbs } => {
                let bi = crate::bigint::ForgeBigInt::from_parts(sign, limbs);
                Ok(match format {
                    Some(spec) => bi.format_with_spec(spec),
                    None => bi.to_decimal_string(),
                })
            }
            HeapObject::DateTime { ticks, kind } => Ok(format_datetime(ticks, kind, format)),
            HeapObject::TimeSpan { ticks } => Ok(format_timespan(ticks)),
            HeapObject::DateOnly { day_number } => Ok(crate::format_dateonly(day_number, format)),
            HeapObject::TimeOnly { ticks } => Ok(crate::format_timeonly(ticks, format)),
            HeapObject::DateTimeOffset {
                utc_ticks,
                offset_minutes,
            } => Ok(crate::format_datetime_offset(
                utc_ticks,
                offset_minutes,
                format,
            )),
            HeapObject::Guid { bytes } => Ok(format_guid(bytes, format).unwrap_or_default()),
            HeapObject::Rune { value } => Ok(crate::format_rune(value)),
            HeapObject::Nullable {
                type_id,
                has_value,
                value,
            } => {
                if !has_value {
                    return Ok(String::new());
                }
                let inner_ty = ctx
                    .types
                    .get(type_id)
                    .ok()
                    .and_then(|d| d.generic_type_args.first().cloned());
                format_value_with_spec(
                    ctx,
                    CoreValue::from_managed(value),
                    inner_ty.as_ref(),
                    format,
                )
            }
            HeapObject::Boxed { type_id, value } => {
                if ctx
                    .types
                    .get(type_id)
                    .is_ok_and(forge_cts::TypeDescriptor::is_enum)
                {
                    let raw = match value {
                        ManagedValue::I32(v) => i64::from(v),
                        ManagedValue::I64(v) => v,
                        _ => 0,
                    };
                    Ok(ctx.types.format_enum_value_with_spec(type_id, raw, format))
                } else {
                    Ok(format_boxed_with_spec(type_id, value, format))
                }
            }
            HeapObject::Span {
                type_id,
                is_readonly,
                backing,
                offset,
                length,
                ..
            } => {
                let elem_ty = ctx
                    .types
                    .get(type_id)?
                    .generic_type_args
                    .first()
                    .cloned()
                    .unwrap_or(ElementType::Object);
                format_span_to_string(ctx, is_readonly, &elem_ty, backing, offset, length)
            }
            _ => {
                let str_ref = default_object_to_string(ctx, r)?;
                Ok(ctx.heap.get_string(str_ref)?.to_owned())
            }
        },
        other @ CoreValue::ByRef(_) => Err(ForgeError::runtime(
            509,
            format!("cannot format byref value {other}"),
        )),
    }
}

pub(crate) fn format_enum_by_type_id(type_id: TypeId, raw: i32) -> String {
    match type_id {
        TypeId::DAY_OF_WEEK => match raw {
            0 => String::from("Sunday"),
            1 => String::from("Monday"),
            2 => String::from("Tuesday"),
            3 => String::from("Wednesday"),
            4 => String::from("Thursday"),
            5 => String::from("Friday"),
            6 => String::from("Saturday"),
            _ => raw.to_string(),
        },
        TypeId::DATE_TIME_KIND => match raw {
            0 => String::from("Unspecified"),
            1 => String::from("Utc"),
            2 => String::from("Local"),
            _ => raw.to_string(),
        },
        TypeId::JSON_VALUE_KIND => match raw {
            0 => String::from("Undefined"),
            1 => String::from("Object"),
            2 => String::from("Array"),
            3 => String::from("String"),
            4 => String::from("Number"),
            5 => String::from("True"),
            6 => String::from("False"),
            7 => String::from("Null"),
            _ => raw.to_string(),
        },
        TypeId::COMPRESSION_MODE => match raw {
            0 => String::from("Decompress"),
            1 => String::from("Compress"),
            _ => raw.to_string(),
        },
        TypeId::COMPRESSION_LEVEL => match raw {
            0 => String::from("Optimal"),
            1 => String::from("Fastest"),
            2 => String::from("NoCompression"),
            3 => String::from("SmallestSize"),
            _ => raw.to_string(),
        },
        TypeId::ACTIVITY_KIND => match raw {
            0 => String::from("Internal"),
            1 => String::from("Server"),
            2 => String::from("Client"),
            3 => String::from("Producer"),
            4 => String::from("Consumer"),
            _ => raw.to_string(),
        },
        TypeId::ACTIVITY_STATUS_CODE => match raw {
            0 => String::from("Unset"),
            1 => String::from("Ok"),
            2 => String::from("Error"),
            _ => raw.to_string(),
        },
        TypeId::ACTIVITY_SAMPLING_RESULT => match raw {
            0 => String::from("None"),
            1 => String::from("PropagationData"),
            2 => String::from("AllData"),
            3 => String::from("AllDataAndRecorded"),
            _ => raw.to_string(),
        },
        TypeId::ACTIVITY_TRACE_FLAGS => match raw {
            0 => String::from("None"),
            1 => String::from("Recorded"),
            _ => raw.to_string(),
        },
        TypeId::WEB_SOCKET_STATE => match raw {
            0 => String::from("None"),
            1 => String::from("Connecting"),
            2 => String::from("Open"),
            3 => String::from("CloseSent"),
            4 => String::from("CloseReceived"),
            5 => String::from("Closed"),
            6 => String::from("Aborted"),
            _ => raw.to_string(),
        },
        TypeId::WEB_SOCKET_MESSAGE_TYPE => match raw {
            0 => String::from("Text"),
            1 => String::from("Binary"),
            2 => String::from("Close"),
            _ => raw.to_string(),
        },
        TypeId::WEB_SOCKET_CLOSE_STATUS => match raw {
            1000 => String::from("NormalClosure"),
            1001 => String::from("EndpointUnavailable"),
            1002 => String::from("ProtocolError"),
            1003 => String::from("InvalidMessageType"),
            1005 => String::from("Empty"),
            1007 => String::from("InvalidPayloadData"),
            1008 => String::from("PolicyViolation"),
            1009 => String::from("MessageTooBig"),
            1010 => String::from("MandatoryExtension"),
            1011 => String::from("InternalServerError"),
            _ => raw.to_string(),
        },
        _ => raw.to_string(),
    }
}

fn format_boxed_with_spec(type_id: TypeId, value: ManagedValue, format: Option<&str>) -> String {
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
    if format.is_none() {
        return format_boxed_value(type_id, value);
    }
    match (type_id, value) {
        (TypeId::UINT32 | TypeId::BYTE | TypeId::UINT16, ManagedValue::I32(v)) => {
            format_i64_with_spec(i64::from(v.cast_unsigned()), true, format)
        }
        (TypeId::INT32 | TypeId::SBYTE | TypeId::INT16, ManagedValue::I32(v)) => {
            format_i64_with_spec(i64::from(v), false, format)
        }
        (TypeId::UINT64 | TypeId::UINT_PTR, ManagedValue::I64(v)) => {
            format_i64_with_spec(v, true, format)
        }
        (TypeId::INT64 | TypeId::INT_PTR, ManagedValue::I64(v)) => {
            format_i64_with_spec(v, false, format)
        }
        (_, ManagedValue::F32(bits)) => {
            format_f64_with_spec(f64::from(f32::from_bits(bits)), true, format)
        }
        (_, ManagedValue::F64(bits)) => format_f64_with_spec(f64::from_bits(bits), false, format),
        _ => format_boxed_value(type_id, value),
    }
}

/// Parses and validates a `.NET 8–10` composite format string (`CompositeFormat.Parse`),
/// returning the `MinimumArgumentCount` (one more than the highest placeholder index, or `0`
/// if no placeholders exist), or `FormatException` if braces/indices/alignments are invalid.
pub(crate) fn parse_composite_format(
    format_str: &str,
) -> core::result::Result<usize, BuiltInExceptionKind> {
    let chars: Vec<char> = format_str.chars().collect();
    let mut i = 0usize;
    let mut min_args = 0usize;

    while i < chars.len() {
        match chars[i] {
            '{' => {
                if i + 1 < chars.len() && chars[i + 1] == '{' {
                    i += 2;
                    continue;
                }
                i += 1;
                // Argument index MUST start immediately with an ASCII digit (no leading whitespace).
                let idx_start = i;
                while i < chars.len() && chars[i].is_ascii_digit() {
                    i += 1;
                }
                if i == idx_start || i >= chars.len() {
                    return Err(BuiltInExceptionKind::FormatException);
                }
                let idx_str: String = chars[idx_start..i].iter().collect();
                let Ok(arg_idx) = idx_str.parse::<usize>() else {
                    return Err(BuiltInExceptionKind::FormatException);
                };
                if arg_idx >= 1_000_000 {
                    return Err(BuiltInExceptionKind::FormatException);
                }
                min_args = min_args.max(arg_idx + 1);

                while i < chars.len() && chars[i] == ' ' {
                    i += 1;
                }
                if i < chars.len() && chars[i] == ',' {
                    i += 1;
                    while i < chars.len() && chars[i] == ' ' {
                        i += 1;
                    }
                    let align_start = i;
                    if i < chars.len() && chars[i] == '-' {
                        i += 1;
                    }
                    let digits_start = i;
                    while i < chars.len() && chars[i].is_ascii_digit() {
                        i += 1;
                    }
                    if i == digits_start {
                        return Err(BuiltInExceptionKind::FormatException);
                    }
                    let align_str: String = chars[align_start..i].iter().collect();
                    let Ok(align_val) = align_str.parse::<i32>() else {
                        return Err(BuiltInExceptionKind::FormatException);
                    };
                    if align_val.unsigned_abs() >= 1_000_000 {
                        return Err(BuiltInExceptionKind::FormatException);
                    }
                    while i < chars.len() && chars[i] == ' ' {
                        i += 1;
                    }
                }
                if i < chars.len() && chars[i] == ':' {
                    i += 1;
                    while i < chars.len() && chars[i] != '}' {
                        if chars[i] == '{' {
                            return Err(BuiltInExceptionKind::FormatException);
                        }
                        i += 1;
                    }
                }
                if i >= chars.len() || chars[i] != '}' {
                    return Err(BuiltInExceptionKind::FormatException);
                }
                i += 1;
            }
            '}' => {
                if i + 1 < chars.len() && chars[i + 1] == '}' {
                    i += 2;
                } else {
                    return Err(BuiltInExceptionKind::FormatException);
                }
            }
            _ => {
                i += 1;
            }
        }
    }
    Ok(min_args)
}

/// Dispatches static methods on `System.Text.CompositeFormat` (`Parse(string)`).
pub(crate) fn dispatch_composite_format_static(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(None, args);
    match (method_name, sig.params.as_slice()) {
        ("Parse", [ElementType::String]) => {
            let CoreValue::ObjectRef(str_ref) = require_arg(args, 0)? else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentNullException,
                    "Value cannot be null. (Parameter 'format')",
                ));
            };
            let fmt = ctx.heap.get_string(str_ref)?.to_owned();
            let min_args = match parse_composite_format(&fmt) {
                Ok(n) => n,
                Err(kind) => return Ok(CoreLibOutcome::throw(kind)),
            };
            ctx.maybe_gc(&roots)?;
            let cf_ref = ctx.heap.alloc_composite_format(fmt, min_args)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(cf_ref))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

/// Dispatches instance properties on `System.Text.CompositeFormat` (`Format`,
/// `MinimumArgumentCount`).
pub(crate) fn dispatch_composite_format_instance(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    receiver: CoreValue,
    _args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let CoreValue::ObjectRef(cf_ref) = receiver else {
        if receiver == CoreValue::Null {
            return Ok(CoreLibOutcome::throw(
                BuiltInExceptionKind::NullReferenceException,
            ));
        }
        return Err(ForgeError::runtime(
            509,
            format!("CompositeFormat::{method_name} expected object receiver, found {receiver}"),
        ));
    };
    match (method_name, sig.params.as_slice()) {
        ("get_Format", []) => {
            let (fmt, _) = ctx.heap.get_composite_format(cf_ref)?;
            let owned = fmt.to_owned();
            ctx.maybe_gc(&[cf_ref])?;
            let sr = ctx.heap.alloc_string(owned)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(sr))))
        }
        ("get_MinimumArgumentCount", []) => {
            let (_, min_args) = ctx.heap.get_composite_format(cf_ref)?;
            let count = i32::try_from(min_args).unwrap_or(i32::MAX);
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(count))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

/// Evaluates `.NET` composite formatting (`string.Format(format, args)`).
///
/// # Errors
///
/// Returns a [`ForgeError`] if heap inspection fails.
pub(crate) fn format_composite_string(
    ctx: &mut CoreLibContext<'_>,
    format_str: &str,
    args: &[CoreValue],
) -> Result<core::result::Result<String, BuiltInExceptionKind>> {
    format_composite_string_with_hints(ctx, format_str, args, None)
}

/// Evaluates `.NET` composite formatting with optional per-argument [`ElementType`] hints
/// (used by generic `string.Format<TArg0, ...>(IFormatProvider?, CompositeFormat, ...)` so
/// unboxed primitives like `bool`, `char`, `byte`, `uint` format with exact `.NET` types).
pub(crate) fn format_composite_string_with_hints(
    ctx: &mut CoreLibContext<'_>,
    format_str: &str,
    args: &[CoreValue],
    arg_hints: Option<&[ElementType]>,
) -> Result<core::result::Result<String, BuiltInExceptionKind>> {
    let chars: Vec<char> = format_str.chars().collect();
    let mut out = String::with_capacity(format_str.len() + 16);
    let mut i = 0usize;

    while i < chars.len() {
        match chars[i] {
            '{' => {
                if i + 1 < chars.len() && chars[i + 1] == '{' {
                    out.push('{');
                    i += 2;
                    continue;
                }
                i += 1;
                let start = i;
                while i < chars.len() && chars[i] != '}' {
                    if chars[i] == '{' {
                        return Ok(Err(BuiltInExceptionKind::FormatException));
                    }
                    i += 1;
                }
                if i >= chars.len() {
                    return Ok(Err(BuiltInExceptionKind::FormatException));
                }
                let item: String = chars[start..i].iter().collect();
                i += 1; // skip '}'

                // Parse `index[,alignment][:format]`.
                let (head, fmt_spec) = match item.split_once(':') {
                    Some((h, f)) => (h, Some(f)),
                    None => (item.as_str(), None),
                };
                let (idx_str, align) = match head.split_once(',') {
                    Some((idx_s, align_s)) => {
                        let Ok(a) = align_s.trim().parse::<i32>() else {
                            return Ok(Err(BuiltInExceptionKind::FormatException));
                        };
                        (idx_s.trim(), a)
                    }
                    None => (head.trim(), 0),
                };
                let Ok(arg_idx) = idx_str.parse::<usize>() else {
                    return Ok(Err(BuiltInExceptionKind::FormatException));
                };
                let Some(&arg_val) = args.get(arg_idx) else {
                    return Ok(Err(BuiltInExceptionKind::FormatException));
                };
                let hint = arg_hints.and_then(|h| h.get(arg_idx));
                let formatted = format_value_with_spec(ctx, arg_val, hint, fmt_spec)?;
                out.push_str(&apply_alignment(&formatted, align));
            }
            '}' => {
                if i + 1 < chars.len() && chars[i + 1] == '}' {
                    out.push('}');
                    i += 2;
                } else {
                    return Ok(Err(BuiltInExceptionKind::FormatException));
                }
            }
            ch => {
                out.push(ch);
                i += 1;
            }
        }
    }
    Ok(Ok(out))
}

// --- DefaultInterpolatedStringHandler dispatch ---

fn ensure_handler_ref(
    ctx: &mut CoreLibContext<'_>,
    receiver: CoreValue,
) -> Result<forge_gc::GcRef> {
    match receiver {
        CoreValue::ObjectRef(r) => Ok(r),
        CoreValue::ByRef(target) => match ctx.load_byref(target)? {
            CoreValue::ObjectRef(r) => Ok(r),
            CoreValue::Null => {
                let r = ctx.heap.alloc_interpolated_string_handler(32)?;
                ctx.store_byref(target, CoreValue::ObjectRef(r))?;
                Ok(r)
            }
            other => Err(ForgeError::runtime(
                509,
                format!("expected DefaultInterpolatedStringHandler, found {other}"),
            )),
        },
        other => Err(ForgeError::runtime(
            509,
            format!("expected DefaultInterpolatedStringHandler receiver, found {other}"),
        )),
    }
}

pub(crate) fn dispatch_ctor(
    ctx: &mut CoreLibContext<'_>,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    if sig.params.len() < 2 {
        return Ok(CoreLibOutcome::NotHandled);
    }
    let lit_len = require_arg(args, 0)?.expect_i32("DefaultInterpolatedStringHandler..ctor")?;
    let fmt_cnt = require_arg(args, 1)?.expect_i32("DefaultInterpolatedStringHandler..ctor")?;
    let cap = usize::try_from(lit_len.max(0)).unwrap_or(0)
        + usize::try_from(fmt_cnt.max(0)).unwrap_or(0) * 11;
    let roots = collect_roots(None, args);
    ctx.maybe_gc(&roots)?;
    let r = ctx.heap.alloc_interpolated_string_handler(cap)?;
    Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
}

/// Dispatches non-generic instance methods on `DefaultInterpolatedStringHandler`.
///
/// # Errors
///
/// Returns a [`ForgeError`] if argument conversion or heap access fails.
#[allow(clippy::too_many_lines)]
pub(crate) fn dispatch_instance(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    receiver: CoreValue,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(Some(receiver), args);
    if method_name == ".ctor" {
        let lit_len = args
            .first()
            .and_then(|v| v.expect_i32("DefaultInterpolatedStringHandler..ctor").ok())
            .unwrap_or(0);
        let fmt_cnt = args
            .get(1)
            .and_then(|v| v.expect_i32("DefaultInterpolatedStringHandler..ctor").ok())
            .unwrap_or(0);
        let cap = usize::try_from(lit_len.max(0)).unwrap_or(0)
            + usize::try_from(fmt_cnt.max(0)).unwrap_or(0) * 11;
        ctx.maybe_gc(&roots)?;
        let r = ctx.heap.alloc_interpolated_string_handler(cap)?;
        match receiver {
            CoreValue::ByRef(target) => {
                ctx.store_byref(target, CoreValue::ObjectRef(r))?;
                return Ok(CoreLibOutcome::Returned(None));
            }
            CoreValue::ObjectRef(existing) => {
                ctx.heap.interpolated_handler_mut(existing)?.clear();
                return Ok(CoreLibOutcome::Returned(None));
            }
            other => {
                return Err(ForgeError::runtime(
                    509,
                    format!(
                        "DefaultInterpolatedStringHandler..ctor requires byref receiver, found {other}"
                    ),
                ));
            }
        }
    }

    let h_ref = ensure_handler_ref(ctx, receiver)?;
    match (method_name, sig.params.as_slice()) {
        ("AppendLiteral" | "AppendFormatted", [ElementType::String]) => {
            if let CoreValue::ObjectRef(s_ref) = require_arg(args, 0)? {
                let text = ctx.heap.get_string(s_ref)?.to_owned();
                ctx.heap.interpolated_handler_mut(h_ref)?.push_str(&text);
            }
            Ok(CoreLibOutcome::Returned(None))
        }
        ("AppendFormatted", [ElementType::String, ElementType::I4, ElementType::String]) => {
            let text = match require_arg(args, 0)? {
                CoreValue::ObjectRef(s_ref) => ctx.heap.get_string(s_ref)?.to_owned(),
                _ => String::new(),
            };
            let align = require_arg(args, 1)?.expect_i32("AppendFormatted alignment")?;
            let aligned = apply_alignment(&text, align);
            ctx.heap.interpolated_handler_mut(h_ref)?.push_str(&aligned);
            Ok(CoreLibOutcome::Returned(None))
        }
        ("AppendFormatted", [ElementType::Object, ElementType::I4, ElementType::String]) => {
            let val = require_arg(args, 0)?;
            let align = require_arg(args, 1)?.expect_i32("AppendFormatted alignment")?;
            let fmt = match require_arg(args, 2)? {
                CoreValue::ObjectRef(s_ref) => Some(ctx.heap.get_string(s_ref)?.to_owned()),
                _ => None,
            };
            if let Some(outcome) =
                try_custom_tostring_outcome(ctx, h_ref, val, align, fmt.as_deref())?
            {
                return Ok(outcome);
            }
            let text = format_value_with_spec(ctx, val, None, fmt.as_deref())?;
            let aligned = apply_alignment(&text, align);
            ctx.heap.interpolated_handler_mut(h_ref)?.push_str(&aligned);
            Ok(CoreLibOutcome::Returned(None))
        }
        ("AppendFormatted", [ElementType::GenericInst { .. }]) => {
            // `AppendFormatted(ReadOnlySpan<char>)`
            let val = require_arg(args, 0)?;
            let text = format_value_with_spec(ctx, val, None, None)?;
            ctx.heap.interpolated_handler_mut(h_ref)?.push_str(&text);
            Ok(CoreLibOutcome::Returned(None))
        }
        (
            "AppendFormatted",
            [
                ElementType::GenericInst { .. },
                ElementType::I4,
                ElementType::String,
            ],
        ) => {
            let val = require_arg(args, 0)?;
            let align = require_arg(args, 1)?.expect_i32("AppendFormatted alignment")?;
            let text = format_value_with_spec(ctx, val, None, None)?;
            let aligned = apply_alignment(&text, align);
            ctx.heap.interpolated_handler_mut(h_ref)?.push_str(&aligned);
            Ok(CoreLibOutcome::Returned(None))
        }
        ("ToStringAndClear", []) => {
            let text = core::mem::take(ctx.heap.interpolated_handler_mut(h_ref)?);
            ctx.maybe_gc(&roots)?;
            let s = ctx.heap.alloc_string(text)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(s))))
        }
        ("ToString", []) => {
            let text = ctx.heap.interpolated_handler(h_ref)?.to_owned();
            ctx.maybe_gc(&roots)?;
            let s = ctx.heap.alloc_string(text)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(s))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

/// Dispatches generic `DefaultInterpolatedStringHandler.AppendFormatted<T>(...)` (`MethodSpec`).
///
/// # Errors
///
/// Returns a [`ForgeError`] if argument conversion or heap access fails.
pub fn dispatch_interpolated_append_generic(
    ctx: &mut CoreLibContext<'_>,
    elem_type: &ElementType,
    sig: &MethodSig,
    receiver: CoreValue,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let h_ref = ensure_handler_ref(ctx, receiver)?;
    let val = require_arg(args, 0)?;
    let (align, fmt): (i32, Option<String>) = match sig.params.as_slice() {
        [_] => (0, None),
        [_, ElementType::String] => {
            let f = match require_arg(args, 1)? {
                CoreValue::ObjectRef(s) => Some(ctx.heap.get_string(s)?.to_owned()),
                _ => None,
            };
            (0, f)
        }
        [_, ElementType::I4] => {
            let a = require_arg(args, 1)?.expect_i32("AppendFormatted<T> alignment")?;
            (a, None)
        }
        [_, ElementType::I4, ElementType::String] => {
            let a = require_arg(args, 1)?.expect_i32("AppendFormatted<T> alignment")?;
            let f = match require_arg(args, 2)? {
                CoreValue::ObjectRef(s) => Some(ctx.heap.get_string(s)?.to_owned()),
                _ => None,
            };
            (a, f)
        }
        _ => return Ok(CoreLibOutcome::NotHandled),
    };

    if let Some(outcome) = try_custom_tostring_outcome(ctx, h_ref, val, align, fmt.as_deref())? {
        return Ok(outcome);
    }

    let text = format_value_with_spec(ctx, val, Some(elem_type), fmt.as_deref())?;
    let aligned = apply_alignment(&text, align);
    ctx.heap.interpolated_handler_mut(h_ref)?.push_str(&aligned);
    Ok(CoreLibOutcome::Returned(None))
}

fn try_custom_tostring_outcome(
    ctx: &CoreLibContext<'_>,
    handler_ref: forge_gc::GcRef,
    val: CoreValue,
    alignment: i32,
    format: Option<&str>,
) -> Result<Option<CoreLibOutcome>> {
    if format.is_some() {
        return Ok(None);
    }
    let CoreValue::ObjectRef(obj_ref) = val else {
        return Ok(None);
    };
    if let HeapObject::Instance { type_id, .. } = ctx.heap.get(obj_ref)?
        && let VTableTarget::MethodDef(method_token) = ctx
            .types
            .resolve_object_virtual(*type_id, ObjectIntrinsic::ToString)?
    {
        return Ok(Some(CoreLibOutcome::InvokeToStringAndAppend {
            handler_ref,
            receiver: obj_ref,
            method_token,
            alignment,
        }));
    }
    Ok(None)
}
