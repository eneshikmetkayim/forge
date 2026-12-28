//! `System.Guid` clean-room BCL implementation with `.NET 10` 16-byte layout, RFC 4122 v4
//! generation, parsing (`D`/`N`/`B`/`P`), formatting, and byte-array conversion.

use core::cmp::Ordering;
use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
use std::time::{SystemTime, UNIX_EPOCH};

use forge_eh::BuiltInExceptionKind;
use forge_foundation::{ForgeError, Result};
use forge_gc::{ArrayElementKind, ManagedValue};
use forge_metadata::{ElementType, MethodSig};

use crate::{CoreLibContext, CoreLibOutcome, CoreValue, collect_roots, require_arg};

static GUID_COUNTER: AtomicU64 = AtomicU64::new(1);

fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ (x >> 31)
}

/// Generates a fresh RFC 4122 version-4 `System.Guid` in `.NET` 16-byte layout using
/// pure safe Rust entropy (zero `unsafe`, zero external crates).
pub(crate) fn new_guid_v4_bytes() -> [u8; 16] {
    let seq = GUID_COUNTER.fetch_add(1, AtomicOrdering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0u64, |d| {
            #[allow(clippy::cast_possible_truncation)]
            {
                d.as_nanos() as u64
            }
        });
    let s1 = RandomState::new();
    let mut h1 = s1.build_hasher();
    h1.write_u64(seq);
    h1.write_u64(nanos);
    let lo = splitmix64(h1.finish() ^ seq.wrapping_mul(0x517C_C1B7_2722_0A95));

    let s2 = RandomState::new();
    let mut h2 = s2.build_hasher();
    h2.write_u64(lo);
    h2.write_u64(seq ^ 0xA5A5_5A5A_F0F0_0F0F);
    let hi = splitmix64(h2.finish() ^ nanos);

    let mut bytes = [0u8; 16];
    bytes[..8].copy_from_slice(&lo.to_le_bytes());
    bytes[8..].copy_from_slice(&hi.to_le_bytes());

    // In .NET Guid layout:
    // - bytes[6..8] is little-endian u16 `c`, so version nibble (4) is high nibble of bytes[7].
    // - bytes[8] is first big-endian clock-seq byte, so RFC 4122 variant 1 is `0b10xx_xxxx`.
    bytes[7] = (bytes[7] & 0x0F) | 0x40;
    bytes[8] = (bytes[8] & 0x3F) | 0x80;
    bytes
}

/// `.NET` ticks corresponding to the Unix epoch (`1970-01-01T00:00:00Z`).
const UNIX_EPOCH_TICKS: i64 = 621_355_968_000_000_000;
/// `.NET` ticks per millisecond.
const TICKS_PER_MILLISECOND: i64 = 10_000;
/// Maximum unsigned 48-bit millisecond timestamp representable in RFC 9562 UUID v7.
const MAX_UUID_V7_UNIX_MS: i64 = 0x0000_FFFF_FFFF_FFFF;

/// Generates an RFC 9562 version-7 `System.Guid` in `.NET` 16-byte layout for `unix_ms`,
/// strictly backed by the shared OS CSPRNG ([`forge_foundation::fill_os_random_bytes`]).
///
/// # Errors
///
/// Returns a [`ForgeError`] if OS CSPRNG entropy generation fails.
pub(crate) fn new_guid_v7_bytes(
    unix_ms: i64,
) -> Result<core::result::Result<[u8; 16], BuiltInExceptionKind>> {
    if !(0..=MAX_UUID_V7_UNIX_MS).contains(&unix_ms) {
        return Ok(Err(BuiltInExceptionKind::ArgumentOutOfRangeException));
    }
    let mut rand = [0u8; 10];
    forge_foundation::fill_os_random_bytes(&mut rand)?;

    let ts_be = unix_ms.cast_unsigned().to_be_bytes();
    let mut rfc = [0u8; 16];
    rfc[0..6].copy_from_slice(&ts_be[2..8]);
    rfc[6..16].copy_from_slice(&rand);
    // RFC 9562 version 7 (high nibble of byte 6 = 0b0111) and variant 10xx (high 2 bits of byte 8).
    rfc[6] = (rfc[6] & 0x0F) | 0x70;
    rfc[8] = (rfc[8] & 0x3F) | 0x80;

    // Convert RFC 9562 big-endian layout into .NET's mixed-endian Guid byte layout:
    // a: u32 LE, b: u16 LE, c: u16 LE, d..k: 8 bytes BE.
    let a = u32::from_be_bytes([rfc[0], rfc[1], rfc[2], rfc[3]]);
    let b = u16::from_be_bytes([rfc[4], rfc[5]]);
    let c = u16::from_be_bytes([rfc[6], rfc[7]]);
    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&a.to_le_bytes());
    out[4..6].copy_from_slice(&b.to_le_bytes());
    out[6..8].copy_from_slice(&c.to_le_bytes());
    out[8..16].copy_from_slice(&rfc[8..16]);
    Ok(Ok(out))
}

fn current_unix_ms() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| {
        i64::try_from(d.as_millis()).unwrap_or(MAX_UUID_V7_UNIX_MS)
    })
}

fn read_datetime_offset_utc_ticks(ctx: &CoreLibContext<'_>, val: CoreValue) -> Result<i64> {
    let raw = match val {
        CoreValue::ByRef(target) => ctx.load_byref(target)?,
        other => other,
    };
    match raw {
        CoreValue::Null => Ok(0),
        CoreValue::ObjectRef(r) => Ok(ctx.heap.get_datetime_offset(r)?.0),
        other => Err(ForgeError::runtime(
            509,
            format!("Guid.CreateVersion7 expected System.DateTimeOffset, found {other}"),
        )),
    }
}

/// Formats a `.NET` 16-byte `System.Guid` using format specifier `D` (default), `N`, `B`, or `P`.
///
/// # Errors
///
/// Returns [`BuiltInExceptionKind::FormatException`] for unrecognized format specifiers.
pub fn format_guid(
    bytes: [u8; 16],
    format: Option<&str>,
) -> core::result::Result<String, BuiltInExceptionKind> {
    let a = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let b = u16::from_le_bytes([bytes[4], bytes[5]]);
    let c = u16::from_le_bytes([bytes[6], bytes[7]]);
    let spec = format.unwrap_or("D");
    match spec {
        "" | "D" | "d" => Ok(format!(
            "{a:08x}-{b:04x}-{c:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
            bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]
        )),
        "N" | "n" => Ok(format!(
            "{a:08x}{b:04x}{c:04x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
            bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]
        )),
        "B" | "b" => Ok(format!(
            "{{{a:08x}-{b:04x}-{c:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}}}",
            bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]
        )),
        "P" | "p" => Ok(format!(
            "({a:08x}-{b:04x}-{c:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x})",
            bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]
        )),
        _ => Err(BuiltInExceptionKind::FormatException),
    }
}

/// Parses a `System.Guid` string in `D`, `N`, `B`, or `P` format into `.NET` 16-byte layout.
pub(crate) fn parse_guid(input: &str) -> Option<[u8; 16]> {
    let s = input.trim();
    let inner =
        if (s.starts_with('{') && s.ends_with('}')) || (s.starts_with('(') && s.ends_with(')')) {
            &s[1..s.len() - 1]
        } else {
            s
        };

    let hex32: String = if inner.len() == 36 {
        let b = inner.as_bytes();
        if b[8] != b'-' || b[13] != b'-' || b[18] != b'-' || b[23] != b'-' {
            return None;
        }
        format!(
            "{}{}{}{}{}",
            &inner[0..8],
            &inner[9..13],
            &inner[14..18],
            &inner[19..23],
            &inner[24..36]
        )
    } else if inner.len() == 32 && !inner.contains('-') {
        inner.to_owned()
    } else {
        return None;
    };

    let a = u32::from_str_radix(&hex32[0..8], 16).ok()?;
    let b = u16::from_str_radix(&hex32[8..12], 16).ok()?;
    let c = u16::from_str_radix(&hex32[12..16], 16).ok()?;
    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&a.to_le_bytes());
    out[4..6].copy_from_slice(&b.to_le_bytes());
    out[6..8].copy_from_slice(&c.to_le_bytes());
    for i in 0..8 {
        let start = 16 + i * 2;
        out[8 + i] = u8::from_str_radix(&hex32[start..start + 2], 16).ok()?;
    }
    Some(out)
}

/// Compares two `.NET` `Guid` values using `.NET` `Guid.CompareTo` ordering (`a`, `b`, `c`,
/// then `bytes[8..16]`).
pub(crate) fn compare_guid(lhs: [u8; 16], rhs: [u8; 16]) -> Ordering {
    let a1 = u32::from_le_bytes([lhs[0], lhs[1], lhs[2], lhs[3]]);
    let a2 = u32::from_le_bytes([rhs[0], rhs[1], rhs[2], rhs[3]]);
    if a1 != a2 {
        return a1.cmp(&a2);
    }
    let b1 = u16::from_le_bytes([lhs[4], lhs[5]]);
    let b2 = u16::from_le_bytes([rhs[4], rhs[5]]);
    if b1 != b2 {
        return b1.cmp(&b2);
    }
    let c1 = u16::from_le_bytes([lhs[6], lhs[7]]);
    let c2 = u16::from_le_bytes([rhs[6], rhs[7]]);
    if c1 != c2 {
        return c1.cmp(&c2);
    }
    lhs[8..16].cmp(&rhs[8..16])
}

/// Computes a deterministic hash code for a `System.Guid`.
pub(crate) fn hash_guid(bytes: [u8; 16]) -> i32 {
    let w0 = i32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let w1 = i32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
    let w2 = i32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
    let w3 = i32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
    w0 ^ w1 ^ w2 ^ w3
}

fn read_guid(ctx: &CoreLibContext<'_>, val: CoreValue) -> Result<[u8; 16]> {
    let raw = match val {
        CoreValue::ByRef(target) => ctx.load_byref(target)?,
        other => other,
    };
    match raw {
        CoreValue::Null => Ok([0u8; 16]),
        CoreValue::ObjectRef(r) => ctx.heap.get_guid(r),
        other => Err(ForgeError::runtime(
            509,
            format!("expected System.Guid value, found {other}"),
        )),
    }
}

fn construct_guid_bytes(
    ctx: &CoreLibContext<'_>,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<core::result::Result<[u8; 16], CoreLibOutcome>> {
    match sig.params.as_slice() {
        [ElementType::String] => {
            let CoreValue::ObjectRef(s_ref) = require_arg(args, 0)? else {
                return Ok(Err(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                )));
            };
            let text = ctx.heap.get_string(s_ref)?;
            match parse_guid(text) {
                Some(b) => Ok(Ok(b)),
                None => Ok(Err(CoreLibOutcome::throw(
                    BuiltInExceptionKind::FormatException,
                ))),
            }
        }
        [ElementType::SzArray(inner)] if **inner == ElementType::U1 => {
            let CoreValue::ObjectRef(arr_ref) = require_arg(args, 0)? else {
                return Ok(Err(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                )));
            };
            let (_, len) = ctx.heap.array_info(arr_ref)?;
            if len != 16 {
                return Ok(Err(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentException,
                )));
            }
            let mut out = [0u8; 16];
            for (i, slot) in out.iter_mut().enumerate() {
                match ctx.heap.get_array_element(arr_ref, i)?.1 {
                    ManagedValue::I32(v) => {
                        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                        {
                            *slot = (v & 0xFF) as u8;
                        }
                    }
                    _ => {
                        return Err(ForgeError::runtime(
                            509,
                            "Guid..ctor(byte[]) element not byte",
                        ));
                    }
                }
            }
            Ok(Ok(out))
        }
        _ => Ok(Err(CoreLibOutcome::NotHandled)),
    }
}

pub(crate) fn dispatch_ctor(
    ctx: &mut CoreLibContext<'_>,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    match construct_guid_bytes(ctx, sig, args)? {
        Ok(bytes) => {
            let roots = collect_roots(None, args);
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_guid(bytes)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        Err(outcome) => Ok(outcome),
    }
}

pub(crate) fn dispatch_instance(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    receiver: CoreValue,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(Some(receiver), args);
    if method_name == ".ctor" {
        return match construct_guid_bytes(ctx, sig, args)? {
            Ok(bytes) => {
                ctx.maybe_gc(&roots)?;
                let r = ctx.heap.alloc_guid(bytes)?;
                match receiver {
                    CoreValue::ByRef(target) => {
                        ctx.store_byref(target, CoreValue::ObjectRef(r))?;
                        Ok(CoreLibOutcome::Returned(None))
                    }
                    CoreValue::ObjectRef(obj) => {
                        if let forge_gc::HeapObject::Guid { bytes: slot } = ctx.heap.get_mut(obj)? {
                            *slot = bytes;
                        }
                        Ok(CoreLibOutcome::Returned(None))
                    }
                    other => Err(ForgeError::runtime(
                        509,
                        format!("Guid..ctor requires byref/object receiver, found {other}"),
                    )),
                }
            }
            Err(outcome) => Ok(outcome),
        };
    }

    let bytes = read_guid(ctx, receiver)?;
    match (method_name, sig.params.as_slice()) {
        ("ToString", []) => {
            let text = format_guid(bytes, None).unwrap_or_default();
            ctx.maybe_gc(&roots)?;
            let s = ctx.heap.alloc_string(text)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(s))))
        }
        ("ToString", [ElementType::String] | [ElementType::String, _]) => {
            let fmt = match require_arg(args, 0)? {
                CoreValue::ObjectRef(r) => Some(ctx.heap.get_string(r)?.to_owned()),
                _ => None,
            };
            match format_guid(bytes, fmt.as_deref()) {
                Ok(text) => {
                    ctx.maybe_gc(&roots)?;
                    let s = ctx.heap.alloc_string(text)?;
                    Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(s))))
                }
                Err(kind) => Ok(CoreLibOutcome::throw(kind)),
            }
        }
        ("ToByteArray", []) => {
            ctx.maybe_gc(&roots)?;
            let arr = ctx.heap.alloc_array_with_storage(
                ArrayElementKind::U8,
                forge_gc::ArrayStorage::U8(bytes.to_vec()),
            )?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(arr))))
        }
        ("Equals", [ElementType::ValueType(_)]) => {
            let rhs = read_guid(ctx, require_arg(args, 0)?)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                bytes == rhs,
            )))))
        }
        ("Equals", [ElementType::Object]) => {
            let eq = match require_arg(args, 0)? {
                CoreValue::ObjectRef(r) => ctx.heap.get_guid(r).is_ok_and(|b| b == bytes),
                _ => false,
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                eq,
            )))))
        }
        ("CompareTo", [ElementType::ValueType(_)]) => {
            let rhs = read_guid(ctx, require_arg(args, 0)?)?;
            let ord = match compare_guid(bytes, rhs) {
                Ordering::Less => -1,
                Ordering::Equal => 0,
                Ordering::Greater => 1,
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(ord))))
        }
        ("GetHashCode", []) => Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(hash_guid(
            bytes,
        ))))),
        ("get_Version", []) => Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
            bytes[7] >> 4,
        ))))),
        ("get_Variant", []) => Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
            bytes[8] >> 4,
        ))))),
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

pub(crate) fn dispatch_static(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(None, args);
    match (method_name, sig.params.as_slice()) {
        ("NewGuid", []) => {
            let bytes = new_guid_v4_bytes();
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_guid(bytes)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("CreateVersion7", []) => match new_guid_v7_bytes(current_unix_ms())? {
            Ok(bytes) => {
                ctx.maybe_gc(&roots)?;
                let r = ctx.heap.alloc_guid(bytes)?;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
            }
            Err(kind) => Ok(CoreLibOutcome::throw(kind)),
        },
        ("CreateVersion7", [ElementType::ValueType(_)]) => {
            let utc_ticks = read_datetime_offset_utc_ticks(ctx, require_arg(args, 0)?)?;
            if utc_ticks < UNIX_EPOCH_TICKS {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            }
            let unix_ms = (utc_ticks - UNIX_EPOCH_TICKS) / TICKS_PER_MILLISECOND;
            match new_guid_v7_bytes(unix_ms)? {
                Ok(bytes) => {
                    ctx.maybe_gc(&roots)?;
                    let r = ctx.heap.alloc_guid(bytes)?;
                    Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
                }
                Err(kind) => Ok(CoreLibOutcome::throw(kind)),
            }
        }
        ("Parse", [ElementType::String] | [ElementType::String, _]) => {
            let CoreValue::ObjectRef(s_ref) = require_arg(args, 0)? else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            };
            let text = ctx.heap.get_string(s_ref)?.to_owned();
            let Some(bytes) = parse_guid(&text) else {
                return Ok(CoreLibOutcome::throw(BuiltInExceptionKind::FormatException));
            };
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_guid(bytes)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("TryParse", [ElementType::String, ElementType::ByRef(_)]) => {
            let out_target = require_arg(args, 1)?.expect_byref("Guid::TryParse out")?;
            let parsed = match require_arg(args, 0)? {
                CoreValue::ObjectRef(s_ref) => {
                    let text = ctx.heap.get_string(s_ref)?.to_owned();
                    parse_guid(&text)
                }
                _ => None,
            };
            ctx.maybe_gc(&roots)?;
            if let Some(bytes) = parsed {
                let r = ctx.heap.alloc_guid(bytes)?;
                ctx.store_byref(out_target, CoreValue::ObjectRef(r))?;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(1))))
            } else {
                let r = ctx.heap.alloc_guid([0u8; 16])?;
                ctx.store_byref(out_target, CoreValue::ObjectRef(r))?;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(0))))
            }
        }
        ("op_Equality" | "op_Inequality", [_, _]) => {
            let a = read_guid(ctx, require_arg(args, 0)?)?;
            let b = read_guid(ctx, require_arg(args, 1)?)?;
            let eq = a == b;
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
