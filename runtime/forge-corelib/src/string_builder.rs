//! `System.Text.StringBuilder` managed heap-backed builder intrinsics.

use forge_eh::BuiltInExceptionKind;
use forge_foundation::{ForgeError, Result};
use forge_metadata::{ElementType, MethodSig};

use crate::float::{format_f32_invariant, format_f64_invariant};
use crate::object::format_core_value_to_string;
use crate::{
    CoreLibContext, CoreLibOutcome, CoreValue, PLATFORM_NEWLINE, collect_roots, require_arg,
};

pub(crate) fn dispatch_ctor(
    ctx: &mut CoreLibContext<'_>,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(None, args);
    match sig.params.as_slice() {
        [] => {
            ctx.maybe_gc(&roots)?;
            let sb_ref = ctx.heap.alloc_string_builder(String::new())?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(sb_ref))))
        }
        [ElementType::String] => {
            let initial = match require_arg(args, 0)? {
                CoreValue::Null => String::new(),
                CoreValue::ObjectRef(r) => ctx.heap.get_string(r)?.to_owned(),
                other => {
                    return Err(ForgeError::runtime(
                        509,
                        format!("StringBuilder..ctor(string) expected string/null, found {other}"),
                    ));
                }
            };
            ctx.maybe_gc(&roots)?;
            let sb_ref = ctx.heap.alloc_string_builder(initial)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(sb_ref))))
        }
        [ElementType::I4] => {
            let cap = require_arg(args, 0)?.expect_i32("StringBuilder..ctor(int)")?;
            let Ok(cap_usize) = usize::try_from(cap) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            ctx.maybe_gc(&roots)?;
            let sb_ref = ctx
                .heap
                .alloc_string_builder(String::with_capacity(cap_usize.min(65_536)))?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(sb_ref))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

#[allow(clippy::too_many_lines)]
pub(crate) fn dispatch_instance(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    receiver: CoreValue,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let CoreValue::ObjectRef(sb_ref) = receiver else {
        if receiver == CoreValue::Null {
            return Ok(CoreLibOutcome::throw(
                BuiltInExceptionKind::NullReferenceException,
            ));
        }
        return Err(ForgeError::runtime(
            509,
            format!("StringBuilder::{method_name} requires object receiver, found {receiver}"),
        ));
    };

    match (method_name, sig.params.as_slice(), &sig.return_type) {
        ("Append", [ElementType::String], ElementType::Class(_)) => {
            let addition = match require_arg(args, 0)? {
                CoreValue::Null => None,
                CoreValue::ObjectRef(r) => Some(ctx.heap.get_string(r)?.to_owned()),
                other => {
                    return Err(ForgeError::runtime(
                        509,
                        format!("StringBuilder::Append(string) expected string, found {other}"),
                    ));
                }
            };
            if let Some(text) = addition {
                ctx.heap.string_builder_mut(sb_ref)?.push_str(&text);
            }
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(sb_ref))))
        }
        ("Append", [ElementType::I4], ElementType::Class(_)) => {
            let val = require_arg(args, 0)?.expect_i32("StringBuilder::Append(int)")?;
            ctx.heap
                .string_builder_mut(sb_ref)?
                .push_str(&val.to_string());
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(sb_ref))))
        }
        ("Append", [ElementType::U4], ElementType::Class(_)) => {
            let val = require_arg(args, 0)?.expect_i32("StringBuilder::Append(uint)")?;
            ctx.heap
                .string_builder_mut(sb_ref)?
                .push_str(&val.cast_unsigned().to_string());
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(sb_ref))))
        }
        ("Append", [ElementType::I8], ElementType::Class(_)) => {
            let val = require_arg(args, 0)?.expect_i64("StringBuilder::Append(long)")?;
            ctx.heap
                .string_builder_mut(sb_ref)?
                .push_str(&val.to_string());
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(sb_ref))))
        }
        ("Append", [ElementType::U8], ElementType::Class(_)) => {
            let val = require_arg(args, 0)?.expect_i64("StringBuilder::Append(ulong)")?;
            ctx.heap
                .string_builder_mut(sb_ref)?
                .push_str(&val.cast_unsigned().to_string());
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(sb_ref))))
        }
        ("Append", [ElementType::R4], ElementType::Class(_)) => {
            let val = require_arg(args, 0)?.expect_f32("StringBuilder::Append(float)")?;
            ctx.heap
                .string_builder_mut(sb_ref)?
                .push_str(&format_f32_invariant(val));
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(sb_ref))))
        }
        ("Append", [ElementType::R8], ElementType::Class(_)) => {
            let val = require_arg(args, 0)?.expect_f64("StringBuilder::Append(double)")?;
            ctx.heap
                .string_builder_mut(sb_ref)?
                .push_str(&format_f64_invariant(val));
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(sb_ref))))
        }
        ("Append", [ElementType::Char], ElementType::Class(_)) => {
            let raw = require_arg(args, 0)?.expect_i32("StringBuilder::Append(char)")?;
            let code_unit = u32::from(u16::try_from(raw & 0xFFFF).unwrap_or(0));
            let ch = char::from_u32(code_unit).unwrap_or(char::REPLACEMENT_CHARACTER);
            ctx.heap.string_builder_mut(sb_ref)?.push(ch);
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(sb_ref))))
        }
        ("Append", [ElementType::Boolean], ElementType::Class(_)) => {
            let val = require_arg(args, 0)?.expect_i32("StringBuilder::Append(bool)")?;
            let text = if val != 0 { "True" } else { "False" };
            ctx.heap.string_builder_mut(sb_ref)?.push_str(text);
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(sb_ref))))
        }
        ("Append", [ElementType::Object | ElementType::ValueType(_)], ElementType::Class(_)) => {
            let text = format_core_value_to_string(ctx, require_arg(args, 0)?)?;
            ctx.heap.string_builder_mut(sb_ref)?.push_str(&text);
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(sb_ref))))
        }
        ("set_Length", [ElementType::I4], ElementType::Void) => {
            let new_len_i32 = require_arg(args, 0)?.expect_i32("StringBuilder::set_Length")?;
            let Ok(new_len) = usize::try_from(new_len_i32) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            let mut units: Vec<u16> = ctx.heap.string_builder(sb_ref)?.encode_utf16().collect();
            if new_len < units.len() {
                units.truncate(new_len);
            } else if new_len > units.len() {
                units.resize(new_len, 0);
            }
            let updated = String::from_utf16_lossy(&units);
            *ctx.heap.string_builder_mut(sb_ref)? = updated;
            Ok(CoreLibOutcome::Returned(None))
        }
        ("Remove", [ElementType::I4, ElementType::I4], ElementType::Class(_)) => {
            let start = require_arg(args, 0)?.expect_i32("StringBuilder::Remove")?;
            let len = require_arg(args, 1)?.expect_i32("StringBuilder::Remove")?;
            let (Ok(start_u), Ok(len_u)) = (usize::try_from(start), usize::try_from(len)) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            let mut units: Vec<u16> = ctx.heap.string_builder(sb_ref)?.encode_utf16().collect();
            let Some(end_u) = start_u.checked_add(len_u) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            if end_u > units.len() {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            }
            units.drain(start_u..end_u);
            *ctx.heap.string_builder_mut(sb_ref)? = String::from_utf16_lossy(&units);
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(sb_ref))))
        }
        ("AppendLine", [], ElementType::Class(_)) => {
            ctx.heap
                .string_builder_mut(sb_ref)?
                .push_str(PLATFORM_NEWLINE);
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(sb_ref))))
        }
        ("AppendLine", [ElementType::String], ElementType::Class(_)) => {
            let addition = match require_arg(args, 0)? {
                CoreValue::Null => None,
                CoreValue::ObjectRef(r) => Some(ctx.heap.get_string(r)?.to_owned()),
                other => {
                    return Err(ForgeError::runtime(
                        509,
                        format!("StringBuilder::AppendLine(string) expected string, found {other}"),
                    ));
                }
            };
            let buf = ctx.heap.string_builder_mut(sb_ref)?;
            if let Some(text) = addition {
                buf.push_str(&text);
            }
            buf.push_str(PLATFORM_NEWLINE);
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(sb_ref))))
        }
        ("get_Length", [], ElementType::I4) => {
            let utf16_len = ctx.heap.string_builder(sb_ref)?.encode_utf16().count();
            let len_i32 = i32::try_from(utf16_len)
                .map_err(|_| ForgeError::runtime(541, "StringBuilder length exceeds int32"))?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(len_i32))))
        }
        ("Clear", [], ElementType::Class(_)) => {
            ctx.heap.string_builder_mut(sb_ref)?.clear();
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(sb_ref))))
        }
        ("ToString", [], ElementType::String) => {
            let text = ctx.heap.string_builder(sb_ref)?.to_owned();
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
