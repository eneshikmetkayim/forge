//! `System.String` static and instance intrinsics with UTF-16 `.NET 10` indexing and
//! bounds checking.

use forge_eh::BuiltInExceptionKind;
use forge_foundation::{ForgeError, Result};
use forge_gc::ManagedValue;
use forge_metadata::{ElementType, MethodSig};

use crate::object::format_core_value_to_string;
use crate::{CoreLibContext, CoreLibOutcome, CoreValue, collect_roots, require_arg};

fn extract_string_or_empty(
    ctx: &CoreLibContext<'_>,
    value: CoreValue,
    context: &str,
) -> Result<String> {
    match value {
        CoreValue::Null => Ok(String::new()),
        CoreValue::ObjectRef(r) => Ok(ctx.heap.get_string(r)?.to_owned()),
        other => Err(ForgeError::runtime(
            509,
            format!("expected System.String or null in {context}, found {other}"),
        )),
    }
}

fn require_string_arg(
    ctx: &CoreLibContext<'_>,
    value: CoreValue,
    context: &str,
) -> Result<Option<String>> {
    match value {
        CoreValue::Null => Ok(None),
        CoreValue::ObjectRef(r) => Ok(Some(ctx.heap.get_string(r)?.to_owned())),
        other => Err(ForgeError::runtime(
            509,
            format!("expected System.String in {context}, found {other}"),
        )),
    }
}

fn utf16_index_of_subslice(haystack: &[u16], needle: &[u16], start_index: usize) -> i32 {
    if needle.is_empty() {
        return i32::try_from(start_index).unwrap_or(-1);
    }
    if start_index > haystack.len() || needle.len() > haystack.len() - start_index {
        return -1;
    }
    let search_slice = &haystack[start_index..];
    for (offset, window) in search_slice.windows(needle.len()).enumerate() {
        if window == needle {
            return i32::try_from(start_index + offset).unwrap_or(-1);
        }
    }
    -1
}

#[allow(clippy::too_many_lines)]
pub(crate) fn dispatch_instance(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    receiver: CoreValue,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let CoreValue::ObjectRef(this_ref) = receiver else {
        if receiver == CoreValue::Null {
            return Ok(CoreLibOutcome::throw(
                BuiltInExceptionKind::NullReferenceException,
            ));
        }
        return Err(ForgeError::runtime(
            509,
            format!("System.String::{method_name} requires string receiver, found {receiver}"),
        ));
    };

    match (method_name, sig.params.as_slice(), &sig.return_type) {
        ("get_Length", [], ElementType::I4) => {
            let utf16_len = ctx.heap.get_string(this_ref)?.encode_utf16().count();
            let len_i32 = i32::try_from(utf16_len)
                .map_err(|_| ForgeError::runtime(541, "string length exceeds int32"))?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(len_i32))))
        }
        ("GetEnumerator", [], _) => {
            ctx.maybe_gc(&[this_ref])?;
            let enum_ref = ctx.heap.alloc_enumerator(
                forge_gc::TypeId::CHAR_ENUMERATOR,
                forge_gc::EnumeratorKind::StringChars {
                    string_ref: this_ref,
                    index: 0,
                    current: ManagedValue::I32(0),
                },
            )?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                enum_ref,
            ))))
        }
        ("get_Chars", [ElementType::I4], ElementType::Char) => {
            let index = require_arg(args, 0)?.expect_i32("System.String::get_Chars")?;
            let units: Vec<u16> = ctx.heap.get_string(this_ref)?.encode_utf16().collect();
            let Ok(idx) = usize::try_from(index) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::IndexOutOfRangeException,
                ));
            };
            let Some(&unit) = units.get(idx) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::IndexOutOfRangeException,
                ));
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                unit,
            )))))
        }
        ("Equals", [ElementType::String], ElementType::Boolean) => {
            let lhs = ctx.heap.get_string(this_ref)?;
            let eq = match require_arg(args, 0)? {
                CoreValue::Null => false,
                CoreValue::ObjectRef(other_ref) => lhs == ctx.heap.get_string(other_ref)?,
                other => {
                    return Err(ForgeError::runtime(
                        509,
                        format!("expected string or null for String::Equals, found {other}"),
                    ));
                }
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                eq,
            )))))
        }
        ("Contains", [ElementType::String], ElementType::Boolean) => {
            let Some(needle) =
                require_string_arg(ctx, require_arg(args, 0)?, "System.String::Contains")?
            else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            };
            let found = ctx.heap.get_string(this_ref)?.contains(needle.as_str());
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                found,
            )))))
        }
        ("Contains", [ElementType::Char], ElementType::Boolean) => {
            let ch_raw = require_arg(args, 0)?.expect_i32("System.String::Contains(char)")?;
            let needle = u16::try_from(ch_raw & 0xFFFF).unwrap_or(0);
            let found = ctx
                .heap
                .get_string(this_ref)?
                .encode_utf16()
                .any(|u| u == needle);
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                found,
            )))))
        }
        ("StartsWith", [ElementType::String], ElementType::Boolean) => {
            let Some(prefix) =
                require_string_arg(ctx, require_arg(args, 0)?, "System.String::StartsWith")?
            else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            };
            let matched = ctx.heap.get_string(this_ref)?.starts_with(prefix.as_str());
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                matched,
            )))))
        }
        ("StartsWith", [ElementType::Char], ElementType::Boolean) => {
            let ch_raw = require_arg(args, 0)?.expect_i32("System.String::StartsWith(char)")?;
            let needle = u16::try_from(ch_raw & 0xFFFF).unwrap_or(0);
            let matched = ctx
                .heap
                .get_string(this_ref)?
                .encode_utf16()
                .next()
                .is_some_and(|u| u == needle);
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                matched,
            )))))
        }
        ("EndsWith", [ElementType::String], ElementType::Boolean) => {
            let Some(suffix) =
                require_string_arg(ctx, require_arg(args, 0)?, "System.String::EndsWith")?
            else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            };
            let matched = ctx.heap.get_string(this_ref)?.ends_with(suffix.as_str());
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                matched,
            )))))
        }
        ("EndsWith", [ElementType::Char], ElementType::Boolean) => {
            let ch_raw = require_arg(args, 0)?.expect_i32("System.String::EndsWith(char)")?;
            let needle = u16::try_from(ch_raw & 0xFFFF).unwrap_or(0);
            let matched = ctx
                .heap
                .get_string(this_ref)?
                .encode_utf16()
                .last()
                .is_some_and(|u| u == needle);
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                matched,
            )))))
        }
        ("Substring", [ElementType::I4], ElementType::String) => {
            let start = require_arg(args, 0)?.expect_i32("System.String::Substring(int)")?;
            let units: Vec<u16> = ctx.heap.get_string(this_ref)?.encode_utf16().collect();
            let Ok(start_idx) = usize::try_from(start) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            if start_idx > units.len() {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            }
            let sub = String::from_utf16_lossy(&units[start_idx..]);
            let roots = collect_roots(Some(receiver), args);
            ctx.maybe_gc(&roots)?;
            let id = ctx.heap.alloc_string(sub)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(id))))
        }
        ("Substring", [ElementType::I4, ElementType::I4], ElementType::String) => {
            let start = require_arg(args, 0)?.expect_i32("System.String::Substring(int, int)")?;
            let length = require_arg(args, 1)?.expect_i32("System.String::Substring(int, int)")?;
            let units: Vec<u16> = ctx.heap.get_string(this_ref)?.encode_utf16().collect();
            let (Ok(start_idx), Ok(len)) = (usize::try_from(start), usize::try_from(length)) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            let Some(end_idx) = start_idx.checked_add(len) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            if end_idx > units.len() {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            }
            let sub = String::from_utf16_lossy(&units[start_idx..end_idx]);
            let roots = collect_roots(Some(receiver), args);
            ctx.maybe_gc(&roots)?;
            let id = ctx.heap.alloc_string(sub)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(id))))
        }
        ("ToUpperInvariant", [], ElementType::String) => {
            let upper = ctx.heap.get_string(this_ref)?.to_uppercase();
            let roots = collect_roots(Some(receiver), args);
            ctx.maybe_gc(&roots)?;
            let id = ctx.heap.alloc_string(upper)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(id))))
        }
        ("ToLowerInvariant", [], ElementType::String) => {
            let lower = ctx.heap.get_string(this_ref)?.to_lowercase();
            let roots = collect_roots(Some(receiver), args);
            ctx.maybe_gc(&roots)?;
            let id = ctx.heap.alloc_string(lower)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(id))))
        }
        ("Trim", [], ElementType::String) => {
            let trimmed = ctx.heap.get_string(this_ref)?.trim().to_owned();
            let roots = collect_roots(Some(receiver), args);
            ctx.maybe_gc(&roots)?;
            let id = ctx.heap.alloc_string(trimmed)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(id))))
        }
        ("IndexOf", [ElementType::String], ElementType::I4) => {
            let Some(needle) =
                require_string_arg(ctx, require_arg(args, 0)?, "System.String::IndexOf(string)")?
            else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            };
            let haystack: Vec<u16> = ctx.heap.get_string(this_ref)?.encode_utf16().collect();
            let needle_u16: Vec<u16> = needle.encode_utf16().collect();
            let idx = utf16_index_of_subslice(&haystack, &needle_u16, 0);
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(idx))))
        }
        ("IndexOf", [ElementType::String, ElementType::I4], ElementType::I4) => {
            let Some(needle) = require_string_arg(
                ctx,
                require_arg(args, 0)?,
                "System.String::IndexOf(string, int)",
            )?
            else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            };
            let start = require_arg(args, 1)?.expect_i32("System.String::IndexOf(string, int)")?;
            let haystack: Vec<u16> = ctx.heap.get_string(this_ref)?.encode_utf16().collect();
            let Ok(start_idx) = usize::try_from(start) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            if start_idx > haystack.len() {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            }
            let needle_u16: Vec<u16> = needle.encode_utf16().collect();
            let idx = utf16_index_of_subslice(&haystack, &needle_u16, start_idx);
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(idx))))
        }
        ("IndexOf", [ElementType::Char], ElementType::I4) => {
            let ch_raw = require_arg(args, 0)?.expect_i32("System.String::IndexOf(char)")?;
            let needle = u16::try_from(ch_raw & 0xFFFF).unwrap_or(0);
            let idx = ctx
                .heap
                .get_string(this_ref)?
                .encode_utf16()
                .position(|u| u == needle)
                .and_then(|pos| i32::try_from(pos).ok())
                .unwrap_or(-1);
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(idx))))
        }
        ("IndexOf", [ElementType::Char, ElementType::I4], ElementType::I4) => {
            let ch_raw = require_arg(args, 0)?.expect_i32("System.String::IndexOf(char, int)")?;
            let start = require_arg(args, 1)?.expect_i32("System.String::IndexOf(char, int)")?;
            let needle = u16::try_from(ch_raw & 0xFFFF).unwrap_or(0);
            let haystack: Vec<u16> = ctx.heap.get_string(this_ref)?.encode_utf16().collect();
            let Ok(start_idx) = usize::try_from(start) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            if start_idx > haystack.len() {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            }
            let idx = haystack[start_idx..]
                .iter()
                .position(|&u| u == needle)
                .and_then(|pos| i32::try_from(start_idx + pos).ok())
                .unwrap_or(-1);
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(idx))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

#[allow(clippy::too_many_lines)]
pub(crate) fn dispatch_static(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    match (method_name, sig.params.as_slice(), &sig.return_type) {
        (
            "Equals" | "op_Equality" | "op_Inequality",
            [ElementType::String, ElementType::String],
            ElementType::Boolean,
        ) => {
            let eq = match (require_arg(args, 0)?, require_arg(args, 1)?) {
                (CoreValue::Null, CoreValue::Null) => true,
                (CoreValue::ObjectRef(a), CoreValue::ObjectRef(b)) => {
                    ctx.heap.get_string(a)? == ctx.heap.get_string(b)?
                }
                (CoreValue::Null, CoreValue::ObjectRef(_))
                | (CoreValue::ObjectRef(_), CoreValue::Null) => false,
                (a, b) => {
                    return Err(ForgeError::runtime(
                        509,
                        format!(
                            "expected strings for System.String::{method_name}, found ({a}, {b})"
                        ),
                    ));
                }
            };
            let result = if method_name == "op_Inequality" {
                !eq
            } else {
                eq
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                result,
            )))))
        }
        ("IsNullOrEmpty", [ElementType::String], ElementType::Boolean) => {
            let empty = match require_arg(args, 0)? {
                CoreValue::Null => true,
                CoreValue::ObjectRef(r) => ctx.heap.get_string(r)?.is_empty(),
                other => {
                    return Err(ForgeError::runtime(
                        509,
                        format!("expected string or null for IsNullOrEmpty, found {other}"),
                    ));
                }
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                empty,
            )))))
        }
        ("IsNullOrWhiteSpace", [ElementType::String], ElementType::Boolean) => {
            let ws = match require_arg(args, 0)? {
                CoreValue::Null => true,
                CoreValue::ObjectRef(r) => ctx.heap.get_string(r)?.trim().is_empty(),
                other => {
                    return Err(ForgeError::runtime(
                        509,
                        format!("expected string or null for IsNullOrWhiteSpace, found {other}"),
                    ));
                }
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                ws,
            )))))
        }
        (
            "Concat",
            [ElementType::String, ElementType::String]
            | [
                ElementType::String,
                ElementType::String,
                ElementType::String,
            ]
            | [
                ElementType::String,
                ElementType::String,
                ElementType::String,
                ElementType::String,
            ],
            ElementType::String,
        ) => {
            if args.len() < sig.params.len() {
                let _ = require_arg(args, sig.params.len() - 1)?;
            }
            let mut combined = String::new();
            for &arg in args {
                combined.push_str(&extract_string_or_empty(ctx, arg, "System.String::Concat")?);
            }
            let roots = collect_roots(None, args);
            ctx.maybe_gc(&roots)?;
            let id = ctx.heap.alloc_string(combined)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(id))))
        }
        (
            "Concat",
            [ElementType::Object, ElementType::Object]
            | [
                ElementType::Object,
                ElementType::Object,
                ElementType::Object,
            ]
            | [
                ElementType::Object,
                ElementType::Object,
                ElementType::Object,
                ElementType::Object,
            ],
            ElementType::String,
        ) => {
            if args.len() < sig.params.len() {
                let _ = require_arg(args, sig.params.len() - 1)?;
            }
            let mut combined = String::new();
            for &arg in args {
                combined.push_str(&format_core_value_to_string(ctx, arg)?);
            }
            let roots = collect_roots(None, args);
            ctx.maybe_gc(&roots)?;
            let id = ctx.heap.alloc_string(combined)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(id))))
        }
        ("Concat", [ElementType::SzArray(inner)], ElementType::String)
            if matches!(**inner, ElementType::String | ElementType::Object) =>
        {
            let mut combined = String::new();
            if let CoreValue::ObjectRef(arr_ref) = require_arg(args, 0)? {
                let (_, len) = ctx.heap.array_info(arr_ref)?;
                for idx in 0..len {
                    let (_, elem) = ctx.heap.get_array_element(arr_ref, idx)?;
                    match elem {
                        ManagedValue::Null => {}
                        ManagedValue::Object(obj_ref) => {
                            if **inner == ElementType::String {
                                combined.push_str(ctx.heap.get_string(obj_ref)?);
                            } else {
                                combined.push_str(&format_core_value_to_string(
                                    ctx,
                                    CoreValue::ObjectRef(obj_ref),
                                )?);
                            }
                        }
                        other => {
                            combined.push_str(&format_core_value_to_string(
                                ctx,
                                CoreValue::from_managed(other),
                            )?);
                        }
                    }
                }
            }
            let roots = collect_roots(None, args);
            ctx.maybe_gc(&roots)?;
            let id = ctx.heap.alloc_string(combined)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(id))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}
