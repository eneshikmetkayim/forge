//! Symbolic `System.Enum` formatting, parsing, and reflection intrinsics matching
//! `.NET 10 LTS` (`ToString`, `Parse`, `TryParse`, `GetNames`, `GetName`, `IsDefined`,
//! `GetValues`, `HasFlag`, `GetUnderlyingType`, `Format`).

use forge_cts::EnumParseError;
use forge_eh::BuiltInExceptionKind;
use forge_foundation::{ForgeError, Result};
use forge_gc::{ArrayElementKind, HeapObject, ManagedValue, TypeId};
use forge_metadata::{ElementType, MethodSig};
use forge_reflection::ReflectionRegistry;

use crate::reflection::runtime_type_for_id;
use crate::{CoreLibContext, CoreLibOutcome, CoreValue, collect_roots, require_arg};

/// Dispatches non-generic static methods on `System.Enum` (`Parse`, `TryParse`, `GetNames`,
/// `GetName`, `IsDefined`, `GetValues`, `GetUnderlyingType`, `Format`).
///
/// # Errors
///
/// Returns a [`ForgeError`] if argument types mismatch or heap allocation fails.
#[allow(clippy::too_many_lines)]
pub fn dispatch_enum_static(
    ctx: &mut CoreLibContext<'_>,
    reflection: &ReflectionRegistry,
    method_name: &str,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(None, args);
    match (method_name, sig.params.as_slice()) {
        ("Parse", [ElementType::Class(_), ElementType::String]) => {
            let Some(enum_ty) = extract_enum_type_arg(ctx, require_arg(args, 0)?)? else {
                return Ok(invalid_enum_type_outcome(require_arg(args, 0)?));
            };
            let text = match require_arg(args, 1)? {
                CoreValue::Null => {
                    return Ok(CoreLibOutcome::throw_with_message(
                        BuiltInExceptionKind::ArgumentNullException,
                        "Value cannot be null. (Parameter 'value')",
                    ));
                }
                CoreValue::ObjectRef(s) => ctx.heap.get_string(s)?.to_owned(),
                other => {
                    return Err(ForgeError::runtime(
                        509,
                        format!("Enum.Parse expected string value, found {other}"),
                    ));
                }
            };
            parse_and_box_enum(ctx, enum_ty, &text, false, &roots)
        }
        (
            "Parse",
            [
                ElementType::Class(_),
                ElementType::String,
                ElementType::Boolean,
            ],
        ) => {
            let Some(enum_ty) = extract_enum_type_arg(ctx, require_arg(args, 0)?)? else {
                return Ok(invalid_enum_type_outcome(require_arg(args, 0)?));
            };
            let text = match require_arg(args, 1)? {
                CoreValue::Null => {
                    return Ok(CoreLibOutcome::throw_with_message(
                        BuiltInExceptionKind::ArgumentNullException,
                        "Value cannot be null. (Parameter 'value')",
                    ));
                }
                CoreValue::ObjectRef(s) => ctx.heap.get_string(s)?.to_owned(),
                other => {
                    return Err(ForgeError::runtime(
                        509,
                        format!("Enum.Parse expected string value, found {other}"),
                    ));
                }
            };
            let ignore_case = require_arg(args, 2)?.expect_i32("Enum.Parse ignoreCase")? != 0;
            parse_and_box_enum(ctx, enum_ty, &text, ignore_case, &roots)
        }
        (
            "TryParse",
            [
                ElementType::Class(_),
                ElementType::String,
                ElementType::ByRef(_),
            ],
        ) => {
            let Some(enum_ty) = extract_enum_type_arg(ctx, require_arg(args, 0)?)? else {
                return Ok(invalid_enum_type_outcome(require_arg(args, 0)?));
            };
            let out_target = require_arg(args, 2)?.expect_byref("Enum.TryParse out result")?;
            let CoreValue::ObjectRef(s) = require_arg(args, 1)? else {
                ctx.store_byref(out_target, CoreValue::Null)?;
                return Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(0))));
            };
            let text = ctx.heap.get_string(s)?.to_owned();
            try_parse_and_box_enum(ctx, enum_ty, &text, false, out_target, &roots)
        }
        (
            "TryParse",
            [
                ElementType::Class(_),
                ElementType::String,
                ElementType::Boolean,
                ElementType::ByRef(_),
            ],
        ) => {
            let Some(enum_ty) = extract_enum_type_arg(ctx, require_arg(args, 0)?)? else {
                return Ok(invalid_enum_type_outcome(require_arg(args, 0)?));
            };
            let ignore_case = require_arg(args, 2)?.expect_i32("Enum.TryParse ignoreCase")? != 0;
            let out_target = require_arg(args, 3)?.expect_byref("Enum.TryParse out result")?;
            let CoreValue::ObjectRef(s) = require_arg(args, 1)? else {
                ctx.store_byref(out_target, CoreValue::Null)?;
                return Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(0))));
            };
            let text = ctx.heap.get_string(s)?.to_owned();
            try_parse_and_box_enum(ctx, enum_ty, &text, ignore_case, out_target, &roots)
        }
        ("GetNames", [ElementType::Class(_)]) => {
            let Some(enum_ty) = extract_enum_type_arg(ctx, require_arg(args, 0)?)? else {
                return Ok(invalid_enum_type_outcome(require_arg(args, 0)?));
            };
            alloc_enum_names_array(ctx, enum_ty, &roots)
        }
        ("GetName", [ElementType::Class(_), ElementType::Object]) => {
            let Some(enum_ty) = extract_enum_type_arg(ctx, require_arg(args, 0)?)? else {
                return Ok(invalid_enum_type_outcome(require_arg(args, 0)?));
            };
            let val_arg = require_arg(args, 1)?;
            if val_arg == CoreValue::Null {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentNullException,
                    "Value cannot be null. (Parameter 'value')",
                ));
            }
            let Some(raw) = extract_enum_or_int_value(ctx, val_arg)? else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentException,
                    "The value passed in must be an enum base or an underlying type for an enum.",
                ));
            };
            if let Some(name) = ctx.types.enum_member_name(enum_ty, raw).map(str::to_owned) {
                ctx.maybe_gc(&roots)?;
                let s = ctx.heap.alloc_string(name)?;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(s))))
            } else {
                Ok(CoreLibOutcome::Returned(Some(CoreValue::Null)))
            }
        }
        ("IsDefined", [ElementType::Class(_), ElementType::Object]) => {
            let Some(enum_ty) = extract_enum_type_arg(ctx, require_arg(args, 0)?)? else {
                return Ok(invalid_enum_type_outcome(require_arg(args, 0)?));
            };
            let val_arg = require_arg(args, 1)?;
            if val_arg == CoreValue::Null {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentNullException,
                    "Value cannot be null. (Parameter 'value')",
                ));
            }
            if let CoreValue::ObjectRef(r) = val_arg
                && let Ok(HeapObject::String(s)) = ctx.heap.get(r)
            {
                let defined = ctx
                    .types
                    .get(enum_ty)
                    .is_ok_and(|d| d.enum_members.iter().any(|(name, _)| name == s));
                return Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                    defined,
                )))));
            }
            let Some(raw) = extract_enum_or_int_value(ctx, val_arg)? else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentException,
                    "Object must be the same type as the enum.",
                ));
            };
            let defined = ctx.types.is_enum_value_defined(enum_ty, raw);
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                defined,
            )))))
        }
        ("GetValues", [ElementType::Class(_)]) => {
            let Some(enum_ty) = extract_enum_type_arg(ctx, require_arg(args, 0)?)? else {
                return Ok(invalid_enum_type_outcome(require_arg(args, 0)?));
            };
            let members: Vec<i64> = ctx
                .types
                .enum_sorted_members(enum_ty)
                .into_iter()
                .map(|(_, v)| v)
                .collect();
            let underlying = enum_underlying_type(ctx, enum_ty);
            ctx.maybe_gc(&roots)?;
            let mut elems = Vec::with_capacity(members.len());
            for val in members {
                let mv = enum_i64_to_managed(val, &underlying);
                let boxed = ctx.heap.alloc_boxed(enum_ty, mv)?;
                elems.push(ManagedValue::Object(boxed));
            }
            let arr = ctx
                .heap
                .alloc_array_with_elements(ArrayElementKind::Object(enum_ty), elems)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(arr))))
        }
        ("GetUnderlyingType", [ElementType::Class(_)]) => {
            let Some(enum_ty) = extract_enum_type_arg(ctx, require_arg(args, 0)?)? else {
                return Ok(invalid_enum_type_outcome(require_arg(args, 0)?));
            };
            let underlying_tid = match enum_underlying_type(ctx, enum_ty) {
                ElementType::I1 => TypeId::SBYTE,
                ElementType::U1 => TypeId::BYTE,
                ElementType::I2 => TypeId::INT16,
                ElementType::U2 => TypeId::UINT16,
                ElementType::U4 => TypeId::UINT32,
                ElementType::I8 => TypeId::INT64,
                ElementType::U8 => TypeId::UINT64,
                _ => TypeId::INT32,
            };
            ctx.maybe_gc(&roots)?;
            let rt = runtime_type_for_id(ctx, reflection, underlying_tid)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(rt))))
        }
        (
            "Format",
            [
                ElementType::Class(_),
                ElementType::Object,
                ElementType::String,
            ],
        ) => {
            let Some(enum_ty) = extract_enum_type_arg(ctx, require_arg(args, 0)?)? else {
                return Ok(invalid_enum_type_outcome(require_arg(args, 0)?));
            };
            let val_arg = require_arg(args, 1)?;
            if val_arg == CoreValue::Null {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentNullException,
                    "Value cannot be null. (Parameter 'value')",
                ));
            }
            let fmt = match require_arg(args, 2)? {
                CoreValue::Null => {
                    return Ok(CoreLibOutcome::throw_with_message(
                        BuiltInExceptionKind::ArgumentNullException,
                        "Value cannot be null. (Parameter 'format')",
                    ));
                }
                CoreValue::ObjectRef(s) => ctx.heap.get_string(s)?.to_owned(),
                _ => String::new(),
            };
            let Some(raw) = extract_enum_or_int_value(ctx, val_arg)? else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentException,
                ));
            };
            let formatted = ctx
                .types
                .format_enum_value_with_spec(enum_ty, raw, Some(&fmt));
            ctx.maybe_gc(&roots)?;
            let s = ctx.heap.alloc_string(formatted)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(s))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

/// Dispatches generic static methods on `System.Enum` (`Parse<TEnum>`, `TryParse<TEnum>`,
/// `GetNames<TEnum>`, `GetName<TEnum>`, `IsDefined<TEnum>`, `GetValues<TEnum>`).
///
/// # Errors
///
/// Returns a [`ForgeError`] if argument types mismatch or heap allocation fails.
#[allow(clippy::too_many_lines)]
pub fn dispatch_enum_generic_static(
    ctx: &mut CoreLibContext<'_>,
    enum_ty: TypeId,
    method_name: &str,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(None, args);
    let underlying = enum_underlying_type(ctx, enum_ty);
    match (method_name, sig.params.as_slice()) {
        ("Parse", [ElementType::String]) => {
            let text = match require_arg(args, 0)? {
                CoreValue::Null => {
                    return Ok(CoreLibOutcome::throw_with_message(
                        BuiltInExceptionKind::ArgumentNullException,
                        "Value cannot be null. (Parameter 'value')",
                    ));
                }
                CoreValue::ObjectRef(s) => ctx.heap.get_string(s)?.to_owned(),
                other => {
                    return Err(ForgeError::runtime(
                        509,
                        format!("Enum.Parse<TEnum> expected string, found {other}"),
                    ));
                }
            };
            Ok(parse_unboxed_enum(ctx, enum_ty, &underlying, &text, false))
        }
        ("Parse", [ElementType::String, ElementType::Boolean]) => {
            let text = match require_arg(args, 0)? {
                CoreValue::Null => {
                    return Ok(CoreLibOutcome::throw_with_message(
                        BuiltInExceptionKind::ArgumentNullException,
                        "Value cannot be null. (Parameter 'value')",
                    ));
                }
                CoreValue::ObjectRef(s) => ctx.heap.get_string(s)?.to_owned(),
                other => {
                    return Err(ForgeError::runtime(
                        509,
                        format!("Enum.Parse<TEnum> expected string, found {other}"),
                    ));
                }
            };
            let ignore_case =
                require_arg(args, 1)?.expect_i32("Enum.Parse<TEnum> ignoreCase")? != 0;
            Ok(parse_unboxed_enum(
                ctx,
                enum_ty,
                &underlying,
                &text,
                ignore_case,
            ))
        }
        ("TryParse", [ElementType::String, ElementType::ByRef(_)]) => {
            let out_target =
                require_arg(args, 1)?.expect_byref("Enum.TryParse<TEnum> out result")?;
            let CoreValue::ObjectRef(s) = require_arg(args, 0)? else {
                ctx.store_byref(out_target, enum_i64_to_core_value(0, &underlying))?;
                return Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(0))));
            };
            let text = ctx.heap.get_string(s)?.to_owned();
            try_parse_unboxed_enum(ctx, enum_ty, &underlying, &text, false, out_target)
        }
        (
            "TryParse",
            [
                ElementType::String,
                ElementType::Boolean,
                ElementType::ByRef(_),
            ],
        ) => {
            let ignore_case =
                require_arg(args, 1)?.expect_i32("Enum.TryParse<TEnum> ignoreCase")? != 0;
            let out_target =
                require_arg(args, 2)?.expect_byref("Enum.TryParse<TEnum> out result")?;
            let CoreValue::ObjectRef(s) = require_arg(args, 0)? else {
                ctx.store_byref(out_target, enum_i64_to_core_value(0, &underlying))?;
                return Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(0))));
            };
            let text = ctx.heap.get_string(s)?.to_owned();
            try_parse_unboxed_enum(ctx, enum_ty, &underlying, &text, ignore_case, out_target)
        }
        ("GetNames", []) => alloc_enum_names_array(ctx, enum_ty, &roots),
        ("GetName", [_]) => {
            let raw = core_value_to_enum_i64(require_arg(args, 0)?)?;
            if let Some(name) = ctx.types.enum_member_name(enum_ty, raw).map(str::to_owned) {
                ctx.maybe_gc(&roots)?;
                let s = ctx.heap.alloc_string(name)?;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(s))))
            } else {
                Ok(CoreLibOutcome::Returned(Some(CoreValue::Null)))
            }
        }
        ("IsDefined", [_]) => {
            let raw = core_value_to_enum_i64(require_arg(args, 0)?)?;
            let defined = ctx.types.is_enum_value_defined(enum_ty, raw);
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                defined,
            )))))
        }
        ("GetValues", []) => {
            let members: Vec<i64> = ctx
                .types
                .enum_sorted_members(enum_ty)
                .into_iter()
                .map(|(_, v)| v)
                .collect();
            let elem_kind = match underlying {
                ElementType::I8 | ElementType::U8 => ArrayElementKind::I64,
                _ => ArrayElementKind::I32,
            };
            let elems: Vec<ManagedValue> = members
                .into_iter()
                .map(|v| enum_i64_to_managed(v, &underlying))
                .collect();
            ctx.maybe_gc(&roots)?;
            let arr = ctx.heap.alloc_array_with_elements(elem_kind, elems)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(arr))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

/// Dispatches instance methods on `System.Enum` (`ToString`, `HasFlag`, `Equals`, `GetHashCode`,
/// `CompareTo`).
///
/// # Errors
///
/// Returns a [`ForgeError`] if receiver or argument types mismatch or heap access fails.
#[allow(clippy::too_many_lines)]
pub fn dispatch_enum_instance(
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
    let CoreValue::ObjectRef(recv_ref) = raw else {
        if raw == CoreValue::Null {
            return Ok(CoreLibOutcome::throw(
                BuiltInExceptionKind::NullReferenceException,
            ));
        }
        return Ok(CoreLibOutcome::NotHandled);
    };
    let (enum_ty, boxed_val) = match ctx.heap.get(recv_ref)? {
        HeapObject::Boxed { type_id, value } => (*type_id, *value),
        _ => return Ok(CoreLibOutcome::NotHandled),
    };
    let recv_i64 = managed_to_i64(boxed_val);
    let roots = collect_roots(Some(receiver), args);

    match (method_name, sig.params.as_slice()) {
        ("ToString", []) => {
            let text = ctx.types.format_enum_value(enum_ty, recv_i64);
            ctx.maybe_gc(&roots)?;
            let s = ctx.heap.alloc_string(text)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(s))))
        }
        ("ToString", [ElementType::String]) => {
            let fmt = match require_arg(args, 0)? {
                CoreValue::ObjectRef(s) => Some(ctx.heap.get_string(s)?.to_owned()),
                _ => None,
            };
            let text = ctx
                .types
                .format_enum_value_with_spec(enum_ty, recv_i64, fmt.as_deref());
            ctx.maybe_gc(&roots)?;
            let s = ctx.heap.alloc_string(text)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(s))))
        }
        ("HasFlag", [_]) => {
            let flag_arg = require_arg(args, 0)?;
            let CoreValue::ObjectRef(flag_ref) = flag_arg else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentNullException,
                    "Value cannot be null. (Parameter 'flag')",
                ));
            };
            let (flag_ty, flag_val) = match ctx.heap.get(flag_ref)? {
                HeapObject::Boxed { type_id, value } => (*type_id, *value),
                _ => {
                    return Ok(CoreLibOutcome::throw(
                        BuiltInExceptionKind::ArgumentException,
                    ));
                }
            };
            if flag_ty != enum_ty {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentException,
                    "Enum type mismatch in HasFlag.",
                ));
            }
            let flag_bits = managed_to_i64(flag_val).cast_unsigned();
            let recv_bits = recv_i64.cast_unsigned();
            let has = (recv_bits & flag_bits) == flag_bits;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                has,
            )))))
        }
        ("Equals", [ElementType::Object]) => {
            let eq = match require_arg(args, 0)? {
                CoreValue::ObjectRef(other_ref) => match ctx.heap.get(other_ref)? {
                    HeapObject::Boxed { type_id, value } => {
                        *type_id == enum_ty && *value == boxed_val
                    }
                    _ => false,
                },
                _ => false,
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                eq,
            )))))
        }
        ("GetHashCode", []) => {
            let h = crate::object::managed_value_hash_code(ctx.heap, ctx.types, boxed_val);
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(h))))
        }
        ("CompareTo", [ElementType::Object]) => {
            let other = require_arg(args, 0)?;
            if other == CoreValue::Null {
                return Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(1))));
            }
            let CoreValue::ObjectRef(other_ref) = other else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentException,
                ));
            };
            let (other_ty, other_val) = match ctx.heap.get(other_ref)? {
                HeapObject::Boxed { type_id, value } => (*type_id, *value),
                _ => {
                    return Ok(CoreLibOutcome::throw(
                        BuiltInExceptionKind::ArgumentException,
                    ));
                }
            };
            if other_ty != enum_ty {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentException,
                ));
            }
            let other_i64 = managed_to_i64(other_val);
            let cmp = match recv_i64.cmp(&other_i64) {
                core::cmp::Ordering::Less => -1,
                core::cmp::Ordering::Equal => 0,
                core::cmp::Ordering::Greater => 1,
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(cmp))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

fn extract_enum_type_arg(ctx: &CoreLibContext<'_>, arg: CoreValue) -> Result<Option<TypeId>> {
    let CoreValue::ObjectRef(r) = arg else {
        return Ok(None);
    };
    let (tid, _) = ctx.heap.runtime_type_info(r)?;
    if ctx
        .types
        .get(tid)
        .is_ok_and(forge_cts::TypeDescriptor::is_enum)
    {
        Ok(Some(tid))
    } else {
        Ok(None)
    }
}

fn invalid_enum_type_outcome(arg: CoreValue) -> CoreLibOutcome {
    if arg == CoreValue::Null {
        CoreLibOutcome::throw_with_message(
            BuiltInExceptionKind::ArgumentNullException,
            "Value cannot be null. (Parameter 'enumType')",
        )
    } else {
        CoreLibOutcome::throw_with_message(
            BuiltInExceptionKind::ArgumentException,
            "Type provided must be an Enum.",
        )
    }
}

fn enum_underlying_type(ctx: &CoreLibContext<'_>, enum_ty: TypeId) -> ElementType {
    ctx.types
        .get(enum_ty)
        .ok()
        .and_then(|d| d.enum_underlying_type.clone())
        .unwrap_or(ElementType::I4)
}

#[allow(clippy::cast_possible_truncation)]
const fn enum_i64_to_managed(val: i64, underlying: &ElementType) -> ManagedValue {
    match underlying {
        ElementType::I8 | ElementType::U8 => ManagedValue::I64(val),
        _ => ManagedValue::I32(val as i32),
    }
}

#[allow(clippy::cast_possible_truncation)]
const fn enum_i64_to_core_value(val: i64, underlying: &ElementType) -> CoreValue {
    match underlying {
        ElementType::I8 | ElementType::U8 => CoreValue::I64(val),
        _ => CoreValue::I32(val as i32),
    }
}

const fn managed_to_i64(val: ManagedValue) -> i64 {
    match val {
        ManagedValue::I32(v) => v as i64,
        ManagedValue::I64(v) => v,
        ManagedValue::Bool(b) => b as i64,
        _ => 0,
    }
}

fn core_value_to_enum_i64(val: CoreValue) -> Result<i64> {
    match val {
        CoreValue::I32(v) => Ok(i64::from(v)),
        CoreValue::I64(v) => Ok(v),
        other => Err(ForgeError::runtime(
            509,
            format!("expected enum integer value, found {other}"),
        )),
    }
}

fn extract_enum_or_int_value(ctx: &CoreLibContext<'_>, val: CoreValue) -> Result<Option<i64>> {
    match val {
        CoreValue::I32(v) => Ok(Some(i64::from(v))),
        CoreValue::I64(v) => Ok(Some(v)),
        CoreValue::ObjectRef(r) => match ctx.heap.get(r)? {
            HeapObject::Boxed { value, .. } => match *value {
                ManagedValue::I32(v) => Ok(Some(i64::from(v))),
                ManagedValue::I64(v) => Ok(Some(v)),
                _ => Ok(None),
            },
            _ => Ok(None),
        },
        _ => Ok(None),
    }
}

fn parse_and_box_enum(
    ctx: &mut CoreLibContext<'_>,
    enum_ty: TypeId,
    text: &str,
    ignore_case: bool,
    roots: &[forge_gc::GcRef],
) -> Result<CoreLibOutcome> {
    match ctx.types.parse_enum_value(enum_ty, text, ignore_case) {
        Ok(val) => {
            let underlying = enum_underlying_type(ctx, enum_ty);
            let mv = enum_i64_to_managed(val, &underlying);
            ctx.maybe_gc(roots)?;
            let boxed = ctx.heap.alloc_boxed(enum_ty, mv)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(boxed))))
        }
        Err(EnumParseError::Overflow) => Ok(CoreLibOutcome::throw_with_message(
            BuiltInExceptionKind::OverflowException,
            format!("Value '{text}' was either too large or too small for the enum."),
        )),
        Err(EnumParseError::Empty | EnumParseError::InvalidValue) => {
            Ok(CoreLibOutcome::throw_with_message(
                BuiltInExceptionKind::ArgumentException,
                format!("Requested value '{text}' was not found."),
            ))
        }
    }
}

fn try_parse_and_box_enum(
    ctx: &mut CoreLibContext<'_>,
    enum_ty: TypeId,
    text: &str,
    ignore_case: bool,
    out_target: crate::ByRefTarget,
    roots: &[forge_gc::GcRef],
) -> Result<CoreLibOutcome> {
    if let Ok(val) = ctx.types.parse_enum_value(enum_ty, text, ignore_case) {
        let underlying = enum_underlying_type(ctx, enum_ty);
        let mv = enum_i64_to_managed(val, &underlying);
        ctx.maybe_gc(roots)?;
        let boxed = ctx.heap.alloc_boxed(enum_ty, mv)?;
        ctx.store_byref(out_target, CoreValue::ObjectRef(boxed))?;
        Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(1))))
    } else {
        ctx.store_byref(out_target, CoreValue::Null)?;
        Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(0))))
    }
}

fn parse_unboxed_enum(
    ctx: &CoreLibContext<'_>,
    enum_ty: TypeId,
    underlying: &ElementType,
    text: &str,
    ignore_case: bool,
) -> CoreLibOutcome {
    match ctx.types.parse_enum_value(enum_ty, text, ignore_case) {
        Ok(val) => CoreLibOutcome::Returned(Some(enum_i64_to_core_value(val, underlying))),
        Err(EnumParseError::Overflow) => CoreLibOutcome::throw_with_message(
            BuiltInExceptionKind::OverflowException,
            format!("Value '{text}' was either too large or too small for the enum."),
        ),
        Err(EnumParseError::Empty | EnumParseError::InvalidValue) => {
            CoreLibOutcome::throw_with_message(
                BuiltInExceptionKind::ArgumentException,
                format!("Requested value '{text}' was not found."),
            )
        }
    }
}

fn try_parse_unboxed_enum(
    ctx: &mut CoreLibContext<'_>,
    enum_ty: TypeId,
    underlying: &ElementType,
    text: &str,
    ignore_case: bool,
    out_target: crate::ByRefTarget,
) -> Result<CoreLibOutcome> {
    if let Ok(val) = ctx.types.parse_enum_value(enum_ty, text, ignore_case) {
        ctx.store_byref(out_target, enum_i64_to_core_value(val, underlying))?;
        Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(1))))
    } else {
        ctx.store_byref(out_target, enum_i64_to_core_value(0, underlying))?;
        Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(0))))
    }
}

fn alloc_enum_names_array(
    ctx: &mut CoreLibContext<'_>,
    enum_ty: TypeId,
    roots: &[forge_gc::GcRef],
) -> Result<CoreLibOutcome> {
    let names: Vec<String> = ctx
        .types
        .enum_sorted_members(enum_ty)
        .into_iter()
        .map(|(n, _)| n.to_owned())
        .collect();
    ctx.maybe_gc(roots)?;
    let mut elems = Vec::with_capacity(names.len());
    for name in names {
        let s = ctx.heap.alloc_string(name)?;
        elems.push(ManagedValue::Object(s));
    }
    let arr = ctx
        .heap
        .alloc_array_with_elements(ArrayElementKind::String, elems)?;
    Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(arr))))
}
