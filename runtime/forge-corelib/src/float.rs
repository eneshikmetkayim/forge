//! `System.Single`, `System.Double`, and `System.BitConverter` intrinsics plus
//! `.NET 10` invariant floating-point formatting.

use forge_foundation::{ForgeError, Result};
use forge_metadata::{ElementType, MethodSig};

use crate::{CoreLibContext, CoreLibOutcome, CoreValue, require_arg};

/// Formats an IEEE-754 `f32` using `.NET 10` invariant formatting (`"NaN"`, `"Infinity"`,
/// `"-Infinity"`, `"-0"`, `"0"`, shortest round-trip decimal).
pub fn format_f32_invariant(v: f32) -> String {
    if v.is_nan() {
        return String::from("NaN");
    }
    if v.is_infinite() {
        return if v.is_sign_positive() {
            String::from("Infinity")
        } else {
            String::from("-Infinity")
        };
    }
    if v == 0.0 {
        return if v.is_sign_negative() {
            String::from("-0")
        } else {
            String::from("0")
        };
    }
    v.to_string()
}

/// Formats an IEEE-754 `f64` using `.NET 10` invariant formatting (`"NaN"`, `"Infinity"`,
/// `"-Infinity"`, `"-0"`, `"0"`, shortest round-trip decimal).
pub fn format_f64_invariant(v: f64) -> String {
    if v.is_nan() {
        return String::from("NaN");
    }
    if v.is_infinite() {
        return if v.is_sign_positive() {
            String::from("Infinity")
        } else {
            String::from("-Infinity")
        };
    }
    if v == 0.0 {
        return if v.is_sign_negative() {
            String::from("-0")
        } else {
            String::from("0")
        };
    }
    v.to_string()
}

pub(crate) fn dispatch_single_static(
    method_name: &str,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    match (method_name, sig.params.as_slice(), &sig.return_type) {
        ("IsNaN", [ElementType::R4], ElementType::Boolean) => {
            let v = require_arg(args, 0)?.expect_f32("System.Single::IsNaN(float)")?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                v.is_nan(),
            )))))
        }
        ("IsInfinity", [ElementType::R4], ElementType::Boolean) => {
            let v = require_arg(args, 0)?.expect_f32("System.Single::IsInfinity(float)")?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                v.is_infinite(),
            )))))
        }
        ("IsPositiveInfinity", [ElementType::R4], ElementType::Boolean) => {
            let v = require_arg(args, 0)?.expect_f32("System.Single::IsPositiveInfinity(float)")?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                v.is_infinite() && v.is_sign_positive(),
            )))))
        }
        ("IsNegativeInfinity", [ElementType::R4], ElementType::Boolean) => {
            let v = require_arg(args, 0)?.expect_f32("System.Single::IsNegativeInfinity(float)")?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                v.is_infinite() && v.is_sign_negative(),
            )))))
        }
        ("IsFinite", [ElementType::R4], ElementType::Boolean) => {
            let v = require_arg(args, 0)?.expect_f32("System.Single::IsFinite(float)")?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                v.is_finite(),
            )))))
        }
        ("IsNegative", [ElementType::R4], ElementType::Boolean) => {
            let v = require_arg(args, 0)?.expect_f32("System.Single::IsNegative(float)")?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                v.is_sign_negative(),
            )))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

pub(crate) fn dispatch_double_static(
    method_name: &str,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    match (method_name, sig.params.as_slice(), &sig.return_type) {
        ("IsNaN", [ElementType::R8], ElementType::Boolean) => {
            let v = require_arg(args, 0)?.expect_f64("System.Double::IsNaN(double)")?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                v.is_nan(),
            )))))
        }
        ("IsInfinity", [ElementType::R8], ElementType::Boolean) => {
            let v = require_arg(args, 0)?.expect_f64("System.Double::IsInfinity(double)")?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                v.is_infinite(),
            )))))
        }
        ("IsPositiveInfinity", [ElementType::R8], ElementType::Boolean) => {
            let v =
                require_arg(args, 0)?.expect_f64("System.Double::IsPositiveInfinity(double)")?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                v.is_infinite() && v.is_sign_positive(),
            )))))
        }
        ("IsNegativeInfinity", [ElementType::R8], ElementType::Boolean) => {
            let v =
                require_arg(args, 0)?.expect_f64("System.Double::IsNegativeInfinity(double)")?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                v.is_infinite() && v.is_sign_negative(),
            )))))
        }
        ("IsFinite", [ElementType::R8], ElementType::Boolean) => {
            let v = require_arg(args, 0)?.expect_f64("System.Double::IsFinite(double)")?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                v.is_finite(),
            )))))
        }
        ("IsNegative", [ElementType::R8], ElementType::Boolean) => {
            let v = require_arg(args, 0)?.expect_f64("System.Double::IsNegative(double)")?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                v.is_sign_negative(),
            )))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

pub(crate) fn dispatch_bit_converter_static(
    method_name: &str,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    match (method_name, sig.params.as_slice(), &sig.return_type) {
        ("DoubleToInt64Bits", [ElementType::R8], ElementType::I8)
        | ("DoubleToUInt64Bits", [ElementType::R8], ElementType::U8) => {
            let v = require_arg(args, 0)?.expect_f64("System.BitConverter::DoubleToInt64Bits")?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I64(
                v.to_bits().cast_signed(),
            ))))
        }
        ("Int64BitsToDouble", [ElementType::I8], ElementType::R8)
        | ("UInt64BitsToDouble", [ElementType::U8], ElementType::R8) => {
            let v = require_arg(args, 0)?.expect_i64("System.BitConverter::Int64BitsToDouble")?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::F64(
                v.cast_unsigned(),
            ))))
        }
        ("SingleToInt32Bits", [ElementType::R4], ElementType::I4)
        | ("SingleToUInt32Bits", [ElementType::R4], ElementType::U4) => {
            let v = require_arg(args, 0)?.expect_f32("System.BitConverter::SingleToInt32Bits")?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(
                v.to_bits().cast_signed(),
            ))))
        }
        ("Int32BitsToSingle", [ElementType::I4], ElementType::R4)
        | ("UInt32BitsToSingle", [ElementType::U4], ElementType::R4) => {
            let v = require_arg(args, 0)?.expect_i32("System.BitConverter::Int32BitsToSingle")?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::F32(
                v.cast_unsigned(),
            ))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

#[allow(clippy::too_many_lines)]
pub(crate) fn dispatch_float_instance(
    ctx: &mut CoreLibContext<'_>,
    type_name: &str,
    method_name: &str,
    sig: &MethodSig,
    receiver: CoreValue,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let raw = match receiver {
        CoreValue::ByRef(target) => ctx.load_byref(target)?,
        other => other,
    };

    match (
        type_name,
        method_name,
        sig.params.as_slice(),
        &sig.return_type,
    ) {
        ("Single", "ToString", [], ElementType::String) => {
            let v = raw.expect_f32("System.Single::ToString")?;
            ctx.maybe_gc(&[])?;
            let str_ref = ctx.heap.alloc_string(format_f32_invariant(v))?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                str_ref,
            ))))
        }
        (
            "Single",
            "ToString",
            [ElementType::String | ElementType::Class(_)]
            | [ElementType::String, ElementType::Class(_)],
            ElementType::String,
        ) => {
            let fmt = if sig.params.first() == Some(&ElementType::String) {
                match args.first().copied() {
                    Some(CoreValue::ObjectRef(s)) => Some(ctx.heap.get_string(s)?.to_owned()),
                    _ => None,
                }
            } else {
                None
            };
            let text = crate::interpolated::format_value_with_spec(
                ctx,
                raw,
                Some(&ElementType::R4),
                fmt.as_deref(),
            )?;
            let roots = crate::collect_roots(Some(receiver), args);
            ctx.maybe_gc(&roots)?;
            let str_ref = ctx.heap.alloc_string(text)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                str_ref,
            ))))
        }
        ("Double", "ToString", [], ElementType::String) => {
            let v = raw.expect_f64("System.Double::ToString")?;
            ctx.maybe_gc(&[])?;
            let str_ref = ctx.heap.alloc_string(format_f64_invariant(v))?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                str_ref,
            ))))
        }
        (
            "Double",
            "ToString",
            [ElementType::String | ElementType::Class(_)]
            | [ElementType::String, ElementType::Class(_)],
            ElementType::String,
        ) => {
            let fmt = if sig.params.first() == Some(&ElementType::String) {
                match args.first().copied() {
                    Some(CoreValue::ObjectRef(s)) => Some(ctx.heap.get_string(s)?.to_owned()),
                    _ => None,
                }
            } else {
                None
            };
            let text = crate::interpolated::format_value_with_spec(
                ctx,
                raw,
                Some(&ElementType::R8),
                fmt.as_deref(),
            )?;
            let roots = crate::collect_roots(Some(receiver), args);
            ctx.maybe_gc(&roots)?;
            let str_ref = ctx.heap.alloc_string(text)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                str_ref,
            ))))
        }
        ("Single", "Equals", [ElementType::R4], ElementType::Boolean) => {
            let a = raw.expect_f32("System.Single::Equals(float)")?;
            let b = require_arg(args, 0)?.expect_f32("System.Single::Equals(float)")?;
            #[allow(clippy::float_cmp)]
            let eq = (a.is_nan() && b.is_nan()) || a == b;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                eq,
            )))))
        }
        ("Double", "Equals", [ElementType::R8], ElementType::Boolean) => {
            let a = raw.expect_f64("System.Double::Equals(double)")?;
            let b = require_arg(args, 0)?.expect_f64("System.Double::Equals(double)")?;
            #[allow(clippy::float_cmp)]
            let eq = (a.is_nan() && b.is_nan()) || a == b;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                eq,
            )))))
        }
        ("Single" | "Double", "ToString", _, _) => Err(ForgeError::runtime(
            509,
            format!("unsupported System.{type_name}::ToString overload"),
        )),
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}
