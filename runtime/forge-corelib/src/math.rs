//! `System.Math` and `System.MathF` integer and IEEE-754 floating-point intrinsics.

use forge_eh::BuiltInExceptionKind;
use forge_foundation::Result;
use forge_gc::{ManagedValue, TypeId};
use forge_metadata::{ElementType, MethodSig};

use crate::{CoreLibContext, CoreLibOutcome, CoreValue, require_arg};

/// `.NET 10` `Math.Min(double, double)` semantics: propagates exact `NaN` bits (`a` then `b`)
/// and orders `-0.0 < +0.0` (IEEE 754-2019 `minimum`).
fn dotnet_min_f64(a: f64, b: f64) -> f64 {
    if a.is_nan() {
        return a;
    }
    if b.is_nan() {
        return b;
    }
    if a == 0.0 && b == 0.0 {
        return if a.is_sign_negative() { a } else { b };
    }
    if a < b { a } else { b }
}

/// `.NET 10` `Math.Max(double, double)` semantics: propagates exact `NaN` bits (`a` then `b`)
/// and orders `+0.0 > -0.0` (IEEE 754-2019 `maximum`).
fn dotnet_max_f64(a: f64, b: f64) -> f64 {
    if a.is_nan() {
        return a;
    }
    if b.is_nan() {
        return b;
    }
    if a == 0.0 && b == 0.0 {
        return if a.is_sign_positive() { a } else { b };
    }
    if a > b { a } else { b }
}

/// `.NET 10` `Math.Min(float, float)` / `MathF.Min` semantics.
fn dotnet_min_f32(a: f32, b: f32) -> f32 {
    if a.is_nan() {
        return a;
    }
    if b.is_nan() {
        return b;
    }
    if a == 0.0 && b == 0.0 {
        return if a.is_sign_negative() { a } else { b };
    }
    if a < b { a } else { b }
}

/// `.NET 10` `Math.Max(float, float)` / `MathF.Max` semantics.
fn dotnet_max_f32(a: f32, b: f32) -> f32 {
    if a.is_nan() {
        return a;
    }
    if b.is_nan() {
        return b;
    }
    if a == 0.0 && b == 0.0 {
        return if a.is_sign_positive() { a } else { b };
    }
    if a > b { a } else { b }
}

/// `.NET 10` `Math.Pow(double, double)` with IEEE-754 / .NET `NaN` propagation parity.
#[allow(clippy::float_cmp)]
fn dotnet_pow_f64(x: f64, y: f64) -> f64 {
    if x.is_nan() || y.is_nan() {
        return f64::NAN;
    }
    if (x == 1.0 || x == -1.0) && y.is_infinite() {
        return f64::NAN;
    }
    x.powf(y)
}

/// `.NET 10` `MathF.Pow(float, float)` with IEEE-754 / .NET `NaN` propagation parity.
#[allow(clippy::float_cmp)]
fn dotnet_pow_f32(x: f32, y: f32) -> f32 {
    if x.is_nan() || y.is_nan() {
        return f32::NAN;
    }
    if (x == 1.0 || x == -1.0) && y.is_infinite() {
        return f32::NAN;
    }
    x.powf(y)
}

#[allow(clippy::too_many_lines)]
pub(crate) fn dispatch_static(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    // Delegate `System.Decimal` overloads on `System.Math` (`Round`, `Truncate`, `Floor`,
    // `Ceiling`, `Abs`, `Min`, `Max`, `Clamp`) to `decimal::dispatch_static`.
    if matches!(sig.params.first(), Some(ElementType::ValueType(_)))
        && matches!(
            method_name,
            "Round" | "Truncate" | "Floor" | "Ceiling" | "Abs" | "Min" | "Max" | "Clamp"
        )
    {
        return crate::decimal::dispatch_static(ctx, method_name, sig, args);
    }

    match (method_name, sig.params.as_slice(), &sig.return_type) {
        // --- Integer overloads ---
        ("Abs", [ElementType::I4], ElementType::I4) => {
            let v = require_arg(args, 0)?.expect_i32("System.Math::Abs(int)")?;
            match v.checked_abs() {
                Some(abs_v) => Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(abs_v)))),
                None => Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::OverflowException,
                )),
            }
        }
        ("Abs", [ElementType::I8], ElementType::I8) => {
            let v = require_arg(args, 0)?.expect_i64("System.Math::Abs(long)")?;
            match v.checked_abs() {
                Some(abs_v) => Ok(CoreLibOutcome::Returned(Some(CoreValue::I64(abs_v)))),
                None => Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::OverflowException,
                )),
            }
        }
        ("Min", [ElementType::I4, ElementType::I4], ElementType::I4) => {
            let a = require_arg(args, 0)?.expect_i32("System.Math::Min(int, int)")?;
            let b = require_arg(args, 1)?.expect_i32("System.Math::Min(int, int)")?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(a.min(b)))))
        }
        ("Min", [ElementType::I8, ElementType::I8], ElementType::I8) => {
            let a = require_arg(args, 0)?.expect_i64("System.Math::Min(long, long)")?;
            let b = require_arg(args, 1)?.expect_i64("System.Math::Min(long, long)")?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I64(a.min(b)))))
        }
        ("Max", [ElementType::I4, ElementType::I4], ElementType::I4) => {
            let a = require_arg(args, 0)?.expect_i32("System.Math::Max(int, int)")?;
            let b = require_arg(args, 1)?.expect_i32("System.Math::Max(int, int)")?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(a.max(b)))))
        }
        ("Max", [ElementType::I8, ElementType::I8], ElementType::I8) => {
            let a = require_arg(args, 0)?.expect_i64("System.Math::Max(long, long)")?;
            let b = require_arg(args, 1)?.expect_i64("System.Math::Max(long, long)")?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I64(a.max(b)))))
        }
        ("Clamp", [ElementType::I4, ElementType::I4, ElementType::I4], ElementType::I4) => {
            let value = require_arg(args, 0)?.expect_i32("System.Math::Clamp(int, int, int)")?;
            let min = require_arg(args, 1)?.expect_i32("System.Math::Clamp(int, int, int)")?;
            let max = require_arg(args, 2)?.expect_i32("System.Math::Clamp(int, int, int)")?;
            if min > max {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentException,
                ));
            }
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(
                value.clamp(min, max),
            ))))
        }
        ("Clamp", [ElementType::I8, ElementType::I8, ElementType::I8], ElementType::I8) => {
            let value = require_arg(args, 0)?.expect_i64("System.Math::Clamp(long, long, long)")?;
            let min = require_arg(args, 1)?.expect_i64("System.Math::Clamp(long, long, long)")?;
            let max = require_arg(args, 2)?.expect_i64("System.Math::Clamp(long, long, long)")?;
            if min > max {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentException,
                ));
            }
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I64(
                value.clamp(min, max),
            ))))
        }

        // --- IEEE-754 double (R8) overloads ---
        ("Abs", [ElementType::R8], ElementType::R8) => {
            let v = require_arg(args, 0)?.expect_f64("System.Math::Abs(double)")?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::from_f64(v.abs()))))
        }
        ("Min", [ElementType::R8, ElementType::R8], ElementType::R8) => {
            let a = require_arg(args, 0)?.expect_f64("System.Math::Min(double, double)")?;
            let b = require_arg(args, 1)?.expect_f64("System.Math::Min(double, double)")?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::from_f64(
                dotnet_min_f64(a, b),
            ))))
        }
        ("Max", [ElementType::R8, ElementType::R8], ElementType::R8) => {
            let a = require_arg(args, 0)?.expect_f64("System.Math::Max(double, double)")?;
            let b = require_arg(args, 1)?.expect_f64("System.Math::Max(double, double)")?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::from_f64(
                dotnet_max_f64(a, b),
            ))))
        }
        ("Floor", [ElementType::R8], ElementType::R8) => {
            let v = require_arg(args, 0)?.expect_f64("System.Math::Floor(double)")?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::from_f64(
                v.floor(),
            ))))
        }
        ("Ceiling", [ElementType::R8], ElementType::R8) => {
            let v = require_arg(args, 0)?.expect_f64("System.Math::Ceiling(double)")?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::from_f64(
                v.ceil(),
            ))))
        }
        ("Round", [ElementType::R8], ElementType::R8) => {
            let v = require_arg(args, 0)?.expect_f64("System.Math::Round(double)")?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::from_f64(
                v.round_ties_even(),
            ))))
        }
        ("Truncate", [ElementType::R8], ElementType::R8) => {
            let v = require_arg(args, 0)?.expect_f64("System.Math::Truncate(double)")?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::from_f64(
                v.trunc(),
            ))))
        }
        ("Sqrt", [ElementType::R8], ElementType::R8) => {
            let v = require_arg(args, 0)?.expect_f64("System.Math::Sqrt(double)")?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::from_f64(
                v.sqrt(),
            ))))
        }
        ("Pow", [ElementType::R8, ElementType::R8], ElementType::R8) => {
            let x = require_arg(args, 0)?.expect_f64("System.Math::Pow(double, double)")?;
            let y = require_arg(args, 1)?.expect_f64("System.Math::Pow(double, double)")?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::from_f64(
                dotnet_pow_f64(x, y),
            ))))
        }
        ("Sin", [ElementType::R8], ElementType::R8) => {
            let v = require_arg(args, 0)?.expect_f64("System.Math::Sin(double)")?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::from_f64(v.sin()))))
        }
        ("Cos", [ElementType::R8], ElementType::R8) => {
            let v = require_arg(args, 0)?.expect_f64("System.Math::Cos(double)")?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::from_f64(v.cos()))))
        }
        ("Log", [ElementType::R8], ElementType::R8) => {
            let v = require_arg(args, 0)?.expect_f64("System.Math::Log(double)")?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::from_f64(v.ln()))))
        }
        ("Exp", [ElementType::R8], ElementType::R8) => {
            let v = require_arg(args, 0)?.expect_f64("System.Math::Exp(double)")?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::from_f64(v.exp()))))
        }
        ("Clamp", [ElementType::R8, ElementType::R8, ElementType::R8], ElementType::R8) => {
            let value =
                require_arg(args, 0)?.expect_f64("System.Math::Clamp(double, double, double)")?;
            let min =
                require_arg(args, 1)?.expect_f64("System.Math::Clamp(double, double, double)")?;
            let max =
                require_arg(args, 2)?.expect_f64("System.Math::Clamp(double, double, double)")?;
            if min > max {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentException,
                ));
            }
            let res = if value < min {
                min
            } else if value > max {
                max
            } else {
                value
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::from_f64(res))))
        }

        // --- IEEE-754 float (R4) overloads on System.Math ---
        ("Abs", [ElementType::R4], ElementType::R4) => {
            let v = require_arg(args, 0)?.expect_f32("System.Math::Abs(float)")?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::from_f32(v.abs()))))
        }
        ("Min", [ElementType::R4, ElementType::R4], ElementType::R4) => {
            let a = require_arg(args, 0)?.expect_f32("System.Math::Min(float, float)")?;
            let b = require_arg(args, 1)?.expect_f32("System.Math::Min(float, float)")?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::from_f32(
                dotnet_min_f32(a, b),
            ))))
        }
        ("Max", [ElementType::R4, ElementType::R4], ElementType::R4) => {
            let a = require_arg(args, 0)?.expect_f32("System.Math::Max(float, float)")?;
            let b = require_arg(args, 1)?.expect_f32("System.Math::Max(float, float)")?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::from_f32(
                dotnet_max_f32(a, b),
            ))))
        }
        ("Clamp", [ElementType::R4, ElementType::R4, ElementType::R4], ElementType::R4) => {
            let value =
                require_arg(args, 0)?.expect_f32("System.Math::Clamp(float, float, float)")?;
            let min =
                require_arg(args, 1)?.expect_f32("System.Math::Clamp(float, float, float)")?;
            let max =
                require_arg(args, 2)?.expect_f32("System.Math::Clamp(float, float, float)")?;
            if min > max {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentException,
                ));
            }
            let res = if value < min {
                min
            } else if value > max {
                max
            } else {
                value
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::from_f32(res))))
        }

        // --- Sign overloads ---
        ("Sign", [ElementType::I4 | ElementType::I2 | ElementType::I1], ElementType::I4) => {
            let v = require_arg(args, 0)?.expect_i32("System.Math::Sign(int)")?;
            let s = match v.cmp(&0) {
                core::cmp::Ordering::Less => -1,
                core::cmp::Ordering::Equal => 0,
                core::cmp::Ordering::Greater => 1,
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(s))))
        }
        ("Sign", [ElementType::I8], ElementType::I4) => {
            let v = require_arg(args, 0)?.expect_i64("System.Math::Sign(long)")?;
            let s = match v.cmp(&0) {
                core::cmp::Ordering::Less => -1,
                core::cmp::Ordering::Equal => 0,
                core::cmp::Ordering::Greater => 1,
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(s))))
        }
        ("Sign", [ElementType::R8], ElementType::I4) => {
            let v = require_arg(args, 0)?.expect_f64("System.Math::Sign(double)")?;
            if v.is_nan() {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArithmeticException,
                    "Function does not accept floating point Not-a-Number values.",
                ));
            }
            let s = if v < 0.0 { -1 } else { i32::from(v > 0.0) };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(s))))
        }
        ("Sign", [ElementType::R4], ElementType::I4) => {
            let v = require_arg(args, 0)?.expect_f32("System.Math::Sign(float)")?;
            if v.is_nan() {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArithmeticException,
                    "Function does not accept floating point Not-a-Number values.",
                ));
            }
            let s = if v < 0.0 { -1 } else { i32::from(v > 0.0) };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(s))))
        }

        // --- DivRem out overloads ---
        ("DivRem", [ElementType::I4, ElementType::I4, ElementType::ByRef(_)], ElementType::I4) => {
            let a = require_arg(args, 0)?.expect_i32("System.Math::DivRem(int, int, out int)")?;
            let b = require_arg(args, 1)?.expect_i32("System.Math::DivRem(int, int, out int)")?;
            let rem_target =
                require_arg(args, 2)?.expect_byref("System.Math::DivRem(int, int, out int)")?;
            if b == 0 {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::DivideByZeroException,
                ));
            }
            if a == i32::MIN && b == -1 {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::OverflowException,
                ));
            }
            let q = a.wrapping_div(b);
            let r = a.wrapping_rem(b);
            ctx.store_byref(rem_target, CoreValue::I32(r))?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(q))))
        }
        ("DivRem", [ElementType::I8, ElementType::I8, ElementType::ByRef(_)], ElementType::I8) => {
            let a =
                require_arg(args, 0)?.expect_i64("System.Math::DivRem(long, long, out long)")?;
            let b =
                require_arg(args, 1)?.expect_i64("System.Math::DivRem(long, long, out long)")?;
            let rem_target =
                require_arg(args, 2)?.expect_byref("System.Math::DivRem(long, long, out long)")?;
            if b == 0 {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::DivideByZeroException,
                ));
            }
            if a == i64::MIN && b == -1 {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::OverflowException,
                ));
            }
            let q = a.wrapping_div(b);
            let r = a.wrapping_rem(b);
            ctx.store_byref(rem_target, CoreValue::I64(r))?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I64(q))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

/// Dispatches the `.NET 6+` tuple-returning `System.Math::DivRem` overloads
/// (`(int Quotient, int Remainder)` and `(long Quotient, long Remainder)`), returning a
/// `System.ValueTuple<T, T>` instance allocated with `vt_type_id`.
///
/// # Errors
///
/// Returns a [`ForgeError`](forge_foundation::ForgeError) if argument types mismatch or
/// heap allocation fails.
pub fn dispatch_math_divrem_tuple(
    ctx: &mut CoreLibContext<'_>,
    vt_type_id: TypeId,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    match sig.params.as_slice() {
        [ElementType::I4, ElementType::I4] => {
            let a = require_arg(args, 0)?.expect_i32("System.Math::DivRem(int, int)")?;
            let b = require_arg(args, 1)?.expect_i32("System.Math::DivRem(int, int)")?;
            if b == 0 {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::DivideByZeroException,
                ));
            }
            if a == i32::MIN && b == -1 {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::OverflowException,
                ));
            }
            let q = a.wrapping_div(b);
            let r = a.wrapping_rem(b);
            ctx.maybe_gc(&[])?;
            let inst = ctx
                .heap
                .alloc_instance(vt_type_id, vec![ManagedValue::I32(q), ManagedValue::I32(r)])?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(inst))))
        }
        [ElementType::I8, ElementType::I8] => {
            let a = require_arg(args, 0)?.expect_i64("System.Math::DivRem(long, long)")?;
            let b = require_arg(args, 1)?.expect_i64("System.Math::DivRem(long, long)")?;
            if b == 0 {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::DivideByZeroException,
                ));
            }
            if a == i64::MIN && b == -1 {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::OverflowException,
                ));
            }
            let q = a.wrapping_div(b);
            let r = a.wrapping_rem(b);
            ctx.maybe_gc(&[])?;
            let inst = ctx
                .heap
                .alloc_instance(vt_type_id, vec![ManagedValue::I64(q), ManagedValue::I64(r)])?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(inst))))
        }
        [ElementType::U4, ElementType::U4] => {
            let a = require_arg(args, 0)?
                .expect_i32("System.Math::DivRem(uint, uint)")?
                .cast_unsigned();
            let b = require_arg(args, 1)?
                .expect_i32("System.Math::DivRem(uint, uint)")?
                .cast_unsigned();
            if b == 0 {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::DivideByZeroException,
                ));
            }
            let q = (a / b).cast_signed();
            let r = (a % b).cast_signed();
            ctx.maybe_gc(&[])?;
            let inst = ctx
                .heap
                .alloc_instance(vt_type_id, vec![ManagedValue::I32(q), ManagedValue::I32(r)])?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(inst))))
        }
        [ElementType::U8, ElementType::U8] => {
            let a = require_arg(args, 0)?
                .expect_i64("System.Math::DivRem(ulong, ulong)")?
                .cast_unsigned();
            let b = require_arg(args, 1)?
                .expect_i64("System.Math::DivRem(ulong, ulong)")?
                .cast_unsigned();
            if b == 0 {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::DivideByZeroException,
                ));
            }
            let q = (a / b).cast_signed();
            let r = (a % b).cast_signed();
            ctx.maybe_gc(&[])?;
            let inst = ctx
                .heap
                .alloc_instance(vt_type_id, vec![ManagedValue::I64(q), ManagedValue::I64(r)])?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(inst))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

pub(crate) fn dispatch_mathf_static(
    _ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    match (method_name, sig.params.as_slice(), &sig.return_type) {
        ("Abs", [ElementType::R4], ElementType::R4) => {
            let v = require_arg(args, 0)?.expect_f32("System.MathF::Abs(float)")?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::from_f32(v.abs()))))
        }
        ("Min", [ElementType::R4, ElementType::R4], ElementType::R4) => {
            let a = require_arg(args, 0)?.expect_f32("System.MathF::Min(float, float)")?;
            let b = require_arg(args, 1)?.expect_f32("System.MathF::Min(float, float)")?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::from_f32(
                dotnet_min_f32(a, b),
            ))))
        }
        ("Max", [ElementType::R4, ElementType::R4], ElementType::R4) => {
            let a = require_arg(args, 0)?.expect_f32("System.MathF::Max(float, float)")?;
            let b = require_arg(args, 1)?.expect_f32("System.MathF::Max(float, float)")?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::from_f32(
                dotnet_max_f32(a, b),
            ))))
        }
        ("Floor", [ElementType::R4], ElementType::R4) => {
            let v = require_arg(args, 0)?.expect_f32("System.MathF::Floor(float)")?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::from_f32(
                v.floor(),
            ))))
        }
        ("Ceiling", [ElementType::R4], ElementType::R4) => {
            let v = require_arg(args, 0)?.expect_f32("System.MathF::Ceiling(float)")?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::from_f32(
                v.ceil(),
            ))))
        }
        ("Round", [ElementType::R4], ElementType::R4) => {
            let v = require_arg(args, 0)?.expect_f32("System.MathF::Round(float)")?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::from_f32(
                v.round_ties_even(),
            ))))
        }
        ("Truncate", [ElementType::R4], ElementType::R4) => {
            let v = require_arg(args, 0)?.expect_f32("System.MathF::Truncate(float)")?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::from_f32(
                v.trunc(),
            ))))
        }
        ("Sqrt", [ElementType::R4], ElementType::R4) => {
            let v = require_arg(args, 0)?.expect_f32("System.MathF::Sqrt(float)")?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::from_f32(
                v.sqrt(),
            ))))
        }
        ("Pow", [ElementType::R4, ElementType::R4], ElementType::R4) => {
            let x = require_arg(args, 0)?.expect_f32("System.MathF::Pow(float, float)")?;
            let y = require_arg(args, 1)?.expect_f32("System.MathF::Pow(float, float)")?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::from_f32(
                dotnet_pow_f32(x, y),
            ))))
        }
        ("Sin", [ElementType::R4], ElementType::R4) => {
            let v = require_arg(args, 0)?.expect_f32("System.MathF::Sin(float)")?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::from_f32(v.sin()))))
        }
        ("Cos", [ElementType::R4], ElementType::R4) => {
            let v = require_arg(args, 0)?.expect_f32("System.MathF::Cos(float)")?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::from_f32(v.cos()))))
        }
        ("Log", [ElementType::R4], ElementType::R4) => {
            let v = require_arg(args, 0)?.expect_f32("System.MathF::Log(float)")?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::from_f32(v.ln()))))
        }
        ("Exp", [ElementType::R4], ElementType::R4) => {
            let v = require_arg(args, 0)?.expect_f32("System.MathF::Exp(float)")?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::from_f32(v.exp()))))
        }
        ("Sign", [ElementType::R4], ElementType::I4) => {
            let v = require_arg(args, 0)?.expect_f32("System.MathF::Sign(float)")?;
            if v.is_nan() {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArithmeticException,
                    "Function does not accept floating point Not-a-Number values.",
                ));
            }
            let s = if v < 0.0 { -1 } else { i32::from(v > 0.0) };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(s))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}
