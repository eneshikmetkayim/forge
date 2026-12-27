//! `System.Numerics.BitOperations` intrinsics matching `.NET 10 LTS` semantics.

use forge_foundation::Result;
use forge_metadata::{ElementType, MethodSig};

use crate::{CoreLibOutcome, CoreValue, require_arg};

#[allow(clippy::too_many_lines)]
pub(crate) fn dispatch_static(
    method_name: &str,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    match (method_name, sig.params.as_slice(), &sig.return_type) {
        ("PopCount", [ElementType::U4], ElementType::I4) => {
            let v = require_arg(args, 0)?.expect_i32("BitOperations.PopCount(uint)")?;
            let count = v.cast_unsigned().count_ones().cast_signed();
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(count))))
        }
        ("PopCount", [ElementType::U8], ElementType::I4) => {
            let v = require_arg(args, 0)?.expect_i64("BitOperations.PopCount(ulong)")?;
            let count = v.cast_unsigned().count_ones().cast_signed();
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(count))))
        }
        ("LeadingZeroCount", [ElementType::U4], ElementType::I4) => {
            let v = require_arg(args, 0)?.expect_i32("BitOperations.LeadingZeroCount(uint)")?;
            let count = v.cast_unsigned().leading_zeros().cast_signed();
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(count))))
        }
        ("LeadingZeroCount", [ElementType::U8], ElementType::I4) => {
            let v = require_arg(args, 0)?.expect_i64("BitOperations.LeadingZeroCount(ulong)")?;
            let count = v.cast_unsigned().leading_zeros().cast_signed();
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(count))))
        }
        ("TrailingZeroCount", [ElementType::U4 | ElementType::I4], ElementType::I4) => {
            let v =
                require_arg(args, 0)?.expect_i32("BitOperations.TrailingZeroCount(int/uint)")?;
            let count = v.cast_unsigned().trailing_zeros().cast_signed();
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(count))))
        }
        ("TrailingZeroCount", [ElementType::U8 | ElementType::I8], ElementType::I4) => {
            let v =
                require_arg(args, 0)?.expect_i64("BitOperations.TrailingZeroCount(long/ulong)")?;
            let count = v.cast_unsigned().trailing_zeros().cast_signed();
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(count))))
        }
        ("RotateLeft", [ElementType::U4, ElementType::I4], ElementType::U4) => {
            let v = require_arg(args, 0)?.expect_i32("BitOperations.RotateLeft(uint, int)")?;
            let offset = require_arg(args, 1)?.expect_i32("BitOperations.RotateLeft(uint, int)")?;
            let rotated = v
                .cast_unsigned()
                .rotate_left(offset.cast_unsigned() & 31)
                .cast_signed();
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(rotated))))
        }
        ("RotateLeft", [ElementType::U8, ElementType::I4], ElementType::U8) => {
            let v = require_arg(args, 0)?.expect_i64("BitOperations.RotateLeft(ulong, int)")?;
            let offset =
                require_arg(args, 1)?.expect_i32("BitOperations.RotateLeft(ulong, int)")?;
            let rotated = v
                .cast_unsigned()
                .rotate_left(offset.cast_unsigned() & 63)
                .cast_signed();
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I64(rotated))))
        }
        ("RotateRight", [ElementType::U4, ElementType::I4], ElementType::U4) => {
            let v = require_arg(args, 0)?.expect_i32("BitOperations.RotateRight(uint, int)")?;
            let offset =
                require_arg(args, 1)?.expect_i32("BitOperations.RotateRight(uint, int)")?;
            let rotated = v
                .cast_unsigned()
                .rotate_right(offset.cast_unsigned() & 31)
                .cast_signed();
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(rotated))))
        }
        ("RotateRight", [ElementType::U8, ElementType::I4], ElementType::U8) => {
            let v = require_arg(args, 0)?.expect_i64("BitOperations.RotateRight(ulong, int)")?;
            let offset =
                require_arg(args, 1)?.expect_i32("BitOperations.RotateRight(ulong, int)")?;
            let rotated = v
                .cast_unsigned()
                .rotate_right(offset.cast_unsigned() & 63)
                .cast_signed();
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I64(rotated))))
        }
        ("IsPow2", [ElementType::I4], ElementType::Boolean) => {
            let v = require_arg(args, 0)?.expect_i32("BitOperations.IsPow2(int)")?;
            let res = v > 0 && (v & (v - 1)) == 0;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                res,
            )))))
        }
        ("IsPow2", [ElementType::U4], ElementType::Boolean) => {
            let v = require_arg(args, 0)?.expect_i32("BitOperations.IsPow2(uint)")?;
            let res = v.cast_unsigned().is_power_of_two();
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                res,
            )))))
        }
        ("IsPow2", [ElementType::I8], ElementType::Boolean) => {
            let v = require_arg(args, 0)?.expect_i64("BitOperations.IsPow2(long)")?;
            let res = v > 0 && (v & (v - 1)) == 0;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                res,
            )))))
        }
        ("IsPow2", [ElementType::U8], ElementType::Boolean) => {
            let v = require_arg(args, 0)?.expect_i64("BitOperations.IsPow2(ulong)")?;
            let res = v.cast_unsigned().is_power_of_two();
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                res,
            )))))
        }
        ("Log2", [ElementType::U4], ElementType::I4) => {
            let v = require_arg(args, 0)?.expect_i32("BitOperations.Log2(uint)")?;
            let u = v.cast_unsigned();
            let res = if u == 0 { 0 } else { u.ilog2().cast_signed() };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(res))))
        }
        ("Log2", [ElementType::U8], ElementType::I4) => {
            let v = require_arg(args, 0)?.expect_i64("BitOperations.Log2(ulong)")?;
            let u = v.cast_unsigned();
            let res = if u == 0 { 0 } else { u.ilog2().cast_signed() };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(res))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}
