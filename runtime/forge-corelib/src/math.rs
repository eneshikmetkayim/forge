//! `System.Math` integer intrinsics (`Abs`, `Min`, `Max`, `Clamp` for `int` and `long`).

use forge_eh::BuiltInExceptionKind;
use forge_foundation::Result;
use forge_metadata::{ElementType, MethodSig};

use crate::{CoreLibContext, CoreLibOutcome, CoreValue, require_arg};

pub(crate) fn dispatch_static(
    _ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    match (method_name, sig.params.as_slice(), &sig.return_type) {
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
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}
