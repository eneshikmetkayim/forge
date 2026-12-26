//! `System.Threading.Interlocked` intrinsics (`Increment`, `Decrement`, `Add`, `Exchange`,
//! `CompareExchange`, `Read`) wired to [`forge_threading`] atomic helpers.
//!
//! When invoked from `forge-interpreter`, `CoreLibContext` holds the shared runtime state
//! mutex across the full read-modify-write cycle, providing sequentially consistent
//! atomicity across all OS worker threads for `StaticField` (`ldsflda`), instance `Field`
//! (`ldflda`), `ArrayElem` (`ldelema`), `Local` (`ldloca`), and `Arg` (`ldarga`) targets.

use forge_foundation::Result;
use forge_metadata::{ElementType, MethodSig};
use forge_threading::{
    interlocked_add_i32, interlocked_add_i64, interlocked_compare_exchange_i32,
    interlocked_compare_exchange_i64, interlocked_decrement_i32, interlocked_decrement_i64,
    interlocked_exchange_i32, interlocked_exchange_i64, interlocked_increment_i32,
    interlocked_increment_i64,
};

use crate::{CoreLibContext, CoreLibOutcome, CoreValue, require_arg};

#[allow(clippy::too_many_lines)]
pub(crate) fn dispatch_static(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    match (method_name, sig.params.as_slice(), &sig.return_type) {
        ("Increment", [ElementType::ByRef(inner)], ElementType::I4)
            if **inner == ElementType::I4 =>
        {
            let target = require_arg(args, 0)?
                .expect_byref("System.Threading.Interlocked::Increment(ref int)")?;
            let mut value = ctx
                .load_byref(target)?
                .expect_i32("Interlocked.Increment(ref int)")?;
            let updated = interlocked_increment_i32(&mut value);
            ctx.store_byref(target, CoreValue::I32(value))?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(updated))))
        }
        ("Increment", [ElementType::ByRef(inner)], ElementType::I8)
            if **inner == ElementType::I8 =>
        {
            let target = require_arg(args, 0)?
                .expect_byref("System.Threading.Interlocked::Increment(ref long)")?;
            let mut value = ctx
                .load_byref(target)?
                .expect_i64("Interlocked.Increment(ref long)")?;
            let updated = interlocked_increment_i64(&mut value);
            ctx.store_byref(target, CoreValue::I64(value))?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I64(updated))))
        }
        ("Decrement", [ElementType::ByRef(inner)], ElementType::I4)
            if **inner == ElementType::I4 =>
        {
            let target = require_arg(args, 0)?
                .expect_byref("System.Threading.Interlocked::Decrement(ref int)")?;
            let mut value = ctx
                .load_byref(target)?
                .expect_i32("Interlocked.Decrement(ref int)")?;
            let updated = interlocked_decrement_i32(&mut value);
            ctx.store_byref(target, CoreValue::I32(value))?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(updated))))
        }
        ("Decrement", [ElementType::ByRef(inner)], ElementType::I8)
            if **inner == ElementType::I8 =>
        {
            let target = require_arg(args, 0)?
                .expect_byref("System.Threading.Interlocked::Decrement(ref long)")?;
            let mut value = ctx
                .load_byref(target)?
                .expect_i64("Interlocked.Decrement(ref long)")?;
            let updated = interlocked_decrement_i64(&mut value);
            ctx.store_byref(target, CoreValue::I64(value))?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I64(updated))))
        }
        ("Add", [ElementType::ByRef(inner), ElementType::I4], ElementType::I4)
            if **inner == ElementType::I4 =>
        {
            let target = require_arg(args, 0)?
                .expect_byref("System.Threading.Interlocked::Add(ref int, int)")?;
            let delta = require_arg(args, 1)?
                .expect_i32("System.Threading.Interlocked::Add(ref int, int)")?;
            let mut value = ctx
                .load_byref(target)?
                .expect_i32("Interlocked.Add(ref int, int)")?;
            let updated = interlocked_add_i32(&mut value, delta);
            ctx.store_byref(target, CoreValue::I32(value))?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(updated))))
        }
        ("Add", [ElementType::ByRef(inner), ElementType::I8], ElementType::I8)
            if **inner == ElementType::I8 =>
        {
            let target = require_arg(args, 0)?
                .expect_byref("System.Threading.Interlocked::Add(ref long, long)")?;
            let delta = require_arg(args, 1)?
                .expect_i64("System.Threading.Interlocked::Add(ref long, long)")?;
            let mut value = ctx
                .load_byref(target)?
                .expect_i64("Interlocked.Add(ref long, long)")?;
            let updated = interlocked_add_i64(&mut value, delta);
            ctx.store_byref(target, CoreValue::I64(value))?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I64(updated))))
        }
        ("Exchange", [ElementType::ByRef(inner), ElementType::I4], ElementType::I4)
            if **inner == ElementType::I4 =>
        {
            let target = require_arg(args, 0)?
                .expect_byref("System.Threading.Interlocked::Exchange(ref int, int)")?;
            let replacement = require_arg(args, 1)?
                .expect_i32("System.Threading.Interlocked::Exchange(ref int, int)")?;
            let mut value = ctx
                .load_byref(target)?
                .expect_i32("Interlocked.Exchange(ref int, int)")?;
            let original = interlocked_exchange_i32(&mut value, replacement);
            ctx.store_byref(target, CoreValue::I32(value))?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(original))))
        }
        ("Exchange", [ElementType::ByRef(inner), ElementType::I8], ElementType::I8)
            if **inner == ElementType::I8 =>
        {
            let target = require_arg(args, 0)?
                .expect_byref("System.Threading.Interlocked::Exchange(ref long, long)")?;
            let replacement = require_arg(args, 1)?
                .expect_i64("System.Threading.Interlocked::Exchange(ref long, long)")?;
            let mut value = ctx
                .load_byref(target)?
                .expect_i64("Interlocked.Exchange(ref long, long)")?;
            let original = interlocked_exchange_i64(&mut value, replacement);
            ctx.store_byref(target, CoreValue::I64(value))?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I64(original))))
        }
        (
            "CompareExchange",
            [ElementType::ByRef(inner), ElementType::I4, ElementType::I4],
            ElementType::I4,
        ) if **inner == ElementType::I4 => {
            let target = require_arg(args, 0)?
                .expect_byref("System.Threading.Interlocked::CompareExchange(ref int, int, int)")?;
            let replacement = require_arg(args, 1)?
                .expect_i32("System.Threading.Interlocked::CompareExchange(ref int, int, int)")?;
            let comparand = require_arg(args, 2)?
                .expect_i32("System.Threading.Interlocked::CompareExchange(ref int, int, int)")?;
            let mut value = ctx
                .load_byref(target)?
                .expect_i32("Interlocked.CompareExchange(ref int, int, int)")?;
            let original = interlocked_compare_exchange_i32(&mut value, replacement, comparand);
            ctx.store_byref(target, CoreValue::I32(value))?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(original))))
        }
        (
            "CompareExchange",
            [ElementType::ByRef(inner), ElementType::I8, ElementType::I8],
            ElementType::I8,
        ) if **inner == ElementType::I8 => {
            let target = require_arg(args, 0)?.expect_byref(
                "System.Threading.Interlocked::CompareExchange(ref long, long, long)",
            )?;
            let replacement = require_arg(args, 1)?.expect_i64(
                "System.Threading.Interlocked::CompareExchange(ref long, long, long)",
            )?;
            let comparand = require_arg(args, 2)?.expect_i64(
                "System.Threading.Interlocked::CompareExchange(ref long, long, long)",
            )?;
            let mut value = ctx
                .load_byref(target)?
                .expect_i64("Interlocked.CompareExchange(ref long, long, long)")?;
            let original = interlocked_compare_exchange_i64(&mut value, replacement, comparand);
            ctx.store_byref(target, CoreValue::I64(value))?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I64(original))))
        }
        ("Read", [ElementType::ByRef(inner)], ElementType::I8) if **inner == ElementType::I8 => {
            let target = require_arg(args, 0)?
                .expect_byref("System.Threading.Interlocked::Read(ref long)")?;
            let value = ctx
                .load_byref(target)?
                .expect_i64("Interlocked.Read(ref long)")?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I64(value))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}
