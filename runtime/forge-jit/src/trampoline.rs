//! Single audited `unsafe` execution boundary invoking sealed W^X `extern "win64"` JIT
//! function pointers.
//!
//! Every other module in `forge-jit` inherits `#![deny(unsafe_code)]` from workspace lints.
//! All callers MUST pass an address owned by a live, sealed `PAGE_EXECUTE_READ`
//! [`forge_windows::ExecutableCodeBuffer`] whose compiled Win64 ABI signature matches the
//! chosen trampoline arity and return width.

#![allow(unsafe_code)]

use core::mem::transmute;

use forge_foundation::{ForgeError, Result};
use forge_ir::IrType;

/// Invokes a compiled Win64 native function at `entry_addr` returning `void` with `args`
/// (up to 6 integer arguments: `RCX`, `RDX`, `R8`, `R9`, plus 2 stack arguments).
///
/// # Safety
///
/// `entry_addr` MUST point to the valid start of a live, sealed `PAGE_EXECUTE_READ`
/// function compiled by `forge-jit` obeying the Windows x64 calling convention with exact
/// arity `args.len()`.
pub(crate) unsafe fn invoke_void(entry_addr: usize, args: &[i64]) -> Result<()> {
    match args {
        [] => {
            // SAFETY: Caller guarantees `entry_addr` is a valid sealed Win64 `fn()` entry.
            let f: extern "win64" fn() = unsafe { transmute(entry_addr) };
            f();
            Ok(())
        }
        [a0] => {
            // SAFETY: Caller guarantees `entry_addr` is a valid sealed Win64 `fn(i64)` entry.
            let f: extern "win64" fn(i64) = unsafe { transmute(entry_addr) };
            f(*a0);
            Ok(())
        }
        [a0, a1] => {
            // SAFETY: Caller guarantees `entry_addr` is a valid sealed Win64 `fn(i64, i64)`.
            let f: extern "win64" fn(i64, i64) = unsafe { transmute(entry_addr) };
            f(*a0, *a1);
            Ok(())
        }
        [a0, a1, a2] => {
            // SAFETY: Caller guarantees `entry_addr` matches 3-arg Win64 ABI.
            let f: extern "win64" fn(i64, i64, i64) = unsafe { transmute(entry_addr) };
            f(*a0, *a1, *a2);
            Ok(())
        }
        [a0, a1, a2, a3] => {
            // SAFETY: Caller guarantees `entry_addr` matches 4-arg Win64 ABI.
            let f: extern "win64" fn(i64, i64, i64, i64) = unsafe { transmute(entry_addr) };
            f(*a0, *a1, *a2, *a3);
            Ok(())
        }
        [a0, a1, a2, a3, a4] => {
            // SAFETY: Caller guarantees `entry_addr` matches 5-arg Win64 ABI.
            let f: extern "win64" fn(i64, i64, i64, i64, i64) = unsafe { transmute(entry_addr) };
            f(*a0, *a1, *a2, *a3, *a4);
            Ok(())
        }
        [a0, a1, a2, a3, a4, a5] => {
            // SAFETY: Caller guarantees `entry_addr` matches 6-arg Win64 ABI.
            let f: extern "win64" fn(i64, i64, i64, i64, i64, i64) =
                unsafe { transmute(entry_addr) };
            f(*a0, *a1, *a2, *a3, *a4, *a5);
            Ok(())
        }
        other => Err(ForgeError::runtime(
            760,
            format!(
                "JIT trampoline supports up to 6 arguments (got {})",
                other.len()
            ),
        )),
    }
}

/// Invokes a compiled Win64 native function at `entry_addr` returning `i32` (`EAX`).
///
/// # Safety
///
/// `entry_addr` MUST point to the valid start of a live, sealed `PAGE_EXECUTE_READ`
/// function compiled by `forge-jit` obeying Win64 ABI with arity `args.len()` and `I32`
/// return type.
pub(crate) unsafe fn invoke_i32(entry_addr: usize, args: &[i64]) -> Result<i32> {
    match args {
        [] => {
            // SAFETY: Caller guarantees valid sealed Win64 `fn() -> i32`.
            let f: extern "win64" fn() -> i32 = unsafe { transmute(entry_addr) };
            Ok(f())
        }
        [a0] => {
            // SAFETY: Caller guarantees valid sealed Win64 `fn(i64) -> i32`.
            let f: extern "win64" fn(i64) -> i32 = unsafe { transmute(entry_addr) };
            Ok(f(*a0))
        }
        [a0, a1] => {
            // SAFETY: Caller guarantees valid sealed Win64 `fn(i64, i64) -> i32`.
            let f: extern "win64" fn(i64, i64) -> i32 = unsafe { transmute(entry_addr) };
            Ok(f(*a0, *a1))
        }
        [a0, a1, a2] => {
            // SAFETY: Caller guarantees valid sealed Win64 `fn(i64, i64, i64) -> i32`.
            let f: extern "win64" fn(i64, i64, i64) -> i32 = unsafe { transmute(entry_addr) };
            Ok(f(*a0, *a1, *a2))
        }
        [a0, a1, a2, a3] => {
            // SAFETY: Caller guarantees valid sealed Win64 `fn(i64, i64, i64, i64) -> i32`.
            let f: extern "win64" fn(i64, i64, i64, i64) -> i32 = unsafe { transmute(entry_addr) };
            Ok(f(*a0, *a1, *a2, *a3))
        }
        [a0, a1, a2, a3, a4] => {
            // SAFETY: Caller guarantees valid sealed Win64 5-arg `-> i32`.
            let f: extern "win64" fn(i64, i64, i64, i64, i64) -> i32 =
                unsafe { transmute(entry_addr) };
            Ok(f(*a0, *a1, *a2, *a3, *a4))
        }
        [a0, a1, a2, a3, a4, a5] => {
            // SAFETY: Caller guarantees valid sealed Win64 6-arg `-> i32`.
            let f: extern "win64" fn(i64, i64, i64, i64, i64, i64) -> i32 =
                unsafe { transmute(entry_addr) };
            Ok(f(*a0, *a1, *a2, *a3, *a4, *a5))
        }
        other => Err(ForgeError::runtime(
            760,
            format!(
                "JIT trampoline supports up to 6 arguments (got {})",
                other.len()
            ),
        )),
    }
}

/// Invokes a compiled Win64 native function at `entry_addr` returning `i64` (`RAX`).
///
/// # Safety
///
/// `entry_addr` MUST point to the valid start of a live, sealed `PAGE_EXECUTE_READ`
/// function compiled by `forge-jit` obeying Win64 ABI with arity `args.len()` and `I64`
/// return type.
pub(crate) unsafe fn invoke_i64(entry_addr: usize, args: &[i64]) -> Result<i64> {
    match args {
        [] => {
            // SAFETY: Caller guarantees valid sealed Win64 `fn() -> i64`.
            let f: extern "win64" fn() -> i64 = unsafe { transmute(entry_addr) };
            Ok(f())
        }
        [a0] => {
            // SAFETY: Caller guarantees valid sealed Win64 `fn(i64) -> i64`.
            let f: extern "win64" fn(i64) -> i64 = unsafe { transmute(entry_addr) };
            Ok(f(*a0))
        }
        [a0, a1] => {
            // SAFETY: Caller guarantees valid sealed Win64 `fn(i64, i64) -> i64`.
            let f: extern "win64" fn(i64, i64) -> i64 = unsafe { transmute(entry_addr) };
            Ok(f(*a0, *a1))
        }
        [a0, a1, a2] => {
            // SAFETY: Caller guarantees valid sealed Win64 `fn(i64, i64, i64) -> i64`.
            let f: extern "win64" fn(i64, i64, i64) -> i64 = unsafe { transmute(entry_addr) };
            Ok(f(*a0, *a1, *a2))
        }
        [a0, a1, a2, a3] => {
            // SAFETY: Caller guarantees valid sealed Win64 `fn(i64, i64, i64, i64) -> i64`.
            let f: extern "win64" fn(i64, i64, i64, i64) -> i64 = unsafe { transmute(entry_addr) };
            Ok(f(*a0, *a1, *a2, *a3))
        }
        [a0, a1, a2, a3, a4] => {
            // SAFETY: Caller guarantees valid sealed Win64 5-arg `-> i64`.
            let f: extern "win64" fn(i64, i64, i64, i64, i64) -> i64 =
                unsafe { transmute(entry_addr) };
            Ok(f(*a0, *a1, *a2, *a3, *a4))
        }
        [a0, a1, a2, a3, a4, a5] => {
            // SAFETY: Caller guarantees valid sealed Win64 6-arg `-> i64`.
            let f: extern "win64" fn(i64, i64, i64, i64, i64, i64) -> i64 =
                unsafe { transmute(entry_addr) };
            Ok(f(*a0, *a1, *a2, *a3, *a4, *a5))
        }
        other => Err(ForgeError::runtime(
            760,
            format!(
                "JIT trampoline supports up to 6 arguments (got {})",
                other.len()
            ),
        )),
    }
}

/// Safe dispatch helper owned by [`CompiledModule`](crate::CompiledModule) that invokes a
/// live sealed code buffer using the private `unsafe` Win64 trampolines above.
pub(crate) fn invoke_sealed(
    entry_addr: usize,
    return_type: Option<IrType>,
    raw_args: &[i64],
) -> Result<Option<i64>> {
    match return_type {
        None => {
            // SAFETY: `CompiledModule` owns the live sealed `ExecutableCodeBuffer` and
            // validated both parameter arity and return type before calling `invoke_sealed`.
            unsafe { invoke_void(entry_addr, raw_args)? };
            Ok(None)
        }
        Some(IrType::I32) => {
            // SAFETY: `CompiledModule` verified `entry_addr` is live and returns `i32`.
            let val = unsafe { invoke_i32(entry_addr, raw_args)? };
            Ok(Some(i64::from(val)))
        }
        Some(IrType::I64 | IrType::Ptr { .. }) => {
            // SAFETY: `CompiledModule` verified `entry_addr` is live and returns 64-bit value.
            let val = unsafe { invoke_i64(entry_addr, raw_args)? };
            Ok(Some(val))
        }
    }
}
