//! Single audited `unsafe` execution boundary invoking sealed W^X `extern "win64"` JIT
//! function pointers and exposing `extern "win64"` JIT-to-runtime helper functions.
//!
//! Every other module in `forge-jit` inherits `#![deny(unsafe_code)]` from workspace lints.
//! All callers MUST pass an address owned by a live, sealed `PAGE_EXECUTE_READ`
//! [`forge_windows::ExecutableCodeBuffer`] whose compiled Win64 ABI signature matches the
//! chosen trampoline arity and return width.
//!
//! All `extern "win64"` runtime helpers (`helper_load_static_i64`, `helper_store_static_i64`,
//! `helper_safepoint_poll`) NEVER unwind or panic across FFI; errors are recorded into the
//! active [`JitRuntimeContext`] and signaled via return codes / trap slots.

#![allow(unsafe_code)]

use core::mem::transmute;
use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering};

use forge_foundation::{ForgeError, Result};
use forge_gc::{GcRef, ManagedValue};
use forge_ir::IrType;
use forge_metadata::ElementType;

use crate::compiler::TRAP_HELPER_ERROR;
use crate::engine::JitRuntimeContext;

/// Opaque FFI marker type passed to `extern "win64"` JIT runtime helpers.
#[repr(C)]
pub struct OpaqueJitContext {
    _private: [u8; 0],
}

/// Pinned `#[repr(C)]` dispatch table of `extern "win64"` runtime helper function pointers
/// invoked directly from native x64 JIT code.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct JitHelperTable {
    /// Reads a managed static field (`i32`/`bool`/`i64`) from `StaticStorage` as `i64`.
    pub load_static_i64: extern "win64" fn(*mut OpaqueJitContext, u32) -> i64,
    /// Writes a managed static field (`i32`/`bool`/`i64`) into `StaticStorage`; returns `0`
    /// on success or non-zero on fault.
    pub store_static_i64: extern "win64" fn(*mut OpaqueJitContext, u32, i64) -> i32,
    /// Polls the managed GC safepoint with a contiguous slice of raw 64-bit [`GcRef`] handles
    /// spilled from the active JIT frame; returns `0` on success or non-zero on fault.
    pub safepoint_poll: extern "win64" fn(*mut OpaqueJitContext, *const u64, u32) -> i32,
}

impl JitHelperTable {
    /// Constructs the canonical [`JitHelperTable`] wired to FORGE's audited `extern "win64"`
    /// runtime helper functions.
    pub const fn new() -> Self {
        Self {
            load_static_i64: helper_load_static_i64,
            store_static_i64: helper_store_static_i64,
            safepoint_poll: helper_safepoint_poll,
        }
    }
}

impl Default for JitHelperTable {
    fn default() -> Self {
        Self::new()
    }
}

/// Stack-pinned binding active exclusively during a synchronous [`invoke_sealed_with_context`]
/// call under `CompiledModule::invoke_lock`.
struct ActiveHelperContext<'a, 'b> {
    ctx: &'b mut JitRuntimeContext<'a>,
    trap_slot: &'b AtomicU32,
}

/// RAII guard clearing the module's `ctx_slot` back to `0` on every exit path.
struct CtxSlotGuard<'a> {
    slot: &'a AtomicUsize,
}

impl Drop for CtxSlotGuard<'_> {
    fn drop(&mut self) {
        self.slot.store(0, Ordering::Release);
    }
}

/// Audited `extern "win64"` helper loading static field `field_slot` from `StaticStorage`.
///
/// Never panics across FFI; on fault records a structured [`ForgeError`] in
/// [`JitRuntimeContext`] and writes [`TRAP_HELPER_ERROR`] into the module's trap slot.
extern "win64" fn helper_load_static_i64(ctx: *mut OpaqueJitContext, field_slot: u32) -> i64 {
    if ctx.is_null() {
        return 0;
    }
    // SAFETY: `ctx` was populated by `invoke_sealed_with_context` with the address of a
    // stack-pinned `ActiveHelperContext` valid for the synchronous duration of this JIT call
    // while `CompiledModule::invoke_lock` is held, and no other Rust reference aliases it
    // while native JIT code executes.
    let active = unsafe { &mut *ctx.cast::<ActiveHelperContext<'_, '_>>() };
    match active.ctx.load_static_i64(field_slot) {
        Ok(v) => v,
        Err(err) => {
            active.ctx.record_error(err);
            active.trap_slot.store(TRAP_HELPER_ERROR, Ordering::Release);
            0
        }
    }
}

/// Audited `extern "win64"` helper storing `value` into static field `field_slot` in
/// `StaticStorage`. Returns `0` on success or `1` on fault (never panics across FFI).
extern "win64" fn helper_store_static_i64(
    ctx: *mut OpaqueJitContext,
    field_slot: u32,
    value: i64,
) -> i32 {
    if ctx.is_null() {
        return 1;
    }
    // SAFETY: `ctx` points to the active stack-pinned `ActiveHelperContext` exclusively
    // borrowed for this synchronous Win64 helper call under `CompiledModule::invoke_lock`.
    let active = unsafe { &mut *ctx.cast::<ActiveHelperContext<'_, '_>>() };
    match active.ctx.store_static_i64(field_slot, value) {
        Ok(()) => 0,
        Err(err) => {
            active.ctx.record_error(err);
            active.trap_slot.store(TRAP_HELPER_ERROR, Ordering::Release);
            1
        }
    }
}

/// Audited `extern "win64"` helper executing a live GC safepoint poll from a native x64 JIT
/// frame. Reads `roots_len` raw 64-bit [`GcRef`] handles from `roots_ptr`, merges them with
/// interpreter/static roots, and triggers `GcHeap::collect` when requested or thresholded.
///
/// Returns `0` on success or `1` on fault (never panics across FFI).
extern "win64" fn helper_safepoint_poll(
    ctx: *mut OpaqueJitContext,
    roots_ptr: *const u64,
    roots_len: u32,
) -> i32 {
    if ctx.is_null() {
        return 1;
    }
    // SAFETY: `ctx` points to the active stack-pinned `ActiveHelperContext` exclusively
    // borrowed for this synchronous Win64 helper call under `CompiledModule::invoke_lock`.
    let active = unsafe { &mut *ctx.cast::<ActiveHelperContext<'_, '_>>() };

    let raw_roots: &[u64] = if roots_len == 0 {
        &[]
    } else if roots_ptr.is_null() {
        active.ctx.record_error(ForgeError::runtime(
            788,
            "JIT safepoint poll passed null roots_ptr with non-zero roots_len",
        ));
        active.trap_slot.store(TRAP_HELPER_ERROR, Ordering::Release);
        return 1;
    } else {
        let Ok(len) = usize::try_from(roots_len) else {
            active.ctx.record_error(ForgeError::runtime(
                788,
                "JIT safepoint poll roots_len exceeds usize",
            ));
            active.trap_slot.store(TRAP_HELPER_ERROR, Ordering::Release);
            return 1;
        };
        // SAFETY: Compiled JIT code allocates a contiguous `[u64; len]` stack slot buffer
        // aligned to 8 bytes in the caller's live stack frame and passes its base address
        // in `RDX` and exact element count in `R8D` for the synchronous duration of this call.
        unsafe { core::slice::from_raw_parts(roots_ptr, len) }
    };

    let mut frame_roots = Vec::with_capacity(raw_roots.len());
    for &raw in raw_roots {
        if raw == 0 {
            continue;
        }
        let Some(gc_ref) = GcRef::from_raw_u64(raw) else {
            active.ctx.record_error(ForgeError::runtime(
                789,
                format!("JIT safepoint root slot contained invalid GcRef bit pattern 0x{raw:016X}"),
            ));
            active.trap_slot.store(TRAP_HELPER_ERROR, Ordering::Release);
            return 1;
        };
        frame_roots.push(gc_ref);
    }

    match active.ctx.poll_safepoint(&frame_roots) {
        Ok(()) => 0,
        Err(err) => {
            active.ctx.record_error(err);
            active.trap_slot.store(TRAP_HELPER_ERROR, Ordering::Release);
            1
        }
    }
}

/// Converts a raw `i64` passed from native x64 JIT code into a typed [`ManagedValue`]
/// matching `field_type` without lossy/panicking casts.
pub(crate) fn managed_value_from_jit_i64(
    field_type: &ElementType,
    value: i64,
) -> Result<ManagedValue> {
    let bytes = value.to_le_bytes();
    match field_type {
        ElementType::Boolean => Ok(ManagedValue::Bool(value != 0)),
        ElementType::I1 => Ok(ManagedValue::I32(i32::from(i8::from_le_bytes([bytes[0]])))),
        ElementType::U1 => Ok(ManagedValue::I32(i32::from(bytes[0]))),
        ElementType::I2 => Ok(ManagedValue::I32(i32::from(i16::from_le_bytes([
            bytes[0], bytes[1],
        ])))),
        ElementType::U2 | ElementType::Char => {
            Ok(ManagedValue::I32(i32::from(u16::from_le_bytes([
                bytes[0], bytes[1],
            ]))))
        }
        ElementType::I4 | ElementType::U4 => Ok(ManagedValue::I32(i32::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3],
        ]))),
        ElementType::I8 | ElementType::U8 | ElementType::IntPtr | ElementType::UIntPtr => {
            Ok(ManagedValue::I64(value))
        }
        other => Err(ForgeError::runtime(
            787,
            format!("JIT static field helper does not support field type {other:?}"),
        )),
    }
}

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

/// Safe dispatch helper owned by [`CompiledModule`](crate::CompiledModule) that binds a
/// live [`JitRuntimeContext`] into `ctx_slot` for the synchronous duration of the native
/// Win64 invocation and unconditionally clears `ctx_slot` on return.
pub(crate) fn invoke_sealed_with_context(
    entry_addr: usize,
    return_type: Option<IrType>,
    raw_args: &[i64],
    ctx_slot: &AtomicUsize,
    trap_slot: &AtomicU32,
    ctx: &mut JitRuntimeContext<'_>,
) -> Result<Option<i64>> {
    let mut active = ActiveHelperContext { ctx, trap_slot };
    let active_addr = (&raw mut active).addr();
    ctx_slot.store(active_addr, Ordering::Release);
    let _guard = CtxSlotGuard { slot: ctx_slot };
    invoke_sealed(entry_addr, return_type, raw_args)
}
