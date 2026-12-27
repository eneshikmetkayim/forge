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
use forge_ir::{IrType, JitFaultKind};
use forge_metadata::ElementType;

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
    /// Pushes live caller JIT frame GC roots onto the runtime shadow root stack before an
    /// intra-module native call; returns `0` on success or non-zero on fault.
    pub push_roots: extern "win64" fn(*mut OpaqueJitContext, *const u64, u32) -> i32,
    /// Pops `count` caller JIT frame GC roots from the runtime shadow root stack after an
    /// intra-module native call; returns `0` on success or non-zero on fault.
    pub pop_roots: extern "win64" fn(*mut OpaqueJitContext, u32) -> i32,
    /// Allocates a 1D `int[]` array in `GcHeap` with live JIT frame root protection and
    /// returns its packed 64-bit [`GcRef`] handle (`0` on fault).
    pub alloc_array_i32: extern "win64" fn(*mut OpaqueJitContext, i32, *const u64, u32) -> u64,
    /// Reads the length of a 1D managed array; sets [`JitFaultKind::NullReference`] on null.
    pub array_len: extern "win64" fn(*mut OpaqueJitContext, u64) -> i64,
    /// Reads `int` element at `index` from a 1D `int[]` array with null & bounds checks.
    pub array_load_i32: extern "win64" fn(*mut OpaqueJitContext, u64, i32) -> i64,
    /// Writes `value` into `index` of a 1D `int[]` array with null & bounds checks; returns
    /// `0` on success or non-zero on fault.
    pub array_store_i32: extern "win64" fn(*mut OpaqueJitContext, u64, i32, i32) -> i32,
    /// Allocates a `HeapObject::Instance` in `GcHeap` with live JIT frame root protection
    /// and returns its packed 64-bit [`GcRef`] handle (`0` on fault).
    pub alloc_instance: extern "win64" fn(*mut OpaqueJitContext, u32, u32, *const u64, u32) -> u64,
    /// Loads a 32-bit integer instance field with null check.
    pub load_field_i32: extern "win64" fn(*mut OpaqueJitContext, u64, u32) -> i64,
    /// Stores a 32-bit integer instance field with null check; returns `0` on success.
    pub store_field_i32: extern "win64" fn(*mut OpaqueJitContext, u64, u32, i32) -> i32,
    /// Loads a managed reference instance field as a packed 64-bit [`GcRef`] handle (`0` for
    /// null) with container null check.
    pub load_field_ref: extern "win64" fn(*mut OpaqueJitContext, u64, u32) -> u64,
    /// Stores a managed reference instance field with container null check and generational
    /// write-barrier hook; returns `0` on success or non-zero on fault.
    pub store_field_ref: extern "win64" fn(*mut OpaqueJitContext, u64, u32, u64) -> i32,
}

impl JitHelperTable {
    /// Constructs the canonical [`JitHelperTable`] wired to FORGE's audited `extern "win64"`
    /// runtime helper functions.
    pub const fn new() -> Self {
        Self {
            load_static_i64: helper_load_static_i64,
            store_static_i64: helper_store_static_i64,
            safepoint_poll: helper_safepoint_poll,
            push_roots: helper_push_roots,
            pop_roots: helper_pop_roots,
            alloc_array_i32: helper_alloc_array_i32,
            array_len: helper_array_len,
            array_load_i32: helper_array_load_i32,
            array_store_i32: helper_array_store_i32,
            alloc_instance: helper_alloc_instance,
            load_field_i32: helper_load_field_i32,
            store_field_i32: helper_store_field_i32,
            load_field_ref: helper_load_field_ref,
            store_field_ref: helper_store_field_ref,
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

/// Records a runtime helper failure into `active.ctx` and writes the exact [`JitFaultKind`]
/// code into `active.trap_slot` without unwinding across FFI.
fn record_helper_fault(active: &mut ActiveHelperContext<'_, '_>, err: ForgeError) {
    let fault = if active.ctx.fault().is_fault() {
        active.ctx.fault()
    } else {
        JitFaultKind::RuntimeError
    };
    active.ctx.set_fault(fault);
    active.ctx.record_error(err);
    active.trap_slot.store(fault.as_u32(), Ordering::Release);
}

/// Decodes `roots_len` packed 64-bit [`GcRef`] handles from the caller JIT frame's stack
/// root buffer without panicking across FFI.
fn decode_raw_roots(
    active: &mut ActiveHelperContext<'_, '_>,
    roots_ptr: *const u64,
    roots_len: u32,
) -> Option<Vec<GcRef>> {
    let raw_roots: &[u64] = if roots_len == 0 {
        &[]
    } else if roots_ptr.is_null() {
        record_helper_fault(
            active,
            ForgeError::runtime(
                788,
                "JIT GC root helper passed null roots_ptr with non-zero roots_len",
            ),
        );
        return None;
    } else {
        let Ok(len) = usize::try_from(roots_len) else {
            record_helper_fault(
                active,
                ForgeError::runtime(788, "JIT GC root helper roots_len exceeds usize"),
            );
            return None;
        };
        // SAFETY: Compiled JIT code allocates a contiguous `[u64; len]` stack slot buffer
        // aligned to 8 bytes in the caller's live stack frame and passes its base address
        // and exact element count for the synchronous duration of this Win64 helper call.
        unsafe { core::slice::from_raw_parts(roots_ptr, len) }
    };

    let mut frame_roots = Vec::with_capacity(raw_roots.len());
    for &raw in raw_roots {
        if raw == 0 {
            continue;
        }
        let Some(gc_ref) = GcRef::from_raw_u64(raw) else {
            record_helper_fault(
                active,
                ForgeError::runtime(
                    789,
                    format!("JIT GC root slot contained invalid GcRef bit pattern 0x{raw:016X}"),
                ),
            );
            return None;
        };
        frame_roots.push(gc_ref);
    }
    Some(frame_roots)
}

/// Audited `extern "win64"` helper loading static field `field_slot` from `StaticStorage`.
///
/// Never panics across FFI; on fault records a structured [`ForgeError`] in
/// [`JitRuntimeContext`] and writes the fault code into the module's trap slot.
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
            record_helper_fault(active, err);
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
            record_helper_fault(active, err);
            1
        }
    }
}

/// Audited `extern "win64"` helper executing a live GC safepoint poll from a native x64 JIT
/// frame. Reads `roots_len` raw 64-bit [`GcRef`] handles from `roots_ptr`, merges them with
/// interpreter/static/caller-JIT roots, and triggers `GcHeap::collect` when requested or
/// thresholded. Returns `0` on success or `1` on fault (never panics across FFI).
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
    let Some(frame_roots) = decode_raw_roots(active, roots_ptr, roots_len) else {
        return 1;
    };
    match active.ctx.poll_safepoint(&frame_roots) {
        Ok(()) => 0,
        Err(err) => {
            record_helper_fault(active, err);
            1
        }
    }
}

/// Audited `extern "win64"` helper pushing caller JIT frame GC roots onto the shadow root
/// stack before an intra-module native call.
extern "win64" fn helper_push_roots(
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
    let Some(frame_roots) = decode_raw_roots(active, roots_ptr, roots_len) else {
        return 1;
    };
    active.ctx.push_frame_roots(&frame_roots);
    0
}

/// Audited `extern "win64"` helper popping the most recently pushed caller JIT frame's GC
/// roots from the shadow root stack after an intra-module native call returns.
///
/// The exact number of non-null `GcRef`s pushed by the paired [`helper_push_roots`] call is
/// tracked on `JitRuntimeContext`'s frame-length stack so null slots filtered out during
/// push can never over-pop roots belonging to outer JIT frames.
extern "win64" fn helper_pop_roots(ctx: *mut OpaqueJitContext, _slot_count: u32) -> i32 {
    if ctx.is_null() {
        return 1;
    }
    // SAFETY: `ctx` points to the active stack-pinned `ActiveHelperContext` exclusively
    // borrowed for this synchronous Win64 helper call under `CompiledModule::invoke_lock`.
    let active = unsafe { &mut *ctx.cast::<ActiveHelperContext<'_, '_>>() };
    active.ctx.pop_frame_roots();
    0
}

/// Audited `extern "win64"` helper allocating a 1D `int[]` array in `GcHeap` with live JIT
/// frame root protection and negative-length validation (`NegativeArrayLength`).
extern "win64" fn helper_alloc_array_i32(
    ctx: *mut OpaqueJitContext,
    length: i32,
    roots_ptr: *const u64,
    roots_len: u32,
) -> u64 {
    if ctx.is_null() {
        return 0;
    }
    // SAFETY: `ctx` points to the active stack-pinned `ActiveHelperContext` exclusively
    // borrowed for this synchronous Win64 helper call under `CompiledModule::invoke_lock`.
    let active = unsafe { &mut *ctx.cast::<ActiveHelperContext<'_, '_>>() };
    let Some(frame_roots) = decode_raw_roots(active, roots_ptr, roots_len) else {
        return 0;
    };
    match active.ctx.alloc_array_i32(length, &frame_roots) {
        Ok(handle) => handle,
        Err(err) => {
            record_helper_fault(active, err);
            0
        }
    }
}

/// Audited `extern "win64"` helper reading a 1D managed array's length with null check.
extern "win64" fn helper_array_len(ctx: *mut OpaqueJitContext, array_handle: u64) -> i64 {
    if ctx.is_null() {
        return -1;
    }
    // SAFETY: `ctx` points to the active stack-pinned `ActiveHelperContext` exclusively
    // borrowed for this synchronous Win64 helper call under `CompiledModule::invoke_lock`.
    let active = unsafe { &mut *ctx.cast::<ActiveHelperContext<'_, '_>>() };
    match active.ctx.array_len(array_handle) {
        Ok(len) => len,
        Err(err) => {
            record_helper_fault(active, err);
            -1
        }
    }
}

/// Audited `extern "win64"` helper reading `int` element `index` from a 1D `int[]` array
/// with null and bounds checks (`NullReference` / `IndexOutOfRange`).
extern "win64" fn helper_array_load_i32(
    ctx: *mut OpaqueJitContext,
    array_handle: u64,
    index: i32,
) -> i64 {
    if ctx.is_null() {
        return 0;
    }
    // SAFETY: `ctx` points to the active stack-pinned `ActiveHelperContext` exclusively
    // borrowed for this synchronous Win64 helper call under `CompiledModule::invoke_lock`.
    let active = unsafe { &mut *ctx.cast::<ActiveHelperContext<'_, '_>>() };
    match active.ctx.array_load_i32(array_handle, index) {
        Ok(val) => val,
        Err(err) => {
            record_helper_fault(active, err);
            0
        }
    }
}

/// Audited `extern "win64"` helper writing `value` into element `index` of a 1D `int[]`
/// array with null and bounds checks (`NullReference` / `IndexOutOfRange`).
extern "win64" fn helper_array_store_i32(
    ctx: *mut OpaqueJitContext,
    array_handle: u64,
    index: i32,
    value: i32,
) -> i32 {
    if ctx.is_null() {
        return 1;
    }
    // SAFETY: `ctx` points to the active stack-pinned `ActiveHelperContext` exclusively
    // borrowed for this synchronous Win64 helper call under `CompiledModule::invoke_lock`.
    let active = unsafe { &mut *ctx.cast::<ActiveHelperContext<'_, '_>>() };
    match active.ctx.array_store_i32(array_handle, index, value) {
        Ok(()) => 0,
        Err(err) => {
            record_helper_fault(active, err);
            1
        }
    }
}

/// Audited `extern "win64"` helper allocating a `HeapObject::Instance` in `GcHeap` with
/// live JIT frame root protection.
extern "win64" fn helper_alloc_instance(
    ctx: *mut OpaqueJitContext,
    type_id: u32,
    field_count: u32,
    roots_ptr: *const u64,
    roots_len: u32,
) -> u64 {
    if ctx.is_null() {
        return 0;
    }
    // SAFETY: `ctx` points to the active stack-pinned `ActiveHelperContext` exclusively
    // borrowed for this synchronous Win64 helper call under `CompiledModule::invoke_lock`.
    let active = unsafe { &mut *ctx.cast::<ActiveHelperContext<'_, '_>>() };
    let Some(frame_roots) = decode_raw_roots(active, roots_ptr, roots_len) else {
        return 0;
    };
    match active
        .ctx
        .alloc_instance(type_id, field_count, &frame_roots)
    {
        Ok(handle) => handle,
        Err(err) => {
            record_helper_fault(active, err);
            0
        }
    }
}

/// Audited `extern "win64"` helper reading a 32-bit integer instance field with null check.
extern "win64" fn helper_load_field_i32(
    ctx: *mut OpaqueJitContext,
    object_handle: u64,
    field_slot: u32,
) -> i64 {
    if ctx.is_null() {
        return 0;
    }
    // SAFETY: `ctx` points to the active stack-pinned `ActiveHelperContext` exclusively
    // borrowed for this synchronous Win64 helper call under `CompiledModule::invoke_lock`.
    let active = unsafe { &mut *ctx.cast::<ActiveHelperContext<'_, '_>>() };
    match active.ctx.load_field_i32(object_handle, field_slot) {
        Ok(val) => val,
        Err(err) => {
            record_helper_fault(active, err);
            0
        }
    }
}

/// Audited `extern "win64"` helper writing a 32-bit integer instance field with null check.
extern "win64" fn helper_store_field_i32(
    ctx: *mut OpaqueJitContext,
    object_handle: u64,
    field_slot: u32,
    value: i32,
) -> i32 {
    if ctx.is_null() {
        return 1;
    }
    // SAFETY: `ctx` points to the active stack-pinned `ActiveHelperContext` exclusively
    // borrowed for this synchronous Win64 helper call under `CompiledModule::invoke_lock`.
    let active = unsafe { &mut *ctx.cast::<ActiveHelperContext<'_, '_>>() };
    match active.ctx.store_field_i32(object_handle, field_slot, value) {
        Ok(()) => 0,
        Err(err) => {
            record_helper_fault(active, err);
            1
        }
    }
}

/// Audited `extern "win64"` helper reading a managed reference instance field with null check.
extern "win64" fn helper_load_field_ref(
    ctx: *mut OpaqueJitContext,
    object_handle: u64,
    field_slot: u32,
) -> u64 {
    if ctx.is_null() {
        return 0;
    }
    // SAFETY: `ctx` points to the active stack-pinned `ActiveHelperContext` exclusively
    // borrowed for this synchronous Win64 helper call under `CompiledModule::invoke_lock`.
    let active = unsafe { &mut *ctx.cast::<ActiveHelperContext<'_, '_>>() };
    match active.ctx.load_field_ref(object_handle, field_slot) {
        Ok(handle) => handle,
        Err(err) => {
            record_helper_fault(active, err);
            0
        }
    }
}

/// Audited `extern "win64"` helper writing a managed reference instance field with container
/// null check and generational write-barrier hook.
extern "win64" fn helper_store_field_ref(
    ctx: *mut OpaqueJitContext,
    object_handle: u64,
    field_slot: u32,
    value_handle: u64,
) -> i32 {
    if ctx.is_null() {
        return 1;
    }
    // SAFETY: `ctx` points to the active stack-pinned `ActiveHelperContext` exclusively
    // borrowed for this synchronous Win64 helper call under `CompiledModule::invoke_lock`.
    let active = unsafe { &mut *ctx.cast::<ActiveHelperContext<'_, '_>>() };
    match active
        .ctx
        .store_field_ref(object_handle, field_slot, value_handle)
    {
        Ok(()) => 0,
        Err(err) => {
            record_helper_fault(active, err);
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
