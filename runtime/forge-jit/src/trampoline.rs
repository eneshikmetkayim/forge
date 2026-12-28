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
    /// Computes IEEE-754 single-precision remainder (`a % b`, matching `ECMA-335` `rem`).
    pub frem_f32: extern "win64" fn(f32, f32) -> f32,
    /// Computes IEEE-754 double-precision remainder (`a % b`, matching `ECMA-335` `rem`).
    pub frem_f64: extern "win64" fn(f64, f64) -> f64,
    /// Allocates a 1D `float[]` array in `GcHeap` with live JIT frame root protection.
    pub alloc_array_f32: extern "win64" fn(*mut OpaqueJitContext, i32, *const u64, u32) -> u64,
    /// Allocates a 1D `double[]` array in `GcHeap` with live JIT frame root protection.
    pub alloc_array_f64: extern "win64" fn(*mut OpaqueJitContext, i32, *const u64, u32) -> u64,
    /// Reads a `float` element (raw `u32` bits zero-extended in `u64`) from a `float[]` array.
    pub array_load_f32: extern "win64" fn(*mut OpaqueJitContext, u64, i32) -> u64,
    /// Writes a `float` element (raw `u32` bits) into a `float[]` array.
    pub array_store_f32: extern "win64" fn(*mut OpaqueJitContext, u64, i32, u32) -> i32,
    /// Reads a `double` element (raw `u64` bits) from a `double[]` array.
    pub array_load_f64: extern "win64" fn(*mut OpaqueJitContext, u64, i32) -> u64,
    /// Writes a `double` element (raw `u64` bits) into a `double[]` array.
    pub array_store_f64: extern "win64" fn(*mut OpaqueJitContext, u64, i32, u64) -> i32,
    /// Loads a `float` instance field (raw `u32` bits zero-extended in `u64`).
    pub load_field_f32: extern "win64" fn(*mut OpaqueJitContext, u64, u32) -> u64,
    /// Stores a `float` instance field (raw `u32` bits).
    pub store_field_f32: extern "win64" fn(*mut OpaqueJitContext, u64, u32, u32) -> i32,
    /// Loads a `double` instance field (raw `u64` bits).
    pub load_field_f64: extern "win64" fn(*mut OpaqueJitContext, u64, u32) -> u64,
    /// Stores a `double` instance field (raw `u64` bits).
    pub store_field_f64: extern "win64" fn(*mut OpaqueJitContext, u64, u32, u64) -> i32,
    /// Non-throwing fast-path primitive array view resolver (`query_kind`: `0..=2` returns
    /// backing data pointer for `I32`/`F32`/`F64`, `3..=5` returns element length; returns
    /// `0` if the array is null or does not match the expected packed primitive kind).
    pub resolve_array_view: extern "win64" fn(*mut OpaqueJitContext, u64, u32) -> u64,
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
            frem_f32: helper_frem_f32,
            frem_f64: helper_frem_f64,
            alloc_array_f32: helper_alloc_array_f32,
            alloc_array_f64: helper_alloc_array_f64,
            array_load_f32: helper_array_load_f32,
            array_store_f32: helper_array_store_f32,
            array_load_f64: helper_array_load_f64,
            array_store_f64: helper_array_store_f64,
            load_field_f32: helper_load_field_f32,
            store_field_f32: helper_store_field_f32,
            load_field_f64: helper_load_field_f64,
            store_field_f64: helper_store_field_f64,
            resolve_array_view: helper_resolve_array_view,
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
///
/// `#[repr(C)]` pins:
/// - `gc_poll_needed` at byte offset `0` (Tier 2 fast-path GC check),
/// - `budget_enabled` at byte offset `4` (`1` when unified `max_steps` enforcement is active),
/// - `remaining_steps` at byte offset `8` (signed remaining step counter decremented inline at
///   JIT function entry and loop back-edge safepoints, trapping cleanly on `< 0` without any
///   extra FFI call or `unsafe` block — `F-05`).
#[repr(C)]
struct ActiveHelperContext<'a, 'b> {
    gc_poll_needed: u32,
    budget_enabled: u32,
    remaining_steps: i64,
    ctx: &'b mut JitRuntimeContext<'a>,
    trap_slot: &'b AtomicU32,
}

impl ActiveHelperContext<'_, '_> {
    fn sync_gc_poll_flag(&mut self) {
        self.gc_poll_needed = u32::from(self.ctx.needs_safepoint_poll());
    }
}

const _: () =
    assert!(core::mem::offset_of!(ActiveHelperContext<'static, 'static>, gc_poll_needed) == 0);
const _: () =
    assert!(core::mem::offset_of!(ActiveHelperContext<'static, 'static>, budget_enabled) == 4);
const _: () =
    assert!(core::mem::offset_of!(ActiveHelperContext<'static, 'static>, remaining_steps) == 8);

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
    let res = match active.ctx.poll_safepoint(&frame_roots) {
        Ok(()) => 0,
        Err(err) => {
            record_helper_fault(active, err);
            1
        }
    };
    active.sync_gc_poll_flag();
    res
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
    let res = match active.ctx.alloc_array_i32(length, &frame_roots) {
        Ok(handle) => handle,
        Err(err) => {
            record_helper_fault(active, err);
            0
        }
    };
    active.sync_gc_poll_flag();
    res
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
    let res = match active
        .ctx
        .alloc_instance(type_id, field_count, &frame_roots)
    {
        Ok(handle) => handle,
        Err(err) => {
            record_helper_fault(active, err);
            0
        }
    };
    active.sync_gc_poll_flag();
    res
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

/// Pure IEEE-754 single-precision remainder helper (`a % b`, never traps or unwinds).
extern "win64" fn helper_frem_f32(a: f32, b: f32) -> f32 {
    a % b
}

/// Pure IEEE-754 double-precision remainder helper (`a % b`, never traps or unwinds).
extern "win64" fn helper_frem_f64(a: f64, b: f64) -> f64 {
    a % b
}

extern "win64" fn helper_alloc_array_f32(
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
    let res = match active.ctx.alloc_array_f32(length, &frame_roots) {
        Ok(handle) => handle,
        Err(err) => {
            record_helper_fault(active, err);
            0
        }
    };
    active.sync_gc_poll_flag();
    res
}

extern "win64" fn helper_alloc_array_f64(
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
    let res = match active.ctx.alloc_array_f64(length, &frame_roots) {
        Ok(handle) => handle,
        Err(err) => {
            record_helper_fault(active, err);
            0
        }
    };
    active.sync_gc_poll_flag();
    res
}

extern "win64" fn helper_array_load_f32(
    ctx: *mut OpaqueJitContext,
    array_handle: u64,
    index: i32,
) -> u64 {
    if ctx.is_null() {
        return 0;
    }
    // SAFETY: `ctx` points to the active stack-pinned `ActiveHelperContext` exclusively
    // borrowed for this synchronous Win64 helper call under `CompiledModule::invoke_lock`.
    let active = unsafe { &mut *ctx.cast::<ActiveHelperContext<'_, '_>>() };
    match active.ctx.array_load_f32(array_handle, index) {
        Ok(bits) => u64::from(bits),
        Err(err) => {
            record_helper_fault(active, err);
            0
        }
    }
}

extern "win64" fn helper_array_store_f32(
    ctx: *mut OpaqueJitContext,
    array_handle: u64,
    index: i32,
    bits: u32,
) -> i32 {
    if ctx.is_null() {
        return 1;
    }
    // SAFETY: `ctx` points to the active stack-pinned `ActiveHelperContext` exclusively
    // borrowed for this synchronous Win64 helper call under `CompiledModule::invoke_lock`.
    let active = unsafe { &mut *ctx.cast::<ActiveHelperContext<'_, '_>>() };
    match active.ctx.array_store_f32(array_handle, index, bits) {
        Ok(()) => 0,
        Err(err) => {
            record_helper_fault(active, err);
            1
        }
    }
}

extern "win64" fn helper_array_load_f64(
    ctx: *mut OpaqueJitContext,
    array_handle: u64,
    index: i32,
) -> u64 {
    if ctx.is_null() {
        return 0;
    }
    // SAFETY: `ctx` points to the active stack-pinned `ActiveHelperContext` exclusively
    // borrowed for this synchronous Win64 helper call under `CompiledModule::invoke_lock`.
    let active = unsafe { &mut *ctx.cast::<ActiveHelperContext<'_, '_>>() };
    match active.ctx.array_load_f64(array_handle, index) {
        Ok(bits) => bits,
        Err(err) => {
            record_helper_fault(active, err);
            0
        }
    }
}

extern "win64" fn helper_array_store_f64(
    ctx: *mut OpaqueJitContext,
    array_handle: u64,
    index: i32,
    bits: u64,
) -> i32 {
    if ctx.is_null() {
        return 1;
    }
    // SAFETY: `ctx` points to the active stack-pinned `ActiveHelperContext` exclusively
    // borrowed for this synchronous Win64 helper call under `CompiledModule::invoke_lock`.
    let active = unsafe { &mut *ctx.cast::<ActiveHelperContext<'_, '_>>() };
    match active.ctx.array_store_f64(array_handle, index, bits) {
        Ok(()) => 0,
        Err(err) => {
            record_helper_fault(active, err);
            1
        }
    }
}

extern "win64" fn helper_load_field_f32(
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
    match active.ctx.load_field_f32(object_handle, field_slot) {
        Ok(bits) => u64::from(bits),
        Err(err) => {
            record_helper_fault(active, err);
            0
        }
    }
}

extern "win64" fn helper_store_field_f32(
    ctx: *mut OpaqueJitContext,
    object_handle: u64,
    field_slot: u32,
    bits: u32,
) -> i32 {
    if ctx.is_null() {
        return 1;
    }
    // SAFETY: `ctx` points to the active stack-pinned `ActiveHelperContext` exclusively
    // borrowed for this synchronous Win64 helper call under `CompiledModule::invoke_lock`.
    let active = unsafe { &mut *ctx.cast::<ActiveHelperContext<'_, '_>>() };
    match active.ctx.store_field_f32(object_handle, field_slot, bits) {
        Ok(()) => 0,
        Err(err) => {
            record_helper_fault(active, err);
            1
        }
    }
}

extern "win64" fn helper_load_field_f64(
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
    match active.ctx.load_field_f64(object_handle, field_slot) {
        Ok(bits) => bits,
        Err(err) => {
            record_helper_fault(active, err);
            0
        }
    }
}

extern "win64" fn helper_store_field_f64(
    ctx: *mut OpaqueJitContext,
    object_handle: u64,
    field_slot: u32,
    bits: u64,
) -> i32 {
    if ctx.is_null() {
        return 1;
    }
    // SAFETY: `ctx` points to the active stack-pinned `ActiveHelperContext` exclusively
    // borrowed for this synchronous Win64 helper call under `CompiledModule::invoke_lock`.
    let active = unsafe { &mut *ctx.cast::<ActiveHelperContext<'_, '_>>() };
    match active.ctx.store_field_f64(object_handle, field_slot, bits) {
        Ok(()) => 0,
        Err(err) => {
            record_helper_fault(active, err);
            1
        }
    }
}

/// Non-throwing audited `extern "win64"` helper resolving a packed 1D primitive array's
/// backing buffer pointer (`query_kind` in `0..=2`) or element length (`query_kind` in
/// `3..=5`). Returns `0` on null or mismatched kind without recording a trap so Tier 2 can
/// hoist view resolution into loop preheaders even for zero-trip loops.
extern "win64" fn helper_resolve_array_view(
    ctx: *mut OpaqueJitContext,
    array_handle: u64,
    query_kind: u32,
) -> u64 {
    if ctx.is_null() {
        return 0;
    }
    // SAFETY: `ctx` points to the active stack-pinned `ActiveHelperContext` exclusively
    // borrowed for this synchronous Win64 helper call under `CompiledModule::invoke_lock`.
    let active = unsafe { &mut *ctx.cast::<ActiveHelperContext<'_, '_>>() };
    active.ctx.try_resolve_array_view(array_handle, query_kind)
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
        ElementType::R4 => Ok(ManagedValue::F32(u32::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3],
        ]))),
        ElementType::R8 => Ok(ManagedValue::F64(value.cast_unsigned())),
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

/// Invokes a sealed Win64 entry-adapter thunk (`extern "win64" fn(*const u64, *mut u64)`)
/// that marshals arbitrary mixed integer/SSE2-float arguments into Win64 ABI registers
/// (`RCX..R9`, `XMM0..XMM3`, stack) and stores the raw return bits into `ret_slot`.
///
/// # Safety
///
/// `thunk_addr` MUST point to a live, sealed `PAGE_EXECUTE_READ` entry thunk emitted by
/// `forge-jit` matching `raw_args.len()` and `return_type`.
pub(crate) unsafe fn invoke_entry_thunk(
    thunk_addr: usize,
    raw_args: &[u64],
    has_return: bool,
) -> Option<i64> {
    let mut ret_bits: u64 = 0;
    // SAFETY: Caller guarantees `thunk_addr` is a valid sealed Win64 entry-adapter thunk
    // reading `raw_args.len()` elements from `raw_args.as_ptr()` and writing to `&mut ret_bits`.
    let f: extern "win64" fn(*const u64, *mut u64) = unsafe { transmute(thunk_addr) };
    f(raw_args.as_ptr(), &raw mut ret_bits);
    if has_return {
        Some(ret_bits.cast_signed())
    } else {
        None
    }
}

/// Safe dispatch helper owned by [`CompiledModule`](crate::CompiledModule) that invokes a
/// live sealed code buffer using either the Win64 entry-adapter thunk (when `entry_thunk_addr`
/// is `Some`) or the direct integer Win64 trampolines above.
pub(crate) fn invoke_sealed(
    entry_addr: usize,
    entry_thunk_addr: Option<usize>,
    return_type: Option<IrType>,
    raw_args: &[i64],
) -> Result<Option<i64>> {
    if let Some(thunk_addr) = entry_thunk_addr {
        let u64_args: Vec<u64> = raw_args.iter().map(|v| v.cast_unsigned()).collect();
        // SAFETY: `CompiledModule` owns the live sealed `ExecutableCodeBuffer` and emitted
        // the entry thunk at `thunk_addr` for this exact entry signature.
        let ret = unsafe { invoke_entry_thunk(thunk_addr, &u64_args, return_type.is_some()) };
        return Ok(ret);
    }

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
        Some(IrType::F32 | IrType::F64) => Err(ForgeError::runtime(
            760,
            "floating-point JIT return type requires Win64 entry thunk",
        )),
    }
}

/// Safe dispatch helper owned by [`CompiledModule`](crate::CompiledModule) that binds a
/// live [`JitRuntimeContext`] into `ctx_slot` for the synchronous duration of the native
/// Win64 invocation and unconditionally clears `ctx_slot` on return.
pub(crate) fn invoke_sealed_with_context(
    entry_addr: usize,
    entry_thunk_addr: Option<usize>,
    return_type: Option<IrType>,
    raw_args: &[i64],
    ctx_slot: &AtomicUsize,
    trap_slot: &AtomicU32,
    ctx: &mut JitRuntimeContext<'_>,
) -> Result<Option<i64>> {
    let gc_poll_needed = u32::from(ctx.needs_safepoint_poll());
    let (budget_enabled, remaining_steps) = match ctx.step_budget_remaining() {
        Some(rem) => (1u32, rem),
        None => (0u32, i64::MAX),
    };
    let mut active = ActiveHelperContext {
        gc_poll_needed,
        budget_enabled,
        remaining_steps,
        ctx,
        trap_slot,
    };
    let active_addr = (&raw mut active).addr();
    ctx_slot.store(active_addr, Ordering::Release);
    let _guard = CtxSlotGuard { slot: ctx_slot };
    let res = invoke_sealed(entry_addr, entry_thunk_addr, return_type, raw_args);
    let final_remaining = active.remaining_steps;
    active.ctx.sync_step_budget_after_call(final_remaining);
    res
}
