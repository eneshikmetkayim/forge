//! High-level W^X JIT compilation, runtime helper context, and native execution engine
//! ([`JitExecutionEngine`], [`CompiledModule`], and [`JitRuntimeContext`]).

use core::pin::Pin;
use core::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::Mutex;

use forge_cts::{FieldDescriptor, StaticStorage, TypeTable};
use forge_foundation::{ForgeError, Result};
use forge_gc::{ArrayElementKind, GcHeap, GcRef, ManagedValue, TypeId};
use forge_ir::{
    IrFunction, IrModule, IrType, JitEligibility, JitFaultKind, LoweringOutcome, StaticFieldRef,
    lower_assembly_method_group,
};
use forge_metadata::{Metadata, MetadataToken};
use forge_pe::PeImage;
use forge_windows::ExecutableCodeBuffer;

use crate::compiler::{
    CompileReport, GcStackMap, OptLevel, RuntimeCodegenBindings,
    compile_module_with_bindings_and_level,
};
use crate::trampoline::{
    JitHelperTable, invoke_sealed, invoke_sealed_with_context, managed_value_from_jit_i64,
};

/// Default upper bound on single JIT array allocation length matching `RuntimeResourcePolicy`.
const MAX_JIT_ARRAY_LENGTH: usize = 4_194_304;

/// Typed primitive or GC-reference value passed to or returned from a JIT-compiled method.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum JitValue {
    /// 32-bit signed integer (`int32`).
    I32(i32),
    /// 64-bit signed integer (`int64`).
    I64(i64),
    /// 32-bit IEEE-754 single-precision float (`float32`), stored as raw bits.
    F32(u32),
    /// 64-bit IEEE-754 double-precision float (`float64`), stored as raw bits.
    F64(u64),
    /// Managed GC object reference (`None` represents `null`).
    GcRef(Option<GcRef>),
}

impl JitValue {
    /// Constructs a [`JitValue::F32`] from an IEEE-754 `f32`.
    pub const fn from_f32(v: f32) -> Self {
        Self::F32(v.to_bits())
    }

    /// Constructs a [`JitValue::F64`] from an IEEE-754 `f64`.
    pub const fn from_f64(v: f64) -> Self {
        Self::F64(v.to_bits())
    }

    /// Returns the `f32` value if this value is [`JitValue::F32`].
    pub const fn as_f32(self) -> Option<f32> {
        match self {
            Self::F32(bits) => Some(f32::from_bits(bits)),
            _ => None,
        }
    }

    /// Returns the `f64` value if this value is [`JitValue::F64`].
    pub const fn as_f64(self) -> Option<f64> {
        match self {
            Self::F64(bits) => Some(f64::from_bits(bits)),
            _ => None,
        }
    }

    /// Returns the corresponding [`IrType`] for this value.
    pub const fn ir_type(self) -> IrType {
        match self {
            Self::I32(_) => IrType::I32,
            Self::I64(_) => IrType::I64,
            Self::F32(_) => IrType::F32,
            Self::F64(_) => IrType::F64,
            Self::GcRef(_) => IrType::GC_REF,
        }
    }

    const fn as_win64_raw(self) -> i64 {
        match self {
            Self::I32(v) => v as i64,
            Self::I64(v) => v,
            Self::F32(bits) => (bits as u64).cast_signed(),
            Self::F64(bits) => bits.cast_signed(),
            Self::GcRef(Some(r)) => r.to_raw_u64().cast_signed(),
            Self::GcRef(None) => 0,
        }
    }
}

/// Safe Rust runtime context bridged into executing native Windows x64 JIT code via
/// [`JitHelperTable`] for static field access (`StaticStorage`), managed heap/array/object
/// allocation (`GcHeap`), generational write-barrier hooks, managed fault tracking, and live
/// GC safepoint polls (`GcHeap::collect`).
pub struct JitRuntimeContext<'a> {
    heap: &'a mut GcHeap,
    statics: &'a mut StaticStorage,
    static_fields: &'a [FieldDescriptor],
    external_roots: &'a [GcRef],
    types: Option<&'a TypeTable>,
    jit_root_stack: Vec<GcRef>,
    jit_root_frame_lens: Vec<usize>,
    force_collect_once: bool,
    safepoint_polls: u64,
    safepoint_gc_cycles: u64,
    safepoint_reclaimed_objects: u64,
    jit_allocations: u64,
    write_barrier_hits: u64,
    jit_exceptions_unwound: u64,
    step_budget_limit: Option<u64>,
    initial_remaining_steps: i64,
    remaining_steps: i64,
    budget_enabled: bool,
    budget_exhausted: bool,
    max_array_elements: usize,
    fault: JitFaultKind,
    last_error: Option<ForgeError>,
}

impl<'a> JitRuntimeContext<'a> {
    /// Creates a new [`JitRuntimeContext`] bound to the active managed heap, static field
    /// storage, dense static field descriptors (1:1 with `CompiledModule::static_fields`),
    /// and any external GC roots (e.g., Tier 0 interpreter call frames and interned strings).
    pub fn new(
        heap: &'a mut GcHeap,
        statics: &'a mut StaticStorage,
        static_fields: &'a [FieldDescriptor],
        external_roots: &'a [GcRef],
    ) -> Self {
        Self {
            heap,
            statics,
            static_fields,
            external_roots,
            types: None,
            jit_root_stack: Vec::new(),
            jit_root_frame_lens: Vec::new(),
            force_collect_once: false,
            safepoint_polls: 0,
            safepoint_gc_cycles: 0,
            safepoint_reclaimed_objects: 0,
            jit_allocations: 0,
            write_barrier_hits: 0,
            jit_exceptions_unwound: 0,
            step_budget_limit: None,
            initial_remaining_steps: i64::MAX,
            remaining_steps: i64::MAX,
            budget_enabled: false,
            budget_exhausted: false,
            max_array_elements: MAX_JIT_ARRAY_LENGTH,
            fault: JitFaultKind::None,
            last_error: None,
        }
    }

    /// Configures a unified execution step budget (`F-05`) shared between `forge-interpreter`
    /// and Tier 1 / Tier 2 native x64 JIT execution.
    #[must_use]
    pub fn with_step_budget(mut self, remaining_steps: u64, max_steps_limit: u64) -> Self {
        let clamped = i64::try_from(remaining_steps).unwrap_or(i64::MAX);
        self.step_budget_limit = Some(max_steps_limit);
        self.initial_remaining_steps = clamped;
        self.remaining_steps = clamped;
        self.budget_enabled = true;
        self.budget_exhausted = false;
        self
    }

    /// Configures the maximum element count permitted for any single JIT array allocation.
    #[must_use]
    pub const fn with_max_array_elements(mut self, max_array_elements: usize) -> Self {
        self.max_array_elements = max_array_elements;
        self
    }

    /// Returns the remaining step budget after native JIT execution (or `i64::MAX` if unbounded).
    pub const fn remaining_steps(&self) -> i64 {
        self.remaining_steps
    }

    /// Returns `true` if native JIT execution exhausted the configured `max_steps` budget.
    pub const fn budget_exhausted(&self) -> bool {
        self.budget_exhausted
    }

    /// Returns the number of steps consumed during the native JIT invocation (when a step
    /// budget was configured).
    pub const fn steps_consumed(&self) -> u64 {
        if !self.budget_enabled {
            return 0;
        }
        let rem = if self.remaining_steps < 0 {
            0
        } else {
            self.remaining_steps
        };
        let used = self.initial_remaining_steps.saturating_sub(rem);
        if used <= 0 { 0 } else { used.cast_unsigned() }
    }

    pub(crate) const fn step_budget_remaining(&self) -> Option<i64> {
        if self.budget_enabled {
            Some(self.remaining_steps)
        } else {
            None
        }
    }

    pub(crate) const fn step_budget_limit(&self) -> Option<u64> {
        self.step_budget_limit
    }

    pub(crate) const fn sync_step_budget_after_call(&mut self, final_remaining: i64) {
        if self.budget_enabled {
            self.remaining_steps = final_remaining;
            if final_remaining < 0 {
                self.budget_exhausted = true;
            }
        }
    }

    pub(crate) const fn mark_budget_exhausted(&mut self) {
        self.budget_exhausted = true;
    }

    /// Binds the assembly's [`TypeTable`] so JIT `AllocInstance` initializes instance field
    /// slots with exact `forge-cts` default values (matching Tier 0 `newobj` 1:1).
    #[must_use]
    pub const fn with_type_table(mut self, types: &'a TypeTable) -> Self {
        self.types = Some(types);
        self
    }

    /// Forces the next native JIT safepoint or allocation encountered during this invocation
    /// to run a full deterministic `GcHeap::collect` cycle even if the automatic allocation
    /// threshold has not yet been reached.
    #[must_use]
    pub const fn with_force_collect_once(mut self, force: bool) -> Self {
        self.force_collect_once = force;
        self
    }

    /// Returns the total number of native JIT safepoint polls handled during this invocation.
    pub const fn safepoint_polls(&self) -> u64 {
        self.safepoint_polls
    }

    /// Returns the number of `GcHeap::collect` cycles triggered by native JIT safepoints or
    /// allocations during this invocation.
    pub const fn safepoint_gc_cycles(&self) -> u64 {
        self.safepoint_gc_cycles
    }

    /// Returns the total number of unreachable objects reclaimed during native JIT GC cycles.
    pub const fn safepoint_reclaimed_objects(&self) -> u64 {
        self.safepoint_reclaimed_objects
    }

    /// Returns the number of managed heap allocations (arrays and class instances) performed
    /// by native JIT helpers during this invocation.
    pub const fn jit_allocations(&self) -> u64 {
        self.jit_allocations
    }

    /// Returns the number of generational write-barrier hooks executed on reference-field
    /// stores during this invocation.
    pub const fn write_barrier_hits(&self) -> u64 {
        self.write_barrier_hits
    }

    /// Returns the number of managed CLR exceptions unwound from native JIT frames during
    /// this invocation.
    pub const fn jit_exceptions_unwound(&self) -> u64 {
        self.jit_exceptions_unwound
    }

    /// Returns the active [`JitFaultKind`] recorded during this invocation.
    pub const fn fault(&self) -> JitFaultKind {
        self.fault
    }

    /// Takes the structured [`ForgeError`] recorded by a failed JIT runtime helper, if any.
    pub fn take_error(&mut self) -> Option<ForgeError> {
        self.last_error.take()
    }

    pub(crate) const fn set_fault(&mut self, fault: JitFaultKind) {
        if !self.fault.is_fault() {
            self.fault = fault;
        }
    }

    pub(crate) const fn record_exception_unwound(&mut self) {
        self.jit_exceptions_unwound += 1;
    }

    pub(crate) fn record_error(&mut self, err: ForgeError) {
        if self.last_error.is_none() {
            self.last_error = Some(err);
        }
    }

    pub(crate) fn push_frame_roots(&mut self, roots: &[GcRef]) {
        self.jit_root_frame_lens.push(roots.len());
        self.jit_root_stack.extend_from_slice(roots);
    }

    pub(crate) fn pop_frame_roots(&mut self) {
        if let Some(pushed_len) = self.jit_root_frame_lens.pop() {
            let new_len = self.jit_root_stack.len().saturating_sub(pushed_len);
            self.jit_root_stack.truncate(new_len);
        }
    }

    pub(crate) fn load_static_i64(&self, field_slot: u32) -> Result<i64> {
        let idx = usize::try_from(field_slot)
            .map_err(|_| ForgeError::runtime(787, "static field slot exceeds usize"))?;
        let field = self.static_fields.get(idx).ok_or_else(|| {
            ForgeError::runtime(
                787,
                format!(
                    "JIT load_static_i64 slot {field_slot} out of bounds (count={})",
                    self.static_fields.len()
                ),
            )
        })?;
        match self.statics.get_field(field)? {
            ManagedValue::I32(v) => Ok(i64::from(v)),
            ManagedValue::I64(v) => Ok(v),
            ManagedValue::F32(bits) => Ok(u64::from(bits).cast_signed()),
            ManagedValue::F64(bits) => Ok(bits.cast_signed()),
            ManagedValue::Bool(b) => Ok(i64::from(b)),
            other => Err(ForgeError::runtime(
                787,
                format!(
                    "JIT static field `{}` held unsupported value {other}",
                    field.name
                ),
            )),
        }
    }

    pub(crate) fn store_static_i64(&mut self, field_slot: u32, value: i64) -> Result<()> {
        let idx = usize::try_from(field_slot)
            .map_err(|_| ForgeError::runtime(787, "static field slot exceeds usize"))?;
        let field = self.static_fields.get(idx).ok_or_else(|| {
            ForgeError::runtime(
                787,
                format!(
                    "JIT store_static_i64 slot {field_slot} out of bounds (count={})",
                    self.static_fields.len()
                ),
            )
        })?;
        let managed = managed_value_from_jit_i64(&field.field_type, value)?;
        self.statics.set_field(field, managed)
    }

    fn maybe_collect_with_frame_roots(&mut self, jit_frame_roots: &[GcRef]) -> Result<()> {
        let should_collect = self.force_collect_once || self.heap.should_collect();
        if !should_collect {
            return Ok(());
        }
        self.force_collect_once = false;

        let mut all_roots = Vec::with_capacity(
            self.external_roots.len() + self.jit_root_stack.len() + jit_frame_roots.len() + 8,
        );
        all_roots.extend_from_slice(self.external_roots);
        all_roots.extend_from_slice(&self.jit_root_stack);
        all_roots.extend_from_slice(jit_frame_roots);
        self.statics.collect_roots(&mut all_roots);

        let report = self.heap.collect(&all_roots)?;
        self.safepoint_gc_cycles += 1;
        self.safepoint_reclaimed_objects +=
            u64::try_from(report.reclaimed_objects).unwrap_or(u64::MAX);
        Ok(())
    }

    /// Returns `true` if a GC safepoint collection is currently requested or thresholded.
    pub(crate) const fn needs_safepoint_poll(&self) -> bool {
        self.force_collect_once || self.heap.should_collect()
    }

    pub(crate) fn poll_safepoint(&mut self, jit_frame_roots: &[GcRef]) -> Result<()> {
        self.safepoint_polls += 1;
        self.maybe_collect_with_frame_roots(jit_frame_roots)
    }

    pub(crate) fn alloc_array_i32(
        &mut self,
        length: i32,
        jit_frame_roots: &[GcRef],
    ) -> Result<u64> {
        if length < 0 {
            self.set_fault(JitFaultKind::NegativeArrayLength);
            return Err(ForgeError::runtime(
                523,
                format!("System.OverflowException: negative array length {length} in JIT"),
            ));
        }
        let Ok(len) = usize::try_from(length) else {
            self.set_fault(JitFaultKind::NegativeArrayLength);
            return Err(ForgeError::runtime(
                523,
                "System.OverflowException: array length exceeds platform usize",
            ));
        };
        if len > self.max_array_elements {
            self.set_fault(JitFaultKind::RuntimeError);
            return Err(ForgeError::runtime(
                541,
                format!(
                    "JIT array length {len} exceeds guardrail limit {}",
                    self.max_array_elements
                ),
            ));
        }

        let estimated = len
            .saturating_mul(ArrayElementKind::I32.element_byte_size())
            .saturating_add(forge_gc::HeapObject::OBJECT_HEADER_BYTES);
        if self.heap.would_exceed_bytes(estimated) {
            self.force_collect_once = true;
        }
        self.maybe_collect_with_frame_roots(jit_frame_roots)?;
        let gc_ref = self.heap.alloc_array(ArrayElementKind::I32, len)?;
        self.jit_allocations += 1;
        Ok(gc_ref.to_raw_u64())
    }

    pub(crate) fn array_len(&mut self, array_handle: u64) -> Result<i64> {
        let obj_ref = self.decode_non_null_ref(array_handle, "ldlen/String.get_Length")?;
        if matches!(self.heap.get(obj_ref)?, forge_gc::HeapObject::String(_)) {
            let len = self.heap.string_utf16_len(obj_ref)?;
            return i64::try_from(len)
                .map_err(|_| ForgeError::runtime(541, "string length exceeds i64 range in JIT"));
        }
        let (_, len) = self.heap.array_info(obj_ref)?;
        i64::try_from(len)
            .map_err(|_| ForgeError::runtime(541, "array length exceeds i64 range in JIT"))
    }

    /// Non-throwing primitive array / `System.String` UTF-16 view resolver for Tier 2 hoisted loops.
    ///
    /// - `query_kind` `0`/`1`/`2`/`6`/`8`/`10`/`12`: returns backing buffer address for `I32`/`F32`/`F64`/`I64`/`U8`/`U16`/`StringUtf16`
    /// - `query_kind` `3`/`4`/`5`/`7`/`9`/`11`/`13`: returns element count (`u32`) for `I32`/`F32`/`F64`/`I64`/`U8`/`U16`/`StringUtf16`
    ///
    /// Returns `0` when `array_handle == 0` (null), stale, or does not match the expected kind.
    pub(crate) fn try_resolve_array_view(&mut self, array_handle: u64, query_kind: u32) -> u64 {
        let Some(arr_ref) = GcRef::from_raw_u64(array_handle) else {
            return 0;
        };
        if query_kind == 12 || query_kind == 13 {
            let Some((addr, len)) = self.heap.string_utf16_raw_view(arr_ref) else {
                return 0;
            };
            return if query_kind == 13 {
                u64::try_from(len).unwrap_or(0)
            } else {
                addr as u64
            };
        }
        let (expected_kind, want_len) = match query_kind {
            0 => (ArrayElementKind::I32, false),
            1 => (ArrayElementKind::F32, false),
            2 => (ArrayElementKind::F64, false),
            3 => (ArrayElementKind::I32, true),
            4 => (ArrayElementKind::F32, true),
            5 => (ArrayElementKind::F64, true),
            6 => (ArrayElementKind::I64, false),
            7 => (ArrayElementKind::I64, true),
            8 => (ArrayElementKind::U8, false),
            9 => (ArrayElementKind::U8, true),
            10 => (ArrayElementKind::U16, false),
            11 => (ArrayElementKind::U16, true),
            _ => return 0,
        };
        let Some((addr, len)) = self.heap.array_primitive_raw_view(arr_ref, expected_kind) else {
            return 0;
        };
        if want_len {
            u64::try_from(len).unwrap_or(0)
        } else {
            addr as u64
        }
    }

    pub(crate) fn array_load_i32(&mut self, array_handle: u64, index: i32) -> Result<i64> {
        let obj_ref = self.decode_non_null_ref(array_handle, "ldelem.i4/String.get_Chars")?;
        if matches!(self.heap.get(obj_ref)?, forge_gc::HeapObject::String(_)) {
            let len = self.heap.string_utf16_len(obj_ref)?;
            let Ok(idx) = usize::try_from(index) else {
                self.set_fault(JitFaultKind::IndexOutOfRange);
                return Err(ForgeError::runtime(
                    542,
                    format!(
                        "System.IndexOutOfRangeException: negative string index {index} (length={len})"
                    ),
                ));
            };
            let Some(unit) = self.heap.string_utf16_char_at(obj_ref, idx)? else {
                self.set_fault(JitFaultKind::IndexOutOfRange);
                return Err(ForgeError::runtime(
                    542,
                    format!(
                        "System.IndexOutOfRangeException: string index {idx} out of bounds (length={len})"
                    ),
                ));
            };
            return Ok(i64::from(unit));
        }
        let idx = self.check_array_bounds(obj_ref, index)?;
        let (_, val) = self.heap.get_array_element(obj_ref, idx)?;
        match val {
            ManagedValue::I32(v) => Ok(i64::from(v)),
            other => Err(ForgeError::runtime(
                787,
                format!("JIT array_load_i32 encountered non-i32 element {other}"),
            )),
        }
    }

    pub(crate) fn array_store_i32(
        &mut self,
        array_handle: u64,
        index: i32,
        value: i32,
    ) -> Result<()> {
        let arr_ref = self.decode_non_null_ref(array_handle, "stelem.i4")?;
        let idx = self.check_array_bounds(arr_ref, index)?;
        self.heap
            .set_array_element(arr_ref, idx, ManagedValue::I32(value))
    }

    pub(crate) fn alloc_array_f32(
        &mut self,
        length: i32,
        jit_frame_roots: &[GcRef],
    ) -> Result<u64> {
        self.alloc_array_kind(ArrayElementKind::F32, length, jit_frame_roots)
    }

    pub(crate) fn alloc_array_f64(
        &mut self,
        length: i32,
        jit_frame_roots: &[GcRef],
    ) -> Result<u64> {
        self.alloc_array_kind(ArrayElementKind::F64, length, jit_frame_roots)
    }

    fn alloc_array_kind(
        &mut self,
        kind: ArrayElementKind,
        length: i32,
        jit_frame_roots: &[GcRef],
    ) -> Result<u64> {
        if length < 0 {
            self.set_fault(JitFaultKind::NegativeArrayLength);
            return Err(ForgeError::runtime(
                523,
                format!("System.OverflowException: negative array length {length} in JIT"),
            ));
        }
        let Ok(len) = usize::try_from(length) else {
            self.set_fault(JitFaultKind::NegativeArrayLength);
            return Err(ForgeError::runtime(
                523,
                "System.OverflowException: array length exceeds platform usize",
            ));
        };
        if len > self.max_array_elements {
            self.set_fault(JitFaultKind::RuntimeError);
            return Err(ForgeError::runtime(
                541,
                format!(
                    "JIT array length {len} exceeds guardrail limit {}",
                    self.max_array_elements
                ),
            ));
        }
        let estimated = len
            .saturating_mul(kind.element_byte_size())
            .saturating_add(forge_gc::HeapObject::OBJECT_HEADER_BYTES);
        if self.heap.would_exceed_bytes(estimated) {
            self.force_collect_once = true;
        }
        self.maybe_collect_with_frame_roots(jit_frame_roots)?;
        let gc_ref = self.heap.alloc_array(kind, len)?;
        self.jit_allocations += 1;
        Ok(gc_ref.to_raw_u64())
    }

    pub(crate) fn array_load_f32(&mut self, array_handle: u64, index: i32) -> Result<u32> {
        let arr_ref = self.decode_non_null_ref(array_handle, "ldelem.r4")?;
        let idx = self.check_array_bounds(arr_ref, index)?;
        let (_, val) = self.heap.get_array_element(arr_ref, idx)?;
        match val {
            ManagedValue::F32(bits) => Ok(bits),
            other => Err(ForgeError::runtime(
                787,
                format!("JIT array_load_f32 encountered non-f32 element {other}"),
            )),
        }
    }

    pub(crate) fn array_store_f32(
        &mut self,
        array_handle: u64,
        index: i32,
        bits: u32,
    ) -> Result<()> {
        let arr_ref = self.decode_non_null_ref(array_handle, "stelem.r4")?;
        let idx = self.check_array_bounds(arr_ref, index)?;
        self.heap
            .set_array_element(arr_ref, idx, ManagedValue::F32(bits))
    }

    pub(crate) fn array_load_f64(&mut self, array_handle: u64, index: i32) -> Result<u64> {
        let arr_ref = self.decode_non_null_ref(array_handle, "ldelem.r8/i8")?;
        let idx = self.check_array_bounds(arr_ref, index)?;
        let (_, val) = self.heap.get_array_element(arr_ref, idx)?;
        match val {
            ManagedValue::F64(bits) => Ok(bits),
            ManagedValue::I64(v) => Ok(v.cast_unsigned()),
            other => Err(ForgeError::runtime(
                787,
                format!("JIT array_load_64 encountered non-64-bit element {other}"),
            )),
        }
    }

    pub(crate) fn array_store_f64(
        &mut self,
        array_handle: u64,
        index: i32,
        bits: u64,
    ) -> Result<()> {
        let arr_ref = self.decode_non_null_ref(array_handle, "stelem.r8/i8")?;
        let idx = self.check_array_bounds(arr_ref, index)?;
        let (elem_kind, _) = self.heap.array_info(arr_ref)?;
        let val = match elem_kind {
            ArrayElementKind::I64 => ManagedValue::I64(bits.cast_signed()),
            _ => ManagedValue::F64(bits),
        };
        self.heap.set_array_element(arr_ref, idx, val)
    }

    pub(crate) fn load_field_f32(&mut self, object_handle: u64, field_slot: u32) -> Result<u32> {
        let obj_ref = self.decode_non_null_ref(object_handle, "ldfld.f32")?;
        let slot = usize::try_from(field_slot)
            .map_err(|_| ForgeError::runtime(787, "JIT field_slot exceeds usize"))?;
        match self.heap.get_field(obj_ref, slot)? {
            ManagedValue::F32(bits) => Ok(bits),
            ManagedValue::Null => Ok(0),
            other => Err(ForgeError::runtime(
                787,
                format!("JIT load_field_f32 slot {field_slot} held non-f32 value {other}"),
            )),
        }
    }

    pub(crate) fn store_field_f32(
        &mut self,
        object_handle: u64,
        field_slot: u32,
        bits: u32,
    ) -> Result<()> {
        let obj_ref = self.decode_non_null_ref(object_handle, "stfld.f32")?;
        let slot = usize::try_from(field_slot)
            .map_err(|_| ForgeError::runtime(787, "JIT field_slot exceeds usize"))?;
        self.heap.set_field(obj_ref, slot, ManagedValue::F32(bits))
    }

    pub(crate) fn load_field_f64(&mut self, object_handle: u64, field_slot: u32) -> Result<u64> {
        let obj_ref = self.decode_non_null_ref(object_handle, "ldfld.f64")?;
        let slot = usize::try_from(field_slot)
            .map_err(|_| ForgeError::runtime(787, "JIT field_slot exceeds usize"))?;
        match self.heap.get_field(obj_ref, slot)? {
            ManagedValue::F64(bits) => Ok(bits),
            ManagedValue::Null => Ok(0),
            other => Err(ForgeError::runtime(
                787,
                format!("JIT load_field_f64 slot {field_slot} held non-f64 value {other}"),
            )),
        }
    }

    pub(crate) fn store_field_f64(
        &mut self,
        object_handle: u64,
        field_slot: u32,
        bits: u64,
    ) -> Result<()> {
        let obj_ref = self.decode_non_null_ref(object_handle, "stfld.f64")?;
        let slot = usize::try_from(field_slot)
            .map_err(|_| ForgeError::runtime(787, "JIT field_slot exceeds usize"))?;
        self.heap.set_field(obj_ref, slot, ManagedValue::F64(bits))
    }

    pub(crate) fn alloc_instance(
        &mut self,
        type_id: u32,
        field_count: u32,
        jit_frame_roots: &[GcRef],
    ) -> Result<u64> {
        if type_id == TypeId::INT64.raw() {
            return self.alloc_array_kind(
                ArrayElementKind::I64,
                field_count.cast_signed(),
                jit_frame_roots,
            );
        }
        if type_id == TypeId::BYTE.raw() {
            return self.alloc_array_kind(
                ArrayElementKind::U8,
                field_count.cast_signed(),
                jit_frame_roots,
            );
        }
        if type_id == TypeId::CHAR.raw() || type_id == TypeId::UINT16.raw() {
            return self.alloc_array_kind(
                ArrayElementKind::U16,
                field_count.cast_signed(),
                jit_frame_roots,
            );
        }
        self.maybe_collect_with_frame_roots(jit_frame_roots)?;
        let tid = TypeId::from_raw(type_id);
        let expected_fields = usize::try_from(field_count)
            .map_err(|_| ForgeError::runtime(787, "JIT field_count exceeds usize"))?;
        let fields = if let Some(types) = self.types
            && let Ok(desc) = types.get(tid)
            && desc.instance_fields.len() == expected_fields
        {
            desc.instance_fields.default_values()
        } else {
            vec![ManagedValue::Null; expected_fields]
        };
        let gc_ref = self.heap.alloc_instance(tid, fields)?;
        self.jit_allocations += 1;
        Ok(gc_ref.to_raw_u64())
    }

    pub(crate) fn load_field_i32(&mut self, object_handle: u64, field_slot: u32) -> Result<i64> {
        let obj_ref = self.decode_non_null_ref(object_handle, "ldfld.i32")?;
        let slot = usize::try_from(field_slot)
            .map_err(|_| ForgeError::runtime(787, "JIT field_slot exceeds usize"))?;
        match self.heap.get_field(obj_ref, slot)? {
            ManagedValue::I32(v) => Ok(i64::from(v)),
            ManagedValue::Bool(b) => Ok(i64::from(b)),
            ManagedValue::Null => Ok(0),
            other => Err(ForgeError::runtime(
                787,
                format!("JIT load_field_i32 slot {field_slot} held non-i32 value {other}"),
            )),
        }
    }

    pub(crate) fn store_field_i32(
        &mut self,
        object_handle: u64,
        field_slot: u32,
        value: i32,
    ) -> Result<()> {
        let obj_ref = self.decode_non_null_ref(object_handle, "stfld.i32")?;
        let slot = usize::try_from(field_slot)
            .map_err(|_| ForgeError::runtime(787, "JIT field_slot exceeds usize"))?;
        self.heap.set_field(obj_ref, slot, ManagedValue::I32(value))
    }

    pub(crate) fn load_field_ref(&mut self, object_handle: u64, field_slot: u32) -> Result<u64> {
        let obj_ref = self.decode_non_null_ref(object_handle, "ldfld.ref")?;
        let slot = usize::try_from(field_slot)
            .map_err(|_| ForgeError::runtime(787, "JIT field_slot exceeds usize"))?;
        match self.heap.get_field(obj_ref, slot)? {
            ManagedValue::Null => Ok(0),
            ManagedValue::Object(child) => Ok(child.to_raw_u64()),
            other => Err(ForgeError::runtime(
                787,
                format!("JIT load_field_ref slot {field_slot} held non-reference value {other}"),
            )),
        }
    }

    /// Generational write-barrier hook invoked on every reference-field store from native JIT
    /// code: validates both `container_ref` and any non-null `stored_ref` are live handles in
    /// `GcHeap` and increments `write_barrier_hits`.
    pub(crate) fn record_write_barrier(
        &mut self,
        container_ref: GcRef,
        stored_ref: Option<GcRef>,
    ) -> Result<()> {
        if !self.heap.is_live(container_ref) {
            self.set_fault(JitFaultKind::RuntimeError);
            return Err(ForgeError::runtime(
                505,
                format!("write barrier observed stale container handle {container_ref}"),
            ));
        }
        if let Some(child) = stored_ref
            && !self.heap.is_live(child)
        {
            self.set_fault(JitFaultKind::RuntimeError);
            return Err(ForgeError::runtime(
                505,
                format!("write barrier observed stale stored reference {child}"),
            ));
        }
        self.write_barrier_hits += 1;
        Ok(())
    }

    pub(crate) fn store_field_ref(
        &mut self,
        object_handle: u64,
        field_slot: u32,
        value_handle: u64,
    ) -> Result<()> {
        let container_ref = self.decode_non_null_ref(object_handle, "stfld.ref")?;
        let stored_ref = if value_handle == 0 {
            None
        } else {
            let Some(child) = GcRef::from_raw_u64(value_handle) else {
                self.set_fault(JitFaultKind::RuntimeError);
                return Err(ForgeError::runtime(
                    789,
                    format!(
                        "JIT store_field_ref passed invalid GcRef bit pattern 0x{value_handle:016X}"
                    ),
                ));
            };
            Some(child)
        };
        self.record_write_barrier(container_ref, stored_ref)?;
        let slot = usize::try_from(field_slot)
            .map_err(|_| ForgeError::runtime(787, "JIT field_slot exceeds usize"))?;
        let managed = stored_ref.map_or(ManagedValue::Null, ManagedValue::Object);
        self.heap.set_field(container_ref, slot, managed)
    }

    fn decode_non_null_ref(&mut self, handle: u64, op: &str) -> Result<GcRef> {
        if handle == 0 {
            self.set_fault(JitFaultKind::NullReference);
            return Err(ForgeError::runtime(
                540,
                format!("System.NullReferenceException: null object reference in JIT {op}"),
            ));
        }
        GcRef::from_raw_u64(handle).ok_or_else(|| {
            self.set_fault(JitFaultKind::RuntimeError);
            ForgeError::runtime(
                789,
                format!("JIT {op} passed invalid GcRef bit pattern 0x{handle:016X}"),
            )
        })
    }

    fn check_array_bounds(&mut self, arr_ref: GcRef, index: i32) -> Result<usize> {
        let (_, len) = self.heap.array_info(arr_ref)?;
        if index < 0 {
            self.set_fault(JitFaultKind::IndexOutOfRange);
            return Err(ForgeError::runtime(
                542,
                format!(
                    "System.IndexOutOfRangeException: negative array index {index} (length={len})"
                ),
            ));
        }
        let Ok(idx) = usize::try_from(index) else {
            self.set_fault(JitFaultKind::IndexOutOfRange);
            return Err(ForgeError::runtime(
                542,
                format!("System.IndexOutOfRangeException: index {index} out of bounds"),
            ));
        };
        if idx >= len {
            self.set_fault(JitFaultKind::IndexOutOfRange);
            return Err(ForgeError::runtime(
                542,
                format!(
                    "System.IndexOutOfRangeException: array index {idx} out of bounds (length={len})"
                ),
            ));
        }
        Ok(idx)
    }
}

/// Cumulative diagnostic metrics tracked by [`JitExecutionEngine`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct JitStats {
    /// Total number of individual methods compiled into native x64 code.
    pub jit_compiled_methods: usize,
    /// Total number of compiled native modules sealed into W^X memory.
    pub compiled_modules: usize,
    /// Total number of native JIT invocations executed.
    pub jit_invocations: u64,
    /// Total number of methods cleanly deferred to `forge-interpreter`.
    pub interpreter_fallbacks: u64,
    /// Total number of Windows x64 SEH unwind entries verified via `RtlLookupFunctionEntry`.
    pub unwind_entries_verified: usize,
    /// Total number of GC safepoint stack-map entries emitted.
    pub safepoints_recorded: usize,
}

/// Result of attempting to JIT-compile a managed `CIL` method via
/// [`JitExecutionEngine::try_compile_method`].
#[derive(Debug)]
pub enum JitCompileOutcome {
    /// Compilation succeeded; ready for direct native x64 execution.
    Compiled(CompiledModule),
    /// Method or transitive callee is outside the JIT subset; fall back cleanly to
    /// `forge-interpreter`.
    Fallback(JitEligibility),
}

#[derive(Debug)]
struct CompiledModuleMeta {
    function_offsets: Vec<usize>,
    entry_thunk_offset: Option<usize>,
    function_names: Vec<String>,
    method_tokens: Vec<MetadataToken>,
    static_fields: Vec<StaticFieldRef>,
    entry_index: usize,
    entry_params: Vec<IrType>,
    entry_return_type: Option<IrType>,
    stack_maps: Vec<GcStackMap>,
    unwind_verified: bool,
    compile_report: CompileReport,
}

/// Sealed, immutable Windows x64 native code unit ready for safe execution via typed Win64
/// trampolines.
///
/// # Drop Order Invariant
///
/// `code` MUST be declared before `trap_slot`, `ctx_slot`, and `helper_table` so Rust drops
/// `code` (unregistering the SEH table and freeing executable memory) strictly BEFORE
/// releasing any pinned runtime address embedded in the machine code.
#[derive(Debug)]
pub struct CompiledModule {
    code: ExecutableCodeBuffer,
    trap_slot: Pin<Box<AtomicU32>>,
    ctx_slot: Pin<Box<AtomicUsize>>,
    helper_table: Pin<Box<JitHelperTable>>,
    invoke_lock: Mutex<()>,
    pending_jit_allocations: AtomicU64,
    pending_write_barrier_hits: AtomicU64,
    pending_exceptions_unwound: AtomicU64,
    meta: Box<CompiledModuleMeta>,
}

impl CompiledModule {
    /// Returns the number of individual methods compiled into this executable code region.
    pub const fn compiled_method_count(&self) -> usize {
        self.meta.function_offsets.len()
    }

    /// Returns the names of all compiled functions in this module.
    pub fn function_names(&self) -> &[String] {
        &self.meta.function_names
    }

    /// Returns the `MethodDef` tokens compiled into this module (1:1 with `function_names`).
    pub fn method_tokens(&self) -> &[MetadataToken] {
        &self.meta.method_tokens
    }

    /// Returns all managed static fields referenced by this compiled module, indexed by
    /// dense `field_slot`.
    pub fn static_fields(&self) -> &[StaticFieldRef] {
        &self.meta.static_fields
    }

    /// Returns the entry function's parameter types.
    pub fn entry_params(&self) -> &[IrType] {
        &self.meta.entry_params
    }

    /// Returns the entry function's optional return type (`None` for `void`).
    pub const fn entry_return_type(&self) -> Option<IrType> {
        self.meta.entry_return_type
    }

    /// Returns the base address of the sealed W^X code buffer.
    pub fn code_addr(&self) -> usize {
        self.code.code_addr()
    }

    /// Returns the byte length of the emitted machine code payload.
    pub const fn code_len(&self) -> usize {
        self.code.code_len()
    }

    /// Returns `true` if `RtlLookupFunctionEntry` verified every compiled function's SEH
    /// unwind entry immediately after sealing.
    pub const fn unwind_entry_verified(&self) -> bool {
        self.meta.unwind_verified
    }

    /// Returns the structured [`CompileReport`] produced when this module was compiled.
    pub const fn compile_report(&self) -> CompileReport {
        self.meta.compile_report
    }

    /// Returns the [`OptLevel`] used to compile this module.
    pub const fn opt_level(&self) -> OptLevel {
        self.meta.compile_report.opt_level
    }

    /// Queries the Windows OS SEH table (`RtlLookupFunctionEntry`) live for the entry
    /// function's instruction pointer.
    pub fn verify_unwind_registered(&self) -> bool {
        self.meta
            .function_offsets
            .get(self.meta.entry_index)
            .is_some_and(|&off| self.code.verify_unwind_entry_at(off))
    }

    /// Queries Windows `VirtualQuery` to confirm the code pages are strictly
    /// `PAGE_EXECUTE_READ` (zero RWX).
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `VirtualQuery` fails.
    pub fn is_execute_read_only(&self) -> Result<bool> {
        self.code.is_execute_read_only()
    }

    /// Returns all emitted GC safepoint stack maps for this compiled module.
    pub fn stack_maps(&self) -> &[GcStackMap] {
        &self.meta.stack_maps
    }

    /// Returns a reference to the pinned [`JitHelperTable`] wired into this compiled module.
    pub fn helper_table(&self) -> &JitHelperTable {
        &self.helper_table
    }

    /// Atomically drains pending Phase 7C metrics (`jit_allocations`, `write_barrier_hits`,
    /// `jit_exceptions_unwound`) accumulated during the most recent native invocation(s).
    pub(crate) fn take_pending_metrics(&self) -> (u64, u64, u64) {
        (
            self.pending_jit_allocations.swap(0, Ordering::AcqRel),
            self.pending_write_barrier_hits.swap(0, Ordering::AcqRel),
            self.pending_exceptions_unwound.swap(0, Ordering::AcqRel),
        )
    }

    /// Invokes the module's entry function on the native x64 CPU with typed `args` and no
    /// runtime helper context (suitable for pure-compute methods).
    ///
    /// # Errors
    ///
    /// Returns a structured [`ForgeError`] in [`forge_foundation::ErrorDomain::Runtime`] if
    /// argument count or types do not match the signature, or if native execution triggers a
    /// guarded divide-by-zero, signed-division-overflow, or missing-context helper trap.
    pub fn invoke(&self, args: &[JitValue]) -> Result<Option<JitValue>> {
        let (entry_addr, thunk_addr, raw_args) = self.prepare_invocation(args)?;
        let _guard = self
            .invoke_lock
            .lock()
            .map_err(|_| ForgeError::runtime(783, "JIT module invocation mutex poisoned"))?;
        self.trap_slot.store(0, Ordering::Release);
        self.ctx_slot.store(0, Ordering::Release);

        let raw_ret = invoke_sealed(
            entry_addr,
            thunk_addr,
            self.meta.entry_return_type,
            &raw_args,
        )?;
        self.finish_invocation(raw_ret, None)
    }

    /// Invokes the module's entry function on the native x64 CPU with typed `args` and an
    /// active [`JitRuntimeContext`] enabling static field helpers and live GC safepoint polls.
    ///
    /// # Errors
    ///
    /// Returns a structured [`ForgeError`] in [`forge_foundation::ErrorDomain::Runtime`] if
    /// argument validation fails, native execution traps, or any runtime helper reports an error.
    pub fn invoke_with_context(
        &self,
        args: &[JitValue],
        ctx: &mut JitRuntimeContext<'_>,
    ) -> Result<Option<JitValue>> {
        let (entry_addr, thunk_addr, raw_args) = self.prepare_invocation(args)?;
        let _guard = self
            .invoke_lock
            .lock()
            .map_err(|_| ForgeError::runtime(783, "JIT module invocation mutex poisoned"))?;
        self.trap_slot.store(0, Ordering::Release);

        let raw_ret = invoke_sealed_with_context(
            entry_addr,
            thunk_addr,
            self.meta.entry_return_type,
            &raw_args,
            &self.ctx_slot,
            &self.trap_slot,
            ctx,
        )?;
        self.finish_invocation(raw_ret, Some(ctx))
    }

    fn prepare_invocation(&self, args: &[JitValue]) -> Result<(usize, Option<usize>, Vec<i64>)> {
        if args.len() != self.meta.entry_params.len() {
            return Err(ForgeError::runtime(
                780,
                format!(
                    "JIT invocation argument count mismatch: expected {}, got {}",
                    self.meta.entry_params.len(),
                    args.len()
                ),
            ));
        }

        let mut raw_args = Vec::with_capacity(args.len());
        for (idx, (&arg, &expected)) in args.iter().zip(self.meta.entry_params.iter()).enumerate() {
            if arg.ir_type() != expected {
                return Err(ForgeError::runtime(
                    781,
                    format!(
                        "JIT invocation argument #{idx} type mismatch: expected {expected}, got {}",
                        arg.ir_type()
                    ),
                ));
            }
            raw_args.push(arg.as_win64_raw());
        }

        let entry_offset = *self
            .meta
            .function_offsets
            .get(self.meta.entry_index)
            .ok_or_else(|| ForgeError::runtime(782, "compiled module entry_index out of bounds"))?;
        let entry_addr = self
            .code
            .code_addr()
            .checked_add(entry_offset)
            .ok_or_else(|| ForgeError::runtime(782, "entry_addr overflow"))?;
        let thunk_addr = match self.meta.entry_thunk_offset {
            Some(off) => Some(
                self.code
                    .code_addr()
                    .checked_add(off)
                    .ok_or_else(|| ForgeError::runtime(782, "entry_thunk_addr overflow"))?,
            ),
            None => None,
        };

        Ok((entry_addr, thunk_addr, raw_args))
    }

    #[allow(clippy::too_many_lines)]
    fn finish_invocation(
        &self,
        raw_ret: Option<i64>,
        mut ctx: Option<&mut JitRuntimeContext<'_>>,
    ) -> Result<Option<JitValue>> {
        if let Some(ctx_ref) = ctx.as_deref() {
            if ctx_ref.jit_allocations() > 0 {
                self.pending_jit_allocations
                    .fetch_add(ctx_ref.jit_allocations(), Ordering::Relaxed);
            }
            if ctx_ref.write_barrier_hits() > 0 {
                self.pending_write_barrier_hits
                    .fetch_add(ctx_ref.write_barrier_hits(), Ordering::Relaxed);
            }
        }

        let raw_trap = self.trap_slot.load(Ordering::Acquire);
        let mut fault = JitFaultKind::from_u32(raw_trap);
        if !fault.is_fault()
            && let Some(ctx_ref) = ctx.as_deref()
            && ctx_ref.fault().is_fault()
        {
            fault = ctx_ref.fault();
        }

        if fault.is_fault() {
            if fault.is_managed_exception() {
                self.pending_exceptions_unwound
                    .fetch_add(1, Ordering::Relaxed);
                if let Some(ctx_ref) = ctx.as_deref_mut() {
                    ctx_ref.set_fault(fault);
                    ctx_ref.record_exception_unwound();
                }
            } else if let Some(ctx_ref) = ctx.as_deref_mut() {
                ctx_ref.set_fault(fault);
            }

            return match fault {
                JitFaultKind::None => unreachable!(),
                JitFaultKind::DivideByZero => Err(ForgeError::runtime(
                    522,
                    "System.DivideByZeroException: attempted to divide by zero in JIT-compiled method",
                )),
                JitFaultKind::ArithmeticOverflow => Err(ForgeError::runtime(
                    523,
                    "System.OverflowException: arithmetic overflow during signed division in JIT-compiled method",
                )),
                JitFaultKind::NegativeArrayLength => Err(ForgeError::runtime(
                    523,
                    "System.OverflowException: negative array length in JIT-compiled method",
                )),
                JitFaultKind::NullReference => Err(ForgeError::runtime(
                    540,
                    "System.NullReferenceException: null object reference in JIT-compiled method",
                )),
                JitFaultKind::IndexOutOfRange => Err(ForgeError::runtime(
                    542,
                    "System.IndexOutOfRangeException: array index out of bounds in JIT-compiled method",
                )),
                JitFaultKind::Argument => Err(ForgeError::runtime(
                    548,
                    "System.ArgumentException: invalid argument in JIT-compiled method",
                )),
                JitFaultKind::StepBudgetExceeded => {
                    let limit = ctx
                        .as_deref()
                        .and_then(JitRuntimeContext::step_budget_limit)
                        .unwrap_or(0);
                    if let Some(ctx_ref) = ctx.as_deref_mut() {
                        ctx_ref.mark_budget_exhausted();
                    }
                    Err(ForgeError::runtime(
                        518,
                        format!("maximum instruction step limit ({limit}) exceeded"),
                    ))
                }
                JitFaultKind::RuntimeError => {
                    if let Some(ctx_ref) = ctx
                        && let Some(err) = ctx_ref.take_error()
                    {
                        return Err(err);
                    }
                    Err(ForgeError::runtime(
                        787,
                        "JIT runtime helper fault (missing JitRuntimeContext or invalid helper call)",
                    ))
                }
            };
        }

        match (self.meta.entry_return_type, raw_ret) {
            (None, None) => Ok(None),
            (Some(IrType::I32), Some(bits)) => {
                let low = u32::try_from(bits.cast_unsigned() & 0xFFFF_FFFF).unwrap_or(0);
                Ok(Some(JitValue::I32(low.cast_signed())))
            }
            (Some(IrType::I64 | IrType::Ptr { is_gc_ref: false }), Some(bits)) => {
                Ok(Some(JitValue::I64(bits)))
            }
            (Some(IrType::F32), Some(bits)) => {
                let low = u32::try_from(bits.cast_unsigned() & 0xFFFF_FFFF).unwrap_or(0);
                Ok(Some(JitValue::F32(low)))
            }
            (Some(IrType::F64), Some(bits)) => Ok(Some(JitValue::F64(bits.cast_unsigned()))),
            (Some(IrType::Ptr { is_gc_ref: true }), Some(bits)) => {
                let raw = bits.cast_unsigned();
                if raw == 0 {
                    Ok(Some(JitValue::GcRef(None)))
                } else {
                    let gc_ref = GcRef::from_raw_u64(raw).ok_or_else(|| {
                        ForgeError::runtime(
                            785,
                            format!("JIT returned invalid GcRef bit pattern 0x{raw:016X}"),
                        )
                    })?;
                    Ok(Some(JitValue::GcRef(Some(gc_ref))))
                }
            }
            other => Err(ForgeError::runtime(
                785,
                format!("unexpected JIT trampoline return state: {other:?}"),
            )),
        }
    }

    /// Typed convenience wrapper invoking a 0-argument `i32` JIT function.
    ///
    /// # Errors
    ///
    /// Propagates signature or runtime trap errors from [`Self::invoke`].
    pub fn invoke_i32_0(&self) -> Result<i32> {
        expect_i32(self.invoke(&[])?)
    }

    /// Typed convenience wrapper invoking a 1-argument `i32` JIT function (`RCX`).
    ///
    /// # Errors
    ///
    /// Propagates signature or runtime trap errors from [`Self::invoke`].
    pub fn invoke_i32_1(&self, a0: i32) -> Result<i32> {
        expect_i32(self.invoke(&[JitValue::I32(a0)])?)
    }

    /// Typed convenience wrapper invoking a 2-argument `i32` JIT function (`RCX`, `RDX`).
    ///
    /// # Errors
    ///
    /// Propagates signature or runtime trap errors from [`Self::invoke`].
    pub fn invoke_i32_2(&self, a0: i32, a1: i32) -> Result<i32> {
        expect_i32(self.invoke(&[JitValue::I32(a0), JitValue::I32(a1)])?)
    }

    /// Typed convenience wrapper invoking a 3-argument `i32` JIT function (`RCX`, `RDX`, `R8`).
    ///
    /// # Errors
    ///
    /// Propagates signature or runtime trap errors from [`Self::invoke`].
    pub fn invoke_i32_3(&self, a0: i32, a1: i32, a2: i32) -> Result<i32> {
        expect_i32(self.invoke(&[JitValue::I32(a0), JitValue::I32(a1), JitValue::I32(a2)])?)
    }

    /// Typed convenience wrapper invoking a 4-argument `i32` JIT function (`RCX`, `RDX`, `R8`, `R9`).
    ///
    /// # Errors
    ///
    /// Propagates signature or runtime trap errors from [`Self::invoke`].
    pub fn invoke_i32_4(&self, a0: i32, a1: i32, a2: i32, a3: i32) -> Result<i32> {
        expect_i32(self.invoke(&[
            JitValue::I32(a0),
            JitValue::I32(a1),
            JitValue::I32(a2),
            JitValue::I32(a3),
        ])?)
    }

    /// Typed convenience wrapper invoking a 1-argument `i64` JIT function (`RCX`).
    ///
    /// # Errors
    ///
    /// Propagates signature or runtime trap errors from [`Self::invoke`].
    pub fn invoke_i64_1(&self, a0: i64) -> Result<i64> {
        expect_i64(self.invoke(&[JitValue::I64(a0)])?)
    }

    /// Typed convenience wrapper invoking a 2-argument `i64` JIT function (`RCX`, `RDX`).
    ///
    /// # Errors
    ///
    /// Propagates signature or runtime trap errors from [`Self::invoke`].
    pub fn invoke_i64_2(&self, a0: i64, a1: i64) -> Result<i64> {
        expect_i64(self.invoke(&[JitValue::I64(a0), JitValue::I64(a1)])?)
    }

    /// Typed convenience wrapper invoking a 1-argument `f64` JIT function (`XMM0 -> XMM0`).
    ///
    /// # Errors
    ///
    /// Propagates signature or runtime trap errors from [`Self::invoke`].
    pub fn invoke_f64_1(&self, a0: f64) -> Result<f64> {
        expect_f64(self.invoke(&[JitValue::from_f64(a0)])?)
    }

    /// Typed convenience wrapper invoking a 2-argument `f64` JIT function (`XMM0, XMM1 -> XMM0`).
    ///
    /// # Errors
    ///
    /// Propagates signature or runtime trap errors from [`Self::invoke`].
    pub fn invoke_f64_2(&self, a0: f64, a1: f64) -> Result<f64> {
        expect_f64(self.invoke(&[JitValue::from_f64(a0), JitValue::from_f64(a1)])?)
    }

    /// Typed convenience wrapper invoking a 2-argument `f32` JIT function (`XMM0, XMM1 -> XMM0`).
    ///
    /// # Errors
    ///
    /// Propagates signature or runtime trap errors from [`Self::invoke`].
    pub fn invoke_f32_2(&self, a0: f32, a1: f32) -> Result<f32> {
        expect_f32(self.invoke(&[JitValue::from_f32(a0), JitValue::from_f32(a1)])?)
    }
}

fn expect_i32(val: Option<JitValue>) -> Result<i32> {
    match val {
        Some(JitValue::I32(v)) => Ok(v),
        other => Err(ForgeError::runtime(
            786,
            format!("expected i32 JIT return value, got {other:?}"),
        )),
    }
}

fn expect_i64(val: Option<JitValue>) -> Result<i64> {
    match val {
        Some(JitValue::I64(v)) => Ok(v),
        other => Err(ForgeError::runtime(
            786,
            format!("expected i64 JIT return value, got {other:?}"),
        )),
    }
}

fn expect_f32(val: Option<JitValue>) -> Result<f32> {
    match val {
        Some(JitValue::F32(bits)) => Ok(f32::from_bits(bits)),
        other => Err(ForgeError::runtime(
            786,
            format!("expected f32 JIT return value, got {other:?}"),
        )),
    }
}

fn expect_f64(val: Option<JitValue>) -> Result<f64> {
    match val {
        Some(JitValue::F64(bits)) => Ok(f64::from_bits(bits)),
        other => Err(ForgeError::runtime(
            786,
            format!("expected f64 JIT return value, got {other:?}"),
        )),
    }
}

/// Top-level custom Windows x64 JIT compilation & execution engine (ADR-005).
#[derive(Debug, Default)]
pub struct JitExecutionEngine {
    stats: JitStats,
}

/// Ergonomic alias for [`JitExecutionEngine`].
pub type JitEngine = JitExecutionEngine;

impl JitExecutionEngine {
    /// Creates a new [`JitExecutionEngine`] with zeroed metrics.
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns cumulative compilation, SEH verification, and invocation statistics.
    pub const fn stats(&self) -> JitStats {
        self.stats
    }

    /// Records a native invocation in [`Self::stats`].
    pub const fn record_invocation(&mut self) {
        self.stats.jit_invocations += 1;
    }

    /// Records an interpreter fallback in [`Self::stats`].
    pub const fn record_fallback(&mut self) {
        self.stats.interpreter_fallbacks += 1;
    }

    /// Compiles a standalone [`IrFunction`] at [`OptLevel::Tier1Baseline`] into a sealed W^X
    /// [`CompiledModule`] with registered Windows x64 SEH unwind info and wired [`JitHelperTable`].
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if IR validation, code generation, W^X sealing, or SEH
    /// registration fails.
    pub fn compile_ir_function(&mut self, func: &IrFunction) -> Result<CompiledModule> {
        let (compiled, _) = self.compile_ir_function_with_level(func, OptLevel::Tier1Baseline)?;
        Ok(compiled)
    }

    /// Compiles a standalone [`IrFunction`] at the requested [`OptLevel`] into a sealed W^X
    /// [`CompiledModule`] and returns both the module and its [`CompileReport`].
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if IR validation, optimization, code generation, W^X sealing,
    /// or SEH registration fails.
    pub fn compile_ir_function_with_level(
        &mut self,
        func: &IrFunction,
        opt_level: OptLevel,
    ) -> Result<(CompiledModule, CompileReport)> {
        let module = IrModule {
            functions: vec![func.clone()],
            entry_index: 0,
            method_tokens: Vec::new(),
            static_fields: Vec::new(),
        };
        self.compile_ir_module_with_level(&module, opt_level)
    }

    /// Compiles a validated multi-function [`IrModule`] at [`OptLevel::Tier1Baseline`] into a
    /// single sealed W^X [`CompiledModule`] with direct intra-module `call rel32`, registered
    /// SEH unwind tables, and wired [`JitHelperTable`].
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if IR validation, code generation, W^X sealing, or SEH
    /// registration fails.
    pub fn compile_ir_module(&mut self, module: &IrModule) -> Result<CompiledModule> {
        let (compiled, _) = self.compile_ir_module_with_level(module, OptLevel::Tier1Baseline)?;
        Ok(compiled)
    }

    /// Compiles a validated multi-function [`IrModule`] at `opt_level` into a sealed W^X
    /// [`CompiledModule`] and returns its [`CompileReport`].
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if IR validation, optimization, code generation, W^X sealing,
    /// or SEH registration fails.
    pub fn compile_ir_module_with_level(
        &mut self,
        module: &IrModule,
        opt_level: OptLevel,
    ) -> Result<(CompiledModule, CompileReport)> {
        let trap_slot = Box::pin(AtomicU32::new(0));
        let ctx_slot = Box::pin(AtomicUsize::new(0));
        let helper_table = Box::pin(JitHelperTable::new());

        let bindings = RuntimeCodegenBindings {
            trap_slot: (&raw const *trap_slot).addr(),
            ctx_slot: (&raw const *ctx_slot).addr(),
            helper_table: (&raw const *helper_table).addr(),
        };

        let artifact = compile_module_with_bindings_and_level(module, bindings, opt_level)?;
        let code_size_bytes = artifact.machine_code.len();
        let code = ExecutableCodeBuffer::from_machine_code(
            &artifact.machine_code,
            Some(&artifact.unwind_spec),
        )?;

        let mut verified_count = 0usize;
        for &offset in &artifact.function_offsets {
            if code.verify_unwind_entry_at(offset) {
                verified_count += 1;
            }
        }
        let thunk_verified = artifact
            .entry_thunk_offset
            .is_none_or(|off| code.verify_unwind_entry_at(off));
        let unwind_verified = verified_count == artifact.function_offsets.len()
            && !artifact.function_offsets.is_empty()
            && thunk_verified;

        let safepoint_count: usize = artifact.stack_maps.iter().map(|m| m.entries.len()).sum();

        self.stats.jit_compiled_methods += module.functions.len();
        self.stats.compiled_modules += 1;
        self.stats.unwind_entries_verified += verified_count;
        self.stats.safepoints_recorded += safepoint_count;

        let compile_report = CompileReport {
            opt_level: artifact.opt_level,
            opt_stats: artifact.opt_stats,
            registers_allocated: artifact.registers_allocated,
            code_size_bytes,
            unwind_entry_verified: unwind_verified,
        };

        let entry = &module.functions[module.entry_index];
        let compiled = CompiledModule {
            code,
            trap_slot,
            ctx_slot,
            helper_table,
            invoke_lock: Mutex::new(()),
            pending_jit_allocations: AtomicU64::new(0),
            pending_write_barrier_hits: AtomicU64::new(0),
            pending_exceptions_unwound: AtomicU64::new(0),
            meta: Box::new(CompiledModuleMeta {
                function_offsets: artifact.function_offsets,
                entry_thunk_offset: artifact.entry_thunk_offset,
                function_names: module.functions.iter().map(|f| f.name.clone()).collect(),
                method_tokens: module.method_tokens.clone(),
                static_fields: module.static_fields.clone(),
                entry_index: module.entry_index,
                entry_params: entry.params.clone(),
                entry_return_type: entry.return_type,
                stack_maps: artifact.stack_maps,
                unwind_verified,
                compile_report,
            }),
        };
        Ok((compiled, compile_report))
    }

    /// Attempts to lower and JIT-compile a managed static `MethodDef` at
    /// [`OptLevel::Tier1Baseline`] from a parsed `PE`/`ECMA-335` assembly.
    ///
    /// Returns [`JitCompileOutcome::Fallback`] cleanly if the method or any callee uses
    /// features outside the JIT subset.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if assembly metadata/CIL is malformed or W^X sealing fails.
    pub fn try_compile_method(
        &mut self,
        pe: &PeImage<'_>,
        metadata: &Metadata<'_>,
        token: MetadataToken,
    ) -> Result<JitCompileOutcome> {
        self.try_compile_method_with_level(pe, metadata, token, OptLevel::Tier1Baseline)
    }

    /// Attempts to lower and JIT-compile a managed static `MethodDef` at `opt_level` from a
    /// parsed `PE`/`ECMA-335` assembly.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if assembly metadata/CIL is malformed or W^X sealing fails.
    pub fn try_compile_method_with_level(
        &mut self,
        pe: &PeImage<'_>,
        metadata: &Metadata<'_>,
        token: MetadataToken,
        opt_level: OptLevel,
    ) -> Result<JitCompileOutcome> {
        match lower_assembly_method_group(pe, metadata, token)? {
            LoweringOutcome::Lowered(ir_module) => {
                let (compiled, _) = self.compile_ir_module_with_level(&ir_module, opt_level)?;
                Ok(JitCompileOutcome::Compiled(compiled))
            }
            LoweringOutcome::Unsupported(elig) => {
                self.stats.interpreter_fallbacks += 1;
                Ok(JitCompileOutcome::Fallback(elig))
            }
        }
    }

    /// Lowers and compiles an eligible managed `MethodDef` from `pe`/`metadata` at
    /// `opt_level`, returning both the sealed [`CompiledModule`] and its [`CompileReport`].
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the method is ineligible for JIT compilation, metadata/CIL
    /// is malformed, or W^X sealing/SEH registration fails.
    pub fn compile_assembly_method_with_level(
        &mut self,
        pe: &PeImage<'_>,
        metadata: &Metadata<'_>,
        token: MetadataToken,
        opt_level: OptLevel,
    ) -> Result<(CompiledModule, CompileReport)> {
        match self.try_compile_method_with_level(pe, metadata, token, opt_level)? {
            JitCompileOutcome::Compiled(module) => {
                let report = module.compile_report();
                Ok((module, report))
            }
            JitCompileOutcome::Fallback(elig) => Err(ForgeError::runtime(
                784,
                format!(
                    "method {token} is not eligible for native JIT compilation: {}",
                    elig.unsupported_reason().unwrap_or("unsupported construct")
                ),
            )),
        }
    }
}
