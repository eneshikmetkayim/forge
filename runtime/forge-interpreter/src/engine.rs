//! Core `ECMA-335` Partition I & III stack-based `CIL` interpreter engine integrated with
//! `forge-gc` (non-moving precise mark-sweep GC), `forge-cts` (CTS types, field layout,
//! `VTable` dispatch, closed generics, and static storage with `.cctor`), and `forge-eh`
//! (two-pass managed exception handling).

use std::collections::{BTreeMap, HashMap};

use forge_cil::{CilDecoder, DecodedInstruction, Instruction};
use forge_corelib::{
    ByRefTarget, CoreLibContext, CoreLibHost, CoreLibOutcome, CoreValue,
    default_object_to_string as corelib_default_to_string, dispatch_builder_of_t_instance,
    dispatch_builder_of_t_static, dispatch_dictionary_method, dispatch_dictionary_newobj,
    dispatch_http_client_instance, dispatch_http_content_instance, dispatch_instance_method,
    dispatch_json_deserialize, dispatch_json_serialize, dispatch_list_method, dispatch_list_newobj,
    dispatch_newobj, dispatch_reflection_instance, dispatch_reflection_static,
    dispatch_static_method, dispatch_task_awaiter_instance, dispatch_task_generic_static,
    dispatch_task_of_t_instance,
};
use forge_cts::{
    FieldDescriptor, ObjectIntrinsic, StaticStorage, TypeTable, VTableTarget,
    default_value_for_element_type, substitute_element_type,
};
use forge_eh::{
    ActiveCatch, BuiltInExceptionKind, EhFrameView, ExceptionDispatcher, ThrowResolution,
    UnwindPlan, allocate_exception, exception_message, resolve_clauses, set_exception_message,
};
use forge_foundation::{ForgeError, Result};
use forge_gc::{
    ArrayElementKind, GcCycleReport, GcHeap, GcRef, GcStats, HeapObject, ManagedValue,
    MethodHandle, TaskState, TypeId,
};
use forge_interop::{
    PInvokeArg, PInvokeCharSet as InteropCharSet, PInvokeDispatcher, PInvokeError,
    PInvokeReturnKind, PInvokeValue,
};
use forge_jit::{
    JitCodeCache, JitRuntimeContext, JitValue, MethodCacheKey, TierDecision, TieredConfig,
    assembly_fingerprint,
};
use forge_metadata::{
    ElementType, ExceptionClause, LocalVarSig, Metadata, MetadataToken, MethodDefRow, MethodSig,
    MethodSpecSig, PInvokeCharSet as MetadataPInvokeCharSet, TableId,
};
use forge_pe::PeImage;
use forge_reflection::ReflectionRegistry;
use forge_threading::{ManagedThreadId, MonitorTable};

use crate::config::ExecutionConfig;
use crate::frame::{CallFrame, FrameCompletion};
use crate::heap::Value;
use crate::io::HostIo;

/// Maximum single 1D array element count permitted to prevent host allocation panics on
/// adversarial inputs.
const MAX_ARRAY_LENGTH: usize = 4_194_304;

/// Result of executing a single managed method invocation via [`Interpreter::execute_method`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MethodExecutionResult {
    /// Return value of the method (`None` for `void` methods).
    pub return_value: Option<Value>,
    /// Total number of `CIL` instructions executed across all call frames.
    pub instructions_executed: u64,
}

#[derive(Debug, Clone, Copy)]
struct CompiledInstruction {
    decoded: DecodedInstruction,
    branch_target_index: Option<usize>,
    switch_range: Option<(usize, usize)>,
}

#[derive(Debug, Clone)]
struct CompiledMethod {
    token: MetadataToken,
    name: String,
    signature: MethodSig,
    max_stack: usize,
    local_types: Vec<ElementType>,
    instructions: Vec<CompiledInstruction>,
    switch_targets: Vec<usize>,
    offset_to_index: BTreeMap<usize, usize>,
    exception_clauses: Vec<ExceptionClause>,
}

#[derive(Debug, Clone)]
struct PendingContinuation {
    state_machine: GcRef,
    move_next_token: MetadataToken,
    type_args: Vec<ElementType>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct ResolvedMethodTarget {
    method_token: MetadataToken,
    type_args: Vec<ElementType>,
    method_args: Vec<ElementType>,
}

#[derive(Debug)]
struct TieredAttachment<'a> {
    cache: &'a mut JitCodeCache,
    config: TieredConfig,
    assembly_hash: u64,
    assembly_len: usize,
    used_tier1_in_run: bool,
    all_tier1_unwinds_verified: bool,
}

/// Clean-room `ECMA-335` stack-based `CIL` reference interpreter operating over a parsed
/// [`PeImage`], [`Metadata`], [`TypeTable`], [`StaticStorage`], [`GcHeap`], and `forge-eh`.
#[derive(Debug)]
pub struct Interpreter<'a, H: HostIo> {
    pe: &'a PeImage<'a>,
    metadata: &'a Metadata<'a>,
    config: ExecutionConfig,
    types: TypeTable,
    reflection: ReflectionRegistry,
    statics: StaticStorage,
    heap: GcHeap,
    monitors: MonitorTable,
    thread_id: ManagedThreadId,
    host_io: H,
    interned_strings: HashMap<MetadataToken, GcRef>,
    interned_types: HashMap<TypeId, GcRef>,
    method_cache: HashMap<MetadataToken, CompiledMethod>,
    unwind_stack: Vec<UnwindPlan>,
    method_targets: Vec<ResolvedMethodTarget>,
    method_target_cache: HashMap<ResolvedMethodTarget, MethodHandle>,
    pending_constrained: Option<MetadataToken>,
    pending_continuations: HashMap<GcRef, Vec<PendingContinuation>>,
    tiered: Option<TieredAttachment<'a>>,
}

impl<'a, H: HostIo> Interpreter<'a, H> {
    /// Creates a new [`Interpreter`] with a fresh [`GcHeap`], loaded [`TypeTable`], and
    /// initialized [`StaticStorage`].
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the assembly's `TypeDef` metadata cannot be loaded into
    /// a [`TypeTable`].
    pub fn new(
        pe: &'a PeImage<'a>,
        metadata: &'a Metadata<'a>,
        config: ExecutionConfig,
        host_io: H,
    ) -> Result<Self> {
        Self::with_heap(
            pe,
            metadata,
            config,
            GcHeap::new(config.gc_policy()),
            host_io,
        )
    }

    /// Creates a new [`Interpreter`] using a caller-supplied [`GcHeap`].
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the assembly's `TypeDef` metadata cannot be loaded into
    /// a [`TypeTable`].
    pub fn with_heap(
        pe: &'a PeImage<'a>,
        metadata: &'a Metadata<'a>,
        config: ExecutionConfig,
        heap: GcHeap,
        host_io: H,
    ) -> Result<Self> {
        let types = TypeTable::from_metadata(metadata)?;
        let reflection = ReflectionRegistry::from_metadata(metadata, &types)?;
        let statics = StaticStorage::from_type_table(&types);
        Ok(Self {
            pe,
            metadata,
            config,
            types,
            reflection,
            statics,
            heap,
            monitors: MonitorTable::new(),
            thread_id: ManagedThreadId::MAIN,
            host_io,
            interned_strings: HashMap::new(),
            interned_types: HashMap::new(),
            method_cache: HashMap::new(),
            unwind_stack: Vec::new(),
            method_targets: Vec::new(),
            method_target_cache: HashMap::new(),
            pending_constrained: None,
            pending_continuations: HashMap::new(),
            tiered: None,
        })
    }

    /// Creates a new [`Interpreter`] reusing caller-supplied [`GcHeap`] and [`StaticStorage`]
    /// state (preserving static field mutations and `.cctor` initialization across calls).
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the assembly's `TypeDef` metadata cannot be loaded into
    /// a [`TypeTable`].
    pub fn with_state(
        pe: &'a PeImage<'a>,
        metadata: &'a Metadata<'a>,
        config: ExecutionConfig,
        heap: GcHeap,
        statics: StaticStorage,
        host_io: H,
    ) -> Result<Self> {
        let types = TypeTable::from_metadata(metadata)?;
        let reflection = ReflectionRegistry::from_metadata(metadata, &types)?;
        Ok(Self {
            pe,
            metadata,
            config,
            types,
            reflection,
            statics,
            heap,
            monitors: MonitorTable::new(),
            thread_id: ManagedThreadId::MAIN,
            host_io,
            interned_strings: HashMap::new(),
            interned_types: HashMap::new(),
            method_cache: HashMap::new(),
            unwind_stack: Vec::new(),
            method_targets: Vec::new(),
            method_target_cache: HashMap::new(),
            pending_constrained: None,
            pending_continuations: HashMap::new(),
            tiered: None,
        })
    }

    /// Attaches a per-runtime [`JitCodeCache`] and [`TieredConfig`] so hot static methods
    /// promote automatically from Tier 0 (`forge-interpreter`) to Tier 1 native Windows x64
    /// JIT code while sharing `GcHeap` and `StaticStorage`.
    #[must_use]
    pub fn with_tiered_jit(
        mut self,
        cache: &'a mut JitCodeCache,
        config: TieredConfig,
        assembly_bytes: &[u8],
    ) -> Self {
        let (assembly_hash, assembly_len) = assembly_fingerprint(assembly_bytes);
        self.tiered = Some(TieredAttachment {
            cache,
            config,
            assembly_hash,
            assembly_len,
            used_tier1_in_run: false,
            all_tier1_unwinds_verified: true,
        });
        self
    }

    /// Returns `true` if the most recent [`Self::execute_method`] invocation executed at
    /// least one call natively on Tier 1 JIT code.
    pub fn last_run_used_tier1_jit(&self) -> bool {
        self.tiered
            .as_ref()
            .is_some_and(|tiered| tiered.used_tier1_in_run)
    }

    /// Returns `true` if Tier 1 JIT executed during the most recent [`Self::execute_method`]
    /// invocation AND every executed Tier 1 module had its Windows SEH unwind entry verified.
    pub fn last_run_unwind_verified(&self) -> bool {
        self.tiered
            .as_ref()
            .is_some_and(|tiered| tiered.used_tier1_in_run && tiered.all_tier1_unwinds_verified)
    }

    /// Returns a shared reference to the interpreter's [`GcHeap`].
    pub const fn heap(&self) -> &GcHeap {
        &self.heap
    }

    /// Returns a mutable reference to the interpreter's [`GcHeap`].
    pub const fn heap_mut(&mut self) -> &mut GcHeap {
        &mut self.heap
    }

    /// Returns a shared reference to the loaded [`TypeTable`].
    pub const fn types(&self) -> &TypeTable {
        &self.types
    }

    /// Returns a shared reference to the assembly's [`StaticStorage`].
    pub const fn statics(&self) -> &StaticStorage {
        &self.statics
    }

    /// Returns current cumulative [`GcStats`] from the managed heap.
    pub const fn gc_stats(&self) -> GcStats {
        self.heap.stats()
    }

    /// Returns a shared reference to the managed object [`MonitorTable`].
    pub const fn monitors(&self) -> &MonitorTable {
        &self.monitors
    }

    /// Runs a deterministic mark-sweep GC cycle using all static fields and interned string
    /// literals (plus any caller-provided `extra_roots`) as the precise root set.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if any root handle is stale or invalid.
    pub fn collect_garbage(&mut self, extra_roots: &[GcRef]) -> Result<GcCycleReport> {
        let mut roots = Vec::new();
        self.statics.collect_roots(&mut roots);
        roots.extend(self.interned_strings.values().copied());
        roots.extend(self.interned_types.values().copied());
        for (&task_ref, conts) in &self.pending_continuations {
            roots.push(task_ref);
            for c in conts {
                roots.push(c.state_machine);
            }
        }
        roots.extend_from_slice(extra_roots);
        let report = self.heap.collect(&roots)?;
        let heap = &self.heap;
        self.monitors.release_dead_objects(|r| heap.is_live(r));
        Ok(report)
    }

    /// Returns a shared reference to the configured [`HostIo`] sink.
    pub const fn host_io(&self) -> &H {
        &self.host_io
    }

    /// Returns a mutable reference to the configured [`HostIo`] sink.
    pub const fn host_io_mut(&mut self) -> &mut H {
        &mut self.host_io
    }

    /// Consumes the interpreter and returns its `(GcHeap, StaticStorage, HostIo)` state.
    pub fn into_parts(self) -> (GcHeap, StaticStorage, H) {
        (self.heap, self.statics, self.host_io)
    }

    /// Executes the managed `MethodDef` identified by `method_token` with the supplied `args`.
    ///
    /// # Errors
    ///
    /// Returns a structured [`ForgeError`] (predominantly [`forge_foundation::ErrorDomain::Runtime`])
    /// if the method token is invalid, arguments do not match the signature, an unsupported
    /// opcode or external `MemberRef` is encountered, a null dereference / bounds / cast /
    /// division-by-zero / overflow fault occurs, stack bounds or branch targets are violated,
    /// or configured step/call-depth limits are exceeded. Never panics.
    pub fn execute_method(
        &mut self,
        method_token: MetadataToken,
        args: Vec<Value>,
    ) -> Result<MethodExecutionResult> {
        if let Some(tiered) = self.tiered.as_mut() {
            tiered.used_tier1_in_run = false;
            tiered.all_tier1_unwinds_verified = true;
        }

        if self.config.max_call_depth == 0 {
            return Err(ForgeError::runtime(
                514,
                "maximum call depth is zero; cannot enter initial method frame",
            )
            .with_context(format!("token={method_token}")));
        }

        if let Some(tiered_result) = self.try_execute_root_tiered(method_token, &args)? {
            return Ok(tiered_result);
        }

        self.execute_method_tier0(method_token, args)
    }

    fn execute_method_tier0(
        &mut self,
        method_token: MetadataToken,
        args: Vec<Value>,
    ) -> Result<MethodExecutionResult> {
        let root_frame = self.prepare_frame(method_token, args)?;
        let mut call_stack = vec![root_frame];

        // Trigger the declaring type's `.cctor` before entering the initial method if needed.
        if let Some(owner_type) = self.types.method_owner(method_token)
            && let Some(cctor_tok) = self.statics.needs_cctor(&self.types, owner_type)
            && cctor_tok != method_token
        {
            if call_stack.len() >= self.config.max_call_depth {
                return Err(ForgeError::runtime(
                    514,
                    format!(
                        "maximum call depth ({}) exceeded entering .cctor {cctor_tok}",
                        self.config.max_call_depth
                    ),
                ));
            }
            self.statics.mark_cctor_running(owner_type);
            let cctor_frame = self
                .prepare_frame(cctor_tok, Vec::new())?
                .with_completion(FrameCompletion::MarkCctorInitialized(owner_type));
            call_stack.push(cctor_frame);
        }

        let mut instructions_executed: u64 = 0;

        loop {
            let (frame_token, frame_pc) = {
                let Some(frame) = call_stack.last() else {
                    return Err(ForgeError::runtime(
                        515,
                        "interpreter internal error: call stack unexpectedly empty",
                    ));
                };
                (frame.method_token(), frame.pc())
            };

            let compiled_inst = {
                let compiled = self.compiled_method(frame_token)?;
                if frame_pc >= compiled.instructions.len() {
                    return Err(ForgeError::runtime(
                        517,
                        format!(
                            "method {} fell off end of CIL instruction stream without ret",
                            compiled.name
                        ),
                    )
                    .with_context(format!("token={frame_token}, pc={frame_pc}")));
                }
                compiled.instructions[frame_pc]
            };

            if instructions_executed >= self.config.max_steps {
                return Err(ForgeError::runtime(
                    518,
                    format!(
                        "maximum instruction step limit ({}) exceeded",
                        self.config.max_steps
                    ),
                )
                .with_context(format!(
                    "token={frame_token}, offset=0x{:04X}",
                    compiled_inst.decoded.offset
                )));
            }
            instructions_executed += 1;

            // Record exact instruction byte offset for two-pass EH fault sites, then
            // advance PC optimistically; branch/cctor-rewind/call/throw/leave/ret update it.
            if let Some(frame) = call_stack.last_mut() {
                frame.set_last_inst_offset(compiled_inst.decoded.offset);
                frame.set_pc(frame_pc + 1);
            }

            match self.step_instruction(&mut call_stack, frame_pc, compiled_inst)? {
                StepOutcome::Continue => {}
                StepOutcome::Returned(return_value) => {
                    return Ok(MethodExecutionResult {
                        return_value,
                        instructions_executed,
                    });
                }
            }
        }
    }

    fn run_cctor_synchronously(&mut self, owner_type: TypeId) -> Result<()> {
        let Some(cctor_tok) = self.statics.needs_cctor(&self.types, owner_type) else {
            return Ok(());
        };
        self.statics.mark_cctor_running(owner_type);
        let result = self.execute_method_tier0(cctor_tok, Vec::new());
        if result.is_ok() {
            self.statics.mark_cctor_initialized(owner_type);
        }
        result.map(|_| ())
    }

    fn try_execute_root_tiered(
        &mut self,
        method_token: MetadataToken,
        args: &[Value],
    ) -> Result<Option<MethodExecutionResult>> {
        let Some((assembly_hash, assembly_len, tiered_cfg)) = self
            .tiered
            .as_ref()
            .map(|t| (t.assembly_hash, t.assembly_len, t.config))
        else {
            return Ok(None);
        };

        let (has_this, generic_count, is_cctor) = {
            let compiled = self.ensure_compiled(method_token)?;
            (
                compiled.signature.has_this,
                compiled.signature.generic_param_count,
                compiled.name == ".cctor",
            )
        };
        if is_cctor {
            return Ok(None);
        }

        // Trigger the declaring type's `.cctor` on Tier 0 before profiling/promoting.
        if !has_this && let Some(owner_type) = self.types.method_owner(method_token) {
            self.run_cctor_synchronously(owner_type)?;
        }

        let key = MethodCacheKey::from_fingerprint(assembly_hash, assembly_len, method_token);
        if has_this || generic_count > 0 {
            if let Some(tiered) = self.tiered.as_mut() {
                tiered.cache.mark_tier0_only(
                    key,
                    String::from("instance or generic method stays on Tier 0"),
                );
            }
            return Ok(None);
        }

        let Some(jit_args) = convert_values_to_jit(args) else {
            if let Some(tiered) = self.tiered.as_mut() {
                tiered.cache.mark_tier0_only(
                    key,
                    String::from("arguments outside Tier 1 Win64 primitive/6-arg ABI"),
                );
            }
            return Ok(None);
        };

        let decision = {
            let Some(tiered) = self.tiered.as_mut() else {
                return Ok(None);
            };
            tiered
                .cache
                .prepare_call(key, tiered_cfg, self.pe, self.metadata)?
        };

        if decision != TierDecision::ExecuteTier1 {
            return Ok(None);
        }

        // Ensure every type whose method or static field is referenced by the compiled
        // module has completed its `.cctor` before entering native Tier 1 code.
        let required_owners = self.collect_uninitialized_cctor_owners_for_key(key)?;
        for owner_type in required_owners {
            self.run_cctor_synchronously(owner_type)?;
        }

        let field_descs = self.resolve_compiled_static_fields_for_key(key)?;
        let mut external_roots: Vec<GcRef> = self.interned_strings.values().copied().collect();
        external_roots.extend(self.interned_types.values().copied());

        let (invoke_res, safepoint_cycles, safepoint_reclaimed) = {
            let Some(tiered) = self.tiered.as_mut() else {
                return Ok(None);
            };
            let force_gc = tiered.cache.take_force_collect_on_next_safepoint();
            let Some(compiled) = tiered.cache.get_compiled(key) else {
                return Ok(None);
            };
            let mut ctx = JitRuntimeContext::new(
                &mut self.heap,
                &mut self.statics,
                &field_descs,
                &external_roots,
            )
            .with_force_collect_once(force_gc);
            let res = compiled.invoke_with_context(&jit_args, &mut ctx);
            (
                res,
                ctx.safepoint_gc_cycles(),
                ctx.safepoint_reclaimed_objects(),
            )
        };

        if let Some(tiered) = self.tiered.as_mut() {
            let unwind_ok =
                tiered
                    .cache
                    .record_tier1_invocation(key, safepoint_cycles, safepoint_reclaimed);
            tiered.used_tier1_in_run = true;
            tiered.all_tier1_unwinds_verified &= unwind_ok;
        }
        if safepoint_cycles > 0 {
            let heap = &self.heap;
            self.monitors.release_dead_objects(|r| heap.is_live(r));
        }

        let ret_val = invoke_res?;
        Ok(Some(MethodExecutionResult {
            return_value: ret_val.map(value_from_jit),
            instructions_executed: 0,
        }))
    }

    fn collect_uninitialized_cctor_owners_for_key(
        &self,
        key: MethodCacheKey,
    ) -> Result<Vec<TypeId>> {
        let Some(compiled) = self.tiered.as_ref().and_then(|t| t.cache.get_compiled(key)) else {
            return Ok(Vec::new());
        };
        let mut needed = Vec::new();
        for &m_tok in compiled.method_tokens() {
            if let Some(owner) = self.types.method_owner(m_tok)
                && self.statics.needs_cctor(&self.types, owner).is_some()
                && !needed.contains(&owner)
            {
                needed.push(owner);
            }
        }
        for sf in compiled.static_fields() {
            let field = self.types.field_by_token(sf.token)?;
            if self
                .statics
                .needs_cctor(&self.types, field.owner_type_id)
                .is_some()
                && !needed.contains(&field.owner_type_id)
            {
                needed.push(field.owner_type_id);
            }
        }
        Ok(needed)
    }

    fn resolve_compiled_static_fields_for_key(
        &self,
        key: MethodCacheKey,
    ) -> Result<Vec<FieldDescriptor>> {
        let Some(compiled) = self.tiered.as_ref().and_then(|t| t.cache.get_compiled(key)) else {
            return Ok(Vec::new());
        };
        let mut descs = Vec::with_capacity(compiled.static_fields().len());
        for sf in compiled.static_fields() {
            descs.push(self.types.field_by_token(sf.token)?.clone());
        }
        Ok(descs)
    }

    fn maybe_collect_garbage(
        &mut self,
        call_stack: &[CallFrame],
        extra_roots: &[GcRef],
    ) -> Result<()> {
        if !self.heap.should_collect() {
            return Ok(());
        }
        let mut roots = Vec::new();
        for frame in call_stack {
            frame.collect_roots(&mut roots);
        }
        for plan in &self.unwind_stack {
            roots.push(plan.exception_ref);
        }
        for (&task_ref, conts) in &self.pending_continuations {
            roots.push(task_ref);
            for c in conts {
                roots.push(c.state_machine);
            }
        }
        self.statics.collect_roots(&mut roots);
        roots.extend(self.interned_strings.values().copied());
        roots.extend(self.interned_types.values().copied());
        roots.extend_from_slice(extra_roots);
        let _ = self.heap.collect(&roots)?;
        let heap = &self.heap;
        self.monitors.release_dead_objects(|r| heap.is_live(r));
        Ok(())
    }

    fn trigger_cctor_if_needed(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        caller_pc: usize,
        type_id: TypeId,
        current_method: Option<MetadataToken>,
    ) -> Result<bool> {
        let Some(cctor_tok) = self.statics.needs_cctor(&self.types, type_id) else {
            return Ok(false);
        };
        if current_method == Some(cctor_tok) {
            return Ok(false);
        }
        if call_stack.len() >= self.config.max_call_depth {
            return Err(ForgeError::runtime(
                514,
                format!(
                    "maximum call depth ({}) exceeded entering .cctor {cctor_tok}",
                    self.config.max_call_depth
                ),
            ));
        }
        // Rewind caller PC so the instruction re-executes immediately after `.cctor` returns.
        current_frame_mut(call_stack)?.set_pc(caller_pc);
        self.statics.mark_cctor_running(type_id);
        let cctor_frame = self
            .prepare_frame(cctor_tok, Vec::new())?
            .with_completion(FrameCompletion::MarkCctorInitialized(type_id));
        call_stack.push(cctor_frame);
        Ok(true)
    }

    #[allow(clippy::too_many_lines)]
    fn step_instruction(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        caller_pc: usize,
        compiled_inst: CompiledInstruction,
    ) -> Result<StepOutcome> {
        let inst = compiled_inst.decoded.instruction;
        let offset = compiled_inst.decoded.offset;

        match inst {
            Instruction::Nop => {}
            Instruction::Dup => {
                let frame = current_frame_mut(call_stack)?;
                let val = frame.peek()?;
                frame.push(val)?;
            }
            Instruction::Pop => {
                let frame = current_frame_mut(call_stack)?;
                let _ = frame.pop()?;
            }
            Instruction::LdNull => {
                let frame = current_frame_mut(call_stack)?;
                frame.push(Value::Null)?;
            }
            Instruction::LdcI4(v) => {
                let frame = current_frame_mut(call_stack)?;
                frame.push(Value::I32(v))?;
            }
            Instruction::LdcI8(v) => {
                let frame = current_frame_mut(call_stack)?;
                frame.push(Value::I64(v))?;
            }
            Instruction::LdStr(token) => {
                let gc_ref = self.resolve_user_string(call_stack, token)?;
                let frame = current_frame_mut(call_stack)?;
                frame.push(Value::ObjectRef(gc_ref))?;
            }
            Instruction::LdArg(idx) => {
                let frame = current_frame_mut(call_stack)?;
                let val = frame.load_arg(idx)?;
                frame.push(val)?;
            }
            Instruction::LdArgA(idx) => {
                let frame = current_frame_mut(call_stack)?;
                frame.push(Value::ArgRef(idx))?;
            }
            Instruction::StArg(idx) => {
                let frame = current_frame_mut(call_stack)?;
                let val = frame.pop()?;
                frame.store_arg(idx, val)?;
            }
            Instruction::LdLoc(idx) => {
                let frame = current_frame_mut(call_stack)?;
                let val = frame.load_local(idx)?;
                frame.push(val)?;
            }
            Instruction::LdLocA(idx) => {
                let frame = current_frame_mut(call_stack)?;
                frame.push(Value::LocalRef(idx))?;
            }
            Instruction::StLoc(idx) => {
                let frame = current_frame_mut(call_stack)?;
                let val = frame.pop()?;
                frame.store_local(idx, val)?;
            }
            Instruction::LdIndI1
            | Instruction::LdIndU1
            | Instruction::LdIndI2
            | Instruction::LdIndU2
            | Instruction::LdIndI4
            | Instruction::LdIndU4
            | Instruction::LdIndI8
            | Instruction::LdIndI
            | Instruction::LdIndRef => {
                self.execute_ldind(call_stack, inst, offset)?;
            }
            Instruction::StIndRef
            | Instruction::StIndI1
            | Instruction::StIndI2
            | Instruction::StIndI4
            | Instruction::StIndI8
            | Instruction::StIndI => {
                self.execute_stind(call_stack, inst, offset)?;
            }
            Instruction::Add
            | Instruction::Sub
            | Instruction::Mul
            | Instruction::Div
            | Instruction::DivUn
            | Instruction::Rem
            | Instruction::RemUn
            | Instruction::And
            | Instruction::Or
            | Instruction::Xor
            | Instruction::Shl
            | Instruction::Shr
            | Instruction::ShrUn => {
                let (lhs, rhs) = {
                    let frame = current_frame_mut(call_stack)?;
                    let rhs = frame.pop()?;
                    let lhs = frame.pop()?;
                    (lhs, rhs)
                };
                match eval_binary_arithmetic(inst, lhs, rhs, offset) {
                    Ok(result) => current_frame_mut(call_stack)?.push(result)?,
                    Err(ArithError::DivideByZero) => {
                        self.throw_builtin(
                            call_stack,
                            BuiltInExceptionKind::DivideByZeroException,
                        )?;
                    }
                    Err(ArithError::Overflow) => {
                        self.throw_builtin(call_stack, BuiltInExceptionKind::OverflowException)?;
                    }
                    Err(ArithError::Fatal(err)) => return Err(err),
                }
            }
            Instruction::Neg => {
                let frame = current_frame_mut(call_stack)?;
                let val = frame.pop()?;
                let result = match val {
                    Value::I32(v) => Value::I32(v.wrapping_neg()),
                    Value::I64(v) => Value::I64(v.wrapping_neg()),
                    other => {
                        return Err(ForgeError::runtime(
                            521,
                            format!("neg requires int32 or int64 operand, found {other}"),
                        )
                        .with_context(format!("offset=0x{offset:04X}")));
                    }
                };
                frame.push(result)?;
            }
            Instruction::Not => {
                let frame = current_frame_mut(call_stack)?;
                let val = frame.pop()?;
                let result = match val {
                    Value::I32(v) => Value::I32(!v),
                    Value::I64(v) => Value::I64(!v),
                    other => {
                        return Err(ForgeError::runtime(
                            521,
                            format!("not requires int32 or int64 operand, found {other}"),
                        )
                        .with_context(format!("offset=0x{offset:04X}")));
                    }
                };
                frame.push(result)?;
            }
            Instruction::Ceq
            | Instruction::Cgt
            | Instruction::CgtUn
            | Instruction::Clt
            | Instruction::CltUn => {
                let frame = current_frame_mut(call_stack)?;
                let rhs = frame.pop()?;
                let lhs = frame.pop()?;
                let flag = eval_comparison(inst, lhs, rhs, offset)?;
                frame.push(Value::I32(i32::from(flag)))?;
            }
            Instruction::ConvI1
            | Instruction::ConvI2
            | Instruction::ConvI4
            | Instruction::ConvI8
            | Instruction::ConvU1
            | Instruction::ConvU2
            | Instruction::ConvU4
            | Instruction::ConvU8
            | Instruction::ConvI
            | Instruction::ConvU => {
                let frame = current_frame_mut(call_stack)?;
                let val = frame.pop()?;
                let converted = eval_conversion(inst, val, offset)?;
                frame.push(converted)?;
            }
            Instruction::Br(_) => {
                let target_index = require_branch_target(compiled_inst)?;
                let frame = current_frame_mut(call_stack)?;
                frame.set_pc(target_index);
            }
            Instruction::BrFalse(_) => {
                let target_index = require_branch_target(compiled_inst)?;
                let frame = current_frame_mut(call_stack)?;
                let cond = frame.pop()?;
                if !cond.is_truthy() {
                    frame.set_pc(target_index);
                }
            }
            Instruction::BrTrue(_) => {
                let target_index = require_branch_target(compiled_inst)?;
                let frame = current_frame_mut(call_stack)?;
                let cond = frame.pop()?;
                if cond.is_truthy() {
                    frame.set_pc(target_index);
                }
            }
            Instruction::Beq(_)
            | Instruction::Bge(_)
            | Instruction::Bgt(_)
            | Instruction::Ble(_)
            | Instruction::Blt(_)
            | Instruction::BneUn(_)
            | Instruction::BgeUn(_)
            | Instruction::BgtUn(_)
            | Instruction::BleUn(_)
            | Instruction::BltUn(_) => {
                let target_index = require_branch_target(compiled_inst)?;
                let frame = current_frame_mut(call_stack)?;
                let rhs = frame.pop()?;
                let lhs = frame.pop()?;
                if eval_branch_condition(inst, lhs, rhs, offset)? {
                    frame.set_pc(target_index);
                }
            }
            Instruction::Switch(_) => {
                let (method_token, idx_val) = {
                    let frame = current_frame_mut(call_stack)?;
                    let idx_val = frame.pop()?;
                    (frame.method_token(), idx_val)
                };
                let raw_idx = idx_val.expect_i32("switch")?;
                if let Some((start, len)) = compiled_inst.switch_range
                    && let Ok(case_idx) = usize::try_from(raw_idx.cast_unsigned())
                    && case_idx < len
                {
                    let target_pc = {
                        let compiled = self.compiled_method(method_token)?;
                        compiled
                            .switch_targets
                            .get(start + case_idx)
                            .copied()
                            .ok_or_else(|| {
                                ForgeError::runtime(
                                    520,
                                    "switch target index out of compiled jump-table bounds",
                                )
                                .with_context(format!("offset=0x{offset:04X}, case={case_idx}"))
                            })?
                    };
                    current_frame_mut(call_stack)?.set_pc(target_pc);
                }
            }
            Instruction::Call(token) => {
                self.execute_call(call_stack, caller_pc, token, offset)?;
            }
            Instruction::CallVirt(token) => {
                self.execute_callvirt(call_stack, caller_pc, token, offset)?;
            }
            Instruction::LdObj(token) => {
                self.execute_ldobj(call_stack, token, offset)?;
            }
            Instruction::NewObj(token) => {
                self.execute_newobj(call_stack, caller_pc, token, offset)?;
            }
            Instruction::CastClass(token) => {
                self.execute_type_check(call_stack, token, true, offset)?;
            }
            Instruction::IsInst(token) => {
                self.execute_type_check(call_stack, token, false, offset)?;
            }
            Instruction::LdFld(token) => {
                self.execute_ldfld(call_stack, token, offset)?;
            }
            Instruction::LdFldA(token) => {
                self.execute_ldflda(call_stack, token, offset)?;
            }
            Instruction::StFld(token) => {
                self.execute_stfld(call_stack, token, offset)?;
            }
            Instruction::LdSFld(token) => {
                self.execute_ldsfld(call_stack, caller_pc, token, offset)?;
            }
            Instruction::StSFld(token) => {
                self.execute_stsfld(call_stack, caller_pc, token, offset)?;
            }
            Instruction::StObj(token) => {
                self.execute_stobj(call_stack, token, offset)?;
            }
            Instruction::NewArr(token) => {
                self.execute_newarr(call_stack, token, offset)?;
            }
            Instruction::LdLen => {
                let arr_val = current_frame_mut(call_stack)?.pop()?;
                let Some(arr_ref) = self.expect_non_null_or_throw(call_stack, arr_val, "ldlen")?
                else {
                    return Ok(StepOutcome::Continue);
                };
                let (_, len) = self.heap.array_info(arr_ref)?;
                let len_i32 = i32::try_from(len).map_err(|_| {
                    ForgeError::runtime(541, "array length exceeds int32 range")
                        .with_context(format!("offset=0x{offset:04X}"))
                })?;
                current_frame_mut(call_stack)?.push(Value::I32(len_i32))?;
            }
            Instruction::LdElemA(token) => {
                self.execute_ldelema(call_stack, token, offset)?;
            }
            Instruction::LdElemI1
            | Instruction::LdElemU1
            | Instruction::LdElemI2
            | Instruction::LdElemU2
            | Instruction::LdElemI4
            | Instruction::LdElemU4
            | Instruction::LdElemI8
            | Instruction::LdElemI
            | Instruction::LdElemRef => {
                self.execute_ldelem(call_stack, inst, offset)?;
            }
            Instruction::StElemI
            | Instruction::StElemI1
            | Instruction::StElemI2
            | Instruction::StElemI4
            | Instruction::StElemI8
            | Instruction::StElemRef => {
                self.execute_stelem(call_stack, inst, offset)?;
            }
            Instruction::LdElem(token) => {
                self.execute_ldelem_typed(call_stack, token, offset)?;
            }
            Instruction::StElem(token) => {
                self.execute_stelem_typed(call_stack, token, offset)?;
            }
            Instruction::Throw => {
                self.execute_throw(call_stack)?;
            }
            Instruction::Rethrow => {
                self.execute_rethrow(call_stack, offset)?;
            }
            Instruction::Leave(_) => {
                self.execute_leave(call_stack, compiled_inst, offset)?;
            }
            Instruction::EndFinally => {
                self.execute_endfinally(call_stack, offset)?;
            }
            Instruction::Box(token) => {
                self.execute_box(call_stack, token, offset)?;
            }
            Instruction::UnboxAny(token) => {
                self.execute_unbox_any(call_stack, token, offset)?;
            }
            Instruction::LdToken(token) => {
                self.execute_ldtoken(call_stack, token, offset)?;
            }
            Instruction::LdFtn(token) => {
                self.execute_ldftn(call_stack, token, offset)?;
            }
            Instruction::LdVirtFtn(token) => {
                self.execute_ldvirtftn(call_stack, token, offset)?;
            }
            Instruction::InitObj(token) => {
                self.execute_initobj(call_stack, token, offset)?;
            }
            Instruction::Constrained(token) => {
                self.pending_constrained = Some(token);
            }
            Instruction::Ret => {
                return self.execute_ret(call_stack);
            }
        }

        Ok(StepOutcome::Continue)
    }

    #[allow(clippy::too_many_lines)]
    fn execute_newobj(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        caller_pc: usize,
        token: MetadataToken,
        offset: usize,
    ) -> Result<()> {
        match token.table() {
            Some(TableId::MethodDef) => {
                let type_id = self.types.method_owner(token).ok_or_else(|| {
                    ForgeError::runtime(
                        546,
                        format!("newobj target {token} has no declaring TypeDef"),
                    )
                    .with_context(format!("offset=0x{offset:04X}"))
                })?;

                // Delegate constructor (`newobj MyDelegate::.ctor(object, native int)`).
                if self.types.is_subtype_of(type_id, TypeId::DELEGATE) {
                    return self.execute_delegate_newobj(call_stack, type_id, offset);
                }

                self.instantiate_and_call_ctor(
                    call_stack,
                    caller_pc,
                    type_id,
                    token,
                    Vec::new(),
                    offset,
                )
            }
            Some(TableId::MemberRef) => {
                let member_ref = self.metadata.member_ref(token.row_index())?;
                let sig = MethodSig::parse(member_ref.signature)?;
                match member_ref.class.table() {
                    Some(TableId::TypeRef) => {
                        let tr = self.metadata.type_ref(member_ref.class.row_index())?;
                        if tr.type_namespace == "System"
                            && tr.type_name == "Object"
                            && member_ref.name == ".ctor"
                            && sig.params.is_empty()
                        {
                            self.maybe_collect_garbage(call_stack, &[])?;
                            let obj_ref = self.heap.alloc_instance(TypeId::OBJECT, Vec::new())?;
                            current_frame_mut(call_stack)?.push(Value::ObjectRef(obj_ref))?;
                            return Ok(());
                        }
                        if member_ref.name == ".ctor"
                            && let Some(ex_kind) = BuiltInExceptionKind::from_namespace_and_name(
                                tr.type_namespace,
                                tr.type_name,
                            )
                        {
                            return self.execute_builtin_exception_newobj(
                                call_stack,
                                ex_kind,
                                &sig.params,
                                offset,
                            );
                        }
                        if member_ref.name == ".ctor" {
                            let core_args = try_pop_core_args(call_stack, sig.params.len())?;
                            let outcome = self.run_corelib(call_stack, |ctx| {
                                dispatch_newobj(
                                    ctx,
                                    tr.type_namespace,
                                    tr.type_name,
                                    &sig,
                                    &core_args,
                                )
                            })?;
                            if self.apply_corelib_outcome(call_stack, outcome)? {
                                return Ok(());
                            }
                        }
                        Err(ForgeError::runtime(
                            531,
                            format!(
                                "unsupported external newobj target: {}.{}::{} (params={:?})",
                                tr.type_namespace, tr.type_name, member_ref.name, sig.params
                            ),
                        )
                        .with_context(format!("token={token}, offset=0x{offset:04X}")))
                    }
                    Some(TableId::TypeSpec | TableId::TypeDef) => {
                        let (cur_type_args, cur_method_args) = {
                            let frame = current_frame_mut(call_stack)?;
                            (frame.type_args().to_vec(), frame.method_args().to_vec())
                        };
                        let owner_type_id = self.types.resolve_type_token_in_context(
                            member_ref.class,
                            self.metadata,
                            &cur_type_args,
                            &cur_method_args,
                        )?;
                        self.statics.ensure_type(self.types.get(owner_type_id)?);

                        if self.types.get(owner_type_id)?.generic_def == Some(TypeId::LIST)
                            && member_ref.name == ".ctor"
                        {
                            let elem_ty = self
                                .types
                                .get(owner_type_id)?
                                .generic_type_args
                                .first()
                                .cloned()
                                .ok_or_else(|| {
                                    ForgeError::runtime(
                                        546,
                                        "List<T> instantiation missing generic element type argument",
                                    )
                                })?;
                            let elem_kind = self.element_type_to_array_kind(&elem_ty)?;
                            let core_args = pop_core_args(call_stack, sig.params.len())?;
                            let outcome = self.run_corelib(call_stack, |ctx| {
                                dispatch_list_newobj(
                                    ctx,
                                    owner_type_id,
                                    elem_kind,
                                    &sig,
                                    &core_args,
                                )
                            })?;
                            if self.apply_corelib_outcome(call_stack, outcome)? {
                                return Ok(());
                            }
                        }

                        if self.types.get(owner_type_id)?.generic_def == Some(TypeId::DICTIONARY)
                            && member_ref.name == ".ctor"
                        {
                            let core_args = pop_core_args(call_stack, sig.params.len())?;
                            let outcome = self.run_corelib(call_stack, |ctx| {
                                dispatch_dictionary_newobj(ctx, owner_type_id, &sig, &core_args)
                            })?;
                            if self.apply_corelib_outcome(call_stack, outcome)? {
                                return Ok(());
                            }
                        }

                        if self.types.is_subtype_of(owner_type_id, TypeId::DELEGATE)
                            && member_ref.name == ".ctor"
                        {
                            return self.execute_delegate_newobj(call_stack, owner_type_id, offset);
                        }

                        let ctor_token = self
                            .types
                            .find_method_on_type(owner_type_id, member_ref.name, &sig)
                            .ok_or_else(|| {
                                ForgeError::runtime(
                                    531,
                                    format!(
                                        "cannot resolve generic constructor `{}` on {owner_type_id}",
                                        member_ref.name
                                    ),
                                )
                                .with_context(format!("token={token}, offset=0x{offset:04X}"))
                            })?;
                        let callee_type_args =
                            self.types.get(owner_type_id)?.generic_type_args.clone();
                        self.instantiate_and_call_ctor(
                            call_stack,
                            caller_pc,
                            owner_type_id,
                            ctor_token,
                            callee_type_args,
                            offset,
                        )
                    }
                    _ => Err(ForgeError::runtime(
                        531,
                        format!(
                            "unsupported newobj MemberRef parent table for `{}` (parent token {})",
                            member_ref.name, member_ref.class
                        ),
                    )
                    .with_context(format!("token={token}, offset=0x{offset:04X}"))),
                }
            }
            _ => Err(ForgeError::runtime(
                530,
                format!("unsupported newobj target metadata token {token}"),
            )
            .with_context(format!("offset=0x{offset:04X}, token={token}"))),
        }
    }

    fn execute_delegate_newobj(
        &mut self,
        call_stack: &mut [CallFrame],
        delegate_type_id: TypeId,
        offset: usize,
    ) -> Result<()> {
        let (target_val, method_val) = {
            let caller = current_frame_mut(call_stack)?;
            let method_val = caller.pop()?;
            let target_val = caller.pop()?;
            (target_val, method_val)
        };
        let method_handle = match method_val {
            Value::MethodPtr(h) => h,
            other => {
                return Err(ForgeError::runtime(
                    509,
                    format!(
                        "delegate .ctor requires method pointer from ldftn/ldvirtftn, found {other}"
                    ),
                )
                .with_context(format!("offset=0x{offset:04X}")));
            }
        };
        let target = match target_val {
            Value::Null => None,
            Value::ObjectRef(r) => Some(r),
            other => {
                return Err(ForgeError::runtime(
                    509,
                    format!(
                        "delegate .ctor target must be object reference or null, found {other}"
                    ),
                )
                .with_context(format!("offset=0x{offset:04X}")));
            }
        };
        let extra_roots: Vec<GcRef> = target.into_iter().collect();
        self.maybe_collect_garbage(call_stack, &extra_roots)?;
        let del_ref = self
            .heap
            .alloc_delegate(delegate_type_id, target, method_handle)?;
        current_frame_mut(call_stack)?.push(Value::ObjectRef(del_ref))
    }

    fn execute_builtin_exception_newobj(
        &mut self,
        call_stack: &mut [CallFrame],
        kind: BuiltInExceptionKind,
        params: &[ElementType],
        offset: usize,
    ) -> Result<()> {
        match params {
            [] => {
                self.maybe_collect_garbage(call_stack, &[])?;
                let ex_ref = allocate_exception(&mut self.heap, &self.types, kind.type_id(), None)?;
                current_frame_mut(call_stack)?.push(Value::ObjectRef(ex_ref))
            }
            [ElementType::String] => {
                let msg_val = current_frame_mut(call_stack)?.pop()?;
                let msg_ref = match msg_val {
                    Value::Null => None,
                    Value::ObjectRef(r) => Some(r),
                    other => {
                        return Err(ForgeError::runtime(
                            509,
                            format!(
                                "exception .ctor(string) expected string or null, found {other}"
                            ),
                        )
                        .with_context(format!("offset=0x{offset:04X}")));
                    }
                };
                let extra_roots: Vec<GcRef> = msg_ref.into_iter().collect();
                self.maybe_collect_garbage(call_stack, &extra_roots)?;
                let ex_ref = allocate_exception(&mut self.heap, &self.types, kind.type_id(), None)?;
                set_exception_message(&mut self.heap, ex_ref, msg_ref)?;
                current_frame_mut(call_stack)?.push(Value::ObjectRef(ex_ref))
            }
            [ElementType::String, ElementType::String]
                if matches!(
                    kind,
                    BuiltInExceptionKind::ArgumentException
                        | BuiltInExceptionKind::ArgumentNullException
                        | BuiltInExceptionKind::ArgumentOutOfRangeException
                ) =>
            {
                let (first_val, second_val) = {
                    let caller = current_frame_mut(call_stack)?;
                    let second = caller.pop()?;
                    let first = caller.pop()?;
                    (first, second)
                };
                // `ArgumentException(message, paramName)` vs `ArgumentNullException(paramName, message)`.
                let msg_val = if kind == BuiltInExceptionKind::ArgumentException {
                    first_val
                } else {
                    second_val
                };
                let msg_ref = match msg_val {
                    Value::Null => None,
                    Value::ObjectRef(r) => Some(r),
                    other => {
                        return Err(ForgeError::runtime(
                            509,
                            format!(
                                "exception .ctor(string, string) expected string or null, found {other}"
                            ),
                        )
                        .with_context(format!("offset=0x{offset:04X}")));
                    }
                };
                let extra_roots: Vec<GcRef> = msg_ref.into_iter().collect();
                self.maybe_collect_garbage(call_stack, &extra_roots)?;
                let ex_ref = allocate_exception(&mut self.heap, &self.types, kind.type_id(), None)?;
                set_exception_message(&mut self.heap, ex_ref, msg_ref)?;
                current_frame_mut(call_stack)?.push(Value::ObjectRef(ex_ref))
            }
            other => Err(ForgeError::runtime(
                531,
                format!(
                    "unsupported built-in exception constructor {}::.ctor({other:?})",
                    kind.full_name()
                ),
            )
            .with_context(format!("offset=0x{offset:04X}"))),
        }
    }

    fn instantiate_and_call_ctor(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        caller_pc: usize,
        type_id: TypeId,
        ctor_token: MetadataToken,
        type_args: Vec<ElementType>,
        offset: usize,
    ) -> Result<()> {
        if self.trigger_cctor_if_needed(call_stack, caller_pc, type_id, None)? {
            return Ok(());
        }

        self.maybe_collect_garbage(call_stack, &[])?;

        if call_stack.len() >= self.config.max_call_depth {
            return Err(ForgeError::runtime(
                514,
                format!(
                    "maximum call depth ({}) exceeded invoking constructor {ctor_token}",
                    self.config.max_call_depth
                ),
            )
            .with_context(format!("offset=0x{offset:04X}, target={ctor_token}")));
        }

        let param_count = {
            let callee = self.ensure_compiled(ctor_token)?;
            if !callee.signature.has_this {
                return Err(ForgeError::runtime(
                    532,
                    format!(
                        "newobj target {} must be an instance constructor",
                        callee.name
                    ),
                )
                .with_context(format!("token={ctor_token}, offset=0x{offset:04X}")));
            }
            callee.signature.params.len()
        };

        let mut popped_args = Vec::with_capacity(param_count);
        {
            let caller = current_frame_mut(call_stack)?;
            for _ in 0..param_count {
                popped_args.push(caller.pop()?);
            }
        }
        popped_args.reverse();

        let default_fields = self.types.default_instance_fields(type_id)?;
        let obj_ref = self.heap.alloc_instance(type_id, default_fields)?;

        current_frame_mut(call_stack)?.push(Value::ObjectRef(obj_ref))?;

        let mut ctor_args = Vec::with_capacity(param_count + 1);
        ctor_args.push(Value::ObjectRef(obj_ref));
        ctor_args.extend(popped_args);

        let ctor_frame =
            self.prepare_frame_with_generics(ctor_token, ctor_args, type_args, Vec::new())?;
        call_stack.push(ctor_frame);
        Ok(())
    }

    fn resolve_field_descriptor(
        &mut self,
        call_stack: &[CallFrame],
        token: MetadataToken,
        receiver_type: Option<TypeId>,
        is_static: bool,
        offset: usize,
    ) -> Result<FieldDescriptor> {
        match token.table() {
            Some(TableId::Field) => {
                let base = self.types.field_by_token(token)?.clone();
                if !is_static
                    && let Some(rt) = receiver_type
                    && let Ok(rt_desc) = self.types.get(rt)
                    && let Some(sub) = rt_desc.instance_fields.find_by_token(token)
                {
                    return Ok(sub.clone());
                }
                if is_static && let Some(frame) = call_stack.last() {
                    let type_args = frame.type_args();
                    if !type_args.is_empty()
                        && let Some(owner_tok) = self.types.get(base.owner_type_id)?.token
                    {
                        let closed_id = self.types.instantiate_generic_type(
                            owner_tok,
                            type_args.to_vec(),
                            self.metadata,
                        )?;
                        self.statics.ensure_type(self.types.get(closed_id)?);
                        if let Some(sub) = self
                            .types
                            .get(closed_id)?
                            .static_fields
                            .iter()
                            .find(|f| f.token == token)
                        {
                            return Ok(sub.clone());
                        }
                    }
                }
                Ok(base)
            }
            Some(TableId::MemberRef) => {
                let member_ref = self.metadata.member_ref(token.row_index())?;
                let (type_args, method_args) = call_stack.last().map_or_else(
                    || (Vec::new(), Vec::new()),
                    |f| (f.type_args().to_vec(), f.method_args().to_vec()),
                );
                let owner_id = self.types.resolve_type_token_in_context(
                    member_ref.class,
                    self.metadata,
                    &type_args,
                    &method_args,
                )?;
                let desc = self.types.get(owner_id)?.clone();
                self.statics.ensure_type(&desc);
                if is_static {
                    desc.static_fields
                        .iter()
                        .find(|f| f.name == member_ref.name)
                        .cloned()
                        .ok_or_else(|| {
                            ForgeError::runtime(
                                547,
                                format!(
                                    "unresolved static field `{}` on `{}`",
                                    member_ref.name, desc.full_name
                                ),
                            )
                            .with_context(format!("token={token}, offset=0x{offset:04X}"))
                        })
                } else {
                    desc.instance_fields
                        .find_by_name(member_ref.name)
                        .cloned()
                        .ok_or_else(|| {
                            ForgeError::runtime(
                                547,
                                format!(
                                    "unresolved instance field `{}` on `{}`",
                                    member_ref.name, desc.full_name
                                ),
                            )
                            .with_context(format!("token={token}, offset=0x{offset:04X}"))
                        })
                }
            }
            _ => Err(
                ForgeError::runtime(547, format!("unsupported field metadata token {token}"))
                    .with_context(format!("offset=0x{offset:04X}")),
            ),
        }
    }

    fn read_managed_address(
        &self,
        call_stack: &[CallFrame],
        addr: Value,
        offset: usize,
    ) -> Result<Value> {
        let frame = call_stack.last().ok_or_else(|| {
            ForgeError::runtime(515, "interpreter internal error: call stack is empty")
        })?;
        match addr {
            Value::LocalRef(idx) => frame.load_local(idx),
            Value::ArgRef(idx) => frame.load_arg(idx),
            Value::FieldRef(obj_ref, slot) => {
                let mv = self.heap.get_field(obj_ref, slot)?;
                Ok(Value::from_managed(mv))
            }
            Value::ArrayElemRef(arr_ref, idx) => {
                let (_, mv) = self.heap.get_array_element(arr_ref, idx)?;
                Ok(Value::from_managed(mv))
            }
            other => Err(ForgeError::runtime(
                509,
                format!("expected managed address (local/arg/field ref), found {other}"),
            )
            .with_context(format!("offset=0x{offset:04X}"))),
        }
    }

    fn write_managed_address(
        &mut self,
        call_stack: &mut [CallFrame],
        addr: Value,
        val: Value,
        offset: usize,
    ) -> Result<()> {
        match addr {
            Value::LocalRef(idx) => current_frame_mut(call_stack)?.store_local(idx, val),
            Value::ArgRef(idx) => current_frame_mut(call_stack)?.store_arg(idx, val),
            Value::FieldRef(obj_ref, slot) => {
                let obj_ty = self.heap.object_type_id(obj_ref)?;
                let field_ty = self
                    .types
                    .get(obj_ty)?
                    .instance_fields
                    .get(slot)
                    .ok_or_else(|| {
                        ForgeError::runtime(
                            507,
                            format!("field slot {slot} out of bounds on {obj_ty}"),
                        )
                        .with_context(format!("offset=0x{offset:04X}"))
                    })?
                    .field_type
                    .clone();
                let mv = val.into_managed(&field_ty)?;
                self.heap.set_field(obj_ref, slot, mv)
            }
            Value::ArrayElemRef(arr_ref, idx) => {
                let (elem_kind, _) = self.heap.array_info(arr_ref)?;
                let elem_ty = match elem_kind {
                    ArrayElementKind::Bool => ElementType::Boolean,
                    ArrayElementKind::I32 => ElementType::I4,
                    ArrayElementKind::I64 => ElementType::I8,
                    ArrayElementKind::String => ElementType::String,
                    ArrayElementKind::Object(_) => ElementType::Object,
                };
                let mv = val.into_managed(&elem_ty)?;
                self.heap.set_array_element(arr_ref, idx, mv)
            }
            other => Err(ForgeError::runtime(
                509,
                format!("expected managed address (local/arg/field ref), found {other}"),
            )
            .with_context(format!("offset=0x{offset:04X}"))),
        }
    }

    fn resolve_field_receiver(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        obj_val: Value,
        field_token: MetadataToken,
        op: &str,
        offset: usize,
    ) -> Result<Option<GcRef>> {
        match obj_val {
            Value::ObjectRef(r) => Ok(Some(r)),
            Value::Null => {
                self.throw_builtin(call_stack, BuiltInExceptionKind::NullReferenceException)?;
                Ok(None)
            }
            addr @ (Value::LocalRef(_)
            | Value::ArgRef(_)
            | Value::FieldRef(_, _)
            | Value::ArrayElemRef(_, _)) => {
                let loaded = self.read_managed_address(call_stack, addr, offset)?;
                match loaded {
                    Value::ObjectRef(r) => Ok(Some(r)),
                    Value::Null => {
                        let field_desc = self.resolve_field_descriptor(
                            call_stack,
                            field_token,
                            None,
                            false,
                            offset,
                        )?;
                        let owner_id = field_desc.owner_type_id;
                        if self.types.get(owner_id)?.base_type == Some(TypeId::VALUE_TYPE) {
                            let default_fields = self.types.default_instance_fields(owner_id)?;
                            let new_ref = self.heap.alloc_instance(owner_id, default_fields)?;
                            self.write_managed_address(
                                call_stack,
                                addr,
                                Value::ObjectRef(new_ref),
                                offset,
                            )?;
                            Ok(Some(new_ref))
                        } else {
                            self.throw_builtin(
                                call_stack,
                                BuiltInExceptionKind::NullReferenceException,
                            )?;
                            Ok(None)
                        }
                    }
                    other => Err(ForgeError::runtime(
                        509,
                        format!("expected managed object/struct reference in {op}, found {other}"),
                    )
                    .with_context(format!("offset=0x{offset:04X}"))),
                }
            }
            other => Err(ForgeError::runtime(
                509,
                format!("expected managed object reference in {op}, found {other}"),
            )
            .with_context(format!("offset=0x{offset:04X}"))),
        }
    }

    fn execute_ldfld(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        token: MetadataToken,
        offset: usize,
    ) -> Result<()> {
        let obj_val = current_frame_mut(call_stack)?.pop()?;
        let Some(obj_ref) =
            self.resolve_field_receiver(call_stack, obj_val, token, "ldfld", offset)?
        else {
            return Ok(());
        };
        let runtime_type = self.heap.object_type_id(obj_ref)?;
        let field =
            self.resolve_field_descriptor(call_stack, token, Some(runtime_type), false, offset)?;
        if field.is_static {
            return Err(ForgeError::runtime(
                544,
                format!("ldfld cannot read static field `{}`", field.name),
            )
            .with_context(format!("token={token}, offset=0x{offset:04X}")));
        }
        if !self.is_field_owner_compatible(runtime_type, field.owner_type_id) {
            return Err(ForgeError::runtime(
                545,
                format!(
                    "field `{}` belongs to {}, incompatible with runtime instance type {}",
                    field.name, field.owner_type_id, runtime_type
                ),
            )
            .with_context(format!("token={token}, offset=0x{offset:04X}")));
        }
        let mv = self.heap.get_field(obj_ref, field.slot_index)?;
        current_frame_mut(call_stack)?.push(Value::from_managed(mv))
    }

    fn execute_ldflda(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        token: MetadataToken,
        offset: usize,
    ) -> Result<()> {
        let obj_val = current_frame_mut(call_stack)?.pop()?;
        let Some(obj_ref) =
            self.resolve_field_receiver(call_stack, obj_val, token, "ldflda", offset)?
        else {
            return Ok(());
        };
        let runtime_type = self.heap.object_type_id(obj_ref)?;
        let field =
            self.resolve_field_descriptor(call_stack, token, Some(runtime_type), false, offset)?;
        if field.is_static {
            return Err(ForgeError::runtime(
                544,
                format!(
                    "ldflda cannot take address of static field `{}`",
                    field.name
                ),
            )
            .with_context(format!("token={token}, offset=0x{offset:04X}")));
        }
        if !self.is_field_owner_compatible(runtime_type, field.owner_type_id) {
            return Err(ForgeError::runtime(
                545,
                format!(
                    "field `{}` belongs to {}, incompatible with runtime instance type {}",
                    field.name, field.owner_type_id, runtime_type
                ),
            )
            .with_context(format!("token={token}, offset=0x{offset:04X}")));
        }
        current_frame_mut(call_stack)?.push(Value::FieldRef(obj_ref, field.slot_index))
    }

    fn execute_stfld(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        token: MetadataToken,
        offset: usize,
    ) -> Result<()> {
        let (obj_val, val) = {
            let frame = current_frame_mut(call_stack)?;
            let val = frame.pop()?;
            let obj_val = frame.pop()?;
            (obj_val, val)
        };
        let Some(obj_ref) =
            self.resolve_field_receiver(call_stack, obj_val, token, "stfld", offset)?
        else {
            return Ok(());
        };
        let runtime_type = self.heap.object_type_id(obj_ref)?;
        let field =
            self.resolve_field_descriptor(call_stack, token, Some(runtime_type), false, offset)?;
        if field.is_static {
            return Err(ForgeError::runtime(
                544,
                format!("stfld cannot write static field `{}`", field.name),
            )
            .with_context(format!("token={token}, offset=0x{offset:04X}")));
        }
        if !self.is_field_owner_compatible(runtime_type, field.owner_type_id) {
            return Err(ForgeError::runtime(
                545,
                format!(
                    "field `{}` belongs to {}, incompatible with runtime instance type {}",
                    field.name, field.owner_type_id, runtime_type
                ),
            )
            .with_context(format!("token={token}, offset=0x{offset:04X}")));
        }
        let mv = val.into_managed(&field.field_type)?;
        self.heap.set_field(obj_ref, field.slot_index, mv)
    }

    fn execute_ldobj(
        &mut self,
        call_stack: &mut [CallFrame],
        _token: MetadataToken,
        offset: usize,
    ) -> Result<()> {
        let addr = current_frame_mut(call_stack)?.pop()?;
        let val = self.read_managed_address(call_stack, addr, offset)?;
        // Copy user-defined struct instances by value on `ldobj`.
        let copied = if let Value::ObjectRef(obj_ref) = val
            && let HeapObject::Instance { type_id, fields } = self.heap.get(obj_ref)?.clone()
            && self.types.get(type_id)?.base_type == Some(TypeId::VALUE_TYPE)
        {
            self.maybe_collect_garbage(call_stack, &[obj_ref])?;
            let cloned_ref = self.heap.alloc_instance(type_id, fields)?;
            Value::ObjectRef(cloned_ref)
        } else {
            val
        };
        current_frame_mut(call_stack)?.push(copied)
    }

    fn execute_stobj(
        &mut self,
        call_stack: &mut [CallFrame],
        _token: MetadataToken,
        offset: usize,
    ) -> Result<()> {
        let (addr, val) = {
            let frame = current_frame_mut(call_stack)?;
            let val = frame.pop()?;
            let addr = frame.pop()?;
            (addr, val)
        };
        self.write_managed_address(call_stack, addr, val, offset)
    }

    fn is_field_owner_compatible(&self, runtime_type: TypeId, owner_type: TypeId) -> bool {
        if self.types.is_subtype_of(runtime_type, owner_type) {
            return true;
        }
        if let Ok(rt_desc) = self.types.get(runtime_type)
            && let Some(def_id) = rt_desc.generic_def
            && self.types.is_subtype_of(def_id, owner_type)
        {
            return true;
        }
        false
    }

    fn execute_ldsfld(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        caller_pc: usize,
        token: MetadataToken,
        offset: usize,
    ) -> Result<()> {
        let field = self.resolve_field_descriptor(call_stack, token, None, true, offset)?;
        if !field.is_static {
            return Err(ForgeError::runtime(
                544,
                format!("ldsfld cannot read instance field `{}`", field.name),
            )
            .with_context(format!("token={token}, offset=0x{offset:04X}")));
        }
        if self.trigger_cctor_if_needed(call_stack, caller_pc, field.owner_type_id, None)? {
            return Ok(());
        }
        let mv = self.statics.get_field(&field)?;
        current_frame_mut(call_stack)?.push(Value::from_managed(mv))
    }

    fn execute_stsfld(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        caller_pc: usize,
        token: MetadataToken,
        offset: usize,
    ) -> Result<()> {
        let field = self.resolve_field_descriptor(call_stack, token, None, true, offset)?;
        if !field.is_static {
            return Err(ForgeError::runtime(
                544,
                format!("stsfld cannot write instance field `{}`", field.name),
            )
            .with_context(format!("token={token}, offset=0x{offset:04X}")));
        }
        if self.trigger_cctor_if_needed(call_stack, caller_pc, field.owner_type_id, None)? {
            return Ok(());
        }
        let val = current_frame_mut(call_stack)?.pop()?;
        let mv = val.into_managed(&field.field_type)?;
        self.statics.set_field(&field, mv)
    }

    fn execute_type_check(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        token: MetadataToken,
        throw_on_failure: bool,
        offset: usize,
    ) -> Result<()> {
        let (val, type_args, method_args) = {
            let frame = current_frame_mut(call_stack)?;
            let val = frame.pop()?;
            (
                val,
                frame.type_args().to_vec(),
                frame.method_args().to_vec(),
            )
        };
        match val {
            Value::Null => current_frame_mut(call_stack)?.push(Value::Null),
            Value::ObjectRef(obj_ref) => {
                let runtime_type = self.heap.object_type_id(obj_ref)?;
                let target_type = self.types.resolve_type_token_in_context(
                    token,
                    self.metadata,
                    &type_args,
                    &method_args,
                )?;
                if self.types.is_assignable_to(runtime_type, target_type) {
                    current_frame_mut(call_stack)?.push(Value::ObjectRef(obj_ref))
                } else if throw_on_failure {
                    self.throw_builtin(call_stack, BuiltInExceptionKind::InvalidCastException)
                } else {
                    current_frame_mut(call_stack)?.push(Value::Null)
                }
            }
            other => Err(ForgeError::runtime(
                509,
                format!("expected object reference for cast/isinst, found {other}"),
            )
            .with_context(format!("token={token}, offset=0x{offset:04X}"))),
        }
    }

    fn execute_newarr(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        token: MetadataToken,
        offset: usize,
    ) -> Result<()> {
        self.maybe_collect_garbage(call_stack, &[])?;

        let (len_val, type_args, method_args) = {
            let frame = current_frame_mut(call_stack)?;
            let len_val = frame.pop()?;
            (
                len_val,
                frame.type_args().to_vec(),
                frame.method_args().to_vec(),
            )
        };
        let len_i64 = match len_val {
            Value::I32(n) => i64::from(n),
            Value::I64(n) => n,
            other => {
                return Err(ForgeError::runtime(
                    509,
                    format!("newarr requires integer length, found {other}"),
                )
                .with_context(format!("offset=0x{offset:04X}")));
            }
        };
        if len_i64 < 0 {
            return self.throw_builtin(call_stack, BuiltInExceptionKind::OverflowException);
        }
        let Ok(len) = usize::try_from(len_i64) else {
            return self.throw_builtin(call_stack, BuiltInExceptionKind::OverflowException);
        };
        if len > MAX_ARRAY_LENGTH {
            return Err(ForgeError::runtime(
                541,
                format!("array length {len} exceeds configured runtime limit ({MAX_ARRAY_LENGTH})"),
            )
            .with_context(format!("offset=0x{offset:04X}")));
        }

        let elem_ty = self.types.resolve_type_token_to_element_type(
            token,
            self.metadata,
            &type_args,
            &method_args,
        )?;
        let elem_kind = self.element_type_to_array_kind(&elem_ty)?;
        let arr_ref = self.heap.alloc_array(elem_kind, len)?;
        current_frame_mut(call_stack)?.push(Value::ObjectRef(arr_ref))
    }

    fn element_type_to_array_kind(&mut self, elem_ty: &ElementType) -> Result<ArrayElementKind> {
        match elem_ty {
            ElementType::Boolean => Ok(ArrayElementKind::Bool),
            ElementType::Char
            | ElementType::I1
            | ElementType::U1
            | ElementType::I2
            | ElementType::U2
            | ElementType::I4
            | ElementType::U4 => Ok(ArrayElementKind::I32),
            ElementType::I8 | ElementType::U8 | ElementType::IntPtr | ElementType::UIntPtr => {
                Ok(ArrayElementKind::I64)
            }
            ElementType::String => Ok(ArrayElementKind::String),
            ElementType::Object => Ok(ArrayElementKind::Object(TypeId::OBJECT)),
            ElementType::SzArray(_) => Ok(ArrayElementKind::Object(TypeId::ARRAY)),
            ElementType::Class(_) | ElementType::ValueType(_) | ElementType::GenericInst { .. } => {
                let id = self
                    .types
                    .resolve_element_type_to_type_id(elem_ty, self.metadata)?;
                Ok(ArrayElementKind::Object(id))
            }
            other => Err(ForgeError::runtime(
                546,
                format!("unsupported newarr element type {other:?}"),
            )),
        }
    }

    fn execute_ldelema(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        _token: MetadataToken,
        offset: usize,
    ) -> Result<()> {
        let (arr_val, idx_val) = {
            let frame = current_frame_mut(call_stack)?;
            let idx_val = frame.pop()?;
            let arr_val = frame.pop()?;
            (arr_val, idx_val)
        };
        let Some(arr_ref) = self.expect_non_null_or_throw(call_stack, arr_val, "ldelema")? else {
            return Ok(());
        };
        let (_, len) = self.heap.array_info(arr_ref)?;
        let Some(idx) = self.extract_array_index_or_throw(call_stack, idx_val, len, offset)? else {
            return Ok(());
        };
        current_frame_mut(call_stack)?.push(Value::ArrayElemRef(arr_ref, idx))
    }

    fn execute_ldelem(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        inst: Instruction,
        offset: usize,
    ) -> Result<()> {
        let (arr_val, idx_val) = {
            let frame = current_frame_mut(call_stack)?;
            let idx_val = frame.pop()?;
            let arr_val = frame.pop()?;
            (arr_val, idx_val)
        };
        let Some(arr_ref) =
            self.expect_non_null_or_throw(call_stack, arr_val, &inst.to_string())?
        else {
            return Ok(());
        };
        let (elem_kind, len) = self.heap.array_info(arr_ref)?;
        let Some(idx) = self.extract_array_index_or_throw(call_stack, idx_val, len, offset)? else {
            return Ok(());
        };
        let (_, mv) = self.heap.get_array_element(arr_ref, idx)?;

        let value = match (inst, mv) {
            (Instruction::LdElemI1, ManagedValue::I32(v)) => {
                let b = v.to_le_bytes()[0];
                Value::I32(i32::from(i8::from_le_bytes([b])))
            }
            (Instruction::LdElemI1 | Instruction::LdElemU1, ManagedValue::Bool(b)) => {
                Value::I32(i32::from(b))
            }
            (Instruction::LdElemU1, ManagedValue::I32(v)) => Value::I32(v & 0xFF),
            (Instruction::LdElemI2, ManagedValue::I32(v)) => {
                let b = v.to_le_bytes();
                Value::I32(i32::from(i16::from_le_bytes([b[0], b[1]])))
            }
            (Instruction::LdElemU2, ManagedValue::I32(v)) => Value::I32(v & 0xFFFF),
            (Instruction::LdElemI4 | Instruction::LdElemU4, ManagedValue::I32(v)) => Value::I32(v),
            (Instruction::LdElemI8 | Instruction::LdElemI, ManagedValue::I64(v)) => Value::I64(v),
            (Instruction::LdElemI, ManagedValue::I32(v)) => Value::I64(i64::from(v)),
            (Instruction::LdElemRef, ManagedValue::Null) if elem_kind.is_reference() => Value::Null,
            (Instruction::LdElemRef, ManagedValue::Object(r)) if elem_kind.is_reference() => {
                Value::ObjectRef(r)
            }
            _ => {
                return Err(ForgeError::runtime(
                    509,
                    format!("incompatible array element {mv} (kind={elem_kind:?}) for `{inst}`"),
                )
                .with_context(format!("offset=0x{offset:04X}")));
            }
        };
        current_frame_mut(call_stack)?.push(value)
    }

    #[allow(clippy::too_many_lines)]
    fn execute_stelem(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        inst: Instruction,
        offset: usize,
    ) -> Result<()> {
        let (arr_val, idx_val, val) = {
            let frame = current_frame_mut(call_stack)?;
            let val = frame.pop()?;
            let idx_val = frame.pop()?;
            let arr_val = frame.pop()?;
            (arr_val, idx_val, val)
        };
        let Some(arr_ref) =
            self.expect_non_null_or_throw(call_stack, arr_val, &inst.to_string())?
        else {
            return Ok(());
        };
        let (elem_kind, len) = self.heap.array_info(arr_ref)?;
        let Some(idx) = self.extract_array_index_or_throw(call_stack, idx_val, len, offset)? else {
            return Ok(());
        };

        let managed = match inst {
            Instruction::StElemI1 => {
                let raw = val.expect_i32("stelem.i1")?;
                match elem_kind {
                    ArrayElementKind::Bool => ManagedValue::Bool(raw != 0),
                    ArrayElementKind::I32 => {
                        let b = raw.to_le_bytes()[0];
                        ManagedValue::I32(i32::from(i8::from_le_bytes([b])))
                    }
                    _ => {
                        return Err(ForgeError::runtime(
                            509,
                            format!("stelem.i1 incompatible with array kind {elem_kind:?}"),
                        )
                        .with_context(format!("offset=0x{offset:04X}")));
                    }
                }
            }
            Instruction::StElemI2 => {
                let raw = val.expect_i32("stelem.i2")?;
                if elem_kind != ArrayElementKind::I32 {
                    return Err(ForgeError::runtime(
                        509,
                        format!("stelem.i2 incompatible with array kind {elem_kind:?}"),
                    )
                    .with_context(format!("offset=0x{offset:04X}")));
                }
                let b = raw.to_le_bytes();
                ManagedValue::I32(i32::from(i16::from_le_bytes([b[0], b[1]])))
            }
            Instruction::StElemI4 => {
                let raw = val.expect_i32("stelem.i4")?;
                if elem_kind != ArrayElementKind::I32 {
                    return Err(ForgeError::runtime(
                        509,
                        format!("stelem.i4 incompatible with array kind {elem_kind:?}"),
                    )
                    .with_context(format!("offset=0x{offset:04X}")));
                }
                ManagedValue::I32(raw)
            }
            Instruction::StElemI8 => {
                let raw = val.expect_i64("stelem.i8")?;
                if elem_kind != ArrayElementKind::I64 {
                    return Err(ForgeError::runtime(
                        509,
                        format!("stelem.i8 incompatible with array kind {elem_kind:?}"),
                    )
                    .with_context(format!("offset=0x{offset:04X}")));
                }
                ManagedValue::I64(raw)
            }
            Instruction::StElemI => {
                let raw = match val {
                    Value::I64(v) => v,
                    Value::I32(v) => i64::from(v),
                    other => {
                        return Err(ForgeError::runtime(
                            509,
                            format!("stelem.i requires integer value, found {other}"),
                        )
                        .with_context(format!("offset=0x{offset:04X}")));
                    }
                };
                if elem_kind != ArrayElementKind::I64 {
                    return Err(ForgeError::runtime(
                        509,
                        format!("stelem.i incompatible with array kind {elem_kind:?}"),
                    )
                    .with_context(format!("offset=0x{offset:04X}")));
                }
                ManagedValue::I64(raw)
            }
            Instruction::StElemRef => {
                let expected_type = match elem_kind {
                    ArrayElementKind::String => TypeId::STRING,
                    ArrayElementKind::Object(ty) => ty,
                    _ => {
                        return Err(ForgeError::runtime(
                            509,
                            format!("stelem.ref incompatible with primitive array {elem_kind:?}"),
                        )
                        .with_context(format!("offset=0x{offset:04X}")));
                    }
                };
                match val {
                    Value::Null => ManagedValue::Null,
                    Value::ObjectRef(child_ref) => {
                        let child_type = self.heap.object_type_id(child_ref)?;
                        if !self.types.is_assignable_to(child_type, expected_type) {
                            return Err(ForgeError::runtime(
                                543,
                                format!(
                                    "System.ArrayTypeMismatchException: cannot store {child_type} into {expected_type}[]"
                                ),
                            )
                            .with_context(format!("offset=0x{offset:04X}")));
                        }
                        ManagedValue::Object(child_ref)
                    }
                    other => {
                        return Err(ForgeError::runtime(
                            509,
                            format!("stelem.ref requires object reference or null, found {other}"),
                        )
                        .with_context(format!("offset=0x{offset:04X}")));
                    }
                }
            }
            _ => {
                return Err(ForgeError::runtime(
                    529,
                    format!("unexpected instruction `{inst}` in execute_stelem"),
                ));
            }
        };

        self.heap.set_array_element(arr_ref, idx, managed)
    }

    fn execute_ldelem_typed(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        token: MetadataToken,
        offset: usize,
    ) -> Result<()> {
        let (arr_val, idx_val, type_args, method_args) = {
            let frame = current_frame_mut(call_stack)?;
            let idx_val = frame.pop()?;
            let arr_val = frame.pop()?;
            (
                arr_val,
                idx_val,
                frame.type_args().to_vec(),
                frame.method_args().to_vec(),
            )
        };
        let Some(arr_ref) = self.expect_non_null_or_throw(call_stack, arr_val, "ldelem")? else {
            return Ok(());
        };
        let (_, len) = self.heap.array_info(arr_ref)?;
        let Some(idx) = self.extract_array_index_or_throw(call_stack, idx_val, len, offset)? else {
            return Ok(());
        };
        let _elem_ty = self.types.resolve_type_token_to_element_type(
            token,
            self.metadata,
            &type_args,
            &method_args,
        )?;
        let (_, mv) = self.heap.get_array_element(arr_ref, idx)?;
        current_frame_mut(call_stack)?.push(Value::from_managed(mv))
    }

    fn execute_stelem_typed(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        token: MetadataToken,
        offset: usize,
    ) -> Result<()> {
        let (arr_val, idx_val, val, type_args, method_args) = {
            let frame = current_frame_mut(call_stack)?;
            let val = frame.pop()?;
            let idx_val = frame.pop()?;
            let arr_val = frame.pop()?;
            (
                arr_val,
                idx_val,
                val,
                frame.type_args().to_vec(),
                frame.method_args().to_vec(),
            )
        };
        let Some(arr_ref) = self.expect_non_null_or_throw(call_stack, arr_val, "stelem")? else {
            return Ok(());
        };
        let (_, len) = self.heap.array_info(arr_ref)?;
        let Some(idx) = self.extract_array_index_or_throw(call_stack, idx_val, len, offset)? else {
            return Ok(());
        };
        let elem_ty = self.types.resolve_type_token_to_element_type(
            token,
            self.metadata,
            &type_args,
            &method_args,
        )?;
        let mv = val.into_managed(&elem_ty)?;
        self.heap.set_array_element(arr_ref, idx, mv)
    }

    #[allow(clippy::too_many_lines)]
    fn execute_call(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        caller_pc: usize,
        token: MetadataToken,
        offset: usize,
    ) -> Result<()> {
        match token.table() {
            Some(TableId::MethodDef) => {
                // Delegate `Invoke` via non-virtual `call` (rare, e.g. sealed delegate call).
                if let Some(owner_type) = self.types.method_owner(token)
                    && self.types.is_subtype_of(owner_type, TypeId::DELEGATE)
                    && let Some(desc) = self.types.method_descriptor(token)
                    && desc.name == "Invoke"
                {
                    let param_count = desc.signature.params.len();
                    return self.invoke_delegate(call_stack, caller_pc, param_count, offset);
                }
                self.invoke_method_def(call_stack, caller_pc, token, Vec::new(), Vec::new(), offset)
            }
            Some(TableId::MethodSpec) => {
                if self.try_execute_external_method_spec(call_stack, token, offset)? {
                    return Ok(());
                }
                let target = self.resolve_method_spec(call_stack, token, offset)?;
                self.invoke_method_def(
                    call_stack,
                    caller_pc,
                    target.method_token,
                    target.type_args,
                    target.method_args,
                    offset,
                )
            }
            Some(TableId::MemberRef) => {
                self.invoke_member_ref(call_stack, caller_pc, token, false, offset)
            }
            _ => Err(ForgeError::runtime(
                530,
                format!("unsupported call target metadata token {token}"),
            )
            .with_context(format!("offset=0x{offset:04X}, token={token}"))),
        }
    }

    #[allow(clippy::too_many_lines)]
    fn try_execute_external_method_spec(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        token: MetadataToken,
        offset: usize,
    ) -> Result<bool> {
        let row = self.metadata.method_spec(token.row_index())?;
        if row.method.table() != Some(TableId::MemberRef) {
            return Ok(false);
        }
        let member_ref = self.metadata.member_ref(row.method.row_index())?;
        let ms_sig = MethodSpecSig::parse(row.instantiation)?;
        let (cur_type_args, cur_method_args) = call_stack.last().map_or_else(
            || (Vec::new(), Vec::new()),
            |f| (f.type_args().to_vec(), f.method_args().to_vec()),
        );
        let mut method_args = Vec::with_capacity(ms_sig.type_args.len());
        for arg in &ms_sig.type_args {
            method_args.push(substitute_element_type(
                arg,
                &cur_type_args,
                &cur_method_args,
            )?);
        }

        match member_ref.class.table() {
            Some(TableId::TypeRef) => {
                let tr = self.metadata.type_ref(member_ref.class.row_index())?;
                match (tr.type_namespace, tr.type_name, member_ref.name) {
                    ("System.Threading.Tasks", "Task", "FromResult" | "FromException") => {
                        let result_ty = method_args.first().cloned().ok_or_else(|| {
                            ForgeError::runtime(
                                546,
                                format!("Task.{}<T> missing generic argument", member_ref.name),
                            )
                        })?;
                        let closed_task_id = self.types.instantiate_generic_type_by_id(
                            TypeId::TASK_OF_T,
                            vec![result_ty.clone()],
                            self.metadata,
                        )?;
                        let core_args = pop_core_args(call_stack, 1)?;
                        let outcome = self.run_corelib(call_stack, |ctx| {
                            dispatch_task_generic_static(
                                ctx,
                                member_ref.name,
                                closed_task_id,
                                &result_ty,
                                &core_args,
                            )
                        })?;
                        self.apply_corelib_outcome(call_stack, outcome)
                    }
                    ("System.Runtime.CompilerServices", "AsyncTaskMethodBuilder", "Start") => {
                        self.invoke_async_builder_start(call_stack, offset)?;
                        Ok(true)
                    }
                    (
                        "System.Runtime.CompilerServices",
                        "AsyncTaskMethodBuilder",
                        "AwaitUnsafeOnCompleted" | "AwaitOnCompleted",
                    ) => {
                        self.invoke_async_builder_await(call_stack, offset)?;
                        Ok(true)
                    }
                    ("System.Text.Json", "JsonSerializer", "Serialize") => {
                        let sig = MethodSig::parse(member_ref.signature)?;
                        let target_ty = method_args.first().cloned().unwrap_or(ElementType::Object);
                        let core_args = pop_core_args(call_stack, sig.params.len())?;
                        let val_arg = core_args.first().copied().unwrap_or(CoreValue::Null);
                        let metadata = self.metadata;
                        let outcome =
                            self.run_corelib_with_reflection(call_stack, |ctx, reflection| {
                                dispatch_json_serialize(
                                    ctx, reflection, metadata, &target_ty, val_arg,
                                )
                            })?;
                        self.apply_corelib_outcome(call_stack, outcome)
                    }
                    ("System.Text.Json", "JsonSerializer", "Deserialize") => {
                        let sig = MethodSig::parse(member_ref.signature)?;
                        let target_ty = method_args.first().cloned().unwrap_or(ElementType::Object);
                        let core_args = pop_core_args(call_stack, sig.params.len())?;
                        let json_arg = core_args.first().copied().unwrap_or(CoreValue::Null);
                        let extra_roots: Vec<GcRef> = json_arg.as_gc_ref().into_iter().collect();
                        self.maybe_collect_garbage(call_stack, &extra_roots)?;
                        let outcome = dispatch_json_deserialize(
                            &mut self.heap,
                            &mut self.types,
                            &self.reflection,
                            self.metadata,
                            &target_ty,
                            json_arg,
                        )?;
                        self.apply_corelib_outcome(call_stack, outcome)
                    }
                    _ => Ok(false),
                }
            }
            Some(TableId::TypeSpec) => {
                let owner_id = self.types.resolve_type_token_in_context(
                    member_ref.class,
                    self.metadata,
                    &cur_type_args,
                    &cur_method_args,
                )?;
                if self.types.get(owner_id)?.generic_def
                    == Some(TypeId::ASYNC_TASK_METHOD_BUILDER_OF_T)
                {
                    match member_ref.name {
                        "Start" => {
                            self.invoke_async_builder_start(call_stack, offset)?;
                            return Ok(true);
                        }
                        "AwaitUnsafeOnCompleted" | "AwaitOnCompleted" => {
                            self.invoke_async_builder_await(call_stack, offset)?;
                            return Ok(true);
                        }
                        _ => {}
                    }
                }
                Ok(false)
            }
            _ => Ok(false),
        }
    }

    fn resolve_state_machine_ref(
        &self,
        call_stack: &[CallFrame],
        sm_arg: Value,
        offset: usize,
    ) -> Result<GcRef> {
        let resolved = match sm_arg {
            Value::LocalRef(_)
            | Value::ArgRef(_)
            | Value::FieldRef(_, _)
            | Value::ArrayElemRef(_, _) => self.read_managed_address(call_stack, sm_arg, offset)?,
            other => other,
        };
        resolved.expect_non_null_ref("IAsyncStateMachine")
    }

    fn find_state_machine_move_next(&self, sm_type_id: TypeId) -> Result<MetadataToken> {
        let move_next_sig = MethodSig {
            calling_convention: 0x20,
            has_this: true,
            explicit_this: false,
            generic_param_count: 0,
            return_type: ElementType::Void,
            params: Vec::new(),
        };
        self.types
            .find_method_on_type(sm_type_id, "MoveNext", &move_next_sig)
            .or_else(|| {
                self.types.find_method_on_type(
                    sm_type_id,
                    "System.Runtime.CompilerServices.IAsyncStateMachine.MoveNext",
                    &move_next_sig,
                )
            })
            .ok_or_else(|| {
                ForgeError::runtime(
                    531,
                    format!("async state machine type {sm_type_id} is missing MoveNext()"),
                )
            })
    }

    fn invoke_async_builder_start(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        offset: usize,
    ) -> Result<()> {
        let (sm_arg, _builder_receiver) = {
            let caller = current_frame_mut(call_stack)?;
            let sm_arg = caller.pop()?;
            let builder = caller.pop()?;
            (sm_arg, builder)
        };
        let sm_ref = self.resolve_state_machine_ref(call_stack, sm_arg, offset)?;
        let sm_type_id = self.heap.object_type_id(sm_ref)?;
        let move_next_tok = self.find_state_machine_move_next(sm_type_id)?;
        let sm_type_args = self.types.get(sm_type_id)?.generic_type_args.clone();

        if call_stack.len() >= self.config.max_call_depth {
            return Err(ForgeError::runtime(
                514,
                format!(
                    "maximum call depth ({}) exceeded starting async state machine",
                    self.config.max_call_depth
                ),
            )
            .with_context(format!("offset=0x{offset:04X}")));
        }

        let frame = self.prepare_frame_with_generics(
            move_next_tok,
            vec![Value::ObjectRef(sm_ref)],
            sm_type_args,
            Vec::new(),
        )?;
        call_stack.push(frame);
        Ok(())
    }

    fn invoke_async_builder_await(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        offset: usize,
    ) -> Result<()> {
        let (sm_arg, awaiter_arg, _builder_receiver) = {
            let caller = current_frame_mut(call_stack)?;
            let sm_arg = caller.pop()?;
            let awaiter_arg = caller.pop()?;
            let builder = caller.pop()?;
            (sm_arg, awaiter_arg, builder)
        };
        let sm_ref = self.resolve_state_machine_ref(call_stack, sm_arg, offset)?;
        let sm_type_id = self.heap.object_type_id(sm_ref)?;
        let move_next_tok = self.find_state_machine_move_next(sm_type_id)?;
        let sm_type_args = self.types.get(sm_type_id)?.generic_type_args.clone();

        let awaited_val = match awaiter_arg {
            Value::LocalRef(_) | Value::ArgRef(_) | Value::FieldRef(_, _) => {
                self.read_managed_address(call_stack, awaiter_arg, offset)?
            }
            other => other,
        };
        let awaited_task_ref = awaited_val.expect_non_null_ref("AwaitUnsafeOnCompleted awaiter")?;
        let (_, state, _, _) = self.heap.task_info(awaited_task_ref)?;

        if state == TaskState::Pending {
            self.pending_continuations
                .entry(awaited_task_ref)
                .or_default()
                .push(PendingContinuation {
                    state_machine: sm_ref,
                    move_next_token: move_next_tok,
                    type_args: sm_type_args,
                });
            return Ok(());
        }

        if call_stack.len() >= self.config.max_call_depth {
            return Err(ForgeError::runtime(
                514,
                format!(
                    "maximum call depth ({}) exceeded resuming async state machine",
                    self.config.max_call_depth
                ),
            )
            .with_context(format!("offset=0x{offset:04X}")));
        }

        let frame = self.prepare_frame_with_generics(
            move_next_tok,
            vec![Value::ObjectRef(sm_ref)],
            sm_type_args,
            Vec::new(),
        )?;
        call_stack.push(frame);
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    fn invoke_method_def(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        caller_pc: usize,
        token: MetadataToken,
        type_args: Vec<ElementType>,
        method_args: Vec<ElementType>,
        offset: usize,
    ) -> Result<()> {
        // Intercept `[DllImport]` native P/Invoke methods (`MethodAttributes::PInvokeImpl`)
        // before attempting to parse a CIL body (`rva == 0`).
        let md_row = self.metadata.method_def(token.row_index())?;
        if md_row.is_pinvoke() {
            return self.invoke_pinvoke_method(call_stack, caller_pc, token, &md_row, offset);
        }

        let (has_this, param_count, is_cctor) = {
            let callee = self.ensure_compiled(token)?;
            (
                callee.signature.has_this,
                callee.signature.params.len(),
                callee.name == ".cctor",
            )
        };

        if !has_this
            && let Some(owner_type) = self.types.method_owner(token)
            && self.trigger_cctor_if_needed(call_stack, caller_pc, owner_type, Some(token))?
        {
            return Ok(());
        }

        if call_stack.len() >= self.config.max_call_depth {
            return Err(ForgeError::runtime(
                514,
                format!(
                    "maximum call depth ({}) exceeded calling {token}",
                    self.config.max_call_depth
                ),
            )
            .with_context(format!("offset=0x{offset:04X}, target={token}")));
        }

        let total_args = param_count + usize::from(has_this);
        let mut args = Vec::with_capacity(total_args);
        {
            let caller = current_frame_mut(call_stack)?;
            for _ in 0..total_args {
                args.push(caller.pop()?);
            }
        }
        args.reverse();

        // Tiered hot-method promotion for non-generic static MethodDefs.
        if !has_this
            && !is_cctor
            && type_args.is_empty()
            && method_args.is_empty()
            && let Some((assembly_hash, assembly_len, tiered_cfg)) = self
                .tiered
                .as_ref()
                .map(|t| (t.assembly_hash, t.assembly_len, t.config))
        {
            let key = MethodCacheKey::from_fingerprint(assembly_hash, assembly_len, token);
            if let Some(jit_args) = convert_values_to_jit(&args) {
                let decision = {
                    let Some(tiered) = self.tiered.as_mut() else {
                        return Err(ForgeError::runtime(515, "tiered state vanished"));
                    };
                    tiered
                        .cache
                        .prepare_call(key, tiered_cfg, self.pe, self.metadata)?
                };
                if decision == TierDecision::ExecuteTier1 {
                    let needed_cctors = self.collect_uninitialized_cctor_owners_for_key(key)?;
                    if let Some(&owner_to_init) = needed_cctors.first() {
                        // Restore caller's evaluation stack and run `.cctor` before entering Tier 1.
                        {
                            let caller = current_frame_mut(call_stack)?;
                            for arg in args {
                                caller.push(arg)?;
                            }
                        }
                        let _ = self.trigger_cctor_if_needed(
                            call_stack,
                            caller_pc,
                            owner_to_init,
                            None,
                        )?;
                        return Ok(());
                    }

                    let field_descs = self.resolve_compiled_static_fields_for_key(key)?;
                    let mut external_roots = Vec::new();
                    for frame in call_stack.iter() {
                        frame.collect_roots(&mut external_roots);
                    }
                    for plan in &self.unwind_stack {
                        external_roots.push(plan.exception_ref);
                    }
                    external_roots.extend(self.interned_strings.values().copied());
                    external_roots.extend(self.interned_types.values().copied());

                    let (invoke_res, safepoint_cycles, safepoint_reclaimed) = {
                        let Some(tiered) = self.tiered.as_mut() else {
                            return Err(ForgeError::runtime(515, "tiered state vanished"));
                        };
                        let force_gc = tiered.cache.take_force_collect_on_next_safepoint();
                        let Some(compiled) = tiered.cache.get_compiled(key) else {
                            return Err(ForgeError::runtime(
                                515,
                                "missing cached Tier 1 module after ExecuteTier1 decision",
                            ));
                        };
                        let mut ctx = JitRuntimeContext::new(
                            &mut self.heap,
                            &mut self.statics,
                            &field_descs,
                            &external_roots,
                        )
                        .with_type_table(&self.types)
                        .with_force_collect_once(force_gc);
                        let res = compiled.invoke_with_context(&jit_args, &mut ctx);
                        (
                            res,
                            ctx.safepoint_gc_cycles(),
                            ctx.safepoint_reclaimed_objects(),
                        )
                    };

                    if let Some(tiered) = self.tiered.as_mut() {
                        let unwind_ok = tiered.cache.record_tier1_invocation(
                            key,
                            safepoint_cycles,
                            safepoint_reclaimed,
                        );
                        tiered.used_tier1_in_run = true;
                        tiered.all_tier1_unwinds_verified &= unwind_ok;
                    }
                    if safepoint_cycles > 0 {
                        let heap = &self.heap;
                        self.monitors.release_dead_objects(|r| heap.is_live(r));
                    }

                    match invoke_res {
                        Ok(Some(jit_val)) => {
                            current_frame_mut(call_stack)?.push(value_from_jit(jit_val))?;
                            return Ok(());
                        }
                        Ok(None) => return Ok(()),
                        Err(err) if err.code().number() == 522 => {
                            return self.throw_builtin(
                                call_stack,
                                BuiltInExceptionKind::DivideByZeroException,
                            );
                        }
                        Err(err) if err.code().number() == 523 => {
                            return self.throw_builtin(
                                call_stack,
                                BuiltInExceptionKind::OverflowException,
                            );
                        }
                        Err(err) if err.code().number() == 540 => {
                            return self.throw_builtin(
                                call_stack,
                                BuiltInExceptionKind::NullReferenceException,
                            );
                        }
                        Err(err) if err.code().number() == 542 => {
                            return self.throw_builtin(
                                call_stack,
                                BuiltInExceptionKind::IndexOutOfRangeException,
                            );
                        }
                        Err(err) => return Err(err),
                    }
                }
            } else if let Some(tiered) = self.tiered.as_mut() {
                tiered.cache.mark_tier0_only(
                    key,
                    String::from("arguments outside Tier 1 Win64 primitive/6-arg ABI"),
                );
            }
        }

        let new_frame = self.prepare_frame_with_generics(token, args, type_args, method_args)?;
        call_stack.push(new_frame);
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    fn invoke_pinvoke_method(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        caller_pc: usize,
        token: MetadataToken,
        md_row: &MethodDefRow<'_>,
        offset: usize,
    ) -> Result<()> {
        if let Some(owner_type) = self.types.method_owner(token)
            && self.trigger_cctor_if_needed(call_stack, caller_pc, owner_type, Some(token))?
        {
            return Ok(());
        }

        let sig = MethodSig::parse(md_row.signature)?;
        if sig.has_this || sig.generic_param_count > 0 {
            return Err(ForgeError::interop(
                21,
                format!(
                    "P/Invoke method `{}` ({token}) must be a non-generic static method",
                    md_row.name
                ),
            )
            .with_context(format!("offset=0x{offset:04X}")));
        }

        let pinvoke_map = self.metadata.find_pinvoke_map(token)?.ok_or_else(|| {
            ForgeError::runtime(
                533,
                format!(
                    "PInvokeImpl method `{}` ({token}) is missing an ImplMap metadata row",
                    md_row.name
                ),
            )
            .with_context(format!("offset=0x{offset:04X}"))
        })?;

        let param_count = sig.params.len();
        let mut raw_args = Vec::with_capacity(param_count);
        {
            let caller = current_frame_mut(call_stack)?;
            for _ in 0..param_count {
                raw_args.push(caller.pop()?);
            }
        }
        raw_args.reverse();

        let interop_charset = match pinvoke_map.char_set {
            MetadataPInvokeCharSet::NotSpec => InteropCharSet::NotSpec,
            MetadataPInvokeCharSet::Ansi => InteropCharSet::Ansi,
            MetadataPInvokeCharSet::Unicode => InteropCharSet::Unicode,
            MetadataPInvokeCharSet::Auto => InteropCharSet::Auto,
        };

        let mut marshaled_args = Vec::with_capacity(param_count);
        for (idx, (val, param_ty)) in raw_args.iter().copied().zip(sig.params.iter()).enumerate() {
            let arg = match (val, param_ty) {
                (
                    Value::I32(v),
                    ElementType::I4
                    | ElementType::U4
                    | ElementType::I2
                    | ElementType::U2
                    | ElementType::I1
                    | ElementType::U1
                    | ElementType::Char
                    | ElementType::Boolean,
                ) => PInvokeArg::I32(v),
                (
                    Value::I64(v),
                    ElementType::I8 | ElementType::U8 | ElementType::IntPtr | ElementType::UIntPtr,
                ) => PInvokeArg::I64(v),
                (Value::I32(v), ElementType::IntPtr | ElementType::UIntPtr) => {
                    PInvokeArg::I64(i64::from(v))
                }
                (Value::Null, ElementType::String) => PInvokeArg::NullPtr,
                (Value::ObjectRef(str_ref), ElementType::String) => {
                    let text = self.heap.get_string(str_ref)?.to_owned();
                    if interop_charset.uses_wide_strings() {
                        PInvokeArg::Utf16Z(text)
                    } else {
                        PInvokeArg::Utf8Z(text)
                    }
                }
                (other, ty) => {
                    return Err(ForgeError::interop(
                        21,
                        format!(
                            "unsupported P/Invoke argument #{idx} for `{}!{}`: value {other} for type {ty:?}",
                            pinvoke_map.module_name, pinvoke_map.entry_point
                        ),
                    )
                    .with_context(format!("token={token}, offset=0x{offset:04X}")));
                }
            };
            marshaled_args.push(arg);
        }

        let return_kind = match sig.return_type {
            ElementType::Void => PInvokeReturnKind::Void,
            ElementType::I4
            | ElementType::U4
            | ElementType::I2
            | ElementType::U2
            | ElementType::I1
            | ElementType::U1
            | ElementType::Char
            | ElementType::Boolean => PInvokeReturnKind::I32,
            ElementType::I8 | ElementType::U8 | ElementType::IntPtr | ElementType::UIntPtr => {
                PInvokeReturnKind::I64
            }
            ref other => {
                return Err(ForgeError::interop(
                    21,
                    format!(
                        "unsupported P/Invoke return type {other:?} for `{}!{}`",
                        pinvoke_map.module_name, pinvoke_map.entry_point
                    ),
                )
                .with_context(format!("token={token}, offset=0x{offset:04X}")));
            }
        };

        match PInvokeDispatcher::invoke(
            pinvoke_map.module_name,
            pinvoke_map.entry_point,
            interop_charset,
            pinvoke_map.exact_spelling,
            &marshaled_args,
            return_kind,
        ) {
            Ok(PInvokeValue::Void) => Ok(()),
            Ok(PInvokeValue::I32(v)) => {
                let pushed = if sig.return_type == ElementType::Boolean {
                    Value::I32(i32::from(v != 0))
                } else {
                    Value::I32(v)
                };
                current_frame_mut(call_stack)?.push(pushed)?;
                Ok(())
            }
            Ok(PInvokeValue::I64(v)) => {
                current_frame_mut(call_stack)?.push(Value::I64(v))?;
                Ok(())
            }
            Err(PInvokeError::DllNotFound { module, .. }) => self.throw_builtin_with_message(
                call_stack,
                BuiltInExceptionKind::DllNotFoundException,
                Some(&format!(
                    "Unable to load DLL '{module}' or one of its dependencies."
                )),
            ),
            Err(PInvokeError::EntryPointNotFound {
                module,
                entry_point,
                ..
            }) => self.throw_builtin_with_message(
                call_stack,
                BuiltInExceptionKind::EntryPointNotFoundException,
                Some(&format!(
                    "Unable to find an entry point named '{entry_point}' in DLL '{module}'."
                )),
            ),
            Err(other) => Err(other.into_forge_error()),
        }
    }

    #[allow(clippy::too_many_lines)]
    fn execute_callvirt(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        caller_pc: usize,
        token: MetadataToken,
        offset: usize,
    ) -> Result<()> {
        let constrained_token = self.pending_constrained.take();

        match token.table() {
            Some(TableId::MethodDef) => {
                // Delegate `Invoke` via `callvirt` (`op(x, y)`).
                if let Some(owner_type) = self.types.method_owner(token)
                    && self.types.is_subtype_of(owner_type, TypeId::DELEGATE)
                    && let Some(desc) = self.types.method_descriptor(token)
                    && desc.name == "Invoke"
                {
                    let param_count = desc.signature.params.len();
                    return self.invoke_delegate(call_stack, caller_pc, param_count, offset);
                }

                let (has_this, param_count, declared_name) = self.method_def_call_info(token)?;
                if !has_this {
                    return Err(ForgeError::runtime(
                        532,
                        format!("callvirt cannot target static method {declared_name}"),
                    )
                    .with_context(format!("token={token}, offset=0x{offset:04X}")));
                }

                let total_args = param_count + 1;
                let mut args = Vec::with_capacity(total_args);
                {
                    let caller = current_frame_mut(call_stack)?;
                    for _ in 0..total_args {
                        args.push(caller.pop()?);
                    }
                }
                args.reverse();

                if let Some(ctok) = constrained_token {
                    args[0] = self.materialize_constrained_receiver(call_stack, args[0], ctok)?;
                }

                let Some(receiver_ref) =
                    self.expect_non_null_or_throw(call_stack, args[0], "callvirt")?
                else {
                    return Ok(());
                };
                let runtime_type = self.heap.object_type_id(receiver_ref)?;
                let target = self.types.resolve_virtual_call(runtime_type, token)?;
                let runtime_type_args = self.types.get(runtime_type)?.generic_type_args.clone();

                match target {
                    VTableTarget::MethodDef(resolved_token) => {
                        if call_stack.len() >= self.config.max_call_depth {
                            return Err(ForgeError::runtime(
                                514,
                                format!(
                                    "maximum call depth ({}) exceeded calling {resolved_token}",
                                    self.config.max_call_depth
                                ),
                            )
                            .with_context(format!(
                                "offset=0x{offset:04X}, target={resolved_token}"
                            )));
                        }
                        let new_frame = self.prepare_frame_with_generics(
                            resolved_token,
                            args,
                            runtime_type_args,
                            Vec::new(),
                        )?;
                        call_stack.push(new_frame);
                        Ok(())
                    }
                    VTableTarget::Intrinsic(intrinsic) => self.execute_object_intrinsic(
                        call_stack,
                        intrinsic,
                        receiver_ref,
                        &args[1..],
                    ),
                }
            }
            Some(TableId::MethodSpec) => {
                if self.try_execute_external_method_spec(call_stack, token, offset)? {
                    return Ok(());
                }
                let target = self.resolve_method_spec(call_stack, token, offset)?;
                let (_, param_count, _) = self.method_def_call_info(target.method_token)?;
                let mut args = Vec::with_capacity(param_count + 1);
                {
                    let caller = current_frame_mut(call_stack)?;
                    for _ in 0..=param_count {
                        args.push(caller.pop()?);
                    }
                }
                args.reverse();
                if let Some(ctok) = constrained_token {
                    args[0] = self.materialize_constrained_receiver(call_stack, args[0], ctok)?;
                }
                let Some(receiver_ref) =
                    self.expect_non_null_or_throw(call_stack, args[0], "callvirt")?
                else {
                    return Ok(());
                };
                let runtime_type = self.heap.object_type_id(receiver_ref)?;
                let resolved_tok = match self
                    .types
                    .resolve_virtual_call(runtime_type, target.method_token)?
                {
                    VTableTarget::MethodDef(tok) => tok,
                    VTableTarget::Intrinsic(intr) => {
                        return self.execute_object_intrinsic(
                            call_stack,
                            intr,
                            receiver_ref,
                            &args[1..],
                        );
                    }
                };
                let new_frame = self.prepare_frame_with_generics(
                    resolved_tok,
                    args,
                    target.type_args,
                    target.method_args,
                )?;
                call_stack.push(new_frame);
                Ok(())
            }
            Some(TableId::MemberRef) => {
                if let Some(ctok) = constrained_token {
                    self.pending_constrained = Some(ctok);
                }
                self.invoke_member_ref(call_stack, caller_pc, token, true, offset)
            }
            _ => Err(ForgeError::runtime(
                530,
                format!("unsupported callvirt target metadata token {token}"),
            )
            .with_context(format!("offset=0x{offset:04X}, token={token}"))),
        }
    }

    fn invoke_delegate(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        caller_pc: usize,
        param_count: usize,
        offset: usize,
    ) -> Result<()> {
        let mut popped = Vec::with_capacity(param_count);
        let receiver_val = {
            let caller = current_frame_mut(call_stack)?;
            for _ in 0..param_count {
                popped.push(caller.pop()?);
            }
            caller.pop()?
        };
        popped.reverse();

        let Some(del_ref) =
            self.expect_non_null_or_throw(call_stack, receiver_val, "delegate Invoke")?
        else {
            return Ok(());
        };
        let (_, bound_target, method_handle) = self.heap.get_delegate(del_ref)?;
        let target = self
            .method_targets
            .get(usize::try_from(method_handle.raw()).unwrap_or(usize::MAX))
            .cloned()
            .ok_or_else(|| {
                ForgeError::runtime(
                    531,
                    format!("unresolved delegate target handle {method_handle}"),
                )
                .with_context(format!("offset=0x{offset:04X}"))
            })?;

        let callee_has_this = self
            .ensure_compiled(target.method_token)?
            .signature
            .has_this;
        if !callee_has_this
            && let Some(owner_type) = self.types.method_owner(target.method_token)
            && self.trigger_cctor_if_needed(
                call_stack,
                caller_pc,
                owner_type,
                Some(target.method_token),
            )?
        {
            // Push popped args + delegate back onto caller stack so instruction re-executes cleanly after `.cctor`.
            let caller = current_frame_mut(call_stack)?;
            caller.push(receiver_val)?;
            for arg in popped {
                caller.push(arg)?;
            }
            return Ok(());
        }

        if call_stack.len() >= self.config.max_call_depth {
            return Err(ForgeError::runtime(
                514,
                format!(
                    "maximum call depth ({}) exceeded invoking delegate target {}",
                    self.config.max_call_depth, target.method_token
                ),
            )
            .with_context(format!("offset=0x{offset:04X}")));
        }

        let mut final_args = Vec::with_capacity(popped.len() + usize::from(callee_has_this));
        if callee_has_this {
            match bound_target {
                Some(t) => final_args.push(Value::ObjectRef(t)),
                None => final_args.push(Value::Null),
            }
        }
        final_args.extend(popped);

        let frame = self.prepare_frame_with_generics(
            target.method_token,
            final_args,
            target.type_args,
            target.method_args,
        )?;
        call_stack.push(frame);
        Ok(())
    }

    fn materialize_constrained_receiver(
        &mut self,
        call_stack: &mut [CallFrame],
        addr_val: Value,
        constrained_tok: MetadataToken,
    ) -> Result<Value> {
        let (raw_val, type_args, method_args) = {
            let val = match addr_val {
                Value::LocalRef(_)
                | Value::ArgRef(_)
                | Value::FieldRef(_, _)
                | Value::ArrayElemRef(_, _) => {
                    self.read_managed_address(call_stack, addr_val, 0)?
                }
                other => other,
            };
            let frame = current_frame_mut(call_stack)?;
            (
                val,
                frame.type_args().to_vec(),
                frame.method_args().to_vec(),
            )
        };
        let elem = self.types.resolve_type_token_to_element_type(
            constrained_tok,
            self.metadata,
            &type_args,
            &method_args,
        )?;
        if let Some(box_ty) = primitive_box_type_id(&elem) {
            let mv = raw_val.into_managed(&elem)?;
            self.maybe_collect_garbage(call_stack, &[])?;
            let boxed = self.heap.alloc_boxed(box_ty, mv)?;
            Ok(Value::ObjectRef(boxed))
        } else {
            Ok(raw_val)
        }
    }

    fn execute_object_intrinsic(
        &mut self,
        call_stack: &mut [CallFrame],
        intrinsic: ObjectIntrinsic,
        receiver: GcRef,
        extra_args: &[Value],
    ) -> Result<()> {
        match intrinsic {
            ObjectIntrinsic::ToString => {
                let result_ref = self.default_object_to_string(call_stack, receiver)?;
                current_frame_mut(call_stack)?.push(Value::ObjectRef(result_ref))
            }
            ObjectIntrinsic::Equals => {
                let other = extra_args.first().copied().unwrap_or(Value::Null);
                let eq = match other {
                    Value::ObjectRef(other_ref) => {
                        if receiver == other_ref {
                            true
                        } else if let (Ok(s1), Ok(s2)) = (
                            self.heap.get_string(receiver),
                            self.heap.get_string(other_ref),
                        ) {
                            s1 == s2
                        } else if let (Ok((t1, v1)), Ok((t2, v2))) = (
                            self.heap.get_boxed(receiver),
                            self.heap.get_boxed(other_ref),
                        ) {
                            t1 == t2 && v1 == v2
                        } else {
                            false
                        }
                    }
                    _ => false,
                };
                current_frame_mut(call_stack)?.push(Value::I32(i32::from(eq)))
            }
            ObjectIntrinsic::GetHashCode => {
                let hash = truncate_i64_to_i32(receiver.order_key().cast_signed());
                current_frame_mut(call_stack)?.push(Value::I32(hash))
            }
        }
    }

    fn default_object_to_string(
        &mut self,
        call_stack: &mut [CallFrame],
        receiver: GcRef,
    ) -> Result<GcRef> {
        self.run_corelib(call_stack, |ctx| corelib_default_to_string(ctx, receiver))
    }

    fn execute_ret(&mut self, call_stack: &mut Vec<CallFrame>) -> Result<StepOutcome> {
        let mut frame = call_stack.pop().ok_or_else(|| {
            ForgeError::runtime(515, "interpreter internal error: empty call stack on ret")
        })?;
        let return_type = frame.return_type().clone();
        let method_name = frame.method_name().to_owned();
        let method_token = frame.method_token();
        let is_void = return_type == ElementType::Void;

        let return_value = if is_void {
            if frame.stack_depth() != 0 {
                return Err(ForgeError::runtime(
                    516,
                    format!(
                        "void method {method_name} returned with {} leftover stack value(s)",
                        frame.stack_depth()
                    ),
                )
                .with_context(format!("token={method_token}")));
            }
            None
        } else {
            let value = frame.pop()?;
            if !value.is_compatible_with(&return_type) {
                return Err(ForgeError::runtime(
                    519,
                    format!(
                        "method {method_name} return value {value} does not match signature {return_type:?}"
                    ),
                )
                .with_context(format!("token={method_token}")));
            }
            if frame.stack_depth() != 0 {
                return Err(ForgeError::runtime(
                    516,
                    format!(
                        "method {method_name} returned with {} extra stack value(s)",
                        frame.stack_depth()
                    ),
                )
                .with_context(format!("token={method_token}")));
            }
            Some(value)
        };

        match frame.completion().clone() {
            FrameCompletion::MarkCctorInitialized(type_id) => {
                self.statics.mark_cctor_initialized(type_id);
                if call_stack.is_empty() {
                    return Ok(StepOutcome::Returned(None));
                }
                return Ok(StepOutcome::Continue);
            }
            FrameCompletion::PrintString { newline } => {
                let text = match return_value {
                    Some(val) => {
                        self.extract_string_or_empty(val, "System.Console::Write(object)")?
                    }
                    None => String::new(),
                };
                if newline {
                    self.host_io.write_stdout_line(&text)?;
                } else {
                    self.host_io.write_stdout(&text)?;
                }
                if call_stack.is_empty() {
                    return Ok(StepOutcome::Returned(None));
                }
                return Ok(StepOutcome::Continue);
            }
            FrameCompletion::BoxReflectionReturn(expected_ret_ty) => {
                let boxed_val = if expected_ret_ty == ElementType::Void {
                    Value::Null
                } else if let Some(val) = return_value {
                    if let Some(box_ty) = primitive_box_type_id(&expected_ret_ty) {
                        let mv = val.into_managed(&expected_ret_ty)?;
                        self.maybe_collect_garbage(call_stack, &[])?;
                        let boxed_ref = self.heap.alloc_boxed(box_ty, mv)?;
                        Value::ObjectRef(boxed_ref)
                    } else {
                        val
                    }
                } else {
                    Value::Null
                };
                if let Some(caller) = call_stack.last_mut() {
                    caller.push(boxed_val)?;
                    return Ok(StepOutcome::Continue);
                }
                return Ok(StepOutcome::Returned(Some(boxed_val)));
            }
            FrameCompletion::Normal => {}
        }

        if let Some(caller) = call_stack.last_mut() {
            if let Some(val) = return_value {
                caller.push(val)?;
            }
            Ok(StepOutcome::Continue)
        } else {
            Ok(StepOutcome::Returned(return_value))
        }
    }

    #[allow(clippy::too_many_lines)]
    fn invoke_member_ref(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        caller_pc: usize,
        token: MetadataToken,
        is_virtual: bool,
        offset: usize,
    ) -> Result<()> {
        let constrained_token = self.pending_constrained.take();
        let member_ref = self.metadata.member_ref(token.row_index())?;
        let sig = MethodSig::parse(member_ref.signature)?;

        // Intra-assembly generic or TypeDef MemberRef (`Box<int>::GetValue`, `Func<int, int>::Invoke`, etc.).
        if matches!(
            member_ref.class.table(),
            Some(TableId::TypeSpec | TableId::TypeDef)
        ) {
            let (cur_type_args, cur_method_args) = {
                let frame = current_frame_mut(call_stack)?;
                (frame.type_args().to_vec(), frame.method_args().to_vec())
            };
            let owner_type_id = self.types.resolve_type_token_in_context(
                member_ref.class,
                self.metadata,
                &cur_type_args,
                &cur_method_args,
            )?;
            self.statics.ensure_type(self.types.get(owner_type_id)?);

            if self.types.get(owner_type_id)?.generic_def == Some(TypeId::LIST) {
                let elem_ty = self
                    .types
                    .get(owner_type_id)?
                    .generic_type_args
                    .first()
                    .cloned()
                    .ok_or_else(|| {
                        ForgeError::runtime(
                            546,
                            "List<T> instantiation missing generic element type argument",
                        )
                    })?;
                let (receiver, core_args) =
                    pop_core_receiver_and_args(call_stack, sig.params.len())?;
                let outcome = self.run_corelib(call_stack, |ctx| {
                    dispatch_list_method(ctx, member_ref.name, &elem_ty, &sig, receiver, &core_args)
                })?;
                if self.apply_corelib_outcome(call_stack, outcome)? {
                    return Ok(());
                }
            }

            if self.types.get(owner_type_id)?.generic_def == Some(TypeId::DICTIONARY) {
                let (key_ty, val_ty) = {
                    let gargs = &self.types.get(owner_type_id)?.generic_type_args;
                    let key = gargs.first().cloned().ok_or_else(|| {
                        ForgeError::runtime(
                            546,
                            "Dictionary<K, V> instantiation missing generic key type argument",
                        )
                    })?;
                    let val = gargs.get(1).cloned().ok_or_else(|| {
                        ForgeError::runtime(
                            546,
                            "Dictionary<K, V> instantiation missing generic value type argument",
                        )
                    })?;
                    (key, val)
                };
                let (receiver, core_args) =
                    pop_core_receiver_and_args(call_stack, sig.params.len())?;
                let outcome = self.run_corelib(call_stack, |ctx| {
                    dispatch_dictionary_method(
                        ctx,
                        member_ref.name,
                        &key_ty,
                        &val_ty,
                        &sig,
                        receiver,
                        &core_args,
                    )
                })?;
                if self.apply_corelib_outcome(call_stack, outcome)? {
                    return Ok(());
                }
            }

            if self.types.get(owner_type_id)?.generic_def == Some(TypeId::TASK_OF_T) {
                let (receiver, _core_args) =
                    pop_core_receiver_and_args(call_stack, sig.params.len())?;
                let outcome = self.run_corelib(call_stack, |ctx| {
                    dispatch_task_of_t_instance(ctx, member_ref.name, &sig, receiver)
                })?;
                if self.apply_corelib_outcome(call_stack, outcome)? {
                    return Ok(());
                }
            }

            if self.types.get(owner_type_id)?.generic_def == Some(TypeId::TASK_AWAITER_OF_T) {
                let (receiver, _core_args) =
                    pop_core_receiver_and_args(call_stack, sig.params.len())?;
                let outcome = self.run_corelib(call_stack, |ctx| {
                    dispatch_task_awaiter_instance(ctx, member_ref.name, true, &sig, receiver)
                })?;
                if self.apply_corelib_outcome(call_stack, outcome)? {
                    return Ok(());
                }
            }

            if self.types.get(owner_type_id)?.generic_def
                == Some(TypeId::ASYNC_TASK_METHOD_BUILDER_OF_T)
            {
                let result_ty = self
                    .types
                    .get(owner_type_id)?
                    .generic_type_args
                    .first()
                    .cloned()
                    .ok_or_else(|| {
                        ForgeError::runtime(
                            546,
                            "AsyncTaskMethodBuilder<T> missing generic type argument",
                        )
                    })?;
                let closed_task_id = self.types.instantiate_generic_type_by_id(
                    TypeId::TASK_OF_T,
                    vec![result_ty.clone()],
                    self.metadata,
                )?;
                let default_res = default_value_for_element_type(&result_ty);
                if sig.has_this {
                    let (receiver, core_args) =
                        pop_core_receiver_and_args(call_stack, sig.params.len())?;
                    let outcome = self.run_corelib(call_stack, |ctx| {
                        dispatch_builder_of_t_instance(
                            ctx,
                            member_ref.name,
                            closed_task_id,
                            &result_ty,
                            &sig,
                            receiver,
                            &core_args,
                        )
                    })?;
                    if self.apply_corelib_outcome(call_stack, outcome)? {
                        return Ok(());
                    }
                } else {
                    let outcome = self.run_corelib(call_stack, |ctx| {
                        dispatch_builder_of_t_static(
                            ctx,
                            member_ref.name,
                            closed_task_id,
                            default_res,
                            &sig,
                        )
                    })?;
                    if self.apply_corelib_outcome(call_stack, outcome)? {
                        return Ok(());
                    }
                }
            }

            if self.types.is_subtype_of(owner_type_id, TypeId::DELEGATE)
                && member_ref.name == "Invoke"
            {
                return self.invoke_delegate(call_stack, caller_pc, sig.params.len(), offset);
            }

            let target_method_tok = self
                .types
                .find_method_on_type(owner_type_id, member_ref.name, &sig)
                .ok_or_else(|| {
                    ForgeError::runtime(
                        531,
                        format!(
                            "cannot resolve MemberRef `{}` on type {owner_type_id}",
                            member_ref.name
                        ),
                    )
                    .with_context(format!("token={token}, offset=0x{offset:04X}"))
                })?;
            let callee_type_args = self.types.get(owner_type_id)?.generic_type_args.clone();

            if !is_virtual || !sig.has_this {
                return self.invoke_method_def(
                    call_stack,
                    caller_pc,
                    target_method_tok,
                    callee_type_args,
                    Vec::new(),
                    offset,
                );
            }

            let total_args = sig.params.len() + 1;
            let mut args = Vec::with_capacity(total_args);
            {
                let caller = current_frame_mut(call_stack)?;
                for _ in 0..total_args {
                    args.push(caller.pop()?);
                }
            }
            args.reverse();
            if let Some(ctok) = constrained_token {
                args[0] = self.materialize_constrained_receiver(call_stack, args[0], ctok)?;
            }
            let Some(receiver_ref) =
                self.expect_non_null_or_throw(call_stack, args[0], "callvirt")?
            else {
                return Ok(());
            };
            let runtime_type = self.heap.object_type_id(receiver_ref)?;
            let runtime_type_args = self.types.get(runtime_type)?.generic_type_args.clone();
            let final_type_args = if runtime_type_args.is_empty() {
                callee_type_args
            } else {
                runtime_type_args
            };
            match self
                .types
                .resolve_virtual_call(runtime_type, target_method_tok)?
            {
                VTableTarget::MethodDef(resolved_tok) => {
                    if call_stack.len() >= self.config.max_call_depth {
                        return Err(ForgeError::runtime(
                            514,
                            format!(
                                "maximum call depth ({}) exceeded calling {resolved_tok}",
                                self.config.max_call_depth
                            ),
                        ));
                    }
                    let frame = self.prepare_frame_with_generics(
                        resolved_tok,
                        args,
                        final_type_args,
                        Vec::new(),
                    )?;
                    call_stack.push(frame);
                    return Ok(());
                }
                VTableTarget::Intrinsic(intr) => {
                    return self.execute_object_intrinsic(
                        call_stack,
                        intr,
                        receiver_ref,
                        &args[1..],
                    );
                }
            }
        }

        if member_ref.class.table() != Some(TableId::TypeRef) {
            return Err(ForgeError::runtime(
                531,
                format!(
                    "unsupported MemberRef parent table for `{}` (parent token {})",
                    member_ref.name, member_ref.class
                ),
            )
            .with_context(format!("token={token}, offset=0x{offset:04X}")));
        }

        let type_ref = self.metadata.type_ref(member_ref.class.row_index())?;
        let full_type = if type_ref.type_namespace.is_empty() {
            type_ref.type_name.to_owned()
        } else {
            format!("{}.{}", type_ref.type_namespace, type_ref.type_name)
        };

        // Instance MemberRef intrinsics (`System.Object`, `System.String`, `System.Exception`).
        if sig.has_this && sig.generic_param_count == 0 {
            // `System.Runtime.CompilerServices.IAsyncStateMachine` interface calls.
            if type_ref.type_namespace == "System.Runtime.CompilerServices"
                && type_ref.type_name == "IAsyncStateMachine"
            {
                match member_ref.name {
                    "MoveNext" if sig.params.is_empty() => {
                        let mut receiver = current_frame_mut(call_stack)?.pop()?;
                        if let Some(ctok) = constrained_token {
                            receiver =
                                self.materialize_constrained_receiver(call_stack, receiver, ctok)?;
                        }
                        let sm_ref =
                            self.resolve_state_machine_ref(call_stack, receiver, offset)?;
                        let sm_type_id = self.heap.object_type_id(sm_ref)?;
                        let move_next_tok = self.find_state_machine_move_next(sm_type_id)?;
                        let sm_type_args = self.types.get(sm_type_id)?.generic_type_args.clone();
                        if call_stack.len() >= self.config.max_call_depth {
                            return Err(ForgeError::runtime(
                                514,
                                format!(
                                    "maximum call depth ({}) exceeded invoking IAsyncStateMachine.MoveNext",
                                    self.config.max_call_depth
                                ),
                            ));
                        }
                        let frame = self.prepare_frame_with_generics(
                            move_next_tok,
                            vec![Value::ObjectRef(sm_ref)],
                            sm_type_args,
                            Vec::new(),
                        )?;
                        call_stack.push(frame);
                        return Ok(());
                    }
                    "SetStateMachine" if sig.params.len() == 1 => {
                        let caller = current_frame_mut(call_stack)?;
                        let _arg = caller.pop()?;
                        let _receiver = caller.pop()?;
                        return Ok(());
                    }
                    _ => {}
                }
            }

            // Built-in exception constructors (`base()` / `base(string)` inside derived exception `.ctor`).
            if member_ref.name == ".ctor"
                && BuiltInExceptionKind::from_namespace_and_name(
                    type_ref.type_namespace,
                    type_ref.type_name,
                )
                .is_some()
            {
                match sig.params.as_slice() {
                    [] => {
                        let _this = current_frame_mut(call_stack)?.pop()?;
                        return Ok(());
                    }
                    [ElementType::String] => {
                        let (this_val, msg_val) = {
                            let caller = current_frame_mut(call_stack)?;
                            let msg = caller.pop()?;
                            let this = caller.pop()?;
                            (this, msg)
                        };
                        let Some(this_ref) = self.expect_non_null_or_throw(
                            call_stack,
                            this_val,
                            "System.Exception::.ctor(string)",
                        )?
                        else {
                            return Ok(());
                        };
                        let msg_ref = match msg_val {
                            Value::Null => None,
                            Value::ObjectRef(r) => Some(r),
                            other => {
                                return Err(ForgeError::runtime(
                                    509,
                                    format!(
                                        "System.Exception::.ctor(string) expected string or null, found {other}"
                                    ),
                                ));
                            }
                        };
                        set_exception_message(&mut self.heap, this_ref, msg_ref)?;
                        return Ok(());
                    }
                    _ => {}
                }
            }

            // `System.Exception::get_Message()`
            if member_ref.name == "get_Message"
                && sig.params.is_empty()
                && sig.return_type == ElementType::String
                && BuiltInExceptionKind::from_namespace_and_name(
                    type_ref.type_namespace,
                    type_ref.type_name,
                )
                .is_some()
            {
                let this_val = current_frame_mut(call_stack)?.pop()?;
                let Some(this_ref) = self.expect_non_null_or_throw(
                    call_stack,
                    this_val,
                    "System.Exception::get_Message",
                )?
                else {
                    return Ok(());
                };
                if let Ok(ManagedValue::Object(existing_msg)) = self
                    .heap
                    .get_field(this_ref, forge_cts::EXCEPTION_MESSAGE_FIELD_SLOT)
                {
                    current_frame_mut(call_stack)?.push(Value::ObjectRef(existing_msg))?;
                    return Ok(());
                }
                let text = exception_message(&self.heap, &self.types, this_ref)?;
                self.maybe_collect_garbage(call_stack, &[this_ref])?;
                let msg_ref = self.heap.alloc_string(text)?;
                current_frame_mut(call_stack)?.push(Value::ObjectRef(msg_ref))?;
                return Ok(());
            }

            match (
                type_ref.type_namespace,
                type_ref.type_name,
                member_ref.name,
                sig.params.as_slice(),
                &sig.return_type,
            ) {
                ("System", "Object", ".ctor", [], ElementType::Void) => {
                    let _this = current_frame_mut(call_stack)?.pop()?;
                    return Ok(());
                }
                ("System", "Object", "GetType", [], _) => {
                    let mut this_val = current_frame_mut(call_stack)?.pop()?;
                    if let Some(ctok) = constrained_token {
                        this_val =
                            self.materialize_constrained_receiver(call_stack, this_val, ctok)?;
                    }
                    let Some(this_ref) = self.expect_non_null_or_throw(
                        call_stack,
                        this_val,
                        "System.Object::GetType",
                    )?
                    else {
                        return Ok(());
                    };
                    let runtime_type = self.heap.object_type_id(this_ref)?;
                    self.reflection.ensure_type(&self.types, runtime_type);
                    let rt_ref = self.intern_runtime_type_ref(call_stack, runtime_type)?;
                    current_frame_mut(call_stack)?.push(Value::ObjectRef(rt_ref))?;
                    return Ok(());
                }
                ("System", "Object", "ToString", [], ElementType::String) => {
                    let mut this_val = current_frame_mut(call_stack)?.pop()?;
                    if let Some(ctok) = constrained_token {
                        this_val =
                            self.materialize_constrained_receiver(call_stack, this_val, ctok)?;
                    }
                    let Some(this_ref) = self.expect_non_null_or_throw(
                        call_stack,
                        this_val,
                        "System.Object::ToString",
                    )?
                    else {
                        return Ok(());
                    };
                    if is_virtual {
                        let runtime_type = self.heap.object_type_id(this_ref)?;
                        match self
                            .types
                            .resolve_object_virtual(runtime_type, ObjectIntrinsic::ToString)?
                        {
                            VTableTarget::MethodDef(override_tok) => {
                                if call_stack.len() >= self.config.max_call_depth {
                                    return Err(ForgeError::runtime(
                                        514,
                                        format!(
                                            "maximum call depth ({}) exceeded calling ToString",
                                            self.config.max_call_depth
                                        ),
                                    ));
                                }
                                let rt_type_args =
                                    self.types.get(runtime_type)?.generic_type_args.clone();
                                let frame = self.prepare_frame_with_generics(
                                    override_tok,
                                    vec![Value::ObjectRef(this_ref)],
                                    rt_type_args,
                                    Vec::new(),
                                )?;
                                call_stack.push(frame);
                                return Ok(());
                            }
                            VTableTarget::Intrinsic(intr) => {
                                return self.execute_object_intrinsic(
                                    call_stack,
                                    intr,
                                    this_ref,
                                    &[],
                                );
                            }
                        }
                    }
                    return self.execute_object_intrinsic(
                        call_stack,
                        ObjectIntrinsic::ToString,
                        this_ref,
                        &[],
                    );
                }
                ("System", "Object", "Equals", [ElementType::Object], ElementType::Boolean) => {
                    let (mut this_val, other_val) = {
                        let caller = current_frame_mut(call_stack)?;
                        let other = caller.pop()?;
                        let this = caller.pop()?;
                        (this, other)
                    };
                    if let Some(ctok) = constrained_token {
                        this_val =
                            self.materialize_constrained_receiver(call_stack, this_val, ctok)?;
                    }
                    let Some(this_ref) = self.expect_non_null_or_throw(
                        call_stack,
                        this_val,
                        "System.Object::Equals",
                    )?
                    else {
                        return Ok(());
                    };
                    if is_virtual {
                        let runtime_type = self.heap.object_type_id(this_ref)?;
                        if let VTableTarget::MethodDef(override_tok) = self
                            .types
                            .resolve_object_virtual(runtime_type, ObjectIntrinsic::Equals)?
                        {
                            if call_stack.len() >= self.config.max_call_depth {
                                return Err(ForgeError::runtime(
                                    514,
                                    format!(
                                        "maximum call depth ({}) exceeded calling Equals",
                                        self.config.max_call_depth
                                    ),
                                ));
                            }
                            let frame =
                                self.prepare_frame(override_tok, vec![this_val, other_val])?;
                            call_stack.push(frame);
                            return Ok(());
                        }
                    }
                    return self.execute_object_intrinsic(
                        call_stack,
                        ObjectIntrinsic::Equals,
                        this_ref,
                        &[other_val],
                    );
                }
                ("System", "Object", "GetHashCode", [], ElementType::I4) => {
                    let mut this_val = current_frame_mut(call_stack)?.pop()?;
                    if let Some(ctok) = constrained_token {
                        this_val =
                            self.materialize_constrained_receiver(call_stack, this_val, ctok)?;
                    }
                    let Some(this_ref) = self.expect_non_null_or_throw(
                        call_stack,
                        this_val,
                        "System.Object::GetHashCode",
                    )?
                    else {
                        return Ok(());
                    };
                    if is_virtual {
                        let runtime_type = self.heap.object_type_id(this_ref)?;
                        if let VTableTarget::MethodDef(override_tok) = self
                            .types
                            .resolve_object_virtual(runtime_type, ObjectIntrinsic::GetHashCode)?
                        {
                            if call_stack.len() >= self.config.max_call_depth {
                                return Err(ForgeError::runtime(
                                    514,
                                    format!(
                                        "maximum call depth ({}) exceeded calling GetHashCode",
                                        self.config.max_call_depth
                                    ),
                                ));
                            }
                            let frame = self.prepare_frame(override_tok, vec![this_val])?;
                            call_stack.push(frame);
                            return Ok(());
                        }
                    }
                    return self.execute_object_intrinsic(
                        call_stack,
                        ObjectIntrinsic::GetHashCode,
                        this_ref,
                        &[],
                    );
                }
                _ => {}
            }

            // `System.Net.Http.HttpClient` and `HttpContent` async methods need closed `Task<T>` TypeIds.
            if type_ref.type_namespace == "System.Net.Http" && type_ref.type_name == "HttpClient" {
                let task_type_id = match member_ref.name {
                    "GetStringAsync" => self.types.instantiate_generic_type_by_id(
                        TypeId::TASK_OF_T,
                        vec![ElementType::String],
                        self.metadata,
                    )?,
                    "GetAsync" => self.types.instantiate_generic_type_by_id(
                        TypeId::TASK_OF_T,
                        vec![ElementType::Object],
                        self.metadata,
                    )?,
                    _ => TypeId::TASK,
                };
                if let Some((receiver, core_args)) =
                    try_pop_core_receiver_and_args(call_stack, sig.params.len())?
                {
                    let outcome = self.run_corelib(call_stack, |ctx| {
                        dispatch_http_client_instance(
                            ctx,
                            member_ref.name,
                            task_type_id,
                            &sig,
                            receiver,
                            &core_args,
                        )
                    })?;
                    if self.apply_corelib_outcome(call_stack, outcome)? {
                        return Ok(());
                    }
                }
            }

            if type_ref.type_namespace == "System.Net.Http" && type_ref.type_name == "HttpContent" {
                let task_string_id = self.types.instantiate_generic_type_by_id(
                    TypeId::TASK_OF_T,
                    vec![ElementType::String],
                    self.metadata,
                )?;
                if let Some((receiver, _core_args)) =
                    try_pop_core_receiver_and_args(call_stack, sig.params.len())?
                {
                    let outcome = self.run_corelib(call_stack, |ctx| {
                        dispatch_http_content_instance(
                            ctx,
                            member_ref.name,
                            task_string_id,
                            &sig,
                            receiver,
                        )
                    })?;
                    if self.apply_corelib_outcome(call_stack, outcome)? {
                        return Ok(());
                    }
                }
            }

            // Reflection instance intrinsics (`System.Type`, `System.Reflection.*`).
            if matches!(
                (type_ref.type_namespace, type_ref.type_name),
                ("System", "Type")
                    | (
                        "System.Reflection",
                        "MemberInfo" | "MethodBase" | "MethodInfo" | "FieldInfo" | "PropertyInfo"
                    )
            ) && let Some((receiver, core_args)) =
                try_pop_core_receiver_and_args(call_stack, sig.params.len())?
            {
                let outcome = self.run_corelib_with_reflection(call_stack, |ctx, reflection| {
                    dispatch_reflection_instance(
                        ctx,
                        reflection,
                        type_ref.type_namespace,
                        type_ref.type_name,
                        member_ref.name,
                        &sig,
                        receiver,
                        &core_args,
                    )
                })?;
                if self.apply_corelib_outcome(call_stack, outcome)? {
                    return Ok(());
                }
            }

            // Delegate remaining CoreLib instance intrinsics (`System.String`,
            // `System.Text.StringBuilder`, primitive `.ToString()`) to `forge-corelib`.
            if let Some((mut receiver, core_args)) =
                try_pop_core_receiver_and_args(call_stack, sig.params.len())?
            {
                if let Some(ctok) = constrained_token {
                    let mat = self.materialize_constrained_receiver(
                        call_stack,
                        Value::from_core_value(receiver),
                        ctok,
                    )?;
                    receiver = mat.to_core_value()?;
                }
                let outcome = self.run_corelib(call_stack, |ctx| {
                    dispatch_instance_method(
                        ctx,
                        type_ref.type_namespace,
                        type_ref.type_name,
                        member_ref.name,
                        &sig,
                        receiver,
                        &core_args,
                    )
                })?;
                if self.apply_corelib_outcome(call_stack, outcome)? {
                    return Ok(());
                }
            }
        }

        // Static MemberRef intrinsics (`System.Console`, `System.String`, `System.Threading.Monitor`,
        // `System.Math`, `System.Environment`, `System.Object`, `System.Type`, `JsonSerializer`,
        // `RuntimeHelpers.InitializeArray`) via `forge-corelib`.
        if !sig.has_this && sig.generic_param_count == 0 {
            if type_ref.type_namespace == "System.Runtime.CompilerServices"
                && type_ref.type_name == "RuntimeHelpers"
                && member_ref.name == "InitializeArray"
                && sig.params.len() == 2
            {
                let (arr_val, handle_val) = {
                    let caller = current_frame_mut(call_stack)?;
                    let handle_val = caller.pop()?;
                    let arr_val = caller.pop()?;
                    (arr_val, handle_val)
                };
                let Some(arr_ref) = self.expect_non_null_or_throw(
                    call_stack,
                    arr_val,
                    "RuntimeHelpers.InitializeArray",
                )?
                else {
                    return Ok(());
                };
                let field_tok_raw = match handle_val {
                    Value::I64(v) => u32::try_from(v).map_err(|_| {
                        ForgeError::runtime(546, format!("invalid RuntimeFieldHandle {v}"))
                    })?,
                    Value::I32(v) => v.cast_unsigned(),
                    other => {
                        return Err(ForgeError::runtime(
                            509,
                            format!(
                                "RuntimeHelpers.InitializeArray expected RuntimeFieldHandle, found {other}"
                            ),
                        ));
                    }
                };
                let field_tok = MetadataToken::from_raw(field_tok_raw);
                let rva = self.metadata.find_field_rva(field_tok)?.ok_or_else(|| {
                    ForgeError::runtime(
                        547,
                        format!("FieldRVA entry missing for RuntimeFieldHandle {field_tok}"),
                    )
                })?;
                let raw_data = self.pe.slice_from_rva(rva)?;
                let (elem_kind, len) = self.heap.array_info(arr_ref)?;
                match elem_kind {
                    ArrayElementKind::Bool => {
                        for idx in 0..len {
                            let byte = *raw_data.get(idx).ok_or_else(|| {
                                ForgeError::runtime(541, "truncated FieldRVA bool array data")
                            })?;
                            self.heap.set_array_element(
                                arr_ref,
                                idx,
                                ManagedValue::Bool(byte != 0),
                            )?;
                        }
                    }
                    ArrayElementKind::I32 => {
                        for idx in 0..len {
                            let start = idx * 4;
                            let bytes = raw_data.get(start..start + 4).ok_or_else(|| {
                                ForgeError::runtime(541, "truncated FieldRVA int32 array data")
                            })?;
                            let v = i32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
                            self.heap
                                .set_array_element(arr_ref, idx, ManagedValue::I32(v))?;
                        }
                    }
                    ArrayElementKind::I64 => {
                        for idx in 0..len {
                            let start = idx * 8;
                            let bytes = raw_data.get(start..start + 8).ok_or_else(|| {
                                ForgeError::runtime(541, "truncated FieldRVA int64 array data")
                            })?;
                            let v = i64::from_le_bytes([
                                bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5],
                                bytes[6], bytes[7],
                            ]);
                            self.heap
                                .set_array_element(arr_ref, idx, ManagedValue::I64(v))?;
                        }
                    }
                    other => {
                        return Err(ForgeError::runtime(
                            531,
                            format!(
                                "RuntimeHelpers.InitializeArray unsupported for array element kind {other:?}"
                            ),
                        ));
                    }
                }
                return Ok(());
            }

            if type_ref.type_namespace == "System" && type_ref.type_name == "Type" {
                let core_args = try_pop_core_args(call_stack, sig.params.len())?;
                let outcome = self.run_corelib_with_reflection(call_stack, |ctx, reflection| {
                    dispatch_reflection_static(
                        ctx,
                        reflection,
                        type_ref.type_namespace,
                        type_ref.type_name,
                        member_ref.name,
                        &sig,
                        &core_args,
                    )
                })?;
                if self.apply_corelib_outcome(call_stack, outcome)? {
                    return Ok(());
                }
            }

            if type_ref.type_namespace == "System.Text.Json"
                && type_ref.type_name == "JsonSerializer"
                && member_ref.name == "Serialize"
                && !sig.params.is_empty()
            {
                let core_args = try_pop_core_args(call_stack, sig.params.len())?;
                let val_arg = core_args.first().copied().unwrap_or(CoreValue::Null);
                let metadata = self.metadata;
                let outcome = self.run_corelib_with_reflection(call_stack, |ctx, reflection| {
                    dispatch_json_serialize(
                        ctx,
                        reflection,
                        metadata,
                        &ElementType::Object,
                        val_arg,
                    )
                })?;
                if self.apply_corelib_outcome(call_stack, outcome)? {
                    return Ok(());
                }
            }

            let core_args = try_pop_core_args(call_stack, sig.params.len())?;
            let outcome = self.run_corelib(call_stack, |ctx| {
                dispatch_static_method(
                    ctx,
                    type_ref.type_namespace,
                    type_ref.type_name,
                    member_ref.name,
                    &sig,
                    &core_args,
                )
            })?;
            if self.apply_corelib_outcome(call_stack, outcome)? {
                return Ok(());
            }
        }

        Err(ForgeError::runtime(
            531,
            format!(
                "unsupported external MemberRef call: {full_type}::{} (params={:?}, ret={:?})",
                member_ref.name, sig.params, sig.return_type
            ),
        )
        .with_context(format!("token={token}, offset=0x{offset:04X}")))
    }

    fn run_corelib<T, F>(&mut self, call_stack: &mut [CallFrame], f: F) -> Result<T>
    where
        F: FnOnce(&mut CoreLibContext<'_>) -> Result<T>,
    {
        self.run_corelib_with_reflection(call_stack, |ctx, _| f(ctx))
    }

    fn run_corelib_with_reflection<T, F>(&mut self, call_stack: &mut [CallFrame], f: F) -> Result<T>
    where
        F: FnOnce(&mut CoreLibContext<'_>, &ReflectionRegistry) -> Result<T>,
    {
        let mut host = InterpreterCoreHost {
            host_io: &mut self.host_io,
            call_stack,
            statics: &self.statics,
            interned_strings: &self.interned_strings,
            interned_types: &mut self.interned_types,
            unwind_stack: &self.unwind_stack,
            pending_continuations: &self.pending_continuations,
        };
        let mut ctx = CoreLibContext {
            heap: &mut self.heap,
            types: &self.types,
            monitors: &mut self.monitors,
            thread_id: self.thread_id,
            host: &mut host,
        };
        let result = f(&mut ctx, &self.reflection);
        let heap = &self.heap;
        self.monitors.release_dead_objects(|r| heap.is_live(r));
        result
    }

    fn intern_runtime_type_ref(
        &mut self,
        call_stack: &[CallFrame],
        type_id: TypeId,
    ) -> Result<GcRef> {
        if let Some(&existing) = self.interned_types.get(&type_id)
            && self.heap.is_live(existing)
        {
            return Ok(existing);
        }
        let full_name = self
            .reflection
            .get_by_type_id(type_id)
            .map(|rt| rt.full_name.clone())
            .or_else(|| self.types.get(type_id).ok().map(|d| d.full_name.clone()))
            .ok_or_else(|| ForgeError::runtime(546, format!("unknown runtime TypeId {type_id}")))?;
        self.maybe_collect_garbage(call_stack, &[])?;
        let rt_ref = self.heap.alloc_runtime_type(type_id, full_name)?;
        self.interned_types.insert(type_id, rt_ref);
        Ok(rt_ref)
    }

    #[allow(clippy::too_many_lines)]
    fn apply_corelib_outcome(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        outcome: CoreLibOutcome,
    ) -> Result<bool> {
        match outcome {
            CoreLibOutcome::NotHandled => Ok(false),
            CoreLibOutcome::Returned(Some(val)) => {
                current_frame_mut(call_stack)?.push(Value::from_core_value(val))?;
                Ok(true)
            }
            CoreLibOutcome::Returned(None) => Ok(true),
            CoreLibOutcome::Thrown { kind, message } => {
                self.throw_builtin_with_message(call_stack, kind, message.as_deref())?;
                Ok(true)
            }
            CoreLibOutcome::InvokeToStringAndPrint {
                receiver,
                method_token,
                newline,
            } => {
                if call_stack.len() >= self.config.max_call_depth {
                    return Err(ForgeError::runtime(
                        514,
                        format!(
                            "maximum call depth ({}) exceeded printing object via ToString",
                            self.config.max_call_depth
                        ),
                    ));
                }
                let rt_type_args = self
                    .heap
                    .object_type_id(receiver)
                    .ok()
                    .and_then(|id| self.types.get(id).ok())
                    .map_or_default(|d| d.generic_type_args.clone());
                let frame = self
                    .prepare_frame_with_generics(
                        method_token,
                        vec![Value::ObjectRef(receiver)],
                        rt_type_args,
                        Vec::new(),
                    )?
                    .with_completion(FrameCompletion::PrintString { newline });
                call_stack.push(frame);
                Ok(true)
            }
            CoreLibOutcome::RethrowObject(ex_ref) => {
                self.dispatch_managed_exception(call_stack, ex_ref)?;
                Ok(true)
            }
            CoreLibOutcome::TaskSettled(task_ref) => {
                if let Some(conts) = self.pending_continuations.remove(&task_ref) {
                    for cont in conts.into_iter().rev() {
                        if call_stack.len() >= self.config.max_call_depth {
                            return Err(ForgeError::runtime(
                                514,
                                format!(
                                    "maximum call depth ({}) exceeded resuming async continuation",
                                    self.config.max_call_depth
                                ),
                            ));
                        }
                        let frame = self.prepare_frame_with_generics(
                            cont.move_next_token,
                            vec![Value::ObjectRef(cont.state_machine)],
                            cont.type_args,
                            Vec::new(),
                        )?;
                        call_stack.push(frame);
                    }
                }
                Ok(true)
            }
            CoreLibOutcome::InvokeReflectedMethod {
                method_token,
                receiver,
                args,
                return_type,
            } => {
                if call_stack.len() >= self.config.max_call_depth {
                    return Err(ForgeError::runtime(
                        514,
                        format!(
                            "maximum call depth ({}) exceeded invoking reflected method {method_token}",
                            self.config.max_call_depth
                        ),
                    ));
                }

                let mut final_args =
                    Vec::with_capacity(args.len() + usize::from(receiver.is_some()));
                let (resolved_token, type_args) = if let Some(recv_ref) = receiver {
                    let runtime_type = self.heap.object_type_id(recv_ref)?;
                    let rt_type_args = self.types.get(runtime_type)?.generic_type_args.clone();
                    match self
                        .types
                        .resolve_virtual_call(runtime_type, method_token)?
                    {
                        VTableTarget::MethodDef(tok) => {
                            final_args.push(Value::ObjectRef(recv_ref));
                            (tok, rt_type_args)
                        }
                        VTableTarget::Intrinsic(intr) => {
                            let val_args: Vec<Value> =
                                args.into_iter().map(Value::from_core_value).collect();
                            self.execute_object_intrinsic(call_stack, intr, recv_ref, &val_args)?;
                            if let Some(box_ty) = primitive_box_type_id(&return_type) {
                                let top = current_frame_mut(call_stack)?.pop()?;
                                let mv = top.into_managed(&return_type)?;
                                self.maybe_collect_garbage(call_stack, &[])?;
                                let boxed = self.heap.alloc_boxed(box_ty, mv)?;
                                current_frame_mut(call_stack)?.push(Value::ObjectRef(boxed))?;
                            }
                            return Ok(true);
                        }
                    }
                } else {
                    if let Some(owner_type) = self.types.method_owner(method_token) {
                        self.run_cctor_synchronously(owner_type)?;
                    }
                    (method_token, Vec::new())
                };

                for arg in args {
                    final_args.push(Value::from_core_value(arg));
                }

                let frame = self
                    .prepare_frame_with_generics(resolved_token, final_args, type_args, Vec::new())?
                    .with_completion(FrameCompletion::BoxReflectionReturn(return_type));
                call_stack.push(frame);
                Ok(true)
            }
        }
    }

    fn method_def_call_info(&self, token: MetadataToken) -> Result<(bool, usize, String)> {
        if let Some(desc) = self.types.method_descriptor(token) {
            return Ok((
                desc.signature.has_this,
                desc.signature.params.len(),
                desc.name.clone(),
            ));
        }
        let row = self.metadata.method_def(token.row_index())?;
        let sig = MethodSig::parse(row.signature)?;
        Ok((sig.has_this, sig.params.len(), row.name.to_owned()))
    }

    fn extract_string_or_empty(&self, value: Value, context: &str) -> Result<String> {
        match value {
            Value::Null => Ok(String::new()),
            Value::ObjectRef(id) => Ok(self.heap.get_string(id)?.to_owned()),
            other => Err(ForgeError::runtime(
                509,
                format!("expected System.String or null, found {other}"),
            )
            .with_context(context.to_owned())),
        }
    }

    fn resolve_user_string(
        &mut self,
        call_stack: &[CallFrame],
        token: MetadataToken,
    ) -> Result<GcRef> {
        if let Some(&existing) = self.interned_strings.get(&token) {
            return Ok(existing);
        }
        self.maybe_collect_garbage(call_stack, &[])?;
        let decoded = self.metadata.user_string_by_token(token)?;
        let gc_ref = self.heap.alloc_string(decoded)?;
        self.interned_strings.insert(token, gc_ref);
        Ok(gc_ref)
    }

    fn expect_non_null_or_throw(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        value: Value,
        context: &str,
    ) -> Result<Option<GcRef>> {
        match value {
            Value::ObjectRef(r) => Ok(Some(r)),
            Value::Null => {
                self.throw_builtin(call_stack, BuiltInExceptionKind::NullReferenceException)?;
                Ok(None)
            }
            other => Err(ForgeError::runtime(
                509,
                format!("expected managed object reference in {context}, found {other}"),
            )),
        }
    }

    fn extract_array_index_or_throw(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        idx_val: Value,
        array_len: usize,
        offset: usize,
    ) -> Result<Option<usize>> {
        let raw = match idx_val {
            Value::I32(i) => i64::from(i),
            Value::I64(i) => i,
            other => {
                return Err(ForgeError::runtime(
                    509,
                    format!("array index must be an integer, found {other}"),
                )
                .with_context(format!("offset=0x{offset:04X}")));
            }
        };
        if raw < 0 {
            self.throw_builtin(call_stack, BuiltInExceptionKind::IndexOutOfRangeException)?;
            return Ok(None);
        }
        let Ok(idx) = usize::try_from(raw) else {
            self.throw_builtin(call_stack, BuiltInExceptionKind::IndexOutOfRangeException)?;
            return Ok(None);
        };
        if idx >= array_len {
            self.throw_builtin(call_stack, BuiltInExceptionKind::IndexOutOfRangeException)?;
            return Ok(None);
        }
        Ok(Some(idx))
    }

    fn instruction_index_for_offset(
        &self,
        method_token: MetadataToken,
        byte_offset: u32,
    ) -> Result<usize> {
        let compiled = self.compiled_method(method_token)?;
        let off = usize::try_from(byte_offset).map_err(|_| {
            ForgeError::runtime(
                563,
                format!("EH byte offset 0x{byte_offset:04X} exceeds usize"),
            )
        })?;
        compiled.offset_to_index.get(&off).copied().ok_or_else(|| {
            ForgeError::runtime(
                563,
                format!(
                    "EH target byte offset 0x{byte_offset:04X} is not an instruction boundary in {}",
                    compiled.name
                ),
            )
            .with_context(format!("token={method_token}"))
        })
    }

    fn throw_builtin(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        kind: BuiltInExceptionKind,
    ) -> Result<()> {
        self.throw_builtin_with_message(call_stack, kind, None)
    }

    fn throw_builtin_with_message(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        kind: BuiltInExceptionKind,
        custom_message: Option<&str>,
    ) -> Result<()> {
        self.maybe_collect_garbage(call_stack, &[])?;
        let msg = custom_message.unwrap_or(kind.default_message());
        let ex_ref = allocate_exception(&mut self.heap, &self.types, kind.type_id(), Some(msg))?;
        self.dispatch_managed_exception(call_stack, ex_ref)
    }

    fn dispatch_managed_exception(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        ex_ref: GcRef,
    ) -> Result<()> {
        let thrown_type = self.heap.object_type_id(ex_ref)?;
        let views: Vec<EhFrameView<'_>> = call_stack
            .iter()
            .enumerate()
            .map(|(idx, frame)| EhFrameView {
                frame_index: idx,
                fault_offset: u32::try_from(frame.last_inst_offset()).unwrap_or(u32::MAX),
                clauses: frame.resolved_clauses(),
            })
            .collect();

        match ExceptionDispatcher::plan_throw(&views, thrown_type, ex_ref, &self.types) {
            ThrowResolution::Unhandled {
                exception_ref,
                exception_type,
            } => {
                let type_name = self
                    .types
                    .get(exception_type)
                    .map_or("System.Exception", |d| d.full_name.as_str());
                let msg = exception_message(&self.heap, &self.types, exception_ref)?;
                Err(ForgeError::runtime(560, format!("{type_name}: {msg}")))
            }
            ThrowResolution::Handled(plan) => {
                while let Some(outer) = self.unwind_stack.last() {
                    if ExceptionDispatcher::should_preserve_outer_unwind(outer, &plan) {
                        break;
                    }
                    let _ = self.unwind_stack.pop();
                }
                self.unwind_stack.push(plan);
                self.resume_unwind(call_stack)
            }
        }
    }

    fn resume_unwind(&mut self, call_stack: &mut Vec<CallFrame>) -> Result<()> {
        let Some(mut plan) = self.unwind_stack.pop() else {
            return Err(ForgeError::runtime(
                561,
                "endfinally executed with no active exception unwind plan",
            ));
        };

        if let Some(next_handler) = plan.pending_handlers.pop_front() {
            while call_stack.len() > next_handler.frame_index + 1 {
                let _ = call_stack.pop();
            }
            let target_token = call_stack
                .get(next_handler.frame_index)
                .ok_or_else(|| ForgeError::runtime(515, "unwind target frame missing"))?
                .method_token();
            let handler_pc =
                self.instruction_index_for_offset(target_token, next_handler.handler_offset)?;
            if let Some(frame) = call_stack.get_mut(next_handler.frame_index) {
                frame.clear_stack();
                frame.clear_leave_stack();
                frame.set_pc(handler_pc);
            }
            plan.active_handler = Some(next_handler);
            self.unwind_stack.push(plan);
            return Ok(());
        }

        // All intervening `Finally`/`Fault` handlers have completed; enter the matched `Catch`!
        while call_stack.len() > plan.catch_frame_index + 1 {
            let _ = call_stack.pop();
        }
        let catch_token = call_stack
            .get(plan.catch_frame_index)
            .ok_or_else(|| ForgeError::runtime(515, "catch target frame missing"))?
            .method_token();
        let catch_pc = self.instruction_index_for_offset(catch_token, plan.catch_handler_offset)?;
        if let Some(frame) = call_stack.get_mut(plan.catch_frame_index) {
            frame.clear_stack();
            frame.clear_leave_stack();
            frame.prune_catches_outside(plan.catch_handler_offset);
            frame.push_active_catch(ActiveCatch {
                exception_ref: plan.exception_ref,
                handler_offset: plan.catch_handler_offset,
                handler_length: plan.catch_handler_length,
            });
            frame.push(Value::ObjectRef(plan.exception_ref))?;
            frame.set_pc(catch_pc);
        }
        Ok(())
    }

    fn execute_throw(&mut self, call_stack: &mut Vec<CallFrame>) -> Result<()> {
        let ex_val = current_frame_mut(call_stack)?.pop()?;
        match ex_val {
            Value::Null => {
                self.throw_builtin(call_stack, BuiltInExceptionKind::NullReferenceException)
            }
            Value::ObjectRef(ex_ref) => self.dispatch_managed_exception(call_stack, ex_ref),
            other => Err(ForgeError::runtime(
                509,
                format!("throw requires managed exception object reference, found {other}"),
            )),
        }
    }

    fn execute_rethrow(&mut self, call_stack: &mut Vec<CallFrame>, offset: usize) -> Result<()> {
        let offset_u32 = u32::try_from(offset).unwrap_or(u32::MAX);
        let ex_ref = current_frame_mut(call_stack)?
            .innermost_catch_at(offset_u32)
            .ok_or_else(|| {
                ForgeError::runtime(562, "rethrow executed outside of an active catch handler")
                    .with_context(format!("offset=0x{offset:04X}"))
            })?;
        self.dispatch_managed_exception(call_stack, ex_ref)
    }

    fn execute_leave(
        &mut self,
        call_stack: &mut [CallFrame],
        compiled_inst: CompiledInstruction,
        offset: usize,
    ) -> Result<()> {
        let target_index = require_branch_target(compiled_inst)?;
        let target_offset = compiled_inst
            .decoded
            .branch_target()?
            .ok_or_else(|| ForgeError::runtime(520, "missing branch target for leave"))?;
        let leave_u32 = u32::try_from(offset).unwrap_or(u32::MAX);
        let target_u32 = u32::try_from(target_offset).unwrap_or(u32::MAX);

        let (method_token, mut plan) = {
            let frame = current_frame_mut(call_stack)?;
            frame.clear_stack();
            let plan =
                ExceptionDispatcher::plan_leave(frame.resolved_clauses(), leave_u32, target_u32);
            (frame.method_token(), plan)
        };

        if let Some(first_finally) = plan.pending_finally_offsets.pop_front() {
            let fin_pc = self.instruction_index_for_offset(method_token, first_finally)?;
            let frame = current_frame_mut(call_stack)?;
            frame.leave_stack_mut().push(plan);
            frame.set_pc(fin_pc);
        } else {
            let frame = current_frame_mut(call_stack)?;
            frame.prune_catches_outside(target_u32);
            frame.set_pc(target_index);
        }
        Ok(())
    }

    fn execute_endfinally(&mut self, call_stack: &mut Vec<CallFrame>, offset: usize) -> Result<()> {
        let (method_token, next_action) = {
            let frame = current_frame_mut(call_stack)?;
            let tok = frame.method_token();
            let action = if let Some(top_leave) = frame.leave_stack_mut().last_mut() {
                if let Some(next_fin) = top_leave.pending_finally_offsets.pop_front() {
                    Some((next_fin, false))
                } else {
                    let done = frame.leave_stack_mut().pop();
                    done.map(|plan| (plan.target_offset, true))
                }
            } else {
                None
            };
            (tok, action)
        };

        if let Some((target_byte_offset, is_final_target)) = next_action {
            let target_pc = self.instruction_index_for_offset(method_token, target_byte_offset)?;
            let frame = current_frame_mut(call_stack)?;
            frame.clear_stack();
            if is_final_target {
                frame.prune_catches_outside(target_byte_offset);
            }
            frame.set_pc(target_pc);
            return Ok(());
        }

        if !self.unwind_stack.is_empty() {
            return self.resume_unwind(call_stack);
        }

        Err(ForgeError::runtime(
            561,
            "endfinally executed with no active leave or exception unwind",
        )
        .with_context(format!("offset=0x{offset:04X}")))
    }

    fn execute_box(
        &mut self,
        call_stack: &mut [CallFrame],
        token: MetadataToken,
        offset: usize,
    ) -> Result<()> {
        let (val, type_args, method_args) = {
            let frame = current_frame_mut(call_stack)?;
            let val = frame.pop()?;
            (
                val,
                frame.type_args().to_vec(),
                frame.method_args().to_vec(),
            )
        };
        let elem_ty = self.types.resolve_type_token_to_element_type(
            token,
            self.metadata,
            &type_args,
            &method_args,
        )?;
        if let Some(boxed_type_id) = primitive_box_type_id(&elem_ty) {
            let mv = val.into_managed(&elem_ty)?;
            self.maybe_collect_garbage(call_stack, &[])?;
            let boxed_ref = self.heap.alloc_boxed(boxed_type_id, mv)?;
            current_frame_mut(call_stack)?.push(Value::ObjectRef(boxed_ref))
        } else {
            // ECMA-335 III.4.1: `box` on a reference type leaves the reference unchanged.
            match val {
                Value::Null | Value::ObjectRef(_) => current_frame_mut(call_stack)?.push(val),
                other => Err(ForgeError::runtime(
                    509,
                    format!("box on reference type {elem_ty:?} expected object ref, found {other}"),
                )
                .with_context(format!("token={token}, offset=0x{offset:04X}"))),
            }
        }
    }

    fn execute_unbox_any(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        token: MetadataToken,
        offset: usize,
    ) -> Result<()> {
        let (val, type_args, method_args) = {
            let frame = current_frame_mut(call_stack)?;
            let val = frame.pop()?;
            (
                val,
                frame.type_args().to_vec(),
                frame.method_args().to_vec(),
            )
        };
        let elem_ty = self.types.resolve_type_token_to_element_type(
            token,
            self.metadata,
            &type_args,
            &method_args,
        )?;
        if let Some(expected_type_id) = primitive_box_type_id(&elem_ty) {
            match val {
                Value::Null => {
                    self.throw_builtin(call_stack, BuiltInExceptionKind::NullReferenceException)
                }
                Value::ObjectRef(obj_ref) => match self.heap.get(obj_ref)? {
                    HeapObject::Boxed { type_id, value } if *type_id == expected_type_id => {
                        let stack_val = Value::from_managed(*value);
                        current_frame_mut(call_stack)?.push(stack_val)
                    }
                    _ => self.throw_builtin(call_stack, BuiltInExceptionKind::InvalidCastException),
                },
                other => Err(ForgeError::runtime(
                    509,
                    format!("unbox.any requires boxed object reference, found {other}"),
                )
                .with_context(format!("token={token}, offset=0x{offset:04X}"))),
            }
        } else {
            // ECMA-335 III.4.33: `unbox.any` on a reference type behaves like `castclass`.
            match val {
                Value::Null => current_frame_mut(call_stack)?.push(Value::Null),
                Value::ObjectRef(obj_ref) => {
                    let runtime_type = self.heap.object_type_id(obj_ref)?;
                    let target_type = self
                        .types
                        .resolve_element_type_to_type_id(&elem_ty, self.metadata)?;
                    if self.types.is_assignable_to(runtime_type, target_type) {
                        current_frame_mut(call_stack)?.push(Value::ObjectRef(obj_ref))
                    } else {
                        self.throw_builtin(call_stack, BuiltInExceptionKind::InvalidCastException)
                    }
                }
                other => Err(ForgeError::runtime(
                    509,
                    format!("unbox.any on reference type expected object ref, found {other}"),
                )
                .with_context(format!("token={token}, offset=0x{offset:04X}"))),
            }
        }
    }

    fn execute_ldtoken(
        &mut self,
        call_stack: &mut [CallFrame],
        token: MetadataToken,
        _offset: usize,
    ) -> Result<()> {
        let handle_raw = match token.table() {
            Some(TableId::TypeDef | TableId::TypeRef | TableId::TypeSpec) => {
                let (type_args, method_args) = {
                    let frame = current_frame_mut(call_stack)?;
                    (frame.type_args().to_vec(), frame.method_args().to_vec())
                };
                let type_id = self.types.resolve_type_token_in_context(
                    token,
                    self.metadata,
                    &type_args,
                    &method_args,
                )?;
                self.reflection.ensure_type(&self.types, type_id);
                i64::from(type_id.raw())
            }
            _ => i64::from(token.raw()),
        };
        current_frame_mut(call_stack)?.push(Value::I64(handle_raw))
    }

    fn execute_ldftn(
        &mut self,
        call_stack: &mut [CallFrame],
        token: MetadataToken,
        offset: usize,
    ) -> Result<()> {
        let target = self.resolve_function_token(call_stack, token, offset)?;
        let handle = self.intern_method_target(target)?;
        current_frame_mut(call_stack)?.push(Value::MethodPtr(handle))
    }

    fn execute_ldvirtftn(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        token: MetadataToken,
        offset: usize,
    ) -> Result<()> {
        let obj_val = current_frame_mut(call_stack)?.pop()?;
        let Some(obj_ref) = self.expect_non_null_or_throw(call_stack, obj_val, "ldvirtftn")? else {
            return Ok(());
        };
        let declared = self.resolve_function_token(call_stack, token, offset)?;
        let runtime_type = self.heap.object_type_id(obj_ref)?;
        let resolved_tok = match self
            .types
            .resolve_virtual_call(runtime_type, declared.method_token)?
        {
            VTableTarget::MethodDef(tok) => tok,
            VTableTarget::Intrinsic(intr) => {
                return Err(ForgeError::runtime(
                    531,
                    format!(
                        "ldvirtftn targeting built-in Object intrinsic `{}` is not yet supported",
                        intr.method_name()
                    ),
                )
                .with_context(format!("token={token}, offset=0x{offset:04X}")));
            }
        };
        let runtime_type_args = self.types.get(runtime_type)?.generic_type_args.clone();
        let type_args = if runtime_type_args.is_empty() {
            declared.type_args
        } else {
            runtime_type_args
        };
        let handle = self.intern_method_target(ResolvedMethodTarget {
            method_token: resolved_tok,
            type_args,
            method_args: declared.method_args,
        })?;
        current_frame_mut(call_stack)?.push(Value::MethodPtr(handle))
    }

    fn default_value_for_element_type_alloc(&mut self, elem_ty: &ElementType) -> Result<Value> {
        let is_user_struct = match elem_ty {
            ElementType::ValueType(tok) => tok.table() == Some(TableId::TypeDef),
            ElementType::GenericInst {
                is_value_type: true,
                generic_type,
                ..
            } => generic_type.table() == Some(TableId::TypeDef),
            _ => false,
        };
        if is_user_struct {
            let type_id = self
                .types
                .resolve_element_type_to_type_id(elem_ty, self.metadata)?;
            if self.types.get(type_id)?.base_type == Some(TypeId::VALUE_TYPE) {
                let default_fields = self.types.default_instance_fields(type_id)?;
                let obj_ref = self.heap.alloc_instance(type_id, default_fields)?;
                return Ok(Value::ObjectRef(obj_ref));
            }
        }
        Value::default_for_element_type(elem_ty)
    }

    fn execute_initobj(
        &mut self,
        call_stack: &mut [CallFrame],
        token: MetadataToken,
        offset: usize,
    ) -> Result<()> {
        let (addr, type_args, method_args) = {
            let frame = current_frame_mut(call_stack)?;
            let addr = frame.pop()?;
            (
                addr,
                frame.type_args().to_vec(),
                frame.method_args().to_vec(),
            )
        };
        let elem_ty = self.types.resolve_type_token_to_element_type(
            token,
            self.metadata,
            &type_args,
            &method_args,
        )?;
        let default_val = self.default_value_for_element_type_alloc(&elem_ty)?;
        self.write_managed_address(call_stack, addr, default_val, offset)
    }

    fn resolve_function_token(
        &mut self,
        call_stack: &[CallFrame],
        token: MetadataToken,
        offset: usize,
    ) -> Result<ResolvedMethodTarget> {
        match token.table() {
            Some(TableId::MethodDef) => Ok(ResolvedMethodTarget {
                method_token: token,
                type_args: Vec::new(),
                method_args: Vec::new(),
            }),
            Some(TableId::MethodSpec) => self.resolve_method_spec(call_stack, token, offset),
            Some(TableId::MemberRef) => {
                let member_ref = self.metadata.member_ref(token.row_index())?;
                let sig = MethodSig::parse(member_ref.signature)?;
                let (cur_type_args, cur_method_args) = call_stack.last().map_or_else(
                    || (Vec::new(), Vec::new()),
                    |f| (f.type_args().to_vec(), f.method_args().to_vec()),
                );
                let owner_id = self.types.resolve_type_token_in_context(
                    member_ref.class,
                    self.metadata,
                    &cur_type_args,
                    &cur_method_args,
                )?;
                let method_token = self
                    .types
                    .find_method_on_type(owner_id, member_ref.name, &sig)
                    .ok_or_else(|| {
                        ForgeError::runtime(
                            531,
                            format!(
                                "cannot resolve function pointer target `{}` on {owner_id}",
                                member_ref.name
                            ),
                        )
                        .with_context(format!("token={token}, offset=0x{offset:04X}"))
                    })?;
                let type_args = self.types.get(owner_id)?.generic_type_args.clone();
                Ok(ResolvedMethodTarget {
                    method_token,
                    type_args,
                    method_args: Vec::new(),
                })
            }
            _ => Err(ForgeError::runtime(
                530,
                format!("unsupported ldftn/ldvirtftn metadata token {token}"),
            )
            .with_context(format!("offset=0x{offset:04X}"))),
        }
    }

    fn resolve_method_spec(
        &mut self,
        call_stack: &[CallFrame],
        token: MetadataToken,
        offset: usize,
    ) -> Result<ResolvedMethodTarget> {
        let row = self.metadata.method_spec(token.row_index())?;
        let ms_sig = MethodSpecSig::parse(row.instantiation)?;
        let (cur_type_args, cur_method_args) = call_stack.last().map_or_else(
            || (Vec::new(), Vec::new()),
            |f| (f.type_args().to_vec(), f.method_args().to_vec()),
        );
        let mut callee_method_args = Vec::with_capacity(ms_sig.type_args.len());
        for arg in &ms_sig.type_args {
            callee_method_args.push(substitute_element_type(
                arg,
                &cur_type_args,
                &cur_method_args,
            )?);
        }

        match row.method.table() {
            Some(TableId::MethodDef) => Ok(ResolvedMethodTarget {
                method_token: row.method,
                type_args: Vec::new(),
                method_args: callee_method_args,
            }),
            Some(TableId::MemberRef) => {
                let mut base = self.resolve_function_token(call_stack, row.method, offset)?;
                base.method_args = callee_method_args;
                Ok(base)
            }
            _ => Err(ForgeError::runtime(
                530,
                format!(
                    "unsupported MethodSpec underlying method token {}",
                    row.method
                ),
            )
            .with_context(format!("token={token}, offset=0x{offset:04X}"))),
        }
    }

    fn intern_method_target(&mut self, target: ResolvedMethodTarget) -> Result<MethodHandle> {
        if let Some(&existing) = self.method_target_cache.get(&target) {
            return Ok(existing);
        }
        let idx = u32::try_from(self.method_targets.len()).map_err(|_| {
            ForgeError::runtime(531, "delegate method handle table exceeded u32 capacity")
        })?;
        let handle = MethodHandle::from_raw(idx);
        self.method_targets.push(target.clone());
        self.method_target_cache.insert(target, handle);
        Ok(handle)
    }

    fn prepare_frame(&mut self, token: MetadataToken, args: Vec<Value>) -> Result<CallFrame> {
        self.prepare_frame_with_generics(token, args, Vec::new(), Vec::new())
    }

    fn prepare_frame_with_generics(
        &mut self,
        token: MetadataToken,
        args: Vec<Value>,
        type_args: Vec<ElementType>,
        method_args: Vec<ElementType>,
    ) -> Result<CallFrame> {
        let compiled = self.ensure_compiled(token)?.clone();
        let expected_generic_count =
            usize::try_from(compiled.signature.generic_param_count).unwrap_or(usize::MAX);
        if expected_generic_count != method_args.len() {
            return Err(ForgeError::runtime(
                533,
                format!(
                    "generic arity mismatch invoking {}: expected {expected_generic_count} method type args, got {}",
                    compiled.name,
                    method_args.len()
                ),
            )
            .with_context(format!("token={token}")));
        }

        let expected_len =
            compiled.signature.params.len() + usize::from(compiled.signature.has_this);
        if args.len() != expected_len {
            return Err(ForgeError::runtime(
                534,
                format!(
                    "argument count mismatch invoking {}: expected {expected_len}, got {}",
                    compiled.name,
                    args.len()
                ),
            )
            .with_context(format!("token={token}")));
        }

        let param_slice = if compiled.signature.has_this {
            match args[0] {
                Value::ObjectRef(_) | Value::Null => &args[1..],
                other => {
                    return Err(ForgeError::runtime(
                        535,
                        format!(
                            "instance method {} requires object reference `this`, found {other}",
                            compiled.name
                        ),
                    )
                    .with_context(format!("token={token}")));
                }
            }
        } else {
            &args[..]
        };

        for (idx, (arg, raw_ty)) in param_slice
            .iter()
            .zip(&compiled.signature.params)
            .enumerate()
        {
            let expected_ty = substitute_element_type(raw_ty, &type_args, &method_args)?;
            if !arg.is_compatible_with(&expected_ty) {
                return Err(ForgeError::runtime(
                    535,
                    format!(
                        "argument {idx} type mismatch invoking {}: value {arg} incompatible with {expected_ty:?}",
                        compiled.name
                    ),
                )
                .with_context(format!("token={token}")));
            }
        }

        let return_type =
            substitute_element_type(&compiled.signature.return_type, &type_args, &method_args)?;

        let mut local_defaults = Vec::with_capacity(compiled.local_types.len());
        for raw_local_ty in &compiled.local_types {
            let sub_ty = substitute_element_type(raw_local_ty, &type_args, &method_args)?;
            local_defaults.push(self.default_value_for_element_type_alloc(&sub_ty)?);
        }

        let resolved_clauses = resolve_clauses(
            &compiled.exception_clauses,
            &mut self.types,
            self.metadata,
            &type_args,
            &method_args,
        )?;

        Ok(CallFrame::new(
            compiled.token,
            compiled.name,
            args,
            local_defaults,
            compiled.max_stack,
        )
        .with_context(type_args, method_args, return_type, resolved_clauses))
    }

    fn compiled_method(&self, token: MetadataToken) -> Result<&CompiledMethod> {
        self.method_cache.get(&token).ok_or_else(|| {
            ForgeError::runtime(536, format!("method {token} not loaded in method cache"))
        })
    }

    fn ensure_compiled(&mut self, token: MetadataToken) -> Result<&CompiledMethod> {
        if !self.method_cache.contains_key(&token) {
            let compiled = self.compile_method(token)?;
            self.method_cache.insert(token, compiled);
        }
        self.compiled_method(token)
    }

    #[allow(clippy::too_many_lines)]
    fn compile_method(&self, token: MetadataToken) -> Result<CompiledMethod> {
        if token.table() != Some(TableId::MethodDef) || token.is_null() {
            return Err(ForgeError::runtime(
                537,
                format!("expected non-null MethodDef token, got {token}"),
            ));
        }

        let row = self.metadata.method_def(token.row_index())?;
        if row.rva == 0 {
            return Err(ForgeError::runtime(
                538,
                format!(
                    "method {} has RVA 0 (abstract, extern, or runtime-implemented)",
                    row.name
                ),
            )
            .with_context(format!("token={token}")));
        }

        let signature = MethodSig::parse(row.signature)?;
        let body = self.metadata.method_body(self.pe, row.rva)?;
        let decoded = CilDecoder::decode_all(body.code)?;

        let mut offset_to_index = BTreeMap::new();
        for (idx, inst) in decoded.iter().enumerate() {
            offset_to_index.insert(inst.offset, idx);
        }

        let mut instructions = Vec::with_capacity(decoded.len());
        let mut switch_targets = Vec::new();
        for inst in decoded {
            let branch_target_index = if inst.instruction.branch_delta().is_some() {
                let target_offset = inst
                    .branch_target()
                    .map_err(|err| {
                        ForgeError::runtime(
                            520,
                            format!(
                                "invalid branch target in method {} at offset 0x{:04X}",
                                row.name, inst.offset
                            ),
                        )
                        .with_context(format!("token={token}"))
                        .with_source(err)
                    })?
                    .ok_or_else(|| {
                        ForgeError::runtime(520, "missing branch target for branch instruction")
                    })?;

                let &target_idx = offset_to_index.get(&target_offset).ok_or_else(|| {
                    ForgeError::runtime(
                        520,
                        format!(
                            "branch target 0x{target_offset:04X} does not point to an instruction boundary in method {}",
                            row.name
                        ),
                    )
                    .with_context(format!("token={token}, offset=0x{:04X}", inst.offset))
                })?;
                Some(target_idx)
            } else {
                None
            };

            let switch_range = if matches!(inst.instruction, Instruction::Switch(_)) {
                let raw_targets = inst.switch_targets(body.code).map_err(|err| {
                    ForgeError::runtime(
                        520,
                        format!(
                            "invalid switch jump table in method {} at offset 0x{:04X}",
                            row.name, inst.offset
                        ),
                    )
                    .with_context(format!("token={token}"))
                    .with_source(err)
                })?;
                let start = switch_targets.len();
                for target_offset in raw_targets {
                    let &target_idx = offset_to_index.get(&target_offset).ok_or_else(|| {
                        ForgeError::runtime(
                            520,
                            format!(
                                "switch target 0x{target_offset:04X} does not point to an instruction boundary in method {}",
                                row.name
                            ),
                        )
                        .with_context(format!("token={token}, offset=0x{:04X}", inst.offset))
                    })?;
                    switch_targets.push(target_idx);
                }
                let len = switch_targets.len() - start;
                Some((start, len))
            } else {
                None
            };

            instructions.push(CompiledInstruction {
                decoded: inst,
                branch_target_index,
                switch_range,
            });
        }

        let local_types = if body.local_var_sig_token.is_null() {
            Vec::new()
        } else {
            if body.local_var_sig_token.table() != Some(TableId::StandAloneSig) {
                return Err(ForgeError::runtime(
                    539,
                    format!(
                        "method {} LocalVarSig token {} is not a StandAloneSig",
                        row.name, body.local_var_sig_token
                    ),
                )
                .with_context(format!("token={token}")));
            }
            let stand_alone = self
                .metadata
                .stand_alone_sig(body.local_var_sig_token.row_index())?;
            LocalVarSig::parse(stand_alone.signature)?.locals
        };

        Ok(CompiledMethod {
            token,
            name: row.name.to_owned(),
            signature,
            max_stack: usize::from(body.max_stack),
            local_types,
            instructions,
            switch_targets,
            offset_to_index,
            exception_clauses: body.exception_clauses,
        })
    }

    fn execute_ldind(
        &self,
        call_stack: &mut [CallFrame],
        inst: Instruction,
        offset: usize,
    ) -> Result<()> {
        let addr = current_frame_mut(call_stack)?.pop()?;
        let loaded = self.read_managed_address(call_stack, addr, offset)?;
        let result = match inst {
            Instruction::LdIndI1 => {
                let raw = loaded.expect_i32("ldind.i1")?;
                let b = raw.to_le_bytes()[0];
                Value::I32(i32::from(i8::from_le_bytes([b])))
            }
            Instruction::LdIndU1 => Value::I32(loaded.expect_i32("ldind.u1")? & 0xFF),
            Instruction::LdIndI2 => {
                let raw = loaded.expect_i32("ldind.i2")?;
                let b = raw.to_le_bytes();
                Value::I32(i32::from(i16::from_le_bytes([b[0], b[1]])))
            }
            Instruction::LdIndU2 => Value::I32(loaded.expect_i32("ldind.u2")? & 0xFFFF),
            Instruction::LdIndI4 | Instruction::LdIndU4 => {
                Value::I32(loaded.expect_i32("ldind.i4")?)
            }
            Instruction::LdIndI8 => Value::I64(loaded.expect_i64("ldind.i8")?),
            Instruction::LdIndI => match loaded {
                Value::I64(v) => Value::I64(v),
                Value::I32(v) => Value::I64(i64::from(v)),
                other => {
                    return Err(ForgeError::runtime(
                        509,
                        format!("ldind.i requires integer value, found {other}"),
                    )
                    .with_context(format!("offset=0x{offset:04X}")));
                }
            },
            Instruction::LdIndRef => match loaded {
                Value::Null | Value::ObjectRef(_) => loaded,
                other => {
                    return Err(ForgeError::runtime(
                        509,
                        format!("ldind.ref requires object reference or null, found {other}"),
                    )
                    .with_context(format!("offset=0x{offset:04X}")));
                }
            },
            _ => {
                return Err(ForgeError::runtime(
                    529,
                    format!("unexpected instruction `{inst}` in execute_ldind"),
                ));
            }
        };
        current_frame_mut(call_stack)?.push(result)
    }

    fn execute_stind(
        &mut self,
        call_stack: &mut [CallFrame],
        inst: Instruction,
        offset: usize,
    ) -> Result<()> {
        let (addr, val) = {
            let frame = current_frame_mut(call_stack)?;
            let val = frame.pop()?;
            let addr = frame.pop()?;
            (addr, val)
        };
        let stored = match inst {
            Instruction::StIndI1 => Value::I32(val.expect_i32("stind.i1")? & 0xFF),
            Instruction::StIndI2 => Value::I32(val.expect_i32("stind.i2")? & 0xFFFF),
            Instruction::StIndI4 => Value::I32(val.expect_i32("stind.i4")?),
            Instruction::StIndI8 => Value::I64(val.expect_i64("stind.i8")?),
            Instruction::StIndI => match val {
                Value::I64(v) => Value::I64(v),
                Value::I32(v) => Value::I64(i64::from(v)),
                other => {
                    return Err(ForgeError::runtime(
                        509,
                        format!("stind.i requires integer value, found {other}"),
                    )
                    .with_context(format!("offset=0x{offset:04X}")));
                }
            },
            Instruction::StIndRef => match val {
                Value::Null | Value::ObjectRef(_) => val,
                other => {
                    return Err(ForgeError::runtime(
                        509,
                        format!("stind.ref requires object reference or null, found {other}"),
                    )
                    .with_context(format!("offset=0x{offset:04X}")));
                }
            },
            _ => {
                return Err(ForgeError::runtime(
                    529,
                    format!("unexpected instruction `{inst}` in execute_stind"),
                ));
            }
        };
        self.write_managed_address(call_stack, addr, stored, offset)
    }
}

enum StepOutcome {
    Continue,
    Returned(Option<Value>),
}

enum ArithError {
    DivideByZero,
    Overflow,
    Fatal(ForgeError),
}

const fn primitive_box_type_id(elem: &ElementType) -> Option<TypeId> {
    match elem {
        ElementType::Boolean => Some(TypeId::BOOLEAN),
        ElementType::Char => Some(TypeId::CHAR),
        ElementType::I1 => Some(TypeId::SBYTE),
        ElementType::U1 => Some(TypeId::BYTE),
        ElementType::I2 => Some(TypeId::INT16),
        ElementType::U2 => Some(TypeId::UINT16),
        ElementType::I4 => Some(TypeId::INT32),
        ElementType::U4 => Some(TypeId::UINT32),
        ElementType::I8 => Some(TypeId::INT64),
        ElementType::U8 => Some(TypeId::UINT64),
        ElementType::IntPtr => Some(TypeId::INT_PTR),
        ElementType::UIntPtr => Some(TypeId::UINT_PTR),
        _ => None,
    }
}

struct InterpreterCoreHost<'a, H: HostIo> {
    host_io: &'a mut H,
    call_stack: &'a mut [CallFrame],
    statics: &'a StaticStorage,
    interned_strings: &'a HashMap<MetadataToken, GcRef>,
    interned_types: &'a mut HashMap<TypeId, GcRef>,
    unwind_stack: &'a [UnwindPlan],
    pending_continuations: &'a HashMap<GcRef, Vec<PendingContinuation>>,
}

impl<H: HostIo> CoreLibHost for InterpreterCoreHost<'_, H> {
    fn write_stdout(&mut self, text: &str) -> Result<()> {
        self.host_io.write_stdout(text)
    }

    fn write_stdout_line(&mut self, text: &str) -> Result<()> {
        self.host_io.write_stdout_line(text)
    }

    fn load_byref(&self, target: ByRefTarget) -> Result<CoreValue> {
        let frame = self.call_stack.last().ok_or_else(|| {
            ForgeError::runtime(515, "interpreter internal error: call stack is empty")
        })?;
        let val = match target {
            ByRefTarget::Local(idx) => frame.load_local(idx)?,
            ByRefTarget::Arg(idx) => frame.load_arg(idx)?,
            ByRefTarget::Field(obj, slot) => {
                return Err(ForgeError::runtime(
                    515,
                    format!("field byref ({obj}#{slot}) must be loaded via CoreLibContext"),
                ));
            }
            ByRefTarget::ArrayElem(arr, idx) => {
                return Err(ForgeError::runtime(
                    515,
                    format!("array element byref ({arr}[{idx}]) must be loaded via CoreLibContext"),
                ));
            }
        };
        val.to_core_value()
    }

    fn store_byref(&mut self, target: ByRefTarget, value: CoreValue) -> Result<()> {
        let frame = current_frame_mut(self.call_stack)?;
        let val = Value::from_core_value(value);
        match target {
            ByRefTarget::Local(idx) => frame.store_local(idx, val),
            ByRefTarget::Arg(idx) => frame.store_arg(idx, val),
            ByRefTarget::Field(obj, slot) => Err(ForgeError::runtime(
                515,
                format!("field byref ({obj}#{slot}) must be stored via CoreLibContext"),
            )),
            ByRefTarget::ArrayElem(arr, idx) => Err(ForgeError::runtime(
                515,
                format!("array element byref ({arr}[{idx}]) must be stored via CoreLibContext"),
            )),
        }
    }

    fn maybe_collect_garbage(&mut self, heap: &mut GcHeap, extra_roots: &[GcRef]) -> Result<()> {
        if !heap.should_collect() {
            return Ok(());
        }
        let mut roots = Vec::new();
        for frame in self.call_stack.iter() {
            frame.collect_roots(&mut roots);
        }
        for plan in self.unwind_stack {
            roots.push(plan.exception_ref);
        }
        for (&task_ref, conts) in self.pending_continuations {
            roots.push(task_ref);
            for c in conts {
                roots.push(c.state_machine);
            }
        }
        self.statics.collect_roots(&mut roots);
        roots.extend(self.interned_strings.values().copied());
        roots.extend(self.interned_types.values().copied());
        roots.extend_from_slice(extra_roots);
        let _ = heap.collect(&roots)?;
        Ok(())
    }

    fn intern_runtime_type(
        &mut self,
        heap: &mut GcHeap,
        type_id: TypeId,
        full_name: &str,
    ) -> Result<GcRef> {
        if let Some(&existing) = self.interned_types.get(&type_id)
            && heap.is_live(existing)
        {
            return Ok(existing);
        }
        let rt_ref = heap.alloc_runtime_type(type_id, full_name)?;
        self.interned_types.insert(type_id, rt_ref);
        Ok(rt_ref)
    }
}

fn try_pop_core_args(call_stack: &mut [CallFrame], count: usize) -> Result<Vec<CoreValue>> {
    let caller = current_frame_mut(call_stack)?;
    if caller.stack_depth() < count {
        return Ok(Vec::new());
    }
    let mut args = Vec::with_capacity(count);
    for _ in 0..count {
        args.push(caller.pop()?.to_core_value()?);
    }
    args.reverse();
    Ok(args)
}

fn try_pop_core_receiver_and_args(
    call_stack: &mut [CallFrame],
    param_count: usize,
) -> Result<Option<(CoreValue, Vec<CoreValue>)>> {
    let caller = current_frame_mut(call_stack)?;
    if caller.stack_depth() < param_count + 1 {
        return Ok(None);
    }
    let mut args = Vec::with_capacity(param_count);
    for _ in 0..param_count {
        args.push(caller.pop()?.to_core_value()?);
    }
    args.reverse();
    let receiver = caller.pop()?.to_core_value()?;
    Ok(Some((receiver, args)))
}

fn pop_core_args(call_stack: &mut [CallFrame], count: usize) -> Result<Vec<CoreValue>> {
    let caller = current_frame_mut(call_stack)?;
    let mut args = Vec::with_capacity(count);
    for _ in 0..count {
        args.push(caller.pop()?.to_core_value()?);
    }
    args.reverse();
    Ok(args)
}

fn pop_core_receiver_and_args(
    call_stack: &mut [CallFrame],
    param_count: usize,
) -> Result<(CoreValue, Vec<CoreValue>)> {
    let caller = current_frame_mut(call_stack)?;
    let mut args = Vec::with_capacity(param_count);
    for _ in 0..param_count {
        args.push(caller.pop()?.to_core_value()?);
    }
    args.reverse();
    let receiver = caller.pop()?.to_core_value()?;
    Ok((receiver, args))
}

fn current_frame_mut(call_stack: &mut [CallFrame]) -> Result<&mut CallFrame> {
    call_stack
        .last_mut()
        .ok_or_else(|| ForgeError::runtime(515, "interpreter internal error: call stack is empty"))
}

fn require_branch_target(compiled_inst: CompiledInstruction) -> Result<usize> {
    compiled_inst.branch_target_index.ok_or_else(|| {
        ForgeError::runtime(
            520,
            format!(
                "missing validated branch target for `{}` at offset 0x{:04X}",
                compiled_inst.decoded.instruction, compiled_inst.decoded.offset
            ),
        )
    })
}

const fn truncate_i64_to_i32(value: i64) -> i32 {
    let bytes = value.to_le_bytes();
    i32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

#[allow(clippy::too_many_lines)]
fn eval_binary_arithmetic(
    inst: Instruction,
    lhs: Value,
    rhs: Value,
    offset: usize,
) -> core::result::Result<Value, ArithError> {
    match inst {
        Instruction::Add => match (lhs, rhs) {
            (Value::I32(a), Value::I32(b)) => Ok(Value::I32(a.wrapping_add(b))),
            (Value::I64(a), Value::I64(b)) => Ok(Value::I64(a.wrapping_add(b))),
            _ => Err(ArithError::Fatal(operand_type_error(
                inst, lhs, rhs, offset,
            ))),
        },
        Instruction::Sub => match (lhs, rhs) {
            (Value::I32(a), Value::I32(b)) => Ok(Value::I32(a.wrapping_sub(b))),
            (Value::I64(a), Value::I64(b)) => Ok(Value::I64(a.wrapping_sub(b))),
            _ => Err(ArithError::Fatal(operand_type_error(
                inst, lhs, rhs, offset,
            ))),
        },
        Instruction::Mul => match (lhs, rhs) {
            (Value::I32(a), Value::I32(b)) => Ok(Value::I32(a.wrapping_mul(b))),
            (Value::I64(a), Value::I64(b)) => Ok(Value::I64(a.wrapping_mul(b))),
            _ => Err(ArithError::Fatal(operand_type_error(
                inst, lhs, rhs, offset,
            ))),
        },
        Instruction::Div => match (lhs, rhs) {
            (Value::I32(_), Value::I32(0)) | (Value::I64(_), Value::I64(0)) => {
                Err(ArithError::DivideByZero)
            }
            (Value::I32(i32::MIN), Value::I32(-1)) | (Value::I64(i64::MIN), Value::I64(-1)) => {
                Err(ArithError::Overflow)
            }
            (Value::I32(a), Value::I32(b)) => {
                a.checked_div(b).map(Value::I32).ok_or(ArithError::Overflow)
            }
            (Value::I64(a), Value::I64(b)) => {
                a.checked_div(b).map(Value::I64).ok_or(ArithError::Overflow)
            }
            _ => Err(ArithError::Fatal(operand_type_error(
                inst, lhs, rhs, offset,
            ))),
        },
        Instruction::DivUn => match (lhs, rhs) {
            (Value::I32(_), Value::I32(0)) | (Value::I64(_), Value::I64(0)) => {
                Err(ArithError::DivideByZero)
            }
            (Value::I32(a), Value::I32(b)) => a
                .cast_unsigned()
                .checked_div(b.cast_unsigned())
                .map(|q| Value::I32(q.cast_signed()))
                .ok_or(ArithError::DivideByZero),
            (Value::I64(a), Value::I64(b)) => a
                .cast_unsigned()
                .checked_div(b.cast_unsigned())
                .map(|q| Value::I64(q.cast_signed()))
                .ok_or(ArithError::DivideByZero),
            _ => Err(ArithError::Fatal(operand_type_error(
                inst, lhs, rhs, offset,
            ))),
        },
        Instruction::Rem => match (lhs, rhs) {
            (Value::I32(_), Value::I32(0)) | (Value::I64(_), Value::I64(0)) => {
                Err(ArithError::DivideByZero)
            }
            (Value::I32(i32::MIN), Value::I32(-1)) | (Value::I64(i64::MIN), Value::I64(-1)) => {
                Err(ArithError::Overflow)
            }
            (Value::I32(a), Value::I32(b)) => {
                a.checked_rem(b).map(Value::I32).ok_or(ArithError::Overflow)
            }
            (Value::I64(a), Value::I64(b)) => {
                a.checked_rem(b).map(Value::I64).ok_or(ArithError::Overflow)
            }
            _ => Err(ArithError::Fatal(operand_type_error(
                inst, lhs, rhs, offset,
            ))),
        },
        Instruction::RemUn => match (lhs, rhs) {
            (Value::I32(_), Value::I32(0)) | (Value::I64(_), Value::I64(0)) => {
                Err(ArithError::DivideByZero)
            }
            (Value::I32(a), Value::I32(b)) => a
                .cast_unsigned()
                .checked_rem(b.cast_unsigned())
                .map(|r| Value::I32(r.cast_signed()))
                .ok_or(ArithError::DivideByZero),
            (Value::I64(a), Value::I64(b)) => a
                .cast_unsigned()
                .checked_rem(b.cast_unsigned())
                .map(|r| Value::I64(r.cast_signed()))
                .ok_or(ArithError::DivideByZero),
            _ => Err(ArithError::Fatal(operand_type_error(
                inst, lhs, rhs, offset,
            ))),
        },
        Instruction::And => match (lhs, rhs) {
            (Value::I32(a), Value::I32(b)) => Ok(Value::I32(a & b)),
            (Value::I64(a), Value::I64(b)) => Ok(Value::I64(a & b)),
            _ => Err(ArithError::Fatal(operand_type_error(
                inst, lhs, rhs, offset,
            ))),
        },
        Instruction::Or => match (lhs, rhs) {
            (Value::I32(a), Value::I32(b)) => Ok(Value::I32(a | b)),
            (Value::I64(a), Value::I64(b)) => Ok(Value::I64(a | b)),
            _ => Err(ArithError::Fatal(operand_type_error(
                inst, lhs, rhs, offset,
            ))),
        },
        Instruction::Xor => match (lhs, rhs) {
            (Value::I32(a), Value::I32(b)) => Ok(Value::I32(a ^ b)),
            (Value::I64(a), Value::I64(b)) => Ok(Value::I64(a ^ b)),
            _ => Err(ArithError::Fatal(operand_type_error(
                inst, lhs, rhs, offset,
            ))),
        },
        Instruction::Shl => match (lhs, rhs) {
            (Value::I32(a), Value::I32(s)) => Ok(Value::I32(a.wrapping_shl(s.cast_unsigned()))),
            (Value::I64(a), Value::I32(s)) => Ok(Value::I64(a.wrapping_shl(s.cast_unsigned()))),
            (Value::I64(a), Value::I64(s)) => Ok(Value::I64(
                a.wrapping_shl(truncate_i64_to_i32(s).cast_unsigned()),
            )),
            _ => Err(ArithError::Fatal(operand_type_error(
                inst, lhs, rhs, offset,
            ))),
        },
        Instruction::Shr => match (lhs, rhs) {
            (Value::I32(a), Value::I32(s)) => Ok(Value::I32(a.wrapping_shr(s.cast_unsigned()))),
            (Value::I64(a), Value::I32(s)) => Ok(Value::I64(a.wrapping_shr(s.cast_unsigned()))),
            (Value::I64(a), Value::I64(s)) => Ok(Value::I64(
                a.wrapping_shr(truncate_i64_to_i32(s).cast_unsigned()),
            )),
            _ => Err(ArithError::Fatal(operand_type_error(
                inst, lhs, rhs, offset,
            ))),
        },
        Instruction::ShrUn => match (lhs, rhs) {
            (Value::I32(a), Value::I32(s)) => Ok(Value::I32(
                a.cast_unsigned()
                    .wrapping_shr(s.cast_unsigned())
                    .cast_signed(),
            )),
            (Value::I64(a), Value::I32(s)) => Ok(Value::I64(
                a.cast_unsigned()
                    .wrapping_shr(s.cast_unsigned())
                    .cast_signed(),
            )),
            (Value::I64(a), Value::I64(s)) => Ok(Value::I64(
                a.cast_unsigned()
                    .wrapping_shr(truncate_i64_to_i32(s).cast_unsigned())
                    .cast_signed(),
            )),
            _ => Err(ArithError::Fatal(operand_type_error(
                inst, lhs, rhs, offset,
            ))),
        },
        _ => Err(ArithError::Fatal(operand_type_error(
            inst, lhs, rhs, offset,
        ))),
    }
}

fn eval_comparison(inst: Instruction, lhs: Value, rhs: Value, offset: usize) -> Result<bool> {
    match inst {
        Instruction::Ceq => eval_equality(lhs, rhs, inst, offset),
        Instruction::Cgt => match (lhs, rhs) {
            (Value::I32(a), Value::I32(b)) => Ok(a > b),
            (Value::I64(a), Value::I64(b)) => Ok(a > b),
            _ => Err(operand_type_error(inst, lhs, rhs, offset)),
        },
        Instruction::CgtUn => match (lhs, rhs) {
            (Value::I32(a), Value::I32(b)) => Ok(a.cast_unsigned() > b.cast_unsigned()),
            (Value::I64(a), Value::I64(b)) => Ok(a.cast_unsigned() > b.cast_unsigned()),
            // ECMA-335 III.3.20: `cgt.un` is also emitted for `obj != null` (`ldnull; cgt.un`).
            (Value::ObjectRef(_), Value::Null) => Ok(true),
            (Value::Null, Value::Null | Value::ObjectRef(_)) => Ok(false),
            (Value::ObjectRef(a), Value::ObjectRef(b)) => Ok(a.order_key() > b.order_key()),
            _ => Err(operand_type_error(inst, lhs, rhs, offset)),
        },
        Instruction::Clt => match (lhs, rhs) {
            (Value::I32(a), Value::I32(b)) => Ok(a < b),
            (Value::I64(a), Value::I64(b)) => Ok(a < b),
            _ => Err(operand_type_error(inst, lhs, rhs, offset)),
        },
        Instruction::CltUn => match (lhs, rhs) {
            (Value::I32(a), Value::I32(b)) => Ok(a.cast_unsigned() < b.cast_unsigned()),
            (Value::I64(a), Value::I64(b)) => Ok(a.cast_unsigned() < b.cast_unsigned()),
            _ => Err(operand_type_error(inst, lhs, rhs, offset)),
        },
        _ => Err(operand_type_error(inst, lhs, rhs, offset)),
    }
}

fn eval_branch_condition(inst: Instruction, lhs: Value, rhs: Value, offset: usize) -> Result<bool> {
    match inst {
        Instruction::Beq(_) => eval_equality(lhs, rhs, inst, offset),
        Instruction::BneUn(_) => Ok(!eval_equality(lhs, rhs, inst, offset)?),
        Instruction::Bge(_) => match (lhs, rhs) {
            (Value::I32(a), Value::I32(b)) => Ok(a >= b),
            (Value::I64(a), Value::I64(b)) => Ok(a >= b),
            _ => Err(operand_type_error(inst, lhs, rhs, offset)),
        },
        Instruction::Bgt(_) => match (lhs, rhs) {
            (Value::I32(a), Value::I32(b)) => Ok(a > b),
            (Value::I64(a), Value::I64(b)) => Ok(a > b),
            _ => Err(operand_type_error(inst, lhs, rhs, offset)),
        },
        Instruction::Ble(_) => match (lhs, rhs) {
            (Value::I32(a), Value::I32(b)) => Ok(a <= b),
            (Value::I64(a), Value::I64(b)) => Ok(a <= b),
            _ => Err(operand_type_error(inst, lhs, rhs, offset)),
        },
        Instruction::Blt(_) => match (lhs, rhs) {
            (Value::I32(a), Value::I32(b)) => Ok(a < b),
            (Value::I64(a), Value::I64(b)) => Ok(a < b),
            _ => Err(operand_type_error(inst, lhs, rhs, offset)),
        },
        Instruction::BgeUn(_) => match (lhs, rhs) {
            (Value::I32(a), Value::I32(b)) => Ok(a.cast_unsigned() >= b.cast_unsigned()),
            (Value::I64(a), Value::I64(b)) => Ok(a.cast_unsigned() >= b.cast_unsigned()),
            _ => Err(operand_type_error(inst, lhs, rhs, offset)),
        },
        Instruction::BgtUn(_) => match (lhs, rhs) {
            (Value::I32(a), Value::I32(b)) => Ok(a.cast_unsigned() > b.cast_unsigned()),
            (Value::I64(a), Value::I64(b)) => Ok(a.cast_unsigned() > b.cast_unsigned()),
            _ => Err(operand_type_error(inst, lhs, rhs, offset)),
        },
        Instruction::BleUn(_) => match (lhs, rhs) {
            (Value::I32(a), Value::I32(b)) => Ok(a.cast_unsigned() <= b.cast_unsigned()),
            (Value::I64(a), Value::I64(b)) => Ok(a.cast_unsigned() <= b.cast_unsigned()),
            _ => Err(operand_type_error(inst, lhs, rhs, offset)),
        },
        Instruction::BltUn(_) => match (lhs, rhs) {
            (Value::I32(a), Value::I32(b)) => Ok(a.cast_unsigned() < b.cast_unsigned()),
            (Value::I64(a), Value::I64(b)) => Ok(a.cast_unsigned() < b.cast_unsigned()),
            _ => Err(operand_type_error(inst, lhs, rhs, offset)),
        },
        _ => Err(operand_type_error(inst, lhs, rhs, offset)),
    }
}

fn eval_equality(lhs: Value, rhs: Value, inst: Instruction, offset: usize) -> Result<bool> {
    match (lhs, rhs) {
        (Value::I32(a), Value::I32(b)) => Ok(a == b),
        (Value::I64(a), Value::I64(b)) => Ok(a == b),
        (Value::Null, Value::Null) => Ok(true),
        (Value::ObjectRef(a), Value::ObjectRef(b)) => Ok(a == b),
        (Value::Null, Value::ObjectRef(_)) | (Value::ObjectRef(_), Value::Null) => Ok(false),
        _ => Err(operand_type_error(inst, lhs, rhs, offset)),
    }
}

fn eval_conversion(inst: Instruction, value: Value, offset: usize) -> Result<Value> {
    match (inst, value) {
        (Instruction::ConvI1, Value::I32(v)) => {
            let b = v.to_le_bytes()[0];
            Ok(Value::I32(i32::from(i8::from_le_bytes([b]))))
        }
        (Instruction::ConvI1, Value::I64(v)) => {
            let b = v.to_le_bytes()[0];
            Ok(Value::I32(i32::from(i8::from_le_bytes([b]))))
        }
        (Instruction::ConvU1, Value::I32(v)) => Ok(Value::I32(v & 0xFF)),
        (Instruction::ConvU1, Value::I64(v)) => Ok(Value::I32(truncate_i64_to_i32(v) & 0xFF)),
        (Instruction::ConvI2, Value::I32(v)) => {
            let b = v.to_le_bytes();
            Ok(Value::I32(i32::from(i16::from_le_bytes([b[0], b[1]]))))
        }
        (Instruction::ConvI2, Value::I64(v)) => {
            let b = v.to_le_bytes();
            Ok(Value::I32(i32::from(i16::from_le_bytes([b[0], b[1]]))))
        }
        (Instruction::ConvU2, Value::I32(v)) => Ok(Value::I32(v & 0xFFFF)),
        (Instruction::ConvU2, Value::I64(v)) => Ok(Value::I32(truncate_i64_to_i32(v) & 0xFFFF)),
        (Instruction::ConvI4 | Instruction::ConvU4, Value::I32(v)) => Ok(Value::I32(v)),
        (Instruction::ConvI4 | Instruction::ConvU4, Value::I64(v)) => {
            Ok(Value::I32(truncate_i64_to_i32(v)))
        }
        // ECMA-335 Table III.8: conv.i8 / conv.i sign-extend int32 -> int64.
        (Instruction::ConvI8 | Instruction::ConvI, Value::I32(v)) => Ok(Value::I64(i64::from(v))),
        (
            Instruction::ConvI8 | Instruction::ConvU8 | Instruction::ConvI | Instruction::ConvU,
            Value::I64(v),
        ) => Ok(Value::I64(v)),
        // ECMA-335 Table III.8: conv.u8 / conv.u zero-extend int32 -> uint64 (pushed as int64 bits).
        (Instruction::ConvU8 | Instruction::ConvU, Value::I32(v)) => {
            Ok(Value::I64(u64::from(v.cast_unsigned()).cast_signed()))
        }
        _ => Err(ForgeError::runtime(
            524,
            format!("invalid operand {value} for conversion `{inst}`"),
        )
        .with_context(format!("offset=0x{offset:04X}"))),
    }
}

fn operand_type_error(inst: Instruction, lhs: Value, rhs: Value, offset: usize) -> ForgeError {
    ForgeError::runtime(
        521,
        format!("incompatible stack operands ({lhs}, {rhs}) for `{inst}`"),
    )
    .with_context(format!("offset=0x{offset:04X}"))
}

fn convert_values_to_jit(args: &[Value]) -> Option<Vec<JitValue>> {
    if args.len() > 6 {
        return None;
    }
    let mut out = Vec::with_capacity(args.len());
    for arg in args {
        match *arg {
            Value::I32(v) => out.push(JitValue::I32(v)),
            Value::I64(v) => out.push(JitValue::I64(v)),
            Value::ObjectRef(r) => out.push(JitValue::GcRef(Some(r))),
            Value::Null => out.push(JitValue::GcRef(None)),
            _ => return None,
        }
    }
    Some(out)
}

const fn value_from_jit(val: JitValue) -> Value {
    match val {
        JitValue::I32(v) => Value::I32(v),
        JitValue::I64(v) => Value::I64(v),
        JitValue::GcRef(Some(r)) => Value::ObjectRef(r),
        JitValue::GcRef(None) => Value::Null,
    }
}
