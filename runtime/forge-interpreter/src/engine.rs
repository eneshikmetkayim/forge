//! Core `ECMA-335` Partition I & III stack-based `CIL` interpreter engine integrated with
//! `forge-gc` (non-moving precise mark-sweep GC) and `forge-cts` (CTS types, field layout,
//! `VTable` dispatch, and static storage with `.cctor`).

use std::collections::{BTreeMap, HashMap};

use forge_cil::{CilDecoder, DecodedInstruction, Instruction};
use forge_cts::{ObjectIntrinsic, StaticStorage, TypeTable, VTableTarget};
use forge_foundation::{ForgeError, Result};
use forge_gc::{
    ArrayElementKind, GcCycleReport, GcHeap, GcRef, GcStats, HeapObject, ManagedValue, TypeId,
};
use forge_metadata::{ElementType, LocalVarSig, Metadata, MetadataToken, MethodSig, TableId};
use forge_pe::PeImage;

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
}

#[derive(Debug, Clone)]
struct CompiledMethod {
    token: MetadataToken,
    name: String,
    signature: MethodSig,
    max_stack: usize,
    local_defaults: Vec<Value>,
    instructions: Vec<CompiledInstruction>,
}

/// Clean-room `ECMA-335` stack-based `CIL` reference interpreter operating over a parsed
/// [`PeImage`], [`Metadata`], [`TypeTable`], [`StaticStorage`], and [`GcHeap`].
#[derive(Debug)]
pub struct Interpreter<'a, H: HostIo> {
    pe: &'a PeImage<'a>,
    metadata: &'a Metadata<'a>,
    config: ExecutionConfig,
    types: TypeTable,
    statics: StaticStorage,
    heap: GcHeap,
    host_io: H,
    interned_strings: HashMap<MetadataToken, GcRef>,
    method_cache: HashMap<MetadataToken, CompiledMethod>,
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
        let statics = StaticStorage::from_type_table(&types);
        Ok(Self {
            pe,
            metadata,
            config,
            types,
            statics,
            heap,
            host_io,
            interned_strings: HashMap::new(),
            method_cache: HashMap::new(),
        })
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
        roots.extend_from_slice(extra_roots);
        self.heap.collect(&roots)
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
        if self.config.max_call_depth == 0 {
            return Err(ForgeError::runtime(
                514,
                "maximum call depth is zero; cannot enter initial method frame",
            )
            .with_context(format!("token={method_token}")));
        }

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

            // Advance PC optimistically; branch/cctor-rewind/call/ret update it explicitly.
            if let Some(frame) = call_stack.last_mut() {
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
        self.statics.collect_roots(&mut roots);
        roots.extend(self.interned_strings.values().copied());
        roots.extend_from_slice(extra_roots);
        let _ = self.heap.collect(&roots)?;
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
            Instruction::StLoc(idx) => {
                let frame = current_frame_mut(call_stack)?;
                let val = frame.pop()?;
                frame.store_local(idx, val)?;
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
                let frame = current_frame_mut(call_stack)?;
                let rhs = frame.pop()?;
                let lhs = frame.pop()?;
                let result = eval_binary_arithmetic(inst, lhs, rhs, offset)?;
                frame.push(result)?;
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
            Instruction::Call(token) => {
                self.execute_call(call_stack, caller_pc, token, offset)?;
            }
            Instruction::CallVirt(token) => {
                self.execute_callvirt(call_stack, token, offset)?;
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
            Instruction::StFld(token) => {
                self.execute_stfld(call_stack, token, offset)?;
            }
            Instruction::LdSFld(token) => {
                self.execute_ldsfld(call_stack, caller_pc, token, offset)?;
            }
            Instruction::StSFld(token) => {
                self.execute_stsfld(call_stack, caller_pc, token, offset)?;
            }
            Instruction::NewArr(token) => {
                self.execute_newarr(call_stack, token, offset)?;
            }
            Instruction::LdLen => {
                let frame = current_frame_mut(call_stack)?;
                let arr_val = frame.pop()?;
                let arr_ref = arr_val.expect_non_null_ref("ldlen")?;
                let (_, len) = self.heap.array_info(arr_ref)?;
                let len_i32 = i32::try_from(len).map_err(|_| {
                    ForgeError::runtime(541, "array length exceeds int32 range")
                        .with_context(format!("offset=0x{offset:04X}"))
                })?;
                frame.push(Value::I32(len_i32))?;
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

                if self.trigger_cctor_if_needed(call_stack, caller_pc, type_id, None)? {
                    return Ok(());
                }

                // Precise GC safepoint before popping constructor arguments from caller stack.
                self.maybe_collect_garbage(call_stack, &[])?;

                if call_stack.len() >= self.config.max_call_depth {
                    return Err(ForgeError::runtime(
                        514,
                        format!(
                            "maximum call depth ({}) exceeded invoking constructor {token}",
                            self.config.max_call_depth
                        ),
                    )
                    .with_context(format!("offset=0x{offset:04X}, target={token}")));
                }

                let param_count = {
                    let callee = self.ensure_compiled(token)?;
                    if !callee.signature.has_this {
                        return Err(ForgeError::runtime(
                            532,
                            format!(
                                "newobj target {} must be an instance constructor",
                                callee.name
                            ),
                        )
                        .with_context(format!("token={token}, offset=0x{offset:04X}")));
                    }
                    if callee.signature.generic_param_count > 0 {
                        return Err(ForgeError::runtime(
                            533,
                            format!(
                                "generic constructors are not yet supported: {}",
                                callee.name
                            ),
                        )
                        .with_context(format!("token={token}, offset=0x{offset:04X}")));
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

                // Push the allocated reference onto the caller's stack now; `.ctor` returns void,
                // leaving `Value::ObjectRef(obj_ref)` on top of the caller's stack upon `ret`.
                current_frame_mut(call_stack)?.push(Value::ObjectRef(obj_ref))?;

                let mut ctor_args = Vec::with_capacity(param_count + 1);
                ctor_args.push(Value::ObjectRef(obj_ref));
                ctor_args.extend(popped_args);

                let ctor_frame = self.prepare_frame(token, ctor_args)?;
                call_stack.push(ctor_frame);
                Ok(())
            }
            Some(TableId::MemberRef) => {
                let member_ref = self.metadata.member_ref(token.row_index())?;
                let sig = MethodSig::parse(member_ref.signature)?;
                if member_ref.class.table() == Some(TableId::TypeRef) {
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
                    return Err(ForgeError::runtime(
                        531,
                        format!(
                            "unsupported external newobj target: {}.{}::{} (params={:?})",
                            tr.type_namespace, tr.type_name, member_ref.name, sig.params
                        ),
                    )
                    .with_context(format!("token={token}, offset=0x{offset:04X}")));
                }
                Err(ForgeError::runtime(
                    531,
                    format!(
                        "unsupported newobj MemberRef parent table for `{}` (parent token {})",
                        member_ref.name, member_ref.class
                    ),
                )
                .with_context(format!("token={token}, offset=0x{offset:04X}")))
            }
            _ => Err(ForgeError::runtime(
                530,
                format!("unsupported newobj target metadata token {token}"),
            )
            .with_context(format!("offset=0x{offset:04X}, token={token}"))),
        }
    }

    fn execute_ldfld(
        &self,
        call_stack: &mut [CallFrame],
        token: MetadataToken,
        offset: usize,
    ) -> Result<()> {
        let field = self.types.field_by_token(token)?;
        if field.is_static {
            return Err(ForgeError::runtime(
                544,
                format!("ldfld cannot read static field `{}`", field.name),
            )
            .with_context(format!("token={token}, offset=0x{offset:04X}")));
        }
        let frame = current_frame_mut(call_stack)?;
        let obj_val = frame.pop()?;
        let obj_ref = obj_val.expect_non_null_ref("ldfld")?;
        let runtime_type = self.heap.object_type_id(obj_ref)?;
        if !self.types.is_subtype_of(runtime_type, field.owner_type_id) {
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
        frame.push(Value::from_managed(mv))
    }

    fn execute_stfld(
        &mut self,
        call_stack: &mut [CallFrame],
        token: MetadataToken,
        offset: usize,
    ) -> Result<()> {
        let field = self.types.field_by_token(token)?.clone();
        if field.is_static {
            return Err(ForgeError::runtime(
                544,
                format!("stfld cannot write static field `{}`", field.name),
            )
            .with_context(format!("token={token}, offset=0x{offset:04X}")));
        }
        let frame = current_frame_mut(call_stack)?;
        let val = frame.pop()?;
        let obj_val = frame.pop()?;
        let obj_ref = obj_val.expect_non_null_ref("stfld")?;
        let runtime_type = self.heap.object_type_id(obj_ref)?;
        if !self.types.is_subtype_of(runtime_type, field.owner_type_id) {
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

    fn execute_ldsfld(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        caller_pc: usize,
        token: MetadataToken,
        offset: usize,
    ) -> Result<()> {
        let field = self.types.field_by_token(token)?.clone();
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
        let field = self.types.field_by_token(token)?.clone();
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
        &self,
        call_stack: &mut [CallFrame],
        token: MetadataToken,
        throw_on_failure: bool,
        offset: usize,
    ) -> Result<()> {
        let frame = current_frame_mut(call_stack)?;
        let val = frame.pop()?;
        match val {
            Value::Null => frame.push(Value::Null),
            Value::ObjectRef(obj_ref) => {
                let runtime_type = self.heap.object_type_id(obj_ref)?;
                let target_type = self.types.resolve_type_token(token, self.metadata)?;
                if self.types.is_subtype_of(runtime_type, target_type) {
                    frame.push(Value::ObjectRef(obj_ref))
                } else if throw_on_failure {
                    let from_name = self
                        .types
                        .get(runtime_type)
                        .map_or("unknown", |d| d.full_name.as_str());
                    let to_name = self
                        .types
                        .get(target_type)
                        .map_or("unknown", |d| d.full_name.as_str());
                    Err(ForgeError::runtime(
                        545,
                        format!(
                            "System.InvalidCastException: cannot cast `{from_name}` to `{to_name}`"
                        ),
                    )
                    .with_context(format!("token={token}, offset=0x{offset:04X}")))
                } else {
                    frame.push(Value::Null)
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
        call_stack: &mut [CallFrame],
        token: MetadataToken,
        offset: usize,
    ) -> Result<()> {
        self.maybe_collect_garbage(call_stack, &[])?;

        let len_val = current_frame_mut(call_stack)?.pop()?;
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
            return Err(ForgeError::runtime(
                541,
                format!("System.OverflowException: negative array length ({len_i64})"),
            )
            .with_context(format!("offset=0x{offset:04X}, token={token}")));
        }
        let len = usize::try_from(len_i64).map_err(|_| {
            ForgeError::runtime(
                541,
                format!("System.OverflowException: array length {len_i64} exceeds usize"),
            )
            .with_context(format!("offset=0x{offset:04X}"))
        })?;
        if len > MAX_ARRAY_LENGTH {
            return Err(ForgeError::runtime(
                541,
                format!("array length {len} exceeds configured runtime limit ({MAX_ARRAY_LENGTH})"),
            )
            .with_context(format!("offset=0x{offset:04X}")));
        }

        let elem_kind = self.resolve_array_element_kind(token, offset)?;
        let arr_ref = self.heap.alloc_array(elem_kind, len)?;
        current_frame_mut(call_stack)?.push(Value::ObjectRef(arr_ref))
    }

    fn resolve_array_element_kind(
        &self,
        token: MetadataToken,
        offset: usize,
    ) -> Result<ArrayElementKind> {
        match token.table() {
            Some(TableId::TypeDef) => {
                let desc = self.types.resolve_type_def(token)?;
                Ok(ArrayElementKind::Object(desc.id))
            }
            Some(TableId::TypeRef) => {
                let tr = self.metadata.type_ref(token.row_index())?;
                match (tr.type_namespace, tr.type_name) {
                    ("System", "Boolean") => Ok(ArrayElementKind::Bool),
                    (
                        "System",
                        "SByte" | "Byte" | "Int16" | "UInt16" | "Char" | "Int32" | "UInt32",
                    ) => Ok(ArrayElementKind::I32),
                    ("System", "Int64" | "UInt64" | "IntPtr" | "UIntPtr") => {
                        Ok(ArrayElementKind::I64)
                    }
                    ("System", "String") => Ok(ArrayElementKind::String),
                    ("System", "Object") => Ok(ArrayElementKind::Object(TypeId::OBJECT)),
                    _ => {
                        let resolved = self.types.resolve_type_token(token, self.metadata)?;
                        Ok(ArrayElementKind::Object(resolved))
                    }
                }
            }
            Some(TableId::TypeSpec) => Ok(ArrayElementKind::Object(TypeId::ARRAY)),
            _ => Err(ForgeError::runtime(
                546,
                format!("unsupported newarr element type token {token}"),
            )
            .with_context(format!("offset=0x{offset:04X}"))),
        }
    }

    fn execute_ldelem(
        &self,
        call_stack: &mut [CallFrame],
        inst: Instruction,
        offset: usize,
    ) -> Result<()> {
        let frame = current_frame_mut(call_stack)?;
        let idx_val = frame.pop()?;
        let arr_val = frame.pop()?;
        let arr_ref = arr_val.expect_non_null_ref(&inst.to_string())?;
        let idx = extract_array_index(idx_val, offset)?;
        let (elem_kind, mv) = self.heap.get_array_element(arr_ref, idx)?;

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
        frame.push(value)
    }

    #[allow(clippy::too_many_lines)]
    fn execute_stelem(
        &mut self,
        call_stack: &mut [CallFrame],
        inst: Instruction,
        offset: usize,
    ) -> Result<()> {
        let frame = current_frame_mut(call_stack)?;
        let val = frame.pop()?;
        let idx_val = frame.pop()?;
        let arr_val = frame.pop()?;
        let arr_ref = arr_val.expect_non_null_ref(&inst.to_string())?;
        let idx = extract_array_index(idx_val, offset)?;
        let (elem_kind, _) = self.heap.array_info(arr_ref)?;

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
                        if !self.types.is_subtype_of(child_type, expected_type) {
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

    fn execute_call(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        caller_pc: usize,
        token: MetadataToken,
        offset: usize,
    ) -> Result<()> {
        match token.table() {
            Some(TableId::MethodDef) => {
                let (has_this, param_count) = {
                    let callee = self.ensure_compiled(token)?;
                    if callee.signature.generic_param_count > 0 {
                        return Err(ForgeError::runtime(
                            533,
                            format!(
                                "generic method calls are not yet supported: {}",
                                callee.name
                            ),
                        )
                        .with_context(format!("token={token}, offset=0x{offset:04X}")));
                    }
                    (callee.signature.has_this, callee.signature.params.len())
                };

                if !has_this
                    && let Some(owner_type) = self.types.method_owner(token)
                    && self.trigger_cctor_if_needed(
                        call_stack,
                        caller_pc,
                        owner_type,
                        Some(token),
                    )?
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

                let new_frame = self.prepare_frame(token, args)?;
                call_stack.push(new_frame);
                Ok(())
            }
            Some(TableId::MemberRef) => self.invoke_member_ref(call_stack, token, false, offset),
            _ => Err(ForgeError::runtime(
                530,
                format!("unsupported call target metadata token {token}"),
            )
            .with_context(format!("offset=0x{offset:04X}, token={token}"))),
        }
    }

    fn execute_callvirt(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        token: MetadataToken,
        offset: usize,
    ) -> Result<()> {
        match token.table() {
            Some(TableId::MethodDef) => {
                let param_count = {
                    let declared = self.ensure_compiled(token)?;
                    if !declared.signature.has_this {
                        return Err(ForgeError::runtime(
                            532,
                            format!("callvirt cannot target static method {}", declared.name),
                        )
                        .with_context(format!("token={token}, offset=0x{offset:04X}")));
                    }
                    if declared.signature.generic_param_count > 0 {
                        return Err(ForgeError::runtime(
                            533,
                            format!(
                                "generic virtual calls are not yet supported: {}",
                                declared.name
                            ),
                        )
                        .with_context(format!("token={token}, offset=0x{offset:04X}")));
                    }
                    declared.signature.params.len()
                };

                let total_args = param_count + 1;
                let mut args = Vec::with_capacity(total_args);
                {
                    let caller = current_frame_mut(call_stack)?;
                    for _ in 0..total_args {
                        args.push(caller.pop()?);
                    }
                }
                args.reverse();

                let receiver_ref = args[0].expect_non_null_ref("callvirt")?;
                let runtime_type = self.heap.object_type_id(receiver_ref)?;
                let target = self.types.resolve_virtual_call(runtime_type, token)?;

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
                        let new_frame = self.prepare_frame(resolved_token, args)?;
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
            Some(TableId::MemberRef) => self.invoke_member_ref(call_stack, token, true, offset),
            _ => Err(ForgeError::runtime(
                530,
                format!("unsupported callvirt target metadata token {token}"),
            )
            .with_context(format!("offset=0x{offset:04X}, token={token}"))),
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
        call_stack: &[CallFrame],
        receiver: GcRef,
    ) -> Result<GcRef> {
        let display_name = match self.heap.get(receiver)? {
            HeapObject::String(_) => return Ok(receiver),
            HeapObject::Instance { type_id, .. } => self.types.get(*type_id)?.full_name.clone(),
            HeapObject::Array { element_kind, .. } => match element_kind {
                ArrayElementKind::Bool => String::from("System.Boolean[]"),
                ArrayElementKind::I32 => String::from("System.Int32[]"),
                ArrayElementKind::I64 => String::from("System.Int64[]"),
                ArrayElementKind::String => String::from("System.String[]"),
                ArrayElementKind::Object(ty) => {
                    let elem_name = self
                        .types
                        .get(*ty)
                        .map_or("System.Object", |d| d.full_name.as_str());
                    format!("{elem_name}[]")
                }
            },
        };
        self.maybe_collect_garbage(call_stack, &[receiver])?;
        self.heap.alloc_string(display_name)
    }

    fn execute_ret(&mut self, call_stack: &mut Vec<CallFrame>) -> Result<StepOutcome> {
        let mut frame = call_stack.pop().ok_or_else(|| {
            ForgeError::runtime(515, "interpreter internal error: empty call stack on ret")
        })?;
        let compiled = self.compiled_method(frame.method_token())?;
        let is_void = compiled.signature.return_type == ElementType::Void;

        let return_value = if is_void {
            if frame.stack_depth() != 0 {
                return Err(ForgeError::runtime(
                    516,
                    format!(
                        "void method {} returned with {} leftover stack value(s)",
                        compiled.name,
                        frame.stack_depth()
                    ),
                )
                .with_context(format!("token={}", compiled.token)));
            }
            None
        } else {
            let value = frame.pop()?;
            if !value.is_compatible_with(&compiled.signature.return_type) {
                return Err(ForgeError::runtime(
                    519,
                    format!(
                        "method {} return value {value} does not match signature {:?}",
                        compiled.name, compiled.signature.return_type
                    ),
                )
                .with_context(format!("token={}", compiled.token)));
            }
            if frame.stack_depth() != 0 {
                return Err(ForgeError::runtime(
                    516,
                    format!(
                        "method {} returned with {} extra stack value(s)",
                        compiled.name,
                        frame.stack_depth()
                    ),
                )
                .with_context(format!("token={}", compiled.token)));
            }
            Some(value)
        };

        match frame.completion() {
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
        token: MetadataToken,
        is_virtual: bool,
        offset: usize,
    ) -> Result<()> {
        let member_ref = self.metadata.member_ref(token.row_index())?;
        let sig = MethodSig::parse(member_ref.signature)?;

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

        // Instance MemberRef intrinsics (`System.Object`, `System.String`).
        if sig.has_this && sig.generic_param_count == 0 {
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
                ("System", "Object", "ToString", [], ElementType::String) => {
                    let this_val = current_frame_mut(call_stack)?.pop()?;
                    let this_ref = this_val.expect_non_null_ref("System.Object::ToString")?;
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
                                let frame = self.prepare_frame(
                                    override_tok,
                                    vec![Value::ObjectRef(this_ref)],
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
                    let (this_val, other_val) = {
                        let caller = current_frame_mut(call_stack)?;
                        let other = caller.pop()?;
                        let this = caller.pop()?;
                        (this, other)
                    };
                    let this_ref = this_val.expect_non_null_ref("System.Object::Equals")?;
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
                    let this_val = current_frame_mut(call_stack)?.pop()?;
                    let this_ref = this_val.expect_non_null_ref("System.Object::GetHashCode")?;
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
                ("System", "String", "get_Length", [], ElementType::I4) => {
                    let this_val = current_frame_mut(call_stack)?.pop()?;
                    let this_ref = this_val.expect_non_null_ref("System.String::get_Length")?;
                    let utf16_len = self.heap.get_string(this_ref)?.encode_utf16().count();
                    let len_i32 = i32::try_from(utf16_len)
                        .map_err(|_| ForgeError::runtime(541, "string length exceeds int32"))?;
                    current_frame_mut(call_stack)?.push(Value::I32(len_i32))?;
                    return Ok(());
                }
                ("System", "String", "Equals", [ElementType::String], ElementType::Boolean) => {
                    let (this_val, other_val) = {
                        let caller = current_frame_mut(call_stack)?;
                        let other = caller.pop()?;
                        let this = caller.pop()?;
                        (this, other)
                    };
                    let this_ref = this_val.expect_non_null_ref("System.String::Equals")?;
                    let lhs = self.heap.get_string(this_ref)?;
                    let eq = match other_val {
                        Value::Null => false,
                        Value::ObjectRef(other_ref) => lhs == self.heap.get_string(other_ref)?,
                        other => {
                            return Err(ForgeError::runtime(
                                509,
                                format!(
                                    "expected string or null for String::Equals, found {other}"
                                ),
                            ));
                        }
                    };
                    current_frame_mut(call_stack)?.push(Value::I32(i32::from(eq)))?;
                    return Ok(());
                }
                _ => {}
            }
        }

        // Static MemberRef intrinsics (`System.Console`, `System.String`).
        if !sig.has_this && sig.generic_param_count == 0 {
            match (
                type_ref.type_namespace,
                type_ref.type_name,
                member_ref.name,
                sig.params.as_slice(),
                &sig.return_type,
            ) {
                ("System", "Console", "WriteLine", [], ElementType::Void) => {
                    self.host_io.write_stdout_line("")?;
                    return Ok(());
                }
                ("System", "Console", "WriteLine", [ElementType::String], ElementType::Void) => {
                    let arg = current_frame_mut(call_stack)?.pop()?;
                    let text = self.extract_string_or_empty(arg, "System.Console::WriteLine")?;
                    self.host_io.write_stdout_line(&text)?;
                    return Ok(());
                }
                ("System", "Console", "WriteLine", [ElementType::Object], ElementType::Void) => {
                    let arg = current_frame_mut(call_stack)?.pop()?;
                    return self.console_write_object(call_stack, arg, true);
                }
                ("System", "Console", "WriteLine", [ElementType::I4], ElementType::Void) => {
                    let val = current_frame_mut(call_stack)?
                        .pop()?
                        .expect_i32("System.Console::WriteLine(int32)")?;
                    self.host_io.write_stdout_line(&val.to_string())?;
                    return Ok(());
                }
                ("System", "Console", "WriteLine", [ElementType::U4], ElementType::Void) => {
                    let val = current_frame_mut(call_stack)?
                        .pop()?
                        .expect_i32("System.Console::WriteLine(uint32)")?;
                    self.host_io
                        .write_stdout_line(&val.cast_unsigned().to_string())?;
                    return Ok(());
                }
                ("System", "Console", "WriteLine", [ElementType::I8], ElementType::Void) => {
                    let val = current_frame_mut(call_stack)?
                        .pop()?
                        .expect_i64("System.Console::WriteLine(int64)")?;
                    self.host_io.write_stdout_line(&val.to_string())?;
                    return Ok(());
                }
                ("System", "Console", "WriteLine", [ElementType::U8], ElementType::Void) => {
                    let val = current_frame_mut(call_stack)?
                        .pop()?
                        .expect_i64("System.Console::WriteLine(uint64)")?;
                    self.host_io
                        .write_stdout_line(&val.cast_unsigned().to_string())?;
                    return Ok(());
                }
                ("System", "Console", "WriteLine", [ElementType::Boolean], ElementType::Void) => {
                    let val = current_frame_mut(call_stack)?
                        .pop()?
                        .expect_i32("System.Console::WriteLine(bool)")?;
                    let text = if val != 0 { "True" } else { "False" };
                    self.host_io.write_stdout_line(text)?;
                    return Ok(());
                }
                ("System", "Console", "Write", [ElementType::String], ElementType::Void) => {
                    let arg = current_frame_mut(call_stack)?.pop()?;
                    let text = self.extract_string_or_empty(arg, "System.Console::Write")?;
                    self.host_io.write_stdout(&text)?;
                    return Ok(());
                }
                ("System", "Console", "Write", [ElementType::Object], ElementType::Void) => {
                    let arg = current_frame_mut(call_stack)?.pop()?;
                    return self.console_write_object(call_stack, arg, false);
                }
                ("System", "Console", "Write", [ElementType::I4], ElementType::Void) => {
                    let val = current_frame_mut(call_stack)?
                        .pop()?
                        .expect_i32("System.Console::Write(int32)")?;
                    self.host_io.write_stdout(&val.to_string())?;
                    return Ok(());
                }
                ("System", "Console", "Write", [ElementType::U4], ElementType::Void) => {
                    let val = current_frame_mut(call_stack)?
                        .pop()?
                        .expect_i32("System.Console::Write(uint32)")?;
                    self.host_io
                        .write_stdout(&val.cast_unsigned().to_string())?;
                    return Ok(());
                }
                ("System", "Console", "Write", [ElementType::I8], ElementType::Void) => {
                    let val = current_frame_mut(call_stack)?
                        .pop()?
                        .expect_i64("System.Console::Write(int64)")?;
                    self.host_io.write_stdout(&val.to_string())?;
                    return Ok(());
                }
                ("System", "Console", "Write", [ElementType::U8], ElementType::Void) => {
                    let val = current_frame_mut(call_stack)?
                        .pop()?
                        .expect_i64("System.Console::Write(uint64)")?;
                    self.host_io
                        .write_stdout(&val.cast_unsigned().to_string())?;
                    return Ok(());
                }
                ("System", "Console", "Write", [ElementType::Boolean], ElementType::Void) => {
                    let val = current_frame_mut(call_stack)?
                        .pop()?
                        .expect_i32("System.Console::Write(bool)")?;
                    let text = if val != 0 { "True" } else { "False" };
                    self.host_io.write_stdout(text)?;
                    return Ok(());
                }
                (
                    "System",
                    "String",
                    "op_Equality" | "op_Inequality",
                    [ElementType::String, ElementType::String],
                    ElementType::Boolean,
                ) => {
                    let (lhs_val, rhs_val) = {
                        let caller = current_frame_mut(call_stack)?;
                        let rhs = caller.pop()?;
                        let lhs = caller.pop()?;
                        (lhs, rhs)
                    };
                    let eq = match (lhs_val, rhs_val) {
                        (Value::Null, Value::Null) => true,
                        (Value::ObjectRef(a), Value::ObjectRef(b)) => {
                            self.heap.get_string(a)? == self.heap.get_string(b)?
                        }
                        (Value::Null, Value::ObjectRef(_)) | (Value::ObjectRef(_), Value::Null) => {
                            false
                        }
                        _ => {
                            return Err(ForgeError::runtime(
                                509,
                                format!(
                                    "expected strings for System.String::{}, found ({lhs_val}, {rhs_val})",
                                    member_ref.name
                                ),
                            ));
                        }
                    };
                    let result = if member_ref.name == "op_Inequality" {
                        !eq
                    } else {
                        eq
                    };
                    current_frame_mut(call_stack)?.push(Value::I32(i32::from(result)))?;
                    return Ok(());
                }
                (
                    "System",
                    "String",
                    "Concat",
                    [ElementType::String, ElementType::String],
                    ElementType::String,
                ) => {
                    self.maybe_collect_garbage(call_stack, &[])?;
                    let (lhs_val, rhs_val) = {
                        let caller = current_frame_mut(call_stack)?;
                        let rhs = caller.pop()?;
                        let lhs = caller.pop()?;
                        (lhs, rhs)
                    };
                    let lhs = self.extract_string_or_empty(lhs_val, "System.String::Concat")?;
                    let rhs = self.extract_string_or_empty(rhs_val, "System.String::Concat")?;
                    let mut combined = String::with_capacity(lhs.len() + rhs.len());
                    combined.push_str(&lhs);
                    combined.push_str(&rhs);
                    let id = self.heap.alloc_string(combined)?;
                    current_frame_mut(call_stack)?.push(Value::ObjectRef(id))?;
                    return Ok(());
                }
                (
                    "System",
                    "String",
                    "Concat",
                    [
                        ElementType::String,
                        ElementType::String,
                        ElementType::String,
                    ],
                    ElementType::String,
                ) => {
                    self.maybe_collect_garbage(call_stack, &[])?;
                    let (s1_val, s2_val, s3_val) = {
                        let caller = current_frame_mut(call_stack)?;
                        let s3 = caller.pop()?;
                        let s2 = caller.pop()?;
                        let s1 = caller.pop()?;
                        (s1, s2, s3)
                    };
                    let s1 = self.extract_string_or_empty(s1_val, "System.String::Concat")?;
                    let s2 = self.extract_string_or_empty(s2_val, "System.String::Concat")?;
                    let s3 = self.extract_string_or_empty(s3_val, "System.String::Concat")?;
                    let mut combined = String::with_capacity(s1.len() + s2.len() + s3.len());
                    combined.push_str(&s1);
                    combined.push_str(&s2);
                    combined.push_str(&s3);
                    let id = self.heap.alloc_string(combined)?;
                    current_frame_mut(call_stack)?.push(Value::ObjectRef(id))?;
                    return Ok(());
                }
                (
                    "System",
                    "String",
                    "Concat",
                    [
                        ElementType::String,
                        ElementType::String,
                        ElementType::String,
                        ElementType::String,
                    ],
                    ElementType::String,
                ) => {
                    self.maybe_collect_garbage(call_stack, &[])?;
                    let (s1_val, s2_val, s3_val, s4_val) = {
                        let caller = current_frame_mut(call_stack)?;
                        let s4 = caller.pop()?;
                        let s3 = caller.pop()?;
                        let s2 = caller.pop()?;
                        let s1 = caller.pop()?;
                        (s1, s2, s3, s4)
                    };
                    let s1 = self.extract_string_or_empty(s1_val, "System.String::Concat")?;
                    let s2 = self.extract_string_or_empty(s2_val, "System.String::Concat")?;
                    let s3 = self.extract_string_or_empty(s3_val, "System.String::Concat")?;
                    let s4 = self.extract_string_or_empty(s4_val, "System.String::Concat")?;
                    let mut combined =
                        String::with_capacity(s1.len() + s2.len() + s3.len() + s4.len());
                    combined.push_str(&s1);
                    combined.push_str(&s2);
                    combined.push_str(&s3);
                    combined.push_str(&s4);
                    let id = self.heap.alloc_string(combined)?;
                    current_frame_mut(call_stack)?.push(Value::ObjectRef(id))?;
                    return Ok(());
                }
                (
                    "System",
                    "String",
                    "Concat",
                    [ElementType::SzArray(inner)],
                    ElementType::String,
                ) if **inner == ElementType::String => {
                    self.maybe_collect_garbage(call_stack, &[])?;
                    let arr_val = current_frame_mut(call_stack)?.pop()?;
                    let mut combined = String::new();
                    if let Value::ObjectRef(arr_ref) = arr_val {
                        let (_, len) = self.heap.array_info(arr_ref)?;
                        for idx in 0..len {
                            let (_, elem) = self.heap.get_array_element(arr_ref, idx)?;
                            if let ManagedValue::Object(str_ref) = elem {
                                combined.push_str(self.heap.get_string(str_ref)?);
                            }
                        }
                    }
                    let id = self.heap.alloc_string(combined)?;
                    current_frame_mut(call_stack)?.push(Value::ObjectRef(id))?;
                    return Ok(());
                }
                _ => {}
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

    fn console_write_object(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        arg: Value,
        newline: bool,
    ) -> Result<()> {
        match arg {
            Value::Null => {
                if newline {
                    self.host_io.write_stdout_line("")
                } else {
                    self.host_io.write_stdout("")
                }
            }
            Value::ObjectRef(obj_ref) => {
                let runtime_type = self.heap.object_type_id(obj_ref)?;
                match self
                    .types
                    .resolve_object_virtual(runtime_type, ObjectIntrinsic::ToString)?
                {
                    VTableTarget::MethodDef(override_tok) => {
                        if call_stack.len() >= self.config.max_call_depth {
                            return Err(ForgeError::runtime(
                                514,
                                format!(
                                    "maximum call depth ({}) exceeded printing object via ToString",
                                    self.config.max_call_depth
                                ),
                            ));
                        }
                        let frame = self
                            .prepare_frame(override_tok, vec![Value::ObjectRef(obj_ref)])?
                            .with_completion(FrameCompletion::PrintString { newline });
                        call_stack.push(frame);
                        Ok(())
                    }
                    VTableTarget::Intrinsic(_) => {
                        let str_ref = self.default_object_to_string(call_stack, obj_ref)?;
                        let text = self.heap.get_string(str_ref)?.to_owned();
                        if newline {
                            self.host_io.write_stdout_line(&text)
                        } else {
                            self.host_io.write_stdout(&text)
                        }
                    }
                }
            }
            other => Err(ForgeError::runtime(
                509,
                format!(
                    "expected object reference or null for Console.Write(object), found {other}"
                ),
            )),
        }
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

    fn prepare_frame(&mut self, token: MetadataToken, args: Vec<Value>) -> Result<CallFrame> {
        let compiled = self.ensure_compiled(token)?;
        if compiled.signature.generic_param_count > 0 {
            return Err(ForgeError::runtime(
                533,
                format!("cannot invoke generic method {}", compiled.name),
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

        for (idx, (arg, expected_ty)) in param_slice
            .iter()
            .zip(&compiled.signature.params)
            .enumerate()
        {
            if !arg.is_compatible_with(expected_ty) {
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

        Ok(CallFrame::new(
            compiled.token,
            compiled.name.clone(),
            args,
            compiled.local_defaults.clone(),
            compiled.max_stack,
        ))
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
            instructions.push(CompiledInstruction {
                decoded: inst,
                branch_target_index,
            });
        }

        let local_defaults = if body.local_var_sig_token.is_null() {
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
            let local_sig = LocalVarSig::parse(stand_alone.signature)?;
            let mut defaults = Vec::with_capacity(local_sig.locals.len());
            for local_ty in &local_sig.locals {
                defaults.push(Value::default_for_element_type(local_ty)?);
            }
            defaults
        };

        Ok(CompiledMethod {
            token,
            name: row.name.to_owned(),
            signature,
            max_stack: usize::from(body.max_stack),
            local_defaults,
            instructions,
        })
    }
}

enum StepOutcome {
    Continue,
    Returned(Option<Value>),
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

fn extract_array_index(idx_val: Value, offset: usize) -> Result<usize> {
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
        return Err(ForgeError::runtime(
            542,
            format!("System.IndexOutOfRangeException: negative array index ({raw})"),
        )
        .with_context(format!("offset=0x{offset:04X}")));
    }
    usize::try_from(raw).map_err(|_| {
        ForgeError::runtime(
            542,
            format!("System.IndexOutOfRangeException: array index {raw} exceeds usize"),
        )
        .with_context(format!("offset=0x{offset:04X}"))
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
) -> Result<Value> {
    match inst {
        Instruction::Add => match (lhs, rhs) {
            (Value::I32(a), Value::I32(b)) => Ok(Value::I32(a.wrapping_add(b))),
            (Value::I64(a), Value::I64(b)) => Ok(Value::I64(a.wrapping_add(b))),
            _ => Err(operand_type_error(inst, lhs, rhs, offset)),
        },
        Instruction::Sub => match (lhs, rhs) {
            (Value::I32(a), Value::I32(b)) => Ok(Value::I32(a.wrapping_sub(b))),
            (Value::I64(a), Value::I64(b)) => Ok(Value::I64(a.wrapping_sub(b))),
            _ => Err(operand_type_error(inst, lhs, rhs, offset)),
        },
        Instruction::Mul => match (lhs, rhs) {
            (Value::I32(a), Value::I32(b)) => Ok(Value::I32(a.wrapping_mul(b))),
            (Value::I64(a), Value::I64(b)) => Ok(Value::I64(a.wrapping_mul(b))),
            _ => Err(operand_type_error(inst, lhs, rhs, offset)),
        },
        Instruction::Div => match (lhs, rhs) {
            (Value::I32(_), Value::I32(0)) | (Value::I64(_), Value::I64(0)) => {
                Err(divide_by_zero_error(inst, offset))
            }
            (Value::I32(i32::MIN), Value::I32(-1)) | (Value::I64(i64::MIN), Value::I64(-1)) => {
                Err(arithmetic_overflow_error(inst, offset))
            }
            (Value::I32(a), Value::I32(b)) => a
                .checked_div(b)
                .map(Value::I32)
                .ok_or_else(|| arithmetic_overflow_error(inst, offset)),
            (Value::I64(a), Value::I64(b)) => a
                .checked_div(b)
                .map(Value::I64)
                .ok_or_else(|| arithmetic_overflow_error(inst, offset)),
            _ => Err(operand_type_error(inst, lhs, rhs, offset)),
        },
        Instruction::DivUn => match (lhs, rhs) {
            (Value::I32(_), Value::I32(0)) | (Value::I64(_), Value::I64(0)) => {
                Err(divide_by_zero_error(inst, offset))
            }
            (Value::I32(a), Value::I32(b)) => a
                .cast_unsigned()
                .checked_div(b.cast_unsigned())
                .map(|q| Value::I32(q.cast_signed()))
                .ok_or_else(|| divide_by_zero_error(inst, offset)),
            (Value::I64(a), Value::I64(b)) => a
                .cast_unsigned()
                .checked_div(b.cast_unsigned())
                .map(|q| Value::I64(q.cast_signed()))
                .ok_or_else(|| divide_by_zero_error(inst, offset)),
            _ => Err(operand_type_error(inst, lhs, rhs, offset)),
        },
        Instruction::Rem => match (lhs, rhs) {
            (Value::I32(_), Value::I32(0)) | (Value::I64(_), Value::I64(0)) => {
                Err(divide_by_zero_error(inst, offset))
            }
            (Value::I32(i32::MIN), Value::I32(-1)) | (Value::I64(i64::MIN), Value::I64(-1)) => {
                Err(arithmetic_overflow_error(inst, offset))
            }
            (Value::I32(a), Value::I32(b)) => a
                .checked_rem(b)
                .map(Value::I32)
                .ok_or_else(|| arithmetic_overflow_error(inst, offset)),
            (Value::I64(a), Value::I64(b)) => a
                .checked_rem(b)
                .map(Value::I64)
                .ok_or_else(|| arithmetic_overflow_error(inst, offset)),
            _ => Err(operand_type_error(inst, lhs, rhs, offset)),
        },
        Instruction::RemUn => match (lhs, rhs) {
            (Value::I32(_), Value::I32(0)) | (Value::I64(_), Value::I64(0)) => {
                Err(divide_by_zero_error(inst, offset))
            }
            (Value::I32(a), Value::I32(b)) => a
                .cast_unsigned()
                .checked_rem(b.cast_unsigned())
                .map(|r| Value::I32(r.cast_signed()))
                .ok_or_else(|| divide_by_zero_error(inst, offset)),
            (Value::I64(a), Value::I64(b)) => a
                .cast_unsigned()
                .checked_rem(b.cast_unsigned())
                .map(|r| Value::I64(r.cast_signed()))
                .ok_or_else(|| divide_by_zero_error(inst, offset)),
            _ => Err(operand_type_error(inst, lhs, rhs, offset)),
        },
        Instruction::And => match (lhs, rhs) {
            (Value::I32(a), Value::I32(b)) => Ok(Value::I32(a & b)),
            (Value::I64(a), Value::I64(b)) => Ok(Value::I64(a & b)),
            _ => Err(operand_type_error(inst, lhs, rhs, offset)),
        },
        Instruction::Or => match (lhs, rhs) {
            (Value::I32(a), Value::I32(b)) => Ok(Value::I32(a | b)),
            (Value::I64(a), Value::I64(b)) => Ok(Value::I64(a | b)),
            _ => Err(operand_type_error(inst, lhs, rhs, offset)),
        },
        Instruction::Xor => match (lhs, rhs) {
            (Value::I32(a), Value::I32(b)) => Ok(Value::I32(a ^ b)),
            (Value::I64(a), Value::I64(b)) => Ok(Value::I64(a ^ b)),
            _ => Err(operand_type_error(inst, lhs, rhs, offset)),
        },
        Instruction::Shl => match (lhs, rhs) {
            (Value::I32(a), Value::I32(s)) => Ok(Value::I32(a.wrapping_shl(s.cast_unsigned()))),
            (Value::I64(a), Value::I32(s)) => Ok(Value::I64(a.wrapping_shl(s.cast_unsigned()))),
            (Value::I64(a), Value::I64(s)) => Ok(Value::I64(
                a.wrapping_shl(truncate_i64_to_i32(s).cast_unsigned()),
            )),
            _ => Err(operand_type_error(inst, lhs, rhs, offset)),
        },
        Instruction::Shr => match (lhs, rhs) {
            (Value::I32(a), Value::I32(s)) => Ok(Value::I32(a.wrapping_shr(s.cast_unsigned()))),
            (Value::I64(a), Value::I32(s)) => Ok(Value::I64(a.wrapping_shr(s.cast_unsigned()))),
            (Value::I64(a), Value::I64(s)) => Ok(Value::I64(
                a.wrapping_shr(truncate_i64_to_i32(s).cast_unsigned()),
            )),
            _ => Err(operand_type_error(inst, lhs, rhs, offset)),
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
            _ => Err(operand_type_error(inst, lhs, rhs, offset)),
        },
        _ => Err(operand_type_error(inst, lhs, rhs, offset)),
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

fn divide_by_zero_error(inst: Instruction, offset: usize) -> ForgeError {
    ForgeError::runtime(
        522,
        format!("System.DivideByZeroException: attempted to divide by zero in `{inst}`"),
    )
    .with_context(format!("offset=0x{offset:04X}"))
}

fn arithmetic_overflow_error(inst: Instruction, offset: usize) -> ForgeError {
    ForgeError::runtime(
        523,
        format!("System.OverflowException: arithmetic overflow in `{inst}` (MIN / -1)"),
    )
    .with_context(format!("offset=0x{offset:04X}"))
}

fn operand_type_error(inst: Instruction, lhs: Value, rhs: Value, offset: usize) -> ForgeError {
    ForgeError::runtime(
        521,
        format!("incompatible stack operands ({lhs}, {rhs}) for `{inst}`"),
    )
    .with_context(format!("offset=0x{offset:04X}"))
}
