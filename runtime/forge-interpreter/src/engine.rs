//! Core `ECMA-335` Partition I & III stack-based `CIL` interpreter engine.

use std::collections::{BTreeMap, HashMap};

use forge_cil::{CilDecoder, DecodedInstruction, Instruction};
use forge_foundation::{ForgeError, Result};
use forge_metadata::{ElementType, LocalVarSig, Metadata, MetadataToken, MethodSig, TableId};
use forge_pe::PeImage;

use crate::config::ExecutionConfig;
use crate::frame::CallFrame;
use crate::heap::{HeapId, ManagedHeap, Value};
use crate::io::HostIo;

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
/// [`PeImage`] and [`Metadata`] view.
#[derive(Debug)]
pub struct Interpreter<'a, H: HostIo> {
    pe: &'a PeImage<'a>,
    metadata: &'a Metadata<'a>,
    config: ExecutionConfig,
    heap: ManagedHeap,
    host_io: H,
    interned_strings: HashMap<MetadataToken, HeapId>,
    method_cache: HashMap<MetadataToken, CompiledMethod>,
}

impl<'a, H: HostIo> Interpreter<'a, H> {
    /// Creates a new [`Interpreter`] with an empty [`ManagedHeap`].
    pub fn new(
        pe: &'a PeImage<'a>,
        metadata: &'a Metadata<'a>,
        config: ExecutionConfig,
        host_io: H,
    ) -> Self {
        Self::with_heap(
            pe,
            metadata,
            config,
            ManagedHeap::new(config.max_heap_objects),
            host_io,
        )
    }

    /// Creates a new [`Interpreter`] using a caller-supplied [`ManagedHeap`].
    pub fn with_heap(
        pe: &'a PeImage<'a>,
        metadata: &'a Metadata<'a>,
        config: ExecutionConfig,
        heap: ManagedHeap,
        host_io: H,
    ) -> Self {
        Self {
            pe,
            metadata,
            config,
            heap,
            host_io,
            interned_strings: HashMap::new(),
            method_cache: HashMap::new(),
        }
    }

    /// Returns a shared reference to the interpreter's [`ManagedHeap`].
    pub const fn heap(&self) -> &ManagedHeap {
        &self.heap
    }

    /// Returns a mutable reference to the interpreter's [`ManagedHeap`].
    pub const fn heap_mut(&mut self) -> &mut ManagedHeap {
        &mut self.heap
    }

    /// Returns a shared reference to the configured [`HostIo`] sink.
    pub const fn host_io(&self) -> &H {
        &self.host_io
    }

    /// Returns a mutable reference to the configured [`HostIo`] sink.
    pub const fn host_io_mut(&mut self) -> &mut H {
        &mut self.host_io
    }

    /// Consumes the interpreter and returns its `(ManagedHeap, HostIo)` state.
    pub fn into_parts(self) -> (ManagedHeap, H) {
        (self.heap, self.host_io)
    }

    /// Executes the managed `MethodDef` identified by `method_token` with the supplied `args`.
    ///
    /// # Errors
    ///
    /// Returns a structured [`ForgeError`] (predominantly [`forge_foundation::ErrorDomain::Runtime`])
    /// if the method token is invalid, arguments do not match the signature, an unsupported
    /// opcode or external `MemberRef` is encountered, division by zero / overflow occurs,
    /// stack bounds or branch targets are violated, or configured step/call-depth limits are
    /// exceeded. Never panics.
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

            // Advance PC optimistically; branch/call/ret update it explicitly.
            if let Some(frame) = call_stack.last_mut() {
                frame.set_pc(frame_pc + 1);
            }

            match self.step_instruction(&mut call_stack, compiled_inst)? {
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

    #[allow(clippy::too_many_lines)]
    fn step_instruction(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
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
                let heap_id = self.resolve_user_string(token)?;
                let frame = current_frame_mut(call_stack)?;
                frame.push(Value::ObjectRef(heap_id))?;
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
            Instruction::ConvI4
            | Instruction::ConvI8
            | Instruction::ConvU4
            | Instruction::ConvU8 => {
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
                self.execute_call(call_stack, token, offset)?;
            }
            Instruction::Ret => {
                return self.execute_ret(call_stack);
            }
            Instruction::CallVirt(tok)
            | Instruction::NewObj(tok)
            | Instruction::LdFld(tok)
            | Instruction::StFld(tok)
            | Instruction::LdSFld(tok)
            | Instruction::StSFld(tok) => {
                return Err(ForgeError::runtime(
                    529,
                    format!(
                        "unsupported CIL instruction `{inst}` in Phase 4 interpreter (token {tok})"
                    ),
                )
                .with_context(format!("offset=0x{offset:04X}, token={tok}")));
            }
        }

        Ok(StepOutcome::Continue)
    }

    fn execute_call(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        token: MetadataToken,
        offset: usize,
    ) -> Result<()> {
        match token.table() {
            Some(TableId::MethodDef) => {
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

                let param_count = {
                    let callee = self.ensure_compiled(token)?;
                    if callee.signature.has_this {
                        return Err(ForgeError::runtime(
                            532,
                            format!(
                                "instance method calls are not yet supported: {}",
                                callee.name
                            ),
                        )
                        .with_context(format!("token={token}, offset=0x{offset:04X}")));
                    }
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
                    callee.signature.params.len()
                };

                let mut args = Vec::with_capacity(param_count);
                {
                    let caller = current_frame_mut(call_stack)?;
                    for _ in 0..param_count {
                        args.push(caller.pop()?);
                    }
                }
                args.reverse();

                let new_frame = self.prepare_frame(token, args)?;
                call_stack.push(new_frame);
                Ok(())
            }
            Some(TableId::MemberRef) => {
                let caller = current_frame_mut(call_stack)?;
                self.invoke_member_ref(token, caller, offset)
            }
            _ => Err(ForgeError::runtime(
                530,
                format!("unsupported call target metadata token {token}"),
            )
            .with_context(format!("offset=0x{offset:04X}, token={token}"))),
        }
    }

    fn execute_ret(&self, call_stack: &mut Vec<CallFrame>) -> Result<StepOutcome> {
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
        token: MetadataToken,
        caller: &mut CallFrame,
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
                    let arg = caller.pop()?;
                    let text = self.extract_string_or_empty(arg, "System.Console::WriteLine")?;
                    self.host_io.write_stdout_line(&text)?;
                    return Ok(());
                }
                ("System", "Console", "WriteLine", [ElementType::I4], ElementType::Void) => {
                    let val = caller
                        .pop()?
                        .expect_i32("System.Console::WriteLine(int32)")?;
                    self.host_io.write_stdout_line(&val.to_string())?;
                    return Ok(());
                }
                ("System", "Console", "WriteLine", [ElementType::U4], ElementType::Void) => {
                    let val = caller
                        .pop()?
                        .expect_i32("System.Console::WriteLine(uint32)")?;
                    self.host_io
                        .write_stdout_line(&val.cast_unsigned().to_string())?;
                    return Ok(());
                }
                ("System", "Console", "WriteLine", [ElementType::I8], ElementType::Void) => {
                    let val = caller
                        .pop()?
                        .expect_i64("System.Console::WriteLine(int64)")?;
                    self.host_io.write_stdout_line(&val.to_string())?;
                    return Ok(());
                }
                ("System", "Console", "WriteLine", [ElementType::U8], ElementType::Void) => {
                    let val = caller
                        .pop()?
                        .expect_i64("System.Console::WriteLine(uint64)")?;
                    self.host_io
                        .write_stdout_line(&val.cast_unsigned().to_string())?;
                    return Ok(());
                }
                ("System", "Console", "WriteLine", [ElementType::Boolean], ElementType::Void) => {
                    let val = caller
                        .pop()?
                        .expect_i32("System.Console::WriteLine(bool)")?;
                    let text = if val != 0 { "True" } else { "False" };
                    self.host_io.write_stdout_line(text)?;
                    return Ok(());
                }
                ("System", "Console", "Write", [ElementType::String], ElementType::Void) => {
                    let arg = caller.pop()?;
                    let text = self.extract_string_or_empty(arg, "System.Console::Write")?;
                    self.host_io.write_stdout(&text)?;
                    return Ok(());
                }
                ("System", "Console", "Write", [ElementType::I4], ElementType::Void) => {
                    let val = caller.pop()?.expect_i32("System.Console::Write(int32)")?;
                    self.host_io.write_stdout(&val.to_string())?;
                    return Ok(());
                }
                ("System", "Console", "Write", [ElementType::U4], ElementType::Void) => {
                    let val = caller.pop()?.expect_i32("System.Console::Write(uint32)")?;
                    self.host_io
                        .write_stdout(&val.cast_unsigned().to_string())?;
                    return Ok(());
                }
                ("System", "Console", "Write", [ElementType::I8], ElementType::Void) => {
                    let val = caller.pop()?.expect_i64("System.Console::Write(int64)")?;
                    self.host_io.write_stdout(&val.to_string())?;
                    return Ok(());
                }
                ("System", "Console", "Write", [ElementType::U8], ElementType::Void) => {
                    let val = caller.pop()?.expect_i64("System.Console::Write(uint64)")?;
                    self.host_io
                        .write_stdout(&val.cast_unsigned().to_string())?;
                    return Ok(());
                }
                ("System", "Console", "Write", [ElementType::Boolean], ElementType::Void) => {
                    let val = caller.pop()?.expect_i32("System.Console::Write(bool)")?;
                    let text = if val != 0 { "True" } else { "False" };
                    self.host_io.write_stdout(text)?;
                    return Ok(());
                }
                (
                    "System",
                    "String",
                    "Concat",
                    [ElementType::String, ElementType::String],
                    ElementType::String,
                ) => {
                    let rhs_val = caller.pop()?;
                    let lhs_val = caller.pop()?;
                    let lhs = self.extract_string_or_empty(lhs_val, "System.String::Concat")?;
                    let rhs = self.extract_string_or_empty(rhs_val, "System.String::Concat")?;
                    let mut combined = String::with_capacity(lhs.len() + rhs.len());
                    combined.push_str(&lhs);
                    combined.push_str(&rhs);
                    let id = self.heap.alloc_string(combined)?;
                    caller.push(Value::ObjectRef(id))?;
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
                    let s3_val = caller.pop()?;
                    let s2_val = caller.pop()?;
                    let s1_val = caller.pop()?;
                    let s1 = self.extract_string_or_empty(s1_val, "System.String::Concat")?;
                    let s2 = self.extract_string_or_empty(s2_val, "System.String::Concat")?;
                    let s3 = self.extract_string_or_empty(s3_val, "System.String::Concat")?;
                    let mut combined = String::with_capacity(s1.len() + s2.len() + s3.len());
                    combined.push_str(&s1);
                    combined.push_str(&s2);
                    combined.push_str(&s3);
                    let id = self.heap.alloc_string(combined)?;
                    caller.push(Value::ObjectRef(id))?;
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
                    let s4_val = caller.pop()?;
                    let s3_val = caller.pop()?;
                    let s2_val = caller.pop()?;
                    let s1_val = caller.pop()?;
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
                    caller.push(Value::ObjectRef(id))?;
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

    fn resolve_user_string(&mut self, token: MetadataToken) -> Result<HeapId> {
        if let Some(&existing) = self.interned_strings.get(&token) {
            return Ok(existing);
        }
        let decoded = self.metadata.user_string_by_token(token)?;
        let heap_id = self.heap.alloc_string(decoded)?;
        self.interned_strings.insert(token, heap_id);
        Ok(heap_id)
    }

    fn prepare_frame(&mut self, token: MetadataToken, args: Vec<Value>) -> Result<CallFrame> {
        let compiled = self.ensure_compiled(token)?;
        if compiled.signature.has_this {
            return Err(ForgeError::runtime(
                532,
                format!(
                    "cannot invoke instance method {} without `this` support",
                    compiled.name
                ),
            )
            .with_context(format!("token={token}")));
        }
        if compiled.signature.generic_param_count > 0 {
            return Err(ForgeError::runtime(
                533,
                format!("cannot invoke generic method {}", compiled.name),
            )
            .with_context(format!("token={token}")));
        }
        if args.len() != compiled.signature.params.len() {
            return Err(ForgeError::runtime(
                534,
                format!(
                    "argument count mismatch invoking {}: expected {}, got {}",
                    compiled.name,
                    compiled.signature.params.len(),
                    args.len()
                ),
            )
            .with_context(format!("token={token}")));
        }
        for (idx, (arg, expected_ty)) in args.iter().zip(&compiled.signature.params).enumerate() {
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
            (Value::ObjectRef(a), Value::ObjectRef(b)) => Ok(a.raw() > b.raw()),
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
        (Instruction::ConvI4 | Instruction::ConvU4, Value::I32(v)) => Ok(Value::I32(v)),
        (Instruction::ConvI4 | Instruction::ConvU4, Value::I64(v)) => {
            Ok(Value::I32(truncate_i64_to_i32(v)))
        }
        // ECMA-335 Table III.8: conv.i8 sign-extends int32 -> int64.
        (Instruction::ConvI8, Value::I32(v)) => Ok(Value::I64(i64::from(v))),
        (Instruction::ConvI8 | Instruction::ConvU8, Value::I64(v)) => Ok(Value::I64(v)),
        // ECMA-335 Table III.8: conv.u8 zero-extends int32 -> uint64 (pushed as int64 bit pattern).
        (Instruction::ConvU8, Value::I32(v)) => {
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
