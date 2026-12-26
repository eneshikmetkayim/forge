//! Verified `ECMA-335` `CIL`-to-`forge-ir` lowering, CFG basic-block construction,
//! stack-discipline verification, GC safepoint insertion, and clean fallback reporting.

use std::collections::hash_map::Entry;
use std::collections::{BTreeSet, HashMap, VecDeque};
use std::hash::BuildHasher;

use forge_cil::{CilDecoder, DecodedInstruction, Instruction};
use forge_foundation::{ForgeError, Result};
use forge_metadata::{
    ElementType, FieldSig, LocalVarSig, Metadata, MetadataToken, MethodBody, MethodDefRow,
    MethodSig, TableId,
};
use forge_pe::PeImage;

use crate::ir::{
    BasicBlock, CondBranchKind, IrFunction, IrInst, IrModule, StaticFieldRef, Terminator,
};
use crate::types::{BlockId, IrType, JitEligibility, SafepointId, SafepointMetadata, ValueId};

/// `ECMA-335` II.23.1.5 `FieldAttributes::Static`.
const FIELD_ATTR_STATIC: u16 = 0x0010;
/// `ECMA-335` II.23.1.5 `FieldAttributes::Literal`.
const FIELD_ATTR_LITERAL: u16 = 0x0040;

/// Result of attempting to lower a `CIL` method or call-graph into `forge-ir`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoweringOutcome<T> {
    /// Lowering succeeded; the method/module is eligible for Phase 7A native JIT compilation.
    Lowered(T),
    /// Method or transitive callee uses constructs outside Phase 7A; fall back cleanly to
    /// `forge-interpreter`.
    Unsupported(JitEligibility),
}

impl<T> LoweringOutcome<T> {
    /// Returns the [`JitEligibility`] classification of this lowering attempt.
    pub fn eligibility(&self) -> JitEligibility {
        match self {
            Self::Lowered(_) => JitEligibility::Eligible,
            Self::Unsupported(e) => e.clone(),
        }
    }

    /// Returns `Some(&T)` when lowering succeeded, or `None` when unsupported.
    pub const fn as_lowered(&self) -> Option<&T> {
        match self {
            Self::Lowered(v) => Some(v),
            Self::Unsupported(_) => None,
        }
    }
}

/// Callee descriptor supplied during single-method lowering when resolving intra-module
/// `call` instructions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CalleeDescriptor {
    /// Target function index in [`IrModule::functions`].
    pub callee_index: usize,
    /// Callee parameter types.
    pub params: Vec<IrType>,
    /// Optional callee return type (`None` for `void`).
    pub return_type: Option<IrType>,
}

/// Static field descriptor supplied during lowering when resolving `ldsfld`/`stsfld`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StaticFieldDescriptor {
    /// Dense zero-based static field slot index in [`IrModule::static_fields`].
    pub field_slot: u32,
    /// Lowered IR storage type (`IrType::I32` or `IrType::I64`).
    pub ty: IrType,
}

/// Lowers a single decoded `CIL` method into a validated [`IrFunction`].
///
/// Any unsupported signature type, local type, exception handling section, or `CIL`
/// instruction cleanly returns `Ok(LoweringOutcome::Unsupported(...))` so callers can fall
/// back to `forge-interpreter`. Malformed bytecode (e.g., invalid branch targets or stack
/// underflow/type mismatch) returns `Err(ForgeError)`.
///
/// # Errors
///
/// Returns a [`ForgeError`] if metadata signatures are malformed or the `CIL` stream
/// violates stack/CFG discipline.
pub fn lower_cil_method(
    metadata: &Metadata<'_>,
    method_def: &MethodDefRow<'_>,
    body: &MethodBody<'_>,
    instructions: &[DecodedInstruction],
) -> Result<LoweringOutcome<IrFunction>> {
    lower_cil_method_with_callees(
        metadata,
        method_def,
        body,
        instructions,
        &HashMap::new(),
        &HashMap::new(),
        None,
    )
}

/// Lowers a root static `MethodDef` and all transitively called intra-assembly static
/// `MethodDef`s into a validated [`IrModule`].
///
/// If the root method or any transitive callee uses features outside Phase 7A (e.g.,
/// instance methods, generics, static constructors, strings, heap objects, arrays, EH
/// clauses, or external `MemberRef` calls like `System.Console`), returns
/// `Ok(LoweringOutcome::Unsupported(...))` so callers can seamlessly fall back to
/// `forge-interpreter`.
///
/// # Errors
///
/// Returns a [`ForgeError`] if `PE`/metadata parsing, `CIL` decoding, or IR validation
/// encounters corrupted input.
#[allow(clippy::too_many_lines)]
pub fn lower_assembly_method_group(
    pe: &PeImage<'_>,
    metadata: &Metadata<'_>,
    root_token: MetadataToken,
) -> Result<LoweringOutcome<IrModule>> {
    if root_token.table() != Some(TableId::MethodDef) {
        return Ok(unsupported(format!(
            "root token {root_token} is not a MethodDef"
        )));
    }

    // Build a quick lookup of declaring type names for qualified IR diagnostics.
    let method_owners = scan_method_owners(metadata)?;

    let mut token_to_index: HashMap<MetadataToken, usize> = HashMap::new();
    let mut ordered_tokens: Vec<MetadataToken> = Vec::new();
    let mut static_field_map: HashMap<MetadataToken, StaticFieldDescriptor> = HashMap::new();
    let mut static_fields: Vec<StaticFieldRef> = Vec::new();
    let mut queue: VecDeque<MetadataToken> = VecDeque::new();
    let mut decoded_cache: HashMap<
        MetadataToken,
        (
            MethodDefRow<'_>,
            MethodBody<'_>,
            Vec<DecodedInstruction>,
            CalleeDescriptor,
        ),
    > = HashMap::new();

    token_to_index.insert(root_token, 0);
    ordered_tokens.push(root_token);
    queue.push_back(root_token);

    while let Some(token) = queue.pop_front() {
        let row_idx = token.row_index();
        let method_def = metadata.method_def(row_idx)?;
        let callee_index = token_to_index[&token];

        if method_def.name == ".cctor" {
            return Ok(unsupported(
                "type initializer (.cctor) executes on Tier 0 interpreter",
            ));
        }

        if method_def.rva == 0 {
            return Ok(unsupported(format!(
                "method `{}` has no managed CIL body (RVA=0)",
                method_def.name
            )));
        }

        let sig = MethodSig::parse(method_def.signature)?;
        let (params, return_type) = match check_method_signature(&method_def, &sig) {
            Ok(pair) => pair,
            Err(reason) => return Ok(unsupported(reason)),
        };

        let body = metadata.method_body(pe, method_def.rva)?;
        if !body.exception_clauses.is_empty() {
            return Ok(unsupported(format!(
                "method `{}` contains {} exception-handling clauses (deferred to managed EH JIT)",
                method_def.name,
                body.exception_clauses.len()
            )));
        }

        let instructions = CilDecoder::decode_all(body.code)?;

        // Scan for intra-assembly calls and static field accesses before lowering bodies so
        // recursive methods and static field slots have dense deterministic indices.
        for inst in &instructions {
            match inst.instruction {
                Instruction::Call(callee_tok) => {
                    if callee_tok.table() != Some(TableId::MethodDef) {
                        return Ok(unsupported(format!(
                            "method `{}` calls external or generic target {callee_tok}",
                            method_def.name
                        )));
                    }
                    if let Entry::Vacant(vacant) = token_to_index.entry(callee_tok) {
                        let next_idx = ordered_tokens.len();
                        vacant.insert(next_idx);
                        ordered_tokens.push(callee_tok);
                        queue.push_back(callee_tok);
                    }
                }
                Instruction::LdSFld(field_tok) | Instruction::StSFld(field_tok) => {
                    if field_tok.table() != Some(TableId::Field) {
                        return Ok(unsupported(format!(
                            "method `{}` accesses external or generic static field {field_tok}",
                            method_def.name
                        )));
                    }
                    if let Entry::Vacant(vacant) = static_field_map.entry(field_tok) {
                        let field_row = metadata.field(field_tok.row_index())?;
                        if (field_row.flags & FIELD_ATTR_STATIC) == 0
                            || (field_row.flags & FIELD_ATTR_LITERAL) != 0
                        {
                            return Ok(unsupported(format!(
                                "method `{}` references non-storage static field `{}`",
                                method_def.name, field_row.name
                            )));
                        }
                        let field_sig = FieldSig::parse(field_row.signature)?;
                        let Some(ty @ (IrType::I32 | IrType::I64)) =
                            IrType::from_element_type(&field_sig.field_type)
                        else {
                            return Ok(unsupported(format!(
                                "method `{}` accesses static field `{}` with unsupported type {:?}",
                                method_def.name, field_row.name, field_sig.field_type
                            )));
                        };
                        let field_slot = u32::try_from(static_fields.len()).map_err(|_| {
                            ForgeError::runtime(716, "IR static field slot count exceeds u32::MAX")
                        })?;
                        static_fields.push(StaticFieldRef {
                            token: field_tok,
                            ty,
                        });
                        vacant.insert(StaticFieldDescriptor { field_slot, ty });
                    }
                }
                _ => {}
            }
        }

        decoded_cache.insert(
            token,
            (
                method_def,
                body,
                instructions,
                CalleeDescriptor {
                    callee_index,
                    params,
                    return_type,
                },
            ),
        );
    }

    let callee_map: HashMap<MetadataToken, CalleeDescriptor> = decoded_cache
        .iter()
        .map(|(&tok, (_, _, _, desc))| (tok, desc.clone()))
        .collect();

    let mut functions = Vec::with_capacity(ordered_tokens.len());
    for &token in &ordered_tokens {
        let Some((method_def, body, instructions, _)) = decoded_cache.get(&token) else {
            return Err(ForgeError::runtime(
                715,
                format!("internal lowering error: missing decoded cache for {token}"),
            ));
        };
        let qualified_name = method_owners
            .get(&method_def.row_index)
            .map(|type_name| format!("{type_name}::{}", method_def.name));
        match lower_cil_method_with_callees(
            metadata,
            method_def,
            body,
            instructions,
            &callee_map,
            &static_field_map,
            qualified_name.as_deref(),
        )? {
            LoweringOutcome::Lowered(ir_fn) => functions.push(ir_fn),
            LoweringOutcome::Unsupported(elig) => return Ok(LoweringOutcome::Unsupported(elig)),
        }
    }

    let module = IrModule {
        functions,
        entry_index: 0,
        method_tokens: ordered_tokens,
        static_fields,
    };
    module.validate()?;
    Ok(LoweringOutcome::Lowered(module))
}

fn scan_method_owners(metadata: &Metadata<'_>) -> Result<HashMap<u32, String>> {
    let mut method_owners = HashMap::new();

    for td in metadata.type_defs()? {
        let full_name = if td.type_namespace.is_empty() {
            td.type_name.to_owned()
        } else {
            format!("{}.{}", td.type_namespace, td.type_name)
        };
        for m_idx in td.methods {
            method_owners.insert(m_idx, full_name.clone());
        }
    }

    Ok(method_owners)
}

fn unsupported<T>(reason: impl Into<String>) -> LoweringOutcome<T> {
    LoweringOutcome::Unsupported(JitEligibility::Unsupported {
        reason: reason.into(),
    })
}

fn check_method_signature(
    method_def: &MethodDefRow<'_>,
    sig: &MethodSig,
) -> core::result::Result<(Vec<IrType>, Option<IrType>), String> {
    if sig.has_this {
        return Err(format!(
            "instance method `{}` requires object receiver (deferred to Phase 7B)",
            method_def.name
        ));
    }
    if sig.generic_param_count > 0 {
        return Err(format!(
            "generic method `{}` is outside Phase 7A JIT subset",
            method_def.name
        ));
    }

    let return_type = match &sig.return_type {
        ElementType::Void => None,
        other => match IrType::from_element_type(other) {
            Some(ty) => Some(ty),
            None => {
                return Err(format!(
                    "method `{}` has unsupported return type {other:?}",
                    method_def.name
                ));
            }
        },
    };

    let mut params = Vec::with_capacity(sig.params.len());
    for (idx, param_elem) in sig.params.iter().enumerate() {
        match IrType::from_element_type(param_elem) {
            Some(ty) => params.push(ty),
            None => {
                return Err(format!(
                    "method `{}` parameter #{idx} has unsupported type {param_elem:?}",
                    method_def.name
                ));
            }
        }
    }

    Ok((params, return_type))
}

fn decode_locals(
    metadata: &Metadata<'_>,
    method_name: &str,
    body: &MethodBody<'_>,
) -> Result<core::result::Result<Vec<IrType>, String>> {
    if body.local_var_sig_token.is_null() {
        return Ok(Ok(Vec::new()));
    }
    if body.local_var_sig_token.table() != Some(TableId::StandAloneSig) {
        return Err(ForgeError::cil(
            720,
            format!(
                "method `{method_name}` local_var_sig_token {} is not a StandAloneSig",
                body.local_var_sig_token
            ),
        ));
    }
    let row = metadata.stand_alone_sig(body.local_var_sig_token.row_index())?;
    let local_sig = LocalVarSig::parse(row.signature)?;
    let mut locals = Vec::with_capacity(local_sig.locals.len());
    for (idx, elem) in local_sig.locals.iter().enumerate() {
        match IrType::from_element_type(elem) {
            Some(ty) => locals.push(ty),
            None => {
                return Ok(Err(format!(
                    "method `{method_name}` local #{idx} has unsupported type {elem:?}"
                )));
            }
        }
    }
    Ok(Ok(locals))
}

/// Lowers pre-decoded `CIL` instructions with an explicit typed signature and local list
/// into a validated [`IrFunction`].
///
/// Used both internally by [`lower_cil_method`] and directly in compiler unit tests.
///
/// # Errors
///
/// Returns a [`ForgeError`] if the `CIL` instruction stream violates CFG or stack
/// discipline (invalid branch targets, stack underflow, or inconsistent merge stacks).
pub fn lower_cil_instructions<S: BuildHasher>(
    fn_name: &str,
    params: Vec<IrType>,
    return_type: Option<IrType>,
    declared_locals: Vec<IrType>,
    instructions: &[DecodedInstruction],
    callees: &HashMap<MetadataToken, CalleeDescriptor, S>,
) -> Result<LoweringOutcome<IrFunction>> {
    if instructions.is_empty() {
        return Err(ForgeError::cil(
            721,
            format!("method `{fn_name}` has an empty CIL instruction stream"),
        ));
    }
    let empty_statics: HashMap<MetadataToken, StaticFieldDescriptor> = HashMap::new();
    lower_verified_body(
        fn_name.to_owned(),
        params,
        return_type,
        declared_locals,
        instructions,
        callees,
        &empty_statics,
    )
}

#[allow(clippy::too_many_lines)]
fn lower_cil_method_with_callees(
    metadata: &Metadata<'_>,
    method_def: &MethodDefRow<'_>,
    body: &MethodBody<'_>,
    instructions: &[DecodedInstruction],
    callees: &HashMap<MetadataToken, CalleeDescriptor>,
    static_fields: &HashMap<MetadataToken, StaticFieldDescriptor>,
    qualified_name: Option<&str>,
) -> Result<LoweringOutcome<IrFunction>> {
    let fn_name = qualified_name.unwrap_or(method_def.name).to_owned();

    if !body.exception_clauses.is_empty() {
        return Ok(unsupported(format!(
            "method `{fn_name}` contains exception-handling clauses"
        )));
    }
    if instructions.is_empty() {
        return Err(ForgeError::cil(
            721,
            format!("method `{fn_name}` has an empty CIL instruction stream"),
        ));
    }

    let sig = MethodSig::parse(method_def.signature)?;
    let (params, return_type) = match check_method_signature(method_def, &sig) {
        Ok(pair) => pair,
        Err(reason) => return Ok(unsupported(reason)),
    };

    let declared_locals = match decode_locals(metadata, &fn_name, body)? {
        Ok(locals) => locals,
        Err(reason) => return Ok(unsupported(reason)),
    };

    lower_verified_body(
        fn_name,
        params,
        return_type,
        declared_locals,
        instructions,
        callees,
        static_fields,
    )
}

#[allow(clippy::too_many_lines)]
fn lower_verified_body<S: BuildHasher, S2: BuildHasher>(
    fn_name: String,
    params: Vec<IrType>,
    return_type: Option<IrType>,
    declared_locals: Vec<IrType>,
    instructions: &[DecodedInstruction],
    callees: &HashMap<MetadataToken, CalleeDescriptor, S>,
    static_fields: &HashMap<MetadataToken, StaticFieldDescriptor, S2>,
) -> Result<LoweringOutcome<IrFunction>> {
    // Pass 0: quick opcode eligibility scan so unsupported opcodes cleanly fall back
    // before CFG/stack construction.
    for decoded in instructions {
        if let Some(reason) =
            check_instruction_supported(decoded.instruction, callees, static_fields)
        {
            return Ok(unsupported(format!(
                "method `{fn_name}` at IL_{:04X}: {reason}",
                decoded.offset
            )));
        }
    }

    // Pass 1: build offset -> instruction index map and discover CFG basic-block leaders.
    let mut offset_to_idx: HashMap<usize, usize> = HashMap::with_capacity(instructions.len());
    for (idx, inst) in instructions.iter().enumerate() {
        offset_to_idx.insert(inst.offset, idx);
    }

    let mut leaders: BTreeSet<usize> = BTreeSet::new();
    leaders.insert(0);

    for (idx, decoded) in instructions.iter().enumerate() {
        if let Some(target_offset) = decoded.branch_target()? {
            let Some(&target_idx) = offset_to_idx.get(&target_offset) else {
                return Err(ForgeError::cil(
                    722,
                    format!(
                        "method `{fn_name}` branch at IL_{:04X} targets non-instruction offset IL_{target_offset:04X}",
                        decoded.offset
                    ),
                ));
            };
            leaders.insert(target_idx);
            if idx + 1 < instructions.len() {
                leaders.insert(idx + 1);
            }
        } else if matches!(decoded.instruction, Instruction::Ret) && idx + 1 < instructions.len() {
            leaders.insert(idx + 1);
        }
    }

    let leader_list: Vec<usize> = leaders.into_iter().collect();
    let mut raw_block_ranges: Vec<(usize, usize)> = Vec::with_capacity(leader_list.len());
    let mut inst_idx_to_raw_block: HashMap<usize, usize> = HashMap::new();
    for (b_idx, &start) in leader_list.iter().enumerate() {
        let end = leader_list
            .get(b_idx + 1)
            .copied()
            .unwrap_or(instructions.len());
        raw_block_ranges.push((start, end));
        inst_idx_to_raw_block.insert(start, b_idx);
    }

    // Pass 2: abstract type/stack-height verification via forward worklist to find all
    // reachable basic blocks and their exact entry evaluation stack types.
    let mut entry_stacks: Vec<Option<Vec<IrType>>> = vec![None; raw_block_ranges.len()];
    let mut worklist: VecDeque<usize> = VecDeque::new();
    entry_stacks[0] = Some(Vec::new());
    worklist.push_back(0);

    while let Some(raw_b) = worklist.pop_front() {
        let Some(mut stack) = entry_stacks[raw_b].clone() else {
            continue;
        };
        let (start, end) = raw_block_ranges[raw_b];
        let mut terminated = false;

        for idx in start..end {
            let decoded = instructions[idx];
            match simulate_type_step(
                &fn_name,
                decoded,
                &mut stack,
                &params,
                &declared_locals,
                return_type,
                callees,
                static_fields,
            )? {
                TypeStepFlow::Continue => {}
                TypeStepFlow::Branch(target_offset) => {
                    let target_raw = raw_block_for_offset(
                        &fn_name,
                        target_offset,
                        &offset_to_idx,
                        &inst_idx_to_raw_block,
                    )?;
                    merge_entry_stack(
                        &fn_name,
                        target_raw,
                        &stack,
                        &mut entry_stacks,
                        &mut worklist,
                    )?;
                    terminated = true;
                    break;
                }
                TypeStepFlow::CondBranch(target_offset) => {
                    let target_raw = raw_block_for_offset(
                        &fn_name,
                        target_offset,
                        &offset_to_idx,
                        &inst_idx_to_raw_block,
                    )?;
                    merge_entry_stack(
                        &fn_name,
                        target_raw,
                        &stack,
                        &mut entry_stacks,
                        &mut worklist,
                    )?;
                    if end >= instructions.len() {
                        return Err(ForgeError::cil(
                            723,
                            format!(
                                "method `{fn_name}` conditional branch at IL_{:04X} falls off end of method",
                                decoded.offset
                            ),
                        ));
                    }
                    let fallthrough_raw = inst_idx_to_raw_block[&end];
                    merge_entry_stack(
                        &fn_name,
                        fallthrough_raw,
                        &stack,
                        &mut entry_stacks,
                        &mut worklist,
                    )?;
                    terminated = true;
                    break;
                }
                TypeStepFlow::Return => {
                    terminated = true;
                    break;
                }
            }
        }

        if !terminated {
            if end >= instructions.len() {
                return Err(ForgeError::cil(
                    724,
                    format!("method `{fn_name}` falls off end of CIL stream without ret"),
                ));
            }
            let fallthrough_raw = inst_idx_to_raw_block[&end];
            merge_entry_stack(
                &fn_name,
                fallthrough_raw,
                &stack,
                &mut entry_stacks,
                &mut worklist,
            )?;
        }
    }

    // Assign dense BlockIds (0..reachable_count) to reachable raw blocks, preserving order.
    let mut raw_to_block_id: Vec<Option<BlockId>> = vec![None; raw_block_ranges.len()];
    let mut reachable_raw_blocks: Vec<usize> = Vec::new();
    for (raw_b, maybe_stack) in entry_stacks.iter().enumerate() {
        if maybe_stack.is_some() {
            let dense_id =
                BlockId(u32::try_from(reachable_raw_blocks.len()).map_err(|_| {
                    ForgeError::runtime(725, "IR basic block count exceeds u32::MAX")
                })?);
            raw_to_block_id[raw_b] = Some(dense_id);
            reachable_raw_blocks.push(raw_b);
        }
    }

    // Allocate synthetic local slots for any basic block that receives non-empty evaluation
    // stack items across CFG edges (e.g., Release-mode ternary expressions / short-circuit ops).
    let mut all_locals = declared_locals;
    let mut block_spill_slots: Vec<Vec<(u16, IrType)>> =
        vec![Vec::new(); reachable_raw_blocks.len()];
    for (dense_idx, &raw_b) in reachable_raw_blocks.iter().enumerate() {
        if let Some(entry_types) = &entry_stacks[raw_b]
            && !entry_types.is_empty()
        {
            let mut slots = Vec::with_capacity(entry_types.len());
            for &ty in entry_types {
                let slot_idx = u16::try_from(all_locals.len()).map_err(|_| {
                    ForgeError::runtime(726, "IR local slot count exceeds u16::MAX")
                })?;
                all_locals.push(ty);
                slots.push((slot_idx, ty));
            }
            block_spill_slots[dense_idx] = slots;
        }
    }

    // Precompute GC-tracked local slots (for safepoint stack maps; empty in Phase 7A integer
    // subset, populated automatically when `IrType::Ptr { is_gc_ref: true }` slots exist).
    let gc_local_slots: Vec<u16> = all_locals
        .iter()
        .enumerate()
        .filter_map(|(idx, ty)| ty.is_gc_ref().then(|| u16::try_from(idx).ok()).flatten())
        .collect();

    // Pass 3: emit typed SSA IR instructions & terminators for every reachable basic block.
    let mut value_types: Vec<IrType> = Vec::new();
    let mut safepoints: Vec<SafepointMetadata> = Vec::new();
    let mut blocks: Vec<BasicBlock> = Vec::with_capacity(reachable_raw_blocks.len());

    let resolve_dense_block = |target_offset: usize| -> Result<BlockId> {
        let raw_b = raw_block_for_offset(
            &fn_name,
            target_offset,
            &offset_to_idx,
            &inst_idx_to_raw_block,
        )?;
        raw_to_block_id[raw_b].ok_or_else(|| {
            ForgeError::runtime(
                727,
                format!("internal lowering error: target block {raw_b} not marked reachable"),
            )
        })
    };

    for (dense_idx, &raw_b) in reachable_raw_blocks.iter().enumerate() {
        let block_id = BlockId(
            u32::try_from(dense_idx)
                .map_err(|_| ForgeError::runtime(725, "IR basic block count exceeds u32::MAX"))?,
        );
        let (start, end) = raw_block_ranges[raw_b];
        let il_start_offset = instructions[start].offset;

        let mut ir_insts: Vec<IrInst> = Vec::new();
        let mut sym_stack: Vec<(ValueId, IrType)> = Vec::new();

        // Reload any incoming CFG stack-spill values.
        for &(slot_idx, ty) in &block_spill_slots[dense_idx] {
            let dst = alloc_value(&mut value_types, ty)?;
            ir_insts.push(IrInst::LoadLocal {
                dst,
                index: slot_idx,
                ty,
            });
            sym_stack.push((dst, ty));
        }

        let mut terminator: Option<Terminator> = None;

        for idx in start..end {
            let decoded = instructions[idx];
            match decoded.instruction {
                Instruction::Nop => {}
                Instruction::Dup => {
                    let top = *sym_stack
                        .last()
                        .ok_or_else(|| stack_underflow_err(&fn_name, decoded.offset, "dup"))?;
                    sym_stack.push(top);
                }
                Instruction::Pop => {
                    let _ = sym_stack
                        .pop()
                        .ok_or_else(|| stack_underflow_err(&fn_name, decoded.offset, "pop"))?;
                }
                Instruction::LdcI4(v) => {
                    let dst = alloc_value(&mut value_types, IrType::I32)?;
                    ir_insts.push(IrInst::ConstI32 { dst, value: v });
                    sym_stack.push((dst, IrType::I32));
                }
                Instruction::LdcI8(v) => {
                    let dst = alloc_value(&mut value_types, IrType::I64)?;
                    ir_insts.push(IrInst::ConstI64 { dst, value: v });
                    sym_stack.push((dst, IrType::I64));
                }
                Instruction::LdArg(arg_idx) => {
                    let ty = *params.get(usize::from(arg_idx)).ok_or_else(|| {
                        ForgeError::cil(728, format!("ldarg {arg_idx} out of bounds"))
                    })?;
                    let dst = alloc_value(&mut value_types, ty)?;
                    ir_insts.push(IrInst::LoadArg {
                        dst,
                        index: arg_idx,
                        ty,
                    });
                    sym_stack.push((dst, ty));
                }
                Instruction::StArg(arg_idx) => {
                    let ty = *params.get(usize::from(arg_idx)).ok_or_else(|| {
                        ForgeError::cil(728, format!("starg {arg_idx} out of bounds"))
                    })?;
                    let (val, _) = sym_stack
                        .pop()
                        .ok_or_else(|| stack_underflow_err(&fn_name, decoded.offset, "starg"))?;
                    ir_insts.push(IrInst::StoreArg {
                        index: arg_idx,
                        value: val,
                        ty,
                    });
                }
                Instruction::LdLoc(loc_idx) => {
                    let ty = *all_locals.get(usize::from(loc_idx)).ok_or_else(|| {
                        ForgeError::cil(729, format!("ldloc {loc_idx} out of bounds"))
                    })?;
                    let dst = alloc_value(&mut value_types, ty)?;
                    ir_insts.push(IrInst::LoadLocal {
                        dst,
                        index: loc_idx,
                        ty,
                    });
                    sym_stack.push((dst, ty));
                }
                Instruction::StLoc(loc_idx) => {
                    let ty = *all_locals.get(usize::from(loc_idx)).ok_or_else(|| {
                        ForgeError::cil(729, format!("stloc {loc_idx} out of bounds"))
                    })?;
                    let (val, _) = sym_stack
                        .pop()
                        .ok_or_else(|| stack_underflow_err(&fn_name, decoded.offset, "stloc"))?;
                    ir_insts.push(IrInst::StoreLocal {
                        index: loc_idx,
                        value: val,
                        ty,
                    });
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
                | Instruction::Xor => {
                    let (rhs, _) = pop_val(&fn_name, decoded.offset, &mut sym_stack)?;
                    let (lhs, ty) = pop_val(&fn_name, decoded.offset, &mut sym_stack)?;
                    let dst = alloc_value(&mut value_types, ty)?;
                    let ir = match decoded.instruction {
                        Instruction::Add => IrInst::Add { dst, lhs, rhs, ty },
                        Instruction::Sub => IrInst::Sub { dst, lhs, rhs, ty },
                        Instruction::Mul => IrInst::Mul { dst, lhs, rhs, ty },
                        Instruction::Div => IrInst::Div { dst, lhs, rhs, ty },
                        Instruction::DivUn => IrInst::DivUn { dst, lhs, rhs, ty },
                        Instruction::Rem => IrInst::Rem { dst, lhs, rhs, ty },
                        Instruction::RemUn => IrInst::RemUn { dst, lhs, rhs, ty },
                        Instruction::And => IrInst::And { dst, lhs, rhs, ty },
                        Instruction::Or => IrInst::Or { dst, lhs, rhs, ty },
                        Instruction::Xor => IrInst::Xor { dst, lhs, rhs, ty },
                        _ => unreachable!(),
                    };
                    ir_insts.push(ir);
                    sym_stack.push((dst, ty));
                }
                Instruction::Shl | Instruction::Shr | Instruction::ShrUn => {
                    let (rhs, _) = pop_val(&fn_name, decoded.offset, &mut sym_stack)?;
                    let (lhs, ty) = pop_val(&fn_name, decoded.offset, &mut sym_stack)?;
                    let dst = alloc_value(&mut value_types, ty)?;
                    let ir = match decoded.instruction {
                        Instruction::Shl => IrInst::Shl { dst, lhs, rhs, ty },
                        Instruction::Shr => IrInst::Shr { dst, lhs, rhs, ty },
                        Instruction::ShrUn => IrInst::ShrUn { dst, lhs, rhs, ty },
                        _ => unreachable!(),
                    };
                    ir_insts.push(ir);
                    sym_stack.push((dst, ty));
                }
                Instruction::Neg | Instruction::Not => {
                    let (src, ty) = pop_val(&fn_name, decoded.offset, &mut sym_stack)?;
                    let dst = alloc_value(&mut value_types, ty)?;
                    let ir = match decoded.instruction {
                        Instruction::Neg => IrInst::Neg { dst, src, ty },
                        Instruction::Not => IrInst::Not { dst, src, ty },
                        _ => unreachable!(),
                    };
                    ir_insts.push(ir);
                    sym_stack.push((dst, ty));
                }
                Instruction::Ceq
                | Instruction::Cgt
                | Instruction::CgtUn
                | Instruction::Clt
                | Instruction::CltUn => {
                    let (rhs, _) = pop_val(&fn_name, decoded.offset, &mut sym_stack)?;
                    let (lhs, operand_ty) = pop_val(&fn_name, decoded.offset, &mut sym_stack)?;
                    let dst = alloc_value(&mut value_types, IrType::I32)?;
                    let ir = match decoded.instruction {
                        Instruction::Ceq => IrInst::Ceq {
                            dst,
                            lhs,
                            rhs,
                            operand_ty,
                        },
                        Instruction::Cgt => IrInst::Cgt {
                            dst,
                            lhs,
                            rhs,
                            operand_ty,
                        },
                        Instruction::CgtUn => IrInst::CgtUn {
                            dst,
                            lhs,
                            rhs,
                            operand_ty,
                        },
                        Instruction::Clt => IrInst::Clt {
                            dst,
                            lhs,
                            rhs,
                            operand_ty,
                        },
                        Instruction::CltUn => IrInst::CltUn {
                            dst,
                            lhs,
                            rhs,
                            operand_ty,
                        },
                        _ => unreachable!(),
                    };
                    ir_insts.push(ir);
                    sym_stack.push((dst, IrType::I32));
                }
                Instruction::ConvI1
                | Instruction::ConvI2
                | Instruction::ConvI4
                | Instruction::ConvU1
                | Instruction::ConvU2
                | Instruction::ConvU4 => {
                    let (src, src_ty) = pop_val(&fn_name, decoded.offset, &mut sym_stack)?;
                    let dst = alloc_value(&mut value_types, IrType::I32)?;
                    let ir = match decoded.instruction {
                        Instruction::ConvI1 => IrInst::ConvI1 { dst, src, src_ty },
                        Instruction::ConvI2 => IrInst::ConvI2 { dst, src, src_ty },
                        Instruction::ConvI4 => IrInst::ConvI4 { dst, src, src_ty },
                        Instruction::ConvU1 => IrInst::ConvU1 { dst, src, src_ty },
                        Instruction::ConvU2 => IrInst::ConvU2 { dst, src, src_ty },
                        Instruction::ConvU4 => IrInst::ConvU4 { dst, src, src_ty },
                        _ => unreachable!(),
                    };
                    ir_insts.push(ir);
                    sym_stack.push((dst, IrType::I32));
                }
                Instruction::ConvI8
                | Instruction::ConvI
                | Instruction::ConvU8
                | Instruction::ConvU => {
                    let (src, src_ty) = pop_val(&fn_name, decoded.offset, &mut sym_stack)?;
                    let dst = alloc_value(&mut value_types, IrType::I64)?;
                    let ir = match decoded.instruction {
                        Instruction::ConvI8 | Instruction::ConvI => {
                            IrInst::ConvI8 { dst, src, src_ty }
                        }
                        Instruction::ConvU8 | Instruction::ConvU => {
                            IrInst::ConvU8 { dst, src, src_ty }
                        }
                        _ => unreachable!(),
                    };
                    ir_insts.push(ir);
                    sym_stack.push((dst, IrType::I64));
                }
                Instruction::LdSFld(field_tok) => {
                    let desc = static_fields.get(&field_tok).ok_or_else(|| {
                        ForgeError::runtime(
                            730,
                            format!("missing static field descriptor for token {field_tok}"),
                        )
                    })?;
                    let dst = alloc_value(&mut value_types, desc.ty)?;
                    match desc.ty {
                        IrType::I32 => ir_insts.push(IrInst::LoadStaticI32 {
                            dst,
                            field_slot: desc.field_slot,
                        }),
                        IrType::I64 => ir_insts.push(IrInst::LoadStaticI64 {
                            dst,
                            field_slot: desc.field_slot,
                        }),
                        IrType::Ptr { .. } => {
                            return Ok(unsupported(format!(
                                "static field {field_tok} pointer load is outside JIT subset"
                            )));
                        }
                    }
                    sym_stack.push((dst, desc.ty));
                }
                Instruction::StSFld(field_tok) => {
                    let desc = static_fields.get(&field_tok).ok_or_else(|| {
                        ForgeError::runtime(
                            730,
                            format!("missing static field descriptor for token {field_tok}"),
                        )
                    })?;
                    let (val, _) = pop_val(&fn_name, decoded.offset, &mut sym_stack)?;
                    match desc.ty {
                        IrType::I32 => ir_insts.push(IrInst::StoreStaticI32 {
                            field_slot: desc.field_slot,
                            value: val,
                        }),
                        IrType::I64 => ir_insts.push(IrInst::StoreStaticI64 {
                            field_slot: desc.field_slot,
                            value: val,
                        }),
                        IrType::Ptr { .. } => {
                            return Ok(unsupported(format!(
                                "static field {field_tok} pointer store is outside JIT subset"
                            )));
                        }
                    }
                }
                Instruction::Call(callee_tok) => {
                    let desc = callees.get(&callee_tok).ok_or_else(|| {
                        ForgeError::runtime(
                            730,
                            format!("missing callee descriptor for token {callee_tok}"),
                        )
                    })?;
                    let mut args = Vec::with_capacity(desc.params.len());
                    for _ in 0..desc.params.len() {
                        let (v, _) = pop_val(&fn_name, decoded.offset, &mut sym_stack)?;
                        args.push(v);
                    }
                    args.reverse();

                    // Emit a GC safepoint immediately before every call site.
                    emit_safepoint(
                        &mut ir_insts,
                        &mut safepoints,
                        block_id,
                        decoded.offset,
                        &gc_local_slots,
                    )?;

                    let dst = match desc.return_type {
                        Some(ret_ty) => {
                            let id = alloc_value(&mut value_types, ret_ty)?;
                            sym_stack.push((id, ret_ty));
                            Some(id)
                        }
                        None => None,
                    };
                    ir_insts.push(IrInst::Call {
                        dst,
                        callee_index: desc.callee_index,
                        args,
                        return_type: desc.return_type,
                    });
                }
                Instruction::Br(_) => {
                    let target_offset = decoded
                        .branch_target()?
                        .ok_or_else(|| ForgeError::cil(731, "missing branch target for br"))?;
                    if target_offset <= decoded.offset {
                        emit_safepoint_poll(
                            &mut ir_insts,
                            &mut safepoints,
                            block_id,
                            decoded.offset,
                            &gc_local_slots,
                        )?;
                    }
                    let target = resolve_dense_block(target_offset)?;
                    emit_stack_spills(
                        &mut ir_insts,
                        &sym_stack,
                        &block_spill_slots[target.0 as usize],
                    );
                    terminator = Some(Terminator::Br { target });
                    break;
                }
                Instruction::BrFalse(_) | Instruction::BrTrue(_) => {
                    let (cond, cond_ty) = pop_val(&fn_name, decoded.offset, &mut sym_stack)?;
                    let target_offset = decoded.branch_target()?.ok_or_else(|| {
                        ForgeError::cil(731, "missing branch target for brfalse/brtrue")
                    })?;
                    if target_offset <= decoded.offset {
                        emit_safepoint_poll(
                            &mut ir_insts,
                            &mut safepoints,
                            block_id,
                            decoded.offset,
                            &gc_local_slots,
                        )?;
                    }
                    let target = resolve_dense_block(target_offset)?;
                    let fallthrough = resolve_dense_block(instructions[end].offset)?;
                    // Both successors receive identical stack values; spill into each successor's
                    // dedicated spill slots when non-empty.
                    emit_stack_spills(
                        &mut ir_insts,
                        &sym_stack,
                        &block_spill_slots[target.0 as usize],
                    );
                    if fallthrough != target {
                        emit_stack_spills(
                            &mut ir_insts,
                            &sym_stack,
                            &block_spill_slots[fallthrough.0 as usize],
                        );
                    }
                    terminator = Some(if matches!(decoded.instruction, Instruction::BrFalse(_)) {
                        Terminator::BrFalse {
                            cond,
                            cond_ty,
                            target,
                            fallthrough,
                        }
                    } else {
                        Terminator::BrTrue {
                            cond,
                            cond_ty,
                            target,
                            fallthrough,
                        }
                    });
                    break;
                }
                Instruction::Beq(_)
                | Instruction::Bge(_)
                | Instruction::BgeUn(_)
                | Instruction::Bgt(_)
                | Instruction::BgtUn(_)
                | Instruction::Ble(_)
                | Instruction::BleUn(_)
                | Instruction::Blt(_)
                | Instruction::BltUn(_)
                | Instruction::BneUn(_) => {
                    let (rhs, _) = pop_val(&fn_name, decoded.offset, &mut sym_stack)?;
                    let (lhs, operand_ty) = pop_val(&fn_name, decoded.offset, &mut sym_stack)?;
                    let target_offset = decoded.branch_target()?.ok_or_else(|| {
                        ForgeError::cil(731, "missing branch target for conditional branch")
                    })?;
                    if target_offset <= decoded.offset {
                        emit_safepoint_poll(
                            &mut ir_insts,
                            &mut safepoints,
                            block_id,
                            decoded.offset,
                            &gc_local_slots,
                        )?;
                    }
                    let target = resolve_dense_block(target_offset)?;
                    let fallthrough = resolve_dense_block(instructions[end].offset)?;
                    emit_stack_spills(
                        &mut ir_insts,
                        &sym_stack,
                        &block_spill_slots[target.0 as usize],
                    );
                    if fallthrough != target {
                        emit_stack_spills(
                            &mut ir_insts,
                            &sym_stack,
                            &block_spill_slots[fallthrough.0 as usize],
                        );
                    }
                    let kind = match decoded.instruction {
                        Instruction::Beq(_) => CondBranchKind::Beq,
                        Instruction::Bge(_) => CondBranchKind::Bge,
                        Instruction::BgeUn(_) => CondBranchKind::BgeUn,
                        Instruction::Bgt(_) => CondBranchKind::Bgt,
                        Instruction::BgtUn(_) => CondBranchKind::BgtUn,
                        Instruction::Ble(_) => CondBranchKind::Ble,
                        Instruction::BleUn(_) => CondBranchKind::BleUn,
                        Instruction::Blt(_) => CondBranchKind::Blt,
                        Instruction::BltUn(_) => CondBranchKind::BltUn,
                        Instruction::BneUn(_) => CondBranchKind::BneUn,
                        _ => unreachable!(),
                    };
                    terminator = Some(Terminator::CondBr {
                        kind,
                        lhs,
                        rhs,
                        operand_ty,
                        target,
                        fallthrough,
                    });
                    break;
                }
                Instruction::Ret => {
                    let ret = match return_type {
                        Some(expected) => {
                            let (val, ty) = pop_val(&fn_name, decoded.offset, &mut sym_stack)?;
                            if ty != expected {
                                return Err(ForgeError::cil(
                                    732,
                                    format!(
                                        "method `{fn_name}` ret value type {ty} does not match signature {expected}"
                                    ),
                                ));
                            }
                            Some((val, ty))
                        }
                        None => None,
                    };
                    terminator = Some(Terminator::Ret(ret));
                    break;
                }
                other => {
                    return Ok(unsupported(format!(
                        "unsupported CIL opcode `{other}` at IL_{:04X}",
                        decoded.offset
                    )));
                }
            }
        }

        let final_terminator = if let Some(term) = terminator {
            term
        } else {
            let fallthrough = resolve_dense_block(instructions[end].offset)?;
            emit_stack_spills(
                &mut ir_insts,
                &sym_stack,
                &block_spill_slots[fallthrough.0 as usize],
            );
            Terminator::Br {
                target: fallthrough,
            }
        };

        blocks.push(BasicBlock {
            id: block_id,
            il_start_offset,
            instructions: ir_insts,
            terminator: final_terminator,
        });
    }

    let ir_fn = IrFunction {
        name: fn_name,
        params,
        return_type,
        locals: all_locals,
        value_types,
        blocks,
        safepoints,
    };
    ir_fn.validate()?;
    Ok(LoweringOutcome::Lowered(ir_fn))
}

fn check_instruction_supported<S: BuildHasher, S2: BuildHasher>(
    inst: Instruction,
    callees: &HashMap<MetadataToken, CalleeDescriptor, S>,
    static_fields: &HashMap<MetadataToken, StaticFieldDescriptor, S2>,
) -> Option<String> {
    match inst {
        Instruction::Nop
        | Instruction::Dup
        | Instruction::Pop
        | Instruction::LdcI4(_)
        | Instruction::LdcI8(_)
        | Instruction::LdArg(_)
        | Instruction::StArg(_)
        | Instruction::LdLoc(_)
        | Instruction::StLoc(_)
        | Instruction::Add
        | Instruction::Sub
        | Instruction::Mul
        | Instruction::Div
        | Instruction::DivUn
        | Instruction::Rem
        | Instruction::RemUn
        | Instruction::Neg
        | Instruction::And
        | Instruction::Or
        | Instruction::Xor
        | Instruction::Not
        | Instruction::Shl
        | Instruction::Shr
        | Instruction::ShrUn
        | Instruction::Ceq
        | Instruction::Cgt
        | Instruction::CgtUn
        | Instruction::Clt
        | Instruction::CltUn
        | Instruction::ConvI1
        | Instruction::ConvI2
        | Instruction::ConvI4
        | Instruction::ConvI8
        | Instruction::ConvU1
        | Instruction::ConvU2
        | Instruction::ConvU4
        | Instruction::ConvU8
        | Instruction::ConvI
        | Instruction::ConvU
        | Instruction::Br(_)
        | Instruction::BrFalse(_)
        | Instruction::BrTrue(_)
        | Instruction::Beq(_)
        | Instruction::Bge(_)
        | Instruction::BgeUn(_)
        | Instruction::Bgt(_)
        | Instruction::BgtUn(_)
        | Instruction::Ble(_)
        | Instruction::BleUn(_)
        | Instruction::Blt(_)
        | Instruction::BltUn(_)
        | Instruction::BneUn(_)
        | Instruction::Ret => None,
        Instruction::Call(tok) => {
            if callees.contains_key(&tok) {
                None
            } else {
                Some(format!("unsupported call target {tok}"))
            }
        }
        Instruction::LdSFld(tok) | Instruction::StSFld(tok) => {
            if static_fields.contains_key(&tok) {
                None
            } else {
                Some(format!("unsupported static field target {tok}"))
            }
        }
        other => Some(format!("unsupported CIL instruction `{other}`")),
    }
}

enum TypeStepFlow {
    Continue,
    Branch(usize),
    CondBranch(usize),
    Return,
}

#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
fn simulate_type_step<S: BuildHasher, S2: BuildHasher>(
    fn_name: &str,
    decoded: DecodedInstruction,
    stack: &mut Vec<IrType>,
    params: &[IrType],
    locals: &[IrType],
    return_type: Option<IrType>,
    callees: &HashMap<MetadataToken, CalleeDescriptor, S>,
    static_fields: &HashMap<MetadataToken, StaticFieldDescriptor, S2>,
) -> Result<TypeStepFlow> {
    let off = decoded.offset;
    match decoded.instruction {
        Instruction::Nop => Ok(TypeStepFlow::Continue),
        Instruction::Dup => {
            let top = *stack
                .last()
                .ok_or_else(|| stack_underflow_err(fn_name, off, "dup"))?;
            stack.push(top);
            Ok(TypeStepFlow::Continue)
        }
        Instruction::Pop => {
            let _ = stack
                .pop()
                .ok_or_else(|| stack_underflow_err(fn_name, off, "pop"))?;
            Ok(TypeStepFlow::Continue)
        }
        Instruction::LdcI4(_) => {
            stack.push(IrType::I32);
            Ok(TypeStepFlow::Continue)
        }
        Instruction::LdcI8(_) => {
            stack.push(IrType::I64);
            Ok(TypeStepFlow::Continue)
        }
        Instruction::LdArg(idx) => {
            let ty = *params.get(usize::from(idx)).ok_or_else(|| {
                ForgeError::cil(728, format!("method `{fn_name}` ldarg {idx} out of bounds"))
            })?;
            stack.push(ty);
            Ok(TypeStepFlow::Continue)
        }
        Instruction::StArg(idx) => {
            let expected = *params.get(usize::from(idx)).ok_or_else(|| {
                ForgeError::cil(728, format!("method `{fn_name}` starg {idx} out of bounds"))
            })?;
            let actual = pop_ty(fn_name, off, stack, "starg")?;
            check_ty_eq(fn_name, off, expected, actual, "starg")?;
            Ok(TypeStepFlow::Continue)
        }
        Instruction::LdLoc(idx) => {
            let ty = *locals.get(usize::from(idx)).ok_or_else(|| {
                ForgeError::cil(729, format!("method `{fn_name}` ldloc {idx} out of bounds"))
            })?;
            stack.push(ty);
            Ok(TypeStepFlow::Continue)
        }
        Instruction::StLoc(idx) => {
            let expected = *locals.get(usize::from(idx)).ok_or_else(|| {
                ForgeError::cil(729, format!("method `{fn_name}` stloc {idx} out of bounds"))
            })?;
            let actual = pop_ty(fn_name, off, stack, "stloc")?;
            check_ty_eq(fn_name, off, expected, actual, "stloc")?;
            Ok(TypeStepFlow::Continue)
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
        | Instruction::Xor => {
            let rhs = pop_ty(fn_name, off, stack, "binary")?;
            let lhs = pop_ty(fn_name, off, stack, "binary")?;
            check_ty_eq(fn_name, off, lhs, rhs, "binary")?;
            stack.push(lhs);
            Ok(TypeStepFlow::Continue)
        }
        Instruction::Shl | Instruction::Shr | Instruction::ShrUn => {
            let _shift_amt = pop_ty(fn_name, off, stack, "shift")?;
            let lhs = pop_ty(fn_name, off, stack, "shift")?;
            stack.push(lhs);
            Ok(TypeStepFlow::Continue)
        }
        Instruction::Neg | Instruction::Not => {
            let src = pop_ty(fn_name, off, stack, "unary")?;
            stack.push(src);
            Ok(TypeStepFlow::Continue)
        }
        Instruction::Ceq
        | Instruction::Cgt
        | Instruction::CgtUn
        | Instruction::Clt
        | Instruction::CltUn => {
            let rhs = pop_ty(fn_name, off, stack, "cmp")?;
            let lhs = pop_ty(fn_name, off, stack, "cmp")?;
            check_ty_eq(fn_name, off, lhs, rhs, "cmp")?;
            stack.push(IrType::I32);
            Ok(TypeStepFlow::Continue)
        }
        Instruction::ConvI1
        | Instruction::ConvI2
        | Instruction::ConvI4
        | Instruction::ConvU1
        | Instruction::ConvU2
        | Instruction::ConvU4 => {
            let _ = pop_ty(fn_name, off, stack, "conv32")?;
            stack.push(IrType::I32);
            Ok(TypeStepFlow::Continue)
        }
        Instruction::ConvI8 | Instruction::ConvI | Instruction::ConvU8 | Instruction::ConvU => {
            let _ = pop_ty(fn_name, off, stack, "conv64")?;
            stack.push(IrType::I64);
            Ok(TypeStepFlow::Continue)
        }
        Instruction::LdSFld(tok) => {
            let desc = static_fields.get(&tok).ok_or_else(|| {
                ForgeError::runtime(730, format!("missing static field descriptor for {tok}"))
            })?;
            stack.push(desc.ty);
            Ok(TypeStepFlow::Continue)
        }
        Instruction::StSFld(tok) => {
            let desc = static_fields.get(&tok).ok_or_else(|| {
                ForgeError::runtime(730, format!("missing static field descriptor for {tok}"))
            })?;
            let actual = pop_ty(fn_name, off, stack, "stsfld")?;
            check_ty_eq(fn_name, off, desc.ty, actual, "stsfld")?;
            Ok(TypeStepFlow::Continue)
        }
        Instruction::Call(tok) => {
            let desc = callees.get(&tok).ok_or_else(|| {
                ForgeError::runtime(730, format!("missing callee descriptor for {tok}"))
            })?;
            for &expected in desc.params.iter().rev() {
                let actual = pop_ty(fn_name, off, stack, "call")?;
                check_ty_eq(fn_name, off, expected, actual, "call")?;
            }
            if let Some(ret_ty) = desc.return_type {
                stack.push(ret_ty);
            }
            Ok(TypeStepFlow::Continue)
        }
        Instruction::Br(_) => {
            let target = decoded
                .branch_target()?
                .ok_or_else(|| ForgeError::cil(731, "missing branch target"))?;
            Ok(TypeStepFlow::Branch(target))
        }
        Instruction::BrFalse(_) | Instruction::BrTrue(_) => {
            let _cond = pop_ty(fn_name, off, stack, "brfalse/brtrue")?;
            let target = decoded
                .branch_target()?
                .ok_or_else(|| ForgeError::cil(731, "missing branch target"))?;
            Ok(TypeStepFlow::CondBranch(target))
        }
        Instruction::Beq(_)
        | Instruction::Bge(_)
        | Instruction::BgeUn(_)
        | Instruction::Bgt(_)
        | Instruction::BgtUn(_)
        | Instruction::Ble(_)
        | Instruction::BleUn(_)
        | Instruction::Blt(_)
        | Instruction::BltUn(_)
        | Instruction::BneUn(_) => {
            let rhs = pop_ty(fn_name, off, stack, "cond_br")?;
            let lhs = pop_ty(fn_name, off, stack, "cond_br")?;
            check_ty_eq(fn_name, off, lhs, rhs, "cond_br")?;
            let target = decoded
                .branch_target()?
                .ok_or_else(|| ForgeError::cil(731, "missing branch target"))?;
            Ok(TypeStepFlow::CondBranch(target))
        }
        Instruction::Ret => {
            if let Some(expected) = return_type {
                let actual = pop_ty(fn_name, off, stack, "ret")?;
                check_ty_eq(fn_name, off, expected, actual, "ret")?;
            }
            if !stack.is_empty() {
                return Err(ForgeError::cil(
                    733,
                    format!(
                        "method `{fn_name}` ret at IL_{off:04X} leaves {} leftover values on evaluation stack",
                        stack.len()
                    ),
                ));
            }
            Ok(TypeStepFlow::Return)
        }
        other => Err(ForgeError::cil(
            734,
            format!("unexpected unsupported instruction `{other}` during type analysis"),
        )),
    }
}

fn raw_block_for_offset(
    fn_name: &str,
    target_offset: usize,
    offset_to_idx: &HashMap<usize, usize>,
    inst_idx_to_raw_block: &HashMap<usize, usize>,
) -> Result<usize> {
    let &inst_idx = offset_to_idx.get(&target_offset).ok_or_else(|| {
        ForgeError::cil(
            722,
            format!("method `{fn_name}` missing instruction at IL_{target_offset:04X}"),
        )
    })?;
    inst_idx_to_raw_block
        .get(&inst_idx)
        .copied()
        .ok_or_else(|| {
            ForgeError::cil(
                722,
                format!("method `{fn_name}` IL_{target_offset:04X} is not a basic block leader"),
            )
        })
}

fn merge_entry_stack(
    fn_name: &str,
    target_raw: usize,
    incoming: &[IrType],
    entry_stacks: &mut [Option<Vec<IrType>>],
    worklist: &mut VecDeque<usize>,
) -> Result<()> {
    match &entry_stacks[target_raw] {
        None => {
            entry_stacks[target_raw] = Some(incoming.to_vec());
            worklist.push_back(target_raw);
            Ok(())
        }
        Some(existing) if existing.as_slice() == incoming => Ok(()),
        Some(existing) => Err(ForgeError::cil(
            735,
            format!(
                "method `{fn_name}` inconsistent evaluation stack at block {target_raw}: existing={existing:?}, incoming={incoming:?}"
            ),
        )),
    }
}

fn alloc_value(value_types: &mut Vec<IrType>, ty: IrType) -> Result<ValueId> {
    let id = u32::try_from(value_types.len())
        .map_err(|_| ForgeError::runtime(736, "IR SSA value count exceeds u32::MAX"))?;
    value_types.push(ty);
    Ok(ValueId(id))
}

fn emit_safepoint(
    ir_insts: &mut Vec<IrInst>,
    safepoints: &mut Vec<SafepointMetadata>,
    block: BlockId,
    il_offset: usize,
    gc_local_slots: &[u16],
) -> Result<()> {
    let id = SafepointId(
        u32::try_from(safepoints.len())
            .map_err(|_| ForgeError::runtime(737, "IR safepoint count exceeds u32::MAX"))?,
    );
    let live_gc_slots = gc_local_slots.to_vec();
    safepoints.push(SafepointMetadata {
        id,
        block,
        il_offset,
        live_gc_slots: live_gc_slots.clone(),
    });
    ir_insts.push(IrInst::Safepoint { id, live_gc_slots });
    Ok(())
}

fn emit_safepoint_poll(
    ir_insts: &mut Vec<IrInst>,
    safepoints: &mut Vec<SafepointMetadata>,
    block: BlockId,
    il_offset: usize,
    gc_local_slots: &[u16],
) -> Result<()> {
    let id = SafepointId(
        u32::try_from(safepoints.len())
            .map_err(|_| ForgeError::runtime(737, "IR safepoint count exceeds u32::MAX"))?,
    );
    let live_gc_slots = gc_local_slots.to_vec();
    safepoints.push(SafepointMetadata {
        id,
        block,
        il_offset,
        live_gc_slots: live_gc_slots.clone(),
    });
    ir_insts.push(IrInst::SafepointPoll { id, live_gc_slots });
    Ok(())
}

fn emit_stack_spills(
    ir_insts: &mut Vec<IrInst>,
    sym_stack: &[(ValueId, IrType)],
    spill_slots: &[(u16, IrType)],
) {
    for (&(val, _), &(slot_idx, ty)) in sym_stack.iter().zip(spill_slots.iter()) {
        ir_insts.push(IrInst::StoreLocal {
            index: slot_idx,
            value: val,
            ty,
        });
    }
}

fn pop_ty(fn_name: &str, offset: usize, stack: &mut Vec<IrType>, op: &str) -> Result<IrType> {
    stack
        .pop()
        .ok_or_else(|| stack_underflow_err(fn_name, offset, op))
}

fn pop_val(
    fn_name: &str,
    offset: usize,
    stack: &mut Vec<(ValueId, IrType)>,
) -> Result<(ValueId, IrType)> {
    stack
        .pop()
        .ok_or_else(|| stack_underflow_err(fn_name, offset, "operand"))
}

fn stack_underflow_err(fn_name: &str, offset: usize, op: &str) -> ForgeError {
    ForgeError::cil(
        738,
        format!("method `{fn_name}` evaluation stack underflow at IL_{offset:04X} ({op})"),
    )
}

fn check_ty_eq(
    fn_name: &str,
    offset: usize,
    expected: IrType,
    actual: IrType,
    op: &str,
) -> Result<()> {
    if expected != actual {
        return Err(ForgeError::cil(
            739,
            format!(
                "method `{fn_name}` type mismatch at IL_{offset:04X} ({op}): expected {expected}, got {actual}"
            ),
        ));
    }
    Ok(())
}
