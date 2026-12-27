//! Deterministic multi-pass SSA/CFG optimization pipeline for `forge-ir`.
//!
//! Strictly `#![forbid(unsafe_code)]` and `#![deny(missing_docs)]`. Designed for
//! `ForgeCLR`'s Tier 2 optimizing Windows x64 JIT backend (ADR-005), preserving exact
//! `ECMA-335` integer wrapping, guarded division/overflow traps, GC safepoint metadata,
//! and side-effect ordering.

use std::collections::{HashMap, HashSet, VecDeque};

use forge_foundation::{ForgeError, Result};

use crate::ir::{BasicBlock, CondBranchKind, IrFunction, IrInst, IrModule, Terminator};
use crate::types::{BlockId, IrType, SafepointId, SafepointMetadata, ValueId};

/// Maximum fixpoint iterations executed by [`optimize_function`] to guarantee fast,
/// bounded, deterministic compilation time.
const MAX_OPT_PASSES: usize = 8;

/// Deterministic summary of IR optimizations applied by [`optimize_function`] or
/// [`optimize_module`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OptStats {
    /// Compile-time constant unary/binary expressions and constant branches folded.
    pub constants_folded: usize,
    /// Algebraic identities and strength reductions applied (e.g., `x + 0`, `x * 2^k`).
    pub algebraic_simplifications: usize,
    /// Redundant SSA copies, promoted locals, and forwarded local/arg loads eliminated.
    pub copies_propagated: usize,
    /// Dead pure instructions, dead scalar local stores, and unreachable blocks removed.
    pub dead_instructions_removed: usize,
    /// Number of optimization fixpoint iterations executed.
    pub passes_run: usize,
}

impl OptStats {
    /// Returns the total count of individual IR simplifications performed across all passes.
    pub const fn total_optimizations(&self) -> usize {
        self.constants_folded
            + self.algebraic_simplifications
            + self.copies_propagated
            + self.dead_instructions_removed
    }

    /// Accumulates counters from `other` into `self`.
    pub const fn merge(&mut self, other: Self) {
        self.constants_folded += other.constants_folded;
        self.algebraic_simplifications += other.algebraic_simplifications;
        self.copies_propagated += other.copies_propagated;
        self.dead_instructions_removed += other.dead_instructions_removed;
        self.passes_run += other.passes_run;
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConstVal {
    I32(i32),
    I64(i64),
    F32(u32),
    F64(u64),
}

impl ConstVal {
    const fn is_zero(self) -> bool {
        match self {
            Self::I32(v) => v == 0,
            Self::I64(v) => v == 0,
            Self::F32(_) | Self::F64(_) => false,
        }
    }

    const fn is_one(self) -> bool {
        match self {
            Self::I32(v) => v == 1,
            Self::I64(v) => v == 1,
            Self::F32(_) | Self::F64(_) => false,
        }
    }

    const fn is_neg_one(self) -> bool {
        match self {
            Self::I32(v) => v == -1,
            Self::I64(v) => v == -1,
            Self::F32(_) | Self::F64(_) => false,
        }
    }

    const fn low_u32(self) -> u32 {
        match self {
            Self::I32(v) => v.cast_unsigned(),
            Self::I64(v) => {
                let b = v.to_le_bytes();
                u32::from_le_bytes([b[0], b[1], b[2], b[3]])
            }
            Self::F32(b) => b,
            Self::F64(b) => {
                let bytes = b.to_le_bytes();
                u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
            }
        }
    }

    fn to_le_bytes_64(self) -> [u8; 8] {
        match self {
            Self::I32(v) => i64::from(v).to_le_bytes(),
            Self::I64(v) => v.to_le_bytes(),
            Self::F32(bits) => u64::from(bits).to_le_bytes(),
            Self::F64(bits) => bits.to_le_bytes(),
        }
    }

    /// Returns `Some(k)` when this constant is a positive power of two `2^k` (`k >= 1`)
    /// safe for replacing wrapping multiplication with a left shift.
    const fn power_of_two_shift(self) -> Option<u32> {
        match self {
            Self::I32(v) if v > 1 && v.cast_unsigned().is_power_of_two() => {
                Some(v.cast_unsigned().trailing_zeros())
            }
            Self::I64(v) if v > 1 && v.cast_unsigned().is_power_of_two() => {
                Some(v.cast_unsigned().trailing_zeros())
            }
            _ => None,
        }
    }
}

/// Optimizes every [`IrFunction`] inside `module` in place and returns aggregated
/// [`OptStats`].
///
/// # Errors
///
/// Returns a [`ForgeError`] if `module` fails structural validation before or after
/// optimization.
pub fn optimize_module(module: &mut IrModule) -> Result<OptStats> {
    module.validate()?;
    let mut total = OptStats::default();
    for func in &mut module.functions {
        let fn_stats = optimize_function(func)?;
        total.merge(fn_stats);
    }
    module.validate()?;
    Ok(total)
}

/// Runs FORGE's multi-pass deterministic SSA/CFG optimization pipeline on `func` in place:
///
/// 1. Local-slot promotion (mem2reg-lite), intra-block redundant load forwarding, copy
///    propagation, and dead scalar local store elimination.
/// 2. Constant folding (unary/binary integer ops, conversions, and constant branches).
/// 3. Algebraic identities and strength reductions (`x + 0`, `x * 1`, `x * 0`, `x * 2^k`,
///    `x - x`, `x ^ x`, `x & -1`, `x / 1`, identity shifts/conversions).
/// 4. Unreachable basic block pruning with safepoint metadata remapping.
/// 5. Dead code elimination (preserving all side-effecting ops and guarded traps).
/// 6. Dense `ValueId` compaction when dead SSA values were removed.
///
/// # Errors
///
/// Returns a [`ForgeError`] if `func` fails structural validation before or after
/// optimization.
pub fn optimize_function(func: &mut IrFunction) -> Result<OptStats> {
    func.validate()?;
    let mut stats = OptStats::default();

    for _ in 0..MAX_OPT_PASSES {
        let before = stats.total_optimizations();
        stats.passes_run += 1;

        pass_promote_and_forward_locals(func, &mut stats);
        pass_fold_constants_and_algebraic(func, &mut stats)?;
        pass_prune_unreachable_blocks(func, &mut stats)?;
        pass_dead_code_elimination(func, &mut stats);

        if stats.total_optimizations() == before {
            break;
        }
    }

    compact_value_ids(func)?;
    func.validate()?;
    Ok(stats)
}

/// Pass 1: Promotes single-definition entry-block scalar locals, forwards redundant
/// intra-block scalar `LoadLocal`/`LoadArg` instructions, eliminates dead scalar local
/// stores, and rewrites all propagated SSA value aliases.
#[allow(clippy::too_many_lines)]
fn pass_promote_and_forward_locals(func: &mut IrFunction, stats: &mut OptStats) {
    let single_def_values = compute_single_def_values(func);
    let entry_has_predecessors = entry_block_has_predecessors(func);

    // Count stores to each local slot across the whole function.
    let mut local_store_count = vec![0usize; func.locals.len()];
    let mut entry_single_store: Vec<Option<(usize, ValueId, IrType)>> =
        vec![None; func.locals.len()];
    for (b_idx, block) in func.blocks.iter().enumerate() {
        for (i_idx, inst) in block.instructions.iter().enumerate() {
            if let IrInst::StoreLocal { index, value, ty } = *inst {
                let slot = usize::from(index);
                local_store_count[slot] += 1;
                if b_idx == 0 {
                    entry_single_store[slot] = Some((i_idx, value, ty));
                }
            }
        }
    }

    // Determine which values are defined in block 0 before a given instruction index.
    let mut block0_def_pos: HashMap<ValueId, usize> = HashMap::new();
    if let Some(entry) = func.blocks.first() {
        for (i_idx, inst) in entry.instructions.iter().enumerate() {
            if let Some(dst) = inst_dst(inst)
                && single_def_values.contains(&dst)
            {
                block0_def_pos.insert(dst, i_idx);
            }
        }
    }

    // Cross-block single-def scalar local promotion:
    // If block 0 has no predecessors and scalar local `k` is stored exactly once in block 0
    // with a value defined earlier in block 0, every LoadLocal(k) in blocks > 0 (and after
    // the store in block 0) sees that exact SSA value!
    let mut promoted_entry_locals: HashMap<u16, (usize, ValueId, IrType)> = HashMap::new();
    if !entry_has_predecessors {
        for (slot, &count) in local_store_count.iter().enumerate() {
            if count == 1
                && !func.locals[slot].is_gc_ref()
                && let Some((store_pos, val, ty)) = entry_single_store[slot]
                && block0_def_pos
                    .get(&val)
                    .is_some_and(|&def_pos| def_pos < store_pos)
                && let Ok(slot_u16) = u16::try_from(slot)
            {
                promoted_entry_locals.insert(slot_u16, (store_pos, val, ty));
            }
        }
    }

    // Also identify scalar locals with ZERO stores anywhere (always 0 due to ECMA-335 initlocals).
    let zero_only_locals: HashSet<u16> = local_store_count
        .iter()
        .enumerate()
        .filter_map(|(slot, &count)| {
            if count == 0 && !func.locals[slot].is_gc_ref() {
                u16::try_from(slot).ok()
            } else {
                None
            }
        })
        .collect();

    let mut copy_map: HashMap<ValueId, ValueId> = HashMap::new();

    for (b_idx, block) in func.blocks.iter_mut().enumerate() {
        let mut local_val: HashMap<u16, ValueId> = HashMap::new();
        let mut arg_val: HashMap<u16, ValueId> = HashMap::new();
        let mut new_insts = Vec::with_capacity(block.instructions.len());

        for (i_idx, mut inst) in block.instructions.drain(..).enumerate() {
            rewrite_inst_uses(&mut inst, &copy_map);

            match inst {
                IrInst::LoadLocal { dst, index, ty } if !ty.is_gc_ref() => {
                    if zero_only_locals.contains(&index) {
                        let zero_inst = match ty {
                            IrType::I32 => IrInst::ConstI32 { dst, value: 0 },
                            IrType::I64 | IrType::Ptr { .. } => IrInst::ConstI64 { dst, value: 0 },
                            IrType::F32 => IrInst::ConstF32 { dst, bits: 0 },
                            IrType::F64 => IrInst::ConstF64 { dst, bits: 0 },
                        };
                        stats.constants_folded += 1;
                        new_insts.push(zero_inst);
                        continue;
                    }
                    if let Some(&known) = local_val.get(&index)
                        && func
                            .value_types
                            .get(known.0 as usize)
                            .is_some_and(|&kty| kty == ty)
                        && single_def_values.contains(&dst)
                    {
                        copy_map.insert(dst, resolve_copy(known, &copy_map));
                        stats.copies_propagated += 1;
                        continue;
                    }
                    if let Some(&(store_pos, val, pty)) = promoted_entry_locals.get(&index)
                        && pty == ty
                        && (b_idx > 0 || i_idx > store_pos)
                        && single_def_values.contains(&dst)
                    {
                        copy_map.insert(dst, resolve_copy(val, &copy_map));
                        stats.copies_propagated += 1;
                        continue;
                    }
                    if single_def_values.contains(&dst) {
                        local_val.insert(index, dst);
                    }
                    new_insts.push(inst);
                }
                IrInst::StoreLocal { index, value, ty } if !ty.is_gc_ref() => {
                    let resolved = resolve_copy(value, &copy_map);
                    if local_val.get(&index).copied() == Some(resolved) {
                        // Redundant store of the exact same value already held in this local.
                        stats.dead_instructions_removed += 1;
                        continue;
                    }
                    local_val.insert(index, resolved);
                    new_insts.push(IrInst::StoreLocal {
                        index,
                        value: resolved,
                        ty,
                    });
                }
                IrInst::LoadArg { dst, index, ty } if !ty.is_gc_ref() => {
                    if let Some(&known) = arg_val.get(&index)
                        && func
                            .value_types
                            .get(known.0 as usize)
                            .is_some_and(|&kty| kty == ty)
                        && single_def_values.contains(&dst)
                    {
                        copy_map.insert(dst, resolve_copy(known, &copy_map));
                        stats.copies_propagated += 1;
                        continue;
                    }
                    if single_def_values.contains(&dst) {
                        arg_val.insert(index, dst);
                    }
                    new_insts.push(inst);
                }
                IrInst::StoreArg { index, value, ty } if !ty.is_gc_ref() => {
                    let resolved = resolve_copy(value, &copy_map);
                    if arg_val.get(&index).copied() == Some(resolved) {
                        stats.dead_instructions_removed += 1;
                        continue;
                    }
                    arg_val.insert(index, resolved);
                    new_insts.push(IrInst::StoreArg {
                        index,
                        value: resolved,
                        ty,
                    });
                }
                other => new_insts.push(other),
            }
        }

        block.instructions = new_insts;
        rewrite_terminator_uses(&mut block.terminator, &copy_map);
    }

    // Apply any copies discovered in earlier blocks to later blocks / terminators too.
    if !copy_map.is_empty() {
        apply_copy_map(func, &copy_map);
    }

    // Intra-block dead store elimination for scalar locals & args:
    // If a scalar StoreLocal(k) is overwritten by another StoreLocal(k) in the same block
    // with no intervening LoadLocal(k), the earlier store is dead.
    for block in &mut func.blocks {
        let mut overwritten_locals: HashSet<u16> = HashSet::new();
        let mut overwritten_args: HashSet<u16> = HashSet::new();
        let mut keep = vec![true; block.instructions.len()];

        for (i_idx, inst) in block.instructions.iter().enumerate().rev() {
            match *inst {
                IrInst::LoadLocal { index, .. } => {
                    overwritten_locals.remove(&index);
                }
                IrInst::StoreLocal { index, ty, .. } if !ty.is_gc_ref() => {
                    if overwritten_locals.contains(&index) {
                        keep[i_idx] = false;
                        stats.dead_instructions_removed += 1;
                    } else {
                        overwritten_locals.insert(index);
                    }
                }
                IrInst::LoadArg { index, .. } => {
                    overwritten_args.remove(&index);
                }
                IrInst::StoreArg { index, ty, .. } if !ty.is_gc_ref() => {
                    if overwritten_args.contains(&index) {
                        keep[i_idx] = false;
                        stats.dead_instructions_removed += 1;
                    } else {
                        overwritten_args.insert(index);
                    }
                }
                _ => {}
            }
        }

        if keep.iter().any(|&k| !k) {
            let mut idx = 0usize;
            block.instructions.retain(|_| {
                let k = keep[idx];
                idx += 1;
                k
            });
        }
    }

    // Function-wide write-only scalar local/arg store elimination:
    // If a scalar local (or arg) is NEVER loaded anywhere in the function, all stores to it
    // are provably dead (locals/args have no address-taken aliasing in forge-ir).
    let mut loaded_locals = vec![false; func.locals.len()];
    let mut loaded_args = vec![false; func.params.len()];
    for block in &func.blocks {
        for inst in &block.instructions {
            match *inst {
                IrInst::LoadLocal { index, .. } => loaded_locals[usize::from(index)] = true,
                IrInst::LoadArg { index, .. } => loaded_args[usize::from(index)] = true,
                _ => {}
            }
        }
    }

    for block in &mut func.blocks {
        block.instructions.retain(|inst| match *inst {
            IrInst::StoreLocal { index, ty, .. }
                if !ty.is_gc_ref() && !loaded_locals[usize::from(index)] =>
            {
                stats.dead_instructions_removed += 1;
                false
            }
            IrInst::StoreArg { index, ty, .. }
                if !ty.is_gc_ref() && !loaded_args[usize::from(index)] =>
            {
                stats.dead_instructions_removed += 1;
                false
            }
            _ => true,
        });
    }
}

/// Pass 2: Folds compile-time constant unary/binary/conversion ops and constant conditional
/// branches, and applies algebraic identities & power-of-two strength reductions.
#[allow(clippy::too_many_lines)]
fn pass_fold_constants_and_algebraic(func: &mut IrFunction, stats: &mut OptStats) -> Result<()> {
    let single_def_values = compute_single_def_values(func);
    let mut consts: HashMap<ValueId, ConstVal> = HashMap::new();
    let mut copy_map: HashMap<ValueId, ValueId> = HashMap::new();

    // Seed known constants from all blocks first (valid because single-def SSA values are
    // immutable across the entire function).
    for block in &func.blocks {
        for inst in &block.instructions {
            match *inst {
                IrInst::ConstI32 { dst, value } if single_def_values.contains(&dst) => {
                    consts.insert(dst, ConstVal::I32(value));
                }
                IrInst::ConstI64 { dst, value } if single_def_values.contains(&dst) => {
                    consts.insert(dst, ConstVal::I64(value));
                }
                IrInst::ConstF32 { dst, bits } if single_def_values.contains(&dst) => {
                    consts.insert(dst, ConstVal::F32(bits));
                }
                IrInst::ConstF64 { dst, bits } if single_def_values.contains(&dst) => {
                    consts.insert(dst, ConstVal::F64(bits));
                }
                _ => {}
            }
        }
    }

    for b_idx in 0..func.blocks.len() {
        let old_insts = core::mem::take(&mut func.blocks[b_idx].instructions);
        let mut new_insts = Vec::with_capacity(old_insts.len());

        for mut inst in old_insts {
            rewrite_inst_uses(&mut inst, &copy_map);

            match simplify_inst(&inst, &consts, &single_def_values, &mut func.value_types)? {
                SimplifyAction::Keep => {
                    match inst {
                        IrInst::ConstI32 { dst, value } if single_def_values.contains(&dst) => {
                            consts.insert(dst, ConstVal::I32(value));
                        }
                        IrInst::ConstI64 { dst, value } if single_def_values.contains(&dst) => {
                            consts.insert(dst, ConstVal::I64(value));
                        }
                        IrInst::ConstF32 { dst, bits } if single_def_values.contains(&dst) => {
                            consts.insert(dst, ConstVal::F32(bits));
                        }
                        IrInst::ConstF64 { dst, bits } if single_def_values.contains(&dst) => {
                            consts.insert(dst, ConstVal::F64(bits));
                        }
                        _ => {}
                    }
                    new_insts.push(inst);
                }
                SimplifyAction::FoldConst { dst, val } => {
                    stats.constants_folded += 1;
                    if single_def_values.contains(&dst) {
                        consts.insert(dst, val);
                    }
                    new_insts.push(const_inst(dst, val));
                }
                SimplifyAction::AlgebraicConst { dst, val } => {
                    stats.algebraic_simplifications += 1;
                    if single_def_values.contains(&dst) {
                        consts.insert(dst, val);
                    }
                    new_insts.push(const_inst(dst, val));
                }
                SimplifyAction::Copy { dst, src } => {
                    stats.algebraic_simplifications += 1;
                    let resolved = resolve_copy(src, &copy_map);
                    copy_map.insert(dst, resolved);
                    if let Some(&c) = consts.get(&resolved) {
                        consts.insert(dst, c);
                    }
                }
                SimplifyAction::Replace(replacement) => {
                    stats.algebraic_simplifications += 1;
                    new_insts.push(replacement);
                }
                SimplifyAction::ReplaceTwo(first, second) => {
                    stats.algebraic_simplifications += 1;
                    if let IrInst::ConstI32 { dst, value } = first {
                        consts.insert(dst, ConstVal::I32(value));
                    }
                    new_insts.push(first);
                    new_insts.push(second);
                }
            }
        }

        func.blocks[b_idx].instructions = new_insts;
        rewrite_terminator_uses(&mut func.blocks[b_idx].terminator, &copy_map);

        // Fold constant conditional branches into unconditional `Terminator::Br`.
        let folded_term = fold_terminator(&func.blocks[b_idx].terminator, &consts);
        if let Some(new_term) = folded_term {
            func.blocks[b_idx].terminator = new_term;
            stats.constants_folded += 1;
        }
    }

    if !copy_map.is_empty() {
        apply_copy_map(func, &copy_map);
    }

    Ok(())
}

enum SimplifyAction {
    Keep,
    FoldConst { dst: ValueId, val: ConstVal },
    AlgebraicConst { dst: ValueId, val: ConstVal },
    Copy { dst: ValueId, src: ValueId },
    Replace(IrInst),
    ReplaceTwo(IrInst, IrInst),
}

const fn const_inst(dst: ValueId, val: ConstVal) -> IrInst {
    match val {
        ConstVal::I32(value) => IrInst::ConstI32 { dst, value },
        ConstVal::I64(value) => IrInst::ConstI64 { dst, value },
        ConstVal::F32(bits) => IrInst::ConstF32 { dst, bits },
        ConstVal::F64(bits) => IrInst::ConstF64 { dst, bits },
    }
}

const fn zero_const(ty: IrType) -> ConstVal {
    if ty.is_64_bit() {
        ConstVal::I64(0)
    } else {
        ConstVal::I32(0)
    }
}

const fn neg_one_const(ty: IrType) -> ConstVal {
    if ty.is_64_bit() {
        ConstVal::I64(-1)
    } else {
        ConstVal::I32(-1)
    }
}

#[allow(clippy::too_many_lines)]
fn simplify_inst(
    inst: &IrInst,
    consts: &HashMap<ValueId, ConstVal>,
    single_def: &HashSet<ValueId>,
    value_types: &mut Vec<IrType>,
) -> Result<SimplifyAction> {
    let can_copy = |dst: ValueId| single_def.contains(&dst);

    match *inst {
        IrInst::Add { dst, lhs, rhs, ty } => {
            if let (Some(&lc), Some(&rc)) = (consts.get(&lhs), consts.get(&rhs))
                && let Some(res) = eval_binary_arith(lc, rc, ty, ArithOp::Add)
            {
                return Ok(SimplifyAction::FoldConst { dst, val: res });
            }
            if !ty.is_float() && can_copy(dst) {
                if consts.get(&rhs).is_some_and(|c| c.is_zero()) {
                    return Ok(SimplifyAction::Copy { dst, src: lhs });
                }
                if consts.get(&lhs).is_some_and(|c| c.is_zero()) {
                    return Ok(SimplifyAction::Copy { dst, src: rhs });
                }
            }
            Ok(SimplifyAction::Keep)
        }
        IrInst::Sub { dst, lhs, rhs, ty } => {
            if let (Some(&lc), Some(&rc)) = (consts.get(&lhs), consts.get(&rhs))
                && let Some(res) = eval_binary_arith(lc, rc, ty, ArithOp::Sub)
            {
                return Ok(SimplifyAction::FoldConst { dst, val: res });
            }
            if !ty.is_float() {
                if lhs == rhs {
                    return Ok(SimplifyAction::AlgebraicConst {
                        dst,
                        val: zero_const(ty),
                    });
                }
                if can_copy(dst) && consts.get(&rhs).is_some_and(|c| c.is_zero()) {
                    return Ok(SimplifyAction::Copy { dst, src: lhs });
                }
            }
            Ok(SimplifyAction::Keep)
        }
        IrInst::Mul { dst, lhs, rhs, ty } => {
            if let (Some(&lc), Some(&rc)) = (consts.get(&lhs), consts.get(&rhs))
                && let Some(res) = eval_binary_arith(lc, rc, ty, ArithOp::Mul)
            {
                return Ok(SimplifyAction::FoldConst { dst, val: res });
            }
            if ty.is_float() {
                return Ok(SimplifyAction::Keep);
            }
            if consts.get(&rhs).is_some_and(|c| c.is_zero())
                || consts.get(&lhs).is_some_and(|c| c.is_zero())
            {
                return Ok(SimplifyAction::AlgebraicConst {
                    dst,
                    val: zero_const(ty),
                });
            }
            if can_copy(dst) {
                if consts.get(&rhs).is_some_and(|c| c.is_one()) {
                    return Ok(SimplifyAction::Copy { dst, src: lhs });
                }
                if consts.get(&lhs).is_some_and(|c| c.is_one()) {
                    return Ok(SimplifyAction::Copy { dst, src: rhs });
                }
            }
            if consts.get(&rhs).is_some_and(|c| c.is_neg_one()) {
                return Ok(SimplifyAction::Replace(IrInst::Neg { dst, src: lhs, ty }));
            }
            if consts.get(&lhs).is_some_and(|c| c.is_neg_one()) {
                return Ok(SimplifyAction::Replace(IrInst::Neg { dst, src: rhs, ty }));
            }
            // Strength reduction: x * 2^k -> x << k (safe wrapping power-of-two shifts).
            if let Some(shift_k) = consts.get(&rhs).and_then(|c| c.power_of_two_shift()) {
                let shift_val = alloc_value(value_types, IrType::I32)?;
                return Ok(SimplifyAction::ReplaceTwo(
                    IrInst::ConstI32 {
                        dst: shift_val,
                        value: shift_k.cast_signed(),
                    },
                    IrInst::Shl {
                        dst,
                        lhs,
                        rhs: shift_val,
                        ty,
                    },
                ));
            }
            if let Some(shift_k) = consts.get(&lhs).and_then(|c| c.power_of_two_shift()) {
                let shift_val = alloc_value(value_types, IrType::I32)?;
                return Ok(SimplifyAction::ReplaceTwo(
                    IrInst::ConstI32 {
                        dst: shift_val,
                        value: shift_k.cast_signed(),
                    },
                    IrInst::Shl {
                        dst,
                        lhs: rhs,
                        rhs: shift_val,
                        ty,
                    },
                ));
            }
            Ok(SimplifyAction::Keep)
        }
        IrInst::Div { dst, lhs, rhs, ty } => {
            if let (Some(&lc), Some(&rc)) = (consts.get(&lhs), consts.get(&rhs))
                && let Some(res) = eval_div_rem(lc, rc, ty, DivRemOp::DivSigned)
            {
                return Ok(SimplifyAction::FoldConst { dst, val: res });
            }
            if !ty.is_float() && can_copy(dst) && consts.get(&rhs).is_some_and(|c| c.is_one()) {
                return Ok(SimplifyAction::Copy { dst, src: lhs });
            }
            Ok(SimplifyAction::Keep)
        }
        IrInst::DivUn { dst, lhs, rhs, ty } => {
            if let (Some(&lc), Some(&rc)) = (consts.get(&lhs), consts.get(&rhs))
                && let Some(res) = eval_div_rem(lc, rc, ty, DivRemOp::DivUnsigned)
            {
                return Ok(SimplifyAction::FoldConst { dst, val: res });
            }
            if can_copy(dst) && consts.get(&rhs).is_some_and(|c| c.is_one()) {
                return Ok(SimplifyAction::Copy { dst, src: lhs });
            }
            Ok(SimplifyAction::Keep)
        }
        IrInst::Rem { dst, lhs, rhs, ty } => {
            if let (Some(&lc), Some(&rc)) = (consts.get(&lhs), consts.get(&rhs))
                && let Some(res) = eval_div_rem(lc, rc, ty, DivRemOp::RemSigned)
            {
                return Ok(SimplifyAction::FoldConst { dst, val: res });
            }
            if !ty.is_float() && consts.get(&rhs).is_some_and(|c| c.is_one()) {
                return Ok(SimplifyAction::AlgebraicConst {
                    dst,
                    val: zero_const(ty),
                });
            }
            Ok(SimplifyAction::Keep)
        }
        IrInst::RemUn { dst, lhs, rhs, ty } => {
            if let (Some(&lc), Some(&rc)) = (consts.get(&lhs), consts.get(&rhs))
                && let Some(res) = eval_div_rem(lc, rc, ty, DivRemOp::RemUnsigned)
            {
                return Ok(SimplifyAction::FoldConst { dst, val: res });
            }
            if consts.get(&rhs).is_some_and(|c| c.is_one()) {
                return Ok(SimplifyAction::AlgebraicConst {
                    dst,
                    val: zero_const(ty),
                });
            }
            Ok(SimplifyAction::Keep)
        }
        IrInst::Neg { dst, src, ty } => {
            if let Some(&sc) = consts.get(&src)
                && let Some(res) = eval_unary(sc, ty, UnaryOp::Neg)
            {
                return Ok(SimplifyAction::FoldConst { dst, val: res });
            }
            Ok(SimplifyAction::Keep)
        }
        IrInst::Not { dst, src, ty } => {
            if let Some(&sc) = consts.get(&src)
                && let Some(res) = eval_unary(sc, ty, UnaryOp::Not)
            {
                return Ok(SimplifyAction::FoldConst { dst, val: res });
            }
            Ok(SimplifyAction::Keep)
        }
        IrInst::Sqrt { dst, src, ty } => {
            if let Some(&sc) = consts.get(&src)
                && let Some(res) = eval_unary(sc, ty, UnaryOp::Sqrt)
            {
                return Ok(SimplifyAction::FoldConst { dst, val: res });
            }
            Ok(SimplifyAction::Keep)
        }
        IrInst::FAbs { dst, src, ty } => {
            if let Some(&sc) = consts.get(&src)
                && let Some(res) = eval_unary(sc, ty, UnaryOp::FAbs)
            {
                return Ok(SimplifyAction::FoldConst { dst, val: res });
            }
            Ok(SimplifyAction::Keep)
        }
        IrInst::And { dst, lhs, rhs, ty } => {
            if let (Some(&lc), Some(&rc)) = (consts.get(&lhs), consts.get(&rhs))
                && let Some(res) = eval_binary_arith(lc, rc, ty, ArithOp::And)
            {
                return Ok(SimplifyAction::FoldConst { dst, val: res });
            }
            if consts.get(&rhs).is_some_and(|c| c.is_zero())
                || consts.get(&lhs).is_some_and(|c| c.is_zero())
            {
                return Ok(SimplifyAction::AlgebraicConst {
                    dst,
                    val: zero_const(ty),
                });
            }
            if can_copy(dst) {
                if lhs == rhs {
                    return Ok(SimplifyAction::Copy { dst, src: lhs });
                }
                if consts.get(&rhs).is_some_and(|c| c.is_neg_one()) {
                    return Ok(SimplifyAction::Copy { dst, src: lhs });
                }
                if consts.get(&lhs).is_some_and(|c| c.is_neg_one()) {
                    return Ok(SimplifyAction::Copy { dst, src: rhs });
                }
            }
            Ok(SimplifyAction::Keep)
        }
        IrInst::Or { dst, lhs, rhs, ty } => {
            if let (Some(&lc), Some(&rc)) = (consts.get(&lhs), consts.get(&rhs))
                && let Some(res) = eval_binary_arith(lc, rc, ty, ArithOp::Or)
            {
                return Ok(SimplifyAction::FoldConst { dst, val: res });
            }
            if consts.get(&rhs).is_some_and(|c| c.is_neg_one())
                || consts.get(&lhs).is_some_and(|c| c.is_neg_one())
            {
                return Ok(SimplifyAction::AlgebraicConst {
                    dst,
                    val: neg_one_const(ty),
                });
            }
            if can_copy(dst) {
                if lhs == rhs {
                    return Ok(SimplifyAction::Copy { dst, src: lhs });
                }
                if consts.get(&rhs).is_some_and(|c| c.is_zero()) {
                    return Ok(SimplifyAction::Copy { dst, src: lhs });
                }
                if consts.get(&lhs).is_some_and(|c| c.is_zero()) {
                    return Ok(SimplifyAction::Copy { dst, src: rhs });
                }
            }
            Ok(SimplifyAction::Keep)
        }
        IrInst::Xor { dst, lhs, rhs, ty } => {
            if let (Some(&lc), Some(&rc)) = (consts.get(&lhs), consts.get(&rhs))
                && let Some(res) = eval_binary_arith(lc, rc, ty, ArithOp::Xor)
            {
                return Ok(SimplifyAction::FoldConst { dst, val: res });
            }
            if lhs == rhs {
                return Ok(SimplifyAction::AlgebraicConst {
                    dst,
                    val: zero_const(ty),
                });
            }
            if can_copy(dst) {
                if consts.get(&rhs).is_some_and(|c| c.is_zero()) {
                    return Ok(SimplifyAction::Copy { dst, src: lhs });
                }
                if consts.get(&lhs).is_some_and(|c| c.is_zero()) {
                    return Ok(SimplifyAction::Copy { dst, src: rhs });
                }
            }
            Ok(SimplifyAction::Keep)
        }
        IrInst::Shl { dst, lhs, rhs, ty }
        | IrInst::Shr { dst, lhs, rhs, ty }
        | IrInst::ShrUn { dst, lhs, rhs, ty } => {
            let shift_op = match inst {
                IrInst::Shl { .. } => ShiftOp::Shl,
                IrInst::Shr { .. } => ShiftOp::Shr,
                IrInst::ShrUn { .. } => ShiftOp::ShrUn,
                _ => unreachable!(),
            };
            if let (Some(&lc), Some(&rc)) = (consts.get(&lhs), consts.get(&rhs))
                && let Some(res) = eval_shift(lc, rc, ty, shift_op)
            {
                return Ok(SimplifyAction::FoldConst { dst, val: res });
            }
            let mask = if ty.is_64_bit() { 63 } else { 31 };
            if can_copy(dst) && consts.get(&rhs).is_some_and(|c| (c.low_u32() & mask) == 0) {
                return Ok(SimplifyAction::Copy { dst, src: lhs });
            }
            Ok(SimplifyAction::Keep)
        }
        IrInst::Ceq {
            dst,
            lhs,
            rhs,
            operand_ty,
        }
        | IrInst::Cgt {
            dst,
            lhs,
            rhs,
            operand_ty,
        }
        | IrInst::CgtUn {
            dst,
            lhs,
            rhs,
            operand_ty,
        }
        | IrInst::Clt {
            dst,
            lhs,
            rhs,
            operand_ty,
        }
        | IrInst::CltUn {
            dst,
            lhs,
            rhs,
            operand_ty,
        } => {
            let cmp_op = match inst {
                IrInst::Ceq { .. } => CmpOp::Eq,
                IrInst::Cgt { .. } => CmpOp::Gt,
                IrInst::CgtUn { .. } => CmpOp::GtUn,
                IrInst::Clt { .. } => CmpOp::Lt,
                IrInst::CltUn { .. } => CmpOp::LtUn,
                _ => unreachable!(),
            };
            if let (Some(&lc), Some(&rc)) = (consts.get(&lhs), consts.get(&rhs))
                && let Some(res) = eval_cmp(lc, rc, operand_ty, cmp_op)
            {
                return Ok(SimplifyAction::FoldConst {
                    dst,
                    val: ConstVal::I32(i32::from(res)),
                });
            }
            Ok(SimplifyAction::Keep)
        }
        IrInst::ConvI1 { dst, src, .. } => {
            if let Some(&sc) = consts.get(&src) {
                return Ok(SimplifyAction::FoldConst {
                    dst,
                    val: eval_conv_int(sc, IntConvTarget::I1),
                });
            }
            Ok(SimplifyAction::Keep)
        }
        IrInst::ConvI2 { dst, src, .. } => {
            if let Some(&sc) = consts.get(&src) {
                return Ok(SimplifyAction::FoldConst {
                    dst,
                    val: eval_conv_int(sc, IntConvTarget::I2),
                });
            }
            Ok(SimplifyAction::Keep)
        }
        IrInst::ConvI4 { dst, src, src_ty } => {
            if let Some(&sc) = consts.get(&src) {
                return Ok(SimplifyAction::FoldConst {
                    dst,
                    val: eval_conv_int(sc, IntConvTarget::I4),
                });
            }
            if can_copy(dst) && src_ty == IrType::I32 {
                return Ok(SimplifyAction::Copy { dst, src });
            }
            Ok(SimplifyAction::Keep)
        }
        IrInst::ConvU4 { dst, src, src_ty } => {
            if let Some(&sc) = consts.get(&src) {
                return Ok(SimplifyAction::FoldConst {
                    dst,
                    val: eval_conv_int(sc, IntConvTarget::U4),
                });
            }
            if can_copy(dst) && src_ty == IrType::I32 {
                return Ok(SimplifyAction::Copy { dst, src });
            }
            Ok(SimplifyAction::Keep)
        }
        IrInst::ConvU1 { dst, src, .. } => {
            if let Some(&sc) = consts.get(&src) {
                return Ok(SimplifyAction::FoldConst {
                    dst,
                    val: eval_conv_int(sc, IntConvTarget::U1),
                });
            }
            Ok(SimplifyAction::Keep)
        }
        IrInst::ConvU2 { dst, src, .. } => {
            if let Some(&sc) = consts.get(&src) {
                return Ok(SimplifyAction::FoldConst {
                    dst,
                    val: eval_conv_int(sc, IntConvTarget::U2),
                });
            }
            Ok(SimplifyAction::Keep)
        }
        IrInst::ConvI8 { dst, src, src_ty } => {
            if let Some(&sc) = consts.get(&src) {
                return Ok(SimplifyAction::FoldConst {
                    dst,
                    val: eval_conv_int(sc, IntConvTarget::I8),
                });
            }
            if can_copy(dst) && src_ty == IrType::I64 {
                return Ok(SimplifyAction::Copy { dst, src });
            }
            Ok(SimplifyAction::Keep)
        }
        IrInst::ConvU8 { dst, src, src_ty } => {
            if let Some(&sc) = consts.get(&src) {
                return Ok(SimplifyAction::FoldConst {
                    dst,
                    val: eval_conv_int(sc, IntConvTarget::U8),
                });
            }
            if can_copy(dst) && src_ty == IrType::I64 {
                return Ok(SimplifyAction::Copy { dst, src });
            }
            Ok(SimplifyAction::Keep)
        }
        IrInst::ConvR4 { dst, src, src_ty } => {
            if let Some(&sc) = consts.get(&src)
                && let Some(v) = eval_conv_float(sc, FloatConvTarget::R4)
            {
                return Ok(SimplifyAction::FoldConst { dst, val: v });
            }
            if can_copy(dst) && src_ty == IrType::F32 {
                return Ok(SimplifyAction::Copy { dst, src });
            }
            Ok(SimplifyAction::Keep)
        }
        IrInst::ConvR8 { dst, src, src_ty } => {
            if let Some(&sc) = consts.get(&src)
                && let Some(v) = eval_conv_float(sc, FloatConvTarget::R8)
            {
                return Ok(SimplifyAction::FoldConst { dst, val: v });
            }
            if can_copy(dst) && src_ty == IrType::F64 {
                return Ok(SimplifyAction::Copy { dst, src });
            }
            Ok(SimplifyAction::Keep)
        }
        IrInst::ConvRUn { dst, src, .. } => {
            if let Some(&sc) = consts.get(&src)
                && let Some(v) = eval_conv_float(sc, FloatConvTarget::RUn)
            {
                return Ok(SimplifyAction::FoldConst { dst, val: v });
            }
            Ok(SimplifyAction::Keep)
        }
        _ => Ok(SimplifyAction::Keep),
    }
}

#[derive(Clone, Copy)]
enum IntConvTarget {
    I1,
    U1,
    I2,
    U2,
    I4,
    U4,
    I8,
    U8,
}

#[derive(Clone, Copy)]
enum FloatConvTarget {
    R4,
    R8,
    RUn,
}

#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_precision_loss,
    clippy::cast_sign_loss
)]
fn f64_to_i32_x64(v: f64) -> i32 {
    if v.is_nan() || v >= 2_147_483_648.0 || v < -2_147_483_648.0 {
        i32::MIN
    } else {
        v as i32
    }
}

#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_precision_loss,
    clippy::cast_sign_loss
)]
fn f64_to_i64_x64(v: f64) -> i64 {
    if v.is_nan() || v >= 9_223_372_036_854_775_808.0 || v < -9_223_372_036_854_775_808.0 {
        i64::MIN
    } else {
        v as i64
    }
}

#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_precision_loss,
    clippy::cast_sign_loss
)]
fn eval_conv_int(src: ConstVal, target: IntConvTarget) -> ConstVal {
    match src {
        ConstVal::I32(_) | ConstVal::I64(_) => {
            let b = src.to_le_bytes_64();
            match target {
                IntConvTarget::I1 => ConstVal::I32(i32::from(b[0].cast_signed())),
                IntConvTarget::U1 => ConstVal::I32(i32::from(b[0])),
                IntConvTarget::I2 => ConstVal::I32(i32::from(i16::from_le_bytes([b[0], b[1]]))),
                IntConvTarget::U2 => ConstVal::I32(i32::from(u16::from_le_bytes([b[0], b[1]]))),
                IntConvTarget::I4 | IntConvTarget::U4 => {
                    ConstVal::I32(i32::from_le_bytes([b[0], b[1], b[2], b[3]]))
                }
                IntConvTarget::I8 => ConstVal::I64(match src {
                    ConstVal::I32(x) => i64::from(x),
                    ConstVal::I64(x) => x,
                    _ => unreachable!(),
                }),
                IntConvTarget::U8 => ConstVal::I64(match src {
                    ConstVal::I32(x) => i64::from(x.cast_unsigned()),
                    ConstVal::I64(x) => x,
                    _ => unreachable!(),
                }),
            }
        }
        ConstVal::F32(bits) => eval_conv_int_from_f64(f64::from(f32::from_bits(bits)), target),
        ConstVal::F64(bits) => eval_conv_int_from_f64(f64::from_bits(bits), target),
    }
}

#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_precision_loss,
    clippy::cast_sign_loss
)]
fn eval_conv_int_from_f64(v: f64, target: IntConvTarget) -> ConstVal {
    let i32_v = f64_to_i32_x64(v);
    let u32_v = if v.is_nan() || !(0.0..4_294_967_296.0).contains(&v) {
        let b = f64_to_i64_x64(v).to_le_bytes();
        i32::from_le_bytes([b[0], b[1], b[2], b[3]])
    } else {
        (v as u32).cast_signed()
    };
    match target {
        IntConvTarget::I1 => ConstVal::I32(i32::from(i32_v.to_le_bytes()[0].cast_signed())),
        IntConvTarget::U1 => ConstVal::I32(u32_v & 0xFF),
        IntConvTarget::I2 => {
            let b = i32_v.to_le_bytes();
            ConstVal::I32(i32::from(i16::from_le_bytes([b[0], b[1]])))
        }
        IntConvTarget::U2 => ConstVal::I32(u32_v & 0xFFFF),
        IntConvTarget::I4 => ConstVal::I32(i32_v),
        IntConvTarget::U4 => ConstVal::I32(u32_v),
        IntConvTarget::I8 => ConstVal::I64(f64_to_i64_x64(v)),
        IntConvTarget::U8 => {
            let u64_v = if v.is_nan() || !(0.0..18_446_744_073_709_551_616.0).contains(&v) {
                f64_to_i64_x64(v)
            } else {
                (v as u64).cast_signed()
            };
            ConstVal::I64(u64_v)
        }
    }
}

#[allow(clippy::cast_possible_truncation, clippy::cast_precision_loss)]
fn eval_conv_float(src: ConstVal, target: FloatConvTarget) -> Option<ConstVal> {
    match (target, src) {
        (FloatConvTarget::R4, ConstVal::I32(x)) => Some(ConstVal::F32((x as f32).to_bits())),
        (FloatConvTarget::R4, ConstVal::I64(x)) => Some(ConstVal::F32((x as f32).to_bits())),
        (FloatConvTarget::R4, ConstVal::F32(b)) => Some(ConstVal::F32(b)),
        (FloatConvTarget::R4, ConstVal::F64(b)) => {
            Some(ConstVal::F32((f64::from_bits(b) as f32).to_bits()))
        }
        (FloatConvTarget::R8, ConstVal::I32(x)) => Some(ConstVal::F64(f64::from(x).to_bits())),
        (FloatConvTarget::R8, ConstVal::I64(x)) => Some(ConstVal::F64((x as f64).to_bits())),
        (FloatConvTarget::R8, ConstVal::F32(b)) => {
            Some(ConstVal::F64(f64::from(f32::from_bits(b)).to_bits()))
        }
        (FloatConvTarget::R8, ConstVal::F64(b)) => Some(ConstVal::F64(b)),
        (FloatConvTarget::RUn, ConstVal::I32(x)) => {
            Some(ConstVal::F64(f64::from(x.cast_unsigned()).to_bits()))
        }
        (FloatConvTarget::RUn, ConstVal::I64(x)) => {
            Some(ConstVal::F64((x.cast_unsigned() as f64).to_bits()))
        }
        _ => None,
    }
}

#[derive(Clone, Copy)]
enum ArithOp {
    Add,
    Sub,
    Mul,
    And,
    Or,
    Xor,
}

fn eval_binary_arith(lhs: ConstVal, rhs: ConstVal, ty: IrType, op: ArithOp) -> Option<ConstVal> {
    match (ty, lhs, rhs) {
        (IrType::I32, ConstVal::I32(a), ConstVal::I32(b)) => Some(ConstVal::I32(match op {
            ArithOp::Add => a.wrapping_add(b),
            ArithOp::Sub => a.wrapping_sub(b),
            ArithOp::Mul => a.wrapping_mul(b),
            ArithOp::And => a & b,
            ArithOp::Or => a | b,
            ArithOp::Xor => a ^ b,
        })),
        (IrType::I64, ConstVal::I64(a), ConstVal::I64(b)) => Some(ConstVal::I64(match op {
            ArithOp::Add => a.wrapping_add(b),
            ArithOp::Sub => a.wrapping_sub(b),
            ArithOp::Mul => a.wrapping_mul(b),
            ArithOp::And => a & b,
            ArithOp::Or => a | b,
            ArithOp::Xor => a ^ b,
        })),
        (IrType::F32, ConstVal::F32(a), ConstVal::F32(b)) => {
            let (fa, fb) = (f32::from_bits(a), f32::from_bits(b));
            let res = match op {
                ArithOp::Add => fa + fb,
                ArithOp::Sub => fa - fb,
                ArithOp::Mul => fa * fb,
                ArithOp::And | ArithOp::Or | ArithOp::Xor => return None,
            };
            Some(ConstVal::F32(res.to_bits()))
        }
        (IrType::F64, ConstVal::F64(a), ConstVal::F64(b)) => {
            let (fa, fb) = (f64::from_bits(a), f64::from_bits(b));
            let res = match op {
                ArithOp::Add => fa + fb,
                ArithOp::Sub => fa - fb,
                ArithOp::Mul => fa * fb,
                ArithOp::And | ArithOp::Or | ArithOp::Xor => return None,
            };
            Some(ConstVal::F64(res.to_bits()))
        }
        _ => None,
    }
}

#[derive(Clone, Copy)]
enum DivRemOp {
    DivSigned,
    DivUnsigned,
    RemSigned,
    RemUnsigned,
}

fn eval_div_rem(lhs: ConstVal, rhs: ConstVal, ty: IrType, op: DivRemOp) -> Option<ConstVal> {
    match (ty, lhs, rhs) {
        (IrType::I32, ConstVal::I32(a), ConstVal::I32(b)) => {
            if b == 0 {
                return None;
            }
            match op {
                DivRemOp::DivSigned => {
                    if a == i32::MIN && b == -1 {
                        return None;
                    }
                    Some(ConstVal::I32(a / b))
                }
                DivRemOp::RemSigned => {
                    if a == i32::MIN && b == -1 {
                        return None;
                    }
                    Some(ConstVal::I32(a % b))
                }
                DivRemOp::DivUnsigned => Some(ConstVal::I32(
                    (a.cast_unsigned() / b.cast_unsigned()).cast_signed(),
                )),
                DivRemOp::RemUnsigned => Some(ConstVal::I32(
                    (a.cast_unsigned() % b.cast_unsigned()).cast_signed(),
                )),
            }
        }
        (IrType::I64, ConstVal::I64(a), ConstVal::I64(b)) => {
            if b == 0 {
                return None;
            }
            match op {
                DivRemOp::DivSigned => {
                    if a == i64::MIN && b == -1 {
                        return None;
                    }
                    Some(ConstVal::I64(a / b))
                }
                DivRemOp::RemSigned => {
                    if a == i64::MIN && b == -1 {
                        return None;
                    }
                    Some(ConstVal::I64(a % b))
                }
                DivRemOp::DivUnsigned => Some(ConstVal::I64(
                    (a.cast_unsigned() / b.cast_unsigned()).cast_signed(),
                )),
                DivRemOp::RemUnsigned => Some(ConstVal::I64(
                    (a.cast_unsigned() % b.cast_unsigned()).cast_signed(),
                )),
            }
        }
        (IrType::F32, ConstVal::F32(a), ConstVal::F32(b)) => {
            let (fa, fb) = (f32::from_bits(a), f32::from_bits(b));
            let res = match op {
                DivRemOp::DivSigned => fa / fb,
                DivRemOp::RemSigned => fa % fb,
                DivRemOp::DivUnsigned | DivRemOp::RemUnsigned => return None,
            };
            Some(ConstVal::F32(res.to_bits()))
        }
        (IrType::F64, ConstVal::F64(a), ConstVal::F64(b)) => {
            let (fa, fb) = (f64::from_bits(a), f64::from_bits(b));
            let res = match op {
                DivRemOp::DivSigned => fa / fb,
                DivRemOp::RemSigned => fa % fb,
                DivRemOp::DivUnsigned | DivRemOp::RemUnsigned => return None,
            };
            Some(ConstVal::F64(res.to_bits()))
        }
        _ => None,
    }
}

#[derive(Clone, Copy)]
enum UnaryOp {
    Neg,
    Not,
    Sqrt,
    FAbs,
}

fn eval_unary(src: ConstVal, ty: IrType, op: UnaryOp) -> Option<ConstVal> {
    match (ty, src) {
        (IrType::I32, ConstVal::I32(a)) => Some(ConstVal::I32(match op {
            UnaryOp::Neg => a.wrapping_neg(),
            UnaryOp::Not => !a,
            UnaryOp::Sqrt | UnaryOp::FAbs => return None,
        })),
        (IrType::I64, ConstVal::I64(a)) => Some(ConstVal::I64(match op {
            UnaryOp::Neg => a.wrapping_neg(),
            UnaryOp::Not => !a,
            UnaryOp::Sqrt | UnaryOp::FAbs => return None,
        })),
        (IrType::F32, ConstVal::F32(bits)) => {
            let a = f32::from_bits(bits);
            let res = match op {
                UnaryOp::Neg => -a,
                UnaryOp::Sqrt => a.sqrt(),
                UnaryOp::FAbs => a.abs(),
                UnaryOp::Not => return None,
            };
            Some(ConstVal::F32(res.to_bits()))
        }
        (IrType::F64, ConstVal::F64(bits)) => {
            let a = f64::from_bits(bits);
            let res = match op {
                UnaryOp::Neg => -a,
                UnaryOp::Sqrt => a.sqrt(),
                UnaryOp::FAbs => a.abs(),
                UnaryOp::Not => return None,
            };
            Some(ConstVal::F64(res.to_bits()))
        }
        _ => None,
    }
}

#[derive(Clone, Copy)]
enum ShiftOp {
    Shl,
    Shr,
    ShrUn,
}

const fn eval_shift(lhs: ConstVal, rhs: ConstVal, ty: IrType, op: ShiftOp) -> Option<ConstVal> {
    match (ty, lhs) {
        (IrType::I32, ConstVal::I32(a)) => {
            let amt = rhs.low_u32() & 31;
            let res = match op {
                ShiftOp::Shl => a.wrapping_shl(amt),
                ShiftOp::Shr => a.wrapping_shr(amt),
                ShiftOp::ShrUn => a.cast_unsigned().wrapping_shr(amt).cast_signed(),
            };
            Some(ConstVal::I32(res))
        }
        (IrType::I64, ConstVal::I64(a)) => {
            let amt = rhs.low_u32() & 63;
            let res = match op {
                ShiftOp::Shl => a.wrapping_shl(amt),
                ShiftOp::Shr => a.wrapping_shr(amt),
                ShiftOp::ShrUn => a.cast_unsigned().wrapping_shr(amt).cast_signed(),
            };
            Some(ConstVal::I64(res))
        }
        _ => None,
    }
}

#[derive(Clone, Copy)]
enum CmpOp {
    Eq,
    Gt,
    GtUn,
    Lt,
    LtUn,
}

fn eval_cmp(lhs: ConstVal, rhs: ConstVal, ty: IrType, op: CmpOp) -> Option<bool> {
    match (ty, lhs, rhs) {
        (IrType::I32, ConstVal::I32(a), ConstVal::I32(b)) => Some(match op {
            CmpOp::Eq => a == b,
            CmpOp::Gt => a > b,
            CmpOp::GtUn => a.cast_unsigned() > b.cast_unsigned(),
            CmpOp::Lt => a < b,
            CmpOp::LtUn => a.cast_unsigned() < b.cast_unsigned(),
        }),
        (IrType::I64, ConstVal::I64(a), ConstVal::I64(b)) => Some(match op {
            CmpOp::Eq => a == b,
            CmpOp::Gt => a > b,
            CmpOp::GtUn => a.cast_unsigned() > b.cast_unsigned(),
            CmpOp::Lt => a < b,
            CmpOp::LtUn => a.cast_unsigned() < b.cast_unsigned(),
        }),
        #[allow(clippy::float_cmp)]
        (IrType::F32, ConstVal::F32(a), ConstVal::F32(b)) => {
            let (fa, fb) = (f32::from_bits(a), f32::from_bits(b));
            let unord = fa.is_nan() || fb.is_nan();
            Some(match op {
                CmpOp::Eq => !unord && fa == fb,
                CmpOp::Gt => !unord && fa > fb,
                CmpOp::GtUn => unord || fa > fb,
                CmpOp::Lt => !unord && fa < fb,
                CmpOp::LtUn => unord || fa < fb,
            })
        }
        #[allow(clippy::float_cmp)]
        (IrType::F64, ConstVal::F64(a), ConstVal::F64(b)) => {
            let (fa, fb) = (f64::from_bits(a), f64::from_bits(b));
            let unord = fa.is_nan() || fb.is_nan();
            Some(match op {
                CmpOp::Eq => !unord && fa == fb,
                CmpOp::Gt => !unord && fa > fb,
                CmpOp::GtUn => unord || fa > fb,
                CmpOp::Lt => !unord && fa < fb,
                CmpOp::LtUn => unord || fa < fb,
            })
        }
        _ => None,
    }
}

fn fold_terminator(term: &Terminator, consts: &HashMap<ValueId, ConstVal>) -> Option<Terminator> {
    match *term {
        Terminator::BrTrue {
            cond,
            target,
            fallthrough,
            ..
        } => {
            if target == fallthrough {
                return Some(Terminator::Br { target });
            }
            let c = consts.get(&cond)?;
            Some(Terminator::Br {
                target: if c.is_zero() { fallthrough } else { target },
            })
        }
        Terminator::BrFalse {
            cond,
            target,
            fallthrough,
            ..
        } => {
            if target == fallthrough {
                return Some(Terminator::Br { target });
            }
            let c = consts.get(&cond)?;
            Some(Terminator::Br {
                target: if c.is_zero() { target } else { fallthrough },
            })
        }
        Terminator::CondBr {
            kind,
            lhs,
            rhs,
            operand_ty,
            target,
            fallthrough,
        } => {
            if target == fallthrough {
                return Some(Terminator::Br { target });
            }
            let lc = consts.get(&lhs)?;
            let rc = consts.get(&rhs)?;
            let taken = eval_cond_branch(kind, *lc, *rc, operand_ty)?;
            Some(Terminator::Br {
                target: if taken { target } else { fallthrough },
            })
        }
        Terminator::Br { .. } | Terminator::Ret(_) => None,
    }
}

#[allow(clippy::float_cmp)]
fn eval_cond_branch(
    kind: CondBranchKind,
    lhs: ConstVal,
    rhs: ConstVal,
    ty: IrType,
) -> Option<bool> {
    match (ty, lhs, rhs) {
        (IrType::I32, ConstVal::I32(a), ConstVal::I32(b)) => Some(match kind {
            CondBranchKind::Beq => a == b,
            CondBranchKind::Bge => a >= b,
            CondBranchKind::BgeUn => a.cast_unsigned() >= b.cast_unsigned(),
            CondBranchKind::Bgt => a > b,
            CondBranchKind::BgtUn => a.cast_unsigned() > b.cast_unsigned(),
            CondBranchKind::Ble => a <= b,
            CondBranchKind::BleUn => a.cast_unsigned() <= b.cast_unsigned(),
            CondBranchKind::Blt => a < b,
            CondBranchKind::BltUn => a.cast_unsigned() < b.cast_unsigned(),
            CondBranchKind::BneUn => a != b,
        }),
        (IrType::I64, ConstVal::I64(a), ConstVal::I64(b)) => Some(match kind {
            CondBranchKind::Beq => a == b,
            CondBranchKind::Bge => a >= b,
            CondBranchKind::BgeUn => a.cast_unsigned() >= b.cast_unsigned(),
            CondBranchKind::Bgt => a > b,
            CondBranchKind::BgtUn => a.cast_unsigned() > b.cast_unsigned(),
            CondBranchKind::Ble => a <= b,
            CondBranchKind::BleUn => a.cast_unsigned() <= b.cast_unsigned(),
            CondBranchKind::Blt => a < b,
            CondBranchKind::BltUn => a.cast_unsigned() < b.cast_unsigned(),
            CondBranchKind::BneUn => a != b,
        }),
        (IrType::F32, ConstVal::F32(a), ConstVal::F32(b)) => {
            let (fa, fb) = (f32::from_bits(a), f32::from_bits(b));
            let unord = fa.is_nan() || fb.is_nan();
            Some(match kind {
                CondBranchKind::Beq => !unord && fa == fb,
                CondBranchKind::BneUn => unord || fa != fb,
                CondBranchKind::Bge => !unord && fa >= fb,
                CondBranchKind::BgeUn => unord || fa >= fb,
                CondBranchKind::Bgt => !unord && fa > fb,
                CondBranchKind::BgtUn => unord || fa > fb,
                CondBranchKind::Ble => !unord && fa <= fb,
                CondBranchKind::BleUn => unord || fa <= fb,
                CondBranchKind::Blt => !unord && fa < fb,
                CondBranchKind::BltUn => unord || fa < fb,
            })
        }
        (IrType::F64, ConstVal::F64(a), ConstVal::F64(b)) => {
            let (fa, fb) = (f64::from_bits(a), f64::from_bits(b));
            let unord = fa.is_nan() || fb.is_nan();
            Some(match kind {
                CondBranchKind::Beq => !unord && fa == fb,
                CondBranchKind::BneUn => unord || fa != fb,
                CondBranchKind::Bge => !unord && fa >= fb,
                CondBranchKind::BgeUn => unord || fa >= fb,
                CondBranchKind::Bgt => !unord && fa > fb,
                CondBranchKind::BgtUn => unord || fa > fb,
                CondBranchKind::Ble => !unord && fa <= fb,
                CondBranchKind::BleUn => unord || fa <= fb,
                CondBranchKind::Blt => !unord && fa < fb,
                CondBranchKind::BltUn => unord || fa < fb,
            })
        }
        _ => None,
    }
}

/// Pass 3: Prunes basic blocks unreachable from entry block `BlockId(0)` while densely
/// renumbering surviving blocks and remapping safepoint metadata.
fn pass_prune_unreachable_blocks(func: &mut IrFunction, stats: &mut OptStats) -> Result<()> {
    let block_count = func.blocks.len();
    let mut reachable = vec![false; block_count];
    let mut queue = VecDeque::new();
    reachable[0] = true;
    queue.push_back(0usize);

    while let Some(b_idx) = queue.pop_front() {
        for succ in terminator_successors(&func.blocks[b_idx].terminator) {
            let s_idx = succ.0 as usize;
            if s_idx < block_count && !reachable[s_idx] {
                reachable[s_idx] = true;
                queue.push_back(s_idx);
            }
        }
    }

    if reachable.iter().all(|&r| r) {
        return Ok(());
    }

    let mut old_to_new: Vec<Option<BlockId>> = vec![None; block_count];
    let mut new_blocks: Vec<BasicBlock> = Vec::with_capacity(block_count);

    for (old_idx, block) in func.blocks.drain(..).enumerate() {
        if reachable[old_idx] {
            let new_id = u32::try_from(new_blocks.len())
                .map_err(|_| ForgeError::runtime(719, "IR block count exceeds u32::MAX"))?;
            old_to_new[old_idx] = Some(BlockId(new_id));
            new_blocks.push(BasicBlock {
                id: BlockId(new_id),
                il_start_offset: block.il_start_offset,
                instructions: block.instructions,
                terminator: block.terminator,
            });
        } else {
            // Count removed instructions + dead terminator.
            stats.dead_instructions_removed += block.instructions.len() + 1;
        }
    }

    // Remap terminator block targets and compact safepoints referenced by surviving blocks.
    let old_safepoints = core::mem::take(&mut func.safepoints);
    let mut sp_old_to_new: HashMap<SafepointId, SafepointId> = HashMap::new();
    let mut new_safepoints: Vec<SafepointMetadata> = Vec::new();

    for block in &mut new_blocks {
        remap_terminator_blocks(&mut block.terminator, &old_to_new)?;
        for inst in &mut block.instructions {
            match inst {
                IrInst::Safepoint { id, .. } | IrInst::SafepointPoll { id, .. } => {
                    let mapped = if let Some(&existing) = sp_old_to_new.get(id) {
                        existing
                    } else {
                        let new_sp_u32 = u32::try_from(new_safepoints.len()).map_err(|_| {
                            ForgeError::runtime(719, "IR safepoint count exceeds u32::MAX")
                        })?;
                        let new_sp_id = SafepointId(new_sp_u32);
                        if let Some(old_meta) = old_safepoints.get(id.0 as usize) {
                            new_safepoints.push(SafepointMetadata {
                                id: new_sp_id,
                                block: block.id,
                                il_offset: old_meta.il_offset,
                                live_gc_slots: old_meta.live_gc_slots.clone(),
                            });
                        }
                        sp_old_to_new.insert(*id, new_sp_id);
                        new_sp_id
                    };
                    *id = mapped;
                }
                _ => {}
            }
        }
    }

    func.blocks = new_blocks;
    func.safepoints = new_safepoints;
    Ok(())
}

/// Pass 4: Removes pure SSA instructions whose destination value is never read by any
/// terminator or live/side-effecting instruction.
fn pass_dead_code_elimination(func: &mut IrFunction, stats: &mut OptStats) {
    let single_def_values = compute_single_def_values(func);
    let mut consts: HashMap<ValueId, ConstVal> = HashMap::new();
    for block in &func.blocks {
        for inst in &block.instructions {
            match *inst {
                IrInst::ConstI32 { dst, value } if single_def_values.contains(&dst) => {
                    consts.insert(dst, ConstVal::I32(value));
                }
                IrInst::ConstI64 { dst, value } if single_def_values.contains(&dst) => {
                    consts.insert(dst, ConstVal::I64(value));
                }
                IrInst::ConstF32 { dst, bits } if single_def_values.contains(&dst) => {
                    consts.insert(dst, ConstVal::F32(bits));
                }
                IrInst::ConstF64 { dst, bits } if single_def_values.contains(&dst) => {
                    consts.insert(dst, ConstVal::F64(bits));
                }
                _ => {}
            }
        }
    }

    // Build def -> uses lookup for pure instructions and seed roots with terminators +
    // side-effecting instructions.
    let mut live_values: HashSet<ValueId> = HashSet::new();
    let mut worklist: VecDeque<ValueId> = VecDeque::new();
    let mut def_inst_uses: HashMap<ValueId, Vec<ValueId>> = HashMap::new();

    let mark_live = |v: ValueId, live: &mut HashSet<ValueId>, wl: &mut VecDeque<ValueId>| {
        if live.insert(v) {
            wl.push_back(v);
        }
    };

    for block in &func.blocks {
        visit_terminator_uses(&block.terminator, |v| {
            mark_live(v, &mut live_values, &mut worklist);
        });
        for inst in &block.instructions {
            if is_side_effecting(inst, &consts) {
                visit_inst_uses(inst, |v| {
                    mark_live(v, &mut live_values, &mut worklist);
                });
            } else if let Some(dst) = inst_dst(inst) {
                let mut uses = Vec::new();
                visit_inst_uses(inst, |v| uses.push(v));
                def_inst_uses.entry(dst).or_default().extend(uses);
            }
        }
    }

    while let Some(v) = worklist.pop_front() {
        if let Some(deps) = def_inst_uses.get(&v) {
            for &dep in deps {
                mark_live(dep, &mut live_values, &mut worklist);
            }
        }
    }

    for block in &mut func.blocks {
        block.instructions.retain(|inst| {
            if is_side_effecting(inst, &consts) {
                return true;
            }
            if let Some(dst) = inst_dst(inst)
                && !live_values.contains(&dst)
            {
                stats.dead_instructions_removed += 1;
                return false;
            }
            true
        });
    }
}

/// Returns `true` if `inst` may mutate state, allocate, invoke a callee/helper, record a
/// safepoint, or raise a runtime fault (including division where divisor is not proven safe).
fn is_side_effecting(inst: &IrInst, consts: &HashMap<ValueId, ConstVal>) -> bool {
    match *inst {
        IrInst::StoreArg { .. }
        | IrInst::StoreLocal { .. }
        | IrInst::Call { .. }
        | IrInst::LoadStaticI32 { .. }
        | IrInst::StoreStaticI32 { .. }
        | IrInst::LoadStaticI64 { .. }
        | IrInst::StoreStaticI64 { .. }
        | IrInst::LoadStaticF32 { .. }
        | IrInst::StoreStaticF32 { .. }
        | IrInst::LoadStaticF64 { .. }
        | IrInst::StoreStaticF64 { .. }
        | IrInst::AllocArrayI32 { .. }
        | IrInst::AllocArrayF32 { .. }
        | IrInst::AllocArrayF64 { .. }
        | IrInst::LoadArrayLen { .. }
        | IrInst::LoadArrayElemI32 { .. }
        | IrInst::StoreArrayElemI32 { .. }
        | IrInst::LoadArrayElemF32 { .. }
        | IrInst::StoreArrayElemF32 { .. }
        | IrInst::LoadArrayElemF64 { .. }
        | IrInst::StoreArrayElemF64 { .. }
        | IrInst::AllocInstance { .. }
        | IrInst::LoadFieldI32 { .. }
        | IrInst::StoreFieldI32 { .. }
        | IrInst::LoadFieldF32 { .. }
        | IrInst::StoreFieldF32 { .. }
        | IrInst::LoadFieldF64 { .. }
        | IrInst::StoreFieldF64 { .. }
        | IrInst::LoadFieldRef { .. }
        | IrInst::StoreFieldRef { .. }
        | IrInst::Safepoint { .. }
        | IrInst::SafepointPoll { .. } => true,
        IrInst::Div { rhs, ty, .. } | IrInst::Rem { rhs, ty, .. } => {
            if ty.is_float() {
                false
            } else {
                // Only pure if divisor is a known compile-time constant neither 0 nor -1
                // (avoiding both DivideByZero and MIN / -1 ArithmeticOverflow).
                !consts
                    .get(&rhs)
                    .is_some_and(|c| !c.is_zero() && !c.is_neg_one())
            }
        }
        IrInst::DivUn { rhs, .. } | IrInst::RemUn { rhs, .. } => {
            consts.get(&rhs).is_none_or(|c| c.is_zero())
        }
        _ => false,
    }
}

/// Compacts `func.value_types` densely to contain only `ValueId`s still defined or
/// referenced in surviving blocks, shrinking downstream stack frames and liveness tables.
fn compact_value_ids(func: &mut IrFunction) -> Result<()> {
    let mut used = vec![false; func.value_types.len()];
    for block in &func.blocks {
        for inst in &block.instructions {
            if let Some(dst) = inst_dst(inst)
                && let Some(slot) = used.get_mut(dst.0 as usize)
            {
                *slot = true;
            }
            visit_inst_uses(inst, |v| {
                if let Some(slot) = used.get_mut(v.0 as usize) {
                    *slot = true;
                }
            });
        }
        visit_terminator_uses(&block.terminator, |v| {
            if let Some(slot) = used.get_mut(v.0 as usize) {
                *slot = true;
            }
        });
    }

    if used.iter().all(|&u| u) {
        return Ok(());
    }

    let mut remap: HashMap<ValueId, ValueId> = HashMap::new();
    let mut new_types = Vec::with_capacity(used.iter().filter(|&&u| u).count());
    for (old_idx, &is_used) in used.iter().enumerate() {
        if is_used {
            let old_u32 = u32::try_from(old_idx)
                .map_err(|_| ForgeError::runtime(719, "IR ValueId exceeds u32::MAX"))?;
            let new_u32 = u32::try_from(new_types.len())
                .map_err(|_| ForgeError::runtime(719, "IR ValueId exceeds u32::MAX"))?;
            remap.insert(ValueId(old_u32), ValueId(new_u32));
            new_types.push(func.value_types[old_idx]);
        }
    }

    for block in &mut func.blocks {
        for inst in &mut block.instructions {
            remap_inst_values_single_hop(inst, &remap);
        }
        remap_terminator_values_single_hop(&mut block.terminator, &remap);
    }
    func.value_types = new_types;
    Ok(())
}

fn alloc_value(value_types: &mut Vec<IrType>, ty: IrType) -> Result<ValueId> {
    let id = u32::try_from(value_types.len())
        .map_err(|_| ForgeError::runtime(719, "IR ValueId exceeds u32::MAX"))?;
    value_types.push(ty);
    Ok(ValueId(id))
}

fn compute_single_def_values(func: &IrFunction) -> HashSet<ValueId> {
    let mut counts: HashMap<ValueId, usize> = HashMap::new();
    for block in &func.blocks {
        for inst in &block.instructions {
            if let Some(dst) = inst_dst(inst) {
                *counts.entry(dst).or_insert(0) += 1;
            }
        }
    }
    counts
        .into_iter()
        .filter_map(|(v, c)| (c == 1).then_some(v))
        .collect()
}

fn entry_block_has_predecessors(func: &IrFunction) -> bool {
    func.blocks.iter().any(|b| {
        terminator_successors(&b.terminator)
            .into_iter()
            .any(|t| t == BlockId(0))
    })
}

fn terminator_successors(term: &Terminator) -> Vec<BlockId> {
    match *term {
        Terminator::Br { target } => vec![target],
        Terminator::BrFalse {
            target,
            fallthrough,
            ..
        }
        | Terminator::BrTrue {
            target,
            fallthrough,
            ..
        }
        | Terminator::CondBr {
            target,
            fallthrough,
            ..
        } => vec![target, fallthrough],
        Terminator::Ret(_) => Vec::new(),
    }
}

fn remap_terminator_blocks(term: &mut Terminator, old_to_new: &[Option<BlockId>]) -> Result<()> {
    let map = |b: BlockId| -> Result<BlockId> {
        old_to_new
            .get(b.0 as usize)
            .and_then(|opt| *opt)
            .ok_or_else(|| {
                ForgeError::runtime(
                    719,
                    format!("reachable block references pruned target block {b}"),
                )
            })
    };
    match term {
        Terminator::Br { target } => *target = map(*target)?,
        Terminator::BrFalse {
            target,
            fallthrough,
            ..
        }
        | Terminator::BrTrue {
            target,
            fallthrough,
            ..
        }
        | Terminator::CondBr {
            target,
            fallthrough,
            ..
        } => {
            *target = map(*target)?;
            *fallthrough = map(*fallthrough)?;
        }
        Terminator::Ret(_) => {}
    }
    Ok(())
}

fn resolve_copy(mut v: ValueId, copy_map: &HashMap<ValueId, ValueId>) -> ValueId {
    let mut hops = 0usize;
    while let Some(&next) = copy_map.get(&v) {
        if next == v || hops > 64 {
            break;
        }
        v = next;
        hops += 1;
    }
    v
}

fn apply_copy_map(func: &mut IrFunction, copy_map: &HashMap<ValueId, ValueId>) {
    for block in &mut func.blocks {
        for inst in &mut block.instructions {
            rewrite_inst_uses(inst, copy_map);
        }
        rewrite_terminator_uses(&mut block.terminator, copy_map);
    }
}

const fn inst_dst(inst: &IrInst) -> Option<ValueId> {
    match *inst {
        IrInst::ConstI32 { dst, .. }
        | IrInst::ConstI64 { dst, .. }
        | IrInst::ConstF32 { dst, .. }
        | IrInst::ConstF64 { dst, .. }
        | IrInst::ConstNull { dst }
        | IrInst::LoadArg { dst, .. }
        | IrInst::LoadLocal { dst, .. }
        | IrInst::Add { dst, .. }
        | IrInst::Sub { dst, .. }
        | IrInst::Mul { dst, .. }
        | IrInst::Div { dst, .. }
        | IrInst::DivUn { dst, .. }
        | IrInst::Rem { dst, .. }
        | IrInst::RemUn { dst, .. }
        | IrInst::Neg { dst, .. }
        | IrInst::Sqrt { dst, .. }
        | IrInst::FAbs { dst, .. }
        | IrInst::And { dst, .. }
        | IrInst::Or { dst, .. }
        | IrInst::Xor { dst, .. }
        | IrInst::Not { dst, .. }
        | IrInst::Shl { dst, .. }
        | IrInst::Shr { dst, .. }
        | IrInst::ShrUn { dst, .. }
        | IrInst::Ceq { dst, .. }
        | IrInst::Cgt { dst, .. }
        | IrInst::CgtUn { dst, .. }
        | IrInst::Clt { dst, .. }
        | IrInst::CltUn { dst, .. }
        | IrInst::ConvI1 { dst, .. }
        | IrInst::ConvI2 { dst, .. }
        | IrInst::ConvI4 { dst, .. }
        | IrInst::ConvI8 { dst, .. }
        | IrInst::ConvU1 { dst, .. }
        | IrInst::ConvU2 { dst, .. }
        | IrInst::ConvU4 { dst, .. }
        | IrInst::ConvU8 { dst, .. }
        | IrInst::ConvR4 { dst, .. }
        | IrInst::ConvR8 { dst, .. }
        | IrInst::ConvRUn { dst, .. }
        | IrInst::LoadStaticI32 { dst, .. }
        | IrInst::LoadStaticI64 { dst, .. }
        | IrInst::LoadStaticF32 { dst, .. }
        | IrInst::LoadStaticF64 { dst, .. }
        | IrInst::AllocArrayI32 { dst, .. }
        | IrInst::AllocArrayF32 { dst, .. }
        | IrInst::AllocArrayF64 { dst, .. }
        | IrInst::LoadArrayLen { dst, .. }
        | IrInst::LoadArrayElemI32 { dst, .. }
        | IrInst::LoadArrayElemF32 { dst, .. }
        | IrInst::LoadArrayElemF64 { dst, .. }
        | IrInst::AllocInstance { dst, .. }
        | IrInst::LoadFieldI32 { dst, .. }
        | IrInst::LoadFieldF32 { dst, .. }
        | IrInst::LoadFieldF64 { dst, .. }
        | IrInst::LoadFieldRef { dst, .. } => Some(dst),
        IrInst::Call { dst, .. } => dst,
        IrInst::StoreArg { .. }
        | IrInst::StoreLocal { .. }
        | IrInst::StoreStaticI32 { .. }
        | IrInst::StoreStaticI64 { .. }
        | IrInst::StoreStaticF32 { .. }
        | IrInst::StoreStaticF64 { .. }
        | IrInst::StoreArrayElemI32 { .. }
        | IrInst::StoreArrayElemF32 { .. }
        | IrInst::StoreArrayElemF64 { .. }
        | IrInst::StoreFieldI32 { .. }
        | IrInst::StoreFieldF32 { .. }
        | IrInst::StoreFieldF64 { .. }
        | IrInst::StoreFieldRef { .. }
        | IrInst::Safepoint { .. }
        | IrInst::SafepointPoll { .. } => None,
    }
}

#[allow(clippy::too_many_lines)]
fn visit_inst_uses(inst: &IrInst, mut f: impl FnMut(ValueId)) {
    match inst {
        IrInst::StoreArg { value, .. }
        | IrInst::StoreLocal { value, .. }
        | IrInst::StoreStaticI32 { value, .. }
        | IrInst::StoreStaticI64 { value, .. }
        | IrInst::StoreStaticF32 { value, .. }
        | IrInst::StoreStaticF64 { value, .. } => f(*value),
        IrInst::Add { lhs, rhs, .. }
        | IrInst::Sub { lhs, rhs, .. }
        | IrInst::Mul { lhs, rhs, .. }
        | IrInst::Div { lhs, rhs, .. }
        | IrInst::DivUn { lhs, rhs, .. }
        | IrInst::Rem { lhs, rhs, .. }
        | IrInst::RemUn { lhs, rhs, .. }
        | IrInst::And { lhs, rhs, .. }
        | IrInst::Or { lhs, rhs, .. }
        | IrInst::Xor { lhs, rhs, .. }
        | IrInst::Shl { lhs, rhs, .. }
        | IrInst::Shr { lhs, rhs, .. }
        | IrInst::ShrUn { lhs, rhs, .. }
        | IrInst::Ceq { lhs, rhs, .. }
        | IrInst::Cgt { lhs, rhs, .. }
        | IrInst::CgtUn { lhs, rhs, .. }
        | IrInst::Clt { lhs, rhs, .. }
        | IrInst::CltUn { lhs, rhs, .. } => {
            f(*lhs);
            f(*rhs);
        }
        IrInst::Neg { src, .. }
        | IrInst::Sqrt { src, .. }
        | IrInst::FAbs { src, .. }
        | IrInst::Not { src, .. }
        | IrInst::ConvI1 { src, .. }
        | IrInst::ConvI2 { src, .. }
        | IrInst::ConvI4 { src, .. }
        | IrInst::ConvI8 { src, .. }
        | IrInst::ConvU1 { src, .. }
        | IrInst::ConvU2 { src, .. }
        | IrInst::ConvU4 { src, .. }
        | IrInst::ConvU8 { src, .. }
        | IrInst::ConvR4 { src, .. }
        | IrInst::ConvR8 { src, .. }
        | IrInst::ConvRUn { src, .. } => f(*src),
        IrInst::Call { args, .. } => {
            for &a in args {
                f(a);
            }
        }
        IrInst::AllocArrayI32 { length, .. }
        | IrInst::AllocArrayF32 { length, .. }
        | IrInst::AllocArrayF64 { length, .. } => f(*length),
        IrInst::LoadArrayLen { array, .. } => f(*array),
        IrInst::LoadArrayElemI32 { array, index, .. }
        | IrInst::LoadArrayElemF32 { array, index, .. }
        | IrInst::LoadArrayElemF64 { array, index, .. } => {
            f(*array);
            f(*index);
        }
        IrInst::StoreArrayElemI32 {
            array,
            index,
            value,
        }
        | IrInst::StoreArrayElemF32 {
            array,
            index,
            value,
        }
        | IrInst::StoreArrayElemF64 {
            array,
            index,
            value,
        } => {
            f(*array);
            f(*index);
            f(*value);
        }
        IrInst::LoadFieldI32 { object, .. }
        | IrInst::LoadFieldF32 { object, .. }
        | IrInst::LoadFieldF64 { object, .. }
        | IrInst::LoadFieldRef { object, .. } => f(*object),
        IrInst::StoreFieldI32 { object, value, .. }
        | IrInst::StoreFieldF32 { object, value, .. }
        | IrInst::StoreFieldF64 { object, value, .. }
        | IrInst::StoreFieldRef { object, value, .. } => {
            f(*object);
            f(*value);
        }
        IrInst::ConstI32 { .. }
        | IrInst::ConstI64 { .. }
        | IrInst::ConstF32 { .. }
        | IrInst::ConstF64 { .. }
        | IrInst::ConstNull { .. }
        | IrInst::LoadArg { .. }
        | IrInst::LoadLocal { .. }
        | IrInst::LoadStaticI32 { .. }
        | IrInst::LoadStaticI64 { .. }
        | IrInst::LoadStaticF32 { .. }
        | IrInst::LoadStaticF64 { .. }
        | IrInst::AllocInstance { .. }
        | IrInst::Safepoint { .. }
        | IrInst::SafepointPoll { .. } => {}
    }
}

fn visit_terminator_uses(term: &Terminator, mut f: impl FnMut(ValueId)) {
    match *term {
        Terminator::BrFalse { cond, .. } | Terminator::BrTrue { cond, .. } => f(cond),
        Terminator::CondBr { lhs, rhs, .. } => {
            f(lhs);
            f(rhs);
        }
        Terminator::Ret(Some((val, _))) => f(val),
        Terminator::Br { .. } | Terminator::Ret(None) => {}
    }
}

#[allow(clippy::too_many_lines)]
fn rewrite_inst_uses(inst: &mut IrInst, map: &HashMap<ValueId, ValueId>) {
    let r = |v: &mut ValueId| *v = resolve_copy(*v, map);
    match inst {
        IrInst::StoreArg { value, .. }
        | IrInst::StoreLocal { value, .. }
        | IrInst::StoreStaticI32 { value, .. }
        | IrInst::StoreStaticI64 { value, .. }
        | IrInst::StoreStaticF32 { value, .. }
        | IrInst::StoreStaticF64 { value, .. } => r(value),
        IrInst::Add { lhs, rhs, .. }
        | IrInst::Sub { lhs, rhs, .. }
        | IrInst::Mul { lhs, rhs, .. }
        | IrInst::Div { lhs, rhs, .. }
        | IrInst::DivUn { lhs, rhs, .. }
        | IrInst::Rem { lhs, rhs, .. }
        | IrInst::RemUn { lhs, rhs, .. }
        | IrInst::And { lhs, rhs, .. }
        | IrInst::Or { lhs, rhs, .. }
        | IrInst::Xor { lhs, rhs, .. }
        | IrInst::Shl { lhs, rhs, .. }
        | IrInst::Shr { lhs, rhs, .. }
        | IrInst::ShrUn { lhs, rhs, .. }
        | IrInst::Ceq { lhs, rhs, .. }
        | IrInst::Cgt { lhs, rhs, .. }
        | IrInst::CgtUn { lhs, rhs, .. }
        | IrInst::Clt { lhs, rhs, .. }
        | IrInst::CltUn { lhs, rhs, .. } => {
            r(lhs);
            r(rhs);
        }
        IrInst::Neg { src, .. }
        | IrInst::Sqrt { src, .. }
        | IrInst::FAbs { src, .. }
        | IrInst::Not { src, .. }
        | IrInst::ConvI1 { src, .. }
        | IrInst::ConvI2 { src, .. }
        | IrInst::ConvI4 { src, .. }
        | IrInst::ConvI8 { src, .. }
        | IrInst::ConvU1 { src, .. }
        | IrInst::ConvU2 { src, .. }
        | IrInst::ConvU4 { src, .. }
        | IrInst::ConvU8 { src, .. }
        | IrInst::ConvR4 { src, .. }
        | IrInst::ConvR8 { src, .. }
        | IrInst::ConvRUn { src, .. } => r(src),
        IrInst::Call { args, .. } => {
            for a in args {
                r(a);
            }
        }
        IrInst::AllocArrayI32 { length, .. }
        | IrInst::AllocArrayF32 { length, .. }
        | IrInst::AllocArrayF64 { length, .. } => r(length),
        IrInst::LoadArrayLen { array, .. } => r(array),
        IrInst::LoadArrayElemI32 { array, index, .. }
        | IrInst::LoadArrayElemF32 { array, index, .. }
        | IrInst::LoadArrayElemF64 { array, index, .. } => {
            r(array);
            r(index);
        }
        IrInst::StoreArrayElemI32 {
            array,
            index,
            value,
        }
        | IrInst::StoreArrayElemF32 {
            array,
            index,
            value,
        }
        | IrInst::StoreArrayElemF64 {
            array,
            index,
            value,
        } => {
            r(array);
            r(index);
            r(value);
        }
        IrInst::LoadFieldI32 { object, .. }
        | IrInst::LoadFieldF32 { object, .. }
        | IrInst::LoadFieldF64 { object, .. }
        | IrInst::LoadFieldRef { object, .. } => r(object),
        IrInst::StoreFieldI32 { object, value, .. }
        | IrInst::StoreFieldF32 { object, value, .. }
        | IrInst::StoreFieldF64 { object, value, .. }
        | IrInst::StoreFieldRef { object, value, .. } => {
            r(object);
            r(value);
        }
        IrInst::ConstI32 { .. }
        | IrInst::ConstI64 { .. }
        | IrInst::ConstF32 { .. }
        | IrInst::ConstF64 { .. }
        | IrInst::ConstNull { .. }
        | IrInst::LoadArg { .. }
        | IrInst::LoadLocal { .. }
        | IrInst::LoadStaticI32 { .. }
        | IrInst::LoadStaticI64 { .. }
        | IrInst::LoadStaticF32 { .. }
        | IrInst::LoadStaticF64 { .. }
        | IrInst::AllocInstance { .. }
        | IrInst::Safepoint { .. }
        | IrInst::SafepointPoll { .. } => {}
    }
}

#[allow(clippy::too_many_lines)]
fn remap_inst_values_single_hop(inst: &mut IrInst, map: &HashMap<ValueId, ValueId>) {
    let r = |v: &mut ValueId| {
        if let Some(&mapped) = map.get(v) {
            *v = mapped;
        }
    };
    match inst {
        IrInst::StoreArg { value, .. }
        | IrInst::StoreLocal { value, .. }
        | IrInst::StoreStaticI32 { value, .. }
        | IrInst::StoreStaticI64 { value, .. }
        | IrInst::StoreStaticF32 { value, .. }
        | IrInst::StoreStaticF64 { value, .. } => r(value),
        IrInst::Add { dst, lhs, rhs, .. }
        | IrInst::Sub { dst, lhs, rhs, .. }
        | IrInst::Mul { dst, lhs, rhs, .. }
        | IrInst::Div { dst, lhs, rhs, .. }
        | IrInst::DivUn { dst, lhs, rhs, .. }
        | IrInst::Rem { dst, lhs, rhs, .. }
        | IrInst::RemUn { dst, lhs, rhs, .. }
        | IrInst::And { dst, lhs, rhs, .. }
        | IrInst::Or { dst, lhs, rhs, .. }
        | IrInst::Xor { dst, lhs, rhs, .. }
        | IrInst::Shl { dst, lhs, rhs, .. }
        | IrInst::Shr { dst, lhs, rhs, .. }
        | IrInst::ShrUn { dst, lhs, rhs, .. }
        | IrInst::Ceq { dst, lhs, rhs, .. }
        | IrInst::Cgt { dst, lhs, rhs, .. }
        | IrInst::CgtUn { dst, lhs, rhs, .. }
        | IrInst::Clt { dst, lhs, rhs, .. }
        | IrInst::CltUn { dst, lhs, rhs, .. } => {
            r(dst);
            r(lhs);
            r(rhs);
        }
        IrInst::Neg { dst, src, .. }
        | IrInst::Sqrt { dst, src, .. }
        | IrInst::FAbs { dst, src, .. }
        | IrInst::Not { dst, src, .. }
        | IrInst::ConvI1 { dst, src, .. }
        | IrInst::ConvI2 { dst, src, .. }
        | IrInst::ConvI4 { dst, src, .. }
        | IrInst::ConvI8 { dst, src, .. }
        | IrInst::ConvU1 { dst, src, .. }
        | IrInst::ConvU2 { dst, src, .. }
        | IrInst::ConvU4 { dst, src, .. }
        | IrInst::ConvU8 { dst, src, .. }
        | IrInst::ConvR4 { dst, src, .. }
        | IrInst::ConvR8 { dst, src, .. }
        | IrInst::ConvRUn { dst, src, .. } => {
            r(dst);
            r(src);
        }
        IrInst::Call { dst, args, .. } => {
            if let Some(d) = dst {
                r(d);
            }
            for a in args {
                r(a);
            }
        }
        IrInst::AllocArrayI32 { dst, length }
        | IrInst::AllocArrayF32 { dst, length }
        | IrInst::AllocArrayF64 { dst, length } => {
            r(dst);
            r(length);
        }
        IrInst::LoadArrayLen { dst, array } => {
            r(dst);
            r(array);
        }
        IrInst::LoadArrayElemI32 { dst, array, index }
        | IrInst::LoadArrayElemF32 { dst, array, index }
        | IrInst::LoadArrayElemF64 { dst, array, index } => {
            r(dst);
            r(array);
            r(index);
        }
        IrInst::StoreArrayElemI32 {
            array,
            index,
            value,
        }
        | IrInst::StoreArrayElemF32 {
            array,
            index,
            value,
        }
        | IrInst::StoreArrayElemF64 {
            array,
            index,
            value,
        } => {
            r(array);
            r(index);
            r(value);
        }
        IrInst::LoadFieldI32 { dst, object, .. }
        | IrInst::LoadFieldF32 { dst, object, .. }
        | IrInst::LoadFieldF64 { dst, object, .. }
        | IrInst::LoadFieldRef { dst, object, .. } => {
            r(dst);
            r(object);
        }
        IrInst::StoreFieldI32 { object, value, .. }
        | IrInst::StoreFieldF32 { object, value, .. }
        | IrInst::StoreFieldF64 { object, value, .. }
        | IrInst::StoreFieldRef { object, value, .. } => {
            r(object);
            r(value);
        }
        IrInst::ConstI32 { dst, .. }
        | IrInst::ConstI64 { dst, .. }
        | IrInst::ConstF32 { dst, .. }
        | IrInst::ConstF64 { dst, .. }
        | IrInst::ConstNull { dst }
        | IrInst::LoadArg { dst, .. }
        | IrInst::LoadLocal { dst, .. }
        | IrInst::LoadStaticI32 { dst, .. }
        | IrInst::LoadStaticI64 { dst, .. }
        | IrInst::LoadStaticF32 { dst, .. }
        | IrInst::LoadStaticF64 { dst, .. }
        | IrInst::AllocInstance { dst, .. } => r(dst),
        IrInst::Safepoint { .. } | IrInst::SafepointPoll { .. } => {}
    }
}

fn remap_terminator_values_single_hop(term: &mut Terminator, map: &HashMap<ValueId, ValueId>) {
    let r = |v: &mut ValueId| {
        if let Some(&mapped) = map.get(v) {
            *v = mapped;
        }
    };
    match term {
        Terminator::BrFalse { cond, .. } | Terminator::BrTrue { cond, .. } => r(cond),
        Terminator::CondBr { lhs, rhs, .. } => {
            r(lhs);
            r(rhs);
        }
        Terminator::Ret(Some((val, _))) => r(val),
        Terminator::Br { .. } | Terminator::Ret(None) => {}
    }
}

fn rewrite_terminator_uses(term: &mut Terminator, map: &HashMap<ValueId, ValueId>) {
    let r = |v: &mut ValueId| *v = resolve_copy(*v, map);
    match term {
        Terminator::BrFalse { cond, .. } | Terminator::BrTrue { cond, .. } => r(cond),
        Terminator::CondBr { lhs, rhs, .. } => {
            r(lhs);
            r(rhs);
        }
        Terminator::Ret(Some((val, _))) => r(val),
        Terminator::Br { .. } | Terminator::Ret(None) => {}
    }
}
