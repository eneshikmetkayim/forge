//! Deterministic multi-pass SSA/CFG optimization pipeline for `forge-ir`.
//!
//! Strictly `#![forbid(unsafe_code)]` and `#![deny(missing_docs)]`. Designed for
//! `ForgeCLR`'s Tier 2 optimizing Windows x64 JIT backend (ADR-005), preserving exact
//! `ECMA-335` integer wrapping, guarded division/overflow traps, GC safepoint metadata,
//! and side-effect ordering.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};

use forge_foundation::{ForgeError, Result};

use crate::ir::{
    BasicBlock, CheckedBinOpKind, CondBranchKind, FastArrayElemKind, FloatRoundMode, IrFunction,
    IrInst, IrModule, Terminator,
};
use crate::types::{BlockId, IrType, SafepointId, SafepointMetadata, ValueId};

/// Maximum fixpoint iterations executed by [`optimize_function`] to guarantee fast,
/// bounded, deterministic compilation time.
const MAX_OPT_PASSES: usize = 8;

/// Maximum instruction count of a pure leaf callee eligible for [`inline_small_leaf_calls`].
const MAX_INLINE_INSTRUCTIONS: usize = 24;

/// Maximum basic block count of a pure leaf callee eligible for [`inline_small_leaf_calls`].
const MAX_INLINE_BLOCKS: usize = 8;

/// Maximum total instructions permitted in a caller after inlining a callee.
const MAX_CALLER_INSTRUCTIONS_AFTER_INLINE: usize = 512;

/// Maximum total basic blocks permitted in a caller after inlining a callee.
const MAX_CALLER_BLOCKS_AFTER_INLINE: usize = 64;

/// Maximum inline expansions performed per caller function to guarantee bounded compile time.
const MAX_INLINES_PER_CALLER: usize = 64;

/// Deterministic summary of IR optimizations applied by [`optimize_function`] or
/// [`optimize_module`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OptStats {
    /// Compile-time constant unary/binary expressions and constant branches folded.
    pub constants_folded: usize,
    /// Algebraic identities and strength reductions applied (e.g., `x + 0`, `x * 2^k`).
    pub algebraic_simplifications: usize,
    /// Integer algebraic strength reductions applied (e.g., `x * 2^k` -> `x << k`,
    /// identity shifts `x << 0`/`x >> 0` -> `x`, unsigned div/rem by `2^k`).
    pub strength_reductions: usize,
    /// Small pure leaf functions inlined into callers within an [`IrModule`].
    pub functions_inlined: usize,
    /// Pure non-trapping loop-invariant computations hoisted into loop preheaders.
    pub loop_invariants_hoisted: usize,
    /// GC-safe loop-invariant primitive array `(data_ptr, len)` views hoisted into loop
    /// preheaders for direct native bounds-checked x64/SSE2 array load/store.
    pub array_views_hoisted: usize,
    /// Pure non-trapping duplicate instructions eliminated by dominator-scoped CSE.
    pub cse_eliminated: usize,
    /// Array element bounds checks proven redundant by sound inductive BCE.
    pub bounds_checks_eliminated: usize,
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
            + self.functions_inlined
            + self.loop_invariants_hoisted
            + self.array_views_hoisted
            + self.cse_eliminated
            + self.bounds_checks_eliminated
            + self.copies_propagated
            + self.dead_instructions_removed
    }

    /// Accumulates counters from `other` into `self`.
    pub const fn merge(&mut self, other: Self) {
        self.constants_folded += other.constants_folded;
        self.algebraic_simplifications += other.algebraic_simplifications;
        self.strength_reductions += other.strength_reductions;
        self.functions_inlined += other.functions_inlined;
        self.loop_invariants_hoisted += other.loop_invariants_hoisted;
        self.array_views_hoisted += other.array_views_hoisted;
        self.cse_eliminated += other.cse_eliminated;
        self.bounds_checks_eliminated += other.bounds_checks_eliminated;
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

    /// Returns `Some(k)` when this constant's unsigned bit pattern is a power of two
    /// `2^k` (`k >= 1`), safe for unsigned division/remainder strength reduction.
    const fn power_of_two_shift_unsigned(self) -> Option<u32> {
        match self {
            Self::I32(v) => {
                let u = v.cast_unsigned();
                if u > 1 && u.is_power_of_two() {
                    Some(u.trailing_zeros())
                } else {
                    None
                }
            }
            Self::I64(v) => {
                let u = v.cast_unsigned();
                if u > 1 && u.is_power_of_two() {
                    Some(u.trailing_zeros())
                } else {
                    None
                }
            }
            Self::F32(_) | Self::F64(_) => None,
        }
    }
}

/// Optimizes every [`IrFunction`] inside `module` in place (including small-leaf function
/// inlining, LICM, constant folding, strength reduction, and DCE) and returns aggregated
/// [`OptStats`].
///
/// # Errors
///
/// Returns a [`ForgeError`] if `module` fails structural validation before or after
/// optimization.
pub fn optimize_module(module: &mut IrModule) -> Result<OptStats> {
    module.validate()?;
    let mut total = OptStats::default();
    // Phase 1: Optimize individual functions first so Debug-mode leaf helpers shrink cleanly
    // before inlining eligibility checks.
    for func in &mut module.functions {
        let fn_stats = optimize_function(func)?;
        total.merge(fn_stats);
    }

    // Phase 2: Inline small pure leaf functions into callers within the module.
    let inlined = inline_small_leaf_calls(module)?;
    total.functions_inlined += inlined;

    // Phase 3: Re-optimize functions when inlining exposed fresh constant-folding, LICM,
    // local-promotion, and strength-reduction opportunities.
    if inlined > 0 {
        for func in &mut module.functions {
            let fn_stats = optimize_function(func)?;
            total.merge(fn_stats);
        }
    }

    module.validate()?;
    Ok(total)
}

/// Runs FORGE's multi-pass deterministic SSA/CFG optimization pipeline on `func` in place:
///
/// 1. Local-slot promotion (mem2reg-lite), intra-block redundant load forwarding, copy
///    propagation, and dead scalar local store elimination.
/// 2. Constant folding (unary/binary integer/float ops, conversions, and constant branches).
/// 3. Algebraic identities and integer strength reductions (`x + 0`, `x * 1`, `x * 0`,
///    `x * 2^k` -> `x << k`, identity shifts, unsigned div/rem by `2^k`, `x - x`, `x ^ x`,
///    `x & -1`, `x / 1`).
/// 4. Unreachable basic block pruning with safepoint metadata remapping.
/// 5. Loop-invariant code motion ([`hoist_loop_invariants`]) hoisting pure non-trapping
///    expressions out of single-entry natural loops into their preheaders.
/// 6. Dead code elimination (preserving all side-effecting ops and guarded traps).
/// 7. Dense `ValueId` compaction when dead SSA values were removed.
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
        let cse = cse_pure_ops(func)?;
        stats.cse_eliminated += cse;
        let hoisted = hoist_loop_invariants(func)?;
        stats.loop_invariants_hoisted += hoisted;
        let views_hoisted = hoist_array_views(func)?;
        stats.array_views_hoisted += views_hoisted;
        let bce = eliminate_proven_bounds_checks(func)?;
        stats.bounds_checks_eliminated += bce;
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
                SimplifyAction::Copy {
                    dst,
                    src,
                    is_strength_reduction,
                } => {
                    stats.algebraic_simplifications += 1;
                    if is_strength_reduction {
                        stats.strength_reductions += 1;
                    }
                    let resolved = resolve_copy(src, &copy_map);
                    copy_map.insert(dst, resolved);
                    if let Some(&c) = consts.get(&resolved) {
                        consts.insert(dst, c);
                    }
                }
                SimplifyAction::Replace(replacement, is_strength_reduction) => {
                    stats.algebraic_simplifications += 1;
                    if is_strength_reduction {
                        stats.strength_reductions += 1;
                    }
                    new_insts.push(replacement);
                }
                SimplifyAction::ReplaceTwo(first, second, is_strength_reduction) => {
                    stats.algebraic_simplifications += 1;
                    if is_strength_reduction {
                        stats.strength_reductions += 1;
                    }
                    match first {
                        IrInst::ConstI32 { dst, value } => {
                            consts.insert(dst, ConstVal::I32(value));
                        }
                        IrInst::ConstI64 { dst, value } => {
                            consts.insert(dst, ConstVal::I64(value));
                        }
                        _ => {}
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
    FoldConst {
        dst: ValueId,
        val: ConstVal,
    },
    AlgebraicConst {
        dst: ValueId,
        val: ConstVal,
    },
    Copy {
        dst: ValueId,
        src: ValueId,
        is_strength_reduction: bool,
    },
    Replace(IrInst, bool),
    ReplaceTwo(IrInst, IrInst, bool),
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
                    return Ok(SimplifyAction::Copy {
                        dst,
                        src: lhs,
                        is_strength_reduction: false,
                    });
                }
                if consts.get(&lhs).is_some_and(|c| c.is_zero()) {
                    return Ok(SimplifyAction::Copy {
                        dst,
                        src: rhs,
                        is_strength_reduction: false,
                    });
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
                    return Ok(SimplifyAction::Copy {
                        dst,
                        src: lhs,
                        is_strength_reduction: false,
                    });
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
                    return Ok(SimplifyAction::Copy {
                        dst,
                        src: lhs,
                        is_strength_reduction: false,
                    });
                }
                if consts.get(&lhs).is_some_and(|c| c.is_one()) {
                    return Ok(SimplifyAction::Copy {
                        dst,
                        src: rhs,
                        is_strength_reduction: false,
                    });
                }
            }
            if consts.get(&rhs).is_some_and(|c| c.is_neg_one()) {
                return Ok(SimplifyAction::Replace(
                    IrInst::Neg { dst, src: lhs, ty },
                    false,
                ));
            }
            if consts.get(&lhs).is_some_and(|c| c.is_neg_one()) {
                return Ok(SimplifyAction::Replace(
                    IrInst::Neg { dst, src: rhs, ty },
                    false,
                ));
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
                    true,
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
                    true,
                ));
            }
            Ok(SimplifyAction::Keep)
        }
        IrInst::CheckedBinOp {
            dst,
            lhs,
            rhs,
            ty,
            op,
        } => {
            // Sound constant folding: fold ONLY when mathematically non-overflowing;
            // NEVER drop or alter an overflow trap!
            if let (Some(&lc), Some(&rc)) = (consts.get(&lhs), consts.get(&rhs))
                && let Some(res) = eval_checked_binop(lc, rc, ty, op)
            {
                return Ok(SimplifyAction::FoldConst { dst, val: res });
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
                return Ok(SimplifyAction::Copy {
                    dst,
                    src: lhs,
                    is_strength_reduction: false,
                });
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
                return Ok(SimplifyAction::Copy {
                    dst,
                    src: lhs,
                    is_strength_reduction: false,
                });
            }
            // Strength reduction: unsigned x / 2^k -> x >>> k (never traps since 2^k != 0).
            if let Some(shift_k) = consts
                .get(&rhs)
                .and_then(|c| c.power_of_two_shift_unsigned())
            {
                let shift_val = alloc_value(value_types, IrType::I32)?;
                return Ok(SimplifyAction::ReplaceTwo(
                    IrInst::ConstI32 {
                        dst: shift_val,
                        value: shift_k.cast_signed(),
                    },
                    IrInst::ShrUn {
                        dst,
                        lhs,
                        rhs: shift_val,
                        ty,
                    },
                    true,
                ));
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
            // Strength reduction: unsigned x % 2^k -> x & (2^k - 1) (never traps since 2^k != 0).
            if let Some(shift_k) = consts
                .get(&rhs)
                .and_then(|c| c.power_of_two_shift_unsigned())
            {
                let mask_val = alloc_value(value_types, ty)?;
                let mask_inst = if ty.is_64_bit() {
                    IrInst::ConstI64 {
                        dst: mask_val,
                        value: ((1u64 << shift_k) - 1).cast_signed(),
                    }
                } else {
                    IrInst::ConstI32 {
                        dst: mask_val,
                        value: ((1u32 << shift_k) - 1).cast_signed(),
                    }
                };
                return Ok(SimplifyAction::ReplaceTwo(
                    mask_inst,
                    IrInst::And {
                        dst,
                        lhs,
                        rhs: mask_val,
                        ty,
                    },
                    true,
                ));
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
        IrInst::FMin { dst, lhs, rhs, ty } | IrInst::FMax { dst, lhs, rhs, ty } => {
            let is_max = matches!(inst, IrInst::FMax { .. });
            if let (Some(&lc), Some(&rc)) = (consts.get(&lhs), consts.get(&rhs))
                && let Some(res) = eval_float_minmax(lc, rc, ty, is_max)
            {
                return Ok(SimplifyAction::FoldConst { dst, val: res });
            }
            Ok(SimplifyAction::Keep)
        }
        IrInst::FRound { dst, src, ty, mode } => {
            if let Some(&sc) = consts.get(&src) {
                let folded = match (sc, ty) {
                    (ConstVal::F64(bits), IrType::F64) => {
                        let v = f64::from_bits(bits);
                        let r = match mode {
                            FloatRoundMode::Floor => v.floor(),
                            FloatRoundMode::Ceiling => v.ceil(),
                            FloatRoundMode::Truncate => v.trunc(),
                        };
                        Some(ConstVal::F64(r.to_bits()))
                    }
                    (ConstVal::F32(bits), IrType::F32) => {
                        let v = f32::from_bits(bits);
                        let r = match mode {
                            FloatRoundMode::Floor => v.floor(),
                            FloatRoundMode::Ceiling => v.ceil(),
                            FloatRoundMode::Truncate => v.trunc(),
                        };
                        Some(ConstVal::F32(r.to_bits()))
                    }
                    _ => None,
                };
                if let Some(val) = folded {
                    return Ok(SimplifyAction::FoldConst { dst, val });
                }
            }
            Ok(SimplifyAction::Keep)
        }
        IrInst::Clamp {
            dst,
            value,
            min,
            max,
            ty,
        } => {
            if let (Some(&vc), Some(&minc), Some(&maxc)) =
                (consts.get(&value), consts.get(&min), consts.get(&max))
            {
                let folded = match (vc, minc, maxc, ty) {
                    (ConstVal::I32(v), ConstVal::I32(lo), ConstVal::I32(hi), IrType::I32)
                        if lo <= hi =>
                    {
                        Some(ConstVal::I32(v.clamp(lo, hi)))
                    }
                    (ConstVal::I64(v), ConstVal::I64(lo), ConstVal::I64(hi), IrType::I64)
                        if lo <= hi =>
                    {
                        Some(ConstVal::I64(v.clamp(lo, hi)))
                    }
                    (ConstVal::F32(vb), ConstVal::F32(lob), ConstVal::F32(hib), IrType::F32) => {
                        let (v, lo, hi) =
                            (f32::from_bits(vb), f32::from_bits(lob), f32::from_bits(hib));
                        if lo > hi {
                            None
                        } else {
                            let r = if v < lo {
                                lo
                            } else if v > hi {
                                hi
                            } else {
                                v
                            };
                            Some(ConstVal::F32(r.to_bits()))
                        }
                    }
                    (ConstVal::F64(vb), ConstVal::F64(lob), ConstVal::F64(hib), IrType::F64) => {
                        let (v, lo, hi) =
                            (f64::from_bits(vb), f64::from_bits(lob), f64::from_bits(hib));
                        if lo > hi {
                            None
                        } else {
                            let r = if v < lo {
                                lo
                            } else if v > hi {
                                hi
                            } else {
                                v
                            };
                            Some(ConstVal::F64(r.to_bits()))
                        }
                    }
                    _ => None,
                };
                if let Some(val) = folded {
                    return Ok(SimplifyAction::FoldConst { dst, val });
                }
            }
            Ok(SimplifyAction::Keep)
        }
        IrInst::Sign { dst, src, src_ty } => {
            if let Some(&sc) = consts.get(&src) {
                let s = match (sc, src_ty) {
                    (ConstVal::I32(v), IrType::I32) => match v.cmp(&0) {
                        core::cmp::Ordering::Less => Some(-1),
                        core::cmp::Ordering::Equal => Some(0),
                        core::cmp::Ordering::Greater => Some(1),
                    },
                    (ConstVal::I64(v), IrType::I64) => match v.cmp(&0) {
                        core::cmp::Ordering::Less => Some(-1),
                        core::cmp::Ordering::Equal => Some(0),
                        core::cmp::Ordering::Greater => Some(1),
                    },
                    _ => None,
                };
                if let Some(val) = s {
                    return Ok(SimplifyAction::FoldConst {
                        dst,
                        val: ConstVal::I32(val),
                    });
                }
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
                    return Ok(SimplifyAction::Copy {
                        dst,
                        src: lhs,
                        is_strength_reduction: false,
                    });
                }
                if consts.get(&rhs).is_some_and(|c| c.is_neg_one()) {
                    return Ok(SimplifyAction::Copy {
                        dst,
                        src: lhs,
                        is_strength_reduction: false,
                    });
                }
                if consts.get(&lhs).is_some_and(|c| c.is_neg_one()) {
                    return Ok(SimplifyAction::Copy {
                        dst,
                        src: rhs,
                        is_strength_reduction: false,
                    });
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
                    return Ok(SimplifyAction::Copy {
                        dst,
                        src: lhs,
                        is_strength_reduction: false,
                    });
                }
                if consts.get(&rhs).is_some_and(|c| c.is_zero()) {
                    return Ok(SimplifyAction::Copy {
                        dst,
                        src: lhs,
                        is_strength_reduction: false,
                    });
                }
                if consts.get(&lhs).is_some_and(|c| c.is_zero()) {
                    return Ok(SimplifyAction::Copy {
                        dst,
                        src: rhs,
                        is_strength_reduction: false,
                    });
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
                    return Ok(SimplifyAction::Copy {
                        dst,
                        src: lhs,
                        is_strength_reduction: false,
                    });
                }
                if consts.get(&lhs).is_some_and(|c| c.is_zero()) {
                    return Ok(SimplifyAction::Copy {
                        dst,
                        src: rhs,
                        is_strength_reduction: false,
                    });
                }
            }
            Ok(SimplifyAction::Keep)
        }
        IrInst::Shl { dst, lhs, rhs, ty }
        | IrInst::Shr { dst, lhs, rhs, ty }
        | IrInst::ShrUn { dst, lhs, rhs, ty }
        | IrInst::Rol { dst, lhs, rhs, ty }
        | IrInst::Ror { dst, lhs, rhs, ty } => {
            let shift_op = match inst {
                IrInst::Shl { .. } => ShiftOp::Shl,
                IrInst::Shr { .. } => ShiftOp::Shr,
                IrInst::ShrUn { .. } => ShiftOp::ShrUn,
                IrInst::Rol { .. } => ShiftOp::Rol,
                IrInst::Ror { .. } => ShiftOp::Ror,
                _ => unreachable!(),
            };
            if let (Some(&lc), Some(&rc)) = (consts.get(&lhs), consts.get(&rhs))
                && let Some(res) = eval_shift(lc, rc, ty, shift_op)
            {
                return Ok(SimplifyAction::FoldConst { dst, val: res });
            }
            let mask = if ty.is_64_bit() { 63 } else { 31 };
            if can_copy(dst) && consts.get(&rhs).is_some_and(|c| (c.low_u32() & mask) == 0) {
                return Ok(SimplifyAction::Copy {
                    dst,
                    src: lhs,
                    is_strength_reduction: true,
                });
            }
            Ok(SimplifyAction::Keep)
        }
        IrInst::PopCount { dst, src, src_ty }
        | IrInst::LeadingZeroCount { dst, src, src_ty }
        | IrInst::TrailingZeroCount { dst, src, src_ty }
        | IrInst::BitLog2 { dst, src, src_ty } => {
            if let Some(&sc) = consts.get(&src) {
                let op = match inst {
                    IrInst::PopCount { .. } => BitUnaryOp::PopCount,
                    IrInst::LeadingZeroCount { .. } => BitUnaryOp::LeadingZeroCount,
                    IrInst::TrailingZeroCount { .. } => BitUnaryOp::TrailingZeroCount,
                    IrInst::BitLog2 { .. } => BitUnaryOp::BitLog2,
                    _ => unreachable!(),
                };
                if let Some(res) = eval_bit_unary(sc, src_ty, op) {
                    return Ok(SimplifyAction::FoldConst { dst, val: res });
                }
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
                return Ok(SimplifyAction::Copy {
                    dst,
                    src,
                    is_strength_reduction: false,
                });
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
                return Ok(SimplifyAction::Copy {
                    dst,
                    src,
                    is_strength_reduction: false,
                });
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
                return Ok(SimplifyAction::Copy {
                    dst,
                    src,
                    is_strength_reduction: false,
                });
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
                return Ok(SimplifyAction::Copy {
                    dst,
                    src,
                    is_strength_reduction: false,
                });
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
                return Ok(SimplifyAction::Copy {
                    dst,
                    src,
                    is_strength_reduction: false,
                });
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
                return Ok(SimplifyAction::Copy {
                    dst,
                    src,
                    is_strength_reduction: false,
                });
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

fn eval_checked_binop(
    lhs: ConstVal,
    rhs: ConstVal,
    ty: IrType,
    op: CheckedBinOpKind,
) -> Option<ConstVal> {
    match (ty, lhs, rhs) {
        (IrType::I32, ConstVal::I32(a), ConstVal::I32(b)) => match op {
            CheckedBinOpKind::AddSigned => a.checked_add(b).map(ConstVal::I32),
            CheckedBinOpKind::AddUnsigned => a
                .cast_unsigned()
                .checked_add(b.cast_unsigned())
                .map(|v| ConstVal::I32(v.cast_signed())),
            CheckedBinOpKind::SubSigned => a.checked_sub(b).map(ConstVal::I32),
            CheckedBinOpKind::SubUnsigned => a
                .cast_unsigned()
                .checked_sub(b.cast_unsigned())
                .map(|v| ConstVal::I32(v.cast_signed())),
            CheckedBinOpKind::MulSigned => a.checked_mul(b).map(ConstVal::I32),
            CheckedBinOpKind::MulUnsigned => a
                .cast_unsigned()
                .checked_mul(b.cast_unsigned())
                .map(|v| ConstVal::I32(v.cast_signed())),
        },
        (IrType::I64, ConstVal::I64(a), ConstVal::I64(b)) => match op {
            CheckedBinOpKind::AddSigned => a.checked_add(b).map(ConstVal::I64),
            CheckedBinOpKind::AddUnsigned => a
                .cast_unsigned()
                .checked_add(b.cast_unsigned())
                .map(|v| ConstVal::I64(v.cast_signed())),
            CheckedBinOpKind::SubSigned => a.checked_sub(b).map(ConstVal::I64),
            CheckedBinOpKind::SubUnsigned => a
                .cast_unsigned()
                .checked_sub(b.cast_unsigned())
                .map(|v| ConstVal::I64(v.cast_signed())),
            CheckedBinOpKind::MulSigned => a.checked_mul(b).map(ConstVal::I64),
            CheckedBinOpKind::MulUnsigned => a
                .cast_unsigned()
                .checked_mul(b.cast_unsigned())
                .map(|v| ConstVal::I64(v.cast_signed())),
        },
        _ => None,
    }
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

fn eval_float_minmax(lhs: ConstVal, rhs: ConstVal, ty: IrType, is_max: bool) -> Option<ConstVal> {
    match (ty, lhs, rhs) {
        (IrType::F32, ConstVal::F32(a_bits), ConstVal::F32(b_bits)) => {
            let (a, b) = (f32::from_bits(a_bits), f32::from_bits(b_bits));
            let res = if a.is_nan() {
                a
            } else if b.is_nan() {
                b
            } else if a == 0.0 && b == 0.0 {
                if is_max {
                    if a.is_sign_positive() { a } else { b }
                } else if a.is_sign_negative() {
                    a
                } else {
                    b
                }
            } else if is_max {
                if a > b { a } else { b }
            } else if a < b {
                a
            } else {
                b
            };
            Some(ConstVal::F32(res.to_bits()))
        }
        (IrType::F64, ConstVal::F64(a_bits), ConstVal::F64(b_bits)) => {
            let (a, b) = (f64::from_bits(a_bits), f64::from_bits(b_bits));
            let res = if a.is_nan() {
                a
            } else if b.is_nan() {
                b
            } else if a == 0.0 && b == 0.0 {
                if is_max {
                    if a.is_sign_positive() { a } else { b }
                } else if a.is_sign_negative() {
                    a
                } else {
                    b
                }
            } else if is_max {
                if a > b { a } else { b }
            } else if a < b {
                a
            } else {
                b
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
    Rol,
    Ror,
}

const fn eval_shift(lhs: ConstVal, rhs: ConstVal, ty: IrType, op: ShiftOp) -> Option<ConstVal> {
    match (ty, lhs) {
        (IrType::I32, ConstVal::I32(a)) => {
            let amt = rhs.low_u32() & 31;
            let res = match op {
                ShiftOp::Shl => a.wrapping_shl(amt),
                ShiftOp::Shr => a.wrapping_shr(amt),
                ShiftOp::ShrUn => a.cast_unsigned().wrapping_shr(amt).cast_signed(),
                ShiftOp::Rol => a.cast_unsigned().rotate_left(amt).cast_signed(),
                ShiftOp::Ror => a.cast_unsigned().rotate_right(amt).cast_signed(),
            };
            Some(ConstVal::I32(res))
        }
        (IrType::I64, ConstVal::I64(a)) => {
            let amt = rhs.low_u32() & 63;
            let res = match op {
                ShiftOp::Shl => a.wrapping_shl(amt),
                ShiftOp::Shr => a.wrapping_shr(amt),
                ShiftOp::ShrUn => a.cast_unsigned().wrapping_shr(amt).cast_signed(),
                ShiftOp::Rol => a.cast_unsigned().rotate_left(amt).cast_signed(),
                ShiftOp::Ror => a.cast_unsigned().rotate_right(amt).cast_signed(),
            };
            Some(ConstVal::I64(res))
        }
        _ => None,
    }
}

#[derive(Clone, Copy)]
enum BitUnaryOp {
    PopCount,
    LeadingZeroCount,
    TrailingZeroCount,
    BitLog2,
}

const fn eval_bit_unary(src: ConstVal, src_ty: IrType, op: BitUnaryOp) -> Option<ConstVal> {
    match (src_ty, src) {
        (IrType::I32, ConstVal::I32(v)) => {
            let u = v.cast_unsigned();
            let res = match op {
                BitUnaryOp::PopCount => u.count_ones(),
                BitUnaryOp::LeadingZeroCount => u.leading_zeros(),
                BitUnaryOp::TrailingZeroCount => u.trailing_zeros(),
                BitUnaryOp::BitLog2 => {
                    if u == 0 {
                        0
                    } else {
                        u.ilog2()
                    }
                }
            };
            Some(ConstVal::I32(res.cast_signed()))
        }
        (IrType::I64, ConstVal::I64(v)) => {
            let u = v.cast_unsigned();
            let res = match op {
                BitUnaryOp::PopCount => u.count_ones(),
                BitUnaryOp::LeadingZeroCount => u.leading_zeros(),
                BitUnaryOp::TrailingZeroCount => u.trailing_zeros(),
                BitUnaryOp::BitLog2 => {
                    if u == 0 {
                        0
                    } else {
                        u.ilog2()
                    }
                }
            };
            Some(ConstVal::I32(res.cast_signed()))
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
        | IrInst::AllocArrayI64 { .. }
        | IrInst::AllocArrayU8 { .. }
        | IrInst::AllocArrayU16 { .. }
        | IrInst::AllocArrayF32 { .. }
        | IrInst::AllocArrayF64 { .. }
        | IrInst::LoadArrayLen { .. }
        | IrInst::LoadStringLen { .. }
        | IrInst::LoadStringChar { .. }
        | IrInst::LoadArrayElemI32 { .. }
        | IrInst::StoreArrayElemI32 { .. }
        | IrInst::LoadArrayElemI64 { .. }
        | IrInst::StoreArrayElemI64 { .. }
        | IrInst::LoadArrayElemU8 { .. }
        | IrInst::StoreArrayElemU8 { .. }
        | IrInst::LoadArrayElemU16 { .. }
        | IrInst::StoreArrayElemU16 { .. }
        | IrInst::LoadArrayElemF32 { .. }
        | IrInst::StoreArrayElemF32 { .. }
        | IrInst::LoadArrayElemF64 { .. }
        | IrInst::StoreArrayElemF64 { .. }
        | IrInst::FastLoadArrayLen { .. }
        | IrInst::FastLoadArrayElemI32 { .. }
        | IrInst::FastStoreArrayElemI32 { .. }
        | IrInst::FastLoadArrayElemI64 { .. }
        | IrInst::FastStoreArrayElemI64 { .. }
        | IrInst::FastLoadArrayElemU8 { .. }
        | IrInst::FastStoreArrayElemU8 { .. }
        | IrInst::FastLoadArrayElemU16 { .. }
        | IrInst::FastStoreArrayElemU16 { .. }
        | IrInst::FastLoadStringChar { .. }
        | IrInst::FastLoadArrayElemF32 { .. }
        | IrInst::FastStoreArrayElemF32 { .. }
        | IrInst::FastLoadArrayElemF64 { .. }
        | IrInst::FastStoreArrayElemF64 { .. }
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
        | IrInst::SafepointPoll { .. }
        | IrInst::CheckedBinOp { .. } => true,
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
        IrInst::Clamp { min, max, ty, .. } => {
            let known_valid = match (consts.get(&min), consts.get(&max), ty) {
                (Some(&ConstVal::I32(lo)), Some(&ConstVal::I32(hi)), IrType::I32) => lo <= hi,
                (Some(&ConstVal::I64(lo)), Some(&ConstVal::I64(hi)), IrType::I64) => lo <= hi,
                (Some(&ConstVal::F32(lob)), Some(&ConstVal::F32(hib)), IrType::F32) => {
                    f32::from_bits(lob).partial_cmp(&f32::from_bits(hib))
                        != Some(core::cmp::Ordering::Greater)
                }
                (Some(&ConstVal::F64(lob)), Some(&ConstVal::F64(hib)), IrType::F64) => {
                    f64::from_bits(lob).partial_cmp(&f64::from_bits(hib))
                        != Some(core::cmp::Ordering::Greater)
                }
                _ => false,
            };
            !known_valid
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

#[allow(clippy::too_many_lines)]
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
        | IrInst::CheckedBinOp { dst, .. }
        | IrInst::Div { dst, .. }
        | IrInst::DivUn { dst, .. }
        | IrInst::Rem { dst, .. }
        | IrInst::RemUn { dst, .. }
        | IrInst::Neg { dst, .. }
        | IrInst::Sqrt { dst, .. }
        | IrInst::FAbs { dst, .. }
        | IrInst::FMin { dst, .. }
        | IrInst::FMax { dst, .. }
        | IrInst::FRound { dst, .. }
        | IrInst::Clamp { dst, .. }
        | IrInst::Sign { dst, .. }
        | IrInst::And { dst, .. }
        | IrInst::Or { dst, .. }
        | IrInst::Xor { dst, .. }
        | IrInst::Not { dst, .. }
        | IrInst::Shl { dst, .. }
        | IrInst::Shr { dst, .. }
        | IrInst::ShrUn { dst, .. }
        | IrInst::Rol { dst, .. }
        | IrInst::Ror { dst, .. }
        | IrInst::PopCount { dst, .. }
        | IrInst::LeadingZeroCount { dst, .. }
        | IrInst::TrailingZeroCount { dst, .. }
        | IrInst::BitLog2 { dst, .. }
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
        | IrInst::AllocArrayI64 { dst, .. }
        | IrInst::AllocArrayU8 { dst, .. }
        | IrInst::AllocArrayU16 { dst, .. }
        | IrInst::AllocArrayF32 { dst, .. }
        | IrInst::AllocArrayF64 { dst, .. }
        | IrInst::LoadArrayLen { dst, .. }
        | IrInst::LoadStringLen { dst, .. }
        | IrInst::LoadStringChar { dst, .. }
        | IrInst::LoadArrayElemI32 { dst, .. }
        | IrInst::LoadArrayElemI64 { dst, .. }
        | IrInst::LoadArrayElemU8 { dst, .. }
        | IrInst::LoadArrayElemU16 { dst, .. }
        | IrInst::LoadArrayElemF32 { dst, .. }
        | IrInst::LoadArrayElemF64 { dst, .. }
        | IrInst::ResolveArrayDataPtr { dst, .. }
        | IrInst::ResolveArrayLen { dst, .. }
        | IrInst::FastLoadArrayLen { dst, .. }
        | IrInst::FastLoadArrayElemI32 { dst, .. }
        | IrInst::FastLoadArrayElemI64 { dst, .. }
        | IrInst::FastLoadArrayElemU8 { dst, .. }
        | IrInst::FastLoadArrayElemU16 { dst, .. }
        | IrInst::FastLoadStringChar { dst, .. }
        | IrInst::FastLoadArrayElemF32 { dst, .. }
        | IrInst::FastLoadArrayElemF64 { dst, .. }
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
        | IrInst::StoreArrayElemI64 { .. }
        | IrInst::StoreArrayElemU8 { .. }
        | IrInst::StoreArrayElemU16 { .. }
        | IrInst::StoreArrayElemF32 { .. }
        | IrInst::StoreArrayElemF64 { .. }
        | IrInst::FastStoreArrayElemI32 { .. }
        | IrInst::FastStoreArrayElemI64 { .. }
        | IrInst::FastStoreArrayElemU8 { .. }
        | IrInst::FastStoreArrayElemU16 { .. }
        | IrInst::FastStoreArrayElemF32 { .. }
        | IrInst::FastStoreArrayElemF64 { .. }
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
        | IrInst::CheckedBinOp { lhs, rhs, .. }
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
        | IrInst::Rol { lhs, rhs, .. }
        | IrInst::Ror { lhs, rhs, .. }
        | IrInst::Ceq { lhs, rhs, .. }
        | IrInst::Cgt { lhs, rhs, .. }
        | IrInst::CgtUn { lhs, rhs, .. }
        | IrInst::Clt { lhs, rhs, .. }
        | IrInst::CltUn { lhs, rhs, .. }
        | IrInst::FMin { lhs, rhs, .. }
        | IrInst::FMax { lhs, rhs, .. } => {
            f(*lhs);
            f(*rhs);
        }
        IrInst::Clamp {
            value, min, max, ..
        } => {
            f(*value);
            f(*min);
            f(*max);
        }
        IrInst::Neg { src, .. }
        | IrInst::Sqrt { src, .. }
        | IrInst::FAbs { src, .. }
        | IrInst::FRound { src, .. }
        | IrInst::Sign { src, .. }
        | IrInst::Not { src, .. }
        | IrInst::PopCount { src, .. }
        | IrInst::LeadingZeroCount { src, .. }
        | IrInst::TrailingZeroCount { src, .. }
        | IrInst::BitLog2 { src, .. }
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
        | IrInst::AllocArrayI64 { length, .. }
        | IrInst::AllocArrayU8 { length, .. }
        | IrInst::AllocArrayU16 { length, .. }
        | IrInst::AllocArrayF32 { length, .. }
        | IrInst::AllocArrayF64 { length, .. } => f(*length),
        IrInst::LoadArrayLen { array, .. }
        | IrInst::LoadStringLen { string: array, .. }
        | IrInst::ResolveArrayDataPtr { array, .. }
        | IrInst::ResolveArrayLen { array, .. } => f(*array),
        IrInst::FastLoadArrayLen {
            array,
            data_ptr,
            len,
            ..
        } => {
            f(*array);
            f(*data_ptr);
            f(*len);
        }
        IrInst::FastLoadArrayElemI32 {
            array,
            data_ptr,
            len,
            index,
            ..
        }
        | IrInst::FastLoadArrayElemI64 {
            array,
            data_ptr,
            len,
            index,
            ..
        }
        | IrInst::FastLoadArrayElemU8 {
            array,
            data_ptr,
            len,
            index,
            ..
        }
        | IrInst::FastLoadArrayElemU16 {
            array,
            data_ptr,
            len,
            index,
            ..
        }
        | IrInst::FastLoadStringChar {
            string: array,
            data_ptr,
            len,
            index,
            ..
        }
        | IrInst::FastLoadArrayElemF32 {
            array,
            data_ptr,
            len,
            index,
            ..
        }
        | IrInst::FastLoadArrayElemF64 {
            array,
            data_ptr,
            len,
            index,
            ..
        } => {
            f(*array);
            f(*data_ptr);
            f(*len);
            f(*index);
        }
        IrInst::FastStoreArrayElemI32 {
            array,
            data_ptr,
            len,
            index,
            value,
            ..
        }
        | IrInst::FastStoreArrayElemI64 {
            array,
            data_ptr,
            len,
            index,
            value,
            ..
        }
        | IrInst::FastStoreArrayElemU8 {
            array,
            data_ptr,
            len,
            index,
            value,
            ..
        }
        | IrInst::FastStoreArrayElemU16 {
            array,
            data_ptr,
            len,
            index,
            value,
            ..
        }
        | IrInst::FastStoreArrayElemF32 {
            array,
            data_ptr,
            len,
            index,
            value,
            ..
        }
        | IrInst::FastStoreArrayElemF64 {
            array,
            data_ptr,
            len,
            index,
            value,
            ..
        } => {
            f(*array);
            f(*data_ptr);
            f(*len);
            f(*index);
            f(*value);
        }
        IrInst::LoadArrayElemI32 { array, index, .. }
        | IrInst::LoadArrayElemI64 { array, index, .. }
        | IrInst::LoadArrayElemU8 { array, index, .. }
        | IrInst::LoadArrayElemU16 { array, index, .. }
        | IrInst::LoadStringChar {
            string: array,
            index,
            ..
        }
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
        | IrInst::StoreArrayElemI64 {
            array,
            index,
            value,
        }
        | IrInst::StoreArrayElemU8 {
            array,
            index,
            value,
        }
        | IrInst::StoreArrayElemU16 {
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
        | IrInst::CheckedBinOp { lhs, rhs, .. }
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
        | IrInst::Rol { lhs, rhs, .. }
        | IrInst::Ror { lhs, rhs, .. }
        | IrInst::Ceq { lhs, rhs, .. }
        | IrInst::Cgt { lhs, rhs, .. }
        | IrInst::CgtUn { lhs, rhs, .. }
        | IrInst::Clt { lhs, rhs, .. }
        | IrInst::CltUn { lhs, rhs, .. }
        | IrInst::FMin { lhs, rhs, .. }
        | IrInst::FMax { lhs, rhs, .. } => {
            r(lhs);
            r(rhs);
        }
        IrInst::Clamp {
            value, min, max, ..
        } => {
            r(value);
            r(min);
            r(max);
        }
        IrInst::Neg { src, .. }
        | IrInst::Sqrt { src, .. }
        | IrInst::FAbs { src, .. }
        | IrInst::FRound { src, .. }
        | IrInst::Sign { src, .. }
        | IrInst::Not { src, .. }
        | IrInst::PopCount { src, .. }
        | IrInst::LeadingZeroCount { src, .. }
        | IrInst::TrailingZeroCount { src, .. }
        | IrInst::BitLog2 { src, .. }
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
        | IrInst::AllocArrayI64 { length, .. }
        | IrInst::AllocArrayU8 { length, .. }
        | IrInst::AllocArrayU16 { length, .. }
        | IrInst::AllocArrayF32 { length, .. }
        | IrInst::AllocArrayF64 { length, .. } => r(length),
        IrInst::LoadArrayLen { array, .. }
        | IrInst::LoadStringLen { string: array, .. }
        | IrInst::ResolveArrayDataPtr { array, .. }
        | IrInst::ResolveArrayLen { array, .. } => r(array),
        IrInst::FastLoadArrayLen {
            array,
            data_ptr,
            len,
            ..
        } => {
            r(array);
            r(data_ptr);
            r(len);
        }
        IrInst::FastLoadArrayElemI32 {
            array,
            data_ptr,
            len,
            index,
            ..
        }
        | IrInst::FastLoadArrayElemI64 {
            array,
            data_ptr,
            len,
            index,
            ..
        }
        | IrInst::FastLoadArrayElemU8 {
            array,
            data_ptr,
            len,
            index,
            ..
        }
        | IrInst::FastLoadArrayElemU16 {
            array,
            data_ptr,
            len,
            index,
            ..
        }
        | IrInst::FastLoadStringChar {
            string: array,
            data_ptr,
            len,
            index,
            ..
        }
        | IrInst::FastLoadArrayElemF32 {
            array,
            data_ptr,
            len,
            index,
            ..
        }
        | IrInst::FastLoadArrayElemF64 {
            array,
            data_ptr,
            len,
            index,
            ..
        } => {
            r(array);
            r(data_ptr);
            r(len);
            r(index);
        }
        IrInst::FastStoreArrayElemI32 {
            array,
            data_ptr,
            len,
            index,
            value,
            ..
        }
        | IrInst::FastStoreArrayElemI64 {
            array,
            data_ptr,
            len,
            index,
            value,
            ..
        }
        | IrInst::FastStoreArrayElemU8 {
            array,
            data_ptr,
            len,
            index,
            value,
            ..
        }
        | IrInst::FastStoreArrayElemU16 {
            array,
            data_ptr,
            len,
            index,
            value,
            ..
        }
        | IrInst::FastStoreArrayElemF32 {
            array,
            data_ptr,
            len,
            index,
            value,
            ..
        }
        | IrInst::FastStoreArrayElemF64 {
            array,
            data_ptr,
            len,
            index,
            value,
            ..
        } => {
            r(array);
            r(data_ptr);
            r(len);
            r(index);
            r(value);
        }
        IrInst::LoadArrayElemI32 { array, index, .. }
        | IrInst::LoadArrayElemI64 { array, index, .. }
        | IrInst::LoadArrayElemU8 { array, index, .. }
        | IrInst::LoadArrayElemU16 { array, index, .. }
        | IrInst::LoadStringChar {
            string: array,
            index,
            ..
        }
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
        | IrInst::StoreArrayElemI64 {
            array,
            index,
            value,
        }
        | IrInst::StoreArrayElemU8 {
            array,
            index,
            value,
        }
        | IrInst::StoreArrayElemU16 {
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
        | IrInst::CheckedBinOp { dst, lhs, rhs, .. }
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
        | IrInst::Rol { dst, lhs, rhs, .. }
        | IrInst::Ror { dst, lhs, rhs, .. }
        | IrInst::Ceq { dst, lhs, rhs, .. }
        | IrInst::Cgt { dst, lhs, rhs, .. }
        | IrInst::CgtUn { dst, lhs, rhs, .. }
        | IrInst::Clt { dst, lhs, rhs, .. }
        | IrInst::CltUn { dst, lhs, rhs, .. }
        | IrInst::FMin { dst, lhs, rhs, .. }
        | IrInst::FMax { dst, lhs, rhs, .. } => {
            r(dst);
            r(lhs);
            r(rhs);
        }
        IrInst::Clamp {
            dst,
            value,
            min,
            max,
            ..
        } => {
            r(dst);
            r(value);
            r(min);
            r(max);
        }
        IrInst::Neg { dst, src, .. }
        | IrInst::Sqrt { dst, src, .. }
        | IrInst::FAbs { dst, src, .. }
        | IrInst::FRound { dst, src, .. }
        | IrInst::Sign { dst, src, .. }
        | IrInst::Not { dst, src, .. }
        | IrInst::PopCount { dst, src, .. }
        | IrInst::LeadingZeroCount { dst, src, .. }
        | IrInst::TrailingZeroCount { dst, src, .. }
        | IrInst::BitLog2 { dst, src, .. }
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
        | IrInst::AllocArrayI64 { dst, length }
        | IrInst::AllocArrayU8 { dst, length }
        | IrInst::AllocArrayU16 { dst, length }
        | IrInst::AllocArrayF32 { dst, length }
        | IrInst::AllocArrayF64 { dst, length } => {
            r(dst);
            r(length);
        }
        IrInst::LoadArrayLen { dst, array }
        | IrInst::LoadStringLen { dst, string: array }
        | IrInst::ResolveArrayDataPtr { dst, array, .. }
        | IrInst::ResolveArrayLen { dst, array, .. } => {
            r(dst);
            r(array);
        }
        IrInst::FastLoadArrayLen {
            dst,
            array,
            data_ptr,
            len,
        } => {
            r(dst);
            r(array);
            r(data_ptr);
            r(len);
        }
        IrInst::FastLoadArrayElemI32 {
            dst,
            array,
            data_ptr,
            len,
            index,
            ..
        }
        | IrInst::FastLoadArrayElemI64 {
            dst,
            array,
            data_ptr,
            len,
            index,
            ..
        }
        | IrInst::FastLoadArrayElemU8 {
            dst,
            array,
            data_ptr,
            len,
            index,
            ..
        }
        | IrInst::FastLoadArrayElemU16 {
            dst,
            array,
            data_ptr,
            len,
            index,
            ..
        }
        | IrInst::FastLoadStringChar {
            dst,
            string: array,
            data_ptr,
            len,
            index,
            ..
        }
        | IrInst::FastLoadArrayElemF32 {
            dst,
            array,
            data_ptr,
            len,
            index,
            ..
        }
        | IrInst::FastLoadArrayElemF64 {
            dst,
            array,
            data_ptr,
            len,
            index,
            ..
        } => {
            r(dst);
            r(array);
            r(data_ptr);
            r(len);
            r(index);
        }
        IrInst::FastStoreArrayElemI32 {
            array,
            data_ptr,
            len,
            index,
            value,
            ..
        }
        | IrInst::FastStoreArrayElemI64 {
            array,
            data_ptr,
            len,
            index,
            value,
            ..
        }
        | IrInst::FastStoreArrayElemU8 {
            array,
            data_ptr,
            len,
            index,
            value,
            ..
        }
        | IrInst::FastStoreArrayElemU16 {
            array,
            data_ptr,
            len,
            index,
            value,
            ..
        }
        | IrInst::FastStoreArrayElemF32 {
            array,
            data_ptr,
            len,
            index,
            value,
            ..
        }
        | IrInst::FastStoreArrayElemF64 {
            array,
            data_ptr,
            len,
            index,
            value,
            ..
        } => {
            r(array);
            r(data_ptr);
            r(len);
            r(index);
            r(value);
        }
        IrInst::LoadArrayElemI32 { dst, array, index }
        | IrInst::LoadArrayElemI64 { dst, array, index }
        | IrInst::LoadArrayElemU8 { dst, array, index }
        | IrInst::LoadArrayElemU16 { dst, array, index }
        | IrInst::LoadStringChar {
            dst,
            string: array,
            index,
        }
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
        | IrInst::StoreArrayElemI64 {
            array,
            index,
            value,
        }
        | IrInst::StoreArrayElemU8 {
            array,
            index,
            value,
        }
        | IrInst::StoreArrayElemU16 {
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

/// Inlines small pure leaf [`IrFunction`]s directly into caller basic blocks within `module`,
/// rewriting SSA `ValueId`s and local slots cleanly and re-validating the module.
///
/// A callee is eligible when it:
/// - Contains no `Call`, `Safepoint`, `SafepointPoll`, heap allocation, array/field/static
///   access, or GC-reference types (strictly pure leaf).
/// - Has at most `24` IR instructions across at most `8` basic blocks in an acyclic CFG.
/// - Is not recursive (`callee_index != caller_index`) and has matching parameter/return types.
///
/// Returns the total number of call sites inlined.
///
/// # Errors
///
/// Returns a [`ForgeError`] if `module` fails structural validation or local/value limits
/// overflow.
#[allow(clippy::too_many_lines, clippy::similar_names)]
pub fn inline_small_leaf_calls(module: &mut IrModule) -> Result<usize> {
    module.validate()?;
    let fn_count = module.functions.len();
    if fn_count < 2 {
        return Ok(0);
    }

    let eligible: Vec<bool> = module.functions.iter().map(is_small_pure_leaf).collect();
    if !eligible.iter().any(|&e| e) {
        return Ok(0);
    }

    let mut total_inlined = 0usize;

    for caller_idx in 0..fn_count {
        for _ in 0..MAX_INLINES_PER_CALLER {
            let candidate = {
                let caller = &module.functions[caller_idx];
                let caller_insts: usize = caller.blocks.iter().map(|b| b.instructions.len()).sum();
                let caller_blocks = caller.blocks.len();
                let mut found = None;
                'search: for (b_idx, block) in caller.blocks.iter().enumerate() {
                    for (i_idx, inst) in block.instructions.iter().enumerate() {
                        if let IrInst::Call {
                            callee_index,
                            args,
                            return_type,
                            ..
                        } = inst
                            && *callee_index != caller_idx
                            && *callee_index < fn_count
                            && eligible[*callee_index]
                        {
                            let callee = &module.functions[*callee_index];
                            let callee_insts: usize =
                                callee.blocks.iter().map(|b| b.instructions.len()).sum();
                            if callee.params.len() == args.len()
                                && callee.return_type == *return_type
                                && args.iter().zip(callee.params.iter()).all(|(a, &p_ty)| {
                                    caller
                                        .value_types
                                        .get(a.0 as usize)
                                        .is_some_and(|&a_ty| a_ty == p_ty)
                                })
                                && caller_insts + callee_insts
                                    <= MAX_CALLER_INSTRUCTIONS_AFTER_INLINE
                                && caller_blocks + callee.blocks.len()
                                    < MAX_CALLER_BLOCKS_AFTER_INLINE
                            {
                                found = Some((b_idx, i_idx, *callee_index));
                                break 'search;
                            }
                        }
                    }
                }
                found
            };

            let Some((call_block_idx, call_inst_idx, callee_idx)) = candidate else {
                break;
            };

            let callee = module.functions[callee_idx].clone();
            inline_call_site(
                &mut module.functions[caller_idx],
                call_block_idx,
                call_inst_idx,
                &callee,
            )?;
            total_inlined += 1;
        }
    }

    if total_inlined > 0 {
        module.validate()?;
    }
    Ok(total_inlined)
}

fn is_small_pure_leaf(func: &IrFunction) -> bool {
    if func.blocks.is_empty()
        || func.blocks.len() > MAX_INLINE_BLOCKS
        || !func.safepoints.is_empty()
    {
        return false;
    }
    if func.params.iter().any(|t| t.is_gc_ref())
        || func.locals.iter().any(|t| t.is_gc_ref())
        || func.return_type.is_some_and(IrType::is_gc_ref)
        || func.value_types.iter().any(|t| t.is_gc_ref())
    {
        return false;
    }

    let mut total_insts = 0usize;
    let mut has_ret = false;
    for block in &func.blocks {
        total_insts += block.instructions.len();
        if total_insts > MAX_INLINE_INSTRUCTIONS {
            return false;
        }
        for inst in &block.instructions {
            if !is_inlineable_leaf_inst(inst) {
                return false;
            }
        }
        if matches!(block.terminator, Terminator::Ret(_)) {
            has_ret = true;
        }
        // Require acyclic forward-only CFG for pure leaf callees.
        for succ in terminator_successors(&block.terminator) {
            if succ.0 <= block.id.0 {
                return false;
            }
        }
    }
    has_ret
}

#[allow(clippy::too_many_lines)]
const fn is_inlineable_leaf_inst(inst: &IrInst) -> bool {
    match *inst {
        IrInst::ConstI32 { .. }
        | IrInst::ConstI64 { .. }
        | IrInst::ConstF32 { .. }
        | IrInst::ConstF64 { .. }
        | IrInst::LoadArg { .. }
        | IrInst::StoreArg { .. }
        | IrInst::LoadLocal { .. }
        | IrInst::StoreLocal { .. }
        | IrInst::Add { .. }
        | IrInst::Sub { .. }
        | IrInst::Mul { .. }
        | IrInst::CheckedBinOp { .. }
        | IrInst::Div { .. }
        | IrInst::DivUn { .. }
        | IrInst::Rem { .. }
        | IrInst::RemUn { .. }
        | IrInst::Neg { .. }
        | IrInst::Sqrt { .. }
        | IrInst::FAbs { .. }
        | IrInst::FMin { .. }
        | IrInst::FMax { .. }
        | IrInst::FRound { .. }
        | IrInst::Clamp { .. }
        | IrInst::Sign { .. }
        | IrInst::And { .. }
        | IrInst::Or { .. }
        | IrInst::Xor { .. }
        | IrInst::Not { .. }
        | IrInst::Shl { .. }
        | IrInst::Shr { .. }
        | IrInst::ShrUn { .. }
        | IrInst::Rol { .. }
        | IrInst::Ror { .. }
        | IrInst::PopCount { .. }
        | IrInst::LeadingZeroCount { .. }
        | IrInst::TrailingZeroCount { .. }
        | IrInst::BitLog2 { .. }
        | IrInst::Ceq { .. }
        | IrInst::Cgt { .. }
        | IrInst::CgtUn { .. }
        | IrInst::Clt { .. }
        | IrInst::CltUn { .. }
        | IrInst::ConvI1 { .. }
        | IrInst::ConvI2 { .. }
        | IrInst::ConvI4 { .. }
        | IrInst::ConvI8 { .. }
        | IrInst::ConvU1 { .. }
        | IrInst::ConvU2 { .. }
        | IrInst::ConvU4 { .. }
        | IrInst::ConvU8 { .. }
        | IrInst::ConvR4 { .. }
        | IrInst::ConvR8 { .. }
        | IrInst::ConvRUn { .. } => true,
        IrInst::ConstNull { .. }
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
        | IrInst::AllocArrayI64 { .. }
        | IrInst::AllocArrayU8 { .. }
        | IrInst::AllocArrayU16 { .. }
        | IrInst::AllocArrayF32 { .. }
        | IrInst::AllocArrayF64 { .. }
        | IrInst::LoadArrayLen { .. }
        | IrInst::LoadStringLen { .. }
        | IrInst::LoadStringChar { .. }
        | IrInst::LoadArrayElemI32 { .. }
        | IrInst::StoreArrayElemI32 { .. }
        | IrInst::LoadArrayElemI64 { .. }
        | IrInst::StoreArrayElemI64 { .. }
        | IrInst::LoadArrayElemU8 { .. }
        | IrInst::StoreArrayElemU8 { .. }
        | IrInst::LoadArrayElemU16 { .. }
        | IrInst::StoreArrayElemU16 { .. }
        | IrInst::LoadArrayElemF32 { .. }
        | IrInst::StoreArrayElemF32 { .. }
        | IrInst::LoadArrayElemF64 { .. }
        | IrInst::StoreArrayElemF64 { .. }
        | IrInst::ResolveArrayDataPtr { .. }
        | IrInst::ResolveArrayLen { .. }
        | IrInst::FastLoadArrayLen { .. }
        | IrInst::FastLoadArrayElemI32 { .. }
        | IrInst::FastStoreArrayElemI32 { .. }
        | IrInst::FastLoadArrayElemI64 { .. }
        | IrInst::FastStoreArrayElemI64 { .. }
        | IrInst::FastLoadArrayElemU8 { .. }
        | IrInst::FastStoreArrayElemU8 { .. }
        | IrInst::FastLoadArrayElemU16 { .. }
        | IrInst::FastStoreArrayElemU16 { .. }
        | IrInst::FastLoadStringChar { .. }
        | IrInst::FastLoadArrayElemF32 { .. }
        | IrInst::FastStoreArrayElemF32 { .. }
        | IrInst::FastLoadArrayElemF64 { .. }
        | IrInst::FastStoreArrayElemF64 { .. }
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
        | IrInst::SafepointPoll { .. } => false,
    }
}

#[allow(clippy::too_many_lines, clippy::similar_names)]
fn inline_call_site(
    caller: &mut IrFunction,
    call_block_idx: usize,
    call_inst_idx: usize,
    callee: &IrFunction,
) -> Result<()> {
    let caller_single_def = compute_single_def_values(caller);
    let callee_single_def = compute_single_def_values(callee);

    let (call_dst, call_args) = match &caller.blocks[call_block_idx].instructions[call_inst_idx] {
        IrInst::Call { dst, args, .. } => (*dst, args.clone()),
        _ => {
            return Err(ForgeError::runtime(
                719,
                "internal inliner error: target instruction is not Call",
            ));
        }
    };

    // Identify callee parameters that are written via `StoreArg` or loaded into non-single-def
    // values; spill those into dedicated caller local slots.
    let mut param_needs_local = vec![false; callee.params.len()];
    for block in &callee.blocks {
        for inst in &block.instructions {
            match *inst {
                IrInst::StoreArg { index, .. } => {
                    param_needs_local[usize::from(index)] = true;
                }
                IrInst::LoadArg { dst, index, .. } if !callee_single_def.contains(&dst) => {
                    param_needs_local[usize::from(index)] = true;
                }
                _ => {}
            }
        }
    }

    let mut init_insts: Vec<IrInst> = Vec::new();
    let mut param_local_map: Vec<Option<u16>> = vec![None; callee.params.len()];
    for (p_idx, &needs_local) in param_needs_local.iter().enumerate() {
        if needs_local {
            let slot_u16 = u16::try_from(caller.locals.len())
                .map_err(|_| ForgeError::runtime(719, "inlined local count exceeds u16::MAX"))?;
            let ty = callee.params[p_idx];
            caller.locals.push(ty);
            param_local_map[p_idx] = Some(slot_u16);
            init_insts.push(IrInst::StoreLocal {
                index: slot_u16,
                value: call_args[p_idx],
                ty,
            });
        }
    }

    // Remap callee locals to fresh caller locals and zero-initialize them at the inline entry
    // to preserve ECMA-335 `initlocals` semantics even when the call site is inside a loop.
    let local_base = caller.locals.len();
    let mut local_map: Vec<u16> = Vec::with_capacity(callee.locals.len());
    for (l_idx, &ty) in callee.locals.iter().enumerate() {
        let slot_u16 = u16::try_from(local_base + l_idx)
            .map_err(|_| ForgeError::runtime(719, "inlined local count exceeds u16::MAX"))?;
        caller.locals.push(ty);
        local_map.push(slot_u16);
        let zero_val = alloc_value(&mut caller.value_types, ty)?;
        let zero_inst = match ty {
            IrType::I32 => IrInst::ConstI32 {
                dst: zero_val,
                value: 0,
            },
            IrType::I64 | IrType::Ptr { .. } => IrInst::ConstI64 {
                dst: zero_val,
                value: 0,
            },
            IrType::F32 => IrInst::ConstF32 {
                dst: zero_val,
                bits: 0,
            },
            IrType::F64 => IrInst::ConstF64 {
                dst: zero_val,
                bits: 0,
            },
        };
        init_insts.push(zero_inst);
        init_insts.push(IrInst::StoreLocal {
            index: slot_u16,
            value: zero_val,
            ty,
        });
    }

    // Build SSA ValueId mapping for callee -> caller. Read-only single-def `LoadArg` directly
    // aliases the caller's argument ValueId (zero instructions emitted).
    let mut val_map: HashMap<ValueId, ValueId> = HashMap::with_capacity(callee.value_types.len());
    let mut dropped_load_args: HashSet<ValueId> = HashSet::new();
    for block in &callee.blocks {
        for inst in &block.instructions {
            if let IrInst::LoadArg { dst, index, .. } = *inst
                && param_local_map[usize::from(index)].is_none()
                && callee_single_def.contains(&dst)
            {
                val_map.insert(dst, call_args[usize::from(index)]);
                dropped_load_args.insert(dst);
            }
        }
    }
    for (v_idx, &ty) in callee.value_types.iter().enumerate() {
        let old_id = ValueId(
            u32::try_from(v_idx)
                .map_err(|_| ForgeError::runtime(719, "IR ValueId exceeds u32::MAX"))?,
        );
        if let std::collections::hash_map::Entry::Vacant(vacant) = val_map.entry(old_id) {
            let new_id = alloc_value(&mut caller.value_types, ty)?;
            vacant.insert(new_id);
        }
    }

    let remap_block_insts = |insts: &[IrInst]| -> Vec<IrInst> {
        let mut out = Vec::with_capacity(insts.len());
        for inst in insts {
            if let IrInst::LoadArg { dst, .. } = *inst
                && dropped_load_args.contains(&dst)
            {
                continue;
            }
            let mut cloned = match *inst {
                IrInst::LoadArg { dst, index, ty } => {
                    if let Some(loc_idx) = param_local_map[usize::from(index)] {
                        IrInst::LoadLocal {
                            dst,
                            index: loc_idx,
                            ty,
                        }
                    } else {
                        continue;
                    }
                }
                IrInst::StoreArg { index, value, ty } => {
                    if let Some(loc_idx) = param_local_map[usize::from(index)] {
                        IrInst::StoreLocal {
                            index: loc_idx,
                            value,
                            ty,
                        }
                    } else {
                        continue;
                    }
                }
                IrInst::LoadLocal { dst, index, ty } => IrInst::LoadLocal {
                    dst,
                    index: local_map[usize::from(index)],
                    ty,
                },
                IrInst::StoreLocal { index, value, ty } => IrInst::StoreLocal {
                    index: local_map[usize::from(index)],
                    value,
                    ty,
                },
                ref other => other.clone(),
            };
            remap_inst_values_single_hop(&mut cloned, &val_map);
            out.push(cloned);
        }
        out
    };

    // Fast path: single-block callee ending in `Ret` splices straight into `call_b_idx`.
    let can_single_block = callee.blocks.len() == 1
        && matches!(callee.blocks[0].terminator, Terminator::Ret(_))
        && call_dst.is_none_or(|d| caller_single_def.contains(&d));

    if can_single_block {
        let mut spliced = init_insts;
        spliced.extend(remap_block_insts(&callee.blocks[0].instructions));

        let ret_mapped = match callee.blocks[0].terminator {
            Terminator::Ret(Some((rv, _))) => Some(val_map[&rv]),
            _ => None,
        };

        caller.blocks[call_block_idx]
            .instructions
            .splice(call_inst_idx..=call_inst_idx, spliced);

        if let (Some(caller_dst), Some(mapped_ret)) = (call_dst, ret_mapped) {
            let mut copy_map = HashMap::new();
            copy_map.insert(caller_dst, mapped_ret);
            apply_copy_map(caller, &copy_map);
        }
        return Ok(());
    }

    // General multi-block path: split `call_block_idx` into prefix -> cloned callee CFG -> cont.
    let ret_local: Option<(u16, IrType)> = match (call_dst, callee.return_type) {
        (Some(_), Some(ret_ty)) => {
            let slot_u16 = u16::try_from(caller.locals.len())
                .map_err(|_| ForgeError::runtime(719, "inlined local count exceeds u16::MAX"))?;
            caller.locals.push(ret_ty);
            Some((slot_u16, ret_ty))
        }
        _ => None,
    };

    let callee_block_base = u32::try_from(caller.blocks.len())
        .map_err(|_| ForgeError::runtime(719, "IR block count exceeds u32::MAX"))?;
    let callee_block_count = u32::try_from(callee.blocks.len())
        .map_err(|_| ForgeError::runtime(719, "IR block count exceeds u32::MAX"))?;
    let cont_block_id = BlockId(
        callee_block_base
            .checked_add(callee_block_count)
            .ok_or_else(|| ForgeError::runtime(719, "IR block count overflow"))?,
    );

    // Split caller block at `call_inst_idx`.
    let orig_il_offset = caller.blocks[call_block_idx].il_start_offset;
    let mut suffix_insts = caller.blocks[call_block_idx]
        .instructions
        .split_off(call_inst_idx + 1);
    let _removed_call = caller.blocks[call_block_idx].instructions.pop();
    caller.blocks[call_block_idx]
        .instructions
        .extend(init_insts);
    let orig_terminator = core::mem::replace(
        &mut caller.blocks[call_block_idx].terminator,
        Terminator::Br {
            target: BlockId(callee_block_base),
        },
    );

    let mut cont_insts = Vec::with_capacity(suffix_insts.len() + 1);
    if let (Some(caller_dst), Some((ret_slot, ret_ty))) = (call_dst, ret_local) {
        cont_insts.push(IrInst::LoadLocal {
            dst: caller_dst,
            index: ret_slot,
            ty: ret_ty,
        });
    }
    cont_insts.append(&mut suffix_insts);

    // Update safepoint block metadata for any safepoint moved into `cont_block`.
    for inst in &cont_insts {
        if let IrInst::Safepoint { id, .. } | IrInst::SafepointPoll { id, .. } = *inst
            && let Some(meta) = caller.safepoints.get_mut(id.0 as usize)
        {
            meta.block = cont_block_id;
        }
    }

    // Clone and remap all callee blocks.
    for cb in &callee.blocks {
        let new_id = BlockId(callee_block_base + cb.id.0);
        let mut insts = remap_block_insts(&cb.instructions);
        let mut term = cb.terminator.clone();
        remap_terminator_values_single_hop(&mut term, &val_map);
        let new_term = match term {
            Terminator::Br { target } => Terminator::Br {
                target: BlockId(callee_block_base + target.0),
            },
            Terminator::BrFalse {
                cond,
                cond_ty,
                target,
                fallthrough,
            } => Terminator::BrFalse {
                cond,
                cond_ty,
                target: BlockId(callee_block_base + target.0),
                fallthrough: BlockId(callee_block_base + fallthrough.0),
            },
            Terminator::BrTrue {
                cond,
                cond_ty,
                target,
                fallthrough,
            } => Terminator::BrTrue {
                cond,
                cond_ty,
                target: BlockId(callee_block_base + target.0),
                fallthrough: BlockId(callee_block_base + fallthrough.0),
            },
            Terminator::CondBr {
                kind,
                lhs,
                rhs,
                operand_ty,
                target,
                fallthrough,
            } => Terminator::CondBr {
                kind,
                lhs,
                rhs,
                operand_ty,
                target: BlockId(callee_block_base + target.0),
                fallthrough: BlockId(callee_block_base + fallthrough.0),
            },
            Terminator::Ret(ret_opt) => {
                if let (Some((rv, rty)), Some((ret_slot, _))) = (ret_opt, ret_local) {
                    insts.push(IrInst::StoreLocal {
                        index: ret_slot,
                        value: rv,
                        ty: rty,
                    });
                }
                Terminator::Br {
                    target: cont_block_id,
                }
            }
        };
        caller.blocks.push(BasicBlock {
            id: new_id,
            il_start_offset: orig_il_offset,
            instructions: insts,
            terminator: new_term,
        });
    }

    caller.blocks.push(BasicBlock {
        id: cont_block_id,
        il_start_offset: orig_il_offset,
        instructions: cont_insts,
        terminator: orig_terminator,
    });

    Ok(())
}

/// Identifies single-entry natural loops with a unique external preheader and hoists pure,
/// non-trapping loop-invariant computations (and their transitive in-loop invariant
/// dependencies) out of the loop body into the loop preheader.
///
/// Strictly NEVER hoists trapping operations (`Div`, `DivUn`, `Rem`, `RemUn`), array/field/
/// static accesses, allocations, calls, stores, or safepoints.
///
/// Returns the number of loop-invariant computation instructions hoisted.
///
/// # Errors
///
/// Returns a [`ForgeError`] if `func` fails structural validation after hoisting.
#[allow(clippy::too_many_lines)]
pub fn hoist_loop_invariants(func: &mut IrFunction) -> Result<usize> {
    let n = func.blocks.len();
    if n < 2 {
        return Ok(0);
    }

    // 1. Build predecessors, successors, reachability, and dominator matrix.
    let mut succs: Vec<Vec<usize>> = vec![Vec::new(); n];
    let mut preds: Vec<Vec<usize>> = vec![Vec::new(); n];
    for (b_idx, block) in func.blocks.iter().enumerate() {
        for s in terminator_successors(&block.terminator) {
            let s_idx = s.0 as usize;
            if s_idx < n {
                if !succs[b_idx].contains(&s_idx) {
                    succs[b_idx].push(s_idx);
                }
                if !preds[s_idx].contains(&b_idx) {
                    preds[s_idx].push(b_idx);
                }
            }
        }
    }

    let mut reachable = vec![false; n];
    let mut bfs = VecDeque::new();
    reachable[0] = true;
    bfs.push_back(0usize);
    while let Some(u) = bfs.pop_front() {
        for &v in &succs[u] {
            if !reachable[v] {
                reachable[v] = true;
                bfs.push_back(v);
            }
        }
    }

    let mut dom = vec![vec![true; n]; n];
    for (b_idx, is_reach) in reachable.iter().enumerate() {
        if b_idx == 0 || !is_reach {
            dom[b_idx].fill(false);
            if *is_reach {
                dom[b_idx][b_idx] = true;
            }
        }
    }
    let mut changed = true;
    while changed {
        changed = false;
        for b_idx in 1..n {
            if !reachable[b_idx] {
                continue;
            }
            let mut new_dom = vec![true; n];
            let mut any_pred = false;
            for &p in &preds[b_idx] {
                if !reachable[p] {
                    continue;
                }
                any_pred = true;
                for (i, d) in new_dom.iter_mut().enumerate() {
                    *d &= dom[p][i];
                }
            }
            if !any_pred {
                new_dom.fill(false);
            }
            new_dom[b_idx] = true;
            if new_dom != dom[b_idx] {
                dom[b_idx] = new_dom;
                changed = true;
            }
        }
    }

    // 2. Discover natural loops by back-edges (latch -> header where header dominates latch).
    let mut header_latches: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for latch in 0..n {
        if !reachable[latch] {
            continue;
        }
        for &header in &succs[latch] {
            if header != 0 && reachable[header] && dom[latch][header] {
                header_latches.entry(header).or_default().push(latch);
            }
        }
    }

    if header_latches.is_empty() {
        return Ok(0);
    }

    let mut natural_loops: Vec<(usize, usize, HashSet<usize>)> = Vec::new();
    for (header, latches) in header_latches {
        let mut loop_blocks: HashSet<usize> = HashSet::new();
        loop_blocks.insert(header);
        let mut work = VecDeque::new();
        for latch in latches {
            if loop_blocks.insert(latch) {
                work.push_back(latch);
            }
        }
        while let Some(u) = work.pop_front() {
            for &p in &preds[u] {
                if reachable[p] && loop_blocks.insert(p) && p != header {
                    work.push_back(p);
                }
            }
        }

        // Verify single-entry natural loop: no non-header block has an external reachable pred.
        let single_entry = loop_blocks.iter().all(|&b| {
            b == header
                || preds[b]
                    .iter()
                    .all(|&p| !reachable[p] || loop_blocks.contains(&p))
        });
        if !single_entry {
            continue;
        }

        // Require a unique external reachable preheader dominating the loop header.
        let ext_preds: Vec<usize> = preds[header]
            .iter()
            .copied()
            .filter(|&p| reachable[p] && !loop_blocks.contains(&p))
            .collect();
        if ext_preds.len() != 1 {
            continue;
        }
        let preheader = ext_preds[0];
        if !dom[header][preheader] {
            continue;
        }
        natural_loops.push((header, preheader, loop_blocks));
    }

    // Process innermost loops first (smallest block count, deterministic tie-break by header).
    natural_loops.sort_by(|a, b| a.2.len().cmp(&b.2.len()).then_with(|| a.0.cmp(&b.0)));

    let mut total_hoisted = 0usize;

    for (header, preheader, loop_blocks) in natural_loops {
        let single_def = compute_single_def_values(func);
        let mut def_block: HashMap<ValueId, usize> = HashMap::new();
        for (b_idx, block) in func.blocks.iter().enumerate() {
            for inst in &block.instructions {
                if let Some(dst) = inst_dst(inst)
                    && single_def.contains(&dst)
                {
                    def_block.insert(dst, b_idx);
                }
            }
        }

        let mut modified_locals: HashSet<u16> = HashSet::new();
        let mut modified_args: HashSet<u16> = HashSet::new();
        for &b_idx in &loop_blocks {
            for inst in &func.blocks[b_idx].instructions {
                match *inst {
                    IrInst::StoreLocal { index, .. } => {
                        modified_locals.insert(index);
                    }
                    IrInst::StoreArg { index, .. } => {
                        modified_args.insert(index);
                    }
                    _ => {}
                }
            }
        }

        let mut sorted_blocks: Vec<usize> = loop_blocks.iter().copied().collect();
        sorted_blocks.sort_unstable_by_key(|&b| (usize::from(b != header), b));

        // Fixpoint discovery of invariant pure instructions in dependency order.
        let mut invariant_vals: HashSet<ValueId> = HashSet::new();
        let mut invariant_locs: HashSet<(usize, usize)> = HashSet::new();
        let mut invariant_order: Vec<(usize, usize, ValueId)> = Vec::new();
        let mut val_to_loc: HashMap<ValueId, (usize, usize)> = HashMap::new();

        loop {
            let mut progress = false;
            for &b_idx in &sorted_blocks {
                for (i_idx, inst) in func.blocks[b_idx].instructions.iter().enumerate() {
                    if invariant_locs.contains(&(b_idx, i_idx)) {
                        continue;
                    }
                    let Some(dst) = inst_dst(inst) else {
                        continue;
                    };
                    if !single_def.contains(&dst)
                        || func.value_types[dst.0 as usize].is_gc_ref()
                        || !is_licm_pure_inst(inst, &modified_locals, &modified_args)
                    {
                        continue;
                    }
                    let mut all_operands_invariant = true;
                    visit_inst_uses(inst, |u| {
                        if !invariant_vals.contains(&u) {
                            let defined_before_loop = def_block.get(&u).is_some_and(|&db| {
                                !loop_blocks.contains(&db) && dom[preheader][db]
                            });
                            if !defined_before_loop {
                                all_operands_invariant = false;
                            }
                        }
                    });
                    if all_operands_invariant {
                        invariant_vals.insert(dst);
                        invariant_locs.insert((b_idx, i_idx));
                        invariant_order.push((b_idx, i_idx, dst));
                        val_to_loc.insert(dst, (b_idx, i_idx));
                        progress = true;
                    }
                }
            }
            if !progress {
                break;
            }
        }

        // Only hoist non-trivial invariant computations (plus their transitive in-loop
        // invariant operand producers) so bare loop-variant constants/loads stay in place.
        let mut must_hoist: HashSet<(usize, usize)> = HashSet::new();
        let mut dep_worklist: VecDeque<(usize, usize)> = VecDeque::new();
        let mut computations_hoisted = 0usize;

        for &(b_idx, i_idx, _) in &invariant_order {
            if is_licm_computation(&func.blocks[b_idx].instructions[i_idx])
                && must_hoist.insert((b_idx, i_idx))
            {
                computations_hoisted += 1;
                dep_worklist.push_back((b_idx, i_idx));
            }
        }

        if computations_hoisted == 0 {
            continue;
        }

        while let Some((b_idx, i_idx)) = dep_worklist.pop_front() {
            visit_inst_uses(&func.blocks[b_idx].instructions[i_idx], |u| {
                if let Some(&dep_loc) = val_to_loc.get(&u)
                    && must_hoist.insert(dep_loc)
                {
                    dep_worklist.push_back(dep_loc);
                }
            });
        }

        // Append hoisted instructions to the loop preheader in dependency order.
        let mut hoisted_insts = Vec::with_capacity(must_hoist.len());
        for &(b_idx, i_idx, _) in &invariant_order {
            if must_hoist.contains(&(b_idx, i_idx)) {
                hoisted_insts.push(func.blocks[b_idx].instructions[i_idx].clone());
            }
        }
        func.blocks[preheader].instructions.extend(hoisted_insts);

        // Remove hoisted instructions from their original loop blocks.
        for &b_idx in &sorted_blocks {
            let mut idx = 0usize;
            func.blocks[b_idx].instructions.retain(|_| {
                let keep = !must_hoist.contains(&(b_idx, idx));
                idx += 1;
                keep
            });
        }

        total_hoisted += computations_hoisted;
    }

    if total_hoisted > 0 {
        func.validate()?;
    }
    Ok(total_hoisted)
}

fn is_licm_pure_inst(
    inst: &IrInst,
    modified_locals: &HashSet<u16>,
    modified_args: &HashSet<u16>,
) -> bool {
    match *inst {
        IrInst::ConstI32 { .. }
        | IrInst::ConstI64 { .. }
        | IrInst::ConstF32 { .. }
        | IrInst::ConstF64 { .. }
        | IrInst::Add { .. }
        | IrInst::Sub { .. }
        | IrInst::Mul { .. }
        | IrInst::Neg { .. }
        | IrInst::Not { .. }
        | IrInst::Sqrt { .. }
        | IrInst::FAbs { .. }
        | IrInst::FMin { .. }
        | IrInst::FMax { .. }
        | IrInst::FRound { .. }
        | IrInst::Sign { .. }
        | IrInst::And { .. }
        | IrInst::Or { .. }
        | IrInst::Xor { .. }
        | IrInst::Shl { .. }
        | IrInst::Shr { .. }
        | IrInst::ShrUn { .. }
        | IrInst::Rol { .. }
        | IrInst::Ror { .. }
        | IrInst::PopCount { .. }
        | IrInst::LeadingZeroCount { .. }
        | IrInst::TrailingZeroCount { .. }
        | IrInst::BitLog2 { .. }
        | IrInst::ConvI1 { .. }
        | IrInst::ConvI2 { .. }
        | IrInst::ConvI4 { .. }
        | IrInst::ConvI8 { .. }
        | IrInst::ConvU1 { .. }
        | IrInst::ConvU2 { .. }
        | IrInst::ConvU4 { .. }
        | IrInst::ConvU8 { .. }
        | IrInst::ConvR4 { .. }
        | IrInst::ConvR8 { .. }
        | IrInst::ConvRUn { .. } => true,
        // IEEE-754 float division never traps; integer Div/DivUn/Rem/RemUn MUST NEVER be hoisted.
        IrInst::Div { ty, .. } => ty.is_float(),
        IrInst::Ceq { operand_ty, .. }
        | IrInst::Cgt { operand_ty, .. }
        | IrInst::CgtUn { operand_ty, .. }
        | IrInst::Clt { operand_ty, .. }
        | IrInst::CltUn { operand_ty, .. } => !operand_ty.is_gc_ref(),
        IrInst::LoadArg { index, ty, .. } => !ty.is_gc_ref() && !modified_args.contains(&index),
        IrInst::LoadLocal { index, ty, .. } => !ty.is_gc_ref() && !modified_locals.contains(&index),
        _ => false,
    }
}

const fn is_licm_computation(inst: &IrInst) -> bool {
    !matches!(
        inst,
        IrInst::ConstI32 { .. }
            | IrInst::ConstI64 { .. }
            | IrInst::ConstF32 { .. }
            | IrInst::ConstF64 { .. }
            | IrInst::LoadArg { .. }
            | IrInst::LoadLocal { .. }
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum ArraySourceKey {
    Local(u16),
    Arg(u16),
    Value(ValueId),
}

/// Identifies single-entry natural loops that contain NO GC-allocating instructions or calls
/// (`AllocArray*`, `AllocInstance`, `Call`) and hoists non-throwing `(data_ptr, len)` backing
/// buffer view resolutions (`ResolveArrayDataPtr` + `ResolveArrayLen`) for loop-invariant
/// `int[]`, `float[]`, and `double[]` arrays into the loop preheader.
///
/// Rewrites all matching `LoadArrayElem{I32,F32,F64}`, `StoreArrayElem{I32,F32,F64}`, and
/// `LoadArrayLen` instructions inside the loop to their inline bounds-checked `Fast*`
/// equivalents while preserving the rooted `GC_REF` array operand so GC safepoints keep
/// every hoisted array live across the entire loop.
///
/// Loops containing any `AllocArray*`, `AllocInstance`, or `Call` are skipped so fast-path
/// pointers can NEVER become stale across GC allocations or collections.
///
/// Returns the number of array `(data_ptr, len)` views hoisted.
///
/// # Errors
///
/// Returns a [`ForgeError`] if `func` fails structural validation after hoisting.
#[allow(clippy::too_many_lines)]
pub fn hoist_array_views(func: &mut IrFunction) -> Result<usize> {
    let n = func.blocks.len();
    if n < 2 {
        return Ok(0);
    }

    // 1. Build predecessors, successors, reachability, and dominators.
    let mut succs: Vec<Vec<usize>> = vec![Vec::new(); n];
    let mut preds: Vec<Vec<usize>> = vec![Vec::new(); n];
    for (b_idx, block) in func.blocks.iter().enumerate() {
        for s in terminator_successors(&block.terminator) {
            let s_idx = s.0 as usize;
            if s_idx < n {
                if !succs[b_idx].contains(&s_idx) {
                    succs[b_idx].push(s_idx);
                }
                if !preds[s_idx].contains(&b_idx) {
                    preds[s_idx].push(b_idx);
                }
            }
        }
    }

    let mut reachable = vec![false; n];
    let mut bfs = VecDeque::new();
    reachable[0] = true;
    bfs.push_back(0usize);
    while let Some(u) = bfs.pop_front() {
        for &v in &succs[u] {
            if !reachable[v] {
                reachable[v] = true;
                bfs.push_back(v);
            }
        }
    }

    let mut dom = vec![vec![true; n]; n];
    for (b_idx, is_reach) in reachable.iter().enumerate() {
        if b_idx == 0 || !is_reach {
            dom[b_idx].fill(false);
            if *is_reach {
                dom[b_idx][b_idx] = true;
            }
        }
    }
    let mut changed = true;
    while changed {
        changed = false;
        for b_idx in 1..n {
            if !reachable[b_idx] {
                continue;
            }
            let mut new_dom = vec![true; n];
            let mut any_pred = false;
            for &p in &preds[b_idx] {
                if !reachable[p] {
                    continue;
                }
                any_pred = true;
                for (i, d) in new_dom.iter_mut().enumerate() {
                    *d &= dom[p][i];
                }
            }
            if !any_pred {
                new_dom.fill(false);
            }
            new_dom[b_idx] = true;
            if new_dom != dom[b_idx] {
                dom[b_idx] = new_dom;
                changed = true;
            }
        }
    }

    // 2. Discover single-entry natural loops with a unique dominating preheader.
    let mut header_latches: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for latch in 0..n {
        if !reachable[latch] {
            continue;
        }
        for &header in &succs[latch] {
            if header != 0 && reachable[header] && dom[latch][header] {
                header_latches.entry(header).or_default().push(latch);
            }
        }
    }
    if header_latches.is_empty() {
        return Ok(0);
    }

    let mut natural_loops: Vec<(usize, usize, HashSet<usize>)> = Vec::new();
    for (header, latches) in header_latches {
        let mut loop_blocks: HashSet<usize> = HashSet::new();
        loop_blocks.insert(header);
        let mut work = VecDeque::new();
        for latch in latches {
            if loop_blocks.insert(latch) {
                work.push_back(latch);
            }
        }
        while let Some(u) = work.pop_front() {
            for &p in &preds[u] {
                if reachable[p] && loop_blocks.insert(p) && p != header {
                    work.push_back(p);
                }
            }
        }

        let single_entry = loop_blocks.iter().all(|&b| {
            b == header
                || preds[b]
                    .iter()
                    .all(|&p| !reachable[p] || loop_blocks.contains(&p))
        });
        if !single_entry {
            continue;
        }

        let ext_preds: Vec<usize> = preds[header]
            .iter()
            .copied()
            .filter(|&p| reachable[p] && !loop_blocks.contains(&p))
            .collect();
        if ext_preds.len() != 1 {
            continue;
        }
        let preheader = ext_preds[0];
        if !dom[header][preheader] {
            continue;
        }
        natural_loops.push((header, preheader, loop_blocks));
    }

    // Process OUTERMOST loops first so nested allocation-free loops hoist array views all
    // the way out of the outer loop in one pass, while outer loops that allocate are skipped
    // so inner allocation-free loops still hoist into their own post-allocation preheader.
    natural_loops.sort_by(|a, b| b.2.len().cmp(&a.2.len()).then_with(|| a.0.cmp(&b.0)));

    let mut total_views_hoisted = 0usize;

    for (header, preheader, loop_blocks) in natural_loops {
        // Strict GC safety barrier: NEVER hoist raw array pointers across a loop that can
        // allocate objects/arrays or invoke arbitrary callees.
        let mut has_gc_alloc_or_call = false;
        let mut modified_locals: HashSet<u16> = HashSet::new();
        let mut modified_args: HashSet<u16> = HashSet::new();
        for &b_idx in &loop_blocks {
            for inst in &func.blocks[b_idx].instructions {
                match *inst {
                    IrInst::AllocArrayI32 { .. }
                    | IrInst::AllocArrayI64 { .. }
                    | IrInst::AllocArrayU8 { .. }
                    | IrInst::AllocArrayU16 { .. }
                    | IrInst::AllocArrayF32 { .. }
                    | IrInst::AllocArrayF64 { .. }
                    | IrInst::AllocInstance { .. }
                    | IrInst::Call { .. } => {
                        has_gc_alloc_or_call = true;
                        break;
                    }
                    IrInst::StoreLocal { index, .. } => {
                        modified_locals.insert(index);
                    }
                    IrInst::StoreArg { index, .. } => {
                        modified_args.insert(index);
                    }
                    _ => {}
                }
            }
            if has_gc_alloc_or_call {
                break;
            }
        }
        if has_gc_alloc_or_call {
            continue;
        }

        let single_def = compute_single_def_values(func);
        let mut def_block: HashMap<ValueId, usize> = HashMap::new();
        let mut in_loop_local_load: HashMap<ValueId, u16> = HashMap::new();
        let mut in_loop_arg_load: HashMap<ValueId, u16> = HashMap::new();
        for (b_idx, block) in func.blocks.iter().enumerate() {
            for inst in &block.instructions {
                if let Some(dst) = inst_dst(inst)
                    && single_def.contains(&dst)
                {
                    def_block.insert(dst, b_idx);
                    if loop_blocks.contains(&b_idx) {
                        match *inst {
                            IrInst::LoadLocal { index, ty, .. } if ty.is_gc_ref() => {
                                in_loop_local_load.insert(dst, index);
                            }
                            IrInst::LoadArg { index, ty, .. } if ty.is_gc_ref() => {
                                in_loop_arg_load.insert(dst, index);
                            }
                            _ => {}
                        }
                    }
                }
            }
        }

        let resolve_source = |arr_val: ValueId| -> Option<ArraySourceKey> {
            if let Some(&loc) = in_loop_local_load.get(&arr_val)
                && !modified_locals.contains(&loc)
            {
                return Some(ArraySourceKey::Local(loc));
            }
            if let Some(&arg) = in_loop_arg_load.get(&arr_val)
                && !modified_args.contains(&arg)
            {
                return Some(ArraySourceKey::Arg(arg));
            }
            if single_def.contains(&arr_val)
                && def_block
                    .get(&arr_val)
                    .is_some_and(|&db| !loop_blocks.contains(&db) && dom[preheader][db])
            {
                return Some(ArraySourceKey::Value(arr_val));
            }
            None
        };

        // Discover loop-invariant primitive array sources and verify consistent element kind.
        let mut source_kinds: BTreeMap<ArraySourceKey, Option<FastArrayElemKind>> = BTreeMap::new();
        let mut sorted_blocks: Vec<usize> = loop_blocks.iter().copied().collect();
        sorted_blocks.sort_unstable_by_key(|&b| (usize::from(b != header), b));

        for &b_idx in &sorted_blocks {
            for inst in &func.blocks[b_idx].instructions {
                let access = match *inst {
                    IrInst::LoadArrayElemI32 { array, .. }
                    | IrInst::StoreArrayElemI32 { array, .. } => {
                        Some((array, FastArrayElemKind::I32))
                    }
                    IrInst::LoadArrayElemF32 { array, .. }
                    | IrInst::StoreArrayElemF32 { array, .. } => {
                        Some((array, FastArrayElemKind::F32))
                    }
                    IrInst::LoadArrayElemF64 { array, .. }
                    | IrInst::StoreArrayElemF64 { array, .. } => {
                        Some((array, FastArrayElemKind::F64))
                    }
                    IrInst::LoadArrayElemI64 { array, .. }
                    | IrInst::StoreArrayElemI64 { array, .. } => {
                        Some((array, FastArrayElemKind::I64))
                    }
                    IrInst::LoadArrayElemU8 { array, .. }
                    | IrInst::StoreArrayElemU8 { array, .. } => {
                        Some((array, FastArrayElemKind::U8))
                    }
                    IrInst::LoadArrayElemU16 { array, .. }
                    | IrInst::StoreArrayElemU16 { array, .. } => {
                        Some((array, FastArrayElemKind::U16))
                    }
                    IrInst::LoadStringChar { string, .. } => {
                        Some((string, FastArrayElemKind::StringUtf16))
                    }
                    _ => None,
                };
                if let Some((arr_val, kind)) = access
                    && let Some(key) = resolve_source(arr_val)
                {
                    source_kinds
                        .entry(key)
                        .and_modify(|slot| {
                            if *slot != Some(kind) {
                                *slot = None;
                            }
                        })
                        .or_insert(Some(kind));
                }
            }
        }

        let eligible_sources: Vec<(ArraySourceKey, FastArrayElemKind)> = source_kinds
            .into_iter()
            .filter_map(|(k, opt)| opt.map(|kind| (k, kind)))
            .collect();
        if eligible_sources.is_empty() {
            continue;
        }

        // Hoist non-throwing `(data_ptr, len)` view resolution into the loop preheader.
        let mut hoisted_views: HashMap<ArraySourceKey, (ValueId, ValueId, ValueId)> =
            HashMap::with_capacity(eligible_sources.len());
        let mut preheader_insts = Vec::with_capacity(eligible_sources.len() * 3);

        for (key, elem_kind) in eligible_sources {
            let arr_root_val = match key {
                ArraySourceKey::Local(index) => {
                    let v = alloc_value(&mut func.value_types, IrType::GC_REF)?;
                    preheader_insts.push(IrInst::LoadLocal {
                        dst: v,
                        index,
                        ty: IrType::GC_REF,
                    });
                    v
                }
                ArraySourceKey::Arg(index) => {
                    let v = alloc_value(&mut func.value_types, IrType::GC_REF)?;
                    preheader_insts.push(IrInst::LoadArg {
                        dst: v,
                        index,
                        ty: IrType::GC_REF,
                    });
                    v
                }
                ArraySourceKey::Value(v) => v,
            };
            let ptr_val = alloc_value(&mut func.value_types, IrType::RAW_PTR)?;
            let len_val = alloc_value(&mut func.value_types, IrType::I32)?;
            preheader_insts.push(IrInst::ResolveArrayDataPtr {
                dst: ptr_val,
                array: arr_root_val,
                elem_kind,
            });
            preheader_insts.push(IrInst::ResolveArrayLen {
                dst: len_val,
                array: arr_root_val,
                elem_kind,
            });
            hoisted_views.insert(key, (arr_root_val, ptr_val, len_val));
            total_views_hoisted += 1;
        }

        func.blocks[preheader].instructions.extend(preheader_insts);

        // Rewrite all matching array loads/stores/lengths inside the loop to inline Fast* ops.
        for &b_idx in &sorted_blocks {
            for inst in &mut func.blocks[b_idx].instructions {
                match *inst {
                    IrInst::LoadArrayElemI32 { dst, array, index } => {
                        if let Some(key) = resolve_source(array)
                            && let Some(&(root_arr, data_ptr, len)) = hoisted_views.get(&key)
                        {
                            *inst = IrInst::FastLoadArrayElemI32 {
                                dst,
                                array: root_arr,
                                data_ptr,
                                len,
                                index,
                                bounds_proven: false,
                            };
                        }
                    }
                    IrInst::StoreArrayElemI32 {
                        array,
                        index,
                        value,
                    } => {
                        if let Some(key) = resolve_source(array)
                            && let Some(&(root_arr, data_ptr, len)) = hoisted_views.get(&key)
                        {
                            *inst = IrInst::FastStoreArrayElemI32 {
                                array: root_arr,
                                data_ptr,
                                len,
                                index,
                                value,
                                bounds_proven: false,
                            };
                        }
                    }
                    IrInst::LoadArrayElemF32 { dst, array, index } => {
                        if let Some(key) = resolve_source(array)
                            && let Some(&(root_arr, data_ptr, len)) = hoisted_views.get(&key)
                        {
                            *inst = IrInst::FastLoadArrayElemF32 {
                                dst,
                                array: root_arr,
                                data_ptr,
                                len,
                                index,
                                bounds_proven: false,
                            };
                        }
                    }
                    IrInst::StoreArrayElemF32 {
                        array,
                        index,
                        value,
                    } => {
                        if let Some(key) = resolve_source(array)
                            && let Some(&(root_arr, data_ptr, len)) = hoisted_views.get(&key)
                        {
                            *inst = IrInst::FastStoreArrayElemF32 {
                                array: root_arr,
                                data_ptr,
                                len,
                                index,
                                value,
                                bounds_proven: false,
                            };
                        }
                    }
                    IrInst::LoadArrayElemF64 { dst, array, index } => {
                        if let Some(key) = resolve_source(array)
                            && let Some(&(root_arr, data_ptr, len)) = hoisted_views.get(&key)
                        {
                            *inst = IrInst::FastLoadArrayElemF64 {
                                dst,
                                array: root_arr,
                                data_ptr,
                                len,
                                index,
                                bounds_proven: false,
                            };
                        }
                    }
                    IrInst::StoreArrayElemF64 {
                        array,
                        index,
                        value,
                    } => {
                        if let Some(key) = resolve_source(array)
                            && let Some(&(root_arr, data_ptr, len)) = hoisted_views.get(&key)
                        {
                            *inst = IrInst::FastStoreArrayElemF64 {
                                array: root_arr,
                                data_ptr,
                                len,
                                index,
                                value,
                                bounds_proven: false,
                            };
                        }
                    }
                    IrInst::LoadArrayElemI64 { dst, array, index } => {
                        if let Some(key) = resolve_source(array)
                            && let Some(&(root_arr, data_ptr, len)) = hoisted_views.get(&key)
                        {
                            *inst = IrInst::FastLoadArrayElemI64 {
                                dst,
                                array: root_arr,
                                data_ptr,
                                len,
                                index,
                                bounds_proven: false,
                            };
                        }
                    }
                    IrInst::StoreArrayElemI64 {
                        array,
                        index,
                        value,
                    } => {
                        if let Some(key) = resolve_source(array)
                            && let Some(&(root_arr, data_ptr, len)) = hoisted_views.get(&key)
                        {
                            *inst = IrInst::FastStoreArrayElemI64 {
                                array: root_arr,
                                data_ptr,
                                len,
                                index,
                                value,
                                bounds_proven: false,
                            };
                        }
                    }
                    IrInst::LoadArrayElemU8 { dst, array, index } => {
                        if let Some(key) = resolve_source(array)
                            && let Some(&(root_arr, data_ptr, len)) = hoisted_views.get(&key)
                        {
                            *inst = IrInst::FastLoadArrayElemU8 {
                                dst,
                                array: root_arr,
                                data_ptr,
                                len,
                                index,
                                bounds_proven: false,
                            };
                        }
                    }
                    IrInst::StoreArrayElemU8 {
                        array,
                        index,
                        value,
                    } => {
                        if let Some(key) = resolve_source(array)
                            && let Some(&(root_arr, data_ptr, len)) = hoisted_views.get(&key)
                        {
                            *inst = IrInst::FastStoreArrayElemU8 {
                                array: root_arr,
                                data_ptr,
                                len,
                                index,
                                value,
                                bounds_proven: false,
                            };
                        }
                    }
                    IrInst::LoadArrayElemU16 { dst, array, index } => {
                        if let Some(key) = resolve_source(array)
                            && let Some(&(root_arr, data_ptr, len)) = hoisted_views.get(&key)
                        {
                            *inst = IrInst::FastLoadArrayElemU16 {
                                dst,
                                array: root_arr,
                                data_ptr,
                                len,
                                index,
                                bounds_proven: false,
                            };
                        }
                    }
                    IrInst::StoreArrayElemU16 {
                        array,
                        index,
                        value,
                    } => {
                        if let Some(key) = resolve_source(array)
                            && let Some(&(root_arr, data_ptr, len)) = hoisted_views.get(&key)
                        {
                            *inst = IrInst::FastStoreArrayElemU16 {
                                array: root_arr,
                                data_ptr,
                                len,
                                index,
                                value,
                                bounds_proven: false,
                            };
                        }
                    }
                    IrInst::LoadArrayLen { dst, array }
                    | IrInst::LoadStringLen { dst, string: array } => {
                        if let Some(key) = resolve_source(array)
                            && let Some(&(root_arr, data_ptr, len)) = hoisted_views.get(&key)
                        {
                            *inst = IrInst::FastLoadArrayLen {
                                dst,
                                array: root_arr,
                                data_ptr,
                                len,
                            };
                        }
                    }
                    IrInst::LoadStringChar { dst, string, index } => {
                        if let Some(key) = resolve_source(string)
                            && let Some(&(root_str, data_ptr, len)) = hoisted_views.get(&key)
                        {
                            *inst = IrInst::FastLoadStringChar {
                                dst,
                                string: root_str,
                                data_ptr,
                                len,
                                index,
                                bounds_proven: false,
                            };
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    if total_views_hoisted > 0 {
        func.validate()?;
    }
    Ok(total_views_hoisted)
}

/// Precomputed CFG adjacency, reachability, dominator matrix, and dominator tree children.
struct CfgDomInfo {
    succs: Vec<Vec<usize>>,
    preds: Vec<Vec<usize>>,
    reachable: Vec<bool>,
    dom: Vec<Vec<bool>>,
    dom_children: Vec<Vec<usize>>,
}

struct NaturalLoop {
    header: usize,
    preheader: usize,
    blocks: HashSet<usize>,
}

fn compute_cfg_dominators(func: &IrFunction) -> CfgDomInfo {
    let n = func.blocks.len();
    let mut succs: Vec<Vec<usize>> = vec![Vec::new(); n];
    let mut preds: Vec<Vec<usize>> = vec![Vec::new(); n];
    for (b_idx, block) in func.blocks.iter().enumerate() {
        for s in terminator_successors(&block.terminator) {
            let s_idx = s.0 as usize;
            if s_idx < n {
                if !succs[b_idx].contains(&s_idx) {
                    succs[b_idx].push(s_idx);
                }
                if !preds[s_idx].contains(&b_idx) {
                    preds[s_idx].push(b_idx);
                }
            }
        }
    }

    let mut reachable = vec![false; n];
    if n > 0 {
        let mut bfs = VecDeque::new();
        reachable[0] = true;
        bfs.push_back(0usize);
        while let Some(u) = bfs.pop_front() {
            for &v in &succs[u] {
                if !reachable[v] {
                    reachable[v] = true;
                    bfs.push_back(v);
                }
            }
        }
    }

    let mut dom = vec![vec![true; n]; n];
    for (b_idx, is_reach) in reachable.iter().enumerate() {
        if b_idx == 0 || !is_reach {
            dom[b_idx].fill(false);
            if *is_reach {
                dom[b_idx][b_idx] = true;
            }
        }
    }
    let mut changed = true;
    while changed {
        changed = false;
        for b_idx in 1..n {
            if !reachable[b_idx] {
                continue;
            }
            let mut new_dom = vec![true; n];
            let mut any_pred = false;
            for &p in &preds[b_idx] {
                if !reachable[p] {
                    continue;
                }
                any_pred = true;
                for (i, d) in new_dom.iter_mut().enumerate() {
                    *d &= dom[p][i];
                }
            }
            if !any_pred {
                new_dom.fill(false);
            }
            new_dom[b_idx] = true;
            if new_dom != dom[b_idx] {
                dom[b_idx] = new_dom;
                changed = true;
            }
        }
    }

    // Build exact dominator tree: for each reachable b != 0, idom(b) is the unique strict
    // dominator d of b with `dom_count[d] == dom_count[b] - 1`.
    let dom_counts: Vec<usize> = dom
        .iter()
        .map(|row| row.iter().filter(|&&x| x).count())
        .collect();
    let mut dom_children: Vec<Vec<usize>> = vec![Vec::new(); n];
    for b_idx in 1..n {
        if !reachable[b_idx] || dom_counts[b_idx] < 2 {
            continue;
        }
        let target_depth = dom_counts[b_idx] - 1;
        if let Some(idom) =
            (0..n).find(|&d| d != b_idx && dom[b_idx][d] && dom_counts[d] == target_depth)
        {
            dom_children[idom].push(b_idx);
        }
    }

    CfgDomInfo {
        succs,
        preds,
        reachable,
        dom,
        dom_children,
    }
}

fn find_single_entry_loops(cfg: &CfgDomInfo) -> Vec<NaturalLoop> {
    let n = cfg.succs.len();
    let mut header_latches: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for latch in 0..n {
        if !cfg.reachable[latch] {
            continue;
        }
        for &header in &cfg.succs[latch] {
            if header != 0 && cfg.reachable[header] && cfg.dom[latch][header] {
                header_latches.entry(header).or_default().push(latch);
            }
        }
    }

    let mut out = Vec::new();
    for (header, latches) in header_latches {
        let mut loop_blocks: HashSet<usize> = HashSet::new();
        loop_blocks.insert(header);
        let mut work = VecDeque::new();
        for latch in latches {
            if loop_blocks.insert(latch) {
                work.push_back(latch);
            }
        }
        while let Some(u) = work.pop_front() {
            for &p in &cfg.preds[u] {
                if cfg.reachable[p] && loop_blocks.insert(p) && p != header {
                    work.push_back(p);
                }
            }
        }

        let single_entry = loop_blocks.iter().all(|&b| {
            b == header
                || cfg.preds[b]
                    .iter()
                    .all(|&p| !cfg.reachable[p] || loop_blocks.contains(&p))
        });
        if !single_entry {
            continue;
        }

        let ext_preds: Vec<usize> = cfg.preds[header]
            .iter()
            .copied()
            .filter(|&p| cfg.reachable[p] && !loop_blocks.contains(&p))
            .collect();
        if ext_preds.len() != 1 {
            continue;
        }
        let preheader = ext_preds[0];
        if !cfg.dom[header][preheader] {
            continue;
        }
        out.push(NaturalLoop {
            header,
            preheader,
            blocks: loop_blocks,
        });
    }
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum CseOperand {
    Val(ValueId),
    ConstI32(i32),
    ConstI64(i64),
    ConstF32(u32),
    ConstF64(u64),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum PureCseKey {
    Add(IrType, CseOperand, CseOperand),
    Sub(IrType, CseOperand, CseOperand),
    Mul(IrType, CseOperand, CseOperand),
    FDiv(IrType, CseOperand, CseOperand),
    And(IrType, CseOperand, CseOperand),
    Or(IrType, CseOperand, CseOperand),
    Xor(IrType, CseOperand, CseOperand),
    Shl(IrType, CseOperand, CseOperand),
    Shr(IrType, CseOperand, CseOperand),
    ShrUn(IrType, CseOperand, CseOperand),
    Rol(IrType, CseOperand, CseOperand),
    Ror(IrType, CseOperand, CseOperand),
    Neg(IrType, CseOperand),
    Not(IrType, CseOperand),
    Sqrt(IrType, CseOperand),
    FAbs(IrType, CseOperand),
    FMin(IrType, CseOperand, CseOperand),
    FMax(IrType, CseOperand, CseOperand),
    PopCount(IrType, CseOperand),
    LeadingZeroCount(IrType, CseOperand),
    TrailingZeroCount(IrType, CseOperand),
    BitLog2(IrType, CseOperand),
    FRound(IrType, FloatRoundMode, CseOperand),
    Sign(IrType, CseOperand),
    Ceq(IrType, CseOperand, CseOperand),
    Cgt(IrType, CseOperand, CseOperand),
    CgtUn(IrType, CseOperand, CseOperand),
    Clt(IrType, CseOperand, CseOperand),
    CltUn(IrType, CseOperand, CseOperand),
    ConvI1(IrType, CseOperand),
    ConvI2(IrType, CseOperand),
    ConvI4(IrType, CseOperand),
    ConvI8(IrType, CseOperand),
    ConvU1(IrType, CseOperand),
    ConvU2(IrType, CseOperand),
    ConvU4(IrType, CseOperand),
    ConvU8(IrType, CseOperand),
    ConvR4(IrType, CseOperand),
    ConvR8(IrType, CseOperand),
    ConvRUn(IrType, CseOperand),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum ArrayViewCseKey {
    ResolveDataPtr(ValueId, FastArrayElemKind),
    ResolveLen(ValueId, FastArrayElemKind),
    FastLoadLen(ValueId, ValueId, ValueId),
}

const fn is_array_view_barrier(inst: &IrInst) -> bool {
    matches!(
        inst,
        IrInst::AllocArrayI32 { .. }
            | IrInst::AllocArrayF32 { .. }
            | IrInst::AllocArrayF64 { .. }
            | IrInst::AllocInstance { .. }
            | IrInst::Call { .. }
    )
}

fn canonical_pair(a: CseOperand, b: CseOperand) -> (CseOperand, CseOperand) {
    if a <= b { (a, b) } else { (b, a) }
}

fn to_cse_operand(v: ValueId, consts: &HashMap<ValueId, ConstVal>) -> CseOperand {
    match consts.get(&v).copied() {
        Some(ConstVal::I32(c)) => CseOperand::ConstI32(c),
        Some(ConstVal::I64(c)) => CseOperand::ConstI64(c),
        Some(ConstVal::F32(b)) => CseOperand::ConstF32(b),
        Some(ConstVal::F64(b)) => CseOperand::ConstF64(b),
        None => CseOperand::Val(v),
    }
}

#[allow(clippy::too_many_lines)]
fn pure_cse_key(
    inst: &IrInst,
    consts: &HashMap<ValueId, ConstVal>,
) -> Option<(ValueId, PureCseKey)> {
    let op = |v: ValueId| to_cse_operand(v, consts);
    match *inst {
        IrInst::Add { dst, lhs, rhs, ty } => {
            let (l, r) = (op(lhs), op(rhs));
            let (a, b) = if ty.is_float() {
                (l, r)
            } else {
                canonical_pair(l, r)
            };
            Some((dst, PureCseKey::Add(ty, a, b)))
        }
        IrInst::Sub { dst, lhs, rhs, ty } => Some((dst, PureCseKey::Sub(ty, op(lhs), op(rhs)))),
        IrInst::Mul { dst, lhs, rhs, ty } => {
            let (l, r) = (op(lhs), op(rhs));
            let (a, b) = if ty.is_float() {
                (l, r)
            } else {
                canonical_pair(l, r)
            };
            Some((dst, PureCseKey::Mul(ty, a, b)))
        }
        IrInst::Div { dst, lhs, rhs, ty } if ty.is_float() => {
            Some((dst, PureCseKey::FDiv(ty, op(lhs), op(rhs))))
        }
        IrInst::And { dst, lhs, rhs, ty } => {
            let (a, b) = canonical_pair(op(lhs), op(rhs));
            Some((dst, PureCseKey::And(ty, a, b)))
        }
        IrInst::Or { dst, lhs, rhs, ty } => {
            let (a, b) = canonical_pair(op(lhs), op(rhs));
            Some((dst, PureCseKey::Or(ty, a, b)))
        }
        IrInst::Xor { dst, lhs, rhs, ty } => {
            let (a, b) = canonical_pair(op(lhs), op(rhs));
            Some((dst, PureCseKey::Xor(ty, a, b)))
        }
        IrInst::Shl { dst, lhs, rhs, ty } => Some((dst, PureCseKey::Shl(ty, op(lhs), op(rhs)))),
        IrInst::Shr { dst, lhs, rhs, ty } => Some((dst, PureCseKey::Shr(ty, op(lhs), op(rhs)))),
        IrInst::ShrUn { dst, lhs, rhs, ty } => Some((dst, PureCseKey::ShrUn(ty, op(lhs), op(rhs)))),
        IrInst::Rol { dst, lhs, rhs, ty } => Some((dst, PureCseKey::Rol(ty, op(lhs), op(rhs)))),
        IrInst::Ror { dst, lhs, rhs, ty } => Some((dst, PureCseKey::Ror(ty, op(lhs), op(rhs)))),
        IrInst::Neg { dst, src, ty } => Some((dst, PureCseKey::Neg(ty, op(src)))),
        IrInst::Not { dst, src, ty } => Some((dst, PureCseKey::Not(ty, op(src)))),
        IrInst::Sqrt { dst, src, ty } => Some((dst, PureCseKey::Sqrt(ty, op(src)))),
        IrInst::FAbs { dst, src, ty } => Some((dst, PureCseKey::FAbs(ty, op(src)))),
        IrInst::FMin { dst, lhs, rhs, ty } => Some((dst, PureCseKey::FMin(ty, op(lhs), op(rhs)))),
        IrInst::FMax { dst, lhs, rhs, ty } => Some((dst, PureCseKey::FMax(ty, op(lhs), op(rhs)))),
        IrInst::FRound { dst, src, ty, mode } => Some((dst, PureCseKey::FRound(ty, mode, op(src)))),
        IrInst::Sign { dst, src, src_ty } => Some((dst, PureCseKey::Sign(src_ty, op(src)))),
        IrInst::PopCount { dst, src, src_ty } => Some((dst, PureCseKey::PopCount(src_ty, op(src)))),
        IrInst::LeadingZeroCount { dst, src, src_ty } => {
            Some((dst, PureCseKey::LeadingZeroCount(src_ty, op(src))))
        }
        IrInst::TrailingZeroCount { dst, src, src_ty } => {
            Some((dst, PureCseKey::TrailingZeroCount(src_ty, op(src))))
        }
        IrInst::BitLog2 { dst, src, src_ty } => Some((dst, PureCseKey::BitLog2(src_ty, op(src)))),
        IrInst::Ceq {
            dst,
            lhs,
            rhs,
            operand_ty,
        } => {
            let (l, r) = (op(lhs), op(rhs));
            let (a, b) = if operand_ty.is_float() {
                (l, r)
            } else {
                canonical_pair(l, r)
            };
            Some((dst, PureCseKey::Ceq(operand_ty, a, b)))
        }
        IrInst::Cgt {
            dst,
            lhs,
            rhs,
            operand_ty,
        } => Some((dst, PureCseKey::Cgt(operand_ty, op(lhs), op(rhs)))),
        IrInst::CgtUn {
            dst,
            lhs,
            rhs,
            operand_ty,
        } => Some((dst, PureCseKey::CgtUn(operand_ty, op(lhs), op(rhs)))),
        IrInst::Clt {
            dst,
            lhs,
            rhs,
            operand_ty,
        } => Some((dst, PureCseKey::Clt(operand_ty, op(lhs), op(rhs)))),
        IrInst::CltUn {
            dst,
            lhs,
            rhs,
            operand_ty,
        } => Some((dst, PureCseKey::CltUn(operand_ty, op(lhs), op(rhs)))),
        IrInst::ConvI1 { dst, src, src_ty } => Some((dst, PureCseKey::ConvI1(src_ty, op(src)))),
        IrInst::ConvI2 { dst, src, src_ty } => Some((dst, PureCseKey::ConvI2(src_ty, op(src)))),
        IrInst::ConvI4 { dst, src, src_ty } => Some((dst, PureCseKey::ConvI4(src_ty, op(src)))),
        IrInst::ConvI8 { dst, src, src_ty } => Some((dst, PureCseKey::ConvI8(src_ty, op(src)))),
        IrInst::ConvU1 { dst, src, src_ty } => Some((dst, PureCseKey::ConvU1(src_ty, op(src)))),
        IrInst::ConvU2 { dst, src, src_ty } => Some((dst, PureCseKey::ConvU2(src_ty, op(src)))),
        IrInst::ConvU4 { dst, src, src_ty } => Some((dst, PureCseKey::ConvU4(src_ty, op(src)))),
        IrInst::ConvU8 { dst, src, src_ty } => Some((dst, PureCseKey::ConvU8(src_ty, op(src)))),
        IrInst::ConvR4 { dst, src, src_ty } => Some((dst, PureCseKey::ConvR4(src_ty, op(src)))),
        IrInst::ConvR8 { dst, src, src_ty } => Some((dst, PureCseKey::ConvR8(src_ty, op(src)))),
        IrInst::ConvRUn { dst, src, src_ty } => Some((dst, PureCseKey::ConvRUn(src_ty, op(src)))),
        _ => None,
    }
}

fn array_view_cse_key(inst: &IrInst) -> Option<(ValueId, ArrayViewCseKey)> {
    match *inst {
        IrInst::ResolveArrayDataPtr {
            dst,
            array,
            elem_kind,
        } => Some((dst, ArrayViewCseKey::ResolveDataPtr(array, elem_kind))),
        IrInst::ResolveArrayLen {
            dst,
            array,
            elem_kind,
        } => Some((dst, ArrayViewCseKey::ResolveLen(array, elem_kind))),
        IrInst::FastLoadArrayLen {
            dst,
            array,
            data_ptr,
            len,
        } => Some((dst, ArrayViewCseKey::FastLoadLen(array, data_ptr, len))),
        _ => None,
    }
}

fn has_intervening_barrier_between(
    idom: usize,
    child: usize,
    cfg: &CfgDomInfo,
    block_has_barrier: &[bool],
) -> bool {
    if cfg.preds[child].len() == 1 && cfg.preds[child][0] == idom {
        return false;
    }
    let mut visited = vec![false; cfg.preds.len()];
    let mut queue = VecDeque::new();
    for &p in &cfg.preds[child] {
        if p != idom && cfg.reachable[p] && !visited[p] {
            visited[p] = true;
            queue.push_back(p);
        }
    }
    while let Some(u) = queue.pop_front() {
        if block_has_barrier[u] {
            return true;
        }
        for &p in &cfg.preds[u] {
            if p != idom && cfg.reachable[p] && !visited[p] {
                visited[p] = true;
                queue.push_back(p);
            }
        }
    }
    false
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn dfs_cse(
    b_idx: usize,
    func: &mut IrFunction,
    single_def: &HashSet<ValueId>,
    consts: &HashMap<ValueId, ConstVal>,
    cfg: &CfgDomInfo,
    block_has_barrier: &[bool],
    pure_avail: &mut HashMap<PureCseKey, ValueId>,
    mut view_avail: HashMap<ArrayViewCseKey, ValueId>,
    copy_map: &mut HashMap<ValueId, ValueId>,
    eliminated: &mut usize,
) {
    let mut pure_undo: Vec<(PureCseKey, Option<ValueId>)> = Vec::new();
    let old_insts = core::mem::take(&mut func.blocks[b_idx].instructions);
    let mut new_insts = Vec::with_capacity(old_insts.len());

    for mut inst in old_insts {
        if !copy_map.is_empty() {
            rewrite_inst_uses(&mut inst, copy_map);
        }

        if is_array_view_barrier(&inst) {
            view_avail.clear();
            new_insts.push(inst);
            continue;
        }

        let mut all_uses_single_def = true;
        visit_inst_uses(&inst, |u| {
            if !single_def.contains(&u) {
                all_uses_single_def = false;
            }
        });

        if all_uses_single_def
            && let Some((dst, key)) = pure_cse_key(&inst, consts)
            && single_def.contains(&dst)
        {
            if let Some(&prev_dst) = pure_avail.get(&key)
                && func.value_types.get(prev_dst.0 as usize) == func.value_types.get(dst.0 as usize)
            {
                copy_map.insert(dst, resolve_copy(prev_dst, copy_map));
                *eliminated += 1;
                continue;
            }
            let prev = pure_avail.insert(key, dst);
            pure_undo.push((key, prev));
            new_insts.push(inst);
            continue;
        }

        if all_uses_single_def
            && let Some((dst, key)) = array_view_cse_key(&inst)
            && single_def.contains(&dst)
        {
            if let Some(&prev_dst) = view_avail.get(&key)
                && func.value_types.get(prev_dst.0 as usize) == func.value_types.get(dst.0 as usize)
            {
                copy_map.insert(dst, resolve_copy(prev_dst, copy_map));
                *eliminated += 1;
                continue;
            }
            view_avail.insert(key, dst);
            new_insts.push(inst);
            continue;
        }

        new_insts.push(inst);
    }

    func.blocks[b_idx].instructions = new_insts;
    if !copy_map.is_empty() {
        rewrite_terminator_uses(&mut func.blocks[b_idx].terminator, copy_map);
    }

    for &child in &cfg.dom_children[b_idx] {
        let child_view_avail =
            if has_intervening_barrier_between(b_idx, child, cfg, block_has_barrier) {
                HashMap::new()
            } else {
                view_avail.clone()
            };
        dfs_cse(
            child,
            func,
            single_def,
            consts,
            cfg,
            block_has_barrier,
            pure_avail,
            child_view_avail,
            copy_map,
            eliminated,
        );
    }

    for (key, prev) in pure_undo.into_iter().rev() {
        match prev {
            Some(old_val) => {
                pure_avail.insert(key, old_val);
            }
            None => {
                pure_avail.remove(&key);
            }
        }
    }
}

/// Dominator-scoped Common Subexpression Elimination (CSE) over pure, non-trapping SSA
/// instructions (`Add`, `Sub`, `Mul`, float `Div`, `And`, `Or`, `Xor`, `Shl`, `Shr`, `ShrUn`,
/// `Rol`, `Ror`, `Neg`, `Not`, `Sqrt`, `FAbs`, `FMin`, `FMax`, bit-counting ops, comparisons,
/// conversions) as well as barrier-checked array view ops (`ResolveArrayDataPtr`,
/// `ResolveArrayLen`, `FastLoadArrayLen`).
///
/// Strictly scoped along the dominator tree so non-dominating sibling branches are NEVER
/// falsely merged, and array-view entries are invalidated whenever an intervening GC
/// allocation or call barrier exists on any path.
///
/// Returns the number of duplicate instructions eliminated.
///
/// # Errors
///
/// Returns a [`ForgeError`] if `func` fails structural validation after CSE.
#[allow(clippy::too_many_lines)]
pub fn cse_pure_ops(func: &mut IrFunction) -> Result<usize> {
    if func.blocks.is_empty() {
        return Ok(0);
    }

    let single_def = compute_single_def_values(func);
    let mut consts: HashMap<ValueId, ConstVal> = HashMap::new();
    for block in &func.blocks {
        for inst in &block.instructions {
            match *inst {
                IrInst::ConstI32 { dst, value } if single_def.contains(&dst) => {
                    consts.insert(dst, ConstVal::I32(value));
                }
                IrInst::ConstI64 { dst, value } if single_def.contains(&dst) => {
                    consts.insert(dst, ConstVal::I64(value));
                }
                IrInst::ConstF32 { dst, bits } if single_def.contains(&dst) => {
                    consts.insert(dst, ConstVal::F32(bits));
                }
                IrInst::ConstF64 { dst, bits } if single_def.contains(&dst) => {
                    consts.insert(dst, ConstVal::F64(bits));
                }
                _ => {}
            }
        }
    }

    let cfg = compute_cfg_dominators(func);
    let block_has_barrier: Vec<bool> = func
        .blocks
        .iter()
        .map(|b| b.instructions.iter().any(is_array_view_barrier))
        .collect();

    let mut pure_avail: HashMap<PureCseKey, ValueId> = HashMap::new();
    let mut copy_map: HashMap<ValueId, ValueId> = HashMap::new();
    let mut eliminated = 0usize;

    dfs_cse(
        0,
        func,
        &single_def,
        &consts,
        &cfg,
        &block_has_barrier,
        &mut pure_avail,
        HashMap::new(),
        &mut copy_map,
        &mut eliminated,
    );

    if !copy_map.is_empty() {
        apply_copy_map(func, &copy_map);
    }

    if eliminated > 0 {
        func.validate()?;
    }
    Ok(eliminated)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum ValOrigin {
    ConstNonNeg(i32),
    ImmArg(u16),
    ImmLocal(u16),
    SingleDefVal(ValueId),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum ArrayCanon {
    Local(u16),
    Arg(u16),
    Value(ValueId),
}

struct HeaderGuard {
    iv_local: u16,
    bound_val: ValueId,
    body_entry: usize,
}

/// Sound inductive Bounds-Check Elimination (BCE) over canonical counted loops.
///
/// Proves `0 <= index < len` (and `data_ptr != 0` whenever the guarded loop body executes)
/// for `FastLoadArrayElem{I32,F32,F64}` and `FastStoreArrayElem{I32,F32,F64}` when:
/// 1. The loop is a single-entry natural loop with a unique dominating preheader.
/// 2. Induction variable `iv` is a scalar `I32` local initialized to a provably non-negative
///    constant (`>= 0`) before the loop.
/// 3. `iv` has strictly ONE update inside the loop, of the exact form `iv = iv + 1` in a
///    non-header loop block (`step_block`), guaranteeing no signed `i32` wraparound because
///    `0 <= iv < bound <= i32::MAX` implies `1 <= iv + 1 <= bound <= i32::MAX`.
/// 4. The loop header strictly guards entry into `body_entry` with `iv < bound` where
///    `bound` is provably `<= array_len` of the accessed hoisted `(data_ptr, len)` view
///    (and non-null whenever the body executes).
/// 5. Every eliminated access uses `index = LoadLocal(iv)` dominated by `body_entry` and
///    strictly preceding the `iv = iv + 1` store along every in-loop path from `body_entry`.
///
/// Never eliminates bounds checks for `i <= len`, `i - 1`, `i + 1`, negative starts,
/// non-unit steps, or distinct arrays whose length is not proven `>= bound`.
///
/// Returns the number of array element bounds checks proven redundant.
///
/// # Errors
///
/// Returns a [`ForgeError`] if `func` fails structural validation after BCE.
#[allow(clippy::too_many_lines)]
pub fn eliminate_proven_bounds_checks(func: &mut IrFunction) -> Result<usize> {
    if func.blocks.len() < 2 {
        return Ok(0);
    }

    let cfg = compute_cfg_dominators(func);
    let loops = find_single_entry_loops(&cfg);
    if loops.is_empty() {
        return Ok(0);
    }

    let single_def = compute_single_def_values(func);
    let mut def_loc: HashMap<ValueId, (usize, usize)> = HashMap::new();
    let mut const_i32: HashMap<ValueId, i32> = HashMap::new();
    let mut local_stores: Vec<Vec<(usize, usize, ValueId)>> = vec![Vec::new(); func.locals.len()];
    let mut arg_store_count: Vec<usize> = vec![0; func.params.len()];
    let mut resolve_ptr_def: HashMap<ValueId, (ValueId, FastArrayElemKind)> = HashMap::new();
    let mut resolve_len_def: HashMap<ValueId, (ValueId, FastArrayElemKind)> = HashMap::new();

    for (b_idx, block) in func.blocks.iter().enumerate() {
        for (i_idx, inst) in block.instructions.iter().enumerate() {
            if let Some(dst) = inst_dst(inst)
                && single_def.contains(&dst)
            {
                def_loc.insert(dst, (b_idx, i_idx));
                match *inst {
                    IrInst::ConstI32 { value, .. } => {
                        const_i32.insert(dst, value);
                    }
                    IrInst::ResolveArrayDataPtr {
                        array, elem_kind, ..
                    } => {
                        resolve_ptr_def.insert(dst, (array, elem_kind));
                    }
                    IrInst::ResolveArrayLen {
                        array, elem_kind, ..
                    } => {
                        resolve_len_def.insert(dst, (array, elem_kind));
                    }
                    _ => {}
                }
            }
            match *inst {
                IrInst::StoreLocal { index, value, .. } => {
                    local_stores[usize::from(index)].push((b_idx, i_idx, value));
                }
                IrInst::StoreArg { index, .. } => {
                    arg_store_count[usize::from(index)] += 1;
                }
                _ => {}
            }
        }
    }

    let val_origin = |v: ValueId, at_block: usize| -> Option<ValOrigin> {
        if let Some(&c) = const_i32.get(&v) {
            return (c >= 0).then_some(ValOrigin::ConstNonNeg(c));
        }
        let &(db, di) = def_loc.get(&v)?;
        if !cfg.dom[at_block][db] {
            return None;
        }
        match func.blocks[db].instructions[di] {
            IrInst::LoadArg { index, .. } if arg_store_count[usize::from(index)] == 0 => {
                Some(ValOrigin::ImmArg(index))
            }
            IrInst::LoadLocal { index, .. } if local_stores[usize::from(index)].len() == 1 => {
                let (sb, _, _) = local_stores[usize::from(index)][0];
                if cfg.dom[db][sb] {
                    Some(ValOrigin::ImmLocal(index))
                } else {
                    None
                }
            }
            _ => Some(ValOrigin::SingleDefVal(v)),
        }
    };

    let array_alloc_origin = |arr: ValueId, at_block: usize| -> Option<ValOrigin> {
        let mut cur = arr;
        for _ in 0..4 {
            let &(db, di) = def_loc.get(&cur)?;
            if !cfg.dom[at_block][db] {
                return None;
            }
            match func.blocks[db].instructions[di] {
                IrInst::AllocArrayI32 { length, .. }
                | IrInst::AllocArrayI64 { length, .. }
                | IrInst::AllocArrayU8 { length, .. }
                | IrInst::AllocArrayU16 { length, .. }
                | IrInst::AllocArrayF32 { length, .. }
                | IrInst::AllocArrayF64 { length, .. } => {
                    return val_origin(length, db);
                }
                IrInst::LoadLocal { index, .. } if local_stores[usize::from(index)].len() == 1 => {
                    let (sb, _, stored_val) = local_stores[usize::from(index)][0];
                    if cfg.dom[db][sb] && (sb != db || local_stores[usize::from(index)][0].1 < di) {
                        cur = stored_val;
                    } else {
                        return None;
                    }
                }
                _ => return None,
            }
        }
        None
    };

    let array_canon = |arr: ValueId, loop_blocks: &HashSet<usize>| -> ArrayCanon {
        if let Some(&(db, di)) = def_loc.get(&arr) {
            match func.blocks[db].instructions[di] {
                IrInst::LoadArg { index, .. } if arg_store_count[usize::from(index)] == 0 => {
                    return ArrayCanon::Arg(index);
                }
                IrInst::LoadLocal { index, .. } => {
                    let modified_in_loop = local_stores[usize::from(index)]
                        .iter()
                        .any(|&(sb, _, _)| loop_blocks.contains(&sb));
                    if !modified_in_loop && local_stores[usize::from(index)].len() <= 1 {
                        return ArrayCanon::Local(index);
                    }
                }
                _ => {}
            }
        }
        ArrayCanon::Value(arr)
    };

    let mut to_mark_proven: Vec<(usize, usize)> = Vec::new();

    for lp in &loops {
        // 1. Parse canonical strict `<` guard at loop header terminator.
        let Some(guard) = extract_header_lt_guard(func, lp, &def_loc) else {
            continue;
        };
        if func.locals.get(usize::from(guard.iv_local)) != Some(&IrType::I32) {
            continue;
        }

        // 2. Verify initial value of `iv_local` before loop entry is provably `>= 0`.
        let preheader_store = func.blocks[lp.preheader]
            .instructions
            .iter()
            .rev()
            .find_map(|inst| match *inst {
                IrInst::StoreLocal { index, value, .. } if index == guard.iv_local => Some(value),
                _ => None,
            });
        let init_non_negative = if let Some(init_val) = preheader_store {
            const_i32.get(&init_val).is_some_and(|&k| k >= 0)
        } else {
            // If not stored in preheader, ALL stores outside the loop must be non-negative
            // constants (zero stores -> ECMA-335 initlocals == 0 >= 0).
            local_stores[usize::from(guard.iv_local)]
                .iter()
                .filter(|&&(sb, _, _)| !lp.blocks.contains(&sb))
                .all(|&(_, _, val)| const_i32.get(&val).is_some_and(|&k| k >= 0))
        };
        if !init_non_negative {
            continue;
        }

        // 3. Verify `iv_local` has strictly ONE update inside the loop, of form `iv = iv + 1`,
        //    located in a non-header loop block `step_block`.
        let in_loop_stores: Vec<(usize, usize, ValueId)> = local_stores
            [usize::from(guard.iv_local)]
        .iter()
        .copied()
        .filter(|&(sb, _, _)| lp.blocks.contains(&sb))
        .collect();
        if in_loop_stores.len() != 1 {
            continue;
        }
        let (step_block, step_inst_idx, next_val) = in_loop_stores[0];
        if step_block == lp.header {
            continue;
        }
        let Some(&(add_block, add_idx)) = def_loc.get(&next_val) else {
            continue;
        };
        if add_block != step_block || add_idx >= step_inst_idx {
            continue;
        }
        let is_unit_add = match func.blocks[add_block].instructions[add_idx] {
            IrInst::Add {
                lhs,
                rhs,
                ty: IrType::I32,
                ..
            } => {
                let is_iv_load_in_step = |v: ValueId| -> bool {
                    def_loc.get(&v).is_some_and(|&(lb, li)| {
                        lb == step_block
                            && li < add_idx
                            && matches!(
                                func.blocks[lb].instructions[li],
                                IrInst::LoadLocal {
                                    index,
                                    ty: IrType::I32,
                                    ..
                                } if index == guard.iv_local
                            )
                    })
                };
                (is_iv_load_in_step(lhs) && const_i32.get(&rhs) == Some(&1))
                    || (is_iv_load_in_step(rhs) && const_i32.get(&lhs) == Some(&1))
            }
            _ => false,
        };
        if !is_unit_add {
            continue;
        }

        // 4. Identify blocks reachable from `step_block` inside the loop without passing back
        //    through `lp.header` — accesses there see `iv + 1`, NOT the guarded `iv`.
        let mut after_step_blocks: HashSet<usize> = HashSet::new();
        let mut work = VecDeque::new();
        for &s in &cfg.succs[step_block] {
            if s != lp.header && lp.blocks.contains(&s) && after_step_blocks.insert(s) {
                work.push_back(s);
            }
        }
        while let Some(u) = work.pop_front() {
            for &s in &cfg.succs[u] {
                if s != lp.header && lp.blocks.contains(&s) && after_step_blocks.insert(s) {
                    work.push_back(s);
                }
            }
        }

        let is_before_step = |b: usize, pos: usize| -> bool {
            !after_step_blocks.contains(&b) && (b != step_block || pos < step_inst_idx)
        };

        // 5. Resolve what upper bound `guard.bound_val` proves (must be <= arr_len and >= 0).
        let mut resolved_bound = guard.bound_val;
        for _ in 0..4 {
            let Some(&(db, di)) = def_loc.get(&resolved_bound) else {
                break;
            };
            match func.blocks[db].instructions[di] {
                IrInst::ConvI4 {
                    src,
                    src_ty: IrType::I32,
                    ..
                } => {
                    resolved_bound = src;
                }
                IrInst::LoadLocal { index, .. } => {
                    let modified_in_loop = local_stores[usize::from(index)]
                        .iter()
                        .any(|&(sb, _, _)| lp.blocks.contains(&sb));
                    if !modified_in_loop && local_stores[usize::from(index)].len() == 1 {
                        let (sb, _, stored) = local_stores[usize::from(index)][0];
                        if cfg.dom[lp.header][sb] {
                            resolved_bound = stored;
                            continue;
                        }
                    }
                    break;
                }
                _ => break,
            }
        }

        let mut proven_resolve_lens: HashSet<ValueId> = HashSet::new();
        let mut proven_array_canons: HashSet<ArrayCanon> = HashSet::new();
        let mut proven_alloc_origins: HashSet<ValOrigin> = HashSet::new();
        let mut bound_const_non_neg: Option<i32> = None;

        if let Some(&c) = const_i32.get(&resolved_bound)
            && c >= 0
        {
            bound_const_non_neg = Some(c);
            proven_alloc_origins.insert(ValOrigin::ConstNonNeg(c));
        }

        if let Some(&(db, di)) = def_loc.get(&resolved_bound)
            && cfg.dom[lp.header][db]
        {
            match func.blocks[db].instructions[di] {
                IrInst::FastLoadArrayLen { array, len, .. } => {
                    proven_resolve_lens.insert(len);
                    proven_array_canons.insert(array_canon(array, &lp.blocks));
                    if let Some(orig) = array_alloc_origin(array, lp.header) {
                        proven_alloc_origins.insert(orig);
                    }
                }
                IrInst::ResolveArrayLen { dst, array, .. } => {
                    proven_resolve_lens.insert(dst);
                    proven_array_canons.insert(array_canon(array, &lp.blocks));
                    if let Some(orig) = array_alloc_origin(array, lp.header) {
                        proven_alloc_origins.insert(orig);
                    }
                }
                IrInst::LoadArrayLen { array, .. }
                | IrInst::LoadStringLen { string: array, .. } => {
                    proven_array_canons.insert(array_canon(array, &lp.blocks));
                    if let Some(orig) = array_alloc_origin(array, lp.header) {
                        proven_alloc_origins.insert(orig);
                    }
                }
                _ => {
                    if let Some(orig) = val_origin(resolved_bound, lp.header) {
                        proven_alloc_origins.insert(orig);
                    }
                }
            }
        }

        if proven_resolve_lens.is_empty()
            && proven_array_canons.is_empty()
            && proven_alloc_origins.is_empty()
        {
            continue;
        }

        // 6. Mark provably in-bounds Fast*ArrayElem* operations inside `lp.blocks \ {header}`.
        let mut sorted_body: Vec<usize> = lp
            .blocks
            .iter()
            .copied()
            .filter(|&b| b != lp.header)
            .collect();
        sorted_body.sort_unstable();

        for b_idx in sorted_body {
            if !cfg.dom[b_idx][guard.body_entry] {
                continue;
            }
            let inst_len = func.blocks[b_idx].instructions.len();
            for i_idx in 0..inst_len {
                if !is_before_step(b_idx, i_idx) {
                    continue;
                }
                let access_info = match func.blocks[b_idx].instructions[i_idx] {
                    IrInst::FastLoadArrayElemI32 {
                        array,
                        data_ptr,
                        len,
                        index,
                        bounds_proven: false,
                        ..
                    }
                    | IrInst::FastStoreArrayElemI32 {
                        array,
                        data_ptr,
                        len,
                        index,
                        bounds_proven: false,
                        ..
                    } => Some((array, data_ptr, len, index, FastArrayElemKind::I32)),
                    IrInst::FastLoadArrayElemF32 {
                        array,
                        data_ptr,
                        len,
                        index,
                        bounds_proven: false,
                        ..
                    }
                    | IrInst::FastStoreArrayElemF32 {
                        array,
                        data_ptr,
                        len,
                        index,
                        bounds_proven: false,
                        ..
                    } => Some((array, data_ptr, len, index, FastArrayElemKind::F32)),
                    IrInst::FastLoadArrayElemF64 {
                        array,
                        data_ptr,
                        len,
                        index,
                        bounds_proven: false,
                        ..
                    }
                    | IrInst::FastStoreArrayElemF64 {
                        array,
                        data_ptr,
                        len,
                        index,
                        bounds_proven: false,
                        ..
                    } => Some((array, data_ptr, len, index, FastArrayElemKind::F64)),
                    IrInst::FastLoadArrayElemI64 {
                        array,
                        data_ptr,
                        len,
                        index,
                        bounds_proven: false,
                        ..
                    }
                    | IrInst::FastStoreArrayElemI64 {
                        array,
                        data_ptr,
                        len,
                        index,
                        bounds_proven: false,
                        ..
                    } => Some((array, data_ptr, len, index, FastArrayElemKind::I64)),
                    IrInst::FastLoadArrayElemU8 {
                        array,
                        data_ptr,
                        len,
                        index,
                        bounds_proven: false,
                        ..
                    }
                    | IrInst::FastStoreArrayElemU8 {
                        array,
                        data_ptr,
                        len,
                        index,
                        bounds_proven: false,
                        ..
                    } => Some((array, data_ptr, len, index, FastArrayElemKind::U8)),
                    IrInst::FastLoadArrayElemU16 {
                        array,
                        data_ptr,
                        len,
                        index,
                        bounds_proven: false,
                        ..
                    }
                    | IrInst::FastStoreArrayElemU16 {
                        array,
                        data_ptr,
                        len,
                        index,
                        bounds_proven: false,
                        ..
                    } => Some((array, data_ptr, len, index, FastArrayElemKind::U16)),
                    IrInst::FastLoadStringChar {
                        string,
                        data_ptr,
                        len,
                        index,
                        bounds_proven: false,
                        ..
                    } => Some((string, data_ptr, len, index, FastArrayElemKind::StringUtf16)),
                    _ => None,
                };

                let Some((array, data_ptr, len, index, expected_kind)) = access_info else {
                    continue;
                };

                // Structural check: data_ptr & len must come from matching hoisted views.
                if resolve_ptr_def.get(&data_ptr) != Some(&(array, expected_kind))
                    || resolve_len_def.get(&len) != Some(&(array, expected_kind))
                {
                    continue;
                }

                // Index MUST be a direct `LoadLocal(iv_local)` from before the `+1` step!
                let index_is_guarded_iv = def_loc.get(&index).is_some_and(|&(ib, ii)| {
                    let valid_pos = (ib == lp.header)
                        || (lp.blocks.contains(&ib)
                            && cfg.dom[b_idx][ib]
                            && is_before_step(ib, ii)
                            && (ib != b_idx || ii < i_idx));
                    valid_pos
                        && matches!(
                            func.blocks[ib].instructions[ii],
                            IrInst::LoadLocal {
                                index: loc,
                                ty: IrType::I32,
                                ..
                            } if loc == guard.iv_local
                        )
                });
                if !index_is_guarded_iv {
                    continue;
                }

                // Prove `bound <= len` AND `array != null` on any path entering `body_entry`.
                let direct_len_match = proven_resolve_lens.contains(&len)
                    || proven_array_canons.contains(&array_canon(array, &lp.blocks));
                let alloc_len_match = array_alloc_origin(array, lp.header).is_some_and(|orig| {
                    proven_alloc_origins.contains(&orig)
                        || matches!(
                            (bound_const_non_neg, orig),
                            (Some(bc), ValOrigin::ConstNonNeg(ac)) if bc <= ac
                        )
                });

                if direct_len_match || alloc_len_match {
                    to_mark_proven.push((b_idx, i_idx));
                }
            }
        }
    }

    let mut eliminated = 0usize;
    for (b_idx, i_idx) in to_mark_proven {
        match &mut func.blocks[b_idx].instructions[i_idx] {
            IrInst::FastLoadArrayElemI32 { bounds_proven, .. }
            | IrInst::FastStoreArrayElemI32 { bounds_proven, .. }
            | IrInst::FastLoadArrayElemI64 { bounds_proven, .. }
            | IrInst::FastStoreArrayElemI64 { bounds_proven, .. }
            | IrInst::FastLoadArrayElemU8 { bounds_proven, .. }
            | IrInst::FastStoreArrayElemU8 { bounds_proven, .. }
            | IrInst::FastLoadArrayElemU16 { bounds_proven, .. }
            | IrInst::FastStoreArrayElemU16 { bounds_proven, .. }
            | IrInst::FastLoadStringChar { bounds_proven, .. }
            | IrInst::FastLoadArrayElemF32 { bounds_proven, .. }
            | IrInst::FastStoreArrayElemF32 { bounds_proven, .. }
            | IrInst::FastLoadArrayElemF64 { bounds_proven, .. }
            | IrInst::FastStoreArrayElemF64 { bounds_proven, .. }
                if !*bounds_proven =>
            {
                *bounds_proven = true;
                eliminated += 1;
            }
            _ => {}
        }
    }

    if eliminated > 0 {
        func.validate()?;
    }
    Ok(eliminated)
}

fn header_iv_local_load(
    func: &IrFunction,
    header: usize,
    val: ValueId,
    def_loc: &HashMap<ValueId, (usize, usize)>,
) -> Option<u16> {
    let &(db, di) = def_loc.get(&val)?;
    if db != header {
        return None;
    }
    match func.blocks[db].instructions[di] {
        IrInst::LoadLocal {
            index,
            ty: IrType::I32,
            ..
        } => Some(index),
        _ => None,
    }
}

#[allow(clippy::too_many_lines)]
fn extract_header_lt_guard(
    func: &IrFunction,
    lp: &NaturalLoop,
    def_loc: &HashMap<ValueId, (usize, usize)>,
) -> Option<HeaderGuard> {
    let header = lp.header;
    let is_body = |b: BlockId| -> Option<usize> {
        let idx = b.0 as usize;
        (idx != header && lp.blocks.contains(&idx)).then_some(idx)
    };
    let is_exit = |b: BlockId| -> bool { !lp.blocks.contains(&(b.0 as usize)) };

    match func.blocks[header].terminator {
        Terminator::CondBr {
            kind,
            lhs,
            rhs,
            operand_ty: IrType::I32,
            target,
            fallthrough,
        } => {
            if let Some(body) = is_body(target)
                && is_exit(fallthrough)
            {
                match kind {
                    CondBranchKind::Blt | CondBranchKind::BltUn => {
                        let iv_local = header_iv_local_load(func, header, lhs, def_loc)?;
                        Some(HeaderGuard {
                            iv_local,
                            bound_val: rhs,
                            body_entry: body,
                        })
                    }
                    CondBranchKind::Bgt | CondBranchKind::BgtUn => {
                        let iv_local = header_iv_local_load(func, header, rhs, def_loc)?;
                        Some(HeaderGuard {
                            iv_local,
                            bound_val: lhs,
                            body_entry: body,
                        })
                    }
                    _ => None,
                }
            } else if is_exit(target)
                && let Some(body) = is_body(fallthrough)
            {
                match kind {
                    CondBranchKind::Bge | CondBranchKind::BgeUn => {
                        let iv_local = header_iv_local_load(func, header, lhs, def_loc)?;
                        Some(HeaderGuard {
                            iv_local,
                            bound_val: rhs,
                            body_entry: body,
                        })
                    }
                    CondBranchKind::Ble | CondBranchKind::BleUn => {
                        let iv_local = header_iv_local_load(func, header, rhs, def_loc)?;
                        Some(HeaderGuard {
                            iv_local,
                            bound_val: lhs,
                            body_entry: body,
                        })
                    }
                    _ => None,
                }
            } else {
                None
            }
        }
        Terminator::BrTrue {
            cond,
            target,
            fallthrough,
            ..
        } => {
            let body = is_body(target)?;
            if !is_exit(fallthrough) {
                return None;
            }
            let &(db, di) = def_loc.get(&cond)?;
            if db != header {
                return None;
            }
            match func.blocks[db].instructions[di] {
                IrInst::Clt {
                    lhs,
                    rhs,
                    operand_ty: IrType::I32,
                    ..
                }
                | IrInst::CltUn {
                    lhs,
                    rhs,
                    operand_ty: IrType::I32,
                    ..
                } => {
                    let iv_local = header_iv_local_load(func, header, lhs, def_loc)?;
                    Some(HeaderGuard {
                        iv_local,
                        bound_val: rhs,
                        body_entry: body,
                    })
                }
                IrInst::Cgt {
                    lhs,
                    rhs,
                    operand_ty: IrType::I32,
                    ..
                }
                | IrInst::CgtUn {
                    lhs,
                    rhs,
                    operand_ty: IrType::I32,
                    ..
                } => {
                    let iv_local = header_iv_local_load(func, header, rhs, def_loc)?;
                    Some(HeaderGuard {
                        iv_local,
                        bound_val: lhs,
                        body_entry: body,
                    })
                }
                _ => None,
            }
        }
        Terminator::BrFalse {
            cond,
            target,
            fallthrough,
            ..
        } => {
            if !is_exit(target) {
                return None;
            }
            let body = is_body(fallthrough)?;
            let &(db, di) = def_loc.get(&cond)?;
            if db != header {
                return None;
            }
            match func.blocks[db].instructions[di] {
                IrInst::Clt {
                    lhs,
                    rhs,
                    operand_ty: IrType::I32,
                    ..
                }
                | IrInst::CltUn {
                    lhs,
                    rhs,
                    operand_ty: IrType::I32,
                    ..
                } => {
                    let iv_local = header_iv_local_load(func, header, lhs, def_loc)?;
                    Some(HeaderGuard {
                        iv_local,
                        bound_val: rhs,
                        body_entry: body,
                    })
                }
                IrInst::Cgt {
                    lhs,
                    rhs,
                    operand_ty: IrType::I32,
                    ..
                }
                | IrInst::CgtUn {
                    lhs,
                    rhs,
                    operand_ty: IrType::I32,
                    ..
                } => {
                    let iv_local = header_iv_local_load(func, header, rhs, def_loc)?;
                    Some(HeaderGuard {
                        iv_local,
                        bound_val: lhs,
                        body_entry: body,
                    })
                }
                _ => None,
            }
        }
        _ => None,
    }
}
