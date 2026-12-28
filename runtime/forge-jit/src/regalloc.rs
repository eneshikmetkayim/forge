//! Linear-scan and loop-weighted priority register allocator for `ForgeCLR`'s Tier 2
//! optimizing Windows x64 JIT backend (ADR-005).
//!
//! Strictly `#![forbid(unsafe_code)]` and `#![deny(missing_docs)]`.
//!
//! - Assigns hot scalar locals and parameters (`!ty.is_gc_ref()`) to Windows x64
//!   callee-saved non-volatile registers (`RBX`, `R12`, `R13`, `R14`, `R15`, `RSI`, `RDI`).
//! - Performs backward CFG liveness analysis and linear-scan allocation over both
//!   call-crossing scalar SSA values (callee-saved pool) and non-call-crossing scalar SSA
//!   temporaries (`R8`, `R9`, `R10`, `R11`), keeping `RAX`, `RCX`, `RDX` reserved as
//!   conflict-free ISA scratch registers (`idiv`, `shl cl`, return value).
//! - Keeps every GC-tracked reference (`is_gc_ref() == true`) strictly in `[RBP - disp]`
//!   stack slots so `GcStackMap` remains 100% precise at every safepoint and helper call.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use std::collections::{HashMap, HashSet};

use forge_ir::{IrFunction, IrInst, Terminator, ValueId};

use crate::x64::{Reg, Xmm};

/// Windows x64 callee-saved (non-volatile) registers available to the Tier 2 allocator.
pub const NONVOLATILE_POOL: &[Reg] = &[
    Reg::Rbx,
    Reg::R12,
    Reg::R13,
    Reg::R14,
    Reg::R15,
    Reg::Rsi,
    Reg::Rdi,
];

/// Windows x64 volatile registers available for non-call-crossing scalar SSA temporaries.
/// `RAX`, `RCX`, and `RDX` remain reserved as conflict-free scratch/ISA registers.
pub const VOLATILE_POOL: &[Reg] = &[Reg::R8, Reg::R9, Reg::R10, Reg::R11];

/// Windows x64 callee-saved (non-volatile) SSE2 XMM registers available to Tier 2.
pub const NONVOLATILE_XMM_POOL: &[Xmm] = &[
    Xmm::Xmm6,
    Xmm::Xmm7,
    Xmm::Xmm8,
    Xmm::Xmm9,
    Xmm::Xmm10,
    Xmm::Xmm11,
];

/// Windows x64 volatile SSE2 XMM registers available for non-call-crossing float SSA
/// temporaries (`Xmm0` and `Xmm1` stay reserved as conflict-free scratch/return registers).
pub const VOLATILE_XMM_POOL: &[Xmm] = &[Xmm::Xmm2, Xmm::Xmm3, Xmm::Xmm4, Xmm::Xmm5];

/// Assigned storage location for a function parameter or local variable slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlotLocation {
    /// Stored directly in a callee-saved integer register for the entire function.
    Reg(Reg),
    /// Stored directly in a callee-saved SSE2 XMM register for the entire function.
    Xmm(Xmm),
    /// Stored in its `[RBP - disp]` stack frame slot (always used for `is_gc_ref()`).
    Stack,
}

/// Assigned storage location for a single SSA [`ValueId`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValueLocation {
    /// Stored directly in a dedicated integer register (`NONVOLATILE_POOL` or `VOLATILE_POOL`).
    Reg(Reg),
    /// Zero-copy alias to a callee-saved register holding a scalar local/parameter proven
    /// unmodified across this SSA value's intra-block lifetime.
    Alias(Reg),
    /// Stored directly in a dedicated SSE2 XMM register (`NONVOLATILE_XMM_POOL` or `VOLATILE_XMM_POOL`).
    Xmm(Xmm),
    /// Zero-copy alias to a callee-saved XMM register holding a float local/parameter proven
    /// unmodified across this SSA value's intra-block lifetime.
    AliasXmm(Xmm),
    /// Compile-time 32-bit integer constant folded/materialized directly on demand.
    InlineConstI32(i32),
    /// Compile-time 64-bit integer constant folded/materialized directly on demand.
    InlineConstI64(i64),
    /// Compile-time 32-bit float constant bits materialized directly on demand.
    InlineConstF32(u32),
    /// Compile-time 64-bit float constant bits materialized directly on demand.
    InlineConstF64(u64),
    /// Spilled to its `[RBP - disp]` stack slot (always used for `is_gc_ref()`).
    Stack,
}

/// Computed live interval for a scalar SSA [`ValueId`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LiveInterval {
    /// SSA value identifier.
    pub value: ValueId,
    /// First linearized program point where `value` is live (inclusive).
    pub start: usize,
    /// Last linearized program point where `value` is live (inclusive).
    pub end: usize,
    /// `true` if any call/safepoint/helper instruction lies in `(start, end]`.
    pub crosses_call: bool,
    /// Loop-depth-weighted access priority score.
    pub weight: u64,
}

/// Complete Tier 2 register allocation plan for a single [`IrFunction`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegAllocPlan {
    /// Storage locations for parameters (`0..func.params.len()`).
    pub param_locs: Vec<SlotLocation>,
    /// Storage locations for locals (`0..func.locals.len()`).
    pub local_locs: Vec<SlotLocation>,
    /// Storage locations for SSA values (`0..func.value_types.len()`).
    pub value_locs: Vec<ValueLocation>,
    /// Ordered list of callee-saved registers that MUST be pushed in the prologue and popped
    /// in the epilogue (with matching PE32+ `UWOP_PUSH_NONVOL` unwind entries).
    pub used_nonvolatile: Vec<Reg>,
    /// Ordered list of callee-saved SSE2 XMM registers that MUST be saved in the prologue
    /// and restored in the epilogue (with matching PE32+ `UWOP_SAVE_XMM128` unwind entries).
    pub used_nonvolatile_xmm: Vec<Xmm>,
    /// Optional spare callee-saved register dedicated to caching `JitRuntimeContext` pointer
    /// so back-edge `SafepointPoll` checks need zero memory loads.
    pub ctx_reg: Option<Reg>,
    /// Total count of logical register assignments (register-allocated params, locals, and
    /// SSA values).
    pub registers_allocated: usize,
    /// Computed scalar SSA live intervals (sorted by `(start, end, value)`).
    pub intervals: Vec<LiveInterval>,
}

impl RegAllocPlan {
    /// Returns the assigned register for `value` if it resides in a hardware register
    /// (either dedicated or zero-copy aliased).
    pub fn value_reg(&self, value: ValueId) -> Option<Reg> {
        match self.value_locs.get(value.0 as usize).copied() {
            Some(ValueLocation::Reg(r) | ValueLocation::Alias(r)) => Some(r),
            _ => None,
        }
    }

    /// Returns the assigned hardware register for parameter `index`, if register-allocated.
    pub fn param_reg(&self, index: u16) -> Option<Reg> {
        match self.param_locs.get(usize::from(index)).copied() {
            Some(SlotLocation::Reg(r)) => Some(r),
            _ => None,
        }
    }

    /// Returns the assigned hardware register for local `index`, if register-allocated.
    pub fn local_reg(&self, index: u16) -> Option<Reg> {
        match self.local_locs.get(usize::from(index)).copied() {
            Some(SlotLocation::Reg(r)) => Some(r),
            _ => None,
        }
    }

    /// Returns the assigned SSE2 XMM register for `value` if it resides in an XMM register
    /// (either dedicated or zero-copy aliased).
    pub fn value_xmm(&self, value: ValueId) -> Option<Xmm> {
        match self.value_locs.get(value.0 as usize).copied() {
            Some(ValueLocation::Xmm(x) | ValueLocation::AliasXmm(x)) => Some(x),
            _ => None,
        }
    }

    /// Returns the assigned SSE2 XMM register for parameter `index`, if register-allocated.
    pub fn param_xmm(&self, index: u16) -> Option<Xmm> {
        match self.param_locs.get(usize::from(index)).copied() {
            Some(SlotLocation::Xmm(x)) => Some(x),
            _ => None,
        }
    }

    /// Returns the assigned SSE2 XMM register for local `index`, if register-allocated.
    pub fn local_xmm(&self, index: u16) -> Option<Xmm> {
        match self.local_locs.get(usize::from(index)).copied() {
            Some(SlotLocation::Xmm(x)) => Some(x),
            _ => None,
        }
    }
}

#[derive(Clone, Copy)]
enum AllocSlotKind {
    Local(usize),
    Param(usize),
}

/// Computes a complete Tier 2 [`RegAllocPlan`] for `func`.
///
/// `needs_runtime_ctx` indicates whether the function contains any `SafepointPoll`,
/// static/field/array/allocation helper, or GC-root call that checks `JitRuntimeContext`.
#[allow(clippy::too_many_lines)]
pub fn allocate_registers(func: &IrFunction, needs_runtime_ctx: bool) -> RegAllocPlan {
    let block_weights = compute_block_loop_weights(func);
    let single_def = compute_single_def_values(func);

    // 1. Assign linear program points to every instruction and terminator, and record calls.
    let mut block_start = vec![0usize; func.blocks.len()];
    let mut block_end = vec![0usize; func.blocks.len()];
    let mut call_points: Vec<usize> = Vec::new();
    let mut cursor = 0usize;

    for (b_idx, block) in func.blocks.iter().enumerate() {
        block_start[b_idx] = cursor;
        for inst in &block.instructions {
            if is_call_like(inst) {
                call_points.push(cursor);
            }
            cursor += 1;
        }
        block_end[b_idx] = cursor; // terminator point
        cursor += 1;
    }

    // 2. Score scalar params and scalar locals by loop-weighted access count.
    let mut param_scores = vec![0u64; func.params.len()];
    let mut local_scores = vec![0u64; func.locals.len()];
    for (b_idx, block) in func.blocks.iter().enumerate() {
        let w = block_weights[b_idx];
        for inst in &block.instructions {
            match *inst {
                IrInst::LoadArg { index, ty, .. } | IrInst::StoreArg { index, ty, .. }
                    if !ty.is_gc_ref() =>
                {
                    param_scores[usize::from(index)] =
                        param_scores[usize::from(index)].saturating_add(w);
                }
                IrInst::LoadLocal { index, ty, .. } | IrInst::StoreLocal { index, ty, .. }
                    if !ty.is_gc_ref() =>
                {
                    local_scores[usize::from(index)] =
                        local_scores[usize::from(index)].saturating_add(w);
                }
                _ => {}
            }
        }
    }

    // 3. Backward CFG liveness analysis for SSA values.
    let (live_in, live_out) = compute_cfg_liveness(func);

    // Collect compile-time constants (never occupy registers or stack slots).
    let mut value_locs = vec![ValueLocation::Stack; func.value_types.len()];
    for block in &func.blocks {
        for inst in &block.instructions {
            match *inst {
                IrInst::ConstI32 { dst, value } if single_def.contains(&dst) => {
                    value_locs[dst.0 as usize] = ValueLocation::InlineConstI32(value);
                }
                IrInst::ConstI64 { dst, value } if single_def.contains(&dst) => {
                    value_locs[dst.0 as usize] = ValueLocation::InlineConstI64(value);
                }
                IrInst::ConstF32 { dst, bits } if single_def.contains(&dst) => {
                    value_locs[dst.0 as usize] = ValueLocation::InlineConstF32(bits);
                }
                IrInst::ConstF64 { dst, bits } if single_def.contains(&dst) => {
                    value_locs[dst.0 as usize] = ValueLocation::InlineConstF64(bits);
                }
                _ => {}
            }
        }
    }

    // 4. Compute preliminary live intervals for scalar & float SSA values.
    let raw_intervals = compute_live_intervals(
        func,
        &block_start,
        &block_end,
        &block_weights,
        &live_in,
        &live_out,
        &call_points,
        &value_locs,
    );
    let has_call_crossing_int_ssa = raw_intervals
        .iter()
        .any(|iv| iv.crosses_call && !func.value_types[iv.value.0 as usize].is_float());
    let has_call_crossing_float_ssa = raw_intervals
        .iter()
        .any(|iv| iv.crosses_call && func.value_types[iv.value.0 as usize].is_float());

    // 5a. Assign NONVOLATILE_POOL to hot integer locals & params by descending priority.
    let mut int_slot_candidates: Vec<(u64, bool, usize, AllocSlotKind)> = Vec::new();
    let mut float_slot_candidates: Vec<(u64, bool, usize, AllocSlotKind)> = Vec::new();
    for (idx, &score) in local_scores.iter().enumerate() {
        let ty = func.locals[idx];
        if score > 0 && !ty.is_gc_ref() {
            if ty.is_float() {
                float_slot_candidates.push((score, true, idx, AllocSlotKind::Local(idx)));
            } else {
                int_slot_candidates.push((score, true, idx, AllocSlotKind::Local(idx)));
            }
        }
    }
    for (idx, &score) in param_scores.iter().enumerate() {
        let ty = func.params[idx];
        if score > 0 && !ty.is_gc_ref() {
            if ty.is_float() {
                float_slot_candidates.push((score, false, idx, AllocSlotKind::Param(idx)));
            } else {
                int_slot_candidates.push((score, false, idx, AllocSlotKind::Param(idx)));
            }
        }
    }
    let cmp_cand = |a: &(u64, bool, usize, AllocSlotKind),
                    b: &(u64, bool, usize, AllocSlotKind)| {
        b.0.cmp(&a.0)
            .then_with(|| b.1.cmp(&a.1))
            .then_with(|| a.2.cmp(&b.2))
    };
    int_slot_candidates.sort_by(cmp_cand);
    float_slot_candidates.sort_by(cmp_cand);

    let mut call_crossing_int_weights: Vec<u64> = raw_intervals
        .iter()
        .filter(|iv| iv.crosses_call && !func.value_types[iv.value.0 as usize].is_float())
        .map(|iv| iv.weight)
        .collect();
    call_crossing_int_weights.sort_unstable_by(|a, b| b.cmp(a));

    let max_slot_regs = if has_call_crossing_int_ssa {
        NONVOLATILE_POOL.len().saturating_sub(1)
    } else {
        NONVOLATILE_POOL.len()
    };
    let max_slot_xmms = if has_call_crossing_float_ssa {
        NONVOLATILE_XMM_POOL.len().saturating_sub(1)
    } else {
        NONVOLATILE_XMM_POOL.len()
    };

    let mut param_locs = vec![SlotLocation::Stack; func.params.len()];
    let mut local_locs = vec![SlotLocation::Stack; func.locals.len()];
    let mut used_nonvolatile: Vec<Reg> = Vec::new();
    let mut used_nonvolatile_xmm: Vec<Xmm> = Vec::new();
    let mut next_nonvol_idx = 0usize;
    let mut next_nonvol_xmm_idx = 0usize;
    let mut registers_allocated = 0usize;

    for (score, _, _, kind) in int_slot_candidates.into_iter().take(max_slot_regs) {
        // Reserve callee-saved registers for strictly hotter call-crossing SSA values
        // (such as loop-hoisted array base pointers and lengths) before giving them to
        // colder outer-loop locals or parameters.
        let hotter_ssa_count = call_crossing_int_weights
            .iter()
            .filter(|&&w| w > score)
            .count();
        if next_nonvol_idx.saturating_add(hotter_ssa_count) >= NONVOLATILE_POOL.len() {
            break;
        }
        let reg = NONVOLATILE_POOL[next_nonvol_idx];
        next_nonvol_idx += 1;
        used_nonvolatile.push(reg);
        registers_allocated += 1;
        match kind {
            AllocSlotKind::Local(idx) => local_locs[idx] = SlotLocation::Reg(reg),
            AllocSlotKind::Param(idx) => param_locs[idx] = SlotLocation::Reg(reg),
        }
    }

    for (_, _, _, kind) in float_slot_candidates.into_iter().take(max_slot_xmms) {
        let xmm = NONVOLATILE_XMM_POOL[next_nonvol_xmm_idx];
        next_nonvol_xmm_idx += 1;
        used_nonvolatile_xmm.push(xmm);
        registers_allocated += 1;
        match kind {
            AllocSlotKind::Local(idx) => local_locs[idx] = SlotLocation::Xmm(xmm),
            AllocSlotKind::Param(idx) => param_locs[idx] = SlotLocation::Xmm(xmm),
        }
    }

    // 6. Identify zero-copy intra-block aliases for LoadLocal / LoadArg of reg/xmm-allocated slots!
    detect_zero_copy_aliases(
        func,
        &single_def,
        &live_in,
        &live_out,
        &param_locs,
        &local_locs,
        &mut value_locs,
    );

    // 7. Recompute/filter intervals excluding InlineConst and zero-copy Alias values.
    let intervals: Vec<LiveInterval> = raw_intervals
        .into_iter()
        .filter(|iv| matches!(value_locs[iv.value.0 as usize], ValueLocation::Stack))
        .collect();

    // 8a. Linear-scan allocation for call-crossing integer SSA values onto remaining NONVOLATILE_POOL.
    let remaining_nonvol = &NONVOLATILE_POOL[next_nonvol_idx..];
    let mut call_crossing_int: Vec<LiveInterval> = intervals
        .iter()
        .copied()
        .filter(|iv| iv.crosses_call && !func.value_types[iv.value.0 as usize].is_float())
        .collect();
    let mut used_extra_nonvol: HashSet<Reg> = HashSet::new();
    if !remaining_nonvol.is_empty() && !call_crossing_int.is_empty() {
        linear_scan_assign(
            &mut call_crossing_int,
            remaining_nonvol,
            &mut value_locs,
            &mut used_extra_nonvol,
            &mut registers_allocated,
        );
    }
    for &reg in remaining_nonvol {
        if used_extra_nonvol.contains(&reg) {
            used_nonvolatile.push(reg);
        }
    }

    // 8b. Linear-scan allocation for call-crossing float SSA values onto remaining NONVOLATILE_XMM_POOL.
    let remaining_nonvol_xmm = &NONVOLATILE_XMM_POOL[next_nonvol_xmm_idx..];
    let mut call_crossing_float: Vec<LiveInterval> = intervals
        .iter()
        .copied()
        .filter(|iv| iv.crosses_call && func.value_types[iv.value.0 as usize].is_float())
        .collect();
    let mut used_extra_nonvol_xmm: HashSet<Xmm> = HashSet::new();
    if !remaining_nonvol_xmm.is_empty() && !call_crossing_float.is_empty() {
        linear_scan_assign_xmm(
            &mut call_crossing_float,
            remaining_nonvol_xmm,
            &mut value_locs,
            &mut used_extra_nonvol_xmm,
            &mut registers_allocated,
        );
    }
    for &xmm in remaining_nonvol_xmm {
        if used_extra_nonvol_xmm.contains(&xmm) {
            used_nonvolatile_xmm.push(xmm);
        }
    }

    // 9a. Linear-scan allocation for non-call-crossing integer SSA values onto VOLATILE_POOL.
    let mut non_call_crossing_int: Vec<LiveInterval> = intervals
        .iter()
        .copied()
        .filter(|iv| !iv.crosses_call && !func.value_types[iv.value.0 as usize].is_float())
        .collect();
    let mut used_volatile: HashSet<Reg> = HashSet::new();
    if !non_call_crossing_int.is_empty() {
        linear_scan_assign(
            &mut non_call_crossing_int,
            VOLATILE_POOL,
            &mut value_locs,
            &mut used_volatile,
            &mut registers_allocated,
        );
    }

    // 9b. Linear-scan allocation for non-call-crossing float SSA values onto VOLATILE_XMM_POOL.
    let mut non_call_crossing_float: Vec<LiveInterval> = intervals
        .iter()
        .copied()
        .filter(|iv| !iv.crosses_call && func.value_types[iv.value.0 as usize].is_float())
        .collect();
    let mut used_volatile_xmm: HashSet<Xmm> = HashSet::new();
    if !non_call_crossing_float.is_empty() {
        linear_scan_assign_xmm(
            &mut non_call_crossing_float,
            VOLATILE_XMM_POOL,
            &mut value_locs,
            &mut used_volatile_xmm,
            &mut registers_allocated,
        );
    }

    // 10. If a spare callee-saved register remains and the function checks JitRuntimeContext,
    // dedicate it to caching ctx_ptr for zero-memory-load SafepointPoll fast paths.
    let ctx_reg = if needs_runtime_ctx {
        NONVOLATILE_POOL
            .iter()
            .copied()
            .find(|r| !used_nonvolatile.contains(r))
            .inspect(|&r| used_nonvolatile.push(r))
    } else {
        None
    };

    RegAllocPlan {
        param_locs,
        local_locs,
        value_locs,
        used_nonvolatile,
        used_nonvolatile_xmm,
        ctx_reg,
        registers_allocated,
        intervals,
    }
}

/// Linear-scan allocator over an XMM register pool (`NONVOLATILE_XMM_POOL` or `VOLATILE_XMM_POOL`).
fn linear_scan_assign_xmm(
    intervals: &mut [LiveInterval],
    pool: &[Xmm],
    value_locs: &mut [ValueLocation],
    used_regs: &mut HashSet<Xmm>,
    registers_allocated: &mut usize,
) {
    intervals.sort_by(|a, b| {
        a.start
            .cmp(&b.start)
            .then_with(|| a.end.cmp(&b.end))
            .then_with(|| a.value.0.cmp(&b.value.0))
    });

    let mut active: Vec<(LiveInterval, Xmm)> = Vec::new();
    let mut free_regs: Vec<Xmm> = pool.iter().copied().rev().collect();

    for &iv in intervals.iter() {
        let mut idx = 0usize;
        while idx < active.len() {
            if active[idx].0.end < iv.start {
                let (_, reg) = active.remove(idx);
                free_regs.push(reg);
            } else {
                idx += 1;
            }
        }

        if let Some(reg) = free_regs.pop() {
            value_locs[iv.value.0 as usize] = ValueLocation::Xmm(reg);
            used_regs.insert(reg);
            *registers_allocated += 1;
            active.push((iv, reg));
            active.sort_by_key(|(a, _)| a.end);
        } else if let Some((last_iv, last_reg)) = active.last().copied()
            && last_iv.end > iv.end
        {
            active.pop();
            value_locs[last_iv.value.0 as usize] = ValueLocation::Stack;
            value_locs[iv.value.0 as usize] = ValueLocation::Xmm(last_reg);
            active.push((iv, last_reg));
            active.sort_by_key(|(a, _)| a.end);
        }
    }
}

/// Classic Poletto-Sarkar linear-scan register allocator over a fixed register pool.
/// Uses strict expiration (`active.end < current.start`) so input operands and instruction
/// destinations never collide on the same register at the defining instruction.
fn linear_scan_assign(
    intervals: &mut [LiveInterval],
    pool: &[Reg],
    value_locs: &mut [ValueLocation],
    used_regs: &mut HashSet<Reg>,
    registers_allocated: &mut usize,
) {
    intervals.sort_by(|a, b| {
        a.start
            .cmp(&b.start)
            .then_with(|| a.end.cmp(&b.end))
            .then_with(|| a.value.0.cmp(&b.value.0))
    });

    let mut active: Vec<(LiveInterval, Reg)> = Vec::new();
    let mut free_regs: Vec<Reg> = pool.iter().copied().rev().collect();

    for &iv in intervals.iter() {
        // Expire intervals strictly ended before `iv.start`.
        let mut idx = 0usize;
        while idx < active.len() {
            if active[idx].0.end < iv.start {
                let (_, reg) = active.remove(idx);
                free_regs.push(reg);
            } else {
                idx += 1;
            }
        }

        if let Some(reg) = free_regs.pop() {
            value_locs[iv.value.0 as usize] = ValueLocation::Reg(reg);
            used_regs.insert(reg);
            *registers_allocated += 1;
            active.push((iv, reg));
            active.sort_by_key(|(a, _)| a.end);
        } else if let Some((last_iv, last_reg)) = active.last().copied() {
            // Spill heuristic: evict the active interval that ends further away if `iv` ends
            // earlier (or has higher loop weight and ends no later).
            if last_iv.end > iv.end {
                active.pop();
                value_locs[last_iv.value.0 as usize] = ValueLocation::Stack;
                value_locs[iv.value.0 as usize] = ValueLocation::Reg(last_reg);
                active.push((iv, last_reg));
                active.sort_by_key(|(a, _)| a.end);
            }
        }
    }
}

/// Detects intra-block `LoadLocal`/`LoadArg` instructions reading a register-allocated slot
/// that is never overwritten before the SSA value's last use in that block, aliasing the SSA
/// value directly to the slot's callee-saved register (0 instructions emitted).
fn detect_zero_copy_aliases(
    func: &IrFunction,
    single_def: &HashSet<ValueId>,
    live_in: &[HashSet<ValueId>],
    live_out: &[HashSet<ValueId>],
    param_locs: &[SlotLocation],
    local_locs: &[SlotLocation],
    value_locs: &mut [ValueLocation],
) {
    // Count how many distinct blocks reference each value.
    let mut use_blocks: HashMap<ValueId, HashSet<usize>> = HashMap::new();
    for (b_idx, block) in func.blocks.iter().enumerate() {
        for inst in &block.instructions {
            visit_inst_uses(inst, |v| {
                use_blocks.entry(v).or_default().insert(b_idx);
            });
        }
        visit_terminator_uses(&block.terminator, |v| {
            use_blocks.entry(v).or_default().insert(b_idx);
        });
    }

    for (b_idx, block) in func.blocks.iter().enumerate() {
        // Compute last use instruction index inside this block (`block.instructions.len()` for terminator).
        let mut last_use_in_block: HashMap<ValueId, usize> = HashMap::new();
        for (i_idx, inst) in block.instructions.iter().enumerate() {
            visit_inst_uses(inst, |v| {
                last_use_in_block.insert(v, i_idx);
            });
        }
        visit_terminator_uses(&block.terminator, |v| {
            last_use_in_block.insert(v, block.instructions.len());
        });

        for (i_idx, inst) in block.instructions.iter().enumerate() {
            match *inst {
                IrInst::LoadLocal { dst, index, ty } if !ty.is_gc_ref() => {
                    let alias = match local_locs[usize::from(index)] {
                        SlotLocation::Reg(reg) => Some(ValueLocation::Alias(reg)),
                        SlotLocation::Xmm(xmm) => Some(ValueLocation::AliasXmm(xmm)),
                        SlotLocation::Stack => None,
                    };
                    if let Some(alias_loc) = alias
                        && single_def.contains(&dst)
                        && !live_in[b_idx].contains(&dst)
                        && !live_out[b_idx].contains(&dst)
                    {
                        let only_this_block = use_blocks
                            .get(&dst)
                            .is_none_or(|bs| bs.iter().all(|&b| b == b_idx));
                        if only_this_block {
                            let end_idx = last_use_in_block.get(&dst).copied().unwrap_or(i_idx);
                            let scan_start = (i_idx + 1).min(block.instructions.len());
                            let scan_end = end_idx.min(block.instructions.len());
                            let clobbered = scan_start < scan_end
                                && block.instructions[scan_start..scan_end].iter().any(|later| {
                                    matches!(later, IrInst::StoreLocal { index: s, .. } if *s == index)
                                });
                            if !clobbered {
                                value_locs[dst.0 as usize] = alias_loc;
                            }
                        }
                    }
                }
                IrInst::LoadArg { dst, index, ty } if !ty.is_gc_ref() => {
                    let alias = match param_locs[usize::from(index)] {
                        SlotLocation::Reg(reg) => Some(ValueLocation::Alias(reg)),
                        SlotLocation::Xmm(xmm) => Some(ValueLocation::AliasXmm(xmm)),
                        SlotLocation::Stack => None,
                    };
                    if let Some(alias_loc) = alias
                        && single_def.contains(&dst)
                        && !live_in[b_idx].contains(&dst)
                        && !live_out[b_idx].contains(&dst)
                    {
                        let only_this_block = use_blocks
                            .get(&dst)
                            .is_none_or(|bs| bs.iter().all(|&b| b == b_idx));
                        if only_this_block {
                            let end_idx = last_use_in_block.get(&dst).copied().unwrap_or(i_idx);
                            let scan_start = (i_idx + 1).min(block.instructions.len());
                            let scan_end = end_idx.min(block.instructions.len());
                            let clobbered = scan_start < scan_end
                                && block.instructions[scan_start..scan_end].iter().any(|later| {
                                    matches!(later, IrInst::StoreArg { index: s, .. } if *s == index)
                                });
                            if !clobbered {
                                value_locs[dst.0 as usize] = alias_loc;
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn compute_live_intervals(
    func: &IrFunction,
    block_start: &[usize],
    block_end: &[usize],
    block_weights: &[u64],
    live_in: &[HashSet<ValueId>],
    live_out: &[HashSet<ValueId>],
    call_points: &[usize],
    value_locs: &[ValueLocation],
) -> Vec<LiveInterval> {
    let val_count = func.value_types.len();
    let mut start = vec![usize::MAX; val_count];
    let mut end = vec![0usize; val_count];
    let mut has_point = vec![false; val_count];
    let mut weight = vec![0u64; val_count];

    let mut record = |v: ValueId, pt: usize, w: u64| {
        let idx = v.0 as usize;
        if idx < val_count {
            has_point[idx] = true;
            if pt < start[idx] {
                start[idx] = pt;
            }
            if pt > end[idx] {
                end[idx] = pt;
            }
            weight[idx] = weight[idx].saturating_add(w);
        }
    };

    for (b_idx, block) in func.blocks.iter().enumerate() {
        let b_start = block_start[b_idx];
        let b_end = block_end[b_idx];
        let w = block_weights[b_idx];

        for &v in &live_in[b_idx] {
            record(v, b_start, 0);
        }
        for &v in &live_out[b_idx] {
            record(v, b_end, 0);
        }

        for (i_idx, inst) in block.instructions.iter().enumerate() {
            let pt = b_start + i_idx;
            if let Some(dst) = inst_dst(inst) {
                record(dst, pt, w);
            }
            visit_inst_uses(inst, |v| record(v, pt, w));
        }
        visit_terminator_uses(&block.terminator, |v| record(v, b_end, w));
    }

    let mut out = Vec::new();
    let has_gc = func.params.iter().any(|t| t.is_gc_ref())
        || func.locals.iter().any(|t| t.is_gc_ref())
        || func.value_types.iter().any(|t| t.is_gc_ref());
    for (idx, &ty) in func.value_types.iter().enumerate() {
        if ty.is_gc_ref() || !has_point[idx] {
            continue;
        }
        if !matches!(value_locs[idx], ValueLocation::Stack) {
            continue;
        }
        let s = start[idx];
        let e = end[idx];
        // A value crosses a call if any call point lies in (s, e] (so Call arguments
        // used at `cp == e` are also excluded from volatile R8..R11 to avoid ABI clashes).
        // When the function has GC slots, a Call instruction may invoke `helper_pop_roots`
        // right after the call returns, so include `cp == s` as call-crossing too.
        let crosses_call = call_points
            .iter()
            .any(|&cp| (cp > s && cp <= e) || (has_gc && cp == s));
        if let Ok(v_u32) = u32::try_from(idx) {
            out.push(LiveInterval {
                value: ValueId(v_u32),
                start: s,
                end: e,
                crosses_call,
                weight: weight[idx],
            });
        }
    }
    out
}

fn compute_cfg_liveness(func: &IrFunction) -> (Vec<HashSet<ValueId>>, Vec<HashSet<ValueId>>) {
    let n = func.blocks.len();
    let mut use_sets = vec![HashSet::new(); n];
    let mut def_sets = vec![HashSet::new(); n];

    for (b_idx, block) in func.blocks.iter().enumerate() {
        for inst in &block.instructions {
            visit_inst_uses(inst, |v| {
                if !def_sets[b_idx].contains(&v) {
                    use_sets[b_idx].insert(v);
                }
            });
            if let Some(dst) = inst_dst(inst) {
                def_sets[b_idx].insert(dst);
            }
        }
        visit_terminator_uses(&block.terminator, |v| {
            if !def_sets[b_idx].contains(&v) {
                use_sets[b_idx].insert(v);
            }
        });
    }

    let mut live_in = vec![HashSet::new(); n];
    let mut live_out = vec![HashSet::new(); n];
    let mut changed = true;
    while changed {
        changed = false;
        for b_idx in (0..n).rev() {
            let mut new_out = HashSet::new();
            for succ in terminator_successors(&func.blocks[b_idx].terminator) {
                if let Some(s_in) = live_in.get(succ.0 as usize) {
                    new_out.extend(s_in.iter().copied());
                }
            }
            let mut new_in = use_sets[b_idx].clone();
            for &v in &new_out {
                if !def_sets[b_idx].contains(&v) {
                    new_in.insert(v);
                }
            }
            if new_out != live_out[b_idx] || new_in != live_in[b_idx] {
                live_out[b_idx] = new_out;
                live_in[b_idx] = new_in;
                changed = true;
            }
        }
    }

    (live_in, live_out)
}

fn compute_block_loop_weights(func: &IrFunction) -> Vec<u64> {
    let n = func.blocks.len();
    let mut depths = vec![0u32; n];
    for (b_idx, block) in func.blocks.iter().enumerate() {
        for succ in terminator_successors(&block.terminator) {
            let s_idx = succ.0 as usize;
            if s_idx <= b_idx && b_idx < n {
                for depth in &mut depths[s_idx..=b_idx] {
                    *depth = depth.saturating_add(1).min(3);
                }
            }
        }
    }
    depths
        .into_iter()
        .map(|d| 10u64.saturating_pow(d))
        .collect()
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

const fn is_call_like(inst: &IrInst) -> bool {
    match *inst {
        IrInst::Call { .. }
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
        | IrInst::AllocInstance { .. }
        | IrInst::LoadFieldI32 { .. }
        | IrInst::StoreFieldI32 { .. }
        | IrInst::LoadFieldF32 { .. }
        | IrInst::StoreFieldF32 { .. }
        | IrInst::LoadFieldF64 { .. }
        | IrInst::StoreFieldF64 { .. }
        | IrInst::LoadFieldRef { .. }
        | IrInst::StoreFieldRef { .. }
        | IrInst::SafepointPoll { .. } => true,
        IrInst::Rem { ty, .. } => ty.is_float(),
        _ => false,
    }
}

fn terminator_successors(term: &Terminator) -> Vec<forge_ir::BlockId> {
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

#[allow(clippy::too_many_lines)]
pub(crate) const fn inst_dst(inst: &IrInst) -> Option<ValueId> {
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
pub(crate) fn visit_inst_uses(inst: &IrInst, mut f: impl FnMut(ValueId)) {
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
            bounds_proven,
            ..
        }
        | IrInst::FastLoadArrayElemI64 {
            array,
            data_ptr,
            len,
            index,
            bounds_proven,
            ..
        }
        | IrInst::FastLoadArrayElemU8 {
            array,
            data_ptr,
            len,
            index,
            bounds_proven,
            ..
        }
        | IrInst::FastLoadArrayElemU16 {
            array,
            data_ptr,
            len,
            index,
            bounds_proven,
            ..
        }
        | IrInst::FastLoadStringChar {
            string: array,
            data_ptr,
            len,
            index,
            bounds_proven,
            ..
        }
        | IrInst::FastLoadArrayElemF32 {
            array,
            data_ptr,
            len,
            index,
            bounds_proven,
            ..
        }
        | IrInst::FastLoadArrayElemF64 {
            array,
            data_ptr,
            len,
            index,
            bounds_proven,
            ..
        } => {
            f(*array);
            f(*data_ptr);
            if !*bounds_proven {
                f(*len);
            }
            f(*index);
        }
        IrInst::FastStoreArrayElemI32 {
            array,
            data_ptr,
            len,
            index,
            value,
            bounds_proven,
        }
        | IrInst::FastStoreArrayElemI64 {
            array,
            data_ptr,
            len,
            index,
            value,
            bounds_proven,
        }
        | IrInst::FastStoreArrayElemU8 {
            array,
            data_ptr,
            len,
            index,
            value,
            bounds_proven,
        }
        | IrInst::FastStoreArrayElemU16 {
            array,
            data_ptr,
            len,
            index,
            value,
            bounds_proven,
        }
        | IrInst::FastStoreArrayElemF32 {
            array,
            data_ptr,
            len,
            index,
            value,
            bounds_proven,
        }
        | IrInst::FastStoreArrayElemF64 {
            array,
            data_ptr,
            len,
            index,
            value,
            bounds_proven,
        } => {
            f(*array);
            f(*data_ptr);
            if !*bounds_proven {
                f(*len);
            }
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

pub(crate) fn visit_terminator_uses(term: &Terminator, mut f: impl FnMut(ValueId)) {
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
