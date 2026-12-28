//! Tier 2 optimizing Windows x64 compiler translating `forge-ir` modules through
//! [`forge_ir::optimize_module`] and [`crate::regalloc::allocate_registers`] into direct
//! register-to-register x86-64 machine code, PE32+ `UNWIND_INFO` descriptors, and precise
//! GC stack maps.
//!
//! Strictly `#![forbid(unsafe_code)]` and `#![deny(missing_docs)]`.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use core::mem::offset_of;
use std::collections::BTreeMap;

use forge_foundation::{ForgeError, Result};
use forge_ir::{
    BasicBlock, CheckedBinOpKind, CondBranchKind, IrFunction, IrInst, IrModule, IrType, OptStats,
    Terminator, ValueId, optimize_module,
};
use forge_windows::{UnwindFunctionEntry, UnwindRegionSpec};

use crate::compiler::{
    CompiledCodeArtifact, FloatCmpKind, GcStackMap, GcStackMapEntry, OptLevel,
    RuntimeCodegenBindings, TRAP_ARGUMENT, TRAP_ARITHMETIC_OVERFLOW, TRAP_DIVIDE_BY_ZERO,
    TRAP_HELPER_ERROR, TRAP_INDEX_OUT_OF_RANGE, TRAP_NULL_REFERENCE, TRAP_STEP_BUDGET_EXHAUSTED,
    emit_bit_log2, emit_clamp_int_regs, emit_entry_thunk_if_needed, emit_float_abs,
    emit_float_cmp_setcc, emit_float_cond_br, emit_float_minmax, emit_float_neg, emit_float_round,
    emit_float_to_i32, emit_float_to_i64, emit_float_to_u32, emit_float_to_u64, emit_int_sign,
    emit_leading_zero_count, emit_load_xmm_slot, emit_popcount, emit_store_xmm_slot,
    emit_trailing_zero_count, emit_u64_to_f64,
};
use crate::regalloc::{
    RegAllocPlan, SlotLocation, ValueLocation, allocate_registers, inst_dst, visit_inst_uses,
    visit_terminator_uses,
};
use crate::trampoline::JitHelperTable;
use crate::unwind::{UnwindInfoBuilder, UnwindOp};
use crate::x64::{Assembler, Cond, Label, Reg, Xmm};

/// Compiles `module` at [`OptLevel::Tier2Optimizing`]: runs multi-pass SSA IR optimization,
/// performs linear-scan & loop-weighted register allocation, and emits direct
/// register-to-register x86-64 machine code with exact PE32+ `UNWIND_INFO` entries.
pub(crate) fn compile_module_tier2(
    module: &IrModule,
    bindings: RuntimeCodegenBindings,
) -> Result<CompiledCodeArtifact> {
    let mut optimized = module.clone();
    let opt_stats: OptStats = optimize_module(&mut optimized)?;

    let mut asm = Assembler::new();
    let fn_labels: Vec<Label> = (0..optimized.functions.len())
        .map(|_| asm.create_label())
        .collect();

    let mut function_offsets = Vec::with_capacity(optimized.functions.len());
    let mut unwind_entries = Vec::with_capacity(optimized.functions.len());
    let mut stack_maps = Vec::with_capacity(optimized.functions.len());
    let mut total_registers_allocated = 0usize;

    for (fn_idx, func) in optimized.functions.iter().enumerate() {
        while !asm.offset().is_multiple_of(16) {
            asm.nop();
        }
        let begin_offset = asm.offset();
        function_offsets.push(begin_offset);
        asm.bind_label(fn_labels[fn_idx])?;

        let (unwind_info, entries, regs_used) =
            emit_function_tier2(&mut asm, func, &fn_labels, bindings, begin_offset)?;
        total_registers_allocated += regs_used;
        let end_offset = asm.offset();

        let begin_u32 = u32::try_from(begin_offset)
            .map_err(|_| ForgeError::runtime(770, "function begin_offset exceeds u32::MAX"))?;
        let end_u32 = u32::try_from(end_offset)
            .map_err(|_| ForgeError::runtime(770, "function end_offset exceeds u32::MAX"))?;

        unwind_entries.push(UnwindFunctionEntry {
            begin_offset: begin_u32,
            end_offset: end_u32,
            unwind_info,
        });
        stack_maps.push(GcStackMap {
            function_name: func.name.clone(),
            begin_offset,
            end_offset,
            entries,
        });
    }

    let entry_thunk_offset = emit_entry_thunk_if_needed(
        &mut asm,
        &optimized.functions[optimized.entry_index],
        fn_labels[optimized.entry_index],
        &mut unwind_entries,
    )?;

    let machine_code = asm.finish()?;
    Ok(CompiledCodeArtifact {
        machine_code,
        function_offsets,
        entry_thunk_offset,
        unwind_spec: UnwindRegionSpec::new(unwind_entries),
        stack_maps,
        opt_level: OptLevel::Tier2Optimizing,
        opt_stats,
        registers_allocated: total_registers_allocated,
    })
}

/// Compact Tier 2 stack frame layout allocating `[RBP - disp]` slots only for spilled
/// scalars, GC references, optional spilled `ctx_ptr`, safepoint root buffers, and
/// 16-byte-aligned `[RSP + xmm_save_base + 16*i]` slots for non-volatile XMM registers.
struct Tier2FrameLayout {
    param_disps: Vec<Option<i32>>,
    local_disps: Vec<Option<i32>>,
    value_disps: Vec<Option<i32>>,
    ctx_disp: Option<i32>,
    roots_buf_base_disp: Option<i32>,
    xmm_save_base: u32,
    frame_size: u32,
}

impl Tier2FrameLayout {
    #[allow(clippy::too_many_lines)]
    fn compute(
        func: &IrFunction,
        plan: &RegAllocPlan,
        needs_runtime_ctx: bool,
        has_ctx_slot: bool,
    ) -> Result<Self> {
        let gc_param_count = func.params.iter().filter(|t| t.is_gc_ref()).count();
        let gc_local_count = func.locals.iter().filter(|t| t.is_gc_ref()).count();
        let gc_value_count = func.value_types.iter().filter(|t| t.is_gc_ref()).count();
        let total_gc_slots = gc_param_count
            .saturating_add(gc_local_count)
            .saturating_add(gc_value_count);

        let mut max_call_args: usize = 0;
        let mut has_call = false;
        let mut has_helper_call = false;
        let mut max_safepoint_roots: usize = 0;
        for block in &func.blocks {
            for inst in &block.instructions {
                match inst {
                    IrInst::Call { args, .. } => {
                        has_call = true;
                        max_call_args = max_call_args.max(args.len());
                        if total_gc_slots > 0 {
                            has_helper_call = true;
                            max_safepoint_roots = max_safepoint_roots.max(total_gc_slots);
                        }
                    }
                    IrInst::LoadStaticI32 { .. }
                    | IrInst::StoreStaticI32 { .. }
                    | IrInst::LoadStaticI64 { .. }
                    | IrInst::StoreStaticI64 { .. }
                    | IrInst::LoadStaticF32 { .. }
                    | IrInst::StoreStaticF32 { .. }
                    | IrInst::LoadStaticF64 { .. }
                    | IrInst::StoreStaticF64 { .. }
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
                    | IrInst::LoadFieldI32 { .. }
                    | IrInst::StoreFieldI32 { .. }
                    | IrInst::LoadFieldF32 { .. }
                    | IrInst::StoreFieldF32 { .. }
                    | IrInst::LoadFieldF64 { .. }
                    | IrInst::StoreFieldF64 { .. }
                    | IrInst::LoadFieldRef { .. }
                    | IrInst::StoreFieldRef { .. } => {
                        has_helper_call = true;
                    }
                    IrInst::Rem { ty, .. } if ty.is_float() => {
                        has_helper_call = true;
                    }
                    IrInst::AllocArrayI32 { .. }
                    | IrInst::AllocArrayF32 { .. }
                    | IrInst::AllocArrayF64 { .. } => {
                        has_helper_call = true;
                        max_safepoint_roots = max_safepoint_roots.max(total_gc_slots);
                    }
                    IrInst::AllocArrayI64 { .. }
                    | IrInst::AllocArrayU8 { .. }
                    | IrInst::AllocArrayU16 { .. }
                    | IrInst::AllocInstance { .. } => {
                        has_helper_call = true;
                        max_call_args = max_call_args.max(5);
                        max_safepoint_roots = max_safepoint_roots.max(total_gc_slots);
                    }
                    IrInst::SafepointPoll { live_gc_slots, .. } => {
                        has_helper_call = true;
                        max_safepoint_roots =
                            max_safepoint_roots.max(live_gc_slots.len().max(total_gc_slots));
                    }
                    _ => {}
                }
            }
        }

        // Track which params/locals are actually referenced (plus all GC_REF slots).
        let mut param_used = vec![false; func.params.len()];
        let mut local_used = vec![false; func.locals.len()];
        for (i, ty) in func.params.iter().enumerate() {
            if ty.is_gc_ref() {
                param_used[i] = true;
            }
        }
        for (i, ty) in func.locals.iter().enumerate() {
            if ty.is_gc_ref() {
                local_used[i] = true;
            }
        }
        for block in &func.blocks {
            for inst in &block.instructions {
                match *inst {
                    IrInst::LoadArg { index, .. } | IrInst::StoreArg { index, .. } => {
                        param_used[usize::from(index)] = true;
                    }
                    IrInst::LoadLocal { index, .. } | IrInst::StoreLocal { index, .. } => {
                        local_used[usize::from(index)] = true;
                    }
                    IrInst::Safepoint {
                        ref live_gc_slots, ..
                    }
                    | IrInst::SafepointPoll {
                        ref live_gc_slots, ..
                    } => {
                        for &s in live_gc_slots {
                            local_used[usize::from(s)] = true;
                        }
                    }
                    _ => {}
                }
            }
        }

        let mut next_slot = 0usize;
        let mut alloc_slot = || -> Result<i32> {
            let disp = slot_disp(next_slot)?;
            next_slot = next_slot
                .checked_add(1)
                .ok_or_else(|| ForgeError::runtime(771, "JIT stack frame slot count overflow"))?;
            Ok(disp)
        };

        let mut param_disps = vec![None; func.params.len()];
        for (idx, &loc) in plan.param_locs.iter().enumerate() {
            if matches!(loc, SlotLocation::Stack) && param_used[idx] {
                param_disps[idx] = Some(alloc_slot()?);
            }
        }

        let mut local_disps = vec![None; func.locals.len()];
        for (idx, &loc) in plan.local_locs.iter().enumerate() {
            if matches!(loc, SlotLocation::Stack) && local_used[idx] {
                local_disps[idx] = Some(alloc_slot()?);
            }
        }

        let mut value_disps = vec![None; func.value_types.len()];
        for (idx, &loc) in plan.value_locs.iter().enumerate() {
            if matches!(loc, ValueLocation::Stack) {
                value_disps[idx] = Some(alloc_slot()?);
            }
        }

        let ctx_disp = if needs_runtime_ctx && plan.ctx_reg.is_none() && has_ctx_slot {
            Some(alloc_slot()?)
        } else {
            None
        };

        let roots_buf_base_disp = if max_safepoint_roots > 0 {
            let lowest_slot = next_slot
                .checked_add(max_safepoint_roots)
                .and_then(|n| n.checked_sub(1))
                .ok_or_else(|| ForgeError::runtime(771, "JIT safepoint roots slot overflow"))?;
            next_slot = next_slot
                .checked_add(max_safepoint_roots)
                .ok_or_else(|| ForgeError::runtime(771, "JIT stack frame slot count overflow"))?;
            Some(slot_disp(lowest_slot)?)
        } else {
            None
        };

        let slot_bytes = next_slot
            .checked_mul(8)
            .ok_or_else(|| ForgeError::runtime(771, "JIT stack frame byte size overflow"))?;

        let outgoing_bytes = if has_call || has_helper_call {
            let extra_stack_args = max_call_args.saturating_sub(4);
            32usize.saturating_add(extra_stack_args.saturating_mul(8))
        } else {
            0
        };

        let xmm_count = plan.used_nonvolatile_xmm.len();
        let xmm_save_base_usize = if xmm_count > 0 {
            outgoing_bytes.saturating_add(15) & !15
        } else {
            0
        };
        let lower_area_bytes = if xmm_count > 0 {
            xmm_save_base_usize.saturating_add(xmm_count.saturating_mul(16))
        } else {
            outgoing_bytes
        };

        let raw_size = slot_bytes.saturating_add(lower_area_bytes);

        // Compute exact 16-byte aligned frame size given `num_pushed = used_nonvolatile.len() + 1`
        // (including `push rbp`). Entry RSP ≡ 8 (mod 16).
        let num_pushed = plan.used_nonvolatile.len() + 1;
        let aligned = if num_pushed % 2 == 1 {
            // After odd number of pushes, RSP ≡ 0 (mod 16); frame_size must be a multiple of 16.
            raw_size.saturating_add(15) & !15
        } else {
            // After even number of pushes, RSP ≡ 8 (mod 16); frame_size must be 16k + 8 (>= 8).
            (raw_size.saturating_add(7) & !15).saturating_add(8)
        };

        let xmm_save_base = u32::try_from(xmm_save_base_usize)
            .map_err(|_| ForgeError::runtime(772, "JIT XMM save offset exceeds u32::MAX"))?;
        let frame_size = u32::try_from(aligned)
            .map_err(|_| ForgeError::runtime(772, "JIT stack frame size exceeds u32::MAX"))?;

        Ok(Self {
            param_disps,
            local_disps,
            value_disps,
            ctx_disp,
            roots_buf_base_disp,
            xmm_save_base,
            frame_size,
        })
    }

    fn param_disp(&self, index: u16) -> Result<i32> {
        self.param_disps
            .get(usize::from(index))
            .copied()
            .flatten()
            .ok_or_else(|| {
                ForgeError::runtime(773, format!("missing stack slot for param {index}"))
            })
    }

    fn local_disp(&self, index: u16) -> Result<i32> {
        self.local_disps
            .get(usize::from(index))
            .copied()
            .flatten()
            .ok_or_else(|| {
                ForgeError::runtime(773, format!("missing stack slot for local {index}"))
            })
    }

    fn value_disp(&self, val: ValueId) -> Result<i32> {
        self.value_disps
            .get(val.0 as usize)
            .copied()
            .flatten()
            .ok_or_else(|| ForgeError::runtime(773, format!("missing stack slot for value {val}")))
    }

    fn roots_buf_base(&self) -> Result<i32> {
        self.roots_buf_base_disp.ok_or_else(|| {
            ForgeError::runtime(773, "safepoint roots buffer requested with zero capacity")
        })
    }

    fn roots_buf_elem_disp(&self, elem_idx: usize) -> Result<i32> {
        let base = self.roots_buf_base()?;
        let byte_off = elem_idx
            .checked_mul(8)
            .and_then(|b| i32::try_from(b).ok())
            .ok_or_else(|| ForgeError::runtime(773, "safepoint root buffer offset overflow"))?;
        base.checked_add(byte_off)
            .ok_or_else(|| ForgeError::runtime(773, "safepoint root buffer displacement overflow"))
    }
}

fn slot_disp(zero_based_slot: usize) -> Result<i32> {
    let bytes = zero_based_slot
        .checked_add(1)
        .and_then(|n| n.checked_mul(8))
        .ok_or_else(|| ForgeError::runtime(773, "stack slot displacement overflow"))?;
    let disp = i32::try_from(bytes)
        .map_err(|_| ForgeError::runtime(773, "stack slot displacement exceeds i32::MAX"))?;
    Ok(-disp)
}

fn function_needs_runtime_ctx(func: &IrFunction) -> bool {
    for block in &func.blocks {
        for inst in &block.instructions {
            match inst {
                IrInst::LoadStaticI32 { .. }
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
                | IrInst::SafepointPoll { .. }
                | IrInst::Call { .. } => return true,
                _ => {}
            }
        }
    }
    false
}

fn compute_value_use_counts(func: &IrFunction) -> Vec<usize> {
    let mut counts = vec![0usize; func.value_types.len()];
    for block in &func.blocks {
        for inst in &block.instructions {
            visit_inst_uses(inst, |v| {
                if let Some(c) = counts.get_mut(v.0 as usize) {
                    *c += 1;
                }
            });
        }
        visit_terminator_uses(&block.terminator, |v| {
            if let Some(c) = counts.get_mut(v.0 as usize) {
                *c += 1;
            }
        });
    }
    counts
}

struct OptEmitter<'a> {
    asm: &'a mut Assembler,
    plan: &'a RegAllocPlan,
    layout: &'a Tier2FrameLayout,
    bindings: RuntimeCodegenBindings,
}

impl OptEmitter<'_> {
    fn const_i32_imm(&self, val: ValueId) -> Option<i32> {
        match self.plan.value_locs[val.0 as usize] {
            ValueLocation::InlineConstI32(c) => Some(c),
            ValueLocation::InlineConstI64(c) => i32::try_from(c).ok(),
            _ => None,
        }
    }

    fn const_shift_imm(&self, val: ValueId) -> Option<u8> {
        match self.plan.value_locs[val.0 as usize] {
            ValueLocation::InlineConstI32(c) => Some(c.to_le_bytes()[0]),
            ValueLocation::InlineConstI64(c) => Some(c.to_le_bytes()[0]),
            _ => None,
        }
    }

    fn load_val(&mut self, dst: Reg, val: ValueId, ty: IrType) -> Result<()> {
        match self.plan.value_locs[val.0 as usize] {
            ValueLocation::Reg(r) | ValueLocation::Alias(r) => {
                if r != dst {
                    emit_mov_rr(self.asm, dst, r, ty);
                }
            }
            ValueLocation::InlineConstI32(c) => {
                if c == 0 {
                    self.asm.xor_rr32(dst, dst);
                } else {
                    self.asm.mov_ri32(dst, c);
                }
            }
            ValueLocation::InlineConstI64(c) => {
                if c == 0 {
                    self.asm.xor_rr32(dst, dst);
                } else if let Ok(u32_val) = u32::try_from(c) {
                    self.asm.mov_ri32(dst, u32_val.cast_signed());
                } else {
                    self.asm.mov_ri64(dst, c);
                }
            }
            ValueLocation::Stack => {
                let disp = self.layout.value_disp(val)?;
                emit_load_slot(self.asm, dst, disp, ty);
            }
            ValueLocation::Xmm(_)
            | ValueLocation::AliasXmm(_)
            | ValueLocation::InlineConstF32(_)
            | ValueLocation::InlineConstF64(_) => {
                return Err(ForgeError::runtime(
                    773,
                    format!("attempted integer load of float value {val}"),
                ));
            }
        }
        Ok(())
    }

    fn store_val(&mut self, val: ValueId, src: Reg, ty: IrType) -> Result<()> {
        match self.plan.value_locs[val.0 as usize] {
            ValueLocation::Reg(r) => {
                if r != src {
                    emit_mov_rr(self.asm, r, src, ty);
                }
            }
            ValueLocation::Stack => {
                let disp = self.layout.value_disp(val)?;
                self.asm.mov_mr64(Reg::Rbp, disp, src);
            }
            ValueLocation::Alias(_)
            | ValueLocation::InlineConstI32(_)
            | ValueLocation::InlineConstI64(_)
            | ValueLocation::Xmm(_)
            | ValueLocation::AliasXmm(_)
            | ValueLocation::InlineConstF32(_)
            | ValueLocation::InlineConstF64(_) => {}
        }
        Ok(())
    }

    fn load_xmm(&mut self, dst: Xmm, val: ValueId, ty: IrType) -> Result<()> {
        match self.plan.value_locs[val.0 as usize] {
            ValueLocation::Xmm(x) | ValueLocation::AliasXmm(x) => {
                if x != dst {
                    emit_mov_xmm(self.asm, dst, x, ty);
                }
            }
            ValueLocation::InlineConstF32(bits) => {
                if bits == 0 {
                    self.asm.pxor(dst, dst);
                } else {
                    self.asm.mov_ri32(Reg::Rax, bits.cast_signed());
                    self.asm.movd_xmm_gpr(dst, Reg::Rax);
                }
            }
            ValueLocation::InlineConstF64(bits) => {
                if bits == 0 {
                    self.asm.pxor(dst, dst);
                } else {
                    self.asm.mov_ri64(Reg::Rax, bits.cast_signed());
                    self.asm.movq_xmm_gpr(dst, Reg::Rax);
                }
            }
            ValueLocation::Stack => {
                let disp = self.layout.value_disp(val)?;
                emit_load_xmm_slot(self.asm, dst, disp, ty);
            }
            ValueLocation::Reg(_)
            | ValueLocation::Alias(_)
            | ValueLocation::InlineConstI32(_)
            | ValueLocation::InlineConstI64(_) => {
                return Err(ForgeError::runtime(
                    773,
                    format!("attempted float load of integer value {val}"),
                ));
            }
        }
        Ok(())
    }

    fn store_xmm(&mut self, val: ValueId, src: Xmm, ty: IrType) -> Result<()> {
        match self.plan.value_locs[val.0 as usize] {
            ValueLocation::Xmm(x) => {
                if x != src {
                    emit_mov_xmm(self.asm, x, src, ty);
                }
            }
            ValueLocation::Stack => {
                let disp = self.layout.value_disp(val)?;
                emit_store_xmm_slot(self.asm, disp, src, ty);
            }
            ValueLocation::AliasXmm(_)
            | ValueLocation::InlineConstF32(_)
            | ValueLocation::InlineConstF64(_)
            | ValueLocation::Reg(_)
            | ValueLocation::Alias(_)
            | ValueLocation::InlineConstI32(_)
            | ValueLocation::InlineConstI64(_) => {}
        }
        Ok(())
    }

    fn emit_binary_float(
        &mut self,
        dst: ValueId,
        lhs: ValueId,
        rhs: ValueId,
        ty: IrType,
        op: BinFloatOp,
        fused_target: Option<Xmm>,
    ) -> Result<()> {
        let is_f64 = ty == IrType::F64;
        let target = fused_target
            .or_else(|| self.plan.value_xmm(dst))
            .unwrap_or(Xmm::Xmm0);
        let lhs_x = self.plan.value_xmm(lhs);
        let rhs_x = self.plan.value_xmm(rhs);

        if lhs_x == Some(target) {
            if let Some(rx) = rhs_x {
                emit_float_op(self.asm, op, is_f64, target, rx);
            } else {
                self.load_xmm(Xmm::Xmm1, rhs, ty)?;
                emit_float_op(self.asm, op, is_f64, target, Xmm::Xmm1);
            }
        } else if op.is_commutative() && rhs_x == Some(target) {
            if let Some(lx) = lhs_x {
                emit_float_op(self.asm, op, is_f64, target, lx);
            } else {
                self.load_xmm(Xmm::Xmm1, lhs, ty)?;
                emit_float_op(self.asm, op, is_f64, target, Xmm::Xmm1);
            }
        } else if !op.is_commutative() && rhs_x == Some(target) {
            // Non-commutative (Sub/Div) where rhs occupies target: compute via Xmm0.
            self.load_xmm(Xmm::Xmm0, lhs, ty)?;
            emit_float_op(self.asm, op, is_f64, Xmm::Xmm0, target);
            emit_mov_xmm(self.asm, target, Xmm::Xmm0, ty);
        } else {
            self.load_xmm(target, lhs, ty)?;
            if let Some(rx) = rhs_x {
                emit_float_op(self.asm, op, is_f64, target, rx);
            } else {
                self.load_xmm(Xmm::Xmm1, rhs, ty)?;
                emit_float_op(self.asm, op, is_f64, target, Xmm::Xmm1);
            }
        }

        if fused_target.is_none() && self.plan.value_xmm(dst).is_none() {
            self.store_xmm(dst, target, ty)?;
        }
        Ok(())
    }

    /// Loads the active `JitRuntimeContext` pointer into `dst` (or zeroes `dst` if unbound).
    fn load_ctx_ptr(&mut self, dst: Reg) {
        if let Some(ctx_r) = self.plan.ctx_reg {
            if dst != ctx_r {
                self.asm.mov_rr64(dst, ctx_r);
            }
        } else if let Some(disp) = self.layout.ctx_disp {
            self.asm.mov_rm64(dst, Reg::Rbp, disp);
        } else {
            self.asm.xor_rr32(dst, dst);
        }
    }

    /// Guards that both `JitRuntimeContext` and `JitHelperTable` are bound before calling a
    /// required runtime helper, branching to `trap_label` otherwise.
    fn emit_guard_runtime_context(&mut self, trap_label: Label) {
        if self.bindings.helper_table == 0 {
            self.asm.jmp(trap_label);
            return;
        }
        if let Some(ctx_r) = self.plan.ctx_reg {
            self.asm.test_rr64(ctx_r, ctx_r);
            self.asm.jcc(Cond::E, trap_label);
        } else if let Some(disp) = self.layout.ctx_disp {
            self.asm.mov_rm64(Reg::Rax, Reg::Rbp, disp);
            self.asm.test_rr64(Reg::Rax, Reg::Rax);
            self.asm.jcc(Cond::E, trap_label);
        } else {
            self.asm.jmp(trap_label);
        }
    }

    /// Loads helper function pointer at `field_offset` in `JitHelperTable` into `RAX` and
    /// invokes `call rax`.
    fn call_helper(&mut self, field_offset: i32) {
        self.asm
            .mov_ri64(Reg::Rax, (self.bindings.helper_table as u64).cast_signed());
        self.asm.mov_rm64(Reg::Rax, Reg::Rax, field_offset);
        self.asm.call_reg(Reg::Rax);
    }

    /// Emits a binary ALU op (`Add`, `Sub`, `Mul`, `And`, `Or`, `Xor`) directly in registers
    /// with immediate folding and optional destination fusion (`fused_target`).
    #[allow(clippy::too_many_lines)]
    fn emit_binary_alu(
        &mut self,
        dst: ValueId,
        lhs: ValueId,
        rhs: ValueId,
        ty: IrType,
        op: BinAluOp,
        fused_target: Option<Reg>,
    ) -> Result<()> {
        let wide = ty.is_64_bit();
        let target = fused_target
            .or_else(|| self.plan.value_reg(dst))
            .unwrap_or(Reg::Rax);
        let lhs_reg = self.plan.value_reg(lhs);
        let rhs_reg = self.plan.value_reg(rhs);
        let lhs_imm = self.const_i32_imm(lhs);
        let rhs_imm = self.const_i32_imm(rhs);

        // Special compact 3-operand `imul target, src, imm32` when multiplying by imm32!
        if matches!(op, BinAluOp::Mul) {
            if let (Some(src_r), Some(imm)) = (lhs_reg, rhs_imm) {
                if wide {
                    self.asm.imul_rri64(target, src_r, imm);
                } else {
                    self.asm.imul_rri32(target, src_r, imm);
                }
                if fused_target.is_none() && self.plan.value_reg(dst).is_none() {
                    self.store_val(dst, target, ty)?;
                }
                return Ok(());
            }
            if let (Some(imm), Some(src_r)) = (lhs_imm, rhs_reg) {
                if wide {
                    self.asm.imul_rri64(target, src_r, imm);
                } else {
                    self.asm.imul_rri32(target, src_r, imm);
                }
                if fused_target.is_none() && self.plan.value_reg(dst).is_none() {
                    self.store_val(dst, target, ty)?;
                }
                return Ok(());
            }
        }

        // Immediate RHS folding for Add, Sub, And, Or, Xor.
        if !matches!(op, BinAluOp::Mul)
            && let Some(imm) = rhs_imm
        {
            self.load_val(target, lhs, ty)?;
            emit_alu_ri(self.asm, op, wide, target, imm);
            if fused_target.is_none() && self.plan.value_reg(dst).is_none() {
                self.store_val(dst, target, ty)?;
            }
            return Ok(());
        }

        // Commutative immediate LHS folding for Add, And, Or, Xor.
        if op.is_commutative()
            && !matches!(op, BinAluOp::Mul)
            && let Some(imm) = lhs_imm
        {
            self.load_val(target, rhs, ty)?;
            emit_alu_ri(self.asm, op, wide, target, imm);
            if fused_target.is_none() && self.plan.value_reg(dst).is_none() {
                self.store_val(dst, target, ty)?;
            }
            return Ok(());
        }

        // Register-to-register path with careful anti-clobbering when `rhs` is in `target`.
        if lhs_reg == Some(target) {
            if let Some(r) = rhs_reg {
                emit_alu_rr(self.asm, op, wide, target, r);
            } else {
                self.load_val(Reg::Rcx, rhs, ty)?;
                emit_alu_rr(self.asm, op, wide, target, Reg::Rcx);
            }
        } else if op.is_commutative() && rhs_reg == Some(target) {
            if let Some(l) = lhs_reg {
                emit_alu_rr(self.asm, op, wide, target, l);
            } else {
                self.load_val(Reg::Rcx, lhs, ty)?;
                emit_alu_rr(self.asm, op, wide, target, Reg::Rcx);
            }
        } else if !op.is_commutative() && rhs_reg == Some(target) {
            // Non-commutative (Sub) where rhs currently occupies target: compute via RAX.
            self.load_val(Reg::Rax, lhs, ty)?;
            emit_alu_rr(self.asm, op, wide, Reg::Rax, target);
            emit_mov_rr(self.asm, target, Reg::Rax, ty);
        } else {
            self.load_val(target, lhs, ty)?;
            if let Some(r) = rhs_reg {
                emit_alu_rr(self.asm, op, wide, target, r);
            } else {
                self.load_val(Reg::Rcx, rhs, ty)?;
                emit_alu_rr(self.asm, op, wide, target, Reg::Rcx);
            }
        }

        if fused_target.is_none() && self.plan.value_reg(dst).is_none() {
            self.store_val(dst, target, ty)?;
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
enum BinAluOp {
    Add,
    Sub,
    Mul,
    And,
    Or,
    Xor,
}

impl BinAluOp {
    const fn is_commutative(self) -> bool {
        matches!(
            self,
            Self::Add | Self::Mul | Self::And | Self::Or | Self::Xor
        )
    }
}

#[derive(Clone, Copy)]
enum BinFloatOp {
    Add,
    Sub,
    Mul,
    Div,
}

impl BinFloatOp {
    const fn is_commutative(self) -> bool {
        matches!(self, Self::Add | Self::Mul)
    }
}

fn emit_mov_xmm(asm: &mut Assembler, dst: Xmm, src: Xmm, ty: IrType) {
    if ty == IrType::F64 {
        asm.movsd_rr(dst, src);
    } else {
        asm.movss_rr(dst, src);
    }
}

fn emit_float_op(asm: &mut Assembler, op: BinFloatOp, is_f64: bool, dst: Xmm, src: Xmm) {
    match (op, is_f64) {
        (BinFloatOp::Add, false) => asm.addss(dst, src),
        (BinFloatOp::Add, true) => asm.addsd(dst, src),
        (BinFloatOp::Sub, false) => asm.subss(dst, src),
        (BinFloatOp::Sub, true) => asm.subsd(dst, src),
        (BinFloatOp::Mul, false) => asm.mulss(dst, src),
        (BinFloatOp::Mul, true) => asm.mulsd(dst, src),
        (BinFloatOp::Div, false) => asm.divss(dst, src),
        (BinFloatOp::Div, true) => asm.divsd(dst, src),
    }
}

fn emit_mov_rr(asm: &mut Assembler, dst: Reg, src: Reg, ty: IrType) {
    if ty.is_64_bit() {
        asm.mov_rr64(dst, src);
    } else {
        asm.mov_rr32(dst, src);
    }
}

fn emit_alu_rr(asm: &mut Assembler, op: BinAluOp, wide: bool, dst: Reg, src: Reg) {
    match (op, wide) {
        (BinAluOp::Add, false) => asm.add_rr32(dst, src),
        (BinAluOp::Add, true) => asm.add_rr64(dst, src),
        (BinAluOp::Sub, false) => asm.sub_rr32(dst, src),
        (BinAluOp::Sub, true) => asm.sub_rr64(dst, src),
        (BinAluOp::Mul, false) => asm.imul_rr32(dst, src),
        (BinAluOp::Mul, true) => asm.imul_rr64(dst, src),
        (BinAluOp::And, false) => asm.and_rr32(dst, src),
        (BinAluOp::And, true) => asm.and_rr64(dst, src),
        (BinAluOp::Or, false) => asm.or_rr32(dst, src),
        (BinAluOp::Or, true) => asm.or_rr64(dst, src),
        (BinAluOp::Xor, false) => asm.xor_rr32(dst, src),
        (BinAluOp::Xor, true) => asm.xor_rr64(dst, src),
    }
}

fn emit_alu_ri(asm: &mut Assembler, op: BinAluOp, wide: bool, dst: Reg, imm: i32) {
    match (op, wide) {
        (BinAluOp::Add, false) => asm.add_ri32(dst, imm),
        (BinAluOp::Add, true) => asm.add_ri64(dst, imm),
        (BinAluOp::Sub, false) => asm.sub_ri32(dst, imm),
        (BinAluOp::Sub, true) => asm.sub_ri64(dst, imm),
        (BinAluOp::And, false) => asm.and_ri32(dst, imm),
        (BinAluOp::And, true) => asm.and_ri64(dst, imm),
        (BinAluOp::Or, false) => asm.or_ri32(dst, imm),
        (BinAluOp::Or, true) => asm.or_ri64(dst, imm),
        (BinAluOp::Xor, false) => asm.xor_ri32(dst, imm),
        (BinAluOp::Xor, true) => asm.xor_ri64(dst, imm),
        (BinAluOp::Mul, _) => unreachable!("Mul imm handled via imul_rri"),
    }
}

#[allow(clippy::too_many_lines, clippy::similar_names)]
fn emit_function_tier2(
    asm: &mut Assembler,
    func: &IrFunction,
    fn_labels: &[Label],
    bindings: RuntimeCodegenBindings,
    fn_begin_offset: usize,
) -> Result<(Vec<u8>, Vec<GcStackMapEntry>, usize)> {
    let needs_runtime_ctx = function_needs_runtime_ctx(func);
    let plan = allocate_registers(func, needs_runtime_ctx);
    let layout = Tier2FrameLayout::compute(func, &plan, needs_runtime_ctx, bindings.ctx_slot != 0)?;
    let use_counts = compute_value_use_counts(func);
    let trap_slot_addr = bindings.trap_slot;

    // --- Windows x64 SEH-compliant Prologue ---
    let uses_nonvol_xmm = !plan.used_nonvolatile_xmm.is_empty();
    let mut unwind = if uses_nonvol_xmm {
        UnwindInfoBuilder::new()
    } else {
        UnwindInfoBuilder::new().with_frame_register(Reg::Rbp, 0)?
    };

    for &reg in &plan.used_nonvolatile {
        asm.push(reg);
        let off = prolog_rel_u8(asm.offset() - fn_begin_offset)?;
        unwind.push_op(UnwindOp::PushNonVol {
            prolog_offset: off,
            reg,
        });
    }

    asm.push(Reg::Rbp);
    let off_push_rbp = prolog_rel_u8(asm.offset() - fn_begin_offset)?;
    unwind.push_op(UnwindOp::PushNonVol {
        prolog_offset: off_push_rbp,
        reg: Reg::Rbp,
    });

    if !uses_nonvol_xmm {
        asm.mov_rr64(Reg::Rbp, Reg::Rsp);
        let off_set_fp = prolog_rel_u8(asm.offset() - fn_begin_offset)?;
        unwind.push_op(UnwindOp::SetFpReg {
            prolog_offset: off_set_fp,
        });
    }

    if layout.frame_size > 0 {
        let frame_i32 = i32::try_from(layout.frame_size)
            .map_err(|_| ForgeError::runtime(774, "frame size exceeds i32::MAX"))?;
        asm.sub_ri64(Reg::Rsp, frame_i32);
        let off_alloc = prolog_rel_u8(asm.offset() - fn_begin_offset)?;
        unwind.push_op(UnwindOp::AllocStack {
            prolog_offset: off_alloc,
            size: layout.frame_size,
        });
    }

    if uses_nonvol_xmm {
        for (i, &xmm) in plan.used_nonvolatile_xmm.iter().enumerate() {
            let save_off_u32 = layout
                .xmm_save_base
                .checked_add(
                    u32::try_from(i.saturating_mul(16))
                        .map_err(|_| ForgeError::runtime(774, "XMM save offset overflow"))?,
                )
                .ok_or_else(|| ForgeError::runtime(774, "XMM save offset overflow"))?;
            let save_off_i32 = i32::try_from(save_off_u32)
                .map_err(|_| ForgeError::runtime(774, "XMM save offset exceeds i32::MAX"))?;
            asm.movaps_mr(Reg::Rsp, save_off_i32, xmm);
            let off_save = prolog_rel_u8(asm.offset() - fn_begin_offset)?;
            unwind.push_op(UnwindOp::SaveXmm128 {
                prolog_offset: off_save,
                xmm,
                offset: save_off_u32,
            });
        }
    }

    let prolog_size = prolog_rel_u8(asm.offset() - fn_begin_offset)?;
    let unwind_info = unwind.build(prolog_size)?;

    // When XMM registers are saved using RSP-relative `UWOP_SAVE_XMM128`, establish RBP
    // right after the prologue so all `[RBP - disp]` slots and `GcStackMap` offsets stay uniform.
    if uses_nonvol_xmm {
        let frame_i32 = i32::try_from(layout.frame_size)
            .map_err(|_| ForgeError::runtime(774, "frame size exceeds i32::MAX"))?;
        asm.lea_rm64(Reg::Rbp, Reg::Rsp, frame_i32);
    }

    // --- Home Win64 ABI incoming parameters directly into callee-saved registers or stack slots ---
    let win64_arg_regs = [Reg::Rcx, Reg::Rdx, Reg::R8, Reg::R9];
    let win64_xmm_regs = [Xmm::Xmm0, Xmm::Xmm1, Xmm::Xmm2, Xmm::Xmm3];
    let stack_arg_base = 8usize * (plan.used_nonvolatile.len() + 1) + 40;
    for (idx, &ty) in func.params.iter().enumerate() {
        match plan.param_locs[idx] {
            SlotLocation::Reg(dst_reg) => {
                if let Some(&src_reg) = win64_arg_regs.get(idx) {
                    emit_mov_rr(asm, dst_reg, src_reg, ty);
                } else {
                    let stack_off = i32::try_from(stack_arg_base + (idx - 4) * 8)
                        .map_err(|_| ForgeError::runtime(775, "stack arg offset overflow"))?;
                    emit_load_slot(asm, dst_reg, stack_off, ty);
                }
            }
            SlotLocation::Xmm(dst_xmm) => {
                if let Some(&src_xmm) = win64_xmm_regs.get(idx) {
                    emit_mov_xmm(asm, dst_xmm, src_xmm, ty);
                } else {
                    let stack_off = i32::try_from(stack_arg_base + (idx - 4) * 8)
                        .map_err(|_| ForgeError::runtime(775, "stack arg offset overflow"))?;
                    emit_load_xmm_slot(asm, dst_xmm, stack_off, ty);
                }
            }
            SlotLocation::Stack => {
                if let Some(dst_disp) = layout.param_disps[idx] {
                    if ty.is_float() {
                        if let Some(&src_xmm) = win64_xmm_regs.get(idx) {
                            emit_store_xmm_slot(asm, dst_disp, src_xmm, ty);
                        } else {
                            let stack_off =
                                i32::try_from(stack_arg_base + (idx - 4) * 8).map_err(|_| {
                                    ForgeError::runtime(775, "stack arg offset overflow")
                                })?;
                            asm.mov_rm64(Reg::Rax, Reg::Rbp, stack_off);
                            asm.mov_mr64(Reg::Rbp, dst_disp, Reg::Rax);
                        }
                    } else if let Some(&src_reg) = win64_arg_regs.get(idx) {
                        asm.mov_mr64(Reg::Rbp, dst_disp, src_reg);
                    } else {
                        let stack_off = i32::try_from(stack_arg_base + (idx - 4) * 8)
                            .map_err(|_| ForgeError::runtime(775, "stack arg offset overflow"))?;
                        asm.mov_rm64(Reg::Rax, Reg::Rbp, stack_off);
                        asm.mov_mr64(Reg::Rbp, dst_disp, Reg::Rax);
                    }
                }
            }
        }
    }

    // --- Load active JitRuntimeContext pointer once if this function uses helpers/safepoints ---
    if needs_runtime_ctx {
        if bindings.ctx_slot != 0 {
            if let Some(ctx_r) = plan.ctx_reg {
                asm.mov_ri64(ctx_r, (bindings.ctx_slot as u64).cast_signed());
                asm.mov_rm64(ctx_r, ctx_r, 0);
            } else if let Some(disp) = layout.ctx_disp {
                asm.mov_ri64(Reg::Rax, (bindings.ctx_slot as u64).cast_signed());
                asm.mov_rm64(Reg::Rax, Reg::Rax, 0);
                asm.mov_mr64(Reg::Rbp, disp, Reg::Rax);
            }
        } else if let Some(ctx_r) = plan.ctx_reg {
            asm.xor_rr32(ctx_r, ctx_r);
        }
    }

    // --- Zero-initialize locals (ECMA-335 initlocals) and GC-tracked SSA value slots ---
    let mut needs_zero_rax = false;
    for (idx, &loc) in plan.local_locs.iter().enumerate() {
        match loc {
            SlotLocation::Reg(r) => asm.xor_rr32(r, r),
            SlotLocation::Xmm(x) => asm.pxor(x, x),
            SlotLocation::Stack => {
                if layout.local_disps[idx].is_some() {
                    needs_zero_rax = true;
                }
            }
        }
    }
    if func.value_types.iter().any(|ty| ty.is_gc_ref()) {
        needs_zero_rax = true;
    }
    if needs_zero_rax {
        asm.xor_rr32(Reg::Rax, Reg::Rax);
        for (idx, &loc) in plan.local_locs.iter().enumerate() {
            if matches!(loc, SlotLocation::Stack)
                && let Some(disp) = layout.local_disps[idx]
            {
                asm.mov_mr64(Reg::Rbp, disp, Reg::Rax);
            }
        }
        for (v_idx, ty) in func.value_types.iter().enumerate() {
            if ty.is_gc_ref()
                && let Some(disp) = layout.value_disps[v_idx]
            {
                asm.mov_mr64(Reg::Rbp, disp, Reg::Rax);
            }
        }
    }

    // --- Labels and helper offsets ---
    let block_labels: Vec<Label> = (0..func.blocks.len()).map(|_| asm.create_label()).collect();
    let epilogue_label = asm.create_label();
    let trap_div_zero_label = asm.create_label();
    let trap_overflow_label = asm.create_label();
    let trap_null_ref_label = asm.create_label();
    let trap_index_oob_label = asm.create_label();
    let trap_argument_label = asm.create_label();
    let trap_helper_fault_label = asm.create_label();
    let trap_budget_label = asm.create_label();
    let mut needs_div_zero_stub = false;
    let mut needs_overflow_stub = false;
    let mut needs_null_ref_stub = false;
    let mut needs_index_oob_stub = false;
    let mut needs_argument_stub = false;
    let mut needs_helper_fault_stub = false;
    let mut needs_budget_stub = false;
    let mut null_or_oob_stubs: BTreeMap<u8, (Reg, Label)> = BTreeMap::new();
    let mut safepoint_entries = Vec::new();

    // Charge 1 step on Tier 2 function entry when unified `max_steps` budget is active (`F-05`).
    if needs_runtime_ctx && bindings.ctx_slot != 0 {
        needs_budget_stub = true;
        let skip_entry_budget = asm.create_label();
        if let Some(ctx_r) = plan.ctx_reg {
            asm.test_rr64(ctx_r, ctx_r);
            asm.jcc(Cond::E, skip_entry_budget);
            asm.mov_rm32(Reg::Rax, ctx_r, 4);
            asm.test_rr32(Reg::Rax, Reg::Rax);
            asm.jcc(Cond::E, skip_entry_budget);
            asm.mov_rm64(Reg::Rax, ctx_r, 8);
            asm.sub_ri64(Reg::Rax, 1);
            asm.mov_mr64(ctx_r, 8, Reg::Rax);
            asm.cmp_ri64(Reg::Rax, 0);
            asm.jcc(Cond::L, trap_budget_label);
        } else if let Some(disp) = layout.ctx_disp {
            asm.mov_rm64(Reg::Rcx, Reg::Rbp, disp);
            asm.test_rr64(Reg::Rcx, Reg::Rcx);
            asm.jcc(Cond::E, skip_entry_budget);
            asm.mov_rm32(Reg::Rax, Reg::Rcx, 4);
            asm.test_rr32(Reg::Rax, Reg::Rax);
            asm.jcc(Cond::E, skip_entry_budget);
            asm.mov_rm64(Reg::Rax, Reg::Rcx, 8);
            asm.sub_ri64(Reg::Rax, 1);
            asm.mov_mr64(Reg::Rcx, 8, Reg::Rax);
            asm.cmp_ri64(Reg::Rax, 0);
            asm.jcc(Cond::L, trap_budget_label);
        }
        asm.bind_label(skip_entry_budget)?;
    }

    let helper_load_static_off = helper_offset(offset_of!(JitHelperTable, load_static_i64))?;
    let helper_store_static_off = helper_offset(offset_of!(JitHelperTable, store_static_i64))?;
    let helper_safepoint_off = helper_offset(offset_of!(JitHelperTable, safepoint_poll))?;
    let helper_push_roots_off = helper_offset(offset_of!(JitHelperTable, push_roots))?;
    let helper_pop_roots_off = helper_offset(offset_of!(JitHelperTable, pop_roots))?;
    let helper_alloc_array_off = helper_offset(offset_of!(JitHelperTable, alloc_array_i32))?;
    let helper_alloc_array_f32_off = helper_offset(offset_of!(JitHelperTable, alloc_array_f32))?;
    let helper_alloc_array_f64_off = helper_offset(offset_of!(JitHelperTable, alloc_array_f64))?;
    let helper_array_len_off = helper_offset(offset_of!(JitHelperTable, array_len))?;
    let helper_array_load_off = helper_offset(offset_of!(JitHelperTable, array_load_i32))?;
    let helper_array_store_off = helper_offset(offset_of!(JitHelperTable, array_store_i32))?;
    let helper_array_load_f32_off = helper_offset(offset_of!(JitHelperTable, array_load_f32))?;
    let helper_array_store_f32_off = helper_offset(offset_of!(JitHelperTable, array_store_f32))?;
    let helper_array_load_f64_off = helper_offset(offset_of!(JitHelperTable, array_load_f64))?;
    let helper_array_store_f64_off = helper_offset(offset_of!(JitHelperTable, array_store_f64))?;
    let helper_alloc_instance_off = helper_offset(offset_of!(JitHelperTable, alloc_instance))?;
    let helper_load_field_i32_off = helper_offset(offset_of!(JitHelperTable, load_field_i32))?;
    let helper_store_field_i32_off = helper_offset(offset_of!(JitHelperTable, store_field_i32))?;
    let helper_load_field_f32_off = helper_offset(offset_of!(JitHelperTable, load_field_f32))?;
    let helper_store_field_f32_off = helper_offset(offset_of!(JitHelperTable, store_field_f32))?;
    let helper_load_field_f64_off = helper_offset(offset_of!(JitHelperTable, load_field_f64))?;
    let helper_store_field_f64_off = helper_offset(offset_of!(JitHelperTable, store_field_f64))?;
    let helper_load_field_ref_off = helper_offset(offset_of!(JitHelperTable, load_field_ref))?;
    let helper_store_field_ref_off = helper_offset(offset_of!(JitHelperTable, store_field_ref))?;
    let helper_frem_f32_off = helper_offset(offset_of!(JitHelperTable, frem_f32))?;
    let helper_frem_f64_off = helper_offset(offset_of!(JitHelperTable, frem_f64))?;
    let helper_resolve_array_view_off =
        helper_offset(offset_of!(JitHelperTable, resolve_array_view))?;

    let mut emitter = OptEmitter {
        asm,
        plan: &plan,
        layout: &layout,
        bindings,
    };

    for (b_idx, block) in func.blocks.iter().enumerate() {
        emitter.asm.bind_label(block_labels[b_idx])?;

        let mut inst_idx = 0usize;
        while inst_idx < block.instructions.len() {
            let inst = &block.instructions[inst_idx];

            // Peephole fusion: if this pure op defines a single-use scalar SSA value whose
            // sole consumer is the immediately following `StoreLocal`/`StoreArg` into a
            // register-allocated slot, target that slot's register directly!
            let fused_target = detect_fused_store_target(
                inst,
                block.instructions.get(inst_idx + 1),
                &use_counts,
                &plan,
            );
            let fused_xmm_target = detect_fused_xmm_store_target(
                inst,
                block.instructions.get(inst_idx + 1),
                &use_counts,
                &plan,
            );
            let mut consumed_next = false;

            match *inst {
                IrInst::ConstI32 { dst, value } => {
                    if !matches!(
                        plan.value_locs[dst.0 as usize],
                        ValueLocation::InlineConstI32(_)
                    ) {
                        let target = plan.value_reg(dst).unwrap_or(Reg::Rax);
                        if value == 0 {
                            emitter.asm.xor_rr32(target, target);
                        } else {
                            emitter.asm.mov_ri32(target, value);
                        }
                        if plan.value_reg(dst).is_none() {
                            emitter.store_val(dst, target, IrType::I32)?;
                        }
                    }
                }
                IrInst::ConstI64 { dst, value } => {
                    if !matches!(
                        plan.value_locs[dst.0 as usize],
                        ValueLocation::InlineConstI64(_)
                    ) {
                        let target = plan.value_reg(dst).unwrap_or(Reg::Rax);
                        if value == 0 {
                            emitter.asm.xor_rr32(target, target);
                        } else {
                            emitter.asm.mov_ri64(target, value);
                        }
                        if plan.value_reg(dst).is_none() {
                            emitter.store_val(dst, target, IrType::I64)?;
                        }
                    }
                }
                IrInst::ConstF32 { dst, bits } => {
                    if !matches!(
                        plan.value_locs[dst.0 as usize],
                        ValueLocation::InlineConstF32(_)
                    ) {
                        let target = plan.value_xmm(dst).unwrap_or(Xmm::Xmm0);
                        if bits == 0 {
                            emitter.asm.pxor(target, target);
                        } else {
                            emitter.asm.mov_ri32(Reg::Rax, bits.cast_signed());
                            emitter.asm.movd_xmm_gpr(target, Reg::Rax);
                        }
                        if plan.value_xmm(dst).is_none() {
                            emitter.store_xmm(dst, target, IrType::F32)?;
                        }
                    }
                }
                IrInst::ConstF64 { dst, bits } => {
                    if !matches!(
                        plan.value_locs[dst.0 as usize],
                        ValueLocation::InlineConstF64(_)
                    ) {
                        let target = plan.value_xmm(dst).unwrap_or(Xmm::Xmm0);
                        if bits == 0 {
                            emitter.asm.pxor(target, target);
                        } else {
                            emitter.asm.mov_ri64(Reg::Rax, bits.cast_signed());
                            emitter.asm.movq_xmm_gpr(target, Reg::Rax);
                        }
                        if plan.value_xmm(dst).is_none() {
                            emitter.store_xmm(dst, target, IrType::F64)?;
                        }
                    }
                }
                IrInst::ConstNull { dst } => {
                    emitter.asm.xor_rr32(Reg::Rax, Reg::Rax);
                    emitter.store_val(dst, Reg::Rax, IrType::GC_REF)?;
                }
                IrInst::LoadArg { dst, index, ty } => {
                    if ty.is_float() {
                        if !matches!(plan.value_locs[dst.0 as usize], ValueLocation::AliasXmm(_)) {
                            let target = fused_xmm_target
                                .or_else(|| plan.value_xmm(dst))
                                .unwrap_or(Xmm::Xmm0);
                            if let Some(src_x) = plan.param_xmm(index) {
                                if src_x != target {
                                    emit_mov_xmm(emitter.asm, target, src_x, ty);
                                }
                            } else {
                                emit_load_xmm_slot(
                                    emitter.asm,
                                    target,
                                    layout.param_disp(index)?,
                                    ty,
                                );
                            }
                            if fused_xmm_target.is_some() {
                                consumed_next = true;
                            } else if plan.value_xmm(dst).is_none() {
                                emitter.store_xmm(dst, target, ty)?;
                            }
                        }
                    } else if !matches!(plan.value_locs[dst.0 as usize], ValueLocation::Alias(_)) {
                        let target = fused_target
                            .or_else(|| plan.value_reg(dst))
                            .unwrap_or(Reg::Rax);
                        if let Some(src_r) = plan.param_reg(index) {
                            if src_r != target {
                                emit_mov_rr(emitter.asm, target, src_r, ty);
                            }
                        } else {
                            emit_load_slot(emitter.asm, target, layout.param_disp(index)?, ty);
                        }
                        if fused_target.is_some() {
                            consumed_next = true;
                        } else if plan.value_reg(dst).is_none() {
                            emitter.store_val(dst, target, ty)?;
                        }
                    }
                }
                IrInst::StoreArg { index, value, ty } => {
                    if ty.is_float() {
                        if let Some(dst_x) = plan.param_xmm(index) {
                            emitter.load_xmm(dst_x, value, ty)?;
                        } else {
                            emitter.load_xmm(Xmm::Xmm0, value, ty)?;
                            emit_store_xmm_slot(
                                emitter.asm,
                                layout.param_disp(index)?,
                                Xmm::Xmm0,
                                ty,
                            );
                        }
                    } else if let Some(dst_r) = plan.param_reg(index) {
                        emitter.load_val(dst_r, value, ty)?;
                    } else {
                        emitter.load_val(Reg::Rax, value, ty)?;
                        emitter
                            .asm
                            .mov_mr64(Reg::Rbp, layout.param_disp(index)?, Reg::Rax);
                    }
                }
                IrInst::LoadLocal { dst, index, ty } => {
                    if ty.is_float() {
                        if !matches!(plan.value_locs[dst.0 as usize], ValueLocation::AliasXmm(_)) {
                            let target = fused_xmm_target
                                .or_else(|| plan.value_xmm(dst))
                                .unwrap_or(Xmm::Xmm0);
                            if let Some(src_x) = plan.local_xmm(index) {
                                if src_x != target {
                                    emit_mov_xmm(emitter.asm, target, src_x, ty);
                                }
                            } else {
                                emit_load_xmm_slot(
                                    emitter.asm,
                                    target,
                                    layout.local_disp(index)?,
                                    ty,
                                );
                            }
                            if fused_xmm_target.is_some() {
                                consumed_next = true;
                            } else if plan.value_xmm(dst).is_none() {
                                emitter.store_xmm(dst, target, ty)?;
                            }
                        }
                    } else if !matches!(plan.value_locs[dst.0 as usize], ValueLocation::Alias(_)) {
                        let target = fused_target
                            .or_else(|| plan.value_reg(dst))
                            .unwrap_or(Reg::Rax);
                        if let Some(src_r) = plan.local_reg(index) {
                            if src_r != target {
                                emit_mov_rr(emitter.asm, target, src_r, ty);
                            }
                        } else {
                            emit_load_slot(emitter.asm, target, layout.local_disp(index)?, ty);
                        }
                        if fused_target.is_some() {
                            consumed_next = true;
                        } else if plan.value_reg(dst).is_none() {
                            emitter.store_val(dst, target, ty)?;
                        }
                    }
                }
                IrInst::StoreLocal { index, value, ty } => {
                    if ty.is_float() {
                        if let Some(dst_x) = plan.local_xmm(index) {
                            emitter.load_xmm(dst_x, value, ty)?;
                        } else {
                            emitter.load_xmm(Xmm::Xmm0, value, ty)?;
                            emit_store_xmm_slot(
                                emitter.asm,
                                layout.local_disp(index)?,
                                Xmm::Xmm0,
                                ty,
                            );
                        }
                    } else if let Some(dst_r) = plan.local_reg(index) {
                        emitter.load_val(dst_r, value, ty)?;
                    } else {
                        emitter.load_val(Reg::Rax, value, ty)?;
                        emitter
                            .asm
                            .mov_mr64(Reg::Rbp, layout.local_disp(index)?, Reg::Rax);
                    }
                }
                IrInst::Add { dst, lhs, rhs, ty } => {
                    if ty.is_float() {
                        emitter.emit_binary_float(
                            dst,
                            lhs,
                            rhs,
                            ty,
                            BinFloatOp::Add,
                            fused_xmm_target,
                        )?;
                        consumed_next = fused_xmm_target.is_some();
                    } else {
                        emitter.emit_binary_alu(dst, lhs, rhs, ty, BinAluOp::Add, fused_target)?;
                        consumed_next = fused_target.is_some();
                    }
                }
                IrInst::Sub { dst, lhs, rhs, ty } => {
                    if ty.is_float() {
                        emitter.emit_binary_float(
                            dst,
                            lhs,
                            rhs,
                            ty,
                            BinFloatOp::Sub,
                            fused_xmm_target,
                        )?;
                        consumed_next = fused_xmm_target.is_some();
                    } else {
                        emitter.emit_binary_alu(dst, lhs, rhs, ty, BinAluOp::Sub, fused_target)?;
                        consumed_next = fused_target.is_some();
                    }
                }
                IrInst::Mul { dst, lhs, rhs, ty } => {
                    if ty.is_float() {
                        emitter.emit_binary_float(
                            dst,
                            lhs,
                            rhs,
                            ty,
                            BinFloatOp::Mul,
                            fused_xmm_target,
                        )?;
                        consumed_next = fused_xmm_target.is_some();
                    } else {
                        emitter.emit_binary_alu(dst, lhs, rhs, ty, BinAluOp::Mul, fused_target)?;
                        consumed_next = fused_target.is_some();
                    }
                }
                IrInst::CheckedBinOp {
                    dst,
                    lhs,
                    rhs,
                    ty,
                    op,
                } => {
                    needs_overflow_stub = true;
                    // RAX, RCX, RDX are reserved ISA scratch registers in Tier 2 regalloc,
                    // so `mul32`/`mul64` writing RDX:RAX never clobbers any live register.
                    emitter.load_val(Reg::Rax, lhs, ty)?;
                    emitter.load_val(Reg::Rcx, rhs, ty)?;
                    let cond = match (op, ty.is_64_bit()) {
                        (CheckedBinOpKind::AddSigned, true) => {
                            emitter.asm.add_rr64(Reg::Rax, Reg::Rcx);
                            Cond::O
                        }
                        (CheckedBinOpKind::AddSigned, false) => {
                            emitter.asm.add_rr32(Reg::Rax, Reg::Rcx);
                            Cond::O
                        }
                        (CheckedBinOpKind::AddUnsigned, true) => {
                            emitter.asm.add_rr64(Reg::Rax, Reg::Rcx);
                            Cond::B
                        }
                        (CheckedBinOpKind::AddUnsigned, false) => {
                            emitter.asm.add_rr32(Reg::Rax, Reg::Rcx);
                            Cond::B
                        }
                        (CheckedBinOpKind::SubSigned, true) => {
                            emitter.asm.sub_rr64(Reg::Rax, Reg::Rcx);
                            Cond::O
                        }
                        (CheckedBinOpKind::SubSigned, false) => {
                            emitter.asm.sub_rr32(Reg::Rax, Reg::Rcx);
                            Cond::O
                        }
                        (CheckedBinOpKind::SubUnsigned, true) => {
                            emitter.asm.sub_rr64(Reg::Rax, Reg::Rcx);
                            Cond::B
                        }
                        (CheckedBinOpKind::SubUnsigned, false) => {
                            emitter.asm.sub_rr32(Reg::Rax, Reg::Rcx);
                            Cond::B
                        }
                        (CheckedBinOpKind::MulSigned, true) => {
                            emitter.asm.imul_rr64(Reg::Rax, Reg::Rcx);
                            Cond::O
                        }
                        (CheckedBinOpKind::MulSigned, false) => {
                            emitter.asm.imul_rr32(Reg::Rax, Reg::Rcx);
                            Cond::O
                        }
                        (CheckedBinOpKind::MulUnsigned, true) => {
                            emitter.asm.mul64(Reg::Rcx);
                            Cond::O
                        }
                        (CheckedBinOpKind::MulUnsigned, false) => {
                            emitter.asm.mul32(Reg::Rcx);
                            Cond::O
                        }
                    };
                    emitter.asm.jcc(cond, trap_overflow_label);
                    if let Some(ft) = fused_target {
                        emit_mov_rr(emitter.asm, ft, Reg::Rax, ty);
                        consumed_next = true;
                    } else {
                        emitter.store_val(dst, Reg::Rax, ty)?;
                    }
                }
                IrInst::And { dst, lhs, rhs, ty } => {
                    emitter.emit_binary_alu(dst, lhs, rhs, ty, BinAluOp::And, fused_target)?;
                    consumed_next = fused_target.is_some();
                }
                IrInst::Or { dst, lhs, rhs, ty } => {
                    emitter.emit_binary_alu(dst, lhs, rhs, ty, BinAluOp::Or, fused_target)?;
                    consumed_next = fused_target.is_some();
                }
                IrInst::Xor { dst, lhs, rhs, ty } => {
                    emitter.emit_binary_alu(dst, lhs, rhs, ty, BinAluOp::Xor, fused_target)?;
                    consumed_next = fused_target.is_some();
                }
                IrInst::Div { dst, lhs, rhs, ty } if ty.is_float() => {
                    emitter.emit_binary_float(
                        dst,
                        lhs,
                        rhs,
                        ty,
                        BinFloatOp::Div,
                        fused_xmm_target,
                    )?;
                    consumed_next = fused_xmm_target.is_some();
                }
                IrInst::Rem { dst, lhs, rhs, ty } if ty.is_float() => {
                    needs_helper_fault_stub = true;
                    if bindings.helper_table == 0 {
                        emitter.asm.jmp(trap_helper_fault_label);
                    } else {
                        emitter.load_xmm(Xmm::Xmm0, lhs, ty)?;
                        emitter.load_xmm(Xmm::Xmm1, rhs, ty)?;
                        let off = if ty == IrType::F64 {
                            helper_frem_f64_off
                        } else {
                            helper_frem_f32_off
                        };
                        emitter.call_helper(off);
                        if let Some(ft) = fused_xmm_target {
                            emit_mov_xmm(emitter.asm, ft, Xmm::Xmm0, ty);
                            consumed_next = true;
                        } else {
                            emitter.store_xmm(dst, Xmm::Xmm0, ty)?;
                        }
                    }
                }
                IrInst::Div { dst, lhs, rhs, ty } | IrInst::Rem { dst, lhs, rhs, ty } => {
                    needs_div_zero_stub = true;
                    needs_overflow_stub = true;
                    let is_rem = matches!(inst, IrInst::Rem { .. });
                    emitter.load_val(Reg::Rax, lhs, ty)?;
                    emitter.load_val(Reg::Rcx, rhs, ty)?;

                    if ty.is_64_bit() {
                        emitter.asm.test_rr64(Reg::Rcx, Reg::Rcx);
                    } else {
                        emitter.asm.test_rr32(Reg::Rcx, Reg::Rcx);
                    }
                    emitter.asm.jcc(Cond::E, trap_div_zero_label);

                    let do_div = emitter.asm.create_label();
                    if ty.is_64_bit() {
                        emitter.asm.cmp_ri64(Reg::Rcx, -1);
                        emitter.asm.jcc(Cond::Ne, do_div);
                        // Use RDX (ISA scratch, overwritten by cqo) so volatile R10 is untouched.
                        emitter.asm.mov_ri64(Reg::Rdx, i64::MIN);
                        emitter.asm.cmp_rr64(Reg::Rax, Reg::Rdx);
                        emitter.asm.jcc(Cond::E, trap_overflow_label);
                    } else {
                        emitter.asm.cmp_ri32(Reg::Rcx, -1);
                        emitter.asm.jcc(Cond::Ne, do_div);
                        emitter.asm.cmp_ri32(Reg::Rax, i32::MIN);
                        emitter.asm.jcc(Cond::E, trap_overflow_label);
                    }

                    emitter.asm.bind_label(do_div)?;
                    if ty.is_64_bit() {
                        emitter.asm.cqo();
                        emitter.asm.idiv64(Reg::Rcx);
                    } else {
                        emitter.asm.cdq();
                        emitter.asm.idiv32(Reg::Rcx);
                    }
                    let result_reg = if is_rem { Reg::Rdx } else { Reg::Rax };
                    if let Some(ft) = fused_target {
                        emit_mov_rr(emitter.asm, ft, result_reg, ty);
                        consumed_next = true;
                    } else {
                        emitter.store_val(dst, result_reg, ty)?;
                    }
                }
                IrInst::DivUn { dst, lhs, rhs, ty } | IrInst::RemUn { dst, lhs, rhs, ty } => {
                    needs_div_zero_stub = true;
                    let is_rem = matches!(inst, IrInst::RemUn { .. });
                    emitter.load_val(Reg::Rax, lhs, ty)?;
                    emitter.load_val(Reg::Rcx, rhs, ty)?;

                    if ty.is_64_bit() {
                        emitter.asm.test_rr64(Reg::Rcx, Reg::Rcx);
                    } else {
                        emitter.asm.test_rr32(Reg::Rcx, Reg::Rcx);
                    }
                    emitter.asm.jcc(Cond::E, trap_div_zero_label);

                    emitter.asm.xor_rr32(Reg::Rdx, Reg::Rdx);
                    if ty.is_64_bit() {
                        emitter.asm.div64(Reg::Rcx);
                    } else {
                        emitter.asm.div32(Reg::Rcx);
                    }
                    let result_reg = if is_rem { Reg::Rdx } else { Reg::Rax };
                    if let Some(ft) = fused_target {
                        emit_mov_rr(emitter.asm, ft, result_reg, ty);
                        consumed_next = true;
                    } else {
                        emitter.store_val(dst, result_reg, ty)?;
                    }
                }
                IrInst::Neg { dst, src, ty } => {
                    if ty.is_float() {
                        let target = fused_xmm_target
                            .or_else(|| plan.value_xmm(dst))
                            .unwrap_or(Xmm::Xmm0);
                        let src_x = if let Some(sx) = plan.value_xmm(src) {
                            sx
                        } else {
                            emitter.load_xmm(Xmm::Xmm0, src, ty)?;
                            Xmm::Xmm0
                        };
                        emit_float_neg(
                            emitter.asm,
                            target,
                            src_x,
                            ty == IrType::F64,
                            Reg::Rax,
                            Xmm::Xmm1,
                        );
                        if fused_xmm_target.is_some() {
                            consumed_next = true;
                        } else if plan.value_xmm(dst).is_none() {
                            emitter.store_xmm(dst, target, ty)?;
                        }
                    } else {
                        let target = fused_target
                            .or_else(|| plan.value_reg(dst))
                            .unwrap_or(Reg::Rax);
                        emitter.load_val(target, src, ty)?;
                        if ty.is_64_bit() {
                            emitter.asm.neg64(target);
                        } else {
                            emitter.asm.neg32(target);
                        }
                        if fused_target.is_some() {
                            consumed_next = true;
                        } else if plan.value_reg(dst).is_none() {
                            emitter.store_val(dst, target, ty)?;
                        }
                    }
                }
                IrInst::Sqrt { dst, src, ty } => {
                    let target = fused_xmm_target
                        .or_else(|| plan.value_xmm(dst))
                        .unwrap_or(Xmm::Xmm0);
                    let src_x = if let Some(sx) = plan.value_xmm(src) {
                        sx
                    } else {
                        emitter.load_xmm(Xmm::Xmm0, src, ty)?;
                        Xmm::Xmm0
                    };
                    if ty == IrType::F64 {
                        emitter.asm.sqrtsd(target, src_x);
                    } else {
                        emitter.asm.sqrtss(target, src_x);
                    }
                    if fused_xmm_target.is_some() {
                        consumed_next = true;
                    } else if plan.value_xmm(dst).is_none() {
                        emitter.store_xmm(dst, target, ty)?;
                    }
                }
                IrInst::FAbs { dst, src, ty } => {
                    let target = fused_xmm_target
                        .or_else(|| plan.value_xmm(dst))
                        .unwrap_or(Xmm::Xmm0);
                    let src_x = if let Some(sx) = plan.value_xmm(src) {
                        sx
                    } else {
                        emitter.load_xmm(Xmm::Xmm0, src, ty)?;
                        Xmm::Xmm0
                    };
                    emit_float_abs(
                        emitter.asm,
                        target,
                        src_x,
                        ty == IrType::F64,
                        Reg::Rax,
                        Xmm::Xmm1,
                    );
                    if fused_xmm_target.is_some() {
                        consumed_next = true;
                    } else if plan.value_xmm(dst).is_none() {
                        emitter.store_xmm(dst, target, ty)?;
                    }
                }
                IrInst::FMin { dst, lhs, rhs, ty } | IrInst::FMax { dst, lhs, rhs, ty } => {
                    let is_max = matches!(inst, IrInst::FMax { .. });
                    let target = fused_xmm_target
                        .or_else(|| plan.value_xmm(dst))
                        .unwrap_or(Xmm::Xmm0);
                    let lhs_x = if let Some(lx) = plan.value_xmm(lhs) {
                        lx
                    } else {
                        emitter.load_xmm(Xmm::Xmm0, lhs, ty)?;
                        Xmm::Xmm0
                    };
                    let rhs_x = if let Some(rx) = plan.value_xmm(rhs) {
                        rx
                    } else {
                        emitter.load_xmm(Xmm::Xmm1, rhs, ty)?;
                        Xmm::Xmm1
                    };
                    emit_float_minmax(
                        emitter.asm,
                        is_max,
                        ty == IrType::F64,
                        target,
                        lhs_x,
                        rhs_x,
                        Xmm::Xmm1,
                    )?;
                    if fused_xmm_target.is_some() {
                        consumed_next = true;
                    } else if plan.value_xmm(dst).is_none() {
                        emitter.store_xmm(dst, target, ty)?;
                    }
                }
                IrInst::FRound { dst, src, ty, mode } => {
                    let target = fused_xmm_target
                        .or_else(|| plan.value_xmm(dst))
                        .unwrap_or(Xmm::Xmm0);
                    let src_x = if let Some(sx) = plan.value_xmm(src) {
                        sx
                    } else {
                        emitter.load_xmm(Xmm::Xmm0, src, ty)?;
                        Xmm::Xmm0
                    };
                    emit_float_round(emitter.asm, ty == IrType::F64, mode, target, src_x)?;
                    if fused_xmm_target.is_some() {
                        consumed_next = true;
                    } else if plan.value_xmm(dst).is_none() {
                        emitter.store_xmm(dst, target, ty)?;
                    }
                }
                IrInst::Clamp {
                    dst,
                    value,
                    min,
                    max,
                    ty,
                } => {
                    needs_argument_stub = true;
                    if ty.is_float() {
                        let is_f64 = ty == IrType::F64;
                        let target = fused_xmm_target
                            .or_else(|| plan.value_xmm(dst))
                            .unwrap_or(Xmm::Xmm0);
                        let use_max = emitter.asm.create_label();
                        let done = emitter.asm.create_label();

                        // 1. Validate !(min > max)
                        emitter.load_xmm(Xmm::Xmm0, min, ty)?;
                        emitter.load_xmm(Xmm::Xmm1, max, ty)?;
                        if is_f64 {
                            emitter.asm.ucomisd(Xmm::Xmm0, Xmm::Xmm1);
                        } else {
                            emitter.asm.ucomiss(Xmm::Xmm0, Xmm::Xmm1);
                        }
                        emitter.asm.jcc(Cond::A, trap_argument_label);

                        // 2. If value < min (i.e. min > value and neither is NaN), Xmm0 holds min.
                        emitter.load_xmm(Xmm::Xmm1, value, ty)?;
                        if is_f64 {
                            emitter.asm.ucomisd(Xmm::Xmm0, Xmm::Xmm1);
                        } else {
                            emitter.asm.ucomiss(Xmm::Xmm0, Xmm::Xmm1);
                        }
                        emitter.asm.jcc(Cond::A, done);

                        if is_f64 {
                            emitter.asm.movsd_rr(Xmm::Xmm0, Xmm::Xmm1);
                        } else {
                            emitter.asm.movss_rr(Xmm::Xmm0, Xmm::Xmm1);
                        }

                        // 3. If value > max (and neither is NaN), select max.
                        emitter.load_xmm(Xmm::Xmm1, max, ty)?;
                        if is_f64 {
                            emitter.asm.ucomisd(Xmm::Xmm0, Xmm::Xmm1);
                        } else {
                            emitter.asm.ucomiss(Xmm::Xmm0, Xmm::Xmm1);
                        }
                        emitter.asm.jcc(Cond::A, use_max);
                        emitter.asm.jmp(done);

                        emitter.asm.bind_label(use_max)?;
                        if is_f64 {
                            emitter.asm.movsd_rr(Xmm::Xmm0, Xmm::Xmm1);
                        } else {
                            emitter.asm.movss_rr(Xmm::Xmm0, Xmm::Xmm1);
                        }

                        emitter.asm.bind_label(done)?;
                        if target != Xmm::Xmm0 {
                            if is_f64 {
                                emitter.asm.movsd_rr(target, Xmm::Xmm0);
                            } else {
                                emitter.asm.movss_rr(target, Xmm::Xmm0);
                            }
                        }
                        if fused_xmm_target.is_some() {
                            consumed_next = true;
                        } else if plan.value_xmm(dst).is_none() {
                            emitter.store_xmm(dst, target, ty)?;
                        }
                    } else {
                        let target = fused_target
                            .or_else(|| plan.value_reg(dst))
                            .unwrap_or(Reg::Rax);
                        emitter.load_val(Reg::Rax, value, ty)?;
                        emitter.load_val(Reg::Rcx, min, ty)?;
                        emitter.load_val(Reg::Rdx, max, ty)?;
                        emit_clamp_int_regs(
                            emitter.asm,
                            ty.is_64_bit(),
                            target,
                            trap_argument_label,
                        )?;
                        if fused_target.is_some() {
                            consumed_next = true;
                        } else if plan.value_reg(dst).is_none() {
                            emitter.store_val(dst, target, ty)?;
                        }
                    }
                }
                IrInst::Sign { dst, src, src_ty } => {
                    let target = fused_target
                        .or_else(|| plan.value_reg(dst))
                        .unwrap_or(Reg::Rax);
                    let src_reg = if let Some(sr) = plan.value_reg(src) {
                        sr
                    } else {
                        emitter.load_val(Reg::Rdx, src, src_ty)?;
                        Reg::Rdx
                    };
                    emit_int_sign(emitter.asm, target, src_reg, src_ty.is_64_bit());
                    if fused_target.is_some() {
                        consumed_next = true;
                    } else if plan.value_reg(dst).is_none() {
                        emitter.store_val(dst, target, IrType::I32)?;
                    }
                }
                IrInst::Not { dst, src, ty } => {
                    let target = fused_target
                        .or_else(|| plan.value_reg(dst))
                        .unwrap_or(Reg::Rax);
                    emitter.load_val(target, src, ty)?;
                    if ty.is_64_bit() {
                        emitter.asm.not64(target);
                    } else {
                        emitter.asm.not32(target);
                    }
                    if fused_target.is_some() {
                        consumed_next = true;
                    } else if plan.value_reg(dst).is_none() {
                        emitter.store_val(dst, target, ty)?;
                    }
                }
                IrInst::Shl { dst, lhs, rhs, ty }
                | IrInst::Shr { dst, lhs, rhs, ty }
                | IrInst::ShrUn { dst, lhs, rhs, ty }
                | IrInst::Rol { dst, lhs, rhs, ty }
                | IrInst::Ror { dst, lhs, rhs, ty } => {
                    let target = fused_target
                        .or_else(|| plan.value_reg(dst))
                        .unwrap_or(Reg::Rax);
                    if let Some(shift_imm) = emitter.const_shift_imm(rhs) {
                        emitter.load_val(target, lhs, ty)?;
                        match (inst, ty.is_64_bit()) {
                            (IrInst::Shl { .. }, false) => emitter.asm.shl_ri32(target, shift_imm),
                            (IrInst::Shl { .. }, true) => emitter.asm.shl_ri64(target, shift_imm),
                            (IrInst::Shr { .. }, false) => emitter.asm.sar_ri32(target, shift_imm),
                            (IrInst::Shr { .. }, true) => emitter.asm.sar_ri64(target, shift_imm),
                            (IrInst::ShrUn { .. }, false) => {
                                emitter.asm.shr_ri32(target, shift_imm);
                            }
                            (IrInst::ShrUn { .. }, true) => emitter.asm.shr_ri64(target, shift_imm),
                            (IrInst::Rol { .. }, false) => emitter.asm.rol_ri32(target, shift_imm),
                            (IrInst::Rol { .. }, true) => emitter.asm.rol_ri64(target, shift_imm),
                            (IrInst::Ror { .. }, false) => emitter.asm.ror_ri32(target, shift_imm),
                            (IrInst::Ror { .. }, true) => emitter.asm.ror_ri64(target, shift_imm),
                            _ => unreachable!(),
                        }
                    } else {
                        // Load RCX FIRST (reserved scratch; lhs never aliases RCX) so loading
                        // `lhs` into `target` cannot clobber `rhs` even when `target` is a fused
                        // destination register previously holding `rhs`.
                        emitter.load_val(Reg::Rcx, rhs, IrType::I32)?;
                        emitter.load_val(target, lhs, ty)?;
                        match (inst, ty.is_64_bit()) {
                            (IrInst::Shl { .. }, false) => emitter.asm.shl_cl32(target),
                            (IrInst::Shl { .. }, true) => emitter.asm.shl_cl64(target),
                            (IrInst::Shr { .. }, false) => emitter.asm.sar_cl32(target),
                            (IrInst::Shr { .. }, true) => emitter.asm.sar_cl64(target),
                            (IrInst::ShrUn { .. }, false) => emitter.asm.shr_cl32(target),
                            (IrInst::ShrUn { .. }, true) => emitter.asm.shr_cl64(target),
                            (IrInst::Rol { .. }, false) => emitter.asm.rol_cl32(target),
                            (IrInst::Rol { .. }, true) => emitter.asm.rol_cl64(target),
                            (IrInst::Ror { .. }, false) => emitter.asm.ror_cl32(target),
                            (IrInst::Ror { .. }, true) => emitter.asm.ror_cl64(target),
                            _ => unreachable!(),
                        }
                    }
                    if fused_target.is_some() {
                        consumed_next = true;
                    } else if plan.value_reg(dst).is_none() {
                        emitter.store_val(dst, target, ty)?;
                    }
                }
                IrInst::PopCount { dst, src, src_ty } => {
                    let target = fused_target
                        .or_else(|| plan.value_reg(dst))
                        .unwrap_or(Reg::Rax);
                    let src_reg = if let Some(sr) = plan.value_reg(src) {
                        sr
                    } else {
                        emitter.load_val(Reg::Rax, src, src_ty)?;
                        Reg::Rax
                    };
                    emit_popcount(emitter.asm, target, src_reg, src_ty.is_64_bit());
                    if fused_target.is_some() {
                        consumed_next = true;
                    } else if plan.value_reg(dst).is_none() {
                        emitter.store_val(dst, target, IrType::I32)?;
                    }
                }
                IrInst::LeadingZeroCount { dst, src, src_ty } => {
                    let target = fused_target
                        .or_else(|| plan.value_reg(dst))
                        .unwrap_or(Reg::Rax);
                    let src_reg = if let Some(sr) = plan.value_reg(src) {
                        sr
                    } else {
                        emitter.load_val(Reg::Rax, src, src_ty)?;
                        Reg::Rax
                    };
                    emit_leading_zero_count(emitter.asm, target, src_reg, src_ty.is_64_bit())?;
                    if fused_target.is_some() {
                        consumed_next = true;
                    } else if plan.value_reg(dst).is_none() {
                        emitter.store_val(dst, target, IrType::I32)?;
                    }
                }
                IrInst::TrailingZeroCount { dst, src, src_ty } => {
                    let target = fused_target
                        .or_else(|| plan.value_reg(dst))
                        .unwrap_or(Reg::Rax);
                    let src_reg = if let Some(sr) = plan.value_reg(src) {
                        sr
                    } else {
                        emitter.load_val(Reg::Rax, src, src_ty)?;
                        Reg::Rax
                    };
                    emit_trailing_zero_count(emitter.asm, target, src_reg, src_ty.is_64_bit())?;
                    if fused_target.is_some() {
                        consumed_next = true;
                    } else if plan.value_reg(dst).is_none() {
                        emitter.store_val(dst, target, IrType::I32)?;
                    }
                }
                IrInst::BitLog2 { dst, src, src_ty } => {
                    let target = fused_target
                        .or_else(|| plan.value_reg(dst))
                        .unwrap_or(Reg::Rax);
                    let src_reg = if let Some(sr) = plan.value_reg(src) {
                        sr
                    } else {
                        emitter.load_val(Reg::Rax, src, src_ty)?;
                        Reg::Rax
                    };
                    emit_bit_log2(emitter.asm, target, src_reg, src_ty.is_64_bit())?;
                    if fused_target.is_some() {
                        consumed_next = true;
                    } else if plan.value_reg(dst).is_none() {
                        emitter.store_val(dst, target, IrType::I32)?;
                    }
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
                    let target = fused_target
                        .or_else(|| plan.value_reg(dst))
                        .unwrap_or(Reg::Rax);
                    if operand_ty.is_float() {
                        let lhs_x = if let Some(lx) = plan.value_xmm(lhs) {
                            lx
                        } else {
                            emitter.load_xmm(Xmm::Xmm0, lhs, operand_ty)?;
                            Xmm::Xmm0
                        };
                        let rhs_x = if let Some(rx) = plan.value_xmm(rhs) {
                            rx
                        } else {
                            emitter.load_xmm(Xmm::Xmm1, rhs, operand_ty)?;
                            Xmm::Xmm1
                        };
                        let kind = match inst {
                            IrInst::Ceq { .. } => FloatCmpKind::Ceq,
                            IrInst::Cgt { .. } => FloatCmpKind::Cgt,
                            IrInst::CgtUn { .. } => FloatCmpKind::CgtUn,
                            IrInst::Clt { .. } => FloatCmpKind::Clt,
                            IrInst::CltUn { .. } => FloatCmpKind::CltUn,
                            _ => unreachable!(),
                        };
                        emit_float_cmp_setcc(
                            emitter.asm,
                            kind,
                            lhs_x,
                            rhs_x,
                            operand_ty,
                            target,
                            Reg::Rcx,
                        );
                    } else {
                        emit_compare_values(&mut emitter, lhs, rhs, operand_ty)?;
                        let cond = match inst {
                            IrInst::Ceq { .. } => Cond::E,
                            IrInst::Cgt { .. } => Cond::G,
                            IrInst::CgtUn { .. } => Cond::A,
                            IrInst::Clt { .. } => Cond::L,
                            IrInst::CltUn { .. } => Cond::B,
                            _ => unreachable!(),
                        };
                        emitter.asm.setcc(cond, target);
                        emitter.asm.movzx_r32_r8(target, target);
                    }
                    if fused_target.is_some() {
                        consumed_next = true;
                    } else if plan.value_reg(dst).is_none() {
                        emitter.store_val(dst, target, IrType::I32)?;
                    }
                }
                IrInst::ConvI1 { dst, src, src_ty } => {
                    let target = fused_target
                        .or_else(|| plan.value_reg(dst))
                        .unwrap_or(Reg::Rax);
                    if src_ty.is_float() {
                        let src_x = if let Some(sx) = plan.value_xmm(src) {
                            sx
                        } else {
                            emitter.load_xmm(Xmm::Xmm0, src, src_ty)?;
                            Xmm::Xmm0
                        };
                        emit_float_to_i32(emitter.asm, target, src_x, src_ty == IrType::F64);
                        emitter.asm.movsx_r32_r8(target, target);
                    } else if let Some(src_r) = plan.value_reg(src) {
                        emitter.asm.movsx_r32_r8(target, src_r);
                    } else {
                        emitter.load_val(target, src, src_ty)?;
                        emitter.asm.movsx_r32_r8(target, target);
                    }
                    if fused_target.is_some() {
                        consumed_next = true;
                    } else if plan.value_reg(dst).is_none() {
                        emitter.store_val(dst, target, IrType::I32)?;
                    }
                }
                IrInst::ConvI2 { dst, src, src_ty } => {
                    let target = fused_target
                        .or_else(|| plan.value_reg(dst))
                        .unwrap_or(Reg::Rax);
                    if src_ty.is_float() {
                        let src_x = if let Some(sx) = plan.value_xmm(src) {
                            sx
                        } else {
                            emitter.load_xmm(Xmm::Xmm0, src, src_ty)?;
                            Xmm::Xmm0
                        };
                        emit_float_to_i32(emitter.asm, target, src_x, src_ty == IrType::F64);
                        emitter.asm.movsx_r32_r16(target, target);
                    } else if let Some(src_r) = plan.value_reg(src) {
                        emitter.asm.movsx_r32_r16(target, src_r);
                    } else {
                        emitter.load_val(target, src, src_ty)?;
                        emitter.asm.movsx_r32_r16(target, target);
                    }
                    if fused_target.is_some() {
                        consumed_next = true;
                    } else if plan.value_reg(dst).is_none() {
                        emitter.store_val(dst, target, IrType::I32)?;
                    }
                }
                IrInst::ConvI4 { dst, src, src_ty } => {
                    let target = fused_target
                        .or_else(|| plan.value_reg(dst))
                        .unwrap_or(Reg::Rax);
                    if src_ty.is_float() {
                        let src_x = if let Some(sx) = plan.value_xmm(src) {
                            sx
                        } else {
                            emitter.load_xmm(Xmm::Xmm0, src, src_ty)?;
                            Xmm::Xmm0
                        };
                        emit_float_to_i32(emitter.asm, target, src_x, src_ty == IrType::F64);
                    } else if let Some(src_r) = plan.value_reg(src) {
                        emitter.asm.mov_rr32(target, src_r);
                    } else {
                        emitter.load_val(target, src, IrType::I32)?;
                        emitter.asm.mov_rr32(target, target);
                    }
                    if fused_target.is_some() {
                        consumed_next = true;
                    } else if plan.value_reg(dst).is_none() {
                        emitter.store_val(dst, target, IrType::I32)?;
                    }
                }
                IrInst::ConvU4 { dst, src, src_ty } => {
                    let target = fused_target
                        .or_else(|| plan.value_reg(dst))
                        .unwrap_or(Reg::Rax);
                    if src_ty.is_float() {
                        let src_x = if let Some(sx) = plan.value_xmm(src) {
                            sx
                        } else {
                            emitter.load_xmm(Xmm::Xmm0, src, src_ty)?;
                            Xmm::Xmm0
                        };
                        emit_float_to_u32(emitter.asm, target, src_x, src_ty == IrType::F64);
                    } else if let Some(src_r) = plan.value_reg(src) {
                        emitter.asm.mov_rr32(target, src_r);
                    } else {
                        emitter.load_val(target, src, IrType::I32)?;
                        emitter.asm.mov_rr32(target, target);
                    }
                    if fused_target.is_some() {
                        consumed_next = true;
                    } else if plan.value_reg(dst).is_none() {
                        emitter.store_val(dst, target, IrType::I32)?;
                    }
                }
                IrInst::ConvU1 { dst, src, src_ty } => {
                    let target = fused_target
                        .or_else(|| plan.value_reg(dst))
                        .unwrap_or(Reg::Rax);
                    if src_ty.is_float() {
                        let src_x = if let Some(sx) = plan.value_xmm(src) {
                            sx
                        } else {
                            emitter.load_xmm(Xmm::Xmm0, src, src_ty)?;
                            Xmm::Xmm0
                        };
                        emit_float_to_u32(emitter.asm, target, src_x, src_ty == IrType::F64);
                        emitter.asm.movzx_r32_r8(target, target);
                    } else if let Some(src_r) = plan.value_reg(src) {
                        emitter.asm.movzx_r32_r8(target, src_r);
                    } else {
                        emitter.load_val(target, src, src_ty)?;
                        emitter.asm.movzx_r32_r8(target, target);
                    }
                    if fused_target.is_some() {
                        consumed_next = true;
                    } else if plan.value_reg(dst).is_none() {
                        emitter.store_val(dst, target, IrType::I32)?;
                    }
                }
                IrInst::ConvU2 { dst, src, src_ty } => {
                    let target = fused_target
                        .or_else(|| plan.value_reg(dst))
                        .unwrap_or(Reg::Rax);
                    if src_ty.is_float() {
                        let src_x = if let Some(sx) = plan.value_xmm(src) {
                            sx
                        } else {
                            emitter.load_xmm(Xmm::Xmm0, src, src_ty)?;
                            Xmm::Xmm0
                        };
                        emit_float_to_u32(emitter.asm, target, src_x, src_ty == IrType::F64);
                        emitter.asm.movzx_r32_r16(target, target);
                    } else if let Some(src_r) = plan.value_reg(src) {
                        emitter.asm.movzx_r32_r16(target, src_r);
                    } else {
                        emitter.load_val(target, src, src_ty)?;
                        emitter.asm.movzx_r32_r16(target, target);
                    }
                    if fused_target.is_some() {
                        consumed_next = true;
                    } else if plan.value_reg(dst).is_none() {
                        emitter.store_val(dst, target, IrType::I32)?;
                    }
                }
                IrInst::ConvI8 { dst, src, src_ty } => {
                    let target = fused_target
                        .or_else(|| plan.value_reg(dst))
                        .unwrap_or(Reg::Rax);
                    if src_ty.is_float() {
                        let src_x = if let Some(sx) = plan.value_xmm(src) {
                            sx
                        } else {
                            emitter.load_xmm(Xmm::Xmm0, src, src_ty)?;
                            Xmm::Xmm0
                        };
                        emit_float_to_i64(emitter.asm, target, src_x, src_ty == IrType::F64);
                    } else if src_ty.is_64_bit() {
                        emitter.load_val(target, src, IrType::I64)?;
                    } else if let Some(src_r) = plan.value_reg(src) {
                        emitter.asm.movsxd(target, src_r);
                    } else {
                        emitter.load_val(target, src, IrType::I32)?;
                        emitter.asm.movsxd(target, target);
                    }
                    if fused_target.is_some() {
                        consumed_next = true;
                    } else if plan.value_reg(dst).is_none() {
                        emitter.store_val(dst, target, IrType::I64)?;
                    }
                }
                IrInst::ConvU8 { dst, src, src_ty } => {
                    let target = fused_target
                        .or_else(|| plan.value_reg(dst))
                        .unwrap_or(Reg::Rax);
                    if src_ty.is_float() {
                        let src_x = if let Some(sx) = plan.value_xmm(src) {
                            sx
                        } else {
                            emitter.load_xmm(Xmm::Xmm0, src, src_ty)?;
                            Xmm::Xmm0
                        };
                        emit_float_to_u64(
                            emitter.asm,
                            src_x,
                            src_ty == IrType::F64,
                            target,
                            Reg::Rcx,
                            Xmm::Xmm0,
                            Xmm::Xmm1,
                        )?;
                    } else if src_ty.is_64_bit() {
                        emitter.load_val(target, src, IrType::I64)?;
                    } else if let Some(src_r) = plan.value_reg(src) {
                        // 32-bit mov zero-extends into 64-bit target!
                        emitter.asm.mov_rr32(target, src_r);
                    } else {
                        emitter.load_val(target, src, IrType::I32)?;
                    }
                    if fused_target.is_some() {
                        consumed_next = true;
                    } else if plan.value_reg(dst).is_none() {
                        emitter.store_val(dst, target, IrType::I64)?;
                    }
                }
                IrInst::ConvR4 { dst, src, src_ty } => {
                    let target = fused_xmm_target
                        .or_else(|| plan.value_xmm(dst))
                        .unwrap_or(Xmm::Xmm0);
                    match src_ty {
                        IrType::F32 => emitter.load_xmm(target, src, IrType::F32)?,
                        IrType::F64 => {
                            if let Some(sx) = plan.value_xmm(src) {
                                emitter.asm.cvtsd2ss(target, sx);
                            } else {
                                emitter.load_xmm(Xmm::Xmm0, src, IrType::F64)?;
                                emitter.asm.cvtsd2ss(target, Xmm::Xmm0);
                            }
                        }
                        IrType::I64 => {
                            if let Some(sr) = plan.value_reg(src) {
                                emitter.asm.cvtsi2ss_64(target, sr);
                            } else {
                                emitter.load_val(Reg::Rax, src, IrType::I64)?;
                                emitter.asm.cvtsi2ss_64(target, Reg::Rax);
                            }
                        }
                        _ => {
                            if let Some(sr) = plan.value_reg(src) {
                                emitter.asm.cvtsi2ss_32(target, sr);
                            } else {
                                emitter.load_val(Reg::Rax, src, IrType::I32)?;
                                emitter.asm.cvtsi2ss_32(target, Reg::Rax);
                            }
                        }
                    }
                    if fused_xmm_target.is_some() {
                        consumed_next = true;
                    } else if plan.value_xmm(dst).is_none() {
                        emitter.store_xmm(dst, target, IrType::F32)?;
                    }
                }
                IrInst::ConvR8 { dst, src, src_ty } => {
                    let target = fused_xmm_target
                        .or_else(|| plan.value_xmm(dst))
                        .unwrap_or(Xmm::Xmm0);
                    match src_ty {
                        IrType::F64 => emitter.load_xmm(target, src, IrType::F64)?,
                        IrType::F32 => {
                            if let Some(sx) = plan.value_xmm(src) {
                                emitter.asm.cvtss2sd(target, sx);
                            } else {
                                emitter.load_xmm(Xmm::Xmm0, src, IrType::F32)?;
                                emitter.asm.cvtss2sd(target, Xmm::Xmm0);
                            }
                        }
                        IrType::I64 => {
                            if let Some(sr) = plan.value_reg(src) {
                                emitter.asm.cvtsi2sd_64(target, sr);
                            } else {
                                emitter.load_val(Reg::Rax, src, IrType::I64)?;
                                emitter.asm.cvtsi2sd_64(target, Reg::Rax);
                            }
                        }
                        _ => {
                            if let Some(sr) = plan.value_reg(src) {
                                emitter.asm.cvtsi2sd_32(target, sr);
                            } else {
                                emitter.load_val(Reg::Rax, src, IrType::I32)?;
                                emitter.asm.cvtsi2sd_32(target, Reg::Rax);
                            }
                        }
                    }
                    if fused_xmm_target.is_some() {
                        consumed_next = true;
                    } else if plan.value_xmm(dst).is_none() {
                        emitter.store_xmm(dst, target, IrType::F64)?;
                    }
                }
                IrInst::ConvRUn { dst, src, src_ty } => {
                    let target = fused_xmm_target
                        .or_else(|| plan.value_xmm(dst))
                        .unwrap_or(Xmm::Xmm0);
                    match src_ty {
                        IrType::F64 => emitter.load_xmm(target, src, IrType::F64)?,
                        IrType::F32 => {
                            if let Some(sx) = plan.value_xmm(src) {
                                emitter.asm.cvtss2sd(target, sx);
                            } else {
                                emitter.load_xmm(Xmm::Xmm0, src, IrType::F32)?;
                                emitter.asm.cvtss2sd(target, Xmm::Xmm0);
                            }
                        }
                        IrType::I64 => {
                            emitter.load_val(Reg::Rax, src, IrType::I64)?;
                            emit_u64_to_f64(emitter.asm, Reg::Rax, target, Reg::Rax, Reg::Rcx)?;
                        }
                        _ => {
                            emitter.load_val(Reg::Rax, src, IrType::I32)?;
                            emitter.asm.mov_rr32(Reg::Rax, Reg::Rax);
                            emitter.asm.cvtsi2sd_64(target, Reg::Rax);
                        }
                    }
                    if fused_xmm_target.is_some() {
                        consumed_next = true;
                    } else if plan.value_xmm(dst).is_none() {
                        emitter.store_xmm(dst, target, IrType::F64)?;
                    }
                }
                IrInst::Call {
                    dst,
                    callee_index,
                    ref args,
                    return_type,
                } => {
                    let caller_roots = collect_live_gc_disps(func, &layout, block, inst_idx, None)?;
                    let pushed_roots = if !caller_roots.is_empty()
                        && bindings.ctx_slot != 0
                        && bindings.helper_table != 0
                    {
                        let count = emit_copy_roots_to_buf(emitter.asm, &layout, &caller_roots)?;
                        let skip_push = emitter.asm.create_label();
                        emitter.load_ctx_ptr(Reg::Rcx);
                        emitter.asm.test_rr64(Reg::Rcx, Reg::Rcx);
                        emitter.asm.jcc(Cond::E, skip_push);
                        emitter
                            .asm
                            .lea_rm64(Reg::Rdx, Reg::Rbp, layout.roots_buf_base()?);
                        emitter.asm.mov_ri32(Reg::R8, count.cast_signed());
                        emitter.call_helper(helper_push_roots_off);
                        emitter.asm.test_rr32(Reg::Rax, Reg::Rax);
                        emitter.asm.jcc(Cond::Ne, epilogue_label);
                        emitter.asm.bind_label(skip_push)?;
                        count
                    } else {
                        0
                    };

                    // Place stack arguments (arg 4+) at [RSP + 32 + 8*(i-4)].
                    for (i, &arg_val) in args.iter().enumerate().skip(4) {
                        let arg_ty = func.value_types[arg_val.0 as usize];
                        let out_off = i32::try_from(32usize + (i - 4) * 8)
                            .map_err(|_| ForgeError::runtime(777, "outgoing stack arg overflow"))?;
                        if arg_ty.is_float() {
                            emitter.load_xmm(Xmm::Xmm0, arg_val, arg_ty)?;
                            if arg_ty == IrType::F64 {
                                emitter.asm.movsd_mr(Reg::Rsp, out_off, Xmm::Xmm0);
                            } else {
                                emitter.asm.movss_mr(Reg::Rsp, out_off, Xmm::Xmm0);
                            }
                        } else {
                            emitter.load_val(Reg::Rax, arg_val, arg_ty)?;
                            emitter.asm.mov_mr64(Reg::Rsp, out_off, Reg::Rax);
                        }
                    }
                    // Load register arguments 0..4 into Win64 ABI RCX..R9 or XMM0..XMM3.
                    // Because call arguments are never allocated in volatile R8..R11 or
                    // volatile XMM2..XMM5, loading them in order never clobbers another arg!
                    for (i, &arg_val) in args.iter().take(4).enumerate() {
                        let arg_ty = func.value_types[arg_val.0 as usize];
                        if arg_ty.is_float() {
                            emitter.load_xmm(win64_xmm_regs[i], arg_val, arg_ty)?;
                        } else {
                            emitter.load_val(win64_arg_regs[i], arg_val, arg_ty)?;
                        }
                    }

                    let callee_label = *fn_labels.get(callee_index).ok_or_else(|| {
                        ForgeError::runtime(
                            778,
                            format!("missing callee label for index {callee_index}"),
                        )
                    })?;
                    emitter.asm.call(callee_label);

                    if let (Some(dst_val), Some(ret_ty)) = (dst, return_type) {
                        if ret_ty.is_float() {
                            if let Some(ft) = fused_xmm_target {
                                emit_mov_xmm(emitter.asm, ft, Xmm::Xmm0, ret_ty);
                                consumed_next = true;
                            } else {
                                emitter.store_xmm(dst_val, Xmm::Xmm0, ret_ty)?;
                            }
                        } else {
                            if !ret_ty.is_64_bit() {
                                emitter.asm.mov_rr32(Reg::Rax, Reg::Rax);
                            }
                            if let Some(ft) = fused_target {
                                emit_mov_rr(emitter.asm, ft, Reg::Rax, ret_ty);
                                consumed_next = true;
                            } else {
                                emitter.store_val(dst_val, Reg::Rax, ret_ty)?;
                            }
                        }
                    }

                    if pushed_roots > 0 {
                        let skip_pop = emitter.asm.create_label();
                        emitter.load_ctx_ptr(Reg::Rcx);
                        emitter.asm.test_rr64(Reg::Rcx, Reg::Rcx);
                        emitter.asm.jcc(Cond::E, skip_pop);
                        emitter.asm.mov_ri32(Reg::Rdx, pushed_roots.cast_signed());
                        emitter.call_helper(helper_pop_roots_off);
                        emitter.asm.bind_label(skip_pop)?;
                    }

                    emit_check_trap_slot(emitter.asm, trap_slot_addr, epilogue_label);
                }
                IrInst::LoadStaticI32 { dst, field_slot }
                | IrInst::LoadStaticI64 { dst, field_slot } => {
                    needs_helper_fault_stub = true;
                    let is_i64 = matches!(inst, IrInst::LoadStaticI64 { .. });
                    let ret_ty = if is_i64 { IrType::I64 } else { IrType::I32 };

                    emitter.emit_guard_runtime_context(trap_helper_fault_label);
                    emitter.load_ctx_ptr(Reg::Rcx);
                    emitter.asm.mov_ri32(Reg::Rdx, field_slot.cast_signed());
                    emitter.call_helper(helper_load_static_off);
                    emit_check_trap_slot(emitter.asm, trap_slot_addr, epilogue_label);

                    if !is_i64 {
                        emitter.asm.mov_rr32(Reg::Rax, Reg::Rax);
                    }
                    emitter.store_val(dst, Reg::Rax, ret_ty)?;
                }
                IrInst::StoreStaticI32 { field_slot, value }
                | IrInst::StoreStaticI64 { field_slot, value } => {
                    needs_helper_fault_stub = true;
                    let is_i64 = matches!(inst, IrInst::StoreStaticI64 { .. });

                    emitter.emit_guard_runtime_context(trap_helper_fault_label);
                    emitter.load_ctx_ptr(Reg::Rcx);
                    emitter.asm.mov_ri32(Reg::Rdx, field_slot.cast_signed());
                    if is_i64 {
                        emitter.load_val(Reg::R8, value, IrType::I64)?;
                    } else {
                        emitter.load_val(Reg::R8, value, IrType::I32)?;
                        emitter.asm.movsxd(Reg::R8, Reg::R8);
                    }
                    emitter.call_helper(helper_store_static_off);
                    emitter.asm.test_rr32(Reg::Rax, Reg::Rax);
                    emitter.asm.jcc(Cond::Ne, epilogue_label);
                }
                IrInst::LoadStaticF32 { dst, field_slot }
                | IrInst::LoadStaticF64 { dst, field_slot } => {
                    needs_helper_fault_stub = true;
                    let is_f64 = matches!(inst, IrInst::LoadStaticF64 { .. });
                    let ret_ty = if is_f64 { IrType::F64 } else { IrType::F32 };

                    emitter.emit_guard_runtime_context(trap_helper_fault_label);
                    emitter.load_ctx_ptr(Reg::Rcx);
                    emitter.asm.mov_ri32(Reg::Rdx, field_slot.cast_signed());
                    emitter.call_helper(helper_load_static_off);
                    emit_check_trap_slot(emitter.asm, trap_slot_addr, epilogue_label);

                    let target = plan.value_xmm(dst).unwrap_or(Xmm::Xmm0);
                    if is_f64 {
                        emitter.asm.movq_xmm_gpr(target, Reg::Rax);
                    } else {
                        emitter.asm.movd_xmm_gpr(target, Reg::Rax);
                    }
                    if plan.value_xmm(dst).is_none() {
                        emitter.store_xmm(dst, target, ret_ty)?;
                    }
                }
                IrInst::StoreStaticF32 { field_slot, value }
                | IrInst::StoreStaticF64 { field_slot, value } => {
                    needs_helper_fault_stub = true;
                    let is_f64 = matches!(inst, IrInst::StoreStaticF64 { .. });
                    let val_ty = if is_f64 { IrType::F64 } else { IrType::F32 };

                    emitter.emit_guard_runtime_context(trap_helper_fault_label);
                    emitter.load_ctx_ptr(Reg::Rcx);
                    emitter.asm.mov_ri32(Reg::Rdx, field_slot.cast_signed());
                    emitter.load_xmm(Xmm::Xmm0, value, val_ty)?;
                    if is_f64 {
                        emitter.asm.movq_gpr_xmm(Reg::R8, Xmm::Xmm0);
                    } else {
                        emitter.asm.movd_gpr_xmm(Reg::R8, Xmm::Xmm0);
                    }
                    emitter.call_helper(helper_store_static_off);
                    emitter.asm.test_rr32(Reg::Rax, Reg::Rax);
                    emitter.asm.jcc(Cond::Ne, epilogue_label);
                }
                IrInst::AllocArrayI32 { dst, length }
                | IrInst::AllocArrayF32 { dst, length }
                | IrInst::AllocArrayF64 { dst, length } => {
                    needs_helper_fault_stub = true;
                    emitter.emit_guard_runtime_context(trap_helper_fault_label);

                    let live_roots = collect_live_gc_disps(func, &layout, block, inst_idx, None)?;
                    let root_count = emit_copy_roots_to_buf(emitter.asm, &layout, &live_roots)?;

                    emitter.load_ctx_ptr(Reg::Rcx);
                    emitter.load_val(Reg::Rdx, length, IrType::I32)?;
                    if root_count > 0 {
                        emitter
                            .asm
                            .lea_rm64(Reg::R8, Reg::Rbp, layout.roots_buf_base()?);
                        emitter.asm.mov_ri32(Reg::R9, root_count.cast_signed());
                    } else {
                        emitter.asm.xor_rr32(Reg::R8, Reg::R8);
                        emitter.asm.xor_rr32(Reg::R9, Reg::R9);
                    }
                    let helper_off = match inst {
                        IrInst::AllocArrayI32 { .. } => helper_alloc_array_off,
                        IrInst::AllocArrayF32 { .. } => helper_alloc_array_f32_off,
                        IrInst::AllocArrayF64 { .. } => helper_alloc_array_f64_off,
                        _ => unreachable!(),
                    };
                    emitter.call_helper(helper_off);
                    emit_check_trap_slot(emitter.asm, trap_slot_addr, epilogue_label);
                    emitter.store_val(dst, Reg::Rax, IrType::GC_REF)?;
                }
                IrInst::AllocArrayI64 { dst, length }
                | IrInst::AllocArrayU8 { dst, length }
                | IrInst::AllocArrayU16 { dst, length } => {
                    needs_helper_fault_stub = true;
                    emitter.emit_guard_runtime_context(trap_helper_fault_label);

                    let live_roots = collect_live_gc_disps(func, &layout, block, inst_idx, None)?;
                    let root_count = emit_copy_roots_to_buf(emitter.asm, &layout, &live_roots)?;

                    let elem_tid = match inst {
                        IrInst::AllocArrayU8 { .. } => forge_gc::TypeId::BYTE,
                        IrInst::AllocArrayU16 { .. } => forge_gc::TypeId::CHAR,
                        _ => forge_gc::TypeId::INT64,
                    };
                    emitter.load_val(Reg::R8, length, IrType::I32)?;
                    emitter.load_ctx_ptr(Reg::Rcx);
                    emitter.asm.mov_ri32(Reg::Rdx, elem_tid.raw().cast_signed());
                    if root_count > 0 {
                        emitter
                            .asm
                            .lea_rm64(Reg::R9, Reg::Rbp, layout.roots_buf_base()?);
                        emitter.asm.mov_ri32(Reg::Rax, root_count.cast_signed());
                    } else {
                        emitter.asm.xor_rr32(Reg::R9, Reg::R9);
                        emitter.asm.xor_rr32(Reg::Rax, Reg::Rax);
                    }
                    emitter.asm.mov_mr64(Reg::Rsp, 32, Reg::Rax);
                    emitter.call_helper(helper_alloc_instance_off);
                    emit_check_trap_slot(emitter.asm, trap_slot_addr, epilogue_label);
                    emitter.store_val(dst, Reg::Rax, IrType::GC_REF)?;
                }
                IrInst::LoadArrayLen { dst, array }
                | IrInst::LoadStringLen { dst, string: array } => {
                    needs_helper_fault_stub = true;
                    emitter.emit_guard_runtime_context(trap_helper_fault_label);

                    emitter.load_ctx_ptr(Reg::Rcx);
                    emitter.load_val(Reg::Rdx, array, IrType::GC_REF)?;
                    emitter.call_helper(helper_array_len_off);
                    emit_check_trap_slot(emitter.asm, trap_slot_addr, epilogue_label);
                    emitter.asm.mov_rr32(Reg::Rax, Reg::Rax);
                    emitter.store_val(dst, Reg::Rax, IrType::I32)?;
                }
                IrInst::LoadArrayElemI32 { dst, array, index }
                | IrInst::LoadArrayElemU8 { dst, array, index }
                | IrInst::LoadArrayElemU16 { dst, array, index }
                | IrInst::LoadStringChar {
                    dst,
                    string: array,
                    index,
                } => {
                    needs_helper_fault_stub = true;
                    emitter.emit_guard_runtime_context(trap_helper_fault_label);

                    emitter.load_ctx_ptr(Reg::Rcx);
                    emitter.load_val(Reg::Rdx, array, IrType::GC_REF)?;
                    emitter.load_val(Reg::R8, index, IrType::I32)?;
                    emitter.call_helper(helper_array_load_off);
                    emit_check_trap_slot(emitter.asm, trap_slot_addr, epilogue_label);
                    emitter.asm.mov_rr32(Reg::Rax, Reg::Rax);
                    emitter.store_val(dst, Reg::Rax, IrType::I32)?;
                }
                IrInst::LoadArrayElemI64 { dst, array, index } => {
                    needs_helper_fault_stub = true;
                    emitter.emit_guard_runtime_context(trap_helper_fault_label);

                    emitter.load_ctx_ptr(Reg::Rcx);
                    emitter.load_val(Reg::Rdx, array, IrType::GC_REF)?;
                    emitter.load_val(Reg::R8, index, IrType::I32)?;
                    emitter.call_helper(helper_array_load_f64_off);
                    emit_check_trap_slot(emitter.asm, trap_slot_addr, epilogue_label);
                    emitter.store_val(dst, Reg::Rax, IrType::I64)?;
                }
                IrInst::LoadArrayElemF32 { dst, array, index }
                | IrInst::LoadArrayElemF64 { dst, array, index } => {
                    needs_helper_fault_stub = true;
                    let is_f64 = matches!(inst, IrInst::LoadArrayElemF64 { .. });
                    let elem_ty = if is_f64 { IrType::F64 } else { IrType::F32 };
                    emitter.emit_guard_runtime_context(trap_helper_fault_label);

                    emitter.load_ctx_ptr(Reg::Rcx);
                    emitter.load_val(Reg::Rdx, array, IrType::GC_REF)?;
                    emitter.load_val(Reg::R8, index, IrType::I32)?;
                    emitter.call_helper(if is_f64 {
                        helper_array_load_f64_off
                    } else {
                        helper_array_load_f32_off
                    });
                    emit_check_trap_slot(emitter.asm, trap_slot_addr, epilogue_label);
                    let target = plan.value_xmm(dst).unwrap_or(Xmm::Xmm0);
                    if is_f64 {
                        emitter.asm.movq_xmm_gpr(target, Reg::Rax);
                    } else {
                        emitter.asm.movd_xmm_gpr(target, Reg::Rax);
                    }
                    if plan.value_xmm(dst).is_none() {
                        emitter.store_xmm(dst, target, elem_ty)?;
                    }
                }
                IrInst::StoreArrayElemI32 {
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
                } => {
                    needs_helper_fault_stub = true;
                    emitter.emit_guard_runtime_context(trap_helper_fault_label);

                    emitter.load_ctx_ptr(Reg::Rcx);
                    emitter.load_val(Reg::Rdx, array, IrType::GC_REF)?;
                    emitter.load_val(Reg::R8, index, IrType::I32)?;
                    emitter.load_val(Reg::R9, value, IrType::I32)?;
                    emitter.call_helper(helper_array_store_off);
                    emitter.asm.test_rr32(Reg::Rax, Reg::Rax);
                    emitter.asm.jcc(Cond::Ne, epilogue_label);
                }
                IrInst::StoreArrayElemI64 {
                    array,
                    index,
                    value,
                } => {
                    needs_helper_fault_stub = true;
                    emitter.emit_guard_runtime_context(trap_helper_fault_label);

                    emitter.load_ctx_ptr(Reg::Rcx);
                    emitter.load_val(Reg::Rdx, array, IrType::GC_REF)?;
                    emitter.load_val(Reg::R8, index, IrType::I32)?;
                    emitter.load_val(Reg::R9, value, IrType::I64)?;
                    emitter.call_helper(helper_array_store_f64_off);
                    emitter.asm.test_rr32(Reg::Rax, Reg::Rax);
                    emitter.asm.jcc(Cond::Ne, epilogue_label);
                }
                IrInst::StoreArrayElemF32 {
                    array,
                    index,
                    value,
                }
                | IrInst::StoreArrayElemF64 {
                    array,
                    index,
                    value,
                } => {
                    needs_helper_fault_stub = true;
                    let is_f64 = matches!(inst, IrInst::StoreArrayElemF64 { .. });
                    let elem_ty = if is_f64 { IrType::F64 } else { IrType::F32 };
                    emitter.emit_guard_runtime_context(trap_helper_fault_label);

                    emitter.load_ctx_ptr(Reg::Rcx);
                    emitter.load_val(Reg::Rdx, array, IrType::GC_REF)?;
                    emitter.load_val(Reg::R8, index, IrType::I32)?;
                    emitter.load_xmm(Xmm::Xmm0, value, elem_ty)?;
                    if is_f64 {
                        emitter.asm.movq_gpr_xmm(Reg::R9, Xmm::Xmm0);
                    } else {
                        emitter.asm.movd_gpr_xmm(Reg::R9, Xmm::Xmm0);
                    }
                    emitter.call_helper(if is_f64 {
                        helper_array_store_f64_off
                    } else {
                        helper_array_store_f32_off
                    });
                    emitter.asm.test_rr32(Reg::Rax, Reg::Rax);
                    emitter.asm.jcc(Cond::Ne, epilogue_label);
                }
                IrInst::ResolveArrayDataPtr {
                    dst,
                    array,
                    elem_kind,
                } => {
                    needs_helper_fault_stub = true;
                    emitter.emit_guard_runtime_context(trap_helper_fault_label);
                    emitter.load_ctx_ptr(Reg::Rcx);
                    emitter.load_val(Reg::Rdx, array, IrType::GC_REF)?;
                    emitter
                        .asm
                        .mov_ri32(Reg::R8, elem_kind.data_ptr_query_code().cast_signed());
                    emitter.call_helper(helper_resolve_array_view_off);
                    emitter.store_val(dst, Reg::Rax, IrType::RAW_PTR)?;
                }
                IrInst::ResolveArrayLen {
                    dst,
                    array,
                    elem_kind,
                } => {
                    needs_helper_fault_stub = true;
                    emitter.emit_guard_runtime_context(trap_helper_fault_label);
                    emitter.load_ctx_ptr(Reg::Rcx);
                    emitter.load_val(Reg::Rdx, array, IrType::GC_REF)?;
                    emitter
                        .asm
                        .mov_ri32(Reg::R8, elem_kind.len_query_code().cast_signed());
                    emitter.call_helper(helper_resolve_array_view_off);
                    emitter.asm.mov_rr32(Reg::Rax, Reg::Rax);
                    emitter.store_val(dst, Reg::Rax, IrType::I32)?;
                }
                IrInst::FastLoadArrayLen {
                    dst, data_ptr, len, ..
                } => {
                    needs_null_ref_stub = true;
                    let base_reg = if let Some(r) = plan.value_reg(data_ptr) {
                        r
                    } else {
                        emitter.load_val(Reg::Rdx, data_ptr, IrType::RAW_PTR)?;
                        Reg::Rdx
                    };
                    emitter.asm.test_rr64(base_reg, base_reg);
                    emitter.asm.jcc(Cond::E, trap_null_ref_label);
                    let target = fused_target
                        .or_else(|| plan.value_reg(dst))
                        .unwrap_or(Reg::Rax);
                    emitter.load_val(target, len, IrType::I32)?;
                    if fused_target.is_none() && plan.value_reg(dst).is_none() {
                        emitter.store_val(dst, target, IrType::I32)?;
                    }
                    consumed_next = fused_target.is_some();
                }
                IrInst::FastLoadArrayElemI32 {
                    dst,
                    data_ptr,
                    len,
                    index,
                    bounds_proven,
                    ..
                } => {
                    let base_reg = if let Some(r) = plan.value_reg(data_ptr) {
                        r
                    } else {
                        emitter.load_val(Reg::Rdx, data_ptr, IrType::RAW_PTR)?;
                        Reg::Rdx
                    };
                    let idx_reg = if bounds_proven {
                        if let Some(r) = plan.value_reg(index) {
                            r
                        } else {
                            emitter.load_val(Reg::Rax, index, IrType::I32)?;
                            Reg::Rax
                        }
                    } else {
                        needs_null_ref_stub = true;
                        needs_index_oob_stub = true;
                        emitter.load_val(Reg::Rax, index, IrType::I32)?;
                        let trap_label = null_or_oob_stubs
                            .entry(base_reg.code())
                            .or_insert_with(|| (base_reg, emitter.asm.create_label()))
                            .1;
                        if let Some(len_r) = plan.value_reg(len) {
                            emitter.asm.cmp_rr32(Reg::Rax, len_r);
                        } else {
                            emitter.load_val(Reg::Rcx, len, IrType::I32)?;
                            emitter.asm.cmp_rr32(Reg::Rax, Reg::Rcx);
                        }
                        emitter.asm.jcc(Cond::Ae, trap_label);
                        Reg::Rax
                    };
                    let target = fused_target
                        .or_else(|| plan.value_reg(dst))
                        .unwrap_or(Reg::Rcx);
                    emitter.asm.mov_rm32_indexed(target, base_reg, idx_reg, 4)?;
                    if fused_target.is_none() && plan.value_reg(dst).is_none() {
                        emitter.store_val(dst, target, IrType::I32)?;
                    }
                    consumed_next = fused_target.is_some();
                }
                IrInst::FastStoreArrayElemI32 {
                    data_ptr,
                    len,
                    index,
                    value,
                    bounds_proven,
                    ..
                } => {
                    let base_reg = if let Some(r) = plan.value_reg(data_ptr) {
                        r
                    } else {
                        emitter.load_val(Reg::Rdx, data_ptr, IrType::RAW_PTR)?;
                        Reg::Rdx
                    };
                    let idx_reg = if bounds_proven {
                        if let Some(r) = plan.value_reg(index) {
                            r
                        } else {
                            emitter.load_val(Reg::Rax, index, IrType::I32)?;
                            Reg::Rax
                        }
                    } else {
                        needs_null_ref_stub = true;
                        needs_index_oob_stub = true;
                        emitter.load_val(Reg::Rax, index, IrType::I32)?;
                        let trap_label = null_or_oob_stubs
                            .entry(base_reg.code())
                            .or_insert_with(|| (base_reg, emitter.asm.create_label()))
                            .1;
                        if let Some(len_r) = plan.value_reg(len) {
                            emitter.asm.cmp_rr32(Reg::Rax, len_r);
                        } else {
                            emitter.load_val(Reg::Rcx, len, IrType::I32)?;
                            emitter.asm.cmp_rr32(Reg::Rax, Reg::Rcx);
                        }
                        emitter.asm.jcc(Cond::Ae, trap_label);
                        Reg::Rax
                    };
                    let val_r = if let Some(vr) = plan.value_reg(value) {
                        vr
                    } else {
                        emitter.load_val(Reg::Rcx, value, IrType::I32)?;
                        Reg::Rcx
                    };
                    emitter.asm.mov_mr32_indexed(base_reg, idx_reg, 4, val_r)?;
                }
                IrInst::FastLoadArrayElemI64 {
                    dst,
                    data_ptr,
                    len,
                    index,
                    bounds_proven,
                    ..
                } => {
                    let base_reg = if let Some(r) = plan.value_reg(data_ptr) {
                        r
                    } else {
                        emitter.load_val(Reg::Rdx, data_ptr, IrType::RAW_PTR)?;
                        Reg::Rdx
                    };
                    let idx_reg = if bounds_proven {
                        if let Some(r) = plan.value_reg(index) {
                            r
                        } else {
                            emitter.load_val(Reg::Rax, index, IrType::I32)?;
                            Reg::Rax
                        }
                    } else {
                        needs_null_ref_stub = true;
                        needs_index_oob_stub = true;
                        emitter.load_val(Reg::Rax, index, IrType::I32)?;
                        let trap_label = null_or_oob_stubs
                            .entry(base_reg.code())
                            .or_insert_with(|| (base_reg, emitter.asm.create_label()))
                            .1;
                        if let Some(len_r) = plan.value_reg(len) {
                            emitter.asm.cmp_rr32(Reg::Rax, len_r);
                        } else {
                            emitter.load_val(Reg::Rcx, len, IrType::I32)?;
                            emitter.asm.cmp_rr32(Reg::Rax, Reg::Rcx);
                        }
                        emitter.asm.jcc(Cond::Ae, trap_label);
                        Reg::Rax
                    };
                    let target = fused_target
                        .or_else(|| plan.value_reg(dst))
                        .unwrap_or(Reg::Rcx);
                    emitter.asm.mov_rm64_indexed(target, base_reg, idx_reg, 8)?;
                    if fused_target.is_none() && plan.value_reg(dst).is_none() {
                        emitter.store_val(dst, target, IrType::I64)?;
                    }
                    consumed_next = fused_target.is_some();
                }
                IrInst::FastStoreArrayElemI64 {
                    data_ptr,
                    len,
                    index,
                    value,
                    bounds_proven,
                    ..
                } => {
                    let base_reg = if let Some(r) = plan.value_reg(data_ptr) {
                        r
                    } else {
                        emitter.load_val(Reg::Rdx, data_ptr, IrType::RAW_PTR)?;
                        Reg::Rdx
                    };
                    let idx_reg = if bounds_proven {
                        if let Some(r) = plan.value_reg(index) {
                            r
                        } else {
                            emitter.load_val(Reg::Rax, index, IrType::I32)?;
                            Reg::Rax
                        }
                    } else {
                        needs_null_ref_stub = true;
                        needs_index_oob_stub = true;
                        emitter.load_val(Reg::Rax, index, IrType::I32)?;
                        let trap_label = null_or_oob_stubs
                            .entry(base_reg.code())
                            .or_insert_with(|| (base_reg, emitter.asm.create_label()))
                            .1;
                        if let Some(len_r) = plan.value_reg(len) {
                            emitter.asm.cmp_rr32(Reg::Rax, len_r);
                        } else {
                            emitter.load_val(Reg::Rcx, len, IrType::I32)?;
                            emitter.asm.cmp_rr32(Reg::Rax, Reg::Rcx);
                        }
                        emitter.asm.jcc(Cond::Ae, trap_label);
                        Reg::Rax
                    };
                    let val_r = if let Some(vr) = plan.value_reg(value) {
                        vr
                    } else {
                        emitter.load_val(Reg::Rcx, value, IrType::I64)?;
                        Reg::Rcx
                    };
                    emitter.asm.mov_mr64_indexed(base_reg, idx_reg, 8, val_r)?;
                }
                IrInst::FastLoadArrayElemU8 {
                    dst,
                    data_ptr,
                    len,
                    index,
                    bounds_proven,
                    ..
                } => {
                    let base_reg = if let Some(r) = plan.value_reg(data_ptr) {
                        r
                    } else {
                        emitter.load_val(Reg::Rdx, data_ptr, IrType::RAW_PTR)?;
                        Reg::Rdx
                    };
                    let idx_reg = if bounds_proven {
                        if let Some(r) = plan.value_reg(index) {
                            r
                        } else {
                            emitter.load_val(Reg::Rax, index, IrType::I32)?;
                            Reg::Rax
                        }
                    } else {
                        needs_null_ref_stub = true;
                        needs_index_oob_stub = true;
                        emitter.load_val(Reg::Rax, index, IrType::I32)?;
                        let trap_label = null_or_oob_stubs
                            .entry(base_reg.code())
                            .or_insert_with(|| (base_reg, emitter.asm.create_label()))
                            .1;
                        if let Some(len_r) = plan.value_reg(len) {
                            emitter.asm.cmp_rr32(Reg::Rax, len_r);
                        } else {
                            emitter.load_val(Reg::Rcx, len, IrType::I32)?;
                            emitter.asm.cmp_rr32(Reg::Rax, Reg::Rcx);
                        }
                        emitter.asm.jcc(Cond::Ae, trap_label);
                        Reg::Rax
                    };
                    let target = fused_target
                        .or_else(|| plan.value_reg(dst))
                        .unwrap_or(Reg::Rcx);
                    emitter
                        .asm
                        .movzx_rm8_indexed(target, base_reg, idx_reg, 1)?;
                    if fused_target.is_none() && plan.value_reg(dst).is_none() {
                        emitter.store_val(dst, target, IrType::I32)?;
                    }
                    consumed_next = fused_target.is_some();
                }
                IrInst::FastStoreArrayElemU8 {
                    data_ptr,
                    len,
                    index,
                    value,
                    bounds_proven,
                    ..
                } => {
                    let base_reg = if let Some(r) = plan.value_reg(data_ptr) {
                        r
                    } else {
                        emitter.load_val(Reg::Rdx, data_ptr, IrType::RAW_PTR)?;
                        Reg::Rdx
                    };
                    let idx_reg = if bounds_proven {
                        if let Some(r) = plan.value_reg(index) {
                            r
                        } else {
                            emitter.load_val(Reg::Rax, index, IrType::I32)?;
                            Reg::Rax
                        }
                    } else {
                        needs_null_ref_stub = true;
                        needs_index_oob_stub = true;
                        emitter.load_val(Reg::Rax, index, IrType::I32)?;
                        let trap_label = null_or_oob_stubs
                            .entry(base_reg.code())
                            .or_insert_with(|| (base_reg, emitter.asm.create_label()))
                            .1;
                        if let Some(len_r) = plan.value_reg(len) {
                            emitter.asm.cmp_rr32(Reg::Rax, len_r);
                        } else {
                            emitter.load_val(Reg::Rcx, len, IrType::I32)?;
                            emitter.asm.cmp_rr32(Reg::Rax, Reg::Rcx);
                        }
                        emitter.asm.jcc(Cond::Ae, trap_label);
                        Reg::Rax
                    };
                    let val_r = if let Some(vr) = plan.value_reg(value) {
                        vr
                    } else {
                        emitter.load_val(Reg::Rcx, value, IrType::I32)?;
                        Reg::Rcx
                    };
                    emitter.asm.mov_mr8_indexed(base_reg, idx_reg, 1, val_r)?;
                }
                IrInst::FastLoadArrayElemU16 {
                    dst,
                    data_ptr,
                    len,
                    index,
                    bounds_proven,
                    ..
                }
                | IrInst::FastLoadStringChar {
                    dst,
                    data_ptr,
                    len,
                    index,
                    bounds_proven,
                    ..
                } => {
                    let base_reg = if let Some(r) = plan.value_reg(data_ptr) {
                        r
                    } else {
                        emitter.load_val(Reg::Rdx, data_ptr, IrType::RAW_PTR)?;
                        Reg::Rdx
                    };
                    let idx_reg = if bounds_proven {
                        if let Some(r) = plan.value_reg(index) {
                            r
                        } else {
                            emitter.load_val(Reg::Rax, index, IrType::I32)?;
                            Reg::Rax
                        }
                    } else {
                        needs_null_ref_stub = true;
                        needs_index_oob_stub = true;
                        emitter.load_val(Reg::Rax, index, IrType::I32)?;
                        let trap_label = null_or_oob_stubs
                            .entry(base_reg.code())
                            .or_insert_with(|| (base_reg, emitter.asm.create_label()))
                            .1;
                        if let Some(len_r) = plan.value_reg(len) {
                            emitter.asm.cmp_rr32(Reg::Rax, len_r);
                        } else {
                            emitter.load_val(Reg::Rcx, len, IrType::I32)?;
                            emitter.asm.cmp_rr32(Reg::Rax, Reg::Rcx);
                        }
                        emitter.asm.jcc(Cond::Ae, trap_label);
                        Reg::Rax
                    };
                    let target = fused_target
                        .or_else(|| plan.value_reg(dst))
                        .unwrap_or(Reg::Rcx);
                    emitter
                        .asm
                        .movzx_rm16_indexed(target, base_reg, idx_reg, 2)?;
                    if fused_target.is_none() && plan.value_reg(dst).is_none() {
                        emitter.store_val(dst, target, IrType::I32)?;
                    }
                    consumed_next = fused_target.is_some();
                }
                IrInst::FastStoreArrayElemU16 {
                    data_ptr,
                    len,
                    index,
                    value,
                    bounds_proven,
                    ..
                } => {
                    let base_reg = if let Some(r) = plan.value_reg(data_ptr) {
                        r
                    } else {
                        emitter.load_val(Reg::Rdx, data_ptr, IrType::RAW_PTR)?;
                        Reg::Rdx
                    };
                    let idx_reg = if bounds_proven {
                        if let Some(r) = plan.value_reg(index) {
                            r
                        } else {
                            emitter.load_val(Reg::Rax, index, IrType::I32)?;
                            Reg::Rax
                        }
                    } else {
                        needs_null_ref_stub = true;
                        needs_index_oob_stub = true;
                        emitter.load_val(Reg::Rax, index, IrType::I32)?;
                        let trap_label = null_or_oob_stubs
                            .entry(base_reg.code())
                            .or_insert_with(|| (base_reg, emitter.asm.create_label()))
                            .1;
                        if let Some(len_r) = plan.value_reg(len) {
                            emitter.asm.cmp_rr32(Reg::Rax, len_r);
                        } else {
                            emitter.load_val(Reg::Rcx, len, IrType::I32)?;
                            emitter.asm.cmp_rr32(Reg::Rax, Reg::Rcx);
                        }
                        emitter.asm.jcc(Cond::Ae, trap_label);
                        Reg::Rax
                    };
                    let val_r = if let Some(vr) = plan.value_reg(value) {
                        vr
                    } else {
                        emitter.load_val(Reg::Rcx, value, IrType::I32)?;
                        Reg::Rcx
                    };
                    emitter.asm.mov_mr16_indexed(base_reg, idx_reg, 2, val_r)?;
                }
                IrInst::FastLoadArrayElemF32 {
                    dst,
                    data_ptr,
                    len,
                    index,
                    bounds_proven,
                    ..
                }
                | IrInst::FastLoadArrayElemF64 {
                    dst,
                    data_ptr,
                    len,
                    index,
                    bounds_proven,
                    ..
                } => {
                    let is_f64 = matches!(inst, IrInst::FastLoadArrayElemF64 { .. });
                    let elem_ty = if is_f64 { IrType::F64 } else { IrType::F32 };
                    let base_reg = if let Some(r) = plan.value_reg(data_ptr) {
                        r
                    } else {
                        emitter.load_val(Reg::Rdx, data_ptr, IrType::RAW_PTR)?;
                        Reg::Rdx
                    };
                    let idx_reg = if bounds_proven {
                        if let Some(r) = plan.value_reg(index) {
                            r
                        } else {
                            emitter.load_val(Reg::Rax, index, IrType::I32)?;
                            Reg::Rax
                        }
                    } else {
                        needs_null_ref_stub = true;
                        needs_index_oob_stub = true;
                        emitter.load_val(Reg::Rax, index, IrType::I32)?;
                        let trap_label = null_or_oob_stubs
                            .entry(base_reg.code())
                            .or_insert_with(|| (base_reg, emitter.asm.create_label()))
                            .1;
                        if let Some(len_r) = plan.value_reg(len) {
                            emitter.asm.cmp_rr32(Reg::Rax, len_r);
                        } else {
                            emitter.load_val(Reg::Rcx, len, IrType::I32)?;
                            emitter.asm.cmp_rr32(Reg::Rax, Reg::Rcx);
                        }
                        emitter.asm.jcc(Cond::Ae, trap_label);
                        Reg::Rax
                    };
                    let target = fused_xmm_target
                        .or_else(|| plan.value_xmm(dst))
                        .unwrap_or(Xmm::Xmm0);
                    if is_f64 {
                        emitter.asm.movsd_rm_indexed(target, base_reg, idx_reg, 8)?;
                    } else {
                        emitter.asm.movss_rm_indexed(target, base_reg, idx_reg, 4)?;
                    }
                    if fused_xmm_target.is_none() && plan.value_xmm(dst).is_none() {
                        emitter.store_xmm(dst, target, elem_ty)?;
                    }
                    consumed_next = fused_xmm_target.is_some();
                }
                IrInst::FastStoreArrayElemF32 {
                    data_ptr,
                    len,
                    index,
                    value,
                    bounds_proven,
                    ..
                }
                | IrInst::FastStoreArrayElemF64 {
                    data_ptr,
                    len,
                    index,
                    value,
                    bounds_proven,
                    ..
                } => {
                    let is_f64 = matches!(inst, IrInst::FastStoreArrayElemF64 { .. });
                    let elem_ty = if is_f64 { IrType::F64 } else { IrType::F32 };
                    // Resolve float value BEFORE loading index into RAX, because materializing
                    // a non-zero InlineConstF32/F64 into XMM0 uses RAX as scratch!
                    let val_x = if let Some(vx) = plan.value_xmm(value) {
                        vx
                    } else {
                        emitter.load_xmm(Xmm::Xmm0, value, elem_ty)?;
                        Xmm::Xmm0
                    };
                    let base_reg = if let Some(r) = plan.value_reg(data_ptr) {
                        r
                    } else {
                        emitter.load_val(Reg::Rdx, data_ptr, IrType::RAW_PTR)?;
                        Reg::Rdx
                    };
                    let idx_reg = if bounds_proven {
                        if let Some(r) = plan.value_reg(index) {
                            r
                        } else {
                            emitter.load_val(Reg::Rax, index, IrType::I32)?;
                            Reg::Rax
                        }
                    } else {
                        needs_null_ref_stub = true;
                        needs_index_oob_stub = true;
                        emitter.load_val(Reg::Rax, index, IrType::I32)?;
                        let trap_label = null_or_oob_stubs
                            .entry(base_reg.code())
                            .or_insert_with(|| (base_reg, emitter.asm.create_label()))
                            .1;
                        if let Some(len_r) = plan.value_reg(len) {
                            emitter.asm.cmp_rr32(Reg::Rax, len_r);
                        } else {
                            emitter.load_val(Reg::Rcx, len, IrType::I32)?;
                            emitter.asm.cmp_rr32(Reg::Rax, Reg::Rcx);
                        }
                        emitter.asm.jcc(Cond::Ae, trap_label);
                        Reg::Rax
                    };
                    if is_f64 {
                        emitter.asm.movsd_mr_indexed(base_reg, idx_reg, 8, val_x)?;
                    } else {
                        emitter.asm.movss_mr_indexed(base_reg, idx_reg, 4, val_x)?;
                    }
                }
                IrInst::AllocInstance {
                    dst,
                    type_id,
                    field_count,
                } => {
                    needs_helper_fault_stub = true;
                    emitter.emit_guard_runtime_context(trap_helper_fault_label);

                    let live_roots = collect_live_gc_disps(func, &layout, block, inst_idx, None)?;
                    let root_count = emit_copy_roots_to_buf(emitter.asm, &layout, &live_roots)?;

                    emitter.load_ctx_ptr(Reg::Rcx);
                    emitter.asm.mov_ri32(Reg::Rdx, type_id.cast_signed());
                    emitter.asm.mov_ri32(Reg::R8, field_count.cast_signed());
                    if root_count > 0 {
                        emitter
                            .asm
                            .lea_rm64(Reg::R9, Reg::Rbp, layout.roots_buf_base()?);
                        emitter.asm.mov_ri32(Reg::Rax, root_count.cast_signed());
                    } else {
                        emitter.asm.xor_rr32(Reg::R9, Reg::R9);
                        emitter.asm.xor_rr32(Reg::Rax, Reg::Rax);
                    }
                    emitter.asm.mov_mr64(Reg::Rsp, 32, Reg::Rax);
                    emitter.call_helper(helper_alloc_instance_off);
                    emit_check_trap_slot(emitter.asm, trap_slot_addr, epilogue_label);
                    emitter.store_val(dst, Reg::Rax, IrType::GC_REF)?;
                }
                IrInst::LoadFieldI32 {
                    dst,
                    object,
                    field_slot,
                } => {
                    needs_helper_fault_stub = true;
                    emitter.emit_guard_runtime_context(trap_helper_fault_label);

                    emitter.load_ctx_ptr(Reg::Rcx);
                    emitter.load_val(Reg::Rdx, object, IrType::GC_REF)?;
                    emitter.asm.mov_ri32(Reg::R8, field_slot.cast_signed());
                    emitter.call_helper(helper_load_field_i32_off);
                    emit_check_trap_slot(emitter.asm, trap_slot_addr, epilogue_label);
                    emitter.asm.mov_rr32(Reg::Rax, Reg::Rax);
                    emitter.store_val(dst, Reg::Rax, IrType::I32)?;
                }
                IrInst::LoadFieldF32 {
                    dst,
                    object,
                    field_slot,
                }
                | IrInst::LoadFieldF64 {
                    dst,
                    object,
                    field_slot,
                } => {
                    needs_helper_fault_stub = true;
                    let is_f64 = matches!(inst, IrInst::LoadFieldF64 { .. });
                    let field_ty = if is_f64 { IrType::F64 } else { IrType::F32 };
                    emitter.emit_guard_runtime_context(trap_helper_fault_label);

                    emitter.load_ctx_ptr(Reg::Rcx);
                    emitter.load_val(Reg::Rdx, object, IrType::GC_REF)?;
                    emitter.asm.mov_ri32(Reg::R8, field_slot.cast_signed());
                    emitter.call_helper(if is_f64 {
                        helper_load_field_f64_off
                    } else {
                        helper_load_field_f32_off
                    });
                    emit_check_trap_slot(emitter.asm, trap_slot_addr, epilogue_label);
                    let target = plan.value_xmm(dst).unwrap_or(Xmm::Xmm0);
                    if is_f64 {
                        emitter.asm.movq_xmm_gpr(target, Reg::Rax);
                    } else {
                        emitter.asm.movd_xmm_gpr(target, Reg::Rax);
                    }
                    if plan.value_xmm(dst).is_none() {
                        emitter.store_xmm(dst, target, field_ty)?;
                    }
                }
                IrInst::StoreFieldI32 {
                    object,
                    field_slot,
                    value,
                } => {
                    needs_helper_fault_stub = true;
                    emitter.emit_guard_runtime_context(trap_helper_fault_label);

                    emitter.load_ctx_ptr(Reg::Rcx);
                    emitter.load_val(Reg::Rdx, object, IrType::GC_REF)?;
                    emitter.asm.mov_ri32(Reg::R8, field_slot.cast_signed());
                    emitter.load_val(Reg::R9, value, IrType::I32)?;
                    emitter.call_helper(helper_store_field_i32_off);
                    emitter.asm.test_rr32(Reg::Rax, Reg::Rax);
                    emitter.asm.jcc(Cond::Ne, epilogue_label);
                }
                IrInst::StoreFieldF32 {
                    object,
                    field_slot,
                    value,
                }
                | IrInst::StoreFieldF64 {
                    object,
                    field_slot,
                    value,
                } => {
                    needs_helper_fault_stub = true;
                    let is_f64 = matches!(inst, IrInst::StoreFieldF64 { .. });
                    let field_ty = if is_f64 { IrType::F64 } else { IrType::F32 };
                    emitter.emit_guard_runtime_context(trap_helper_fault_label);

                    emitter.load_ctx_ptr(Reg::Rcx);
                    emitter.load_val(Reg::Rdx, object, IrType::GC_REF)?;
                    emitter.asm.mov_ri32(Reg::R8, field_slot.cast_signed());
                    emitter.load_xmm(Xmm::Xmm0, value, field_ty)?;
                    if is_f64 {
                        emitter.asm.movq_gpr_xmm(Reg::R9, Xmm::Xmm0);
                    } else {
                        emitter.asm.movd_gpr_xmm(Reg::R9, Xmm::Xmm0);
                    }
                    emitter.call_helper(if is_f64 {
                        helper_store_field_f64_off
                    } else {
                        helper_store_field_f32_off
                    });
                    emitter.asm.test_rr32(Reg::Rax, Reg::Rax);
                    emitter.asm.jcc(Cond::Ne, epilogue_label);
                }
                IrInst::LoadFieldRef {
                    dst,
                    object,
                    field_slot,
                } => {
                    needs_helper_fault_stub = true;
                    emitter.emit_guard_runtime_context(trap_helper_fault_label);

                    emitter.load_ctx_ptr(Reg::Rcx);
                    emitter.load_val(Reg::Rdx, object, IrType::GC_REF)?;
                    emitter.asm.mov_ri32(Reg::R8, field_slot.cast_signed());
                    emitter.call_helper(helper_load_field_ref_off);
                    emit_check_trap_slot(emitter.asm, trap_slot_addr, epilogue_label);
                    emitter.store_val(dst, Reg::Rax, IrType::GC_REF)?;
                }
                IrInst::StoreFieldRef {
                    object,
                    field_slot,
                    value,
                } => {
                    needs_helper_fault_stub = true;
                    emitter.emit_guard_runtime_context(trap_helper_fault_label);

                    emitter.load_ctx_ptr(Reg::Rcx);
                    emitter.load_val(Reg::Rdx, object, IrType::GC_REF)?;
                    emitter.asm.mov_ri32(Reg::R8, field_slot.cast_signed());
                    emitter.load_val(Reg::R9, value, IrType::GC_REF)?;
                    emitter.call_helper(helper_store_field_ref_off);
                    emitter.asm.test_rr32(Reg::Rax, Reg::Rax);
                    emitter.asm.jcc(Cond::Ne, epilogue_label);
                }
                IrInst::Safepoint {
                    id,
                    ref live_gc_slots,
                } => {
                    let mut rbp_offsets = Vec::with_capacity(live_gc_slots.len());
                    for &slot in live_gc_slots {
                        rbp_offsets.push(layout.local_disp(slot)?);
                    }
                    safepoint_entries.push(GcStackMapEntry {
                        code_offset: emitter.asm.offset(),
                        safepoint_id: id,
                        rbp_offsets,
                    });
                }
                IrInst::SafepointPoll {
                    id,
                    ref live_gc_slots,
                } => {
                    let mut rbp_offsets = Vec::with_capacity(live_gc_slots.len());
                    for &slot in live_gc_slots {
                        rbp_offsets.push(layout.local_disp(slot)?);
                    }
                    safepoint_entries.push(GcStackMapEntry {
                        code_offset: emitter.asm.offset(),
                        safepoint_id: id,
                        rbp_offsets,
                    });

                    if bindings.ctx_slot != 0 && bindings.helper_table != 0 {
                        needs_budget_stub = true;
                        let all_live_roots = collect_live_gc_disps(
                            func,
                            &layout,
                            block,
                            inst_idx,
                            Some(live_gc_slots.as_slice()),
                        )?;

                        let skip_poll = emitter.asm.create_label();
                        if let Some(ctx_r) = plan.ctx_reg {
                            emitter.asm.test_rr64(ctx_r, ctx_r);
                            emitter.asm.jcc(Cond::E, skip_poll);
                            // Unified step budget decrement on every Tier 2 loop back-edge (`F-05`).
                            let skip_budget = emitter.asm.create_label();
                            emitter.asm.mov_rm32(Reg::Rax, ctx_r, 4);
                            emitter.asm.test_rr32(Reg::Rax, Reg::Rax);
                            emitter.asm.jcc(Cond::E, skip_budget);
                            emitter.asm.mov_rm64(Reg::Rax, ctx_r, 8);
                            emitter.asm.sub_ri64(Reg::Rax, 1);
                            emitter.asm.mov_mr64(ctx_r, 8, Reg::Rax);
                            emitter.asm.cmp_ri64(Reg::Rax, 0);
                            emitter.asm.jcc(Cond::L, trap_budget_label);
                            emitter.asm.bind_label(skip_budget)?;
                            // Fast path: skip FFI GC poll if ActiveHelperContext::gc_poll_needed == 0.
                            emitter.asm.mov_rm32(Reg::Rax, ctx_r, 0);
                            emitter.asm.test_rr32(Reg::Rax, Reg::Rax);
                            emitter.asm.jcc(Cond::E, skip_poll);
                        } else if let Some(disp) = layout.ctx_disp {
                            emitter.asm.mov_rm64(Reg::Rcx, Reg::Rbp, disp);
                            emitter.asm.test_rr64(Reg::Rcx, Reg::Rcx);
                            emitter.asm.jcc(Cond::E, skip_poll);
                            let skip_budget = emitter.asm.create_label();
                            emitter.asm.mov_rm32(Reg::Rax, Reg::Rcx, 4);
                            emitter.asm.test_rr32(Reg::Rax, Reg::Rax);
                            emitter.asm.jcc(Cond::E, skip_budget);
                            emitter.asm.mov_rm64(Reg::Rax, Reg::Rcx, 8);
                            emitter.asm.sub_ri64(Reg::Rax, 1);
                            emitter.asm.mov_mr64(Reg::Rcx, 8, Reg::Rax);
                            emitter.asm.cmp_ri64(Reg::Rax, 0);
                            emitter.asm.jcc(Cond::L, trap_budget_label);
                            emitter.asm.bind_label(skip_budget)?;
                            emitter.asm.mov_rm32(Reg::Rax, Reg::Rcx, 0);
                            emitter.asm.test_rr32(Reg::Rax, Reg::Rax);
                            emitter.asm.jcc(Cond::E, skip_poll);
                        }

                        if all_live_roots.is_empty() {
                            emitter.load_ctx_ptr(Reg::Rcx);
                            emitter.asm.xor_rr32(Reg::Rdx, Reg::Rdx);
                            emitter.asm.xor_rr32(Reg::R8, Reg::R8);
                        } else {
                            let root_count =
                                emit_copy_roots_to_buf(emitter.asm, &layout, &all_live_roots)?;
                            emitter.load_ctx_ptr(Reg::Rcx);
                            emitter
                                .asm
                                .lea_rm64(Reg::Rdx, Reg::Rbp, layout.roots_buf_base()?);
                            emitter.asm.mov_ri32(Reg::R8, root_count.cast_signed());
                        }
                        emitter.call_helper(helper_safepoint_off);
                        emitter.asm.test_rr32(Reg::Rax, Reg::Rax);
                        emitter.asm.jcc(Cond::Ne, epilogue_label);
                        emitter.asm.bind_label(skip_poll)?;
                    }
                }
            }

            inst_idx += if consumed_next { 2 } else { 1 };
        }

        // --- Block Terminator (direct register cmp/test + immediate folding) ---
        let next_block_id = b_idx + 1;
        match block.terminator {
            Terminator::Br { target } => {
                if usize::try_from(target.0).unwrap_or(usize::MAX) != next_block_id {
                    emitter.asm.jmp(block_labels[target.0 as usize]);
                }
            }
            Terminator::BrFalse {
                cond,
                cond_ty,
                target,
                fallthrough,
            } => {
                emit_test_value(&mut emitter, cond, cond_ty)?;
                emitter.asm.jcc(Cond::E, block_labels[target.0 as usize]);
                if usize::try_from(fallthrough.0).unwrap_or(usize::MAX) != next_block_id {
                    emitter.asm.jmp(block_labels[fallthrough.0 as usize]);
                }
            }
            Terminator::BrTrue {
                cond,
                cond_ty,
                target,
                fallthrough,
            } => {
                emit_test_value(&mut emitter, cond, cond_ty)?;
                emitter.asm.jcc(Cond::Ne, block_labels[target.0 as usize]);
                if usize::try_from(fallthrough.0).unwrap_or(usize::MAX) != next_block_id {
                    emitter.asm.jmp(block_labels[fallthrough.0 as usize]);
                }
            }
            Terminator::CondBr {
                kind,
                lhs,
                rhs,
                operand_ty,
                target,
                fallthrough,
            } => {
                if operand_ty.is_float() {
                    let lhs_x = if let Some(lx) = plan.value_xmm(lhs) {
                        lx
                    } else {
                        emitter.load_xmm(Xmm::Xmm0, lhs, operand_ty)?;
                        Xmm::Xmm0
                    };
                    let rhs_x = if let Some(rx) = plan.value_xmm(rhs) {
                        rx
                    } else {
                        emitter.load_xmm(Xmm::Xmm1, rhs, operand_ty)?;
                        Xmm::Xmm1
                    };
                    emit_float_cond_br(
                        emitter.asm,
                        kind,
                        lhs_x,
                        rhs_x,
                        operand_ty,
                        block_labels[target.0 as usize],
                    )?;
                } else {
                    emit_compare_values(&mut emitter, lhs, rhs, operand_ty)?;
                    emitter
                        .asm
                        .jcc(cond_from_branch_kind(kind), block_labels[target.0 as usize]);
                }
                if usize::try_from(fallthrough.0).unwrap_or(usize::MAX) != next_block_id {
                    emitter.asm.jmp(block_labels[fallthrough.0 as usize]);
                }
            }
            Terminator::Ret(ret_val) => {
                if let Some((val, ty)) = ret_val {
                    if ty.is_float() {
                        emitter.load_xmm(Xmm::Xmm0, val, ty)?;
                    } else {
                        emitter.load_val(Reg::Rax, val, ty)?;
                    }
                }
                if b_idx + 1 < func.blocks.len() {
                    emitter.asm.jmp(epilogue_label);
                }
            }
        }
    }

    // --- Shared Epilogue (PE32+ SEH compliant) ---
    emitter.asm.bind_label(epilogue_label)?;
    if uses_nonvol_xmm {
        for (i, &xmm) in plan.used_nonvolatile_xmm.iter().enumerate() {
            let save_off_u32 = layout
                .xmm_save_base
                .checked_add(
                    u32::try_from(i.saturating_mul(16))
                        .map_err(|_| ForgeError::runtime(774, "XMM save offset overflow"))?,
                )
                .ok_or_else(|| ForgeError::runtime(774, "XMM save offset overflow"))?;
            let save_off_i32 = i32::try_from(save_off_u32)
                .map_err(|_| ForgeError::runtime(774, "XMM save offset exceeds i32::MAX"))?;
            emitter.asm.movaps_rm(xmm, Reg::Rsp, save_off_i32);
        }
        if layout.frame_size > 0 {
            let frame_i32 = i32::try_from(layout.frame_size)
                .map_err(|_| ForgeError::runtime(774, "frame size exceeds i32::MAX"))?;
            emitter.asm.add_ri64(Reg::Rsp, frame_i32);
        }
    } else {
        emitter.asm.mov_rr64(Reg::Rsp, Reg::Rbp);
    }
    emitter.asm.pop(Reg::Rbp);
    for &reg in plan.used_nonvolatile.iter().rev() {
        emitter.asm.pop(reg);
    }
    emitter.asm.ret();

    // --- Runtime Trap Stubs ---
    for &(base_reg, stub_label) in null_or_oob_stubs.values() {
        emitter.asm.bind_label(stub_label)?;
        emitter.asm.test_rr64(base_reg, base_reg);
        emitter.asm.jcc(Cond::E, trap_null_ref_label);
        emitter.asm.jmp(trap_index_oob_label);
    }
    if needs_null_ref_stub {
        emitter.asm.bind_label(trap_null_ref_label)?;
        if trap_slot_addr != 0 {
            emitter
                .asm
                .mov_ri64(Reg::Rcx, (trap_slot_addr as u64).cast_signed());
            emitter
                .asm
                .mov_mi32(Reg::Rcx, 0, TRAP_NULL_REFERENCE.cast_signed());
        }
        emitter.asm.xor_rr32(Reg::Rax, Reg::Rax);
        emitter.asm.jmp(epilogue_label);
    }
    if needs_index_oob_stub {
        emitter.asm.bind_label(trap_index_oob_label)?;
        if trap_slot_addr != 0 {
            emitter
                .asm
                .mov_ri64(Reg::Rcx, (trap_slot_addr as u64).cast_signed());
            emitter
                .asm
                .mov_mi32(Reg::Rcx, 0, TRAP_INDEX_OUT_OF_RANGE.cast_signed());
        }
        emitter.asm.xor_rr32(Reg::Rax, Reg::Rax);
        emitter.asm.jmp(epilogue_label);
    }
    if needs_argument_stub {
        emitter.asm.bind_label(trap_argument_label)?;
        if trap_slot_addr != 0 {
            emitter
                .asm
                .mov_ri64(Reg::Rcx, (trap_slot_addr as u64).cast_signed());
            emitter
                .asm
                .mov_mi32(Reg::Rcx, 0, TRAP_ARGUMENT.cast_signed());
        }
        emitter.asm.xor_rr32(Reg::Rax, Reg::Rax);
        emitter.asm.jmp(epilogue_label);
    }
    if needs_div_zero_stub {
        emitter.asm.bind_label(trap_div_zero_label)?;
        if trap_slot_addr != 0 {
            emitter
                .asm
                .mov_ri64(Reg::Rcx, (trap_slot_addr as u64).cast_signed());
            emitter
                .asm
                .mov_mi32(Reg::Rcx, 0, TRAP_DIVIDE_BY_ZERO.cast_signed());
        }
        emitter.asm.xor_rr32(Reg::Rax, Reg::Rax);
        emitter.asm.jmp(epilogue_label);
    }
    if needs_overflow_stub {
        emitter.asm.bind_label(trap_overflow_label)?;
        if trap_slot_addr != 0 {
            emitter
                .asm
                .mov_ri64(Reg::Rcx, (trap_slot_addr as u64).cast_signed());
            emitter
                .asm
                .mov_mi32(Reg::Rcx, 0, TRAP_ARITHMETIC_OVERFLOW.cast_signed());
        }
        emitter.asm.xor_rr32(Reg::Rax, Reg::Rax);
        emitter.asm.jmp(epilogue_label);
    }
    if needs_helper_fault_stub {
        emitter.asm.bind_label(trap_helper_fault_label)?;
        if trap_slot_addr != 0 {
            emitter
                .asm
                .mov_ri64(Reg::Rcx, (trap_slot_addr as u64).cast_signed());
            emitter
                .asm
                .mov_mi32(Reg::Rcx, 0, TRAP_HELPER_ERROR.cast_signed());
        }
        emitter.asm.xor_rr32(Reg::Rax, Reg::Rax);
        emitter.asm.jmp(epilogue_label);
    }
    if needs_budget_stub {
        emitter.asm.bind_label(trap_budget_label)?;
        if trap_slot_addr != 0 {
            emitter
                .asm
                .mov_ri64(Reg::Rcx, (trap_slot_addr as u64).cast_signed());
            emitter
                .asm
                .mov_mi32(Reg::Rcx, 0, TRAP_STEP_BUDGET_EXHAUSTED.cast_signed());
        }
        emitter.asm.xor_rr32(Reg::Rax, Reg::Rax);
        emitter.asm.jmp(epilogue_label);
    }

    Ok((unwind_info, safepoint_entries, plan.registers_allocated))
}

fn detect_fused_store_target(
    inst: &IrInst,
    next_inst: Option<&IrInst>,
    use_counts: &[usize],
    plan: &RegAllocPlan,
) -> Option<Reg> {
    let dst = inst_dst(inst)?;
    if use_counts.get(dst.0 as usize).copied() != Some(1) {
        return None;
    }
    // Only fuse instructions whose emitter explicitly handles `fused_target`.
    let fusable = matches!(
        inst,
        IrInst::LoadArg { .. }
            | IrInst::LoadLocal { .. }
            | IrInst::Add { .. }
            | IrInst::Sub { .. }
            | IrInst::Mul { .. }
            | IrInst::CheckedBinOp { .. }
            | IrInst::And { .. }
            | IrInst::Or { .. }
            | IrInst::Xor { .. }
            | IrInst::Div { .. }
            | IrInst::Rem { .. }
            | IrInst::DivUn { .. }
            | IrInst::RemUn { .. }
            | IrInst::Neg { .. }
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
            | IrInst::Sign { .. }
            | IrInst::Clamp {
                ty: IrType::I32 | IrType::I64,
                ..
            }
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
            | IrInst::FastLoadArrayLen { .. }
            | IrInst::FastLoadArrayElemI32 { .. }
            | IrInst::FastLoadArrayElemI64 { .. }
            | IrInst::FastLoadArrayElemU8 { .. }
            | IrInst::FastLoadArrayElemU16 { .. }
            | IrInst::FastLoadStringChar { .. }
            | IrInst::Call { .. }
    );
    if !fusable {
        return None;
    }

    match next_inst? {
        IrInst::StoreLocal { index, value, ty }
            if *value == dst && !ty.is_gc_ref() && !ty.is_float() =>
        {
            plan.local_reg(*index)
        }
        IrInst::StoreArg { index, value, ty }
            if *value == dst && !ty.is_gc_ref() && !ty.is_float() =>
        {
            plan.param_reg(*index)
        }
        _ => None,
    }
}

fn detect_fused_xmm_store_target(
    inst: &IrInst,
    next_inst: Option<&IrInst>,
    use_counts: &[usize],
    plan: &RegAllocPlan,
) -> Option<Xmm> {
    let dst = inst_dst(inst)?;
    if use_counts.get(dst.0 as usize).copied() != Some(1) {
        return None;
    }
    let fusable = matches!(
        inst,
        IrInst::LoadArg { ty, .. }
            | IrInst::LoadLocal { ty, .. }
            | IrInst::Add { ty, .. }
            | IrInst::Sub { ty, .. }
            | IrInst::Mul { ty, .. }
            | IrInst::Div { ty, .. }
            | IrInst::Rem { ty, .. }
            | IrInst::Neg { ty, .. }
            | IrInst::Sqrt { ty, .. }
            | IrInst::FAbs { ty, .. }
            | IrInst::FMin { ty, .. }
            | IrInst::FMax { ty, .. }
            | IrInst::FRound { ty, .. }
            | IrInst::Clamp { ty, .. }
            if ty.is_float()
    ) || matches!(
        inst,
        IrInst::ConvR4 { .. }
            | IrInst::ConvR8 { .. }
            | IrInst::ConvRUn { .. }
            | IrInst::FastLoadArrayElemF32 { .. }
            | IrInst::FastLoadArrayElemF64 { .. }
    ) || matches!(
        inst,
        IrInst::Call {
            return_type: Some(ty),
            ..
        } if ty.is_float()
    );
    if !fusable {
        return None;
    }

    match next_inst? {
        IrInst::StoreLocal { index, value, ty } if *value == dst && ty.is_float() => {
            plan.local_xmm(*index)
        }
        IrInst::StoreArg { index, value, ty } if *value == dst && ty.is_float() => {
            plan.param_xmm(*index)
        }
        _ => None,
    }
}

fn emit_test_value(emitter: &mut OptEmitter<'_>, cond: ValueId, ty: IrType) -> Result<()> {
    let reg = if let Some(r) = emitter.plan.value_reg(cond) {
        r
    } else {
        emitter.load_val(Reg::Rax, cond, ty)?;
        Reg::Rax
    };
    if ty.is_64_bit() {
        emitter.asm.test_rr64(reg, reg);
    } else {
        emitter.asm.test_rr32(reg, reg);
    }
    Ok(())
}

fn emit_compare_values(
    emitter: &mut OptEmitter<'_>,
    lhs: ValueId,
    rhs: ValueId,
    ty: IrType,
) -> Result<()> {
    let lhs_reg = if let Some(r) = emitter.plan.value_reg(lhs) {
        r
    } else {
        emitter.load_val(Reg::Rax, lhs, ty)?;
        Reg::Rax
    };

    if let Some(imm) = emitter.const_i32_imm(rhs) {
        if ty.is_64_bit() {
            emitter.asm.cmp_ri64(lhs_reg, imm);
        } else {
            emitter.asm.cmp_ri32(lhs_reg, imm);
        }
        return Ok(());
    }

    let rhs_reg = if let Some(r) = emitter.plan.value_reg(rhs) {
        r
    } else {
        emitter.load_val(Reg::Rcx, rhs, ty)?;
        Reg::Rcx
    };

    if ty.is_64_bit() {
        emitter.asm.cmp_rr64(lhs_reg, rhs_reg);
    } else {
        emitter.asm.cmp_rr32(lhs_reg, rhs_reg);
    }
    Ok(())
}

fn emit_check_trap_slot(asm: &mut Assembler, trap_slot_addr: usize, epilogue_label: Label) {
    if trap_slot_addr != 0 {
        asm.mov_ri64(Reg::Rdx, (trap_slot_addr as u64).cast_signed());
        asm.mov_rm32(Reg::Rcx, Reg::Rdx, 0);
        asm.test_rr32(Reg::Rcx, Reg::Rcx);
        asm.jcc(Cond::Ne, epilogue_label);
    }
}

fn emit_copy_roots_to_buf(
    asm: &mut Assembler,
    layout: &Tier2FrameLayout,
    root_disps: &[i32],
) -> Result<u32> {
    for (idx, &disp) in root_disps.iter().enumerate() {
        asm.mov_rm64(Reg::Rax, Reg::Rbp, disp);
        asm.mov_mr64(Reg::Rbp, layout.roots_buf_elem_disp(idx)?, Reg::Rax);
    }
    u32::try_from(root_disps.len())
        .map_err(|_| ForgeError::runtime(778, "safepoint live GC roots exceed u32::MAX"))
}

fn collect_live_gc_disps(
    func: &IrFunction,
    layout: &Tier2FrameLayout,
    block: &BasicBlock,
    inst_idx: usize,
    explicit_local_slots: Option<&[u16]>,
) -> Result<Vec<i32>> {
    let mut disps = Vec::new();
    let push_unique = |out: &mut Vec<i32>, disp: i32| {
        if !out.contains(&disp) {
            out.push(disp);
        }
    };

    for (idx, ty) in func.params.iter().enumerate() {
        if ty.is_gc_ref() {
            let p = u16::try_from(idx)
                .map_err(|_| ForgeError::runtime(775, "parameter index exceeds u16::MAX"))?;
            push_unique(&mut disps, layout.param_disp(p)?);
        }
    }

    if let Some(slots) = explicit_local_slots {
        for &slot in slots {
            push_unique(&mut disps, layout.local_disp(slot)?);
        }
    } else {
        for (idx, ty) in func.locals.iter().enumerate() {
            if ty.is_gc_ref() {
                let l = u16::try_from(idx)
                    .map_err(|_| ForgeError::runtime(776, "local index exceeds u16::MAX"))?;
                push_unique(&mut disps, layout.local_disp(l)?);
            }
        }
    }

    let current_dst = inst_dst(&block.instructions[inst_idx]);
    let mut live_values = Vec::new();
    for inst in &block.instructions[inst_idx..] {
        visit_inst_uses(inst, |v| {
            if Some(v) != current_dst
                && func
                    .value_types
                    .get(v.0 as usize)
                    .is_some_and(|t| t.is_gc_ref())
                && !live_values.contains(&v)
            {
                live_values.push(v);
            }
        });
    }
    visit_terminator_uses(&block.terminator, |v| {
        if Some(v) != current_dst
            && func
                .value_types
                .get(v.0 as usize)
                .is_some_and(|t| t.is_gc_ref())
            && !live_values.contains(&v)
        {
            live_values.push(v);
        }
    });
    for other in &func.blocks {
        if other.id == block.id {
            continue;
        }
        for inst in &other.instructions {
            visit_inst_uses(inst, |v| {
                if Some(v) != current_dst
                    && func
                        .value_types
                        .get(v.0 as usize)
                        .is_some_and(|t| t.is_gc_ref())
                    && !live_values.contains(&v)
                {
                    live_values.push(v);
                }
            });
        }
        visit_terminator_uses(&other.terminator, |v| {
            if Some(v) != current_dst
                && func
                    .value_types
                    .get(v.0 as usize)
                    .is_some_and(|t| t.is_gc_ref())
                && !live_values.contains(&v)
            {
                live_values.push(v);
            }
        });
    }

    for v in live_values {
        push_unique(&mut disps, layout.value_disp(v)?);
    }

    Ok(disps)
}

fn emit_load_slot(asm: &mut Assembler, dst: Reg, rbp_disp: i32, ty: IrType) {
    if ty.is_64_bit() {
        asm.mov_rm64(dst, Reg::Rbp, rbp_disp);
    } else {
        asm.mov_rm32(dst, Reg::Rbp, rbp_disp);
    }
}

fn helper_offset(offset: usize) -> Result<i32> {
    i32::try_from(offset).map_err(|_| ForgeError::runtime(777, "JitHelperTable offset overflow"))
}

const fn cond_from_branch_kind(kind: CondBranchKind) -> Cond {
    match kind {
        CondBranchKind::Beq => Cond::E,
        CondBranchKind::Bge => Cond::Ge,
        CondBranchKind::BgeUn => Cond::Ae,
        CondBranchKind::Bgt => Cond::G,
        CondBranchKind::BgtUn => Cond::A,
        CondBranchKind::Ble => Cond::Le,
        CondBranchKind::BleUn => Cond::Be,
        CondBranchKind::Blt => Cond::L,
        CondBranchKind::BltUn => Cond::B,
        CondBranchKind::BneUn => Cond::Ne,
    }
}

fn prolog_rel_u8(offset: usize) -> Result<u8> {
    u8::try_from(offset)
        .map_err(|_| ForgeError::runtime(779, "x64 function prologue exceeds 255 bytes"))
}
