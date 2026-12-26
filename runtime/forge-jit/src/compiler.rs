//! Baseline Windows x64 compiler translating validated `forge-ir` modules into native
//! x86-64 machine code, PE32+ `UNWIND_INFO` descriptors, and precise GC stack maps.

use forge_foundation::{ForgeError, Result};
use forge_ir::{
    CondBranchKind, IrFunction, IrInst, IrModule, IrType, SafepointId, Terminator, ValueId,
};
use forge_windows::{UnwindFunctionEntry, UnwindRegionSpec};

use crate::unwind::{UnwindInfoBuilder, UnwindOp};
use crate::x64::{Assembler, Cond, Label, Reg};

/// Runtime trap code stored into the module's trap slot on divide-by-zero (`#DE` prevented).
pub(crate) const TRAP_DIVIDE_BY_ZERO: u32 = 1;
/// Runtime trap code stored into the module's trap slot on signed `MIN / -1` overflow.
pub(crate) const TRAP_ARITHMETIC_OVERFLOW: u32 = 2;

/// Single GC safepoint mapping a native machine-code offset to `RBP`-relative stack slots
/// holding live GC references.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GcStackMapEntry {
    /// Byte offset from the start of the compiled code region where this safepoint lies.
    pub code_offset: usize,
    /// Originating IR [`SafepointId`].
    pub safepoint_id: SafepointId,
    /// Signed `RBP`-relative byte offsets of all live GC-tracked local slots at this site.
    pub rbp_offsets: Vec<i32>,
}

/// Complete GC stack map table for a compiled function inside a JIT code region.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GcStackMap {
    /// Compiled function name.
    pub function_name: String,
    /// Byte offset of function start within the code region.
    pub begin_offset: usize,
    /// Byte offset of function end (exclusive) within the code region.
    pub end_offset: usize,
    /// Recorded safepoint entries sorted by `code_offset`.
    pub entries: Vec<GcStackMapEntry>,
}

/// Raw unsealed output of compiling an [`IrModule`] before sealing into W^X memory.
#[derive(Debug, Clone)]
pub struct CompiledCodeArtifact {
    /// Finalized x86-64 machine code bytes for all functions in the module.
    pub machine_code: Vec<u8>,
    /// Start byte offsets of each function (`1:1` with `IrModule::functions`).
    pub function_offsets: Vec<usize>,
    /// PE32+ Windows x64 SEH unwind descriptors for every compiled function.
    pub unwind_spec: UnwindRegionSpec,
    /// Precise GC stack maps for every compiled function.
    pub stack_maps: Vec<GcStackMap>,
}

/// Compiles a validated [`IrModule`] into Windows x64 machine code, PE32+ `UNWIND_INFO`
/// descriptors, and [`GcStackMap`] tables.
///
/// `trap_slot_addr` is the pinned memory address of the module's `AtomicU32` trap status
/// word written by divide-by-zero / signed-division-overflow guards before branching to the
/// epilogue.
///
/// # Errors
///
/// Returns a [`ForgeError`] in [`forge_foundation::ErrorDomain::Runtime`] if IR validation,
/// frame layout calculation, unwind encoding, or `rel32` relocation fails.
pub fn compile_module(module: &IrModule, trap_slot_addr: usize) -> Result<CompiledCodeArtifact> {
    module.validate()?;

    let mut asm = Assembler::new();
    let fn_labels: Vec<Label> = (0..module.functions.len())
        .map(|_| asm.create_label())
        .collect();

    let mut function_offsets = Vec::with_capacity(module.functions.len());
    let mut unwind_entries = Vec::with_capacity(module.functions.len());
    let mut stack_maps = Vec::with_capacity(module.functions.len());

    for (fn_idx, func) in module.functions.iter().enumerate() {
        // Align each function start to a 16-byte boundary with NOP padding.
        while !asm.offset().is_multiple_of(16) {
            asm.nop();
        }
        let begin_offset = asm.offset();
        function_offsets.push(begin_offset);
        asm.bind_label(fn_labels[fn_idx])?;

        let (unwind_info, entries) =
            emit_function(&mut asm, func, &fn_labels, trap_slot_addr, begin_offset)?;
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

    let machine_code = asm.finish()?;
    Ok(CompiledCodeArtifact {
        machine_code,
        function_offsets,
        unwind_spec: UnwindRegionSpec::new(unwind_entries),
        stack_maps,
    })
}

/// Stack frame slot addressing relative to `RBP` for a single compiled [`IrFunction`].
struct FrameLayout {
    param_count: usize,
    local_count: usize,
    frame_size: u32,
}

impl FrameLayout {
    fn compute(func: &IrFunction) -> Result<Self> {
        let param_count = func.params.len();
        let local_count = func.locals.len();
        let value_count = func.value_types.len();

        let total_slots = param_count
            .checked_add(local_count)
            .and_then(|n| n.checked_add(value_count))
            .ok_or_else(|| ForgeError::runtime(771, "JIT stack frame slot count overflow"))?;

        let slot_bytes = total_slots
            .checked_mul(8)
            .ok_or_else(|| ForgeError::runtime(771, "JIT stack frame byte size overflow"))?;

        let mut max_call_args: usize = 0;
        let mut has_call = false;
        for block in &func.blocks {
            for inst in &block.instructions {
                if let IrInst::Call { args, .. } = inst {
                    has_call = true;
                    if args.len() > max_call_args {
                        max_call_args = args.len();
                    }
                }
            }
        }

        // Win64 ABI requires 32-byte shadow space plus 8 bytes per stack argument beyond 4.
        let outgoing_bytes = if has_call {
            let extra_stack_args = max_call_args.saturating_sub(4);
            32usize.saturating_add(extra_stack_args.saturating_mul(8))
        } else {
            0
        };

        // Ensure non-zero 16-byte-aligned frame so `RSP % 16 == 0` after `push rbp; sub rsp, frame`.
        let raw_size = slot_bytes.saturating_add(outgoing_bytes).max(16);
        let aligned = (raw_size + 15) & !15;
        let frame_size = u32::try_from(aligned)
            .map_err(|_| ForgeError::runtime(772, "JIT stack frame size exceeds u32::MAX"))?;

        Ok(Self {
            param_count,
            local_count,
            frame_size,
        })
    }

    fn param_disp(index: u16) -> Result<i32> {
        slot_disp(usize::from(index))
    }

    fn local_disp(&self, index: u16) -> Result<i32> {
        slot_disp(self.param_count + usize::from(index))
    }

    fn value_disp(&self, val: ValueId) -> Result<i32> {
        let v_idx = usize::try_from(val.0)
            .map_err(|_| ForgeError::runtime(773, "ValueId exceeds usize"))?;
        slot_disp(self.param_count + self.local_count + v_idx)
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

#[allow(clippy::too_many_lines)]
fn emit_function(
    asm: &mut Assembler,
    func: &IrFunction,
    fn_labels: &[Label],
    trap_slot_addr: usize,
    fn_begin_offset: usize,
) -> Result<(Vec<u8>, Vec<GcStackMapEntry>)> {
    let layout = FrameLayout::compute(func)?;

    // --- Windows x64 SEH-compliant Prologue ---
    let mut unwind = UnwindInfoBuilder::new().with_frame_register(Reg::Rbp, 0)?;

    // 1. push rbp (RSP becomes 16-byte aligned)
    asm.push(Reg::Rbp);
    let off_push_rbp = prolog_rel_u8(asm.offset() - fn_begin_offset)?;
    unwind.push_op(UnwindOp::PushNonVol {
        prolog_offset: off_push_rbp,
        reg: Reg::Rbp,
    });

    // 2. mov rbp, rsp (establishes frame pointer)
    asm.mov_rr64(Reg::Rbp, Reg::Rsp);
    let off_set_fp = prolog_rel_u8(asm.offset() - fn_begin_offset)?;
    unwind.push_op(UnwindOp::SetFpReg {
        prolog_offset: off_set_fp,
    });

    // 3. sub rsp, frame_size (frame_size is a non-zero multiple of 16 -> RSP stays 16-byte aligned)
    let frame_i32 = i32::try_from(layout.frame_size)
        .map_err(|_| ForgeError::runtime(774, "frame size exceeds i32::MAX"))?;
    asm.sub_ri64(Reg::Rsp, frame_i32);
    let prolog_size = prolog_rel_u8(asm.offset() - fn_begin_offset)?;
    unwind.push_op(UnwindOp::AllocStack {
        prolog_offset: prolog_size,
        size: layout.frame_size,
    });

    let unwind_info = unwind.build(prolog_size)?;

    // --- Home Win64 ABI incoming parameters (RCX, RDX, R8, R9, then [RBP+48+8*(i-4)]) ---
    let win64_arg_regs = [Reg::Rcx, Reg::Rdx, Reg::R8, Reg::R9];
    for (idx, _) in func.params.iter().enumerate() {
        let idx_u16 = u16::try_from(idx)
            .map_err(|_| ForgeError::runtime(775, "parameter index exceeds u16::MAX"))?;
        let dst_disp = FrameLayout::param_disp(idx_u16)?;
        if let Some(&reg) = win64_arg_regs.get(idx) {
            asm.mov_mr64(Reg::Rbp, dst_disp, reg);
        } else {
            // Caller stack arg #i (i >= 4): [RBP + 0] = saved RBP, [RBP + 8] = ret addr,
            // [RBP + 16..48] = caller 32-byte shadow space, [RBP + 48 + 8*(i-4)] = arg #i.
            let stack_off = i32::try_from(48usize + (idx - 4) * 8)
                .map_err(|_| ForgeError::runtime(775, "stack arg offset overflow"))?;
            asm.mov_rm64(Reg::Rax, Reg::Rbp, stack_off);
            asm.mov_mr64(Reg::Rbp, dst_disp, Reg::Rax);
        }
    }

    // --- Zero-initialize all local variable slots (ECMA-335 initlocals semantics) ---
    if !func.locals.is_empty() {
        asm.xor_rr32(Reg::Rax, Reg::Rax);
        for idx in 0..func.locals.len() {
            let idx_u16 = u16::try_from(idx)
                .map_err(|_| ForgeError::runtime(776, "local index exceeds u16::MAX"))?;
            asm.mov_mr64(Reg::Rbp, layout.local_disp(idx_u16)?, Reg::Rax);
        }
    }

    // --- Allocate labels for basic blocks, epilogue, and runtime trap stubs ---
    let block_labels: Vec<Label> = (0..func.blocks.len()).map(|_| asm.create_label()).collect();
    let epilogue_label = asm.create_label();
    let trap_div_zero_label = asm.create_label();
    let trap_overflow_label = asm.create_label();
    let mut needs_div_zero_stub = false;
    let mut needs_overflow_stub = false;
    let mut safepoint_entries = Vec::new();

    for (b_idx, block) in func.blocks.iter().enumerate() {
        asm.bind_label(block_labels[b_idx])?;

        for inst in &block.instructions {
            match inst {
                IrInst::ConstI32 { dst, value } => {
                    asm.mov_ri32(Reg::Rax, *value);
                    asm.mov_mr64(Reg::Rbp, layout.value_disp(*dst)?, Reg::Rax);
                }
                IrInst::ConstI64 { dst, value } => {
                    asm.mov_ri64(Reg::Rax, *value);
                    asm.mov_mr64(Reg::Rbp, layout.value_disp(*dst)?, Reg::Rax);
                }
                IrInst::LoadArg { dst, index, ty } => {
                    emit_load_slot(asm, Reg::Rax, FrameLayout::param_disp(*index)?, *ty);
                    asm.mov_mr64(Reg::Rbp, layout.value_disp(*dst)?, Reg::Rax);
                }
                IrInst::StoreArg { index, value, ty } => {
                    emit_load_slot(asm, Reg::Rax, layout.value_disp(*value)?, *ty);
                    asm.mov_mr64(Reg::Rbp, FrameLayout::param_disp(*index)?, Reg::Rax);
                }
                IrInst::LoadLocal { dst, index, ty } => {
                    emit_load_slot(asm, Reg::Rax, layout.local_disp(*index)?, *ty);
                    asm.mov_mr64(Reg::Rbp, layout.value_disp(*dst)?, Reg::Rax);
                }
                IrInst::StoreLocal { index, value, ty } => {
                    emit_load_slot(asm, Reg::Rax, layout.value_disp(*value)?, *ty);
                    asm.mov_mr64(Reg::Rbp, layout.local_disp(*index)?, Reg::Rax);
                }
                IrInst::Add { dst, lhs, rhs, ty } => {
                    emit_load_slot(asm, Reg::Rax, layout.value_disp(*lhs)?, *ty);
                    emit_load_slot(asm, Reg::Rcx, layout.value_disp(*rhs)?, *ty);
                    if ty.is_64_bit() {
                        asm.add_rr64(Reg::Rax, Reg::Rcx);
                    } else {
                        asm.add_rr32(Reg::Rax, Reg::Rcx);
                    }
                    asm.mov_mr64(Reg::Rbp, layout.value_disp(*dst)?, Reg::Rax);
                }
                IrInst::Sub { dst, lhs, rhs, ty } => {
                    emit_load_slot(asm, Reg::Rax, layout.value_disp(*lhs)?, *ty);
                    emit_load_slot(asm, Reg::Rcx, layout.value_disp(*rhs)?, *ty);
                    if ty.is_64_bit() {
                        asm.sub_rr64(Reg::Rax, Reg::Rcx);
                    } else {
                        asm.sub_rr32(Reg::Rax, Reg::Rcx);
                    }
                    asm.mov_mr64(Reg::Rbp, layout.value_disp(*dst)?, Reg::Rax);
                }
                IrInst::Mul { dst, lhs, rhs, ty } => {
                    emit_load_slot(asm, Reg::Rax, layout.value_disp(*lhs)?, *ty);
                    emit_load_slot(asm, Reg::Rcx, layout.value_disp(*rhs)?, *ty);
                    if ty.is_64_bit() {
                        asm.imul_rr64(Reg::Rax, Reg::Rcx);
                    } else {
                        asm.imul_rr32(Reg::Rax, Reg::Rcx);
                    }
                    asm.mov_mr64(Reg::Rbp, layout.value_disp(*dst)?, Reg::Rax);
                }
                IrInst::Div { dst, lhs, rhs, ty } | IrInst::Rem { dst, lhs, rhs, ty } => {
                    needs_div_zero_stub = true;
                    needs_overflow_stub = true;
                    let is_rem = matches!(inst, IrInst::Rem { .. });
                    emit_load_slot(asm, Reg::Rax, layout.value_disp(*lhs)?, *ty);
                    emit_load_slot(asm, Reg::Rcx, layout.value_disp(*rhs)?, *ty);

                    // Guard 1: divisor == 0 -> clean DivideByZero trap (never hardware #DE)
                    if ty.is_64_bit() {
                        asm.test_rr64(Reg::Rcx, Reg::Rcx);
                    } else {
                        asm.test_rr32(Reg::Rcx, Reg::Rcx);
                    }
                    asm.jcc(Cond::E, trap_div_zero_label);

                    // Guard 2: signed MIN / -1 -> clean ArithmeticOverflow trap (never hardware #DE)
                    let do_div = asm.create_label();
                    if ty.is_64_bit() {
                        asm.cmp_ri64(Reg::Rcx, -1);
                        asm.jcc(Cond::Ne, do_div);
                        asm.mov_ri64(Reg::R10, i64::MIN);
                        asm.cmp_rr64(Reg::Rax, Reg::R10);
                        asm.jcc(Cond::E, trap_overflow_label);
                    } else {
                        asm.cmp_ri32(Reg::Rcx, -1);
                        asm.jcc(Cond::Ne, do_div);
                        asm.cmp_ri32(Reg::Rax, i32::MIN);
                        asm.jcc(Cond::E, trap_overflow_label);
                    }

                    asm.bind_label(do_div)?;
                    if ty.is_64_bit() {
                        asm.cqo();
                        asm.idiv64(Reg::Rcx);
                    } else {
                        asm.cdq();
                        asm.idiv32(Reg::Rcx);
                    }
                    let result_reg = if is_rem { Reg::Rdx } else { Reg::Rax };
                    asm.mov_mr64(Reg::Rbp, layout.value_disp(*dst)?, result_reg);
                }
                IrInst::DivUn { dst, lhs, rhs, ty } | IrInst::RemUn { dst, lhs, rhs, ty } => {
                    needs_div_zero_stub = true;
                    let is_rem = matches!(inst, IrInst::RemUn { .. });
                    emit_load_slot(asm, Reg::Rax, layout.value_disp(*lhs)?, *ty);
                    emit_load_slot(asm, Reg::Rcx, layout.value_disp(*rhs)?, *ty);

                    if ty.is_64_bit() {
                        asm.test_rr64(Reg::Rcx, Reg::Rcx);
                    } else {
                        asm.test_rr32(Reg::Rcx, Reg::Rcx);
                    }
                    asm.jcc(Cond::E, trap_div_zero_label);

                    asm.xor_rr32(Reg::Rdx, Reg::Rdx);
                    if ty.is_64_bit() {
                        asm.div64(Reg::Rcx);
                    } else {
                        asm.div32(Reg::Rcx);
                    }
                    let result_reg = if is_rem { Reg::Rdx } else { Reg::Rax };
                    asm.mov_mr64(Reg::Rbp, layout.value_disp(*dst)?, result_reg);
                }
                IrInst::Neg { dst, src, ty } => {
                    emit_load_slot(asm, Reg::Rax, layout.value_disp(*src)?, *ty);
                    if ty.is_64_bit() {
                        asm.neg64(Reg::Rax);
                    } else {
                        asm.neg32(Reg::Rax);
                    }
                    asm.mov_mr64(Reg::Rbp, layout.value_disp(*dst)?, Reg::Rax);
                }
                IrInst::Not { dst, src, ty } => {
                    emit_load_slot(asm, Reg::Rax, layout.value_disp(*src)?, *ty);
                    if ty.is_64_bit() {
                        asm.not64(Reg::Rax);
                    } else {
                        asm.not32(Reg::Rax);
                    }
                    asm.mov_mr64(Reg::Rbp, layout.value_disp(*dst)?, Reg::Rax);
                }
                IrInst::And { dst, lhs, rhs, ty } => {
                    emit_load_slot(asm, Reg::Rax, layout.value_disp(*lhs)?, *ty);
                    emit_load_slot(asm, Reg::Rcx, layout.value_disp(*rhs)?, *ty);
                    if ty.is_64_bit() {
                        asm.and_rr64(Reg::Rax, Reg::Rcx);
                    } else {
                        asm.and_rr32(Reg::Rax, Reg::Rcx);
                    }
                    asm.mov_mr64(Reg::Rbp, layout.value_disp(*dst)?, Reg::Rax);
                }
                IrInst::Or { dst, lhs, rhs, ty } => {
                    emit_load_slot(asm, Reg::Rax, layout.value_disp(*lhs)?, *ty);
                    emit_load_slot(asm, Reg::Rcx, layout.value_disp(*rhs)?, *ty);
                    if ty.is_64_bit() {
                        asm.or_rr64(Reg::Rax, Reg::Rcx);
                    } else {
                        asm.or_rr32(Reg::Rax, Reg::Rcx);
                    }
                    asm.mov_mr64(Reg::Rbp, layout.value_disp(*dst)?, Reg::Rax);
                }
                IrInst::Xor { dst, lhs, rhs, ty } => {
                    emit_load_slot(asm, Reg::Rax, layout.value_disp(*lhs)?, *ty);
                    emit_load_slot(asm, Reg::Rcx, layout.value_disp(*rhs)?, *ty);
                    if ty.is_64_bit() {
                        asm.xor_rr64(Reg::Rax, Reg::Rcx);
                    } else {
                        asm.xor_rr32(Reg::Rax, Reg::Rcx);
                    }
                    asm.mov_mr64(Reg::Rbp, layout.value_disp(*dst)?, Reg::Rax);
                }
                IrInst::Shl { dst, lhs, rhs, ty }
                | IrInst::Shr { dst, lhs, rhs, ty }
                | IrInst::ShrUn { dst, lhs, rhs, ty } => {
                    emit_load_slot(asm, Reg::Rax, layout.value_disp(*lhs)?, *ty);
                    // Low byte CL holds the shift count; x86 automatically masks by 31/63.
                    asm.mov_rm32(Reg::Rcx, Reg::Rbp, layout.value_disp(*rhs)?);
                    match (inst, ty.is_64_bit()) {
                        (IrInst::Shl { .. }, false) => asm.shl_cl32(Reg::Rax),
                        (IrInst::Shl { .. }, true) => asm.shl_cl64(Reg::Rax),
                        (IrInst::Shr { .. }, false) => asm.sar_cl32(Reg::Rax),
                        (IrInst::Shr { .. }, true) => asm.sar_cl64(Reg::Rax),
                        (IrInst::ShrUn { .. }, false) => asm.shr_cl32(Reg::Rax),
                        (IrInst::ShrUn { .. }, true) => asm.shr_cl64(Reg::Rax),
                        _ => unreachable!(),
                    }
                    asm.mov_mr64(Reg::Rbp, layout.value_disp(*dst)?, Reg::Rax);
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
                    emit_load_slot(asm, Reg::Rax, layout.value_disp(*lhs)?, *operand_ty);
                    emit_load_slot(asm, Reg::Rcx, layout.value_disp(*rhs)?, *operand_ty);
                    if operand_ty.is_64_bit() {
                        asm.cmp_rr64(Reg::Rax, Reg::Rcx);
                    } else {
                        asm.cmp_rr32(Reg::Rax, Reg::Rcx);
                    }
                    let cond = match inst {
                        IrInst::Ceq { .. } => Cond::E,
                        IrInst::Cgt { .. } => Cond::G,
                        IrInst::CgtUn { .. } => Cond::A,
                        IrInst::Clt { .. } => Cond::L,
                        IrInst::CltUn { .. } => Cond::B,
                        _ => unreachable!(),
                    };
                    asm.setcc(cond, Reg::Rax);
                    asm.movzx_r32_r8(Reg::Rax, Reg::Rax);
                    asm.mov_mr64(Reg::Rbp, layout.value_disp(*dst)?, Reg::Rax);
                }
                IrInst::ConvI1 { dst, src, src_ty } => {
                    emit_load_slot(asm, Reg::Rax, layout.value_disp(*src)?, *src_ty);
                    asm.movsx_r32_r8(Reg::Rax, Reg::Rax);
                    asm.mov_mr64(Reg::Rbp, layout.value_disp(*dst)?, Reg::Rax);
                }
                IrInst::ConvI2 { dst, src, src_ty } => {
                    emit_load_slot(asm, Reg::Rax, layout.value_disp(*src)?, *src_ty);
                    asm.movsx_r32_r16(Reg::Rax, Reg::Rax);
                    asm.mov_mr64(Reg::Rbp, layout.value_disp(*dst)?, Reg::Rax);
                }
                IrInst::ConvI4 { dst, src, .. } | IrInst::ConvU4 { dst, src, .. } => {
                    // Truncates low 32 bits and zero-extends into 64-bit RAX.
                    asm.mov_rm32(Reg::Rax, Reg::Rbp, layout.value_disp(*src)?);
                    asm.mov_mr64(Reg::Rbp, layout.value_disp(*dst)?, Reg::Rax);
                }
                IrInst::ConvU1 { dst, src, src_ty } => {
                    emit_load_slot(asm, Reg::Rax, layout.value_disp(*src)?, *src_ty);
                    asm.movzx_r32_r8(Reg::Rax, Reg::Rax);
                    asm.mov_mr64(Reg::Rbp, layout.value_disp(*dst)?, Reg::Rax);
                }
                IrInst::ConvU2 { dst, src, src_ty } => {
                    emit_load_slot(asm, Reg::Rax, layout.value_disp(*src)?, *src_ty);
                    asm.movzx_r32_r16(Reg::Rax, Reg::Rax);
                    asm.mov_mr64(Reg::Rbp, layout.value_disp(*dst)?, Reg::Rax);
                }
                IrInst::ConvI8 { dst, src, src_ty } => {
                    if src_ty.is_64_bit() {
                        asm.mov_rm64(Reg::Rax, Reg::Rbp, layout.value_disp(*src)?);
                    } else {
                        asm.mov_rm32(Reg::Rax, Reg::Rbp, layout.value_disp(*src)?);
                        asm.movsxd(Reg::Rax, Reg::Rax);
                    }
                    asm.mov_mr64(Reg::Rbp, layout.value_disp(*dst)?, Reg::Rax);
                }
                IrInst::ConvU8 { dst, src, src_ty } => {
                    if src_ty.is_64_bit() {
                        asm.mov_rm64(Reg::Rax, Reg::Rbp, layout.value_disp(*src)?);
                    } else {
                        // 32-bit load automatically zero-extends into 64-bit RAX!
                        asm.mov_rm32(Reg::Rax, Reg::Rbp, layout.value_disp(*src)?);
                    }
                    asm.mov_mr64(Reg::Rbp, layout.value_disp(*dst)?, Reg::Rax);
                }
                IrInst::Call {
                    dst,
                    callee_index,
                    args,
                    return_type,
                } => {
                    // Place stack arguments (arg 4+) at [RSP + 32 + 8*(i-4)].
                    for (i, &arg_val) in args.iter().enumerate().skip(4) {
                        let arg_ty = func.value_types[arg_val.0 as usize];
                        emit_load_slot(asm, Reg::Rax, layout.value_disp(arg_val)?, arg_ty);
                        let out_off = i32::try_from(32usize + (i - 4) * 8)
                            .map_err(|_| ForgeError::runtime(777, "outgoing stack arg overflow"))?;
                        asm.mov_mr64(Reg::Rsp, out_off, Reg::Rax);
                    }
                    // Load register arguments 0..4 into Win64 ABI registers RCX, RDX, R8, R9.
                    for (i, &arg_val) in args.iter().take(4).enumerate() {
                        let arg_ty = func.value_types[arg_val.0 as usize];
                        emit_load_slot(asm, win64_arg_regs[i], layout.value_disp(arg_val)?, arg_ty);
                    }

                    let callee_label = *fn_labels.get(*callee_index).ok_or_else(|| {
                        ForgeError::runtime(
                            778,
                            format!("missing callee label for index {callee_index}"),
                        )
                    })?;
                    asm.call(callee_label);

                    // Propagate any runtime trap raised inside callee immediately to epilogue.
                    if trap_slot_addr != 0 {
                        asm.mov_ri64(Reg::R11, (trap_slot_addr as u64).cast_signed());
                        asm.mov_rm32(Reg::R10, Reg::R11, 0);
                        asm.test_rr32(Reg::R10, Reg::R10);
                        asm.jcc(Cond::Ne, epilogue_label);
                    }

                    if let (Some(dst_val), Some(ret_ty)) = (dst, return_type) {
                        if !ret_ty.is_64_bit() {
                            // Zero-extend EAX -> RAX for clean 64-bit slot storage.
                            asm.mov_rr32(Reg::Rax, Reg::Rax);
                        }
                        asm.mov_mr64(Reg::Rbp, layout.value_disp(*dst_val)?, Reg::Rax);
                    }
                }
                IrInst::Safepoint { id, live_gc_slots } => {
                    let mut rbp_offsets = Vec::with_capacity(live_gc_slots.len());
                    for &slot in live_gc_slots {
                        rbp_offsets.push(layout.local_disp(slot)?);
                    }
                    safepoint_entries.push(GcStackMapEntry {
                        code_offset: asm.offset(),
                        safepoint_id: *id,
                        rbp_offsets,
                    });
                }
            }
        }

        // Emit block terminator.
        let next_block_id = b_idx + 1;
        match block.terminator {
            Terminator::Br { target } => {
                if usize::try_from(target.0).unwrap_or(usize::MAX) != next_block_id {
                    asm.jmp(block_labels[target.0 as usize]);
                }
            }
            Terminator::BrFalse {
                cond,
                cond_ty,
                target,
                fallthrough,
            } => {
                emit_load_slot(asm, Reg::Rax, layout.value_disp(cond)?, cond_ty);
                if cond_ty.is_64_bit() {
                    asm.test_rr64(Reg::Rax, Reg::Rax);
                } else {
                    asm.test_rr32(Reg::Rax, Reg::Rax);
                }
                asm.jcc(Cond::E, block_labels[target.0 as usize]);
                if usize::try_from(fallthrough.0).unwrap_or(usize::MAX) != next_block_id {
                    asm.jmp(block_labels[fallthrough.0 as usize]);
                }
            }
            Terminator::BrTrue {
                cond,
                cond_ty,
                target,
                fallthrough,
            } => {
                emit_load_slot(asm, Reg::Rax, layout.value_disp(cond)?, cond_ty);
                if cond_ty.is_64_bit() {
                    asm.test_rr64(Reg::Rax, Reg::Rax);
                } else {
                    asm.test_rr32(Reg::Rax, Reg::Rax);
                }
                asm.jcc(Cond::Ne, block_labels[target.0 as usize]);
                if usize::try_from(fallthrough.0).unwrap_or(usize::MAX) != next_block_id {
                    asm.jmp(block_labels[fallthrough.0 as usize]);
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
                emit_load_slot(asm, Reg::Rax, layout.value_disp(lhs)?, operand_ty);
                emit_load_slot(asm, Reg::Rcx, layout.value_disp(rhs)?, operand_ty);
                if operand_ty.is_64_bit() {
                    asm.cmp_rr64(Reg::Rax, Reg::Rcx);
                } else {
                    asm.cmp_rr32(Reg::Rax, Reg::Rcx);
                }
                asm.jcc(cond_from_branch_kind(kind), block_labels[target.0 as usize]);
                if usize::try_from(fallthrough.0).unwrap_or(usize::MAX) != next_block_id {
                    asm.jmp(block_labels[fallthrough.0 as usize]);
                }
            }
            Terminator::Ret(ret_val) => {
                if let Some((val, ty)) = ret_val {
                    emit_load_slot(asm, Reg::Rax, layout.value_disp(val)?, ty);
                }
                asm.jmp(epilogue_label);
            }
        }
    }

    // --- Shared Epilogue (PE32+ SEH compliant: mov rsp, rbp; pop rbp; ret) ---
    asm.bind_label(epilogue_label)?;
    asm.mov_rr64(Reg::Rsp, Reg::Rbp);
    asm.pop(Reg::Rbp);
    asm.ret();

    // --- Clean Runtime Trap Stubs (never trigger OS hardware #DE) ---
    if needs_div_zero_stub {
        asm.bind_label(trap_div_zero_label)?;
        if trap_slot_addr != 0 {
            asm.mov_ri64(Reg::R11, (trap_slot_addr as u64).cast_signed());
            asm.mov_mi32(Reg::R11, 0, TRAP_DIVIDE_BY_ZERO.cast_signed());
        }
        asm.xor_rr32(Reg::Rax, Reg::Rax);
        asm.jmp(epilogue_label);
    }
    if needs_overflow_stub {
        asm.bind_label(trap_overflow_label)?;
        if trap_slot_addr != 0 {
            asm.mov_ri64(Reg::R11, (trap_slot_addr as u64).cast_signed());
            asm.mov_mi32(Reg::R11, 0, TRAP_ARITHMETIC_OVERFLOW.cast_signed());
        }
        asm.xor_rr32(Reg::Rax, Reg::Rax);
        asm.jmp(epilogue_label);
    }

    Ok((unwind_info, safepoint_entries))
}

fn emit_load_slot(asm: &mut Assembler, dst: Reg, rbp_disp: i32, ty: IrType) {
    if ty.is_64_bit() {
        asm.mov_rm64(dst, Reg::Rbp, rbp_disp);
    } else {
        asm.mov_rm32(dst, Reg::Rbp, rbp_disp);
    }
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
