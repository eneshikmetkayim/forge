//! Baseline Windows x64 compiler translating validated `forge-ir` modules into native
//! x86-64 machine code, PE32+ `UNWIND_INFO` descriptors, and precise GC stack maps.

use core::mem::offset_of;

use forge_foundation::{ForgeError, Result};
use forge_ir::{
    BasicBlock, CheckedBinOpKind, CondBranchKind, FloatRoundMode, IrFunction, IrInst, IrModule,
    IrType, JitFaultKind, OptStats, SafepointId, Terminator, ValueId,
};
use forge_windows::{UnwindFunctionEntry, UnwindRegionSpec};

use crate::opt_compiler::compile_module_tier2;
use crate::trampoline::JitHelperTable;
use crate::unwind::{UnwindInfoBuilder, UnwindOp};
use crate::x64::{Assembler, Cond, Label, Reg, Xmm};

/// Runtime trap code stored into the module's trap slot on divide-by-zero (`#DE` prevented).
pub(crate) const TRAP_DIVIDE_BY_ZERO: u32 = JitFaultKind::DivideByZero.as_u32();
/// Runtime trap code stored into the module's trap slot on signed `MIN / -1` overflow.
pub(crate) const TRAP_ARITHMETIC_OVERFLOW: u32 = JitFaultKind::ArithmeticOverflow.as_u32();
/// Runtime trap code stored into the module's trap slot on inline null reference trap.
pub(crate) const TRAP_NULL_REFERENCE: u32 = JitFaultKind::NullReference.as_u32();
/// Runtime trap code stored into the module's trap slot on inline array bounds trap.
pub(crate) const TRAP_INDEX_OUT_OF_RANGE: u32 = JitFaultKind::IndexOutOfRange.as_u32();
/// Runtime trap code stored into the module's trap slot on invalid argument (`Math.Clamp` `min > max`).
pub(crate) const TRAP_ARGUMENT: u32 = JitFaultKind::Argument.as_u32();
/// Runtime trap code stored into the module's trap slot when a JIT runtime helper fails.
pub(crate) const TRAP_HELPER_ERROR: u32 = JitFaultKind::RuntimeError.as_u32();
/// Runtime trap code stored into the module's trap slot when unified `max_steps` is exhausted.
pub(crate) const TRAP_STEP_BUDGET_EXHAUSTED: u32 = JitFaultKind::StepBudgetExceeded.as_u32();

/// Runtime address bindings passed into the x64 compiler for traps, `JitRuntimeContext`,
/// and the pinned [`JitHelperTable`].
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct RuntimeCodegenBindings {
    pub trap_slot: usize,
    pub ctx_slot: usize,
    pub helper_table: usize,
}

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

/// Compilation optimization tier for FORGE's custom Windows x64 JIT backend (ADR-005).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum OptLevel {
    /// Fast Tier 1 baseline stack-slot x64 compiler (zero IR optimization passes).
    #[default]
    Tier1Baseline,
    /// Tier 2 optimizing x64 compiler (multi-pass SSA IR optimizer + linear-scan &
    /// loop-weighted register allocator + direct register-to-register x64 codegen).
    Tier2Optimizing,
}

/// Structured compilation telemetry produced when compiling a module at a chosen [`OptLevel`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CompileReport {
    /// Optimization tier used for compilation.
    pub opt_level: OptLevel,
    /// Aggregated SSA optimization statistics from `forge-ir` (all zeroes for Tier 1).
    pub opt_stats: OptStats,
    /// Total hardware register assignments allocated across compiled functions (`0` for Tier 1).
    pub registers_allocated: usize,
    /// Emitted x86-64 machine code payload size in bytes.
    pub code_size_bytes: usize,
    /// Whether `RtlLookupFunctionEntry` verified every compiled function's PE32+ SEH entry.
    pub unwind_entry_verified: bool,
}

/// Facade exposing explicit tiered compilation (`Tier1Baseline` / `Tier2Optimizing`) of
/// validated [`IrModule`]s into raw Windows x64 machine code artifacts.
#[derive(Debug, Clone, Copy, Default)]
pub struct JitCompiler;

impl JitCompiler {
    /// Compiles `module` at `opt_level` into a raw [`CompiledCodeArtifact`] (unsealed).
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if IR validation, optimization, register allocation, unwind
    /// encoding, or `rel32` relocation fails.
    pub fn compile_with_level(
        module: &IrModule,
        trap_slot_addr: usize,
        opt_level: OptLevel,
    ) -> Result<CompiledCodeArtifact> {
        compile_module_with_bindings_and_level(
            module,
            RuntimeCodegenBindings {
                trap_slot: trap_slot_addr,
                ctx_slot: 0,
                helper_table: 0,
            },
            opt_level,
        )
    }
}

/// Raw unsealed output of compiling an [`IrModule`] before sealing into W^X memory.
#[derive(Debug, Clone)]
pub struct CompiledCodeArtifact {
    /// Finalized x86-64 machine code bytes for all functions in the module.
    pub machine_code: Vec<u8>,
    /// Start byte offsets of each function (`1:1` with `IrModule::functions`).
    pub function_offsets: Vec<usize>,
    /// Optional start byte offset of the Win64 ABI entry-adapter thunk when the entry
    /// function uses `F32`/`F64` parameters/returns or more than 6 parameters.
    pub entry_thunk_offset: Option<usize>,
    /// PE32+ Windows x64 SEH unwind descriptors for every compiled function.
    pub unwind_spec: UnwindRegionSpec,
    /// Precise GC stack maps for every compiled function.
    pub stack_maps: Vec<GcStackMap>,
    /// Optimization tier that generated this artifact.
    pub opt_level: OptLevel,
    /// SSA optimization statistics gathered before codegen (zeroed for Tier 1).
    pub opt_stats: OptStats,
    /// Total register assignments allocated across compiled functions (`0` for Tier 1).
    pub registers_allocated: usize,
}

/// Compiles a validated [`IrModule`] at [`OptLevel::Tier1Baseline`] into Windows x64 machine
/// code, PE32+ `UNWIND_INFO` descriptors, and [`GcStackMap`] tables.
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
    JitCompiler::compile_with_level(module, trap_slot_addr, OptLevel::Tier1Baseline)
}

pub(crate) fn compile_module_with_bindings_and_level(
    module: &IrModule,
    bindings: RuntimeCodegenBindings,
    opt_level: OptLevel,
) -> Result<CompiledCodeArtifact> {
    match opt_level {
        OptLevel::Tier1Baseline => compile_module_with_bindings(module, bindings),
        OptLevel::Tier2Optimizing => compile_module_tier2(module, bindings),
    }
}

pub(crate) fn compile_module_with_bindings(
    module: &IrModule,
    bindings: RuntimeCodegenBindings,
) -> Result<CompiledCodeArtifact> {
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
            emit_function(&mut asm, func, &fn_labels, bindings, begin_offset)?;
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
        &module.functions[module.entry_index],
        fn_labels[module.entry_index],
        &mut unwind_entries,
    )?;

    let machine_code = asm.finish()?;
    Ok(CompiledCodeArtifact {
        machine_code,
        function_offsets,
        entry_thunk_offset,
        unwind_spec: UnwindRegionSpec::new(unwind_entries),
        stack_maps,
        opt_level: OptLevel::Tier1Baseline,
        opt_stats: OptStats::default(),
        registers_allocated: 0,
    })
}

/// Emits a SEH-compliant Win64 entry-adapter thunk (`extern "win64" fn(*const u64, *mut u64)`)
/// when `entry_fn` has any `F32`/`F64` parameter or return type (or `> 6` parameters),
/// marshaling raw 64-bit argument values into genuine Win64 ABI registers (`RCX..R9`,
/// `XMM0..XMM3`, stack) and storing the return value (`RAX` or `XMM0`) into `*ret_ptr`.
#[allow(clippy::similar_names)]
pub(crate) fn emit_entry_thunk_if_needed(
    asm: &mut Assembler,
    entry_fn: &IrFunction,
    entry_label: Label,
    unwind_entries: &mut Vec<UnwindFunctionEntry>,
) -> Result<Option<usize>> {
    let needs_thunk = entry_fn.params.iter().any(|ty| ty.is_float())
        || entry_fn.return_type.is_some_and(IrType::is_float)
        || entry_fn.params.len() > 6;
    if !needs_thunk {
        return Ok(None);
    }

    while !asm.offset().is_multiple_of(16) {
        asm.nop();
    }
    let begin_offset = asm.offset();

    let extra_stack_args = entry_fn.params.len().saturating_sub(4);
    let raw_out = 32usize.saturating_add(extra_stack_args.saturating_mul(8));
    let frame_size = u32::try_from(((raw_out + 15) & !15).max(32))
        .map_err(|_| ForgeError::runtime(772, "entry thunk frame size exceeds u32::MAX"))?;

    let mut unwind = UnwindInfoBuilder::new().with_frame_register(Reg::Rbp, 0)?;

    asm.push(Reg::Rbx);
    let off_rbx = prolog_rel_u8(asm.offset() - begin_offset)?;
    unwind.push_op(UnwindOp::PushNonVol {
        prolog_offset: off_rbx,
        reg: Reg::Rbx,
    });

    asm.push(Reg::R12);
    let off_r12 = prolog_rel_u8(asm.offset() - begin_offset)?;
    unwind.push_op(UnwindOp::PushNonVol {
        prolog_offset: off_r12,
        reg: Reg::R12,
    });

    asm.push(Reg::Rbp);
    let off_rbp = prolog_rel_u8(asm.offset() - begin_offset)?;
    unwind.push_op(UnwindOp::PushNonVol {
        prolog_offset: off_rbp,
        reg: Reg::Rbp,
    });

    asm.mov_rr64(Reg::Rbp, Reg::Rsp);
    let off_fp = prolog_rel_u8(asm.offset() - begin_offset)?;
    unwind.push_op(UnwindOp::SetFpReg {
        prolog_offset: off_fp,
    });

    let frame_i32 = i32::try_from(frame_size)
        .map_err(|_| ForgeError::runtime(774, "entry thunk frame size exceeds i32::MAX"))?;
    asm.sub_ri64(Reg::Rsp, frame_i32);
    let prolog_size = prolog_rel_u8(asm.offset() - begin_offset)?;
    unwind.push_op(UnwindOp::AllocStack {
        prolog_offset: prolog_size,
        size: frame_size,
    });

    let unwind_info = unwind.build(prolog_size)?;

    // Save args_ptr (RCX) in R12 and ret_ptr (RDX) in RBX.
    asm.mov_rr64(Reg::R12, Reg::Rcx);
    asm.mov_rr64(Reg::Rbx, Reg::Rdx);

    // Copy stack arguments (index >= 4) to [RSP + 32 + 8*(i-4)].
    for i in 4..entry_fn.params.len() {
        let src_off = i32::try_from(i * 8)
            .map_err(|_| ForgeError::runtime(775, "entry thunk arg offset overflow"))?;
        let dst_off = i32::try_from(32usize + (i - 4) * 8)
            .map_err(|_| ForgeError::runtime(777, "entry thunk stack arg offset overflow"))?;
        asm.mov_rm64(Reg::Rax, Reg::R12, src_off);
        asm.mov_mr64(Reg::Rsp, dst_off, Reg::Rax);
    }

    // Load register arguments 0..4 into Win64 ABI GPRs or XMM0..XMM3.
    let win64_gprs = [Reg::Rcx, Reg::Rdx, Reg::R8, Reg::R9];
    let win64_xmms = [Xmm::Xmm0, Xmm::Xmm1, Xmm::Xmm2, Xmm::Xmm3];
    for (i, &ty) in entry_fn.params.iter().take(4).enumerate() {
        let src_off = i32::try_from(i * 8)
            .map_err(|_| ForgeError::runtime(775, "entry thunk arg offset overflow"))?;
        match ty {
            IrType::F64 => asm.movsd_rm(win64_xmms[i], Reg::R12, src_off),
            IrType::F32 => asm.movss_rm(win64_xmms[i], Reg::R12, src_off),
            IrType::I32 | IrType::I64 | IrType::Ptr { .. } => {
                asm.mov_rm64(win64_gprs[i], Reg::R12, src_off);
            }
        }
    }

    asm.call(entry_label);

    // Store raw 64-bit return bits into *ret_ptr ([RBX]).
    match entry_fn.return_type {
        None => {}
        Some(IrType::F64) => asm.movsd_mr(Reg::Rbx, 0, Xmm::Xmm0),
        Some(IrType::F32) => {
            asm.movd_gpr_xmm(Reg::Rax, Xmm::Xmm0);
            asm.mov_mr64(Reg::Rbx, 0, Reg::Rax);
        }
        Some(IrType::I32) => {
            asm.movsxd(Reg::Rax, Reg::Rax);
            asm.mov_mr64(Reg::Rbx, 0, Reg::Rax);
        }
        Some(IrType::I64 | IrType::Ptr { .. }) => asm.mov_mr64(Reg::Rbx, 0, Reg::Rax),
    }

    asm.mov_rr64(Reg::Rsp, Reg::Rbp);
    asm.pop(Reg::Rbp);
    asm.pop(Reg::R12);
    asm.pop(Reg::Rbx);
    asm.ret();

    let end_offset = asm.offset();
    let begin_u32 = u32::try_from(begin_offset)
        .map_err(|_| ForgeError::runtime(770, "entry thunk begin_offset exceeds u32::MAX"))?;
    let end_u32 = u32::try_from(end_offset)
        .map_err(|_| ForgeError::runtime(770, "entry thunk end_offset exceeds u32::MAX"))?;
    unwind_entries.push(UnwindFunctionEntry {
        begin_offset: begin_u32,
        end_offset: end_u32,
        unwind_info,
    });

    Ok(Some(begin_offset))
}

/// Stack frame slot addressing relative to `RBP` for a single compiled [`IrFunction`].
struct FrameLayout {
    param_count: usize,
    local_count: usize,
    value_count: usize,
    max_safepoint_roots: usize,
    frame_size: u32,
}

impl FrameLayout {
    #[allow(clippy::too_many_lines)]
    fn compute(func: &IrFunction) -> Result<Self> {
        let param_count = func.params.len();
        let local_count = func.locals.len();
        let value_count = func.value_types.len();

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
                        if args.len() > max_call_args {
                            max_call_args = args.len();
                        }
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
                        // `helper_alloc_instance` takes 5 args (`RCX`, `EDX`, `R8D`, `R9`, `[RSP+32]`).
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

        let total_slots = param_count
            .checked_add(local_count)
            .and_then(|n| n.checked_add(value_count))
            .and_then(|n| n.checked_add(max_safepoint_roots))
            .ok_or_else(|| ForgeError::runtime(771, "JIT stack frame slot count overflow"))?;

        let slot_bytes = total_slots
            .checked_mul(8)
            .ok_or_else(|| ForgeError::runtime(771, "JIT stack frame byte size overflow"))?;

        // Win64 ABI requires 32-byte shadow space plus 8 bytes per stack argument beyond 4.
        let outgoing_bytes = if has_call || has_helper_call {
            let extra_stack_args = max_call_args.saturating_sub(4);
            32usize.saturating_add(extra_stack_args.saturating_mul(8))
        } else {
            0
        };

        // Ensure non-zero 16-byte-aligned frame so `RSP % 16 == 0` after
        // `push r12; push r13; push rbp; sub rsp, frame`.
        let raw_size = slot_bytes.saturating_add(outgoing_bytes).max(16);
        let aligned = (raw_size + 15) & !15;
        let frame_size = u32::try_from(aligned)
            .map_err(|_| ForgeError::runtime(772, "JIT stack frame size exceeds u32::MAX"))?;

        Ok(Self {
            param_count,
            local_count,
            value_count,
            max_safepoint_roots,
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

    /// Returns the `RBP`-relative byte displacement of element `0` in the contiguous
    /// ascending-address `[u64; max_safepoint_roots]` safepoint root spill buffer.
    fn roots_buf_base_disp(&self) -> Result<i32> {
        if self.max_safepoint_roots == 0 {
            return Err(ForgeError::runtime(
                773,
                "safepoint roots buffer requested with zero capacity",
            ));
        }
        let lowest_slot =
            self.param_count + self.local_count + self.value_count + self.max_safepoint_roots - 1;
        slot_disp(lowest_slot)
    }

    fn roots_buf_elem_disp(&self, elem_idx: usize) -> Result<i32> {
        let base = self.roots_buf_base_disp()?;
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

#[allow(clippy::too_many_lines, clippy::similar_names)]
fn emit_function(
    asm: &mut Assembler,
    func: &IrFunction,
    fn_labels: &[Label],
    bindings: RuntimeCodegenBindings,
    fn_begin_offset: usize,
) -> Result<(Vec<u8>, Vec<GcStackMapEntry>)> {
    let layout = FrameLayout::compute(func)?;
    let trap_slot_addr = bindings.trap_slot;

    // --- Windows x64 SEH-compliant Prologue ---
    // Entry RSP ≡ 8 (mod 16). Pushing 3 non-volatile registers (R12, R13, RBP = 24 bytes)
    // yields RSP ≡ 0 (mod 16); `sub rsp, frame_size` (multiple of 16) preserves 16-byte
    // alignment at every call site while keeping RBP-relative local slots starting at -8.
    let mut unwind = UnwindInfoBuilder::new().with_frame_register(Reg::Rbp, 0)?;

    // 1. push r12 (holds active JitRuntimeContext pointer)
    asm.push(Reg::R12);
    let off_push_r12 = prolog_rel_u8(asm.offset() - fn_begin_offset)?;
    unwind.push_op(UnwindOp::PushNonVol {
        prolog_offset: off_push_r12,
        reg: Reg::R12,
    });

    // 2. push r13 (holds pinned JitHelperTable address)
    asm.push(Reg::R13);
    let off_push_r13 = prolog_rel_u8(asm.offset() - fn_begin_offset)?;
    unwind.push_op(UnwindOp::PushNonVol {
        prolog_offset: off_push_r13,
        reg: Reg::R13,
    });

    // 3. push rbp (RSP becomes 16-byte aligned)
    asm.push(Reg::Rbp);
    let off_push_rbp = prolog_rel_u8(asm.offset() - fn_begin_offset)?;
    unwind.push_op(UnwindOp::PushNonVol {
        prolog_offset: off_push_rbp,
        reg: Reg::Rbp,
    });

    // 4. mov rbp, rsp (establishes frame pointer)
    asm.mov_rr64(Reg::Rbp, Reg::Rsp);
    let off_set_fp = prolog_rel_u8(asm.offset() - fn_begin_offset)?;
    unwind.push_op(UnwindOp::SetFpReg {
        prolog_offset: off_set_fp,
    });

    // 5. sub rsp, frame_size (frame_size is a non-zero multiple of 16 -> RSP stays 16-byte aligned)
    let frame_i32 = i32::try_from(layout.frame_size)
        .map_err(|_| ForgeError::runtime(774, "frame size exceeds i32::MAX"))?;
    asm.sub_ri64(Reg::Rsp, frame_i32);
    let prolog_size = prolog_rel_u8(asm.offset() - fn_begin_offset)?;
    unwind.push_op(UnwindOp::AllocStack {
        prolog_offset: prolog_size,
        size: layout.frame_size,
    });

    let unwind_info = unwind.build(prolog_size)?;

    // --- Home Win64 ABI incoming parameters (RCX..R9 / XMM0..XMM3, then [RBP+64+8*(i-4)]) ---
    let win64_arg_regs = [Reg::Rcx, Reg::Rdx, Reg::R8, Reg::R9];
    let win64_xmm_regs = [Xmm::Xmm0, Xmm::Xmm1, Xmm::Xmm2, Xmm::Xmm3];
    for (idx, &ty) in func.params.iter().enumerate() {
        let idx_u16 = u16::try_from(idx)
            .map_err(|_| ForgeError::runtime(775, "parameter index exceeds u16::MAX"))?;
        let dst_disp = FrameLayout::param_disp(idx_u16)?;
        if idx < 4 {
            match ty {
                IrType::F64 => asm.movsd_mr(Reg::Rbp, dst_disp, win64_xmm_regs[idx]),
                IrType::F32 => {
                    asm.movd_gpr_xmm(Reg::Rax, win64_xmm_regs[idx]);
                    asm.mov_mr64(Reg::Rbp, dst_disp, Reg::Rax);
                }
                IrType::I32 | IrType::I64 | IrType::Ptr { .. } => {
                    asm.mov_mr64(Reg::Rbp, dst_disp, win64_arg_regs[idx]);
                }
            }
        } else {
            // Caller stack arg #i (i >= 4):
            // [RBP + 0] = saved RBP, [RBP + 8] = saved R13, [RBP + 16] = saved R12,
            // [RBP + 24] = ret addr, [RBP + 32..64] = caller 32-byte shadow space,
            // [RBP + 64 + 8*(i-4)] = arg #i.
            let stack_off = i32::try_from(64usize + (idx - 4) * 8)
                .map_err(|_| ForgeError::runtime(775, "stack arg offset overflow"))?;
            asm.mov_rm64(Reg::Rax, Reg::Rbp, stack_off);
            asm.mov_mr64(Reg::Rbp, dst_disp, Reg::Rax);
        }
    }

    // --- Load active JitRuntimeContext (R12) and pinned JitHelperTable (R13) ---
    if bindings.ctx_slot != 0 {
        asm.mov_ri64(Reg::R12, (bindings.ctx_slot as u64).cast_signed());
        asm.mov_rm64(Reg::R12, Reg::R12, 0);
    } else {
        asm.xor_rr32(Reg::R12, Reg::R12);
    }
    if bindings.helper_table != 0 {
        asm.mov_ri64(Reg::R13, (bindings.helper_table as u64).cast_signed());
    } else {
        asm.xor_rr32(Reg::R13, Reg::R13);
    }

    // --- Zero-initialize all local variable slots (ECMA-335 initlocals semantics) and
    // all GC-tracked SSA value slots so precise GC scans never see uninitialized bits ---
    let has_gc_values = func.value_types.iter().any(|ty| ty.is_gc_ref());
    if !func.locals.is_empty() || has_gc_values {
        asm.xor_rr32(Reg::Rax, Reg::Rax);
        for idx in 0..func.locals.len() {
            let idx_u16 = u16::try_from(idx)
                .map_err(|_| ForgeError::runtime(776, "local index exceeds u16::MAX"))?;
            asm.mov_mr64(Reg::Rbp, layout.local_disp(idx_u16)?, Reg::Rax);
        }
        for (v_idx, ty) in func.value_types.iter().enumerate() {
            if ty.is_gc_ref() {
                let v_u32 = u32::try_from(v_idx)
                    .map_err(|_| ForgeError::runtime(776, "value index exceeds u32::MAX"))?;
                asm.mov_mr64(Reg::Rbp, layout.value_disp(ValueId(v_u32))?, Reg::Rax);
            }
        }
    }

    // --- Allocate labels for basic blocks, epilogue, and runtime trap stubs ---
    let block_labels: Vec<Label> = (0..func.blocks.len()).map(|_| asm.create_label()).collect();
    let epilogue_label = asm.create_label();
    let trap_div_zero_label = asm.create_label();
    let trap_overflow_label = asm.create_label();
    let trap_null_ref_label = asm.create_label();
    let trap_index_oob_label = asm.create_label();
    let trap_argument_label = asm.create_label();
    let trap_null_or_oob_rdx_label = asm.create_label();
    let trap_helper_fault_label = asm.create_label();
    let trap_budget_label = asm.create_label();
    let mut needs_div_zero_stub = false;
    let mut needs_overflow_stub = false;
    let mut needs_null_ref_stub = false;
    let mut needs_index_oob_stub = false;
    let mut needs_argument_stub = false;
    let mut needs_null_or_oob_rdx_stub = false;
    let mut needs_helper_fault_stub = false;
    let mut needs_budget_stub = false;
    let mut safepoint_entries = Vec::new();

    // Charge 1 step on JIT function entry when unified `max_steps` budget is active (`F-05`).
    if bindings.ctx_slot != 0 {
        needs_budget_stub = true;
        let skip_entry_budget = asm.create_label();
        asm.test_rr64(Reg::R12, Reg::R12);
        asm.jcc(Cond::E, skip_entry_budget);
        asm.mov_rm32(Reg::Rax, Reg::R12, 4);
        asm.test_rr32(Reg::Rax, Reg::Rax);
        asm.jcc(Cond::E, skip_entry_budget);
        asm.mov_rm64(Reg::Rax, Reg::R12, 8);
        asm.sub_ri64(Reg::Rax, 1);
        asm.mov_mr64(Reg::R12, 8, Reg::Rax);
        asm.cmp_ri64(Reg::Rax, 0);
        asm.jcc(Cond::L, trap_budget_label);
        asm.bind_label(skip_entry_budget)?;
    }

    let helper_load_static_off = helper_offset(offset_of!(JitHelperTable, load_static_i64))?;
    let helper_store_static_off = helper_offset(offset_of!(JitHelperTable, store_static_i64))?;
    let helper_safepoint_off = helper_offset(offset_of!(JitHelperTable, safepoint_poll))?;
    let helper_push_roots_off = helper_offset(offset_of!(JitHelperTable, push_roots))?;
    let helper_pop_roots_off = helper_offset(offset_of!(JitHelperTable, pop_roots))?;
    let helper_alloc_array_off = helper_offset(offset_of!(JitHelperTable, alloc_array_i32))?;
    let helper_array_len_off = helper_offset(offset_of!(JitHelperTable, array_len))?;
    let helper_array_load_off = helper_offset(offset_of!(JitHelperTable, array_load_i32))?;
    let helper_array_store_off = helper_offset(offset_of!(JitHelperTable, array_store_i32))?;
    let helper_alloc_instance_off = helper_offset(offset_of!(JitHelperTable, alloc_instance))?;
    let helper_load_field_i32_off = helper_offset(offset_of!(JitHelperTable, load_field_i32))?;
    let helper_store_field_i32_off = helper_offset(offset_of!(JitHelperTable, store_field_i32))?;
    let helper_load_field_ref_off = helper_offset(offset_of!(JitHelperTable, load_field_ref))?;
    let helper_store_field_ref_off = helper_offset(offset_of!(JitHelperTable, store_field_ref))?;
    let helper_frem_f32_off = helper_offset(offset_of!(JitHelperTable, frem_f32))?;
    let helper_frem_f64_off = helper_offset(offset_of!(JitHelperTable, frem_f64))?;
    let helper_alloc_array_f32_off = helper_offset(offset_of!(JitHelperTable, alloc_array_f32))?;
    let helper_alloc_array_f64_off = helper_offset(offset_of!(JitHelperTable, alloc_array_f64))?;
    let helper_array_load_f32_off = helper_offset(offset_of!(JitHelperTable, array_load_f32))?;
    let helper_array_store_f32_off = helper_offset(offset_of!(JitHelperTable, array_store_f32))?;
    let helper_array_load_f64_off = helper_offset(offset_of!(JitHelperTable, array_load_f64))?;
    let helper_array_store_f64_off = helper_offset(offset_of!(JitHelperTable, array_store_f64))?;
    let helper_load_field_f32_off = helper_offset(offset_of!(JitHelperTable, load_field_f32))?;
    let helper_store_field_f32_off = helper_offset(offset_of!(JitHelperTable, store_field_f32))?;
    let helper_resolve_array_view_off =
        helper_offset(offset_of!(JitHelperTable, resolve_array_view))?;
    let helper_load_field_f64_off = helper_offset(offset_of!(JitHelperTable, load_field_f64))?;
    let helper_store_field_f64_off = helper_offset(offset_of!(JitHelperTable, store_field_f64))?;

    for (b_idx, block) in func.blocks.iter().enumerate() {
        asm.bind_label(block_labels[b_idx])?;

        for (inst_idx, inst) in block.instructions.iter().enumerate() {
            match inst {
                IrInst::ConstI32 { dst, value } => {
                    asm.mov_ri32(Reg::Rax, *value);
                    asm.mov_mr64(Reg::Rbp, layout.value_disp(*dst)?, Reg::Rax);
                }
                IrInst::ConstI64 { dst, value } => {
                    asm.mov_ri64(Reg::Rax, *value);
                    asm.mov_mr64(Reg::Rbp, layout.value_disp(*dst)?, Reg::Rax);
                }
                IrInst::ConstF32 { dst, bits } => {
                    asm.mov_ri32(Reg::Rax, bits.cast_signed());
                    asm.mov_mr64(Reg::Rbp, layout.value_disp(*dst)?, Reg::Rax);
                }
                IrInst::ConstF64 { dst, bits } => {
                    asm.mov_ri64(Reg::Rax, bits.cast_signed());
                    asm.mov_mr64(Reg::Rbp, layout.value_disp(*dst)?, Reg::Rax);
                }
                IrInst::ConstNull { dst } => {
                    asm.xor_rr32(Reg::Rax, Reg::Rax);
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
                    if ty.is_float() {
                        emit_load_xmm_slot(asm, Xmm::Xmm0, layout.value_disp(*lhs)?, *ty);
                        emit_load_xmm_slot(asm, Xmm::Xmm1, layout.value_disp(*rhs)?, *ty);
                        if *ty == IrType::F64 {
                            asm.addsd(Xmm::Xmm0, Xmm::Xmm1);
                        } else {
                            asm.addss(Xmm::Xmm0, Xmm::Xmm1);
                        }
                        emit_store_xmm_slot(asm, layout.value_disp(*dst)?, Xmm::Xmm0, *ty);
                    } else {
                        emit_load_slot(asm, Reg::Rax, layout.value_disp(*lhs)?, *ty);
                        emit_load_slot(asm, Reg::Rcx, layout.value_disp(*rhs)?, *ty);
                        if ty.is_64_bit() {
                            asm.add_rr64(Reg::Rax, Reg::Rcx);
                        } else {
                            asm.add_rr32(Reg::Rax, Reg::Rcx);
                        }
                        asm.mov_mr64(Reg::Rbp, layout.value_disp(*dst)?, Reg::Rax);
                    }
                }
                IrInst::Sub { dst, lhs, rhs, ty } => {
                    if ty.is_float() {
                        emit_load_xmm_slot(asm, Xmm::Xmm0, layout.value_disp(*lhs)?, *ty);
                        emit_load_xmm_slot(asm, Xmm::Xmm1, layout.value_disp(*rhs)?, *ty);
                        if *ty == IrType::F64 {
                            asm.subsd(Xmm::Xmm0, Xmm::Xmm1);
                        } else {
                            asm.subss(Xmm::Xmm0, Xmm::Xmm1);
                        }
                        emit_store_xmm_slot(asm, layout.value_disp(*dst)?, Xmm::Xmm0, *ty);
                    } else {
                        emit_load_slot(asm, Reg::Rax, layout.value_disp(*lhs)?, *ty);
                        emit_load_slot(asm, Reg::Rcx, layout.value_disp(*rhs)?, *ty);
                        if ty.is_64_bit() {
                            asm.sub_rr64(Reg::Rax, Reg::Rcx);
                        } else {
                            asm.sub_rr32(Reg::Rax, Reg::Rcx);
                        }
                        asm.mov_mr64(Reg::Rbp, layout.value_disp(*dst)?, Reg::Rax);
                    }
                }
                IrInst::Mul { dst, lhs, rhs, ty } => {
                    if ty.is_float() {
                        emit_load_xmm_slot(asm, Xmm::Xmm0, layout.value_disp(*lhs)?, *ty);
                        emit_load_xmm_slot(asm, Xmm::Xmm1, layout.value_disp(*rhs)?, *ty);
                        if *ty == IrType::F64 {
                            asm.mulsd(Xmm::Xmm0, Xmm::Xmm1);
                        } else {
                            asm.mulss(Xmm::Xmm0, Xmm::Xmm1);
                        }
                        emit_store_xmm_slot(asm, layout.value_disp(*dst)?, Xmm::Xmm0, *ty);
                    } else {
                        emit_load_slot(asm, Reg::Rax, layout.value_disp(*lhs)?, *ty);
                        emit_load_slot(asm, Reg::Rcx, layout.value_disp(*rhs)?, *ty);
                        if ty.is_64_bit() {
                            asm.imul_rr64(Reg::Rax, Reg::Rcx);
                        } else {
                            asm.imul_rr32(Reg::Rax, Reg::Rcx);
                        }
                        asm.mov_mr64(Reg::Rbp, layout.value_disp(*dst)?, Reg::Rax);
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
                    emit_load_slot(asm, Reg::Rax, layout.value_disp(*lhs)?, *ty);
                    emit_load_slot(asm, Reg::Rcx, layout.value_disp(*rhs)?, *ty);
                    let cond = match (op, ty.is_64_bit()) {
                        (CheckedBinOpKind::AddSigned, true) => {
                            asm.add_rr64(Reg::Rax, Reg::Rcx);
                            Cond::O
                        }
                        (CheckedBinOpKind::AddSigned, false) => {
                            asm.add_rr32(Reg::Rax, Reg::Rcx);
                            Cond::O
                        }
                        (CheckedBinOpKind::AddUnsigned, true) => {
                            asm.add_rr64(Reg::Rax, Reg::Rcx);
                            Cond::B
                        }
                        (CheckedBinOpKind::AddUnsigned, false) => {
                            asm.add_rr32(Reg::Rax, Reg::Rcx);
                            Cond::B
                        }
                        (CheckedBinOpKind::SubSigned, true) => {
                            asm.sub_rr64(Reg::Rax, Reg::Rcx);
                            Cond::O
                        }
                        (CheckedBinOpKind::SubSigned, false) => {
                            asm.sub_rr32(Reg::Rax, Reg::Rcx);
                            Cond::O
                        }
                        (CheckedBinOpKind::SubUnsigned, true) => {
                            asm.sub_rr64(Reg::Rax, Reg::Rcx);
                            Cond::B
                        }
                        (CheckedBinOpKind::SubUnsigned, false) => {
                            asm.sub_rr32(Reg::Rax, Reg::Rcx);
                            Cond::B
                        }
                        (CheckedBinOpKind::MulSigned, true) => {
                            asm.imul_rr64(Reg::Rax, Reg::Rcx);
                            Cond::O
                        }
                        (CheckedBinOpKind::MulSigned, false) => {
                            asm.imul_rr32(Reg::Rax, Reg::Rcx);
                            Cond::O
                        }
                        (CheckedBinOpKind::MulUnsigned, true) => {
                            asm.mul64(Reg::Rcx);
                            Cond::O
                        }
                        (CheckedBinOpKind::MulUnsigned, false) => {
                            asm.mul32(Reg::Rcx);
                            Cond::O
                        }
                    };
                    asm.jcc(cond, trap_overflow_label);
                    asm.mov_mr64(Reg::Rbp, layout.value_disp(*dst)?, Reg::Rax);
                }
                IrInst::Div { dst, lhs, rhs, ty } if ty.is_float() => {
                    emit_load_xmm_slot(asm, Xmm::Xmm0, layout.value_disp(*lhs)?, *ty);
                    emit_load_xmm_slot(asm, Xmm::Xmm1, layout.value_disp(*rhs)?, *ty);
                    if *ty == IrType::F64 {
                        asm.divsd(Xmm::Xmm0, Xmm::Xmm1);
                    } else {
                        asm.divss(Xmm::Xmm0, Xmm::Xmm1);
                    }
                    emit_store_xmm_slot(asm, layout.value_disp(*dst)?, Xmm::Xmm0, *ty);
                }
                IrInst::Rem { dst, lhs, rhs, ty } if ty.is_float() => {
                    needs_helper_fault_stub = true;
                    asm.test_rr64(Reg::R13, Reg::R13);
                    asm.jcc(Cond::E, trap_helper_fault_label);
                    emit_load_xmm_slot(asm, Xmm::Xmm0, layout.value_disp(*lhs)?, *ty);
                    emit_load_xmm_slot(asm, Xmm::Xmm1, layout.value_disp(*rhs)?, *ty);
                    let off = if *ty == IrType::F64 {
                        helper_frem_f64_off
                    } else {
                        helper_frem_f32_off
                    };
                    asm.mov_rm64(Reg::Rax, Reg::R13, off);
                    asm.call_reg(Reg::Rax);
                    emit_store_xmm_slot(asm, layout.value_disp(*dst)?, Xmm::Xmm0, *ty);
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
                    if ty.is_float() {
                        emit_load_xmm_slot(asm, Xmm::Xmm0, layout.value_disp(*src)?, *ty);
                        emit_float_neg(
                            asm,
                            Xmm::Xmm0,
                            Xmm::Xmm0,
                            *ty == IrType::F64,
                            Reg::Rax,
                            Xmm::Xmm1,
                        );
                        emit_store_xmm_slot(asm, layout.value_disp(*dst)?, Xmm::Xmm0, *ty);
                    } else {
                        emit_load_slot(asm, Reg::Rax, layout.value_disp(*src)?, *ty);
                        if ty.is_64_bit() {
                            asm.neg64(Reg::Rax);
                        } else {
                            asm.neg32(Reg::Rax);
                        }
                        asm.mov_mr64(Reg::Rbp, layout.value_disp(*dst)?, Reg::Rax);
                    }
                }
                IrInst::Sqrt { dst, src, ty } => {
                    emit_load_xmm_slot(asm, Xmm::Xmm0, layout.value_disp(*src)?, *ty);
                    if *ty == IrType::F64 {
                        asm.sqrtsd(Xmm::Xmm0, Xmm::Xmm0);
                    } else {
                        asm.sqrtss(Xmm::Xmm0, Xmm::Xmm0);
                    }
                    emit_store_xmm_slot(asm, layout.value_disp(*dst)?, Xmm::Xmm0, *ty);
                }
                IrInst::FAbs { dst, src, ty } => {
                    emit_load_xmm_slot(asm, Xmm::Xmm0, layout.value_disp(*src)?, *ty);
                    emit_float_abs(
                        asm,
                        Xmm::Xmm0,
                        Xmm::Xmm0,
                        *ty == IrType::F64,
                        Reg::Rax,
                        Xmm::Xmm1,
                    );
                    emit_store_xmm_slot(asm, layout.value_disp(*dst)?, Xmm::Xmm0, *ty);
                }
                IrInst::FMin { dst, lhs, rhs, ty } | IrInst::FMax { dst, lhs, rhs, ty } => {
                    let is_max = matches!(inst, IrInst::FMax { .. });
                    emit_load_xmm_slot(asm, Xmm::Xmm0, layout.value_disp(*lhs)?, *ty);
                    emit_load_xmm_slot(asm, Xmm::Xmm1, layout.value_disp(*rhs)?, *ty);
                    emit_float_minmax(
                        asm,
                        is_max,
                        *ty == IrType::F64,
                        Xmm::Xmm0,
                        Xmm::Xmm0,
                        Xmm::Xmm1,
                        Xmm::Xmm1,
                    )?;
                    emit_store_xmm_slot(asm, layout.value_disp(*dst)?, Xmm::Xmm0, *ty);
                }
                IrInst::FRound { dst, src, ty, mode } => {
                    emit_load_xmm_slot(asm, Xmm::Xmm0, layout.value_disp(*src)?, *ty);
                    emit_float_round(asm, *ty == IrType::F64, *mode, Xmm::Xmm0, Xmm::Xmm0)?;
                    emit_store_xmm_slot(asm, layout.value_disp(*dst)?, Xmm::Xmm0, *ty);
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
                        let is_f64 = *ty == IrType::F64;
                        let val_disp = layout.value_disp(*value)?;
                        let min_disp = layout.value_disp(*min)?;
                        let max_disp = layout.value_disp(*max)?;
                        emit_clamp_float_with_loaders(
                            asm,
                            is_f64,
                            trap_argument_label,
                            |a, r| emit_load_xmm_slot(a, r, val_disp, *ty),
                            |a, r| emit_load_xmm_slot(a, r, min_disp, *ty),
                            |a, r| emit_load_xmm_slot(a, r, max_disp, *ty),
                        )?;
                        emit_store_xmm_slot(asm, layout.value_disp(*dst)?, Xmm::Xmm0, *ty);
                    } else {
                        emit_load_slot(asm, Reg::Rax, layout.value_disp(*value)?, *ty);
                        emit_load_slot(asm, Reg::Rcx, layout.value_disp(*min)?, *ty);
                        emit_load_slot(asm, Reg::Rdx, layout.value_disp(*max)?, *ty);
                        emit_clamp_int_regs(asm, ty.is_64_bit(), Reg::Rax, trap_argument_label)?;
                        asm.mov_mr64(Reg::Rbp, layout.value_disp(*dst)?, Reg::Rax);
                    }
                }
                IrInst::Sign { dst, src, src_ty } => {
                    emit_load_slot(asm, Reg::Rdx, layout.value_disp(*src)?, *src_ty);
                    emit_int_sign(asm, Reg::Rax, Reg::Rdx, src_ty.is_64_bit());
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
                | IrInst::ShrUn { dst, lhs, rhs, ty }
                | IrInst::Rol { dst, lhs, rhs, ty }
                | IrInst::Ror { dst, lhs, rhs, ty } => {
                    emit_load_slot(asm, Reg::Rax, layout.value_disp(*lhs)?, *ty);
                    // Low byte CL holds the shift/rotate count; x86 automatically masks by 31/63.
                    asm.mov_rm32(Reg::Rcx, Reg::Rbp, layout.value_disp(*rhs)?);
                    match (inst, ty.is_64_bit()) {
                        (IrInst::Shl { .. }, false) => asm.shl_cl32(Reg::Rax),
                        (IrInst::Shl { .. }, true) => asm.shl_cl64(Reg::Rax),
                        (IrInst::Shr { .. }, false) => asm.sar_cl32(Reg::Rax),
                        (IrInst::Shr { .. }, true) => asm.sar_cl64(Reg::Rax),
                        (IrInst::ShrUn { .. }, false) => asm.shr_cl32(Reg::Rax),
                        (IrInst::ShrUn { .. }, true) => asm.shr_cl64(Reg::Rax),
                        (IrInst::Rol { .. }, false) => asm.rol_cl32(Reg::Rax),
                        (IrInst::Rol { .. }, true) => asm.rol_cl64(Reg::Rax),
                        (IrInst::Ror { .. }, false) => asm.ror_cl32(Reg::Rax),
                        (IrInst::Ror { .. }, true) => asm.ror_cl64(Reg::Rax),
                        _ => unreachable!(),
                    }
                    asm.mov_mr64(Reg::Rbp, layout.value_disp(*dst)?, Reg::Rax);
                }
                IrInst::PopCount { dst, src, src_ty } => {
                    emit_load_slot(asm, Reg::Rax, layout.value_disp(*src)?, *src_ty);
                    emit_popcount(asm, Reg::Rax, Reg::Rax, src_ty.is_64_bit());
                    asm.mov_mr64(Reg::Rbp, layout.value_disp(*dst)?, Reg::Rax);
                }
                IrInst::LeadingZeroCount { dst, src, src_ty } => {
                    emit_load_slot(asm, Reg::Rax, layout.value_disp(*src)?, *src_ty);
                    emit_leading_zero_count(asm, Reg::Rax, Reg::Rax, src_ty.is_64_bit())?;
                    asm.mov_mr64(Reg::Rbp, layout.value_disp(*dst)?, Reg::Rax);
                }
                IrInst::TrailingZeroCount { dst, src, src_ty } => {
                    emit_load_slot(asm, Reg::Rax, layout.value_disp(*src)?, *src_ty);
                    emit_trailing_zero_count(asm, Reg::Rax, Reg::Rax, src_ty.is_64_bit())?;
                    asm.mov_mr64(Reg::Rbp, layout.value_disp(*dst)?, Reg::Rax);
                }
                IrInst::BitLog2 { dst, src, src_ty } => {
                    emit_load_slot(asm, Reg::Rax, layout.value_disp(*src)?, *src_ty);
                    emit_bit_log2(asm, Reg::Rax, Reg::Rax, src_ty.is_64_bit())?;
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
                    if operand_ty.is_float() {
                        emit_load_xmm_slot(asm, Xmm::Xmm0, layout.value_disp(*lhs)?, *operand_ty);
                        emit_load_xmm_slot(asm, Xmm::Xmm1, layout.value_disp(*rhs)?, *operand_ty);
                        let cmp_kind = match inst {
                            IrInst::Ceq { .. } => FloatCmpKind::Ceq,
                            IrInst::Cgt { .. } => FloatCmpKind::Cgt,
                            IrInst::CgtUn { .. } => FloatCmpKind::CgtUn,
                            IrInst::Clt { .. } => FloatCmpKind::Clt,
                            IrInst::CltUn { .. } => FloatCmpKind::CltUn,
                            _ => unreachable!(),
                        };
                        emit_float_cmp_setcc(
                            asm,
                            cmp_kind,
                            Xmm::Xmm0,
                            Xmm::Xmm1,
                            *operand_ty,
                            Reg::Rax,
                            Reg::Rcx,
                        );
                        asm.mov_mr64(Reg::Rbp, layout.value_disp(*dst)?, Reg::Rax);
                    } else {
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
                }
                IrInst::ConvI1 { dst, src, src_ty } => {
                    if src_ty.is_float() {
                        emit_load_xmm_slot(asm, Xmm::Xmm0, layout.value_disp(*src)?, *src_ty);
                        emit_float_to_i32(asm, Reg::Rax, Xmm::Xmm0, *src_ty == IrType::F64);
                    } else {
                        emit_load_slot(asm, Reg::Rax, layout.value_disp(*src)?, *src_ty);
                    }
                    asm.movsx_r32_r8(Reg::Rax, Reg::Rax);
                    asm.mov_mr64(Reg::Rbp, layout.value_disp(*dst)?, Reg::Rax);
                }
                IrInst::ConvI2 { dst, src, src_ty } => {
                    if src_ty.is_float() {
                        emit_load_xmm_slot(asm, Xmm::Xmm0, layout.value_disp(*src)?, *src_ty);
                        emit_float_to_i32(asm, Reg::Rax, Xmm::Xmm0, *src_ty == IrType::F64);
                    } else {
                        emit_load_slot(asm, Reg::Rax, layout.value_disp(*src)?, *src_ty);
                    }
                    asm.movsx_r32_r16(Reg::Rax, Reg::Rax);
                    asm.mov_mr64(Reg::Rbp, layout.value_disp(*dst)?, Reg::Rax);
                }
                IrInst::ConvI4 { dst, src, src_ty } => {
                    if src_ty.is_float() {
                        emit_load_xmm_slot(asm, Xmm::Xmm0, layout.value_disp(*src)?, *src_ty);
                        emit_float_to_i32(asm, Reg::Rax, Xmm::Xmm0, *src_ty == IrType::F64);
                    } else {
                        asm.mov_rm32(Reg::Rax, Reg::Rbp, layout.value_disp(*src)?);
                    }
                    asm.mov_mr64(Reg::Rbp, layout.value_disp(*dst)?, Reg::Rax);
                }
                IrInst::ConvU4 { dst, src, src_ty } => {
                    if src_ty.is_float() {
                        emit_load_xmm_slot(asm, Xmm::Xmm0, layout.value_disp(*src)?, *src_ty);
                        emit_float_to_u32(asm, Reg::Rax, Xmm::Xmm0, *src_ty == IrType::F64);
                    } else {
                        asm.mov_rm32(Reg::Rax, Reg::Rbp, layout.value_disp(*src)?);
                    }
                    asm.mov_mr64(Reg::Rbp, layout.value_disp(*dst)?, Reg::Rax);
                }
                IrInst::ConvU1 { dst, src, src_ty } => {
                    if src_ty.is_float() {
                        emit_load_xmm_slot(asm, Xmm::Xmm0, layout.value_disp(*src)?, *src_ty);
                        emit_float_to_u32(asm, Reg::Rax, Xmm::Xmm0, *src_ty == IrType::F64);
                    } else {
                        emit_load_slot(asm, Reg::Rax, layout.value_disp(*src)?, *src_ty);
                    }
                    asm.movzx_r32_r8(Reg::Rax, Reg::Rax);
                    asm.mov_mr64(Reg::Rbp, layout.value_disp(*dst)?, Reg::Rax);
                }
                IrInst::ConvU2 { dst, src, src_ty } => {
                    if src_ty.is_float() {
                        emit_load_xmm_slot(asm, Xmm::Xmm0, layout.value_disp(*src)?, *src_ty);
                        emit_float_to_u32(asm, Reg::Rax, Xmm::Xmm0, *src_ty == IrType::F64);
                    } else {
                        emit_load_slot(asm, Reg::Rax, layout.value_disp(*src)?, *src_ty);
                    }
                    asm.movzx_r32_r16(Reg::Rax, Reg::Rax);
                    asm.mov_mr64(Reg::Rbp, layout.value_disp(*dst)?, Reg::Rax);
                }
                IrInst::ConvI8 { dst, src, src_ty } => {
                    if src_ty.is_float() {
                        emit_load_xmm_slot(asm, Xmm::Xmm0, layout.value_disp(*src)?, *src_ty);
                        emit_float_to_i64(asm, Reg::Rax, Xmm::Xmm0, *src_ty == IrType::F64);
                    } else if src_ty.is_64_bit() {
                        asm.mov_rm64(Reg::Rax, Reg::Rbp, layout.value_disp(*src)?);
                    } else {
                        asm.mov_rm32(Reg::Rax, Reg::Rbp, layout.value_disp(*src)?);
                        asm.movsxd(Reg::Rax, Reg::Rax);
                    }
                    asm.mov_mr64(Reg::Rbp, layout.value_disp(*dst)?, Reg::Rax);
                }
                IrInst::ConvU8 { dst, src, src_ty } => {
                    if src_ty.is_float() {
                        emit_load_xmm_slot(asm, Xmm::Xmm0, layout.value_disp(*src)?, *src_ty);
                        emit_float_to_u64(
                            asm,
                            Xmm::Xmm0,
                            *src_ty == IrType::F64,
                            Reg::Rax,
                            Reg::Rcx,
                            Xmm::Xmm0,
                            Xmm::Xmm1,
                        )?;
                    } else if src_ty.is_64_bit() {
                        asm.mov_rm64(Reg::Rax, Reg::Rbp, layout.value_disp(*src)?);
                    } else {
                        // 32-bit load automatically zero-extends into 64-bit RAX!
                        asm.mov_rm32(Reg::Rax, Reg::Rbp, layout.value_disp(*src)?);
                    }
                    asm.mov_mr64(Reg::Rbp, layout.value_disp(*dst)?, Reg::Rax);
                }
                IrInst::ConvR4 { dst, src, src_ty } => {
                    match *src_ty {
                        IrType::I32 => {
                            asm.mov_rm32(Reg::Rax, Reg::Rbp, layout.value_disp(*src)?);
                            asm.cvtsi2ss_32(Xmm::Xmm0, Reg::Rax);
                        }
                        IrType::I64 | IrType::Ptr { .. } => {
                            asm.mov_rm64(Reg::Rax, Reg::Rbp, layout.value_disp(*src)?);
                            asm.cvtsi2ss_64(Xmm::Xmm0, Reg::Rax);
                        }
                        IrType::F32 => {
                            asm.movss_rm(Xmm::Xmm0, Reg::Rbp, layout.value_disp(*src)?);
                        }
                        IrType::F64 => {
                            asm.movsd_rm(Xmm::Xmm0, Reg::Rbp, layout.value_disp(*src)?);
                            asm.cvtsd2ss(Xmm::Xmm0, Xmm::Xmm0);
                        }
                    }
                    emit_store_xmm_slot(asm, layout.value_disp(*dst)?, Xmm::Xmm0, IrType::F32);
                }
                IrInst::ConvR8 { dst, src, src_ty } => {
                    match *src_ty {
                        IrType::I32 => {
                            asm.mov_rm32(Reg::Rax, Reg::Rbp, layout.value_disp(*src)?);
                            asm.cvtsi2sd_32(Xmm::Xmm0, Reg::Rax);
                        }
                        IrType::I64 | IrType::Ptr { .. } => {
                            asm.mov_rm64(Reg::Rax, Reg::Rbp, layout.value_disp(*src)?);
                            asm.cvtsi2sd_64(Xmm::Xmm0, Reg::Rax);
                        }
                        IrType::F32 => {
                            asm.movss_rm(Xmm::Xmm0, Reg::Rbp, layout.value_disp(*src)?);
                            asm.cvtss2sd(Xmm::Xmm0, Xmm::Xmm0);
                        }
                        IrType::F64 => {
                            asm.movsd_rm(Xmm::Xmm0, Reg::Rbp, layout.value_disp(*src)?);
                        }
                    }
                    emit_store_xmm_slot(asm, layout.value_disp(*dst)?, Xmm::Xmm0, IrType::F64);
                }
                IrInst::ConvRUn { dst, src, src_ty } => {
                    if *src_ty == IrType::I32 {
                        // Zero-extend u32 into 64-bit RAX, then convert signed i64 -> f64.
                        asm.mov_rm32(Reg::Rax, Reg::Rbp, layout.value_disp(*src)?);
                        asm.cvtsi2sd_64(Xmm::Xmm0, Reg::Rax);
                    } else {
                        asm.mov_rm64(Reg::Rax, Reg::Rbp, layout.value_disp(*src)?);
                        emit_u64_to_f64(asm, Reg::Rax, Xmm::Xmm0, Reg::Rcx, Reg::Rdx)?;
                    }
                    emit_store_xmm_slot(asm, layout.value_disp(*dst)?, Xmm::Xmm0, IrType::F64);
                }
                IrInst::Call {
                    dst,
                    callee_index,
                    args,
                    return_type,
                } => {
                    // Push live caller GC roots onto the shadow root stack when calling into
                    // another JIT function that may allocate or trigger GC.
                    let caller_roots = collect_live_gc_disps(func, &layout, block, inst_idx, None)?;
                    let pushed_roots = if !caller_roots.is_empty()
                        && bindings.ctx_slot != 0
                        && bindings.helper_table != 0
                    {
                        let count = emit_copy_roots_to_buf(asm, &layout, &caller_roots)?;
                        let skip_push = asm.create_label();
                        asm.test_rr64(Reg::R12, Reg::R12);
                        asm.jcc(Cond::E, skip_push);
                        asm.test_rr64(Reg::R13, Reg::R13);
                        asm.jcc(Cond::E, skip_push);
                        asm.mov_rr64(Reg::Rcx, Reg::R12);
                        asm.lea_rm64(Reg::Rdx, Reg::Rbp, layout.roots_buf_base_disp()?);
                        asm.mov_ri32(Reg::R8, count.cast_signed());
                        asm.mov_rm64(Reg::Rax, Reg::R13, helper_push_roots_off);
                        asm.call_reg(Reg::Rax);
                        asm.test_rr32(Reg::Rax, Reg::Rax);
                        asm.jcc(Cond::Ne, epilogue_label);
                        asm.bind_label(skip_push)?;
                        count
                    } else {
                        0
                    };

                    // Place stack arguments (arg 4+) at [RSP + 32 + 8*(i-4)].
                    for (i, &arg_val) in args.iter().enumerate().skip(4) {
                        let arg_ty = func.value_types[arg_val.0 as usize];
                        emit_load_slot(asm, Reg::Rax, layout.value_disp(arg_val)?, arg_ty);
                        let out_off = i32::try_from(32usize + (i - 4) * 8)
                            .map_err(|_| ForgeError::runtime(777, "outgoing stack arg overflow"))?;
                        asm.mov_mr64(Reg::Rsp, out_off, Reg::Rax);
                    }
                    // Load register arguments 0..4 into Win64 ABI registers RCX..R9 / XMM0..XMM3.
                    for (i, &arg_val) in args.iter().take(4).enumerate() {
                        let arg_ty = func.value_types[arg_val.0 as usize];
                        match arg_ty {
                            IrType::F64 => {
                                asm.movsd_rm(
                                    win64_xmm_regs[i],
                                    Reg::Rbp,
                                    layout.value_disp(arg_val)?,
                                );
                            }
                            IrType::F32 => {
                                asm.movss_rm(
                                    win64_xmm_regs[i],
                                    Reg::Rbp,
                                    layout.value_disp(arg_val)?,
                                );
                            }
                            IrType::I32 | IrType::I64 | IrType::Ptr { .. } => {
                                emit_load_slot(
                                    asm,
                                    win64_arg_regs[i],
                                    layout.value_disp(arg_val)?,
                                    arg_ty,
                                );
                            }
                        }
                    }

                    let callee_label = *fn_labels.get(*callee_index).ok_or_else(|| {
                        ForgeError::runtime(
                            778,
                            format!("missing callee label for index {callee_index}"),
                        )
                    })?;
                    asm.call(callee_label);

                    // Save callee return value before popping caller roots (which uses RAX).
                    if let (Some(dst_val), Some(ret_ty)) = (dst, return_type) {
                        if ret_ty.is_float() {
                            emit_store_xmm_slot(
                                asm,
                                layout.value_disp(*dst_val)?,
                                Xmm::Xmm0,
                                *ret_ty,
                            );
                        } else {
                            if !ret_ty.is_64_bit() {
                                asm.mov_rr32(Reg::Rax, Reg::Rax);
                            }
                            asm.mov_mr64(Reg::Rbp, layout.value_disp(*dst_val)?, Reg::Rax);
                        }
                    }

                    if pushed_roots > 0 {
                        let skip_pop = asm.create_label();
                        asm.test_rr64(Reg::R12, Reg::R12);
                        asm.jcc(Cond::E, skip_pop);
                        asm.test_rr64(Reg::R13, Reg::R13);
                        asm.jcc(Cond::E, skip_pop);
                        asm.mov_rr64(Reg::Rcx, Reg::R12);
                        asm.mov_ri32(Reg::Rdx, pushed_roots.cast_signed());
                        asm.mov_rm64(Reg::Rax, Reg::R13, helper_pop_roots_off);
                        asm.call_reg(Reg::Rax);
                        asm.bind_label(skip_pop)?;
                    }

                    // Propagate any runtime trap raised inside callee immediately to epilogue.
                    if trap_slot_addr != 0 {
                        asm.mov_ri64(Reg::R11, (trap_slot_addr as u64).cast_signed());
                        asm.mov_rm32(Reg::R10, Reg::R11, 0);
                        asm.test_rr32(Reg::R10, Reg::R10);
                        asm.jcc(Cond::Ne, epilogue_label);
                    }
                }
                IrInst::LoadStaticI32 { dst, field_slot }
                | IrInst::LoadStaticI64 { dst, field_slot }
                | IrInst::LoadStaticF32 { dst, field_slot }
                | IrInst::LoadStaticF64 { dst, field_slot } => {
                    needs_helper_fault_stub = true;
                    let is_64 = matches!(
                        inst,
                        IrInst::LoadStaticI64 { .. } | IrInst::LoadStaticF64 { .. }
                    );

                    emit_guard_runtime_context(asm, trap_helper_fault_label);

                    // Win64 ABI: RCX = ctx, EDX = field_slot (32-byte shadow space reserved).
                    asm.mov_rr64(Reg::Rcx, Reg::R12);
                    asm.mov_ri32(Reg::Rdx, field_slot.cast_signed());
                    asm.mov_rm64(Reg::Rax, Reg::R13, helper_load_static_off);
                    asm.call_reg(Reg::Rax);

                    emit_check_trap_slot(asm, trap_slot_addr, epilogue_label);

                    if !is_64 {
                        // Zero-extend EAX -> RAX for clean 64-bit slot storage.
                        asm.mov_rr32(Reg::Rax, Reg::Rax);
                    }
                    asm.mov_mr64(Reg::Rbp, layout.value_disp(*dst)?, Reg::Rax);
                }
                IrInst::StoreStaticI32 { field_slot, value }
                | IrInst::StoreStaticI64 { field_slot, value }
                | IrInst::StoreStaticF32 { field_slot, value }
                | IrInst::StoreStaticF64 { field_slot, value } => {
                    needs_helper_fault_stub = true;
                    let is_64 = matches!(
                        inst,
                        IrInst::StoreStaticI64 { .. } | IrInst::StoreStaticF64 { .. }
                    );
                    let is_f32 = matches!(inst, IrInst::StoreStaticF32 { .. });

                    emit_guard_runtime_context(asm, trap_helper_fault_label);

                    // Win64 ABI: RCX = ctx, EDX = field_slot, R8 = 64-bit payload.
                    asm.mov_rr64(Reg::Rcx, Reg::R12);
                    asm.mov_ri32(Reg::Rdx, field_slot.cast_signed());
                    if is_64 {
                        asm.mov_rm64(Reg::R8, Reg::Rbp, layout.value_disp(*value)?);
                    } else if is_f32 {
                        asm.mov_rm32(Reg::R8, Reg::Rbp, layout.value_disp(*value)?);
                    } else {
                        asm.mov_rm32(Reg::R8, Reg::Rbp, layout.value_disp(*value)?);
                        asm.movsxd(Reg::R8, Reg::R8);
                    }
                    asm.mov_rm64(Reg::Rax, Reg::R13, helper_store_static_off);
                    asm.call_reg(Reg::Rax);

                    asm.test_rr32(Reg::Rax, Reg::Rax);
                    asm.jcc(Cond::Ne, epilogue_label);
                }
                IrInst::AllocArrayI32 { dst, length }
                | IrInst::AllocArrayF32 { dst, length }
                | IrInst::AllocArrayF64 { dst, length } => {
                    needs_helper_fault_stub = true;
                    emit_guard_runtime_context(asm, trap_helper_fault_label);

                    let live_roots = collect_live_gc_disps(func, &layout, block, inst_idx, None)?;
                    let root_count = emit_copy_roots_to_buf(asm, &layout, &live_roots)?;

                    // Win64 ABI: RCX = ctx, EDX = length, R8 = roots_ptr, R9D = roots_len.
                    asm.mov_rr64(Reg::Rcx, Reg::R12);
                    asm.mov_rm32(Reg::Rdx, Reg::Rbp, layout.value_disp(*length)?);
                    if root_count > 0 {
                        asm.lea_rm64(Reg::R8, Reg::Rbp, layout.roots_buf_base_disp()?);
                        asm.mov_ri32(Reg::R9, root_count.cast_signed());
                    } else {
                        asm.xor_rr32(Reg::R8, Reg::R8);
                        asm.xor_rr32(Reg::R9, Reg::R9);
                    }
                    let helper_off = match inst {
                        IrInst::AllocArrayI32 { .. } => helper_alloc_array_off,
                        IrInst::AllocArrayF32 { .. } => helper_alloc_array_f32_off,
                        IrInst::AllocArrayF64 { .. } => helper_alloc_array_f64_off,
                        _ => unreachable!(),
                    };
                    asm.mov_rm64(Reg::Rax, Reg::R13, helper_off);
                    asm.call_reg(Reg::Rax);

                    emit_check_trap_slot(asm, trap_slot_addr, epilogue_label);
                    asm.mov_mr64(Reg::Rbp, layout.value_disp(*dst)?, Reg::Rax);
                }
                IrInst::AllocArrayI64 { dst, length }
                | IrInst::AllocArrayU8 { dst, length }
                | IrInst::AllocArrayU16 { dst, length } => {
                    needs_helper_fault_stub = true;
                    emit_guard_runtime_context(asm, trap_helper_fault_label);

                    let live_roots = collect_live_gc_disps(func, &layout, block, inst_idx, None)?;
                    let root_count = emit_copy_roots_to_buf(asm, &layout, &live_roots)?;

                    let elem_tid = match inst {
                        IrInst::AllocArrayU8 { .. } => forge_gc::TypeId::BYTE,
                        IrInst::AllocArrayU16 { .. } => forge_gc::TypeId::CHAR,
                        _ => forge_gc::TypeId::INT64,
                    };
                    // Win64 ABI: RCX = ctx, EDX = elem_tid, R8D = length,
                    // R9 = roots_ptr, [RSP+32] = roots_len.
                    asm.mov_rr64(Reg::Rcx, Reg::R12);
                    asm.mov_ri32(Reg::Rdx, elem_tid.raw().cast_signed());
                    asm.mov_rm32(Reg::R8, Reg::Rbp, layout.value_disp(*length)?);
                    if root_count > 0 {
                        asm.lea_rm64(Reg::R9, Reg::Rbp, layout.roots_buf_base_disp()?);
                        asm.mov_ri32(Reg::Rax, root_count.cast_signed());
                    } else {
                        asm.xor_rr32(Reg::R9, Reg::R9);
                        asm.xor_rr32(Reg::Rax, Reg::Rax);
                    }
                    asm.mov_mr64(Reg::Rsp, 32, Reg::Rax);
                    asm.mov_rm64(Reg::Rax, Reg::R13, helper_alloc_instance_off);
                    asm.call_reg(Reg::Rax);

                    emit_check_trap_slot(asm, trap_slot_addr, epilogue_label);
                    asm.mov_mr64(Reg::Rbp, layout.value_disp(*dst)?, Reg::Rax);
                }
                IrInst::LoadArrayLen { dst, array }
                | IrInst::LoadStringLen { dst, string: array } => {
                    needs_helper_fault_stub = true;
                    emit_guard_runtime_context(asm, trap_helper_fault_label);

                    // Win64 ABI: RCX = ctx, RDX = array_handle.
                    asm.mov_rr64(Reg::Rcx, Reg::R12);
                    asm.mov_rm64(Reg::Rdx, Reg::Rbp, layout.value_disp(*array)?);
                    asm.mov_rm64(Reg::Rax, Reg::R13, helper_array_len_off);
                    asm.call_reg(Reg::Rax);

                    emit_check_trap_slot(asm, trap_slot_addr, epilogue_label);
                    asm.mov_rr32(Reg::Rax, Reg::Rax);
                    asm.mov_mr64(Reg::Rbp, layout.value_disp(*dst)?, Reg::Rax);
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
                    needs_helper_fault_stub = true;
                    emit_guard_runtime_context(asm, trap_helper_fault_label);

                    // Win64 ABI: RCX = ctx, RDX = array_handle, R8D = index.
                    asm.mov_rr64(Reg::Rcx, Reg::R12);
                    asm.mov_rm64(Reg::Rdx, Reg::Rbp, layout.value_disp(*array)?);
                    asm.mov_rm32(Reg::R8, Reg::Rbp, layout.value_disp(*index)?);
                    let (helper_off, is_64) = match inst {
                        IrInst::LoadArrayElemI32 { .. }
                        | IrInst::LoadArrayElemU8 { .. }
                        | IrInst::LoadArrayElemU16 { .. }
                        | IrInst::LoadStringChar { .. } => (helper_array_load_off, false),
                        IrInst::LoadArrayElemF32 { .. } => (helper_array_load_f32_off, false),
                        IrInst::LoadArrayElemI64 { .. } | IrInst::LoadArrayElemF64 { .. } => {
                            (helper_array_load_f64_off, true)
                        }
                        _ => unreachable!(),
                    };
                    asm.mov_rm64(Reg::Rax, Reg::R13, helper_off);
                    asm.call_reg(Reg::Rax);

                    emit_check_trap_slot(asm, trap_slot_addr, epilogue_label);
                    if !is_64 {
                        asm.mov_rr32(Reg::Rax, Reg::Rax);
                    }
                    asm.mov_mr64(Reg::Rbp, layout.value_disp(*dst)?, Reg::Rax);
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
                    needs_helper_fault_stub = true;
                    emit_guard_runtime_context(asm, trap_helper_fault_label);

                    // Win64 ABI: RCX = ctx, RDX = array_handle, R8D = index, R9 = value.
                    asm.mov_rr64(Reg::Rcx, Reg::R12);
                    asm.mov_rm64(Reg::Rdx, Reg::Rbp, layout.value_disp(*array)?);
                    asm.mov_rm32(Reg::R8, Reg::Rbp, layout.value_disp(*index)?);
                    let helper_off = match inst {
                        IrInst::StoreArrayElemI32 { .. }
                        | IrInst::StoreArrayElemU8 { .. }
                        | IrInst::StoreArrayElemU16 { .. } => {
                            asm.mov_rm32(Reg::R9, Reg::Rbp, layout.value_disp(*value)?);
                            helper_array_store_off
                        }
                        IrInst::StoreArrayElemF32 { .. } => {
                            asm.mov_rm32(Reg::R9, Reg::Rbp, layout.value_disp(*value)?);
                            helper_array_store_f32_off
                        }
                        IrInst::StoreArrayElemI64 { .. } | IrInst::StoreArrayElemF64 { .. } => {
                            asm.mov_rm64(Reg::R9, Reg::Rbp, layout.value_disp(*value)?);
                            helper_array_store_f64_off
                        }
                        _ => unreachable!(),
                    };
                    asm.mov_rm64(Reg::Rax, Reg::R13, helper_off);
                    asm.call_reg(Reg::Rax);

                    asm.test_rr32(Reg::Rax, Reg::Rax);
                    asm.jcc(Cond::Ne, epilogue_label);
                }
                IrInst::ResolveArrayDataPtr {
                    dst,
                    array,
                    elem_kind,
                } => {
                    needs_helper_fault_stub = true;
                    emit_guard_runtime_context(asm, trap_helper_fault_label);
                    asm.mov_rr64(Reg::Rcx, Reg::R12);
                    asm.mov_rm64(Reg::Rdx, Reg::Rbp, layout.value_disp(*array)?);
                    asm.mov_ri32(Reg::R8, elem_kind.data_ptr_query_code().cast_signed());
                    asm.mov_rm64(Reg::Rax, Reg::R13, helper_resolve_array_view_off);
                    asm.call_reg(Reg::Rax);
                    asm.mov_mr64(Reg::Rbp, layout.value_disp(*dst)?, Reg::Rax);
                }
                IrInst::ResolveArrayLen {
                    dst,
                    array,
                    elem_kind,
                } => {
                    needs_helper_fault_stub = true;
                    emit_guard_runtime_context(asm, trap_helper_fault_label);
                    asm.mov_rr64(Reg::Rcx, Reg::R12);
                    asm.mov_rm64(Reg::Rdx, Reg::Rbp, layout.value_disp(*array)?);
                    asm.mov_ri32(Reg::R8, elem_kind.len_query_code().cast_signed());
                    asm.mov_rm64(Reg::Rax, Reg::R13, helper_resolve_array_view_off);
                    asm.call_reg(Reg::Rax);
                    asm.mov_rr32(Reg::Rax, Reg::Rax);
                    asm.mov_mr64(Reg::Rbp, layout.value_disp(*dst)?, Reg::Rax);
                }
                IrInst::FastLoadArrayLen {
                    dst, data_ptr, len, ..
                } => {
                    needs_null_ref_stub = true;
                    asm.mov_rm64(Reg::Rdx, Reg::Rbp, layout.value_disp(*data_ptr)?);
                    asm.test_rr64(Reg::Rdx, Reg::Rdx);
                    asm.jcc(Cond::E, trap_null_ref_label);
                    asm.mov_rm32(Reg::Rax, Reg::Rbp, layout.value_disp(*len)?);
                    asm.mov_mr64(Reg::Rbp, layout.value_disp(*dst)?, Reg::Rax);
                }
                IrInst::FastLoadArrayElemI32 {
                    dst,
                    data_ptr,
                    len,
                    index,
                    bounds_proven,
                    ..
                } => {
                    asm.mov_rm64(Reg::Rdx, Reg::Rbp, layout.value_disp(*data_ptr)?);
                    asm.mov_rm32(Reg::Rax, Reg::Rbp, layout.value_disp(*index)?);
                    if !*bounds_proven {
                        needs_null_ref_stub = true;
                        needs_index_oob_stub = true;
                        needs_null_or_oob_rdx_stub = true;
                        asm.mov_rm32(Reg::Rcx, Reg::Rbp, layout.value_disp(*len)?);
                        asm.cmp_rr32(Reg::Rax, Reg::Rcx);
                        asm.jcc(Cond::Ae, trap_null_or_oob_rdx_label);
                    }
                    asm.mov_rm32_indexed(Reg::Rcx, Reg::Rdx, Reg::Rax, 4)?;
                    asm.mov_mr64(Reg::Rbp, layout.value_disp(*dst)?, Reg::Rcx);
                }
                IrInst::FastStoreArrayElemI32 {
                    data_ptr,
                    len,
                    index,
                    value,
                    bounds_proven,
                    ..
                } => {
                    asm.mov_rm64(Reg::Rdx, Reg::Rbp, layout.value_disp(*data_ptr)?);
                    asm.mov_rm32(Reg::Rax, Reg::Rbp, layout.value_disp(*index)?);
                    if !*bounds_proven {
                        needs_null_ref_stub = true;
                        needs_index_oob_stub = true;
                        needs_null_or_oob_rdx_stub = true;
                        asm.mov_rm32(Reg::Rcx, Reg::Rbp, layout.value_disp(*len)?);
                        asm.cmp_rr32(Reg::Rax, Reg::Rcx);
                        asm.jcc(Cond::Ae, trap_null_or_oob_rdx_label);
                    }
                    asm.mov_rm32(Reg::Rcx, Reg::Rbp, layout.value_disp(*value)?);
                    asm.mov_mr32_indexed(Reg::Rdx, Reg::Rax, 4, Reg::Rcx)?;
                }
                IrInst::FastLoadArrayElemF32 {
                    dst,
                    data_ptr,
                    len,
                    index,
                    bounds_proven,
                    ..
                } => {
                    asm.mov_rm64(Reg::Rdx, Reg::Rbp, layout.value_disp(*data_ptr)?);
                    asm.mov_rm32(Reg::Rax, Reg::Rbp, layout.value_disp(*index)?);
                    if !*bounds_proven {
                        needs_null_ref_stub = true;
                        needs_index_oob_stub = true;
                        needs_null_or_oob_rdx_stub = true;
                        asm.mov_rm32(Reg::Rcx, Reg::Rbp, layout.value_disp(*len)?);
                        asm.cmp_rr32(Reg::Rax, Reg::Rcx);
                        asm.jcc(Cond::Ae, trap_null_or_oob_rdx_label);
                    }
                    asm.movss_rm_indexed(Xmm::Xmm0, Reg::Rdx, Reg::Rax, 4)?;
                    emit_store_xmm_slot(asm, layout.value_disp(*dst)?, Xmm::Xmm0, IrType::F32);
                }
                IrInst::FastStoreArrayElemF32 {
                    data_ptr,
                    len,
                    index,
                    value,
                    bounds_proven,
                    ..
                } => {
                    emit_load_xmm_slot(asm, Xmm::Xmm0, layout.value_disp(*value)?, IrType::F32);
                    asm.mov_rm64(Reg::Rdx, Reg::Rbp, layout.value_disp(*data_ptr)?);
                    asm.mov_rm32(Reg::Rax, Reg::Rbp, layout.value_disp(*index)?);
                    if !*bounds_proven {
                        needs_null_ref_stub = true;
                        needs_index_oob_stub = true;
                        needs_null_or_oob_rdx_stub = true;
                        asm.mov_rm32(Reg::Rcx, Reg::Rbp, layout.value_disp(*len)?);
                        asm.cmp_rr32(Reg::Rax, Reg::Rcx);
                        asm.jcc(Cond::Ae, trap_null_or_oob_rdx_label);
                    }
                    asm.movss_mr_indexed(Reg::Rdx, Reg::Rax, 4, Xmm::Xmm0)?;
                }
                IrInst::FastLoadArrayElemF64 {
                    dst,
                    data_ptr,
                    len,
                    index,
                    bounds_proven,
                    ..
                } => {
                    asm.mov_rm64(Reg::Rdx, Reg::Rbp, layout.value_disp(*data_ptr)?);
                    asm.mov_rm32(Reg::Rax, Reg::Rbp, layout.value_disp(*index)?);
                    if !*bounds_proven {
                        needs_null_ref_stub = true;
                        needs_index_oob_stub = true;
                        needs_null_or_oob_rdx_stub = true;
                        asm.mov_rm32(Reg::Rcx, Reg::Rbp, layout.value_disp(*len)?);
                        asm.cmp_rr32(Reg::Rax, Reg::Rcx);
                        asm.jcc(Cond::Ae, trap_null_or_oob_rdx_label);
                    }
                    asm.movsd_rm_indexed(Xmm::Xmm0, Reg::Rdx, Reg::Rax, 8)?;
                    emit_store_xmm_slot(asm, layout.value_disp(*dst)?, Xmm::Xmm0, IrType::F64);
                }
                IrInst::FastStoreArrayElemF64 {
                    data_ptr,
                    len,
                    index,
                    value,
                    bounds_proven,
                    ..
                } => {
                    emit_load_xmm_slot(asm, Xmm::Xmm0, layout.value_disp(*value)?, IrType::F64);
                    asm.mov_rm64(Reg::Rdx, Reg::Rbp, layout.value_disp(*data_ptr)?);
                    asm.mov_rm32(Reg::Rax, Reg::Rbp, layout.value_disp(*index)?);
                    if !*bounds_proven {
                        needs_null_ref_stub = true;
                        needs_index_oob_stub = true;
                        needs_null_or_oob_rdx_stub = true;
                        asm.mov_rm32(Reg::Rcx, Reg::Rbp, layout.value_disp(*len)?);
                        asm.cmp_rr32(Reg::Rax, Reg::Rcx);
                        asm.jcc(Cond::Ae, trap_null_or_oob_rdx_label);
                    }
                    asm.movsd_mr_indexed(Reg::Rdx, Reg::Rax, 8, Xmm::Xmm0)?;
                }
                IrInst::FastLoadArrayElemI64 {
                    dst,
                    data_ptr,
                    len,
                    index,
                    bounds_proven,
                    ..
                } => {
                    asm.mov_rm64(Reg::Rdx, Reg::Rbp, layout.value_disp(*data_ptr)?);
                    asm.mov_rm32(Reg::Rax, Reg::Rbp, layout.value_disp(*index)?);
                    if !*bounds_proven {
                        needs_null_ref_stub = true;
                        needs_index_oob_stub = true;
                        needs_null_or_oob_rdx_stub = true;
                        asm.mov_rm32(Reg::Rcx, Reg::Rbp, layout.value_disp(*len)?);
                        asm.cmp_rr32(Reg::Rax, Reg::Rcx);
                        asm.jcc(Cond::Ae, trap_null_or_oob_rdx_label);
                    }
                    asm.mov_rm64_indexed(Reg::Rcx, Reg::Rdx, Reg::Rax, 8)?;
                    asm.mov_mr64(Reg::Rbp, layout.value_disp(*dst)?, Reg::Rcx);
                }
                IrInst::FastStoreArrayElemI64 {
                    data_ptr,
                    len,
                    index,
                    value,
                    bounds_proven,
                    ..
                } => {
                    asm.mov_rm64(Reg::Rdx, Reg::Rbp, layout.value_disp(*data_ptr)?);
                    asm.mov_rm32(Reg::Rax, Reg::Rbp, layout.value_disp(*index)?);
                    if !*bounds_proven {
                        needs_null_ref_stub = true;
                        needs_index_oob_stub = true;
                        needs_null_or_oob_rdx_stub = true;
                        asm.mov_rm32(Reg::Rcx, Reg::Rbp, layout.value_disp(*len)?);
                        asm.cmp_rr32(Reg::Rax, Reg::Rcx);
                        asm.jcc(Cond::Ae, trap_null_or_oob_rdx_label);
                    }
                    asm.mov_rm64(Reg::Rcx, Reg::Rbp, layout.value_disp(*value)?);
                    asm.mov_mr64_indexed(Reg::Rdx, Reg::Rax, 8, Reg::Rcx)?;
                }
                IrInst::FastLoadArrayElemU8 {
                    dst,
                    data_ptr,
                    len,
                    index,
                    bounds_proven,
                    ..
                } => {
                    asm.mov_rm64(Reg::Rdx, Reg::Rbp, layout.value_disp(*data_ptr)?);
                    asm.mov_rm32(Reg::Rax, Reg::Rbp, layout.value_disp(*index)?);
                    if !*bounds_proven {
                        needs_null_ref_stub = true;
                        needs_index_oob_stub = true;
                        needs_null_or_oob_rdx_stub = true;
                        asm.mov_rm32(Reg::Rcx, Reg::Rbp, layout.value_disp(*len)?);
                        asm.cmp_rr32(Reg::Rax, Reg::Rcx);
                        asm.jcc(Cond::Ae, trap_null_or_oob_rdx_label);
                    }
                    asm.movzx_rm8_indexed(Reg::Rcx, Reg::Rdx, Reg::Rax, 1)?;
                    asm.mov_mr64(Reg::Rbp, layout.value_disp(*dst)?, Reg::Rcx);
                }
                IrInst::FastStoreArrayElemU8 {
                    data_ptr,
                    len,
                    index,
                    value,
                    bounds_proven,
                    ..
                } => {
                    asm.mov_rm64(Reg::Rdx, Reg::Rbp, layout.value_disp(*data_ptr)?);
                    asm.mov_rm32(Reg::Rax, Reg::Rbp, layout.value_disp(*index)?);
                    if !*bounds_proven {
                        needs_null_ref_stub = true;
                        needs_index_oob_stub = true;
                        needs_null_or_oob_rdx_stub = true;
                        asm.mov_rm32(Reg::Rcx, Reg::Rbp, layout.value_disp(*len)?);
                        asm.cmp_rr32(Reg::Rax, Reg::Rcx);
                        asm.jcc(Cond::Ae, trap_null_or_oob_rdx_label);
                    }
                    asm.mov_rm32(Reg::Rcx, Reg::Rbp, layout.value_disp(*value)?);
                    asm.mov_mr8_indexed(Reg::Rdx, Reg::Rax, 1, Reg::Rcx)?;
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
                    asm.mov_rm64(Reg::Rdx, Reg::Rbp, layout.value_disp(*data_ptr)?);
                    asm.mov_rm32(Reg::Rax, Reg::Rbp, layout.value_disp(*index)?);
                    if !*bounds_proven {
                        needs_null_ref_stub = true;
                        needs_index_oob_stub = true;
                        needs_null_or_oob_rdx_stub = true;
                        asm.mov_rm32(Reg::Rcx, Reg::Rbp, layout.value_disp(*len)?);
                        asm.cmp_rr32(Reg::Rax, Reg::Rcx);
                        asm.jcc(Cond::Ae, trap_null_or_oob_rdx_label);
                    }
                    asm.movzx_rm16_indexed(Reg::Rcx, Reg::Rdx, Reg::Rax, 2)?;
                    asm.mov_mr64(Reg::Rbp, layout.value_disp(*dst)?, Reg::Rcx);
                }
                IrInst::FastStoreArrayElemU16 {
                    data_ptr,
                    len,
                    index,
                    value,
                    bounds_proven,
                    ..
                } => {
                    asm.mov_rm64(Reg::Rdx, Reg::Rbp, layout.value_disp(*data_ptr)?);
                    asm.mov_rm32(Reg::Rax, Reg::Rbp, layout.value_disp(*index)?);
                    if !*bounds_proven {
                        needs_null_ref_stub = true;
                        needs_index_oob_stub = true;
                        needs_null_or_oob_rdx_stub = true;
                        asm.mov_rm32(Reg::Rcx, Reg::Rbp, layout.value_disp(*len)?);
                        asm.cmp_rr32(Reg::Rax, Reg::Rcx);
                        asm.jcc(Cond::Ae, trap_null_or_oob_rdx_label);
                    }
                    asm.mov_rm32(Reg::Rcx, Reg::Rbp, layout.value_disp(*value)?);
                    asm.mov_mr16_indexed(Reg::Rdx, Reg::Rax, 2, Reg::Rcx)?;
                }
                IrInst::AllocInstance {
                    dst,
                    type_id,
                    field_count,
                } => {
                    needs_helper_fault_stub = true;
                    emit_guard_runtime_context(asm, trap_helper_fault_label);

                    let live_roots = collect_live_gc_disps(func, &layout, block, inst_idx, None)?;
                    let root_count = emit_copy_roots_to_buf(asm, &layout, &live_roots)?;

                    // Win64 ABI: RCX = ctx, EDX = type_id, R8D = field_count,
                    // R9 = roots_ptr, [RSP+32] = roots_len.
                    asm.mov_rr64(Reg::Rcx, Reg::R12);
                    asm.mov_ri32(Reg::Rdx, type_id.cast_signed());
                    asm.mov_ri32(Reg::R8, field_count.cast_signed());
                    if root_count > 0 {
                        asm.lea_rm64(Reg::R9, Reg::Rbp, layout.roots_buf_base_disp()?);
                        asm.mov_ri32(Reg::Rax, root_count.cast_signed());
                    } else {
                        asm.xor_rr32(Reg::R9, Reg::R9);
                        asm.xor_rr32(Reg::Rax, Reg::Rax);
                    }
                    asm.mov_mr64(Reg::Rsp, 32, Reg::Rax);
                    asm.mov_rm64(Reg::Rax, Reg::R13, helper_alloc_instance_off);
                    asm.call_reg(Reg::Rax);

                    emit_check_trap_slot(asm, trap_slot_addr, epilogue_label);
                    asm.mov_mr64(Reg::Rbp, layout.value_disp(*dst)?, Reg::Rax);
                }
                IrInst::LoadFieldI32 {
                    dst,
                    object,
                    field_slot,
                }
                | IrInst::LoadFieldF32 {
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
                    emit_guard_runtime_context(asm, trap_helper_fault_label);

                    // Win64 ABI: RCX = ctx, RDX = object_handle, R8D = field_slot.
                    asm.mov_rr64(Reg::Rcx, Reg::R12);
                    asm.mov_rm64(Reg::Rdx, Reg::Rbp, layout.value_disp(*object)?);
                    asm.mov_ri32(Reg::R8, field_slot.cast_signed());
                    let (helper_off, is_64) = match inst {
                        IrInst::LoadFieldI32 { .. } => (helper_load_field_i32_off, false),
                        IrInst::LoadFieldF32 { .. } => (helper_load_field_f32_off, false),
                        IrInst::LoadFieldF64 { .. } => (helper_load_field_f64_off, true),
                        _ => unreachable!(),
                    };
                    asm.mov_rm64(Reg::Rax, Reg::R13, helper_off);
                    asm.call_reg(Reg::Rax);

                    emit_check_trap_slot(asm, trap_slot_addr, epilogue_label);
                    if !is_64 {
                        asm.mov_rr32(Reg::Rax, Reg::Rax);
                    }
                    asm.mov_mr64(Reg::Rbp, layout.value_disp(*dst)?, Reg::Rax);
                }
                IrInst::StoreFieldI32 {
                    object,
                    field_slot,
                    value,
                }
                | IrInst::StoreFieldF32 {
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
                    emit_guard_runtime_context(asm, trap_helper_fault_label);

                    // Win64 ABI: RCX = ctx, RDX = object_handle, R8D = field_slot, R9 = value.
                    asm.mov_rr64(Reg::Rcx, Reg::R12);
                    asm.mov_rm64(Reg::Rdx, Reg::Rbp, layout.value_disp(*object)?);
                    asm.mov_ri32(Reg::R8, field_slot.cast_signed());
                    let helper_off = match inst {
                        IrInst::StoreFieldI32 { .. } => {
                            asm.mov_rm32(Reg::R9, Reg::Rbp, layout.value_disp(*value)?);
                            helper_store_field_i32_off
                        }
                        IrInst::StoreFieldF32 { .. } => {
                            asm.mov_rm32(Reg::R9, Reg::Rbp, layout.value_disp(*value)?);
                            helper_store_field_f32_off
                        }
                        IrInst::StoreFieldF64 { .. } => {
                            asm.mov_rm64(Reg::R9, Reg::Rbp, layout.value_disp(*value)?);
                            helper_store_field_f64_off
                        }
                        _ => unreachable!(),
                    };
                    asm.mov_rm64(Reg::Rax, Reg::R13, helper_off);
                    asm.call_reg(Reg::Rax);

                    asm.test_rr32(Reg::Rax, Reg::Rax);
                    asm.jcc(Cond::Ne, epilogue_label);
                }
                IrInst::LoadFieldRef {
                    dst,
                    object,
                    field_slot,
                } => {
                    needs_helper_fault_stub = true;
                    emit_guard_runtime_context(asm, trap_helper_fault_label);

                    // Win64 ABI: RCX = ctx, RDX = object_handle, R8D = field_slot.
                    asm.mov_rr64(Reg::Rcx, Reg::R12);
                    asm.mov_rm64(Reg::Rdx, Reg::Rbp, layout.value_disp(*object)?);
                    asm.mov_ri32(Reg::R8, field_slot.cast_signed());
                    asm.mov_rm64(Reg::Rax, Reg::R13, helper_load_field_ref_off);
                    asm.call_reg(Reg::Rax);

                    emit_check_trap_slot(asm, trap_slot_addr, epilogue_label);
                    asm.mov_mr64(Reg::Rbp, layout.value_disp(*dst)?, Reg::Rax);
                }
                IrInst::StoreFieldRef {
                    object,
                    field_slot,
                    value,
                } => {
                    needs_helper_fault_stub = true;
                    emit_guard_runtime_context(asm, trap_helper_fault_label);

                    // Win64 ABI: RCX = ctx, RDX = object_handle, R8D = field_slot, R9 = value_handle.
                    asm.mov_rr64(Reg::Rcx, Reg::R12);
                    asm.mov_rm64(Reg::Rdx, Reg::Rbp, layout.value_disp(*object)?);
                    asm.mov_ri32(Reg::R8, field_slot.cast_signed());
                    asm.mov_rm64(Reg::R9, Reg::Rbp, layout.value_disp(*value)?);
                    asm.mov_rm64(Reg::Rax, Reg::R13, helper_store_field_ref_off);
                    asm.call_reg(Reg::Rax);

                    asm.test_rr32(Reg::Rax, Reg::Rax);
                    asm.jcc(Cond::Ne, epilogue_label);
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
                IrInst::SafepointPoll { id, live_gc_slots } => {
                    needs_helper_fault_stub = true;
                    needs_budget_stub = true;
                    let mut rbp_offsets = Vec::with_capacity(live_gc_slots.len());
                    for &slot in live_gc_slots {
                        rbp_offsets.push(layout.local_disp(slot)?);
                    }
                    safepoint_entries.push(GcStackMapEntry {
                        code_offset: asm.offset(),
                        safepoint_id: *id,
                        rbp_offsets,
                    });

                    let all_live_roots = collect_live_gc_disps(
                        func,
                        &layout,
                        block,
                        inst_idx,
                        Some(live_gc_slots.as_slice()),
                    )?;

                    // Skip active poll when executing standalone without a JitRuntimeContext.
                    let skip_poll = asm.create_label();
                    asm.test_rr64(Reg::R12, Reg::R12);
                    asm.jcc(Cond::E, skip_poll);

                    // Unified execution step budget decrement on every loop back-edge (`F-05`).
                    let skip_budget = asm.create_label();
                    asm.mov_rm32(Reg::Rax, Reg::R12, 4);
                    asm.test_rr32(Reg::Rax, Reg::Rax);
                    asm.jcc(Cond::E, skip_budget);
                    asm.mov_rm64(Reg::Rax, Reg::R12, 8);
                    asm.sub_ri64(Reg::Rax, 1);
                    asm.mov_mr64(Reg::R12, 8, Reg::Rax);
                    asm.cmp_ri64(Reg::Rax, 0);
                    asm.jcc(Cond::L, trap_budget_label);
                    asm.bind_label(skip_budget)?;

                    asm.test_rr64(Reg::R13, Reg::R13);
                    asm.jcc(Cond::E, skip_poll);

                    if all_live_roots.is_empty() {
                        asm.mov_rr64(Reg::Rcx, Reg::R12);
                        asm.xor_rr32(Reg::Rdx, Reg::Rdx);
                        asm.xor_rr32(Reg::R8, Reg::R8);
                    } else {
                        let root_count = emit_copy_roots_to_buf(asm, &layout, &all_live_roots)?;
                        asm.mov_rr64(Reg::Rcx, Reg::R12);
                        asm.lea_rm64(Reg::Rdx, Reg::Rbp, layout.roots_buf_base_disp()?);
                        asm.mov_ri32(Reg::R8, root_count.cast_signed());
                    }

                    asm.mov_rm64(Reg::Rax, Reg::R13, helper_safepoint_off);
                    asm.call_reg(Reg::Rax);
                    asm.test_rr32(Reg::Rax, Reg::Rax);
                    asm.jcc(Cond::Ne, epilogue_label);
                    asm.bind_label(skip_poll)?;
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
                if operand_ty.is_float() {
                    emit_load_xmm_slot(asm, Xmm::Xmm0, layout.value_disp(lhs)?, operand_ty);
                    emit_load_xmm_slot(asm, Xmm::Xmm1, layout.value_disp(rhs)?, operand_ty);
                    emit_float_cond_br(
                        asm,
                        kind,
                        Xmm::Xmm0,
                        Xmm::Xmm1,
                        operand_ty,
                        block_labels[target.0 as usize],
                    )?;
                } else {
                    emit_load_slot(asm, Reg::Rax, layout.value_disp(lhs)?, operand_ty);
                    emit_load_slot(asm, Reg::Rcx, layout.value_disp(rhs)?, operand_ty);
                    if operand_ty.is_64_bit() {
                        asm.cmp_rr64(Reg::Rax, Reg::Rcx);
                    } else {
                        asm.cmp_rr32(Reg::Rax, Reg::Rcx);
                    }
                    asm.jcc(cond_from_branch_kind(kind), block_labels[target.0 as usize]);
                }
                if usize::try_from(fallthrough.0).unwrap_or(usize::MAX) != next_block_id {
                    asm.jmp(block_labels[fallthrough.0 as usize]);
                }
            }
            Terminator::Ret(ret_val) => {
                if let Some((val, ty)) = ret_val {
                    if ty.is_float() {
                        emit_load_xmm_slot(asm, Xmm::Xmm0, layout.value_disp(val)?, ty);
                    } else {
                        emit_load_slot(asm, Reg::Rax, layout.value_disp(val)?, ty);
                    }
                }
                asm.jmp(epilogue_label);
            }
        }
    }

    // --- Shared Epilogue (PE32+ SEH compliant: mov rsp, rbp; pop rbp; pop r13; pop r12; ret) ---
    asm.bind_label(epilogue_label)?;
    asm.mov_rr64(Reg::Rsp, Reg::Rbp);
    asm.pop(Reg::Rbp);
    asm.pop(Reg::R13);
    asm.pop(Reg::R12);
    asm.ret();

    // --- Clean Runtime Trap Stubs (never trigger OS hardware #DE) ---
    if needs_null_or_oob_rdx_stub {
        asm.bind_label(trap_null_or_oob_rdx_label)?;
        asm.test_rr64(Reg::Rdx, Reg::Rdx);
        asm.jcc(Cond::E, trap_null_ref_label);
        asm.jmp(trap_index_oob_label);
    }
    if needs_null_ref_stub {
        asm.bind_label(trap_null_ref_label)?;
        if trap_slot_addr != 0 {
            asm.mov_ri64(Reg::Rcx, (trap_slot_addr as u64).cast_signed());
            asm.mov_mi32(Reg::Rcx, 0, TRAP_NULL_REFERENCE.cast_signed());
        }
        asm.xor_rr32(Reg::Rax, Reg::Rax);
        asm.jmp(epilogue_label);
    }
    if needs_index_oob_stub {
        asm.bind_label(trap_index_oob_label)?;
        if trap_slot_addr != 0 {
            asm.mov_ri64(Reg::Rcx, (trap_slot_addr as u64).cast_signed());
            asm.mov_mi32(Reg::Rcx, 0, TRAP_INDEX_OUT_OF_RANGE.cast_signed());
        }
        asm.xor_rr32(Reg::Rax, Reg::Rax);
        asm.jmp(epilogue_label);
    }
    if needs_argument_stub {
        asm.bind_label(trap_argument_label)?;
        if trap_slot_addr != 0 {
            asm.mov_ri64(Reg::Rcx, (trap_slot_addr as u64).cast_signed());
            asm.mov_mi32(Reg::Rcx, 0, TRAP_ARGUMENT.cast_signed());
        }
        asm.xor_rr32(Reg::Rax, Reg::Rax);
        asm.jmp(epilogue_label);
    }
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
    if needs_helper_fault_stub {
        asm.bind_label(trap_helper_fault_label)?;
        if trap_slot_addr != 0 {
            asm.mov_ri64(Reg::R11, (trap_slot_addr as u64).cast_signed());
            asm.mov_mi32(Reg::R11, 0, TRAP_HELPER_ERROR.cast_signed());
        }
        asm.xor_rr32(Reg::Rax, Reg::Rax);
        asm.jmp(epilogue_label);
    }
    if needs_budget_stub {
        asm.bind_label(trap_budget_label)?;
        if trap_slot_addr != 0 {
            asm.mov_ri64(Reg::R11, (trap_slot_addr as u64).cast_signed());
            asm.mov_mi32(Reg::R11, 0, TRAP_STEP_BUDGET_EXHAUSTED.cast_signed());
        }
        asm.xor_rr32(Reg::Rax, Reg::Rax);
        asm.jmp(epilogue_label);
    }

    Ok((unwind_info, safepoint_entries))
}

fn helper_offset(offset: usize) -> Result<i32> {
    i32::try_from(offset).map_err(|_| ForgeError::runtime(777, "JitHelperTable offset overflow"))
}

fn emit_guard_runtime_context(asm: &mut Assembler, trap_label: Label) {
    asm.test_rr64(Reg::R12, Reg::R12);
    asm.jcc(Cond::E, trap_label);
    asm.test_rr64(Reg::R13, Reg::R13);
    asm.jcc(Cond::E, trap_label);
}

fn emit_check_trap_slot(asm: &mut Assembler, trap_slot_addr: usize, epilogue_label: Label) {
    if trap_slot_addr != 0 {
        asm.mov_ri64(Reg::R11, (trap_slot_addr as u64).cast_signed());
        asm.mov_rm32(Reg::R10, Reg::R11, 0);
        asm.test_rr32(Reg::R10, Reg::R10);
        asm.jcc(Cond::Ne, epilogue_label);
    }
}

fn emit_copy_roots_to_buf(
    asm: &mut Assembler,
    layout: &FrameLayout,
    root_disps: &[i32],
) -> Result<u32> {
    for (idx, &disp) in root_disps.iter().enumerate() {
        asm.mov_rm64(Reg::Rax, Reg::Rbp, disp);
        asm.mov_mr64(Reg::Rbp, layout.roots_buf_elem_disp(idx)?, Reg::Rax);
    }
    u32::try_from(root_disps.len())
        .map_err(|_| ForgeError::runtime(778, "safepoint live GC roots exceed u32::MAX"))
}

/// Collects all precise `RBP`-relative byte displacements of live `GC_REF` slots at
/// `(block, inst_idx)`:
/// 1. All `GC_REF` parameters.
/// 2. All `GC_REF` locals (or the explicit `explicit_local_slots` slice for `Safepoint*`).
/// 3. All `GC_REF` SSA temporaries defined before `inst_idx` that are still referenced at
///    or after `inst_idx` in `block` (or in any other block for hand-crafted IR).
fn collect_live_gc_disps(
    func: &IrFunction,
    layout: &FrameLayout,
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
            push_unique(&mut disps, FrameLayout::param_disp(p)?);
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

    // Collect every GC-ref SSA value referenced from `inst_idx` onward in this block or
    // in any other block, excluding the destination produced by `block.instructions[inst_idx]`.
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

fn emit_load_slot(asm: &mut Assembler, dst: Reg, rbp_disp: i32, ty: IrType) {
    if ty.is_64_bit() {
        asm.mov_rm64(dst, Reg::Rbp, rbp_disp);
    } else {
        asm.mov_rm32(dst, Reg::Rbp, rbp_disp);
    }
}

pub(crate) fn emit_load_xmm_slot(asm: &mut Assembler, dst: Xmm, rbp_disp: i32, ty: IrType) {
    if ty == IrType::F64 {
        asm.movsd_rm(dst, Reg::Rbp, rbp_disp);
    } else {
        asm.movss_rm(dst, Reg::Rbp, rbp_disp);
    }
}

pub(crate) fn emit_store_xmm_slot(asm: &mut Assembler, rbp_disp: i32, src: Xmm, ty: IrType) {
    if ty == IrType::F64 {
        asm.movsd_mr(Reg::Rbp, rbp_disp, src);
    } else {
        asm.movss_mr(Reg::Rbp, rbp_disp, src);
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) enum FloatCmpKind {
    Ceq,
    Cgt,
    CgtUn,
    Clt,
    CltUn,
}

pub(crate) fn emit_ucomi(asm: &mut Assembler, lhs: Xmm, rhs: Xmm, ty: IrType) {
    if ty == IrType::F64 {
        asm.ucomisd(lhs, rhs);
    } else {
        asm.ucomiss(lhs, rhs);
    }
}

/// Emits exact `ECMA-335` ordered/unordered SSE2 floating-point comparison producing `0`/`1`
/// in `dst` (`scratch` must be distinct from `dst`).
pub(crate) fn emit_float_cmp_setcc(
    asm: &mut Assembler,
    kind: FloatCmpKind,
    lhs: Xmm,
    rhs: Xmm,
    ty: IrType,
    dst: Reg,
    scratch: Reg,
) {
    match kind {
        FloatCmpKind::Ceq => {
            emit_ucomi(asm, lhs, rhs, ty);
            asm.setcc(Cond::E, dst);
            asm.movzx_r32_r8(dst, dst);
            asm.setcc(Cond::Np, scratch);
            asm.movzx_r32_r8(scratch, scratch);
            asm.and_rr32(dst, scratch);
        }
        FloatCmpKind::Cgt => {
            emit_ucomi(asm, lhs, rhs, ty);
            asm.setcc(Cond::A, dst);
            asm.movzx_r32_r8(dst, dst);
        }
        FloatCmpKind::Clt => {
            emit_ucomi(asm, rhs, lhs, ty);
            asm.setcc(Cond::A, dst);
            asm.movzx_r32_r8(dst, dst);
        }
        FloatCmpKind::CltUn => {
            emit_ucomi(asm, lhs, rhs, ty);
            asm.setcc(Cond::B, dst);
            asm.movzx_r32_r8(dst, dst);
        }
        FloatCmpKind::CgtUn => {
            emit_ucomi(asm, rhs, lhs, ty);
            asm.setcc(Cond::B, dst);
            asm.movzx_r32_r8(dst, dst);
        }
    }
}

/// Emits exact `ECMA-335` ordered/unordered SSE2 floating-point conditional branch to `target`.
pub(crate) fn emit_float_cond_br(
    asm: &mut Assembler,
    kind: CondBranchKind,
    lhs: Xmm,
    rhs: Xmm,
    ty: IrType,
    target: Label,
) -> Result<()> {
    match kind {
        CondBranchKind::Beq => {
            emit_ucomi(asm, lhs, rhs, ty);
            let skip = asm.create_label();
            asm.jcc(Cond::P, skip);
            asm.jcc(Cond::E, target);
            asm.bind_label(skip)?;
        }
        CondBranchKind::BneUn => {
            emit_ucomi(asm, lhs, rhs, ty);
            asm.jcc(Cond::P, target);
            asm.jcc(Cond::Ne, target);
        }
        CondBranchKind::Bgt => {
            emit_ucomi(asm, lhs, rhs, ty);
            asm.jcc(Cond::A, target);
        }
        CondBranchKind::Bge => {
            emit_ucomi(asm, lhs, rhs, ty);
            asm.jcc(Cond::Ae, target);
        }
        CondBranchKind::Blt => {
            emit_ucomi(asm, rhs, lhs, ty);
            asm.jcc(Cond::A, target);
        }
        CondBranchKind::Ble => {
            emit_ucomi(asm, rhs, lhs, ty);
            asm.jcc(Cond::Ae, target);
        }
        CondBranchKind::BltUn => {
            emit_ucomi(asm, lhs, rhs, ty);
            asm.jcc(Cond::B, target);
        }
        CondBranchKind::BleUn => {
            emit_ucomi(asm, lhs, rhs, ty);
            asm.jcc(Cond::Be, target);
        }
        CondBranchKind::BgtUn => {
            emit_ucomi(asm, rhs, lhs, ty);
            asm.jcc(Cond::B, target);
        }
        CondBranchKind::BgeUn => {
            emit_ucomi(asm, rhs, lhs, ty);
            asm.jcc(Cond::Be, target);
        }
    }
    Ok(())
}

pub(crate) fn emit_float_neg(
    asm: &mut Assembler,
    dst: Xmm,
    src: Xmm,
    is_f64: bool,
    tmp_gpr: Reg,
    tmp_xmm: Xmm,
) {
    if dst != src {
        if is_f64 {
            asm.movsd_rr(dst, src);
        } else {
            asm.movss_rr(dst, src);
        }
    }
    if is_f64 {
        asm.mov_ri64(tmp_gpr, i64::MIN);
        asm.movq_xmm_gpr(tmp_xmm, tmp_gpr);
        asm.xorpd(dst, tmp_xmm);
    } else {
        asm.mov_ri32(tmp_gpr, i32::MIN);
        asm.movd_xmm_gpr(tmp_xmm, tmp_gpr);
        asm.xorps(dst, tmp_xmm);
    }
}

pub(crate) fn emit_float_abs(
    asm: &mut Assembler,
    dst: Xmm,
    src: Xmm,
    is_f64: bool,
    tmp_gpr: Reg,
    tmp_xmm: Xmm,
) {
    if dst != src {
        if is_f64 {
            asm.movsd_rr(dst, src);
        } else {
            asm.movss_rr(dst, src);
        }
    }
    if is_f64 {
        asm.mov_ri64(tmp_gpr, i64::MAX);
        asm.movq_xmm_gpr(tmp_xmm, tmp_gpr);
        asm.andpd(dst, tmp_xmm);
    } else {
        asm.mov_ri32(tmp_gpr, i32::MAX);
        asm.movd_xmm_gpr(tmp_xmm, tmp_gpr);
        asm.andps(dst, tmp_xmm);
    }
}

/// Emits bit-exact IEEE-754-2019 / `.NET 10` `Math.Min`/`Math.Max`/`MathF.Min`/`MathF.Max`
/// using hardware SSE2 `minsd`/`maxsd`/`minss`/`maxss` on the fast path, with exact
/// `-0.0 < +0.0` (`orpd`/`andpd`/`orps`/`andps`) and `NaN` bit-pattern propagation (`lhs`
/// then `rhs`) on the rare equal/unordered slow path.
pub(crate) fn emit_float_minmax(
    asm: &mut Assembler,
    is_max: bool,
    is_f64: bool,
    dst: Xmm,
    lhs: Xmm,
    rhs: Xmm,
    scratch_xmm: Xmm,
) -> Result<()> {
    if lhs == rhs {
        if dst != lhs {
            if is_f64 {
                asm.movsd_rr(dst, lhs);
            } else {
                asm.movss_rr(dst, lhs);
            }
        }
        return Ok(());
    }

    let rhs_op = if dst == rhs {
        if is_f64 {
            asm.movsd_rr(scratch_xmm, rhs);
            asm.movsd_rr(dst, lhs);
        } else {
            asm.movss_rr(scratch_xmm, rhs);
            asm.movss_rr(dst, lhs);
        }
        scratch_xmm
    } else {
        if dst != lhs {
            if is_f64 {
                asm.movsd_rr(dst, lhs);
            } else {
                asm.movss_rr(dst, lhs);
            }
        }
        rhs
    };

    let slow_path = asm.create_label();
    let equal_case = asm.create_label();
    let done = asm.create_label();

    if is_f64 {
        asm.ucomisd(dst, rhs_op);
    } else {
        asm.ucomiss(dst, rhs_op);
    }
    asm.jcc(Cond::E, slow_path);

    match (is_max, is_f64) {
        (false, true) => asm.minsd(dst, rhs_op),
        (true, true) => asm.maxsd(dst, rhs_op),
        (false, false) => asm.minss(dst, rhs_op),
        (true, false) => asm.maxss(dst, rhs_op),
    }
    asm.jmp(done);

    asm.bind_label(slow_path)?;
    asm.jcc(Cond::Np, equal_case);

    if is_f64 {
        asm.ucomisd(dst, dst);
    } else {
        asm.ucomiss(dst, dst);
    }
    asm.jcc(Cond::P, done);
    if is_f64 {
        asm.movsd_rr(dst, rhs_op);
    } else {
        asm.movss_rr(dst, rhs_op);
    }
    asm.jmp(done);

    asm.bind_label(equal_case)?;
    match (is_max, is_f64) {
        (false, true) => asm.orpd(dst, rhs_op),
        (true, true) => asm.andpd(dst, rhs_op),
        (false, false) => asm.orps(dst, rhs_op),
        (true, false) => asm.andps(dst, rhs_op),
    }

    asm.bind_label(done)?;
    Ok(())
}

/// Emits pure-SSE2 bit-exact IEEE-754 `Math.Floor` / `Math.Ceiling` / `Math.Truncate`
/// (`double` and `MathF` `float`), preserving exact `-0.0`, `±Infinity`, `NaN` bit patterns,
/// and exact integer values (`|x| >= 2^52` for `f64`, `|x| >= 2^23` for `f32`) without
/// requiring SSE4.1 `roundsd`/`roundss`.
///
/// Uses only reserved scratch registers (`RAX`, `RCX`, `RDX`, `Xmm0`, `Xmm1`).
#[allow(clippy::too_many_lines)]
pub(crate) fn emit_float_round(
    asm: &mut Assembler,
    is_f64: bool,
    mode: FloatRoundMode,
    dst: Xmm,
    src: Xmm,
) -> Result<()> {
    let done = asm.create_label();
    if is_f64 {
        if src != Xmm::Xmm0 {
            asm.movsd_rr(Xmm::Xmm0, src);
        }
        asm.movq_gpr_xmm(Reg::Rax, Xmm::Xmm0);
        asm.mov_ri64(Reg::Rcx, 0x7FFF_FFFF_FFFF_FFFF_u64.cast_signed());
        asm.mov_rr64(Reg::Rdx, Reg::Rax);
        asm.and_rr64(Reg::Rdx, Reg::Rcx);
        asm.test_rr64(Reg::Rdx, Reg::Rdx);
        asm.jcc(Cond::E, done);
        asm.mov_ri64(Reg::Rcx, 0x4330_0000_0000_0000_u64.cast_signed());
        asm.cmp_rr64(Reg::Rdx, Reg::Rcx);
        asm.jcc(Cond::Ae, done);

        asm.cvttsd2si_64(Reg::Rdx, Xmm::Xmm0);
        asm.cvtsi2sd_64(Xmm::Xmm1, Reg::Rdx);
        match mode {
            FloatRoundMode::Truncate => {
                asm.movsd_rr(Xmm::Xmm0, Xmm::Xmm1);
                asm.test_rr64(Reg::Rdx, Reg::Rdx);
                asm.jcc(Cond::Ne, done);
                asm.test_rr64(Reg::Rax, Reg::Rax);
                asm.jcc(Cond::Ge, done);
                asm.mov_ri64(Reg::Rcx, i64::MIN);
                asm.movq_xmm_gpr(Xmm::Xmm0, Reg::Rcx);
            }
            FloatRoundMode::Floor => {
                let store = asm.create_label();
                asm.ucomisd(Xmm::Xmm1, Xmm::Xmm0);
                asm.jcc(Cond::Be, store);
                asm.sub_ri64(Reg::Rdx, 1);
                asm.cvtsi2sd_64(Xmm::Xmm1, Reg::Rdx);
                asm.bind_label(store)?;
                asm.movsd_rr(Xmm::Xmm0, Xmm::Xmm1);
            }
            FloatRoundMode::Ceiling => {
                let check_neg_zero = asm.create_label();
                asm.ucomisd(Xmm::Xmm1, Xmm::Xmm0);
                asm.jcc(Cond::Ae, check_neg_zero);
                asm.add_ri64(Reg::Rdx, 1);
                asm.cvtsi2sd_64(Xmm::Xmm1, Reg::Rdx);
                asm.movsd_rr(Xmm::Xmm0, Xmm::Xmm1);
                asm.jmp(done);

                asm.bind_label(check_neg_zero)?;
                asm.movsd_rr(Xmm::Xmm0, Xmm::Xmm1);
                asm.test_rr64(Reg::Rdx, Reg::Rdx);
                asm.jcc(Cond::Ne, done);
                asm.test_rr64(Reg::Rax, Reg::Rax);
                asm.jcc(Cond::Ge, done);
                asm.mov_ri64(Reg::Rcx, i64::MIN);
                asm.movq_xmm_gpr(Xmm::Xmm0, Reg::Rcx);
            }
        }
        asm.bind_label(done)?;
        if dst != Xmm::Xmm0 {
            asm.movsd_rr(dst, Xmm::Xmm0);
        }
    } else {
        if src != Xmm::Xmm0 {
            asm.movss_rr(Xmm::Xmm0, src);
        }
        asm.movd_gpr_xmm(Reg::Rax, Xmm::Xmm0);
        asm.mov_rr32(Reg::Rdx, Reg::Rax);
        asm.and_ri32(Reg::Rdx, i32::MAX);
        asm.test_rr32(Reg::Rdx, Reg::Rdx);
        asm.jcc(Cond::E, done);
        asm.cmp_ri32(Reg::Rdx, 0x4B00_0000);
        asm.jcc(Cond::Ae, done);

        asm.cvttss2si_32(Reg::Rdx, Xmm::Xmm0);
        asm.cvtsi2ss_32(Xmm::Xmm1, Reg::Rdx);
        match mode {
            FloatRoundMode::Truncate => {
                asm.movss_rr(Xmm::Xmm0, Xmm::Xmm1);
                asm.test_rr32(Reg::Rdx, Reg::Rdx);
                asm.jcc(Cond::Ne, done);
                asm.test_rr32(Reg::Rax, Reg::Rax);
                asm.jcc(Cond::Ge, done);
                asm.mov_ri32(Reg::Rcx, i32::MIN);
                asm.movd_xmm_gpr(Xmm::Xmm0, Reg::Rcx);
            }
            FloatRoundMode::Floor => {
                let store = asm.create_label();
                asm.ucomiss(Xmm::Xmm1, Xmm::Xmm0);
                asm.jcc(Cond::Be, store);
                asm.sub_ri32(Reg::Rdx, 1);
                asm.cvtsi2ss_32(Xmm::Xmm1, Reg::Rdx);
                asm.bind_label(store)?;
                asm.movss_rr(Xmm::Xmm0, Xmm::Xmm1);
            }
            FloatRoundMode::Ceiling => {
                let check_neg_zero = asm.create_label();
                asm.ucomiss(Xmm::Xmm1, Xmm::Xmm0);
                asm.jcc(Cond::Ae, check_neg_zero);
                asm.add_ri32(Reg::Rdx, 1);
                asm.cvtsi2ss_32(Xmm::Xmm1, Reg::Rdx);
                asm.movss_rr(Xmm::Xmm0, Xmm::Xmm1);
                asm.jmp(done);

                asm.bind_label(check_neg_zero)?;
                asm.movss_rr(Xmm::Xmm0, Xmm::Xmm1);
                asm.test_rr32(Reg::Rdx, Reg::Rdx);
                asm.jcc(Cond::Ne, done);
                asm.test_rr32(Reg::Rax, Reg::Rax);
                asm.jcc(Cond::Ge, done);
                asm.mov_ri32(Reg::Rcx, i32::MIN);
                asm.movd_xmm_gpr(Xmm::Xmm0, Reg::Rcx);
            }
        }
        asm.bind_label(done)?;
        if dst != Xmm::Xmm0 {
            asm.movss_rr(dst, Xmm::Xmm0);
        }
    }
    Ok(())
}

/// Emits signed integer `Math.Clamp(value, min, max)` assuming `RAX = value`, `RCX = min`,
/// `RDX = max`, trapping to `trap_argument_label` (`ArgumentException`) if `min > max`,
/// and writing the clamped result into `dst`.
pub(crate) fn emit_clamp_int_regs(
    asm: &mut Assembler,
    is_i64: bool,
    dst: Reg,
    trap_argument_label: Label,
) -> Result<()> {
    let check_max = asm.create_label();
    let done = asm.create_label();
    if is_i64 {
        asm.cmp_rr64(Reg::Rcx, Reg::Rdx);
    } else {
        asm.cmp_rr32(Reg::Rcx, Reg::Rdx);
    }
    asm.jcc(Cond::G, trap_argument_label);

    if is_i64 {
        asm.cmp_rr64(Reg::Rax, Reg::Rcx);
    } else {
        asm.cmp_rr32(Reg::Rax, Reg::Rcx);
    }
    asm.jcc(Cond::Ge, check_max);
    if is_i64 {
        asm.mov_rr64(Reg::Rax, Reg::Rcx);
    } else {
        asm.mov_rr32(Reg::Rax, Reg::Rcx);
    }
    asm.jmp(done);

    asm.bind_label(check_max)?;
    if is_i64 {
        asm.cmp_rr64(Reg::Rax, Reg::Rdx);
    } else {
        asm.cmp_rr32(Reg::Rax, Reg::Rdx);
    }
    asm.jcc(Cond::Le, done);
    if is_i64 {
        asm.mov_rr64(Reg::Rax, Reg::Rdx);
    } else {
        asm.mov_rr32(Reg::Rax, Reg::Rdx);
    }

    asm.bind_label(done)?;
    if dst != Reg::Rax {
        if is_i64 {
            asm.mov_rr64(dst, Reg::Rax);
        } else {
            asm.mov_rr32(dst, Reg::Rax);
        }
    }
    Ok(())
}

/// Emits IEEE-754 `Math.Clamp(value, min, max)` (`float` / `double`) using only reserved
/// scratch XMM registers `Xmm0` and `Xmm1`, writing the result into `Xmm0` and trapping to
/// `trap_argument_label` (`ArgumentException`) if `min > max`.
///
/// Matches `.NET 10` bit-for-bit on `NaN`, `-0.0`, `+0.0`, and `±Infinity`.
pub(crate) fn emit_clamp_float_with_loaders(
    asm: &mut Assembler,
    is_f64: bool,
    trap_argument_label: Label,
    mut load_value: impl FnMut(&mut Assembler, Xmm),
    mut load_min: impl FnMut(&mut Assembler, Xmm),
    mut load_max: impl FnMut(&mut Assembler, Xmm),
) -> Result<()> {
    let use_max = asm.create_label();
    let done = asm.create_label();

    // 1. Validate !(min > max)
    load_min(asm, Xmm::Xmm0);
    load_max(asm, Xmm::Xmm1);
    if is_f64 {
        asm.ucomisd(Xmm::Xmm0, Xmm::Xmm1);
    } else {
        asm.ucomiss(Xmm::Xmm0, Xmm::Xmm1);
    }
    asm.jcc(Cond::A, trap_argument_label);

    // 2. If value < min (i.e. min > value and neither is NaN), Xmm0 already holds min!
    load_value(asm, Xmm::Xmm1);
    if is_f64 {
        asm.ucomisd(Xmm::Xmm0, Xmm::Xmm1);
    } else {
        asm.ucomiss(Xmm::Xmm0, Xmm::Xmm1);
    }
    asm.jcc(Cond::A, done);

    // Otherwise Xmm0 = value
    if is_f64 {
        asm.movsd_rr(Xmm::Xmm0, Xmm::Xmm1);
    } else {
        asm.movss_rr(Xmm::Xmm0, Xmm::Xmm1);
    }

    // 3. If value > max (and neither is NaN), Xmm0 = max
    load_max(asm, Xmm::Xmm1);
    if is_f64 {
        asm.ucomisd(Xmm::Xmm0, Xmm::Xmm1);
    } else {
        asm.ucomiss(Xmm::Xmm0, Xmm::Xmm1);
    }
    asm.jcc(Cond::A, use_max);
    asm.jmp(done);

    asm.bind_label(use_max)?;
    if is_f64 {
        asm.movsd_rr(Xmm::Xmm0, Xmm::Xmm1);
    } else {
        asm.movss_rr(Xmm::Xmm0, Xmm::Xmm1);
    }

    asm.bind_label(done)?;
    Ok(())
}

/// Emits branchless signed integer `Math.Sign` (`int` or `long`), producing `-1`, `0`, or
/// `+1` in `dst` using reserved scratch `RAX` and `RCX`.
pub(crate) fn emit_int_sign(asm: &mut Assembler, dst: Reg, src: Reg, is_i64: bool) {
    if is_i64 {
        asm.test_rr64(src, src);
    } else {
        asm.test_rr32(src, src);
    }
    asm.setcc(Cond::G, Reg::Rax);
    asm.setcc(Cond::L, Reg::Rcx);
    asm.movzx_r32_r8(dst, Reg::Rax);
    asm.movzx_r32_r8(Reg::Rcx, Reg::Rcx);
    asm.sub_rr32(dst, Reg::Rcx);
}

pub(crate) fn emit_float_to_i32(asm: &mut Assembler, dst: Reg, src: Xmm, is_f64: bool) {
    if is_f64 {
        asm.cvttsd2si_32(dst, src);
    } else {
        asm.cvttss2si_32(dst, src);
    }
}

pub(crate) fn emit_float_to_u32(asm: &mut Assembler, dst: Reg, src: Xmm, is_f64: bool) {
    // 64-bit signed conversion covers full [0, u32::MAX] range; truncating mov_rr32 yields u32.
    if is_f64 {
        asm.cvttsd2si_64(dst, src);
    } else {
        asm.cvttss2si_64(dst, src);
    }
    asm.mov_rr32(dst, dst);
}

pub(crate) fn emit_float_to_i64(asm: &mut Assembler, dst: Reg, src: Xmm, is_f64: bool) {
    if is_f64 {
        asm.cvttsd2si_64(dst, src);
    } else {
        asm.cvttss2si_64(dst, src);
    }
}

pub(crate) fn emit_float_to_u64(
    asm: &mut Assembler,
    src: Xmm,
    is_f64: bool,
    dst: Reg,
    tmp_gpr: Reg,
    work_xmm: Xmm,
    thresh_xmm: Xmm,
) -> Result<()> {
    if is_f64 {
        if work_xmm != src {
            asm.movsd_rr(work_xmm, src);
        }
    } else {
        asm.cvtss2sd(work_xmm, src);
    }
    // 2^63 as IEEE-754 double: 0x43E0_0000_0000_0000.
    asm.mov_ri64(tmp_gpr, 0x43E0_0000_0000_0000u64.cast_signed());
    asm.movq_xmm_gpr(thresh_xmm, tmp_gpr);
    let large_label = asm.create_label();
    let done_label = asm.create_label();
    asm.ucomisd(work_xmm, thresh_xmm);
    asm.jcc(Cond::Ae, large_label);
    asm.cvttsd2si_64(dst, work_xmm);
    asm.jmp(done_label);
    asm.bind_label(large_label)?;
    asm.subsd(work_xmm, thresh_xmm);
    asm.cvttsd2si_64(dst, work_xmm);
    asm.mov_ri64(tmp_gpr, i64::MIN);
    asm.xor_rr64(dst, tmp_gpr);
    asm.bind_label(done_label)?;
    Ok(())
}

pub(crate) fn emit_u64_to_f64(
    asm: &mut Assembler,
    src: Reg,
    dst: Xmm,
    tmp1: Reg,
    tmp2: Reg,
) -> Result<()> {
    if tmp1 != src {
        asm.mov_rr64(tmp1, src);
    }
    let non_neg = asm.create_label();
    let done = asm.create_label();
    asm.test_rr64(tmp1, tmp1);
    asm.jcc(Cond::Ns, non_neg);
    asm.mov_rr64(tmp2, tmp1);
    asm.shr_ri64(tmp1, 1);
    asm.and_ri32(tmp2, 1);
    asm.or_rr64(tmp1, tmp2);
    asm.cvtsi2sd_64(dst, tmp1);
    asm.addsd(dst, dst);
    asm.jmp(done);
    asm.bind_label(non_neg)?;
    asm.cvtsi2sd_64(dst, tmp1);
    asm.bind_label(done)?;
    Ok(())
}

/// Emits baseline x86-64 branchless SWAR `PopCount` (32-bit or 64-bit) into `dst`,
/// using ONLY reserved scratch registers `RAX`, `RCX`, and `RDX`.
pub(crate) fn emit_popcount(asm: &mut Assembler, dst: Reg, src: Reg, is_64: bool) {
    if is_64 {
        if src != Reg::Rax {
            asm.mov_rr64(Reg::Rax, src);
        }
        asm.mov_rr64(Reg::Rcx, Reg::Rax);
        asm.shr_ri64(Reg::Rcx, 1);
        asm.mov_ri64(Reg::Rdx, 0x5555_5555_5555_5555_u64.cast_signed());
        asm.and_rr64(Reg::Rcx, Reg::Rdx);
        asm.sub_rr64(Reg::Rax, Reg::Rcx);

        asm.mov_rr64(Reg::Rcx, Reg::Rax);
        asm.shr_ri64(Reg::Rcx, 2);
        asm.mov_ri64(Reg::Rdx, 0x3333_3333_3333_3333_u64.cast_signed());
        asm.and_rr64(Reg::Rax, Reg::Rdx);
        asm.and_rr64(Reg::Rcx, Reg::Rdx);
        asm.add_rr64(Reg::Rax, Reg::Rcx);

        asm.mov_rr64(Reg::Rcx, Reg::Rax);
        asm.shr_ri64(Reg::Rcx, 4);
        asm.add_rr64(Reg::Rax, Reg::Rcx);
        asm.mov_ri64(Reg::Rdx, 0x0F0F_0F0F_0F0F_0F0F_u64.cast_signed());
        asm.and_rr64(Reg::Rax, Reg::Rdx);

        asm.mov_ri64(Reg::Rdx, 0x0101_0101_0101_0101_u64.cast_signed());
        asm.imul_rr64(Reg::Rax, Reg::Rdx);
        asm.shr_ri64(Reg::Rax, 56);
    } else {
        if src != Reg::Rax {
            asm.mov_rr32(Reg::Rax, src);
        }
        asm.mov_rr32(Reg::Rcx, Reg::Rax);
        asm.shr_ri32(Reg::Rcx, 1);
        asm.and_ri32(Reg::Rcx, 0x5555_5555_u32.cast_signed());
        asm.sub_rr32(Reg::Rax, Reg::Rcx);

        asm.mov_rr32(Reg::Rcx, Reg::Rax);
        asm.shr_ri32(Reg::Rcx, 2);
        asm.and_ri32(Reg::Rax, 0x3333_3333_u32.cast_signed());
        asm.and_ri32(Reg::Rcx, 0x3333_3333_u32.cast_signed());
        asm.add_rr32(Reg::Rax, Reg::Rcx);

        asm.mov_rr32(Reg::Rcx, Reg::Rax);
        asm.shr_ri32(Reg::Rcx, 4);
        asm.add_rr32(Reg::Rax, Reg::Rcx);
        asm.and_ri32(Reg::Rax, 0x0F0F_0F0F_u32.cast_signed());

        asm.imul_rri32(Reg::Rax, Reg::Rax, 0x0101_0101_u32.cast_signed());
        asm.shr_ri32(Reg::Rax, 24);
    }
    if dst != Reg::Rax {
        asm.mov_rr32(dst, Reg::Rax);
    }
}

/// Emits baseline x86-64 `LeadingZeroCount` via `test` + `bsr` + `xor` (`32`/`64` for `0`).
pub(crate) fn emit_leading_zero_count(
    asm: &mut Assembler,
    dst: Reg,
    src: Reg,
    is_64: bool,
) -> Result<()> {
    let nz = asm.create_label();
    let done = asm.create_label();
    if is_64 {
        asm.test_rr64(src, src);
    } else {
        asm.test_rr32(src, src);
    }
    asm.jcc(Cond::Ne, nz);
    asm.mov_ri32(dst, if is_64 { 64 } else { 32 });
    asm.jmp(done);
    asm.bind_label(nz)?;
    if is_64 {
        asm.bsr64(dst, src);
        asm.xor_ri32(dst, 63);
    } else {
        asm.bsr32(dst, src);
        asm.xor_ri32(dst, 31);
    }
    asm.bind_label(done)
}

/// Emits baseline x86-64 `TrailingZeroCount` via `test` + `bsf` (`32`/`64` for `0`).
pub(crate) fn emit_trailing_zero_count(
    asm: &mut Assembler,
    dst: Reg,
    src: Reg,
    is_64: bool,
) -> Result<()> {
    let nz = asm.create_label();
    let done = asm.create_label();
    if is_64 {
        asm.test_rr64(src, src);
    } else {
        asm.test_rr32(src, src);
    }
    asm.jcc(Cond::Ne, nz);
    asm.mov_ri32(dst, if is_64 { 64 } else { 32 });
    asm.jmp(done);
    asm.bind_label(nz)?;
    if is_64 {
        asm.bsf64(dst, src);
    } else {
        asm.bsf32(dst, src);
    }
    asm.bind_label(done)
}

/// Emits baseline x86-64 `BitOperations.Log2` via `test` + `bsr` (`0` for `0`).
pub(crate) fn emit_bit_log2(asm: &mut Assembler, dst: Reg, src: Reg, is_64: bool) -> Result<()> {
    let nz = asm.create_label();
    let done = asm.create_label();
    if is_64 {
        asm.test_rr64(src, src);
    } else {
        asm.test_rr32(src, src);
    }
    asm.jcc(Cond::Ne, nz);
    asm.xor_rr32(dst, dst);
    asm.jmp(done);
    asm.bind_label(nz)?;
    if is_64 {
        asm.bsr64(dst, src);
    } else {
        asm.bsr32(dst, src);
    }
    asm.bind_label(done)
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
