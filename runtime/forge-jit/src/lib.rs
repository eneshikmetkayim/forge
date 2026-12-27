//! Custom Windows x64 baseline JIT compiler, x86-64 machine code emitter, PE32+ SEH
//! `UNWIND_INFO` encoder, and strict W^X execution engine for `ForgeCLR` (ADR-005).
//!
//! `forge-jit` implements FORGE's clean-room native x64 backend with zero Cranelift
//! dependency:
//!
//! - [`x64`]: Safe (`unsafe`-free) x86-64 instruction encoder with REX, ModR/M, SIB, and
//!   `rel32` relocation patching.
//! - [`unwind`]: Safe (`unsafe`-free) PE32+ Windows x64 `UNWIND_INFO` / `UNWIND_CODE`
//!   encoder registered via `RtlAddFunctionTable`.
//! - [`compiler`]: Baseline Win64 ABI compiler emitting 16-byte stack-aligned frames,
//!   32-byte shadow space, guarded integer division (zero `#DE` faults), and GC safepoint
//!   [`GcStackMap`] tables.
//! - [`engine`]: [`JitExecutionEngine`] and [`CompiledModule`] backed by strict W^X
//!   (`PAGE_READWRITE` -> `PAGE_EXECUTE_READ`) [`forge_windows::ExecutableCodeBuffer`].
//! - Private `trampoline` module: sole audited `unsafe` site invoking sealed `extern "win64"`
//!   function pointers.
//!
//! # Examples
//!
//! ```
//! use forge_ir::{BasicBlock, BlockId, IrFunction, IrInst, IrType, Terminator, ValueId};
//! use forge_jit::JitExecutionEngine;
//!
//! # fn main() -> forge_foundation::Result<()> {
//! let add_fn = IrFunction {
//!     name: String::from("Add"),
//!     params: vec![IrType::I32, IrType::I32],
//!     return_type: Some(IrType::I32),
//!     locals: Vec::new(),
//!     value_types: vec![IrType::I32, IrType::I32, IrType::I32],
//!     blocks: vec![BasicBlock {
//!         id: BlockId(0),
//!         il_start_offset: 0,
//!         instructions: vec![
//!             IrInst::LoadArg { dst: ValueId(0), index: 0, ty: IrType::I32 },
//!             IrInst::LoadArg { dst: ValueId(1), index: 1, ty: IrType::I32 },
//!             IrInst::Add { dst: ValueId(2), lhs: ValueId(0), rhs: ValueId(1), ty: IrType::I32 },
//!         ],
//!         terminator: Terminator::Ret(Some((ValueId(2), IrType::I32))),
//!     }],
//!     safepoints: Vec::new(),
//! };
//!
//! let mut engine = JitExecutionEngine::new();
//! let compiled = engine.compile_ir_function(&add_fn)?;
//! assert!(compiled.is_execute_read_only()?);
//! assert!(compiled.unwind_entry_verified());
//! assert_eq!(compiled.invoke_i32_2(19, 23)?, 42);
//! # Ok(())
//! # }
//! ```

#![deny(missing_docs)]

pub mod compiler;
pub mod engine;
pub mod opt_compiler;
pub mod regalloc;
pub mod tiered;
mod trampoline;
pub mod unwind;
pub mod x64;

#[cfg(test)]
mod tests;

pub use compiler::{
    CompileReport, CompiledCodeArtifact, GcStackMap, GcStackMapEntry, JitCompiler, OptLevel,
    compile_module,
};
pub use engine::{
    CompiledModule, JitCompileOutcome, JitEngine, JitExecutionEngine, JitRuntimeContext, JitStats,
    JitValue,
};
pub use forge_ir::{JitFaultKind, OptStats};
pub use regalloc::{LiveInterval, RegAllocPlan, SlotLocation, ValueLocation, allocate_registers};
pub use tiered::{
    DEFAULT_HOT_CALL_THRESHOLD, JitCodeCache, MethodCacheKey, MethodTierState, TierDecision,
    TieredConfig, TieredStats, assembly_fingerprint,
};
pub use trampoline::{JitHelperTable, OpaqueJitContext};
pub use unwind::{UnwindInfoBuilder, UnwindOp};
pub use x64::{Assembler, Cond, Label, Reg};
