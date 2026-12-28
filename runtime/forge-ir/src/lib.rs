//! Clean-room typed SSA/CFG intermediate representation and `ECMA-335` `CIL`-to-IR
//! lowering for `ForgeCLR`'s custom Windows x64 JIT backend (ADR-005).
//!
//! `forge-ir` sits at Layer 3 (`runtime/`) and is strictly `#![forbid(unsafe_code)]` and
//! `#![deny(missing_docs)]`. It translates verified `CIL` methods into a typed SSA/CFG IR
//! with explicit GC safepoint metadata and cleanly reports [`JitEligibility::Unsupported`]
//! for constructs outside Phase 7A so execution falls back transparently to
//! `forge-interpreter`.
//!
//! # Examples
//!
//! ```
//! use forge_ir::{BasicBlock, BlockId, IrFunction, IrInst, IrType, Terminator, ValueId};
//!
//! # fn main() -> forge_foundation::Result<()> {
//! let func = IrFunction {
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
//! func.validate()?;
//! # Ok(())
//! # }
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod ir;
mod lower;
pub mod opt;
mod types;

#[cfg(test)]
mod tests;

pub use ir::{
    BasicBlock, CheckedBinOpKind, CondBranchKind, FastArrayElemKind, FloatRoundMode, IrFunction,
    IrInst, IrModule, StaticFieldRef, Terminator,
};
pub use lower::{
    CalleeDescriptor, CtorDescriptor, InstanceFieldDescriptor, LoweringOutcome,
    StaticFieldDescriptor, lower_assembly_method_group, lower_cil_instructions, lower_cil_method,
};
pub use opt::{
    OptStats, cse_pure_ops, eliminate_proven_bounds_checks, hoist_array_views,
    hoist_loop_invariants, inline_small_leaf_calls, optimize_function, optimize_module,
};
pub use types::{
    BlockId, IrType, JitEligibility, JitFaultKind, SafepointId, SafepointMetadata, ValueId,
};
