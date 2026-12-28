//! Clean-room `ECMA-335` Partition I §12.4.2 two-pass managed exception handling state
//! machine for `ForgeCLR` (`Phase 5B`).
//!
//! `forge-eh` implements genuine two-pass managed exception dispatch purely as Rust data
//! structures and state transitions—never using Rust `panic!` or native unwinding to model
//! CLR exception semantics:
//!
//! - **Pass 1 (Search):** Walks active call frames from innermost to outermost and inspects
//!   each frame's `ECMA-335` II.25.4.6 exception clauses to locate the first enclosing
//!   `Catch` clause whose target type is assignable from the thrown object's runtime
//!   [`TypeId`].
//! - **Pass 2 (Unwind & Finally/Fault Queue):** Collects every intervening enclosing
//!   `Finally` and `Fault` handler across unwound frames (and within the catching frame
//!   between the faulting PC and the matched `Catch` clause) in exact innermost-to-outermost
//!   execution order.
//! - **Normal Exit (`leave` / `leave.s`):** Plans enclosing `Finally` execution queues when
//!   exiting one or more `try` regions normally, skipping `Fault` clauses per `ECMA-335`.
//!
//! # Examples
//!
//! ```
//! use forge_cts::TypeTable;
//! use forge_eh::{
//!     BuiltInExceptionKind, EhFrameView, ExceptionDispatcher, ResolvedClause, ResolvedClauseKind,
//!     ThrowResolution, allocate_exception, exception_message,
//! };
//! use forge_gc::{GcHeap, GcPolicy, TypeId};
//!
//! # fn main() -> forge_foundation::Result<()> {
//! let types = TypeTable::builtin_only();
//! let mut heap = GcHeap::new(GcPolicy::default());
//! let ex_ref = allocate_exception(
//!     &mut heap,
//!     &types,
//!     BuiltInExceptionKind::DivideByZeroException.type_id(),
//!     Some("Attempted to divide by zero."),
//! )?;
//! assert_eq!(
//!     exception_message(&heap, &types, ex_ref)?,
//!     "Attempted to divide by zero."
//! );
//!
//! let clauses = [
//!     ResolvedClause {
//!         kind: ResolvedClauseKind::Finally,
//!         try_offset: 0,
//!         try_length: 10,
//!         handler_offset: 10,
//!         handler_length: 4,
//!     },
//!     ResolvedClause {
//!         kind: ResolvedClauseKind::Catch(TypeId::EXCEPTION),
//!         try_offset: 0,
//!         try_length: 14,
//!         handler_offset: 14,
//!         handler_length: 6,
//!     },
//! ];
//! let frames = [EhFrameView {
//!     frame_index: 0,
//!     fault_offset: 4,
//!     clauses: &clauses,
//! }];
//! match ExceptionDispatcher::plan_throw(
//!     &frames,
//!     TypeId::DIVIDE_BY_ZERO_EXCEPTION,
//!     ex_ref,
//!     &types,
//! ) {
//!     ThrowResolution::Handled(plan) => {
//!         assert_eq!(plan.catch_frame_index, 0);
//!         assert_eq!(plan.catch_handler_offset, 14);
//!         assert_eq!(plan.pending_handlers.len(), 1);
//!         assert_eq!(plan.pending_handlers[0].handler_offset, 10);
//!     }
//!     ThrowResolution::Unhandled { .. } | ThrowResolution::EvaluateFilter(_) => {
//!         unreachable!()
//!     }
//! }
//! # Ok(())
//! # }
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod dispatcher;
mod hierarchy;

#[cfg(test)]
mod tests;

pub use dispatcher::{
    ActiveCatch, EhFrameView, ExceptionDispatcher, FilterEvalPlan, FilterSearchCursor, LeavePlan,
    PendingHandler, ResolvedClause, ResolvedClauseKind, ThrowResolution, UnwindPlan,
    resolve_clauses, resolve_clauses_in_assemblies,
};
pub use hierarchy::{
    BuiltInExceptionKind, allocate_exception, exception_message, is_exception_type,
    set_exception_message,
};
