//! `ECMA-335` Partition I §12.4.2 two-pass exception resolution planner (`ExceptionDispatcher`)
//! and normal-exit `leave` / `leave.s` finally planner.

use std::collections::VecDeque;

use forge_cts::TypeTable;
use forge_foundation::{ForgeError, Result};
use forge_gc::{GcRef, TypeId};
use forge_metadata::{ElementType, ExceptionClause, ExceptionClauseKind, Metadata};

/// Resolved exception clause kind with catch class metadata tokens bound to runtime [`TypeId`]s.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ResolvedClauseKind {
    /// Typed `catch (T)` handler matching any runtime type assignable to `TypeId`.
    Catch(TypeId),
    /// `finally` handler executed on both normal `leave` and exception unwind.
    Finally,
    /// `fault` handler executed strictly on exception unwind (skipped on normal `leave`).
    Fault,
    /// User-filtered exception handler starting filter evaluation at `filter_offset`.
    Filter {
        /// Byte offset of the filter block within the method's `CIL` bytecode.
        filter_offset: u32,
    },
}

/// An exception-handling clause whose catch target (if any) has been resolved to a [`TypeId`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ResolvedClause {
    /// Resolved clause kind.
    pub kind: ResolvedClauseKind,
    /// Byte offset of the start of the protected `try` block.
    pub try_offset: u32,
    /// Byte length of the protected `try` block.
    pub try_length: u32,
    /// Byte offset of the start of the handler block.
    pub handler_offset: u32,
    /// Byte length of the handler block.
    pub handler_length: u32,
}

impl ResolvedClause {
    /// Returns `true` if `byte_offset` lies within `[try_offset, try_offset + try_length)`.
    pub const fn covers_try(&self, byte_offset: u32) -> bool {
        let Some(end) = self.try_offset.checked_add(self.try_length) else {
            return false;
        };
        byte_offset >= self.try_offset && byte_offset < end
    }

    /// Returns `true` if `byte_offset` lies within `[handler_offset, handler_offset + handler_length)`.
    pub const fn covers_handler(&self, byte_offset: u32) -> bool {
        let Some(end) = self.handler_offset.checked_add(self.handler_length) else {
            return false;
        };
        byte_offset >= self.handler_offset && byte_offset < end
    }
}

/// Resolves raw metadata [`ExceptionClause`] entries into [`ResolvedClause`] entries in the
/// active generic context.
///
/// # Errors
///
/// Returns a [`forge_foundation::ForgeError`] if a `Catch` clause references an unknown or
/// unresolvable type token.
pub fn resolve_clauses(
    clauses: &[ExceptionClause],
    types: &mut TypeTable,
    metadata: &Metadata<'_>,
    type_args: &[ElementType],
    method_args: &[ElementType],
) -> Result<Vec<ResolvedClause>> {
    resolve_clauses_in_assemblies(0, clauses, types, &[metadata], type_args, method_args)
}

/// Multi-assembly variant of [`resolve_clauses`] resolving `Catch` type tokens from
/// `assemblies[asm_idx]` across all loaded user assemblies.
///
/// # Errors
///
/// Returns a [`forge_foundation::ForgeError`] if a `Catch` clause references an unknown or
/// unresolvable type token.
pub fn resolve_clauses_in_assemblies(
    asm_idx: usize,
    clauses: &[ExceptionClause],
    types: &mut TypeTable,
    assemblies: &[&Metadata<'_>],
    type_args: &[ElementType],
    method_args: &[ElementType],
) -> Result<Vec<ResolvedClause>> {
    let mut resolved = Vec::with_capacity(clauses.len());
    for clause in clauses {
        let kind = match clause.kind {
            ExceptionClauseKind::Catch(token) => {
                let target_id = types.resolve_type_token_in_context_in_assemblies(
                    asm_idx,
                    token,
                    assemblies,
                    type_args,
                    method_args,
                )?;
                ResolvedClauseKind::Catch(target_id)
            }
            ExceptionClauseKind::Finally => ResolvedClauseKind::Finally,
            ExceptionClauseKind::Fault => ResolvedClauseKind::Fault,
            ExceptionClauseKind::Filter { filter_offset } => {
                return Err(ForgeError::runtime(
                    535,
                    format!(
                        "unsupported ECMA-335 exception filter (`when`) clause at filter_offset=0x{filter_offset:04X}"
                    ),
                ));
            }
        };
        resolved.push(ResolvedClause {
            kind,
            try_offset: clause.try_offset,
            try_length: clause.try_length,
            handler_offset: clause.handler_offset,
            handler_length: clause.handler_length,
        });
    }
    Ok(resolved)
}

/// Read-only view of an active call frame supplied to [`ExceptionDispatcher::plan_throw`].
#[derive(Debug, Clone, Copy)]
pub struct EhFrameView<'a> {
    /// 0-based index of this frame in the interpreter's call stack (`0` = bottom frame).
    pub frame_index: usize,
    /// Faulting or call-site byte offset within this frame's `CIL` bytecode.
    pub fault_offset: u32,
    /// Resolved exception clauses for this frame in table order (innermost-to-outermost).
    pub clauses: &'a [ResolvedClause],
}

/// A single `Finally` or `Fault` handler queued for Pass-2 execution in a specific call frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PendingHandler {
    /// 0-based frame index in the interpreter's call stack where this handler runs.
    pub frame_index: usize,
    /// Byte offset of the `Finally` or `Fault` handler block.
    pub handler_offset: u32,
    /// Byte length of the handler block.
    pub handler_length: u32,
}

impl PendingHandler {
    /// Returns `true` if `byte_offset` lies within this handler's bytecode range.
    pub const fn covers(&self, byte_offset: u32) -> bool {
        let Some(end) = self.handler_offset.checked_add(self.handler_length) else {
            return false;
        };
        byte_offset >= self.handler_offset && byte_offset < end
    }
}

/// Complete Pass-2 unwind plan produced when Pass 1 locates a matching `Catch` handler.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnwindPlan {
    /// Managed exception object being propagated (MUST be traced as a precise GC root).
    pub exception_ref: GcRef,
    /// 0-based frame index that owns the matched `Catch` handler.
    pub catch_frame_index: usize,
    /// Byte offset of the matched `Catch` handler in `catch_frame_index`.
    pub catch_handler_offset: u32,
    /// Byte length of the matched `Catch` handler (used to scope `rethrow`).
    pub catch_handler_length: u32,
    /// Ordered queue of intervening `Finally`/`Fault` handlers to run innermost-to-outermost
    /// before entering the `Catch` handler.
    pub pending_handlers: VecDeque<PendingHandler>,
    /// Currently executing `Finally`/`Fault` handler from this plan, if any.
    pub active_handler: Option<PendingHandler>,
}

/// Outcome of two-pass exception resolution via [`ExceptionDispatcher::plan_throw`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ThrowResolution {
    /// Pass 1 matched a `Catch` clause and Pass 2 produced an [`UnwindPlan`].
    Handled(UnwindPlan),
    /// Pass 1 reached the bottom of the call stack without finding a matching `Catch` clause.
    Unhandled {
        /// Managed exception object that went unhandled.
        exception_ref: GcRef,
        /// Runtime [`TypeId`] of the unhandled exception object.
        exception_type: TypeId,
    },
    /// Pass 1 encountered an enclosing user-defined exception filter (`when`) clause, which is
    /// not yet implemented and must be explicitly rejected rather than silently matched or skipped.
    UnsupportedFilter {
        /// 0-based frame index containing the unsupported filter clause.
        frame_index: usize,
        /// Byte offset of the filter block within the method's `CIL` bytecode.
        filter_offset: u32,
    },
}

/// Ordered queue of `Finally` handlers to execute during a normal `leave` / `leave.s` exit
/// before transferring control to `target_offset`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeavePlan {
    /// Byte offsets of enclosing `Finally` blocks exited by this `leave`, innermost-to-outermost.
    pub pending_finally_offsets: VecDeque<u32>,
    /// Final target byte offset to jump to once all queued `Finally` handlers execute `endfinally`.
    pub target_offset: u32,
}

/// Active `catch` block record stored on a call frame to support `rethrow` (`0xFE 0x1A`)
/// and precise GC root tracking of the caught exception object.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ActiveCatch {
    /// Managed exception object caught by this handler (MUST be traced as a precise GC root).
    pub exception_ref: GcRef,
    /// Byte offset of the start of the `catch` handler block.
    pub handler_offset: u32,
    /// Byte length of the `catch` handler block.
    pub handler_length: u32,
}

impl ActiveCatch {
    /// Returns `true` if `byte_offset` lies within this `catch` handler block.
    pub const fn covers(&self, byte_offset: u32) -> bool {
        let Some(end) = self.handler_offset.checked_add(self.handler_length) else {
            return false;
        };
        byte_offset >= self.handler_offset && byte_offset < end
    }
}

/// Stateless `ECMA-335` Partition I §12.4.2 two-pass exception planner.
#[derive(Debug, Clone, Copy, Default)]
pub struct ExceptionDispatcher;

impl ExceptionDispatcher {
    /// Executes **Pass 1 (Search)** followed by **Pass 2 (Unwind & Finally/Fault Queue)**
    /// across `frames` (ordered bottom `0` to top `frames.len() - 1`).
    ///
    /// - **Pass 1:** Walks from top frame down to bottom frame, checking each frame's clauses
    ///   in table order (innermost-to-outermost) for the first `Catch(target_type)` whose
    ///   `try` range covers `frame.fault_offset` and satisfies
    ///   `types.is_subtype_of(thrown_type, target_type)`.
    /// - **Pass 2:** If a `Catch` is found, collects every enclosing `Finally` and `Fault`
    ///   clause in every unwound frame above the catching frame, plus every `Finally`/`Fault`
    ///   clause strictly preceding the matched `Catch` in the catching frame, in exact
    ///   innermost-to-outermost order.
    pub fn plan_throw(
        frames: &[EhFrameView<'_>],
        thrown_type: TypeId,
        exception_ref: GcRef,
        types: &TypeTable,
    ) -> ThrowResolution {
        // --- Pass 1: Search ---
        let mut matched: Option<(usize, usize, ResolvedClause)> = None;
        for (view_idx, frame) in frames.iter().enumerate().rev() {
            for (clause_idx, &clause) in frame.clauses.iter().enumerate() {
                if !clause.covers_try(frame.fault_offset) {
                    continue;
                }
                match clause.kind {
                    ResolvedClauseKind::Catch(catch_type)
                        if types.is_assignable_to(thrown_type, catch_type) =>
                    {
                        matched = Some((view_idx, clause_idx, clause));
                        break;
                    }
                    ResolvedClauseKind::Filter { filter_offset } => {
                        return ThrowResolution::UnsupportedFilter {
                            frame_index: frame.frame_index,
                            filter_offset,
                        };
                    }
                    _ => {}
                }
            }
            if matched.is_some() {
                break;
            }
        }

        let Some((catch_view_idx, catch_clause_idx, catch_clause)) = matched else {
            return ThrowResolution::Unhandled {
                exception_ref,
                exception_type: thrown_type,
            };
        };

        // --- Pass 2: Unwind & Finally/Fault Queue ---
        let mut pending_handlers = VecDeque::new();
        for (view_idx, frame) in frames.iter().enumerate().rev() {
            if view_idx < catch_view_idx {
                break;
            }
            let clause_limit = if view_idx == catch_view_idx {
                catch_clause_idx
            } else {
                frame.clauses.len()
            };
            for clause in &frame.clauses[..clause_limit] {
                if !clause.covers_try(frame.fault_offset) {
                    continue;
                }
                if matches!(
                    clause.kind,
                    ResolvedClauseKind::Finally | ResolvedClauseKind::Fault
                ) {
                    pending_handlers.push_back(PendingHandler {
                        frame_index: frame.frame_index,
                        handler_offset: clause.handler_offset,
                        handler_length: clause.handler_length,
                    });
                }
            }
        }

        ThrowResolution::Handled(UnwindPlan {
            exception_ref,
            catch_frame_index: frames[catch_view_idx].frame_index,
            catch_handler_offset: catch_clause.handler_offset,
            catch_handler_length: catch_clause.handler_length,
            pending_handlers,
            active_handler: None,
        })
    }

    /// Plans the ordered queue of `Finally` blocks that must execute when `leave` / `leave.s`
    /// transfers control from `leave_offset` to `target_offset` within a single method.
    ///
    /// Per `ECMA-335` I §12.4.2.5 and III §3.42, `Fault` clauses are NOT executed on normal
    /// `leave` transfers—only `Finally` clauses whose `try` region contains `leave_offset`
    /// and does NOT contain `target_offset`.
    pub fn plan_leave(
        clauses: &[ResolvedClause],
        leave_offset: u32,
        target_offset: u32,
    ) -> LeavePlan {
        let mut pending_finally_offsets = VecDeque::new();
        for clause in clauses {
            if clause.kind == ResolvedClauseKind::Finally
                && clause.covers_try(leave_offset)
                && !clause.covers_try(target_offset)
            {
                pending_finally_offsets.push_back(clause.handler_offset);
            }
        }
        LeavePlan {
            pending_finally_offsets,
            target_offset,
        }
    }

    /// Determines whether an active outer [`UnwindPlan`] should remain suspended on the unwind
    /// stack when a nested exception produces `inner`, or be aborted because `inner` escapes
    /// the outer plan's currently executing `Finally`/`Fault` handler.
    pub const fn should_preserve_outer_unwind(outer: &UnwindPlan, inner: &UnwindPlan) -> bool {
        Self::active_handler_contains_catch(
            outer.active_handler,
            inner.catch_frame_index,
            inner.catch_handler_offset,
        )
    }

    /// Returns `true` if a catch handler at `(catch_frame_index, catch_handler_offset)` lies
    /// strictly inside `active` (either in a deeper callee frame or within `active`'s own
    /// bytecode range), meaning an outer unwind executing `active` must be preserved.
    pub const fn active_handler_contains_catch(
        active: Option<PendingHandler>,
        catch_frame_index: usize,
        catch_handler_offset: u32,
    ) -> bool {
        let Some(active) = active else {
            return false;
        };
        if catch_frame_index > active.frame_index {
            return true;
        }
        catch_frame_index == active.frame_index && active.covers(catch_handler_offset)
    }

    /// Collects every enclosing `Finally` and `Fault` handler across all `frames` (ordered
    /// bottom `0` to top `frames.len() - 1`) in innermost-to-outermost Pass-2 unwind order.
    ///
    /// Used by host catch-all boundaries (such as background `Task.Run` and `Thread` worker
    /// delegates) so `finally` / `fault` blocks (including `lock` / `Monitor.Exit` releases)
    /// execute deterministically before an uncaught delegate exception faults the task or
    /// propagates to `Thread.Join()`.
    pub fn collect_unhandled_handlers(frames: &[EhFrameView<'_>]) -> VecDeque<PendingHandler> {
        let mut pending = VecDeque::new();
        for frame in frames.iter().rev() {
            for clause in frame.clauses {
                if !clause.covers_try(frame.fault_offset) {
                    continue;
                }
                if matches!(
                    clause.kind,
                    ResolvedClauseKind::Finally | ResolvedClauseKind::Fault
                ) {
                    pending.push_back(PendingHandler {
                        frame_index: frame.frame_index,
                        handler_offset: clause.handler_offset,
                        handler_length: clause.handler_length,
                    });
                }
            }
        }
        pending
    }
}
