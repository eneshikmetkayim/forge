use forge_cts::TypeTable;
use forge_foundation::Result;
use forge_gc::{GcHeap, GcPolicy, TypeId};

use crate::{
    BuiltInExceptionKind, EhFrameView, ExceptionDispatcher, PendingHandler, ResolvedClause,
    ResolvedClauseKind, ThrowResolution, allocate_exception, exception_message, is_exception_type,
    set_exception_message,
};

#[test]
fn nested_try_catch_finally_clause_selection_order() -> Result<()> {
    let types = TypeTable::builtin_only();
    let mut heap = GcHeap::new(GcPolicy::default());
    let div_ex = allocate_exception(
        &mut heap,
        &types,
        BuiltInExceptionKind::DivideByZeroException.type_id(),
        None,
    )?;

    // Equivalent to:
    // try {
    //     try {
    //         try { /* 0..10: throws DivideByZeroException */ }
    //         finally { /* 10..15 */ }
    //     } catch (InvalidCastException) { /* 15..20 */ }
    //       catch (SystemException) { /* 20..25 */ }
    // } finally { /* 25..30 */ }
    let clauses = [
        ResolvedClause {
            kind: ResolvedClauseKind::Finally,
            try_offset: 0,
            try_length: 10,
            handler_offset: 10,
            handler_length: 5,
        },
        ResolvedClause {
            kind: ResolvedClauseKind::Catch(TypeId::INVALID_CAST_EXCEPTION),
            try_offset: 0,
            try_length: 15,
            handler_offset: 15,
            handler_length: 5,
        },
        ResolvedClause {
            kind: ResolvedClauseKind::Catch(TypeId::SYSTEM_EXCEPTION),
            try_offset: 0,
            try_length: 15,
            handler_offset: 20,
            handler_length: 5,
        },
        ResolvedClause {
            kind: ResolvedClauseKind::Finally,
            try_offset: 0,
            try_length: 25,
            handler_offset: 25,
            handler_length: 5,
        },
    ];

    let frames = [EhFrameView {
        frame_index: 0,
        fault_offset: 4,
        clauses: &clauses,
    }];

    let resolution =
        ExceptionDispatcher::plan_throw(&frames, TypeId::DIVIDE_BY_ZERO_EXCEPTION, div_ex, &types);

    match resolution {
        ThrowResolution::Handled(plan) => {
            assert_eq!(plan.catch_frame_index, 0);
            // Skips InvalidCastException (15), matches SystemException (20)
            assert_eq!(plan.catch_handler_offset, 20);
            // Only the inner finally (10) runs before catch(SystemException);
            // outer finally (25) runs later when catch exits via `leave`.
            assert_eq!(plan.pending_handlers.len(), 1);
            assert_eq!(
                plan.pending_handlers[0],
                PendingHandler {
                    frame_index: 0,
                    handler_offset: 10,
                    handler_length: 5,
                }
            );
        }
        ThrowResolution::Unhandled { .. } | ThrowResolution::EvaluateFilter(_) => {
            return Err(forge_foundation::ForgeError::runtime(
                599,
                "expected SystemException catch to match DivideByZeroException",
            ));
        }
    }
    Ok(())
}

#[test]
fn cross_frame_unwinding_collects_finally_and_fault_innermost_to_outermost() -> Result<()> {
    let types = TypeTable::builtin_only();
    let mut heap = GcHeap::new(GcPolicy::default());
    let null_ex = allocate_exception(
        &mut heap,
        &types,
        BuiltInExceptionKind::NullReferenceException.type_id(),
        Some("null ref"),
    )?;

    // Frame 0 (outer caller): inner finally (10..15) inside catch(Exception) (20..28)
    let frame0_clauses = [
        ResolvedClause {
            kind: ResolvedClauseKind::Finally,
            try_offset: 0,
            try_length: 10,
            handler_offset: 10,
            handler_length: 5,
        },
        ResolvedClause {
            kind: ResolvedClauseKind::Catch(TypeId::EXCEPTION),
            try_offset: 0,
            try_length: 15,
            handler_offset: 20,
            handler_length: 8,
        },
    ];

    // Frame 1 (middle): Fault (30..35) then outer Finally (40..46), plus non-matching Catch(InvalidCastException)
    let frame1_clauses = [
        ResolvedClause {
            kind: ResolvedClauseKind::Fault,
            try_offset: 0,
            try_length: 20,
            handler_offset: 30,
            handler_length: 5,
        },
        ResolvedClause {
            kind: ResolvedClauseKind::Catch(TypeId::INVALID_CAST_EXCEPTION),
            try_offset: 0,
            try_length: 25,
            handler_offset: 35,
            handler_length: 5,
        },
        ResolvedClause {
            kind: ResolvedClauseKind::Finally,
            try_offset: 0,
            try_length: 40,
            handler_offset: 40,
            handler_length: 6,
        },
    ];

    // Frame 2 (throwing leaf): Finally (50..54)
    let frame2_clauses = [ResolvedClause {
        kind: ResolvedClauseKind::Finally,
        try_offset: 2,
        try_length: 8,
        handler_offset: 50,
        handler_length: 4,
    }];

    let frames = [
        EhFrameView {
            frame_index: 0,
            fault_offset: 5,
            clauses: &frame0_clauses,
        },
        EhFrameView {
            frame_index: 1,
            fault_offset: 12,
            clauses: &frame1_clauses,
        },
        EhFrameView {
            frame_index: 2,
            fault_offset: 6,
            clauses: &frame2_clauses,
        },
    ];

    let res =
        ExceptionDispatcher::plan_throw(&frames, TypeId::NULL_REFERENCE_EXCEPTION, null_ex, &types);
    match res {
        ThrowResolution::Handled(plan) => {
            assert_eq!(plan.catch_frame_index, 0);
            assert_eq!(plan.catch_handler_offset, 20);
            let ordered: Vec<(usize, u32)> = plan
                .pending_handlers
                .iter()
                .map(|h| (h.frame_index, h.handler_offset))
                .collect();
            assert_eq!(ordered, vec![(2, 50), (1, 30), (1, 40), (0, 10)]);
        }
        ThrowResolution::Unhandled { .. } | ThrowResolution::EvaluateFilter(_) => {
            return Err(forge_foundation::ForgeError::runtime(
                599,
                "expected outer frame 0 to catch NullReferenceException",
            ));
        }
    }
    Ok(())
}

#[test]
fn leave_runs_only_finally_and_skips_fault_clauses() {
    let clauses = [
        ResolvedClause {
            kind: ResolvedClauseKind::Fault,
            try_offset: 0,
            try_length: 10,
            handler_offset: 10,
            handler_length: 4,
        },
        ResolvedClause {
            kind: ResolvedClauseKind::Finally,
            try_offset: 0,
            try_length: 14,
            handler_offset: 14,
            handler_length: 4,
        },
        ResolvedClause {
            kind: ResolvedClauseKind::Finally,
            try_offset: 0,
            try_length: 30,
            handler_offset: 30,
            handler_length: 4,
        },
    ];

    // Leaving from offset 4 to offset 20 exits clause 0 (Fault -> skipped) and clause 1 (Finally -> queued),
    // but stays inside clause 2 (target 20 < 30 -> NOT queued).
    let leave = ExceptionDispatcher::plan_leave(&clauses, 4, 20);
    assert_eq!(leave.target_offset, 20);
    assert_eq!(leave.pending_finally_offsets.len(), 1);
    assert_eq!(leave.pending_finally_offsets[0], 14);

    // Leaving from offset 4 to offset 40 exits all three -> both Finally clauses run in order 14, 30; Fault skipped.
    let leave_all = ExceptionDispatcher::plan_leave(&clauses, 4, 40);
    let offsets: Vec<u32> = leave_all.pending_finally_offsets.into_iter().collect();
    assert_eq!(offsets, vec![14, 30]);
}

#[test]
fn unhandled_exception_and_exception_hierarchy_helpers() -> Result<()> {
    let types = TypeTable::builtin_only();
    let mut heap = GcHeap::new(GcPolicy::default());

    assert!(is_exception_type(&types, TypeId::EXCEPTION));
    assert!(is_exception_type(&types, TypeId::SYSTEM_EXCEPTION));
    assert!(is_exception_type(&types, TypeId::DIVIDE_BY_ZERO_EXCEPTION));
    assert!(!is_exception_type(&types, TypeId::STRING));
    assert!(!is_exception_type(&types, TypeId::OBJECT));

    let ex = allocate_exception(&mut heap, &types, TypeId::OVERFLOW_EXCEPTION, None)?;
    assert_eq!(
        exception_message(&heap, &types, ex)?,
        "Arithmetic operation resulted in an overflow."
    );

    let custom_msg = heap.alloc_string("custom overflow")?;
    set_exception_message(&mut heap, ex, Some(custom_msg))?;
    assert_eq!(exception_message(&heap, &types, ex)?, "custom overflow");

    // No matching Catch => Unhandled
    let clauses = [ResolvedClause {
        kind: ResolvedClauseKind::Catch(TypeId::INVALID_CAST_EXCEPTION),
        try_offset: 0,
        try_length: 10,
        handler_offset: 10,
        handler_length: 5,
    }];
    let frames = [EhFrameView {
        frame_index: 0,
        fault_offset: 2,
        clauses: &clauses,
    }];
    let res = ExceptionDispatcher::plan_throw(&frames, TypeId::OVERFLOW_EXCEPTION, ex, &types);
    assert_eq!(
        res,
        ThrowResolution::Unhandled {
            exception_ref: ex,
            exception_type: TypeId::OVERFLOW_EXCEPTION,
        }
    );
    Ok(())
}

#[test]
fn nested_exception_inside_finally_preservation_rule() -> Result<()> {
    let types = TypeTable::builtin_only();
    let mut heap = GcHeap::new(GcPolicy::default());
    let e1 = allocate_exception(&mut heap, &types, TypeId::EXCEPTION, Some("e1"))?;
    let e2 = allocate_exception(&mut heap, &types, TypeId::EXCEPTION, Some("e2"))?;

    let mut outer = crate::UnwindPlan {
        exception_ref: e1,
        catch_frame_index: 0,
        catch_handler_offset: 100,
        catch_handler_length: 10,
        pending_handlers: std::collections::VecDeque::new(),
        active_handler: Some(PendingHandler {
            frame_index: 1,
            handler_offset: 40,
            handler_length: 20,
        }),
    };

    // Caught inside the same finally handler (offset 50 in [40, 60)) => preserve outer!
    let inner_local = crate::UnwindPlan {
        exception_ref: e2,
        catch_frame_index: 1,
        catch_handler_offset: 50,
        catch_handler_length: 5,
        pending_handlers: std::collections::VecDeque::new(),
        active_handler: None,
    };
    assert!(ExceptionDispatcher::should_preserve_outer_unwind(
        &outer,
        &inner_local
    ));

    // Caught in a deeper helper frame (frame 2 > frame 1) => preserve outer!
    let inner_deeper = crate::UnwindPlan {
        exception_ref: e2,
        catch_frame_index: 2,
        catch_handler_offset: 10,
        catch_handler_length: 5,
        pending_handlers: std::collections::VecDeque::new(),
        active_handler: None,
    };
    assert!(ExceptionDispatcher::should_preserve_outer_unwind(
        &outer,
        &inner_deeper
    ));

    // Escapes to frame 0 => abort outer!
    let inner_escaping = crate::UnwindPlan {
        exception_ref: e2,
        catch_frame_index: 0,
        catch_handler_offset: 80,
        catch_handler_length: 10,
        pending_handlers: std::collections::VecDeque::new(),
        active_handler: None,
    };
    assert!(!ExceptionDispatcher::should_preserve_outer_unwind(
        &outer,
        &inner_escaping
    ));

    // No active handler => do not preserve
    outer.active_handler = None;
    assert!(!ExceptionDispatcher::should_preserve_outer_unwind(
        &outer,
        &inner_local
    ));
    Ok(())
}

#[test]
fn phase6b_exception_hierarchy_and_catch_matching() -> Result<()> {
    let types = TypeTable::builtin_only();
    let mut heap = GcHeap::new(GcPolicy::default());

    let new_kinds = [
        BuiltInExceptionKind::KeyNotFoundException,
        BuiltInExceptionKind::IoException,
        BuiltInExceptionKind::FileNotFoundException,
        BuiltInExceptionKind::DirectoryNotFoundException,
        BuiltInExceptionKind::DllNotFoundException,
        BuiltInExceptionKind::EntryPointNotFoundException,
    ];
    for kind in new_kinds {
        assert!(is_exception_type(&types, kind.type_id()));
        assert!(types.is_subtype_of(kind.type_id(), TypeId::SYSTEM_EXCEPTION));
        assert_eq!(
            BuiltInExceptionKind::from_type_id(kind.type_id()),
            Some(kind)
        );
        let ex = allocate_exception(&mut heap, &types, kind.type_id(), None)?;
        assert_eq!(
            exception_message(&heap, &types, ex)?,
            kind.default_message()
        );
    }

    // FileNotFoundException & DirectoryNotFoundException derive from IOException.
    assert!(types.is_subtype_of(TypeId::FILE_NOT_FOUND_EXCEPTION, TypeId::IO_EXCEPTION));
    assert!(types.is_subtype_of(TypeId::DIRECTORY_NOT_FOUND_EXCEPTION, TypeId::IO_EXCEPTION));
    assert!(!types.is_subtype_of(TypeId::DLL_NOT_FOUND_EXCEPTION, TypeId::IO_EXCEPTION));

    let fnf = allocate_exception(
        &mut heap,
        &types,
        TypeId::FILE_NOT_FOUND_EXCEPTION,
        Some("missing.txt"),
    )?;
    let clauses = [ResolvedClause {
        kind: ResolvedClauseKind::Catch(TypeId::IO_EXCEPTION),
        try_offset: 0,
        try_length: 10,
        handler_offset: 10,
        handler_length: 5,
    }];
    let frames = [EhFrameView {
        frame_index: 0,
        fault_offset: 3,
        clauses: &clauses,
    }];
    let res =
        ExceptionDispatcher::plan_throw(&frames, TypeId::FILE_NOT_FOUND_EXCEPTION, fnf, &types);
    assert!(matches!(res, ThrowResolution::Handled(plan) if plan.catch_handler_offset == 10));
    Ok(())
}

#[test]
fn phase11b_json_http_and_reflection_exceptions_catch_properly() -> Result<()> {
    let types = TypeTable::builtin_only();
    let mut heap = GcHeap::new(GcPolicy::default());

    for kind in [
        BuiltInExceptionKind::JsonException,
        BuiltInExceptionKind::HttpRequestException,
        BuiltInExceptionKind::TargetInvocationException,
    ] {
        assert!(is_exception_type(&types, kind.type_id()));
        assert_eq!(
            BuiltInExceptionKind::from_type_id(kind.type_id()),
            Some(kind)
        );
        let ex = allocate_exception(&mut heap, &types, kind.type_id(), Some("boom"))?;
        assert_eq!(exception_message(&heap, &types, ex)?, "boom");

        let clauses = [ResolvedClause {
            kind: ResolvedClauseKind::Catch(kind.type_id()),
            try_offset: 0,
            try_length: 10,
            handler_offset: 10,
            handler_length: 5,
        }];
        let frames = [EhFrameView {
            frame_index: 0,
            fault_offset: 2,
            clauses: &clauses,
        }];
        let res = ExceptionDispatcher::plan_throw(&frames, kind.type_id(), ex, &types);
        assert!(matches!(res, ThrowResolution::Handled(plan) if plan.catch_handler_offset == 10));
    }

    assert_eq!(
        BuiltInExceptionKind::from_namespace_and_name("System.Text.Json", "JsonException"),
        Some(BuiltInExceptionKind::JsonException)
    );
    assert_eq!(
        BuiltInExceptionKind::from_namespace_and_name("System.Net.Http", "HttpRequestException"),
        Some(BuiltInExceptionKind::HttpRequestException)
    );
    Ok(())
}

#[test]
fn phase16a_cancellation_semaphore_and_channel_exception_hierarchy() -> Result<()> {
    let types = TypeTable::builtin_only();
    let mut heap = GcHeap::new(GcPolicy::default());

    assert!(types.is_subtype_of(
        TypeId::OPERATION_CANCELED_EXCEPTION,
        TypeId::SYSTEM_EXCEPTION
    ));
    assert!(types.is_subtype_of(
        TypeId::TASK_CANCELED_EXCEPTION,
        TypeId::OPERATION_CANCELED_EXCEPTION
    ));
    assert!(types.is_subtype_of(TypeId::SEMAPHORE_FULL_EXCEPTION, TypeId::SYSTEM_EXCEPTION));
    assert!(types.is_subtype_of(
        TypeId::CHANNEL_CLOSED_EXCEPTION,
        TypeId::INVALID_OPERATION_EXCEPTION
    ));

    // Throwing TaskCanceledException must be caught by `catch (OperationCanceledException)`.
    let tce = allocate_exception(&mut heap, &types, TypeId::TASK_CANCELED_EXCEPTION, None)?;
    assert_eq!(
        exception_message(&heap, &types, tce)?,
        BuiltInExceptionKind::TaskCanceledException.default_message()
    );
    let clauses = [ResolvedClause {
        kind: ResolvedClauseKind::Catch(TypeId::OPERATION_CANCELED_EXCEPTION),
        try_offset: 0,
        try_length: 10,
        handler_offset: 10,
        handler_length: 5,
    }];
    let frames = [EhFrameView {
        frame_index: 0,
        fault_offset: 4,
        clauses: &clauses,
    }];
    let res =
        ExceptionDispatcher::plan_throw(&frames, TypeId::TASK_CANCELED_EXCEPTION, tce, &types);
    assert!(matches!(res, ThrowResolution::Handled(plan) if plan.catch_handler_offset == 10));
    Ok(())
}

#[test]
fn two_pass_exception_filter_pauses_before_finally_and_supports_accept_or_continue() -> Result<()> {
    let types = TypeTable::builtin_only();
    let mut heap = GcHeap::new(GcPolicy::default());
    let ex = allocate_exception(
        &mut heap,
        &types,
        BuiltInExceptionKind::InvalidOperationException.type_id(),
        Some("filter-test"),
    )?;

    // Frame 1 (inner) has a finally block; Frame 0 (outer) has a Filter followed by a Catch.
    let inner_clauses = [ResolvedClause {
        kind: ResolvedClauseKind::Finally,
        try_offset: 0,
        try_length: 12,
        handler_offset: 12,
        handler_length: 6,
    }];
    let outer_clauses = [
        ResolvedClause {
            kind: ResolvedClauseKind::Filter { filter_offset: 24 },
            try_offset: 0,
            try_length: 20,
            handler_offset: 32,
            handler_length: 12,
        },
        ResolvedClause {
            kind: ResolvedClauseKind::Catch(TypeId::EXCEPTION),
            try_offset: 0,
            try_length: 44,
            handler_offset: 48,
            handler_length: 10,
        },
    ];
    let frames = [
        EhFrameView {
            frame_index: 0,
            fault_offset: 8,
            clauses: &outer_clauses,
        },
        EhFrameView {
            frame_index: 1,
            fault_offset: 4,
            clauses: &inner_clauses,
        },
    ];

    // Pass 1 pauses at the Filter clause WITHOUT running inner_clauses[0] Finally yet!
    let res =
        ExceptionDispatcher::plan_throw(&frames, TypeId::INVALID_OPERATION_EXCEPTION, ex, &types);
    assert_eq!(
        res,
        ThrowResolution::EvaluateFilter(crate::FilterEvalPlan {
            exception_ref: ex,
            exception_type: TypeId::INVALID_OPERATION_EXCEPTION,
            filter_frame_index: 0,
            filter_view_index: 0,
            clause_index: 0,
            filter_offset: 24,
            handler_offset: 32,
            handler_length: 12,
        })
    );

    // If the filter returns non-zero, Pass 2 queues inner Finally BEFORE outer Filter handler!
    let Some(accepted) = ExceptionDispatcher::plan_unwind_for_clause(&frames, ex, 0, 0) else {
        return Err(forge_foundation::ForgeError::runtime(
            590,
            "filter clause should build unwind plan",
        ));
    };
    assert_eq!(accepted.catch_frame_index, 0);
    assert_eq!(accepted.catch_handler_offset, 32);
    assert_eq!(accepted.pending_handlers.len(), 1);
    assert_eq!(accepted.pending_handlers[0].frame_index, 1);
    assert_eq!(accepted.pending_handlers[0].handler_offset, 12);

    // If the filter returns 0, Pass 1 resumes after clause 0 and matches outer Catch at 48,
    // still queuing inner Finally first!
    let resumed = ExceptionDispatcher::plan_throw_from(
        &frames,
        TypeId::INVALID_OPERATION_EXCEPTION,
        ex,
        &types,
        Some(crate::FilterSearchCursor {
            view_index: 0,
            next_clause_index: 1,
        }),
    );
    let ThrowResolution::Handled(plan) = resumed else {
        return Err(forge_foundation::ForgeError::runtime(
            590,
            format!("expected Handled after filter skip, got {resumed:?}"),
        ));
    };
    assert_eq!(plan.catch_frame_index, 0);
    assert_eq!(plan.catch_handler_offset, 48);
    assert_eq!(plan.pending_handlers.len(), 1);
    assert_eq!(plan.pending_handlers[0].frame_index, 1);
    assert_eq!(plan.pending_handlers[0].handler_offset, 12);
    Ok(())
}
