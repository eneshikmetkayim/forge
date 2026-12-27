//! Headless deterministic integration tests for Phase 18C Desktop Interaction Engine
//! (`UndoStack`, `DragDropSession`) and Fluent 2 Layout & Numeric Controls (`SplitPane`,
//! `Slider`, `NumberBox`).

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use forge_ui_core::{
    AccessibleNode, AccessibleRole, DEFAULT_DRAG_THRESHOLD, DragDropSession, DragEffect,
    DragPayload, DragPhase, FnUndoAction, KeyEvent, Modifiers, NodeId, Point, PointerEvent, Rect,
    UndoStack,
};
use forge_ui_fluent::{NumberBox, Slider, SliderOrientation, SplitOrientation, SplitPane};

#[test]
fn undo_stack_integrates_with_split_pane_and_numeric_edits_as_atomic_groups() {
    struct WorkspaceLayoutState {
        split: SplitPane,
        zoom: Slider,
        font_size: NumberBox,
    }

    let mut state = WorkspaceLayoutState {
        split: SplitPane::new(SplitOrientation::Horizontal)
            .with_ratio(0.3)
            .with_min_sizes(120.0, 200.0),
        zoom: Slider::new(50.0, 200.0, 100.0).with_step(10.0),
        font_size: NumberBox::new(8.0, 36.0, 14.0).with_small_change(1.0),
    };
    let mut history: UndoStack<WorkspaceLayoutState> = UndoStack::with_max_history(2);

    // Atomic composite group adjusting 3 controls at once.
    history.begin_group("Presentation preset");
    history.execute(
        FnUndoAction::new(
            "Resize split",
            |s: &mut WorkspaceLayoutState| {
                let _ = s.split.set_ratio(0.2);
            },
            |s: &mut WorkspaceLayoutState| {
                let _ = s.split.set_ratio(0.3);
            },
        ),
        &mut state,
    );
    history.execute(
        FnUndoAction::new(
            "Zoom 150%",
            |s: &mut WorkspaceLayoutState| {
                let _ = s.zoom.set_value(150.0);
            },
            |s: &mut WorkspaceLayoutState| {
                let _ = s.zoom.set_value(100.0);
            },
        ),
        &mut state,
    );
    history.execute(
        FnUndoAction::new(
            "Font 20pt",
            |s: &mut WorkspaceLayoutState| {
                let _ = s.font_size.set_value(20.0);
            },
            |s: &mut WorkspaceLayoutState| {
                let _ = s.font_size.set_value(14.0);
            },
        ),
        &mut state,
    );
    assert!(history.end_group());
    assert_eq!(history.undo_len(), 1);
    assert!((state.split.ratio() - 0.2).abs() < 1e-4);
    assert!((state.zoom.value() - 150.0).abs() < 1e-9);
    assert!((state.font_size.value() - 20.0).abs() < 1e-9);

    // Single undo reverts all 3 controls together.
    assert_eq!(
        history.undo(&mut state).as_deref(),
        Some("Presentation preset")
    );
    assert!((state.split.ratio() - 0.3).abs() < 1e-4);
    assert!((state.zoom.value() - 100.0).abs() < 1e-9);
    assert!((state.font_size.value() - 14.0).abs() < 1e-9);

    // Single redo restores all 3 controls together.
    assert_eq!(
        history.redo(&mut state).as_deref(),
        Some("Presentation preset")
    );
    assert!((state.zoom.value() - 150.0).abs() < 1e-9);

    // Push 2 more steps -> max_history=2 evicts "Presentation preset".
    history.execute(
        FnUndoAction::new(
            "Zoom 160%",
            |s: &mut WorkspaceLayoutState| {
                let _ = s.zoom.set_value(160.0);
            },
            |s: &mut WorkspaceLayoutState| {
                let _ = s.zoom.set_value(150.0);
            },
        ),
        &mut state,
    );
    history.execute(
        FnUndoAction::new(
            "Zoom 170%",
            |s: &mut WorkspaceLayoutState| {
                let _ = s.zoom.set_value(170.0);
            },
            |s: &mut WorkspaceLayoutState| {
                let _ = s.zoom.set_value(160.0);
            },
        ),
        &mut state,
    );
    assert_eq!(history.undo_len(), 2);
    assert_eq!(history.undo(&mut state).as_deref(), Some("Zoom 170%"));
    assert_eq!(history.undo(&mut state).as_deref(), Some("Zoom 160%"));
    assert_eq!(history.undo(&mut state), None);
    assert!((state.zoom.value() - 150.0).abs() < 1e-9);
}

#[test]
fn drag_drop_session_end_to_end_payloads_threshold_negotiation_and_escape() {
    let mut dnd = DragDropSession::new();
    assert!((dnd.threshold() - DEFAULT_DRAG_THRESHOLD).abs() < f32::EPSILON);

    // 1. Custom payload dropped across pane targets with Move effect.
    dnd.begin_press(
        Some(NodeId::new(10)),
        Point::new(50.0, 50.0),
        DragPayload::Custom {
            kind: String::from("application/x-forge-panel"),
            data: String::from("explorer"),
        },
        &[DragEffect::Move, DragEffect::Copy],
    );
    assert_eq!(
        dnd.pointer_move(Point::new(52.0, 52.0)),
        DragPhase::PendingThreshold
    );
    assert_eq!(dnd.pointer_move(Point::new(55.0, 50.0)), DragPhase::Active);

    let negotiated = dnd.negotiate_target(Some(NodeId::new(20)), |payload| match payload {
        DragPayload::Custom { kind, .. } if kind == "application/x-forge-panel" => DragEffect::Move,
        _ => DragEffect::None,
    });
    assert_eq!(negotiated, DragEffect::Move);
    let drop = dnd.pointer_up(Point::new(320.0, 80.0));
    assert!(drop.is_some());
    assert_eq!(dnd.phase(), DragPhase::Dropped);

    // 2. Escape cancels active drag cleanly.
    dnd.begin_press(
        Some(NodeId::new(11)),
        Point::new(0.0, 0.0),
        DragPayload::FilePaths(vec![String::from("C:\\project\\app.cs")]),
        &[DragEffect::Link],
    );
    assert_eq!(dnd.pointer_move(Point::new(10.0, 0.0)), DragPhase::Active);
    assert!(dnd.handle_key(KeyEvent::Escape));
    assert_eq!(dnd.phase(), DragPhase::Cancelled);
    assert_eq!(dnd.current_effect(), DragEffect::None);
}

#[test]
fn split_pane_slider_and_number_box_headless_workflows() {
    // SplitPane: horizontal + vertical zero-overlap & min constraint guarantees.
    let bounds = Rect::new(0.0, 0.0, 806.0, 606.0);
    let mut split = SplitPane::new(SplitOrientation::Horizontal)
        .with_ratio(0.25)
        .with_min_sizes(180.0, 240.0)
        .with_keyboard_step(0.1);
    let (p, d, s) = split.compute_rects(bounds);
    assert!((p.width - 200.0).abs() < 1e-3);
    assert!((d.width - 6.0).abs() < 1e-3);
    assert!((s.width - 600.0).abs() < 1e-3);
    assert!(p.intersect(d).is_none());
    assert!(d.intersect(s).is_none());
    assert!(p.intersect(s).is_none());

    // Drag divider beyond max primary -> clamped by min_secondary = 240.0.
    assert!(split.handle_pointer(PointerEvent::Down(d.center()), bounds));
    assert!(split.handle_pointer(PointerEvent::Move(Point::new(790.0, 100.0)), bounds));
    let (p2, d2, s2) = split.compute_rects(bounds);
    assert!((s2.width - 240.0).abs() < 1e-2);
    assert!((p2.width - 560.0).abs() < 1e-2);
    assert!(p2.intersect(d2).is_none());
    assert!(d2.intersect(s2).is_none());
    assert!(split.handle_pointer(PointerEvent::Up(Point::new(790.0, 100.0)), bounds));

    // Double-click resets back to default ratio (0.25).
    assert!(split.handle_double_click(d2.center(), bounds));
    assert!((split.ratio() - 0.25).abs() < 1e-3);

    // Vertical Slider scrub & UIA metadata propagation.
    let mut vslider = Slider::new(-50.0, 50.0, 0.0)
        .with_orientation(SliderOrientation::Vertical)
        .with_step(5.0)
        .with_label("Gain dB");
    let vtrack = Rect::new(0.0, 0.0, 20.0, 200.0);
    // Top of vertical track -> max (50.0); bottom -> min (-50.0).
    let top_val = vslider.scrub_to(Point::new(10.0, 0.0), vtrack);
    assert!((top_val - 50.0).abs() < 1e-9);
    let bot_val = vslider.scrub_to(Point::new(10.0, 200.0), vtrack);
    assert!((bot_val - (-50.0)).abs() < 1e-9);
    assert!(vslider.handle_key(KeyEvent::PageUp(Modifiers::NONE)));
    assert!((vslider.value() - 0.0).abs() < 1e-9);

    let mut a11y_slider = AccessibleNode::new(
        NodeId::new(42),
        AccessibleRole::ProgressBar,
        "Gain dB",
        vtrack,
    );
    vslider.uia_range().apply_to_node(&mut a11y_slider);
    assert_eq!(a11y_slider.range_min, Some(-50.0));
    assert_eq!(a11y_slider.range_max, Some(50.0));
    assert_eq!(a11y_slider.range_value, Some(0.0));

    // NumberBox spin + text commit + rollback + Escape.
    let mut nb = NumberBox::new(1.0, 64.0, 8.0)
        .with_small_change(2.0)
        .with_large_change(8.0)
        .with_precision(1);
    assert_eq!(nb.text(), "8.0");
    assert!(nb.handle_key(KeyEvent::Up(Modifiers::NONE)));
    assert_eq!(nb.text(), "10.0");
    nb.set_text("32.5");
    assert!(nb.handle_key(KeyEvent::Enter));
    assert!((nb.value() - 32.5).abs() < 1e-9);
    assert_eq!(nb.text(), "32.5");

    // Draft invalid input -> Escape restores formatted valid value; Enter also rolls back.
    nb.set_text("corrupt!!");
    assert!(nb.handle_key(KeyEvent::Escape));
    assert_eq!(nb.text(), "32.5");
    nb.set_text("NaN");
    assert!(!nb.handle_key(KeyEvent::Enter));
    assert_eq!(nb.text(), "32.5");
    assert!((nb.uia_range().current - 32.5).abs() < 1e-9);
}
