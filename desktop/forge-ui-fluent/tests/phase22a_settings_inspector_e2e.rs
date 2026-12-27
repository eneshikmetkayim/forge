//! Headless deterministic E2E tests for Phase 22A Fluent 2 Settings & Inspector shell
//! integration (`BreadcrumbBar`, `SplitPane`, `SettingsCard`, `SettingsExpander`, `Slider`,
//! `NumberBox`, `InfoBadge`, `UndoStack`, and `DragDropSession`).

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use forge_ui_core::{
    AccessibleRole, DragEffect, DragPhase, DrawCommand, EstimatedTextMeasurer, InputState,
    KeyChord, KeyCode, KeyEvent, LiveRegion, Modifiers, Point, PointerEvent, Size, UiEvent,
};
use forge_ui_fluent::{
    BuiltScene, FluentTheme, InfoBadgeSeverity, KEY_SETTINGS_BREADCRUMB,
    KEY_SETTINGS_DISPLAY_EXPANDER, KEY_SETTINGS_FONT_NUMBER_BOX, KEY_SETTINGS_FONT_SLIDER,
    KEY_SETTINGS_INSPECTOR_EXPANDER, KEY_SETTINGS_LOCKED_TARGET, KEY_SETTINGS_PINNED_PREFIX,
    KEY_SETTINGS_REDO_BTN, KEY_SETTINGS_SCALE_NUMBER_BOX, KEY_SETTINGS_SCALE_SLIDER,
    KEY_SETTINGS_SPLIT, KEY_SETTINGS_STATUS_BADGE, KEY_SETTINGS_UNDO_BADGE, KEY_SETTINGS_UNDO_BTN,
    SettingsInspectorState, build_scene,
};

fn build(
    state: &SettingsInspectorState,
    viewport: Size,
    theme: &FluentTheme,
    input: &InputState,
) -> BuiltScene {
    let widget = state.build_widget();
    build_scene(&widget, viewport, theme, input, &EstimatedTextMeasurer)
}

fn assert_commands_well_formed(commands: &[DrawCommand]) {
    let mut clip_depth = 0_usize;
    for cmd in commands {
        match cmd {
            DrawCommand::Clear(c) => {
                assert!(c.r.is_finite() && c.g.is_finite() && c.b.is_finite() && c.a.is_finite());
            }
            DrawCommand::FillRoundedRect { rect, radius, .. } => {
                assert!(rect.x.is_finite() && rect.y.is_finite());
                assert!(rect.width.is_finite() && rect.width >= 0.0);
                assert!(rect.height.is_finite() && rect.height >= 0.0);
                assert!(radius.x.is_finite() && radius.x >= 0.0);
                assert!(radius.y.is_finite() && radius.y >= 0.0);
            }
            DrawCommand::StrokeRoundedRect {
                rect,
                radius,
                stroke_width,
                ..
            } => {
                assert!(rect.x.is_finite() && rect.y.is_finite());
                assert!(rect.width.is_finite() && rect.width >= 0.0);
                assert!(rect.height.is_finite() && rect.height >= 0.0);
                assert!(radius.x.is_finite() && radius.x >= 0.0);
                assert!(radius.y.is_finite() && radius.y >= 0.0);
                assert!(stroke_width.is_finite() && *stroke_width >= 0.0);
            }
            DrawCommand::DrawText { rect, .. } => {
                assert!(rect.x.is_finite() && rect.y.is_finite());
                assert!(rect.width.is_finite() && rect.width >= 0.0);
                assert!(rect.height.is_finite() && rect.height >= 0.0);
            }
            DrawCommand::DrawLine {
                from,
                to,
                stroke_width,
                ..
            } => {
                assert!(from.x.is_finite() && from.y.is_finite());
                assert!(to.x.is_finite() && to.y.is_finite());
                assert!(stroke_width.is_finite() && *stroke_width >= 0.0);
            }
            DrawCommand::PushClip(rect) => {
                assert!(rect.x.is_finite() && rect.y.is_finite());
                assert!(rect.width.is_finite() && rect.width >= 0.0);
                assert!(rect.height.is_finite() && rect.height >= 0.0);
                clip_depth += 1;
            }
            DrawCommand::PopClip => {
                assert!(clip_depth > 0, "unbalanced PopClip command");
                clip_depth -= 1;
            }
        }
    }
    assert_eq!(clip_depth, 0, "unclosed PushClip commands");
}

fn simulate_click(
    state: &mut SettingsInspectorState,
    input: &mut InputState,
    scene: &BuiltScene,
    point: Point,
) -> Vec<String> {
    let mut actions = Vec::new();
    for ev in [
        PointerEvent::Move(point),
        PointerEvent::Down(point),
        PointerEvent::Up(point),
    ] {
        let emitted = input.handle_pointer(ev, &scene.interactive_nodes);
        for ui_ev in emitted {
            if let UiEvent::Activated(node_id) = ui_ev
                && let Some(key) = scene.key_for_node(node_id)
            {
                let owned = key.to_owned();
                let _ = state.handle_action(&owned);
                actions.push(owned);
            }
        }
    }
    actions
}

#[test]
fn settings_inspector_scene_layout_hit_testing_and_all_themes_zero_nan_or_negative() {
    let state = SettingsInspectorState::new();
    let input = InputState::new();
    let themes = [
        FluentTheme::light(),
        FluentTheme::dark(),
        FluentTheme::high_contrast(),
    ];
    let viewports = [
        Size::new(1280.0, 800.0),
        Size::new(960.0, 680.0),
        Size::new(640.0, 620.0),
    ];

    for theme in &themes {
        for &viewport in &viewports {
            let scene = build(&state, viewport, theme, &input);
            assert_commands_well_formed(&scene.commands);
            assert!(scene.accessibility.verify_tree_integrity().is_ok());

            // All primary controls have valid non-empty rects.
            for key in [
                KEY_SETTINGS_BREADCRUMB,
                KEY_SETTINGS_SPLIT,
                KEY_SETTINGS_DISPLAY_EXPANDER,
                KEY_SETTINGS_INSPECTOR_EXPANDER,
                KEY_SETTINGS_SCALE_SLIDER,
                KEY_SETTINGS_SCALE_NUMBER_BOX,
                KEY_SETTINGS_FONT_SLIDER,
                KEY_SETTINGS_FONT_NUMBER_BOX,
                KEY_SETTINGS_UNDO_BTN,
                KEY_SETTINGS_REDO_BTN,
                KEY_SETTINGS_UNDO_BADGE,
                KEY_SETTINGS_STATUS_BADGE,
                KEY_SETTINGS_LOCKED_TARGET,
            ] {
                let rect = scene.rect_by_key(key);
                assert!(rect.is_some(), "missing rect for key {key}");
                if let Some(r) = rect {
                    assert!(
                        r.width > 0.0 && r.height > 0.0,
                        "degenerate rect for {key}: {r:?}"
                    );
                }
            }

            // SplitPane panes and divider have zero overlap and exact partition.
            let split = scene.split_pane_by_key(KEY_SETTINGS_SPLIT);
            assert!(split.is_some());
            if let Some(m) = split {
                assert!(m.primary_rect.intersect(m.divider_rect).is_none());
                assert!(m.divider_rect.intersect(m.secondary_rect).is_none());
                assert!(m.primary_rect.intersect(m.secondary_rect).is_none());
                assert!(
                    (m.primary_rect.width + m.divider_rect.width + m.secondary_rect.width
                        - m.bounds.width)
                        .abs()
                        < 1.0
                );
            }
        }
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn settings_inspector_keyboard_and_pointer_interaction_flow() {
    let mut state = SettingsInspectorState::new();
    let mut input = InputState::new();
    let theme = FluentTheme::dark();
    let viewport = Size::new(1120.0, 760.0);

    // Initial InfoBadge shows 0 unsaved changes (Informational).
    assert_eq!(state.undo_badge().display_text().as_deref(), Some("0"));
    assert_eq!(
        state.undo_badge().severity,
        InfoBadgeSeverity::Informational
    );

    // 1. Navigate BreadcrumbBar via pointer click on "Display" (visible index 1).
    let scene = build(&state, viewport, &theme, &input);
    let crumb_rect = scene
        .rect_by_key(&format!("{KEY_SETTINGS_BREADCRUMB}::item::1"))
        .unwrap_or_else(|| unreachable!("breadcrumb item 1 must exist"));
    let _ = simulate_click(&mut state, &mut input, &scene, crumb_rect.center());
    assert_eq!(state.breadcrumb.path_string(" > "), "System > Display");
    assert_eq!(state.undo_badge().display_text().as_deref(), Some("1"));
    assert_eq!(state.undo_badge().severity, InfoBadgeSeverity::Attention);

    // 2. Toggle SettingsExpander via pointer click, then collapse via keyboard Space, then re-expand via Enter.
    let scene = build(&state, viewport, &theme, &input);
    let exp_hdr_rect = scene
        .rect_by_key(&format!("{KEY_SETTINGS_DISPLAY_EXPANDER}::header"))
        .unwrap_or_else(|| unreachable!("expander header must exist"));
    let _ = simulate_click(&mut state, &mut input, &scene, exp_hdr_rect.center());
    assert!(state.display_expander.is_expanded());

    let scene = build(&state, viewport, &theme, &input);
    let exp_hdr_id = scene
        .node_by_key(&format!("{KEY_SETTINGS_DISPLAY_EXPANDER}::header"))
        .unwrap_or_else(|| unreachable!("expander header node id must exist"));
    input.set_focused(Some(exp_hdr_id));
    for key in [KeyEvent::Space, KeyEvent::Enter] {
        let events = input.handle_key(key, &scene.interactive_nodes);
        for ev in events {
            if let UiEvent::Activated(id) = ev
                && let Some(k) = scene.key_for_node(id)
            {
                assert!(state.handle_action(k));
            }
        }
    }
    assert!(state.display_expander.is_expanded());

    // Clicking nested child SettingsCard pushes deeper segment onto BreadcrumbBar.
    let scene = build(&state, viewport, &theme, &input);
    let hdr_card_rect = scene
        .rect_by_key(&format!("{KEY_SETTINGS_DISPLAY_EXPANDER}::item::hdr"))
        .unwrap_or_else(|| unreachable!("expanded child card 'hdr' must exist"));
    let _ = simulate_click(&mut state, &mut input, &scene, hdr_card_rect.center());
    assert_eq!(
        state.breadcrumb.path_string(" > "),
        "System > Display > HDR & Wide Color"
    );

    // 3. Synchronized Slider & NumberBox: keyboard Right on Slider, spin '+' on NumberBox,
    //    pointer scrub on Slider track, and invalid text rollback on NumberBox.
    let scene = build(&state, viewport, &theme, &input);
    assert!(state.handle_navigation_key(
        KEY_SETTINGS_SCALE_SLIDER,
        KeyEvent::Right(Modifiers::NONE),
        Some(&scene),
    ));
    assert!((state.ui_scale_slider.value() - 105.0).abs() < 1e-9);
    assert!((state.ui_scale_box.value() - 105.0).abs() < 1e-9);
    assert_eq!(state.ui_scale_box.text(), "105");

    let scene = build(&state, viewport, &theme, &input);
    let inc_rect = scene
        .rect_by_key(&format!("{KEY_SETTINGS_SCALE_NUMBER_BOX}::inc"))
        .unwrap_or_else(|| unreachable!("number box inc button must exist"));
    let _ = simulate_click(&mut state, &mut input, &scene, inc_rect.center());
    assert!((state.ui_scale_slider.value() - 110.0).abs() < 1e-9);
    assert!((state.ui_scale_box.value() - 110.0).abs() < 1e-9);

    // Pointer drag scrub on Font Size Slider track toward right end -> max (24 pt).
    let scene = build(&state, viewport, &theme, &input);
    let font_track = scene
        .slider_by_key(KEY_SETTINGS_FONT_SLIDER)
        .unwrap_or_else(|| unreachable!("font slider metrics must exist"))
        .track_rect;
    assert!(state.handle_pointer(PointerEvent::Down(font_track.center()), &scene));
    assert!(state.handle_pointer(
        PointerEvent::Move(Point::new(font_track.right(), font_track.center().y)),
        &scene,
    ));
    assert!(state.handle_pointer(
        PointerEvent::Up(Point::new(font_track.right(), font_track.center().y)),
        &scene,
    ));
    assert!((state.font_size_slider.value() - 24.0).abs() < 1e-9);
    assert!((state.font_size_box.value() - 24.0).abs() < 1e-9);

    // Invalid NumberBox commit rolls back cleanly without desyncing Slider.
    assert!(!state.commit_ui_scale_text("not-a-number"));
    assert!((state.ui_scale_box.value() - 110.0).abs() < 1e-9);
    assert!((state.ui_scale_slider.value() - 110.0).abs() < 1e-9);
    assert!(state.commit_ui_scale_text("999"));
    assert!((state.ui_scale_box.value() - 200.0).abs() < 1e-9);
    assert!((state.ui_scale_slider.value() - 200.0).abs() < 1e-9);

    // 4. SplitPane resize via keyboard nudge and pointer drag with min/max clamping.
    let scene = build(&state, viewport, &theme, &input);
    let ratio_before = state.split_pane.ratio();
    assert!(state.handle_navigation_key(
        &format!("{KEY_SETTINGS_SPLIT}::divider"),
        KeyEvent::Left(Modifiers::NONE),
        Some(&scene),
    ));
    assert!(state.split_pane.ratio() < ratio_before);

    let scene = build(&state, viewport, &theme, &input);
    let split_m = scene
        .split_pane_by_key(KEY_SETTINGS_SPLIT)
        .unwrap_or_else(|| unreachable!("split pane metrics must exist"));
    let drag_target = Point::new(
        split_m.bounds.right() - 10.0,
        split_m.divider_rect.center().y,
    );
    assert!(state.handle_pointer(PointerEvent::Down(split_m.divider_rect.center()), &scene));
    assert!(state.handle_pointer(PointerEvent::Move(drag_target), &scene));
    assert!(state.handle_pointer(PointerEvent::Up(drag_target), &scene));
    let scene_after = build(&state, viewport, &theme, &input);
    let split_after = scene_after
        .split_pane_by_key(KEY_SETTINGS_SPLIT)
        .unwrap_or_else(|| unreachable!("split pane metrics after drag must exist"));
    assert!(split_after.secondary_rect.width >= 219.0);
    assert!(
        split_after
            .primary_rect
            .intersect(split_after.divider_rect)
            .is_none()
    );
    assert!(
        split_after
            .divider_rect
            .intersect(split_after.secondary_rect)
            .is_none()
    );

    // 5. Undo depth >= 4 elevates InfoBadge severity to Caution.
    assert!(state.undo_stack.undo_len() >= 4);
    assert_eq!(state.undo_badge().severity, InfoBadgeSeverity::Caution);
}

#[test]
fn settings_inspector_undo_redo_ctrl_z_ctrl_y_round_trip() {
    let mut state = SettingsInspectorState::new();
    let input = InputState::new();
    let theme = FluentTheme::light();
    let viewport = Size::new(1100.0, 740.0);

    let snap0 = state.snapshot();

    // Step 1: Toggle Display expander open.
    assert!(state.handle_action(&format!("{KEY_SETTINGS_DISPLAY_EXPANDER}::header")));
    let snap1 = state.snapshot();
    assert!(snap1.display_expanded);

    // Step 2: Adjust UI Scale to 135%.
    assert!(state.set_ui_scale(135.0));
    let snap2 = state.snapshot();
    assert!((snap2.ui_scale - 135.0).abs() < 1e-9);
    assert!((state.ui_scale_box.value() - 135.0).abs() < 1e-9);

    // Step 3: Adjust Base Font Size to 18 pt.
    assert!(state.set_font_size(18.0));
    let snap3 = state.snapshot();

    // Step 4: Navigate BreadcrumbBar to index 0 ("System").
    assert!(state.handle_action(&format!("{KEY_SETTINGS_BREADCRUMB}::item::0")));
    let snap4 = state.snapshot();
    assert_eq!(state.breadcrumb.items().len(), 1);

    // Step 5: Nudge SplitPane divider right.
    let scene = build(&state, viewport, &theme, &input);
    assert!(state.handle_navigation_key(
        &format!("{KEY_SETTINGS_SPLIT}::divider"),
        KeyEvent::Right(Modifiers::NONE),
        Some(&scene),
    ));
    let snap5 = state.snapshot();
    assert_eq!(state.undo_stack.undo_len(), 5);

    // Ctrl+Z unwinds every step to exact prior snapshot!
    let ctrl_z = KeyEvent::Shortcut(KeyChord::ctrl(KeyCode::char('z')));
    let ctrl_y = KeyEvent::Shortcut(KeyChord::ctrl(KeyCode::char('y')));

    for expected in [&snap4, &snap3, &snap2, &snap1, &snap0] {
        assert!(state.handle_global_key(ctrl_z));
        assert_eq!(&state.snapshot(), expected);
    }
    assert!(!state.undo_stack.can_undo());
    assert_eq!(state.undo_stack.redo_len(), 5);
    assert!(!state.handle_global_key(ctrl_z));

    // Ctrl+Y replays every step back to exact final snapshot!
    for expected in [&snap1, &snap2, &snap3, &snap4, &snap5] {
        assert!(state.handle_global_key(ctrl_y));
        assert_eq!(&state.snapshot(), expected);
    }
    assert!(!state.undo_stack.can_redo());
    assert_eq!(state.undo_stack.undo_len(), 5);
}

#[test]
fn settings_inspector_drag_drop_reorder_and_invalid_target_rejection() {
    let mut state = SettingsInspectorState::new();
    let input = InputState::new();
    let theme = FluentTheme::dark();
    let viewport = Size::new(1120.0, 760.0);

    let initial_ids: Vec<String> = state.pinned_items.iter().map(|i| i.id.clone()).collect();
    assert_eq!(initial_ids, vec!["scale", "font", "hdr"]);

    // 1. Valid drag-and-drop reorder: drag slot #2 ("hdr") onto slot #0 ("scale").
    let scene = build(&state, viewport, &theme, &input);
    let src_rect = scene
        .rect_by_key(&format!("{KEY_SETTINGS_PINNED_PREFIX}2"))
        .unwrap_or_else(|| unreachable!("pinned slot 2 must exist"));
    let dst_rect = scene
        .rect_by_key(&format!("{KEY_SETTINGS_PINNED_PREFIX}0"))
        .unwrap_or_else(|| unreachable!("pinned slot 0 must exist"));

    assert!(state.handle_pointer(PointerEvent::Down(src_rect.center()), &scene));
    assert_eq!(state.drag_drop.phase(), DragPhase::PendingThreshold);

    // Small 2 DIP jitter stays PendingThreshold.
    assert!(state.handle_pointer(
        PointerEvent::Move(src_rect.center().offset(2.0, 0.0)),
        &scene
    ));
    assert_eq!(state.drag_drop.phase(), DragPhase::PendingThreshold);

    // Dragging onto slot #0 activates drag and negotiates DragEffect::Move.
    assert!(state.handle_pointer(PointerEvent::Move(dst_rect.center()), &scene));
    assert_eq!(state.drag_drop.phase(), DragPhase::Active);
    assert_eq!(state.drag_drop.current_effect(), DragEffect::Move);

    // Release commits reorder and pushes undo step.
    assert!(state.handle_pointer(PointerEvent::Up(dst_rect.center()), &scene));
    assert_eq!(state.drag_drop.phase(), DragPhase::Dropped);
    assert!(!state.last_drop_rejected);
    let reordered: Vec<String> = state.pinned_items.iter().map(|i| i.id.clone()).collect();
    assert_eq!(reordered, vec!["hdr", "scale", "font"]);

    // Undo restores exact original order.
    assert!(state.handle_global_key(KeyEvent::Shortcut(KeyChord::ctrl(KeyCode::char('z')))));
    let undone: Vec<String> = state.pinned_items.iter().map(|i| i.id.clone()).collect();
    assert_eq!(undone, vec!["scale", "font", "hdr"]);

    // 2. Invalid target rejection: drag slot #0 onto Locked Policy Zone.
    let scene = build(&state, viewport, &theme, &input);
    let slot0_rect = scene
        .rect_by_key(&format!("{KEY_SETTINGS_PINNED_PREFIX}0"))
        .unwrap_or_else(|| unreachable!("pinned slot 0 must exist"));
    let locked_rect = scene
        .rect_by_key(KEY_SETTINGS_LOCKED_TARGET)
        .unwrap_or_else(|| unreachable!("locked policy zone must exist"));

    assert!(state.handle_pointer(PointerEvent::Down(slot0_rect.center()), &scene));
    assert!(state.handle_pointer(PointerEvent::Move(locked_rect.center()), &scene));
    assert_eq!(state.drag_drop.phase(), DragPhase::Active);
    assert_eq!(state.drag_drop.current_effect(), DragEffect::None);
    assert!(state.handle_pointer(PointerEvent::Up(locked_rect.center()), &scene));
    assert_eq!(state.drag_drop.phase(), DragPhase::Cancelled);
    assert!(state.last_drop_rejected);
    assert_eq!(state.status_badge().severity, InfoBadgeSeverity::Critical);
    assert_eq!(
        state
            .pinned_items
            .iter()
            .map(|i| i.id.as_str())
            .collect::<Vec<_>>(),
        vec!["scale", "font", "hdr"]
    );

    // Status badge in scene now exposes Critical Alert with Assertive live region.
    let alert_scene = build(&state, viewport, &theme, &input);
    let alert_nodes = alert_scene
        .accessibility
        .nodes_by_role(AccessibleRole::Alert);
    assert!(
        alert_nodes
            .iter()
            .any(|n| n.live_region == LiveRegion::Assertive),
        "rejected drop must surface Assertive Alert InfoBadge"
    );

    // 3. Escape cancels an active drag cleanly.
    assert!(state.handle_pointer(PointerEvent::Down(slot0_rect.center()), &alert_scene));
    assert!(state.handle_pointer(
        PointerEvent::Move(dst_rect.center().offset(0.0, 20.0)),
        &alert_scene
    ));
    assert_eq!(state.drag_drop.phase(), DragPhase::Active);
    assert!(state.handle_global_key(KeyEvent::Escape));
    assert_eq!(state.drag_drop.phase(), DragPhase::Cancelled);
}
