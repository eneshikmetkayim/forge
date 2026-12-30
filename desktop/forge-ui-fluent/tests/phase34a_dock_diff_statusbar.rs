//! Comprehensive integration tests for Phase 34A Fluent 2 IDE/App Shell controls:
//! multi-pane tiling [`DockLayout`], `O(visible)` LCS [`DiffViewerState`], multi-segment
//! [`StatusBarState`], and viewport-clamped nested [`ContextMenuState`].
//!
//! Verifies Light, Dark, and High-Contrast themes, UIA accessibility tree integrity,
//! 10,000-line `O(visible)` diff slicing and bounded memory protection, dock split/dock/
//! collapse/ratio-clamp/JSON persistence, and viewport-clamped context menu geometry.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use forge_ui_core::{
    AccessibleRole, DrawCommand, Edges, EstimatedTextMeasurer, InputState, KeyEvent, Length,
    LiveRegion, Modifiers, Rect, Size,
};
use forge_ui_fluent::{
    ContextMenuItem, ContextMenuOutcome, ContextMenuState, DOCK_MAX_RATIO, DOCK_MIN_RATIO,
    DiffRowKind, DiffViewMode, DiffViewerState, DockAxis, DockLayout, DockNode, DockTab, DockZone,
    FluentTheme, SplitBranch, StatusBarAlignment, StatusBarItem, StatusBarSeverity, StatusBarState,
    Widget, build_scene, compute_line_diff, compute_line_diff_bounded,
};

fn assert_commands_well_formed(commands: &[DrawCommand]) {
    let mut clip_depth = 0_usize;
    for cmd in commands {
        match cmd {
            DrawCommand::Clear(c) => {
                assert!(
                    c.r.is_finite()
                        && c.g.is_finite()
                        && c.b.is_finite()
                        && c.a.is_finite()
                        && (0.0..=1.0).contains(&c.r)
                        && (0.0..=1.0).contains(&c.g)
                        && (0.0..=1.0).contains(&c.b)
                        && (0.0..=1.0).contains(&c.a),
                    "invalid clear color: {c:?}"
                );
            }
            DrawCommand::FillRoundedRect {
                rect,
                radius,
                color,
            } => {
                assert!(rect.x.is_finite() && rect.y.is_finite());
                assert!(rect.width.is_finite() && rect.width >= 0.0);
                assert!(rect.height.is_finite() && rect.height >= 0.0);
                assert!(radius.x.is_finite() && radius.x >= 0.0);
                assert!(radius.y.is_finite() && radius.y >= 0.0);
                assert!(
                    color.r.is_finite()
                        && color.g.is_finite()
                        && color.b.is_finite()
                        && color.a.is_finite()
                );
            }
            DrawCommand::StrokeRoundedRect {
                rect,
                radius,
                stroke_width,
                color,
            } => {
                assert!(rect.x.is_finite() && rect.y.is_finite());
                assert!(rect.width.is_finite() && rect.width >= 0.0);
                assert!(rect.height.is_finite() && rect.height >= 0.0);
                assert!(radius.x.is_finite() && radius.x >= 0.0);
                assert!(radius.y.is_finite() && radius.y >= 0.0);
                assert!(stroke_width.is_finite() && *stroke_width >= 0.0);
                assert!(
                    color.r.is_finite()
                        && color.g.is_finite()
                        && color.b.is_finite()
                        && color.a.is_finite()
                );
            }
            DrawCommand::DrawText { rect, color, .. } => {
                assert!(rect.x.is_finite() && rect.y.is_finite());
                assert!(rect.width.is_finite() && rect.width >= 0.0);
                assert!(rect.height.is_finite() && rect.height >= 0.0);
                assert!(
                    color.r.is_finite()
                        && color.g.is_finite()
                        && color.b.is_finite()
                        && color.a.is_finite()
                );
            }
            DrawCommand::DrawLine {
                from,
                to,
                stroke_width,
                color,
            } => {
                assert!(from.x.is_finite() && from.y.is_finite());
                assert!(to.x.is_finite() && to.y.is_finite());
                assert!(stroke_width.is_finite() && *stroke_width >= 0.0);
                assert!(
                    color.r.is_finite()
                        && color.g.is_finite()
                        && color.b.is_finite()
                        && color.a.is_finite()
                );
            }
            DrawCommand::PushClip(rect) => {
                assert!(rect.x.is_finite() && rect.y.is_finite());
                assert!(rect.width.is_finite() && rect.width >= 0.0);
                assert!(rect.height.is_finite() && rect.height >= 0.0);
                clip_depth += 1;
            }
            DrawCommand::PopClip => {
                assert!(clip_depth > 0, "unbalanced PopClip");
                clip_depth -= 1;
            }
        }
    }
    assert_eq!(clip_depth, 0, "unclosed PushClip commands");
}

#[test]
fn phase34a_dock_layout_split_dock_collapse_ratio_nan_safety_and_json_roundtrip()
-> Result<(), Box<dyn std::error::Error>> {
    let mut dock = DockLayout::new(
        "pane_1",
        vec![
            DockTab::new("main", "main.rs").closable(false),
            DockTab::new("notes", "notes.md").modified(true),
        ],
    );

    let right = dock
        .split_pane(
            "pane_1",
            DockAxis::Horizontal,
            DockTab::new("diff", "diff.rs"),
        )
        .ok_or("horizontal split failed")?;
    let bottom = dock
        .split_pane(
            &right,
            DockAxis::Vertical,
            DockTab::new("term", "Terminal \"1\""),
        )
        .ok_or("vertical split failed")?;
    assert_eq!(dock.pane_count(), 3);

    // Ratio clamping to 0.1..=0.9 and NaN/Inf rejection.
    assert!(!dock.set_split_ratio(&[], f32::NAN));
    assert!(!dock.set_split_ratio(&[], f32::INFINITY));
    assert!(dock.set_split_ratio(&[], 0.99));
    assert!(dock.set_split_ratio(&[SplitBranch::Second], -0.5));
    let bounds = Rect::new(0.0, 0.0, 1000.0, 600.0);
    let geom = dock.compute_layout(bounds, 100.0, 6.0);
    assert_eq!(geom.panes.len(), 3);
    assert_eq!(geom.dividers.len(), 2);
    assert!((geom.dividers[0].ratio - DOCK_MAX_RATIO).abs() < 1e-5);
    assert!((geom.dividers[1].ratio - DOCK_MIN_RATIO).abs() < 1e-5);

    // Zero overlap & strict containment within bounds.
    for (i, a) in geom.panes.iter().enumerate() {
        assert!(a.rect.left() >= bounds.left() - 1e-3);
        assert!(a.rect.top() >= bounds.top() - 1e-3);
        assert!(a.rect.right() <= bounds.right() + 1e-3);
        assert!(a.rect.bottom() <= bounds.bottom() + 1e-3);
        for b in geom.panes.iter().skip(i + 1) {
            assert!(
                a.rect.intersect(b.rect).is_none(),
                "panes overlapped: {a:?} vs {b:?}"
            );
        }
    }

    // NaN & zero-size bounds protection.
    assert_eq!(
        dock.compute_pane_rects(Rect::new(0.0, 0.0, 0.0, 500.0), 100.0, 6.0)
            .len(),
        0
    );
    assert_eq!(
        dock.compute_pane_rects(
            Rect::new(f32::NAN, f32::INFINITY, f32::NAN, 100.0),
            f32::NAN,
            f32::NAN
        )
        .len(),
        0
    );

    // Deterministic JSON persistence round-trip (including escaped quotes).
    let json = dock.to_json();
    let restored = DockLayout::from_json(&json)?;
    assert_eq!(restored, dock);
    assert_eq!(restored.to_json(), json);
    assert!(DockLayout::from_json("{invalid").is_err());

    // Dock tab across panes with all DockZones and automatic empty-branch collapse.
    assert!(dock.dock_tab("notes", &right, DockZone::Left));
    assert_eq!(dock.pane_count(), 4);
    assert!(dock.dock_tab("term", "pane_1", DockZone::Center));
    assert_eq!(dock.pane_count(), 3);
    assert!(dock.find_pane(&bottom).is_none());

    // Focus cycling visits every pane and wraps cleanly.
    let start_focus = dock.focused_pane().map(str::to_owned);
    let mut visited = Vec::new();
    for _ in 0..dock.pane_count() {
        visited.push(dock.focus_next_pane().map(str::to_owned));
    }
    assert_eq!(visited.last().cloned().flatten(), start_focus);

    // Closing tabs collapses empty split branches back to a single root pane.
    let ids = dock.pane_ids();
    for pid in ids {
        if pid == "pane_1" {
            continue;
        }
        if let Some(DockNode::Pane { tabs, .. }) = dock.find_pane(&pid).cloned() {
            for tab in tabs {
                assert!(dock.close_tab(&pid, &tab.id));
            }
        }
    }
    assert_eq!(dock.pane_count(), 1);
    assert!(matches!(dock.root, Some(DockNode::Pane { .. })));
    Ok(())
}

#[test]
fn phase34a_diff_viewer_10k_lines_o_visible_slicing_and_hunk_navigation() -> Result<(), &'static str>
{
    use core::fmt::Write as _;

    let mut before = String::with_capacity(260_000);
    let mut after = String::with_capacity(260_000);
    for i in 0..10_000_usize {
        let _ = writeln!(before, "fn line_{i:05}() {{ return {i}; }}");
        if i % 400 == 77 {
            let _ = writeln!(after, "fn line_{i:05}() {{ return {}; }}", i + 1);
            let _ = writeln!(after, "// extra comment after {i:05}");
        } else {
            let _ = writeln!(after, "fn line_{i:05}() {{ return {i}; }}");
        }
    }

    let mut viewer = DiffViewerState::new("engine.rs", &before, &after);
    assert!(!viewer.document.truncated);
    assert_eq!(viewer.document.stats.hunk_count, 25);
    assert_eq!(viewer.document.stats.unchanged, 9_975);
    assert_eq!(viewer.document.stats.removed, 25);
    assert_eq!(viewer.document.stats.added, 50);

    // Strictly O(visible) slicing at deep offset.
    let slice = viewer.visible_rows(120_000.0, 260.0, 20.0);
    assert!(!slice.is_empty() && slice.len() <= 16);

    // Verify scene emission also renders strictly O(visible) rows (not 10,000!).
    let widget = Widget::diff_viewer(&viewer)
        .width(Length::Fill)
        .height(Length::Fixed(260.0))
        .key("diff_10k");
    let scene = build_scene(
        &widget,
        Size::new(960.0, 400.0),
        &FluentTheme::dark(),
        &InputState::new(),
        &EstimatedTextMeasurer,
    );
    assert_commands_well_formed(&scene.commands);
    assert!(scene.accessibility.verify_tree_integrity().is_ok());
    let metrics = scene.diff_viewer_by_key("diff_10k").ok_or("diff metrics")?;
    assert_eq!(metrics.total_rows, viewer.document.row_count());
    assert!(metrics.rendered_rows <= 16);
    assert!(scene.commands.len() < 300);

    // Hunk navigation & Unified toggle.
    assert_eq!(viewer.active_hunk, Some(0));
    assert_eq!(viewer.next_hunk(), Some(1));
    assert_eq!(viewer.prev_hunk(), Some(0));
    assert_eq!(viewer.prev_hunk(), Some(24));
    assert_eq!(viewer.toggle_mode(), DiffViewMode::Unified);

    // Bounded memory cap test.
    let small_cap = compute_line_diff_bounded(&before, &after, 50);
    assert!(small_cap.truncated);
    assert!(small_cap.row_count() <= 100);

    // Exact line diff classification sanity check.
    let exact = compute_line_diff("a\nb\nc\nd", "a\nB\nd\ne");
    assert!(exact.rows.iter().any(|r| r.kind == DiffRowKind::Unchanged));
    assert!(exact.rows.iter().any(|r| r.kind == DiffRowKind::Modified));
    assert!(exact.rows.iter().any(|r| r.kind == DiffRowKind::Removed));
    assert!(exact.rows.iter().any(|r| r.kind == DiffRowKind::Added));
    Ok(())
}

#[test]
fn phase34a_context_menu_viewport_clamping_all_corners_and_keyboard_navigation() {
    let mut menu = ContextMenuState::new(vec![
        ContextMenuItem::action("copy", "Copy").shortcut("Ctrl+C"),
        ContextMenuItem::separator(),
        ContextMenuItem::action("locked", "Disabled Action").enabled(false),
        ContextMenuItem::submenu(
            "format",
            "Format Document",
            vec![
                ContextMenuItem::action("fmt.rust", "Rustfmt"),
                ContextMenuItem::separator(),
                ContextMenuItem::action("fmt.disabled", "Locked").enabled(false),
                ContextMenuItem::action("fmt.json", "Pretty JSON"),
            ],
        ),
    ]);

    let viewports = [(1024.0_f32, 768.0_f32), (320.0, 240.0)];
    for (viewport_w, viewport_h) in viewports {
        for (anchor_x, anchor_y) in [
            (0.0, 0.0),
            (viewport_w - 2.0, 2.0),
            (2.0, viewport_h - 2.0),
            (viewport_w - 2.0, viewport_h - 2.0),
            (viewport_w + 500.0, viewport_h + 500.0),
            (-50.0, -50.0),
            (f32::NAN, f32::INFINITY),
        ] {
            menu.open_at(anchor_x, anchor_y, viewport_w, viewport_h);
            assert!(menu.is_open());
            assert!(
                menu.popup_rect.x >= 0.0,
                "x < 0 for ({anchor_x},{anchor_y}) in {viewport_w}x{viewport_h}"
            );
            assert!(
                menu.popup_rect.y >= 0.0,
                "y < 0 for ({anchor_x},{anchor_y}) in {viewport_w}x{viewport_h}"
            );
            assert!(
                menu.popup_rect.right() <= viewport_w + 0.5,
                "right clipped for ({anchor_x},{anchor_y}) in {viewport_w}x{viewport_h}: {:?}",
                menu.popup_rect
            );
            assert!(
                menu.popup_rect.bottom() <= viewport_h + 0.5,
                "bottom clipped for ({anchor_x},{anchor_y}) in {viewport_w}x{viewport_h}: {:?}",
                menu.popup_rect
            );
        }
    }

    // Open near bottom-right corner and open nested submenu: BOTH panels stay inside 1024x768.
    menu.open_at(1015.0, 760.0, 1024.0, 768.0);
    assert_eq!(
        menu.handle_key(KeyEvent::Down(Modifiers::NONE)),
        ContextMenuOutcome::Navigated(3)
    );
    assert_eq!(
        menu.handle_key(KeyEvent::Right(Modifiers::NONE)),
        ContextMenuOutcome::SubmenuOpened(String::from("format"))
    );
    let panels = menu.open_panels();
    assert_eq!(panels.len(), 2);
    for panel in &panels {
        assert!(panel.rect.x >= 0.0 && panel.rect.right() <= 1024.0 + 0.5);
        assert!(panel.rect.y >= 0.0 && panel.rect.bottom() <= 768.0 + 0.5);
    }

    // Down inside submenu skips separator + disabled -> lands on fmt.json (3).
    assert_eq!(
        menu.handle_key(KeyEvent::Down(Modifiers::NONE)),
        ContextMenuOutcome::Navigated(3)
    );
    // Left closes submenu; Right re-opens; Escape dismisses entire menu.
    assert_eq!(
        menu.handle_key(KeyEvent::Left(Modifiers::NONE)),
        ContextMenuOutcome::SubmenuClosed
    );
    assert_eq!(
        menu.handle_key(KeyEvent::Escape),
        ContextMenuOutcome::Dismissed
    );
    assert!(!menu.is_open());
}

#[test]
fn phase34a_all_controls_render_cleanly_across_light_dark_and_high_contrast_with_valid_uia()
-> Result<(), &'static str> {
    let mut dock = DockLayout::new("pane_1", vec![DockTab::new("a", "main.rs")]);
    let _ = dock.split_pane("pane_1", DockAxis::Horizontal, DockTab::new("b", "diff.rs"));

    let diff = DiffViewerState::new(
        "main.rs",
        "let x = 1;\nlet y = 2;",
        "let x = 1;\nlet y = 3;",
    )
    .with_mode(DiffViewMode::Unified);

    let status = StatusBarState::new(vec![
        StatusBarItem::new("branch", "main")
            .alignment(StatusBarAlignment::Left)
            .severity(StatusBarSeverity::Info)
            .clickable(true),
        StatusBarItem::new("warn", "1 Warning")
            .alignment(StatusBarAlignment::Center)
            .severity(StatusBarSeverity::Warning)
            .clickable(true),
        StatusBarItem::new("err", "0 Errors")
            .alignment(StatusBarAlignment::Right)
            .severity(StatusBarSeverity::Error),
    ]);

    let mut ctx_menu = ContextMenuState::new(vec![
        ContextMenuItem::action("cut", "Cut").shortcut("Ctrl+X"),
        ContextMenuItem::submenu(
            "more",
            "More",
            vec![ContextMenuItem::action("inspect", "Inspect")],
        ),
    ]);
    ctx_menu.open_at(940.0, 600.0, 960.0, 620.0);
    let _ = ctx_menu.handle_key(KeyEvent::Down(Modifiers::NONE));
    let _ = ctx_menu.handle_key(KeyEvent::Right(Modifiers::NONE));

    let root = Widget::overlay(vec![
        Widget::column(vec![
            Widget::dock_layout(&dock)
                .width(Length::Fill)
                .height(Length::Fixed(220.0))
                .key("dock"),
            Widget::diff_viewer(&diff)
                .width(Length::Fill)
                .height(Length::Fixed(220.0))
                .key("diff"),
            Widget::spacer(),
            Widget::status_bar(&status).key("status"),
        ])
        .padding(Edges::all(8.0))
        .gap(8.0),
        Widget::context_menu(&ctx_menu).key("ctx"),
    ]);

    for theme in [
        FluentTheme::light(),
        FluentTheme::dark(),
        FluentTheme::high_contrast(),
    ] {
        let scene = build_scene(
            &root,
            Size::new(960.0, 620.0),
            &theme,
            &InputState::new(),
            &EstimatedTextMeasurer,
        );
        assert_commands_well_formed(&scene.commands);
        assert!(scene.accessibility.verify_tree_integrity().is_ok());

        assert!(scene.dock_layout_by_key("dock").is_some());
        assert!(scene.diff_viewer_by_key("diff").is_some());
        assert!(scene.status_bar_by_key("status").is_some());
        let cm = scene.context_menu_by_key("ctx").ok_or("ctx metrics")?;
        assert!(cm.open && cm.panel_rects.len() == 2);

        assert!(scene.accessibility.has_role(AccessibleRole::Tab));
        assert!(scene.accessibility.has_role(AccessibleRole::TabItem));
        assert!(scene.accessibility.has_role(AccessibleRole::Splitter));
        assert!(scene.accessibility.has_role(AccessibleRole::List));
        assert!(scene.accessibility.has_role(AccessibleRole::ListItem));
        assert!(scene.accessibility.has_role(AccessibleRole::Status));
        assert!(scene.accessibility.has_role(AccessibleRole::Button));
        assert!(scene.accessibility.has_role(AccessibleRole::Menu));
        assert!(scene.accessibility.has_role(AccessibleRole::MenuItem));

        let status_nodes = scene.accessibility.nodes_by_role(AccessibleRole::Status);
        assert!(
            status_nodes
                .iter()
                .any(|n| n.live_region == LiveRegion::Polite
                    && n.value.as_deref().is_some_and(|v| v.contains("main")))
        );
    }
    Ok(())
}
