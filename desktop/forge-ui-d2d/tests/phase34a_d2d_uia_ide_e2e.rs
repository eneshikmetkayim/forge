//! End-to-end `forge-ui-d2d` + `forge-ui-accessibility` bridge tests for Phase 34A
//! Fluent 2 IDE/App Shell controls (`DockLayout`, `DiffViewer`, `StatusBar`, and
//! viewport-clamped `ContextMenu`), verifying `Direct2D` primitive translation safety,
//! UIA control-type mapping, live accessibility announcements, and 10k-line `O(visible)`
//! diff rendering across Light, Dark, and High-Contrast themes.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use forge_ui_accessibility::{
    AccessibilityEvent, AccessibilitySession, role_to_uia_control_type_id,
};
use forge_ui_core::{
    AccessibleRole, Edges, EstimatedTextMeasurer, InputState, KeyEvent, Length, LiveRegion,
    Modifiers, Size,
};
use forge_ui_d2d::{commands_to_primitives, primitives_are_well_formed};
use forge_ui_fluent::{
    ContextMenuItem, ContextMenuState, DiffViewMode, DiffViewerState, DockAxis, DockLayout,
    DockTab, FluentTheme, StatusBarAlignment, StatusBarItem, StatusBarSeverity, StatusBarState,
    Widget, build_scene,
};

#[test]
#[allow(clippy::too_many_lines)]
fn phase34a_d2d_primitives_and_uia_session_verify_ide_shell_across_all_themes()
-> Result<(), &'static str> {
    use core::fmt::Write as _;

    assert_eq!(role_to_uia_control_type_id(AccessibleRole::Tab), 50018);
    assert_eq!(role_to_uia_control_type_id(AccessibleRole::TabItem), 50019);
    assert_eq!(role_to_uia_control_type_id(AccessibleRole::Splitter), 50027);
    assert_eq!(role_to_uia_control_type_id(AccessibleRole::Status), 50020);
    assert_eq!(role_to_uia_control_type_id(AccessibleRole::Menu), 50009);
    assert_eq!(role_to_uia_control_type_id(AccessibleRole::MenuItem), 50011);

    let mut dock = DockLayout::new(
        "pane_1",
        vec![
            DockTab::new("main.rs", "main.rs").closable(false),
            DockTab::new("lib.rs", "lib.rs").modified(true),
        ],
    );
    let right = dock
        .split_pane(
            "pane_1",
            DockAxis::Horizontal,
            DockTab::new("diff.patch", "diff.patch"),
        )
        .ok_or("split horizontal")?;
    let _ = dock.split_pane(
        &right,
        DockAxis::Vertical,
        DockTab::new("terminal", "Terminal"),
    );

    let mut before = String::with_capacity(180_000);
    let mut after = String::with_capacity(180_000);
    for i in 0..10_000_usize {
        let _ = writeln!(before, "let row_{i:05} = {i};");
        if i % 1_000 == 50 {
            let _ = writeln!(after, "let row_{i:05} = {};", i + 10);
        } else {
            let _ = writeln!(after, "let row_{i:05} = {i};");
        }
    }
    let mut diff = DiffViewerState::new("large_diff.rs", &before, &after);
    diff.viewport_height_px = 220.0;
    let _ = diff.next_hunk();

    let mut status = StatusBarState::new(vec![
        StatusBarItem::new("branch", "main · 3 panes")
            .alignment(StatusBarAlignment::Left)
            .severity(StatusBarSeverity::Info)
            .clickable(true),
        StatusBarItem::new("hunks", "10 hunks")
            .alignment(StatusBarAlignment::Center)
            .severity(StatusBarSeverity::Warning)
            .clickable(true),
        StatusBarItem::new("utf8", "UTF-8")
            .alignment(StatusBarAlignment::Right)
            .severity(StatusBarSeverity::Neutral),
    ]);

    let mut menu = ContextMenuState::new(vec![
        ContextMenuItem::action("copy", "Copy").shortcut("Ctrl+C"),
        ContextMenuItem::separator(),
        ContextMenuItem::submenu(
            "dock",
            "Dock Layout",
            vec![
                ContextMenuItem::action("split.h", "Split Right"),
                ContextMenuItem::action("split.v", "Split Down"),
            ],
        ),
    ]);
    // Open near bottom-right corner of 1024x768 monitor to verify viewport clamping.
    menu.open_at(1018.0, 762.0, 1024.0, 768.0);
    let _ = menu.handle_key(KeyEvent::Down(Modifiers::NONE));
    let _ = menu.handle_key(KeyEvent::Right(Modifiers::NONE));

    let root = Widget::overlay(vec![
        Widget::column(vec![
            Widget::dock_layout(&dock)
                .width(Length::Fill)
                .height(Length::Fixed(240.0))
                .key("d2d_dock"),
            Widget::diff_viewer(&diff)
                .width(Length::Fill)
                .height(Length::Fixed(240.0))
                .key("d2d_diff"),
            Widget::spacer(),
            Widget::status_bar(&status).key("d2d_status"),
        ])
        .padding(Edges::all(8.0))
        .gap(8.0),
        Widget::context_menu(&menu).key("d2d_ctx_menu"),
    ]);

    let mut session = AccessibilitySession::new("FORGE Phase 34A IDE Shell D2D Bridge");
    for theme in [
        FluentTheme::light(),
        FluentTheme::dark(),
        FluentTheme::high_contrast(),
    ] {
        let scene = build_scene(
            &root,
            Size::new(1024.0, 768.0),
            &theme,
            &InputState::new(),
            &EstimatedTextMeasurer,
        );
        let primitives = commands_to_primitives(&scene.commands);
        assert!(
            primitives_are_well_formed(&primitives),
            "malformed D2D primitives for {:?}",
            theme.mode
        );

        let diff_m = scene.diff_viewer_by_key("d2d_diff").ok_or("diff metrics")?;
        assert_eq!(diff_m.total_rows, 10_000);
        assert!(
            diff_m.rendered_rows <= 16,
            "expected O(visible) rows, got {}",
            diff_m.rendered_rows
        );

        let ctx_m = scene
            .context_menu_by_key("d2d_ctx_menu")
            .ok_or("context menu metrics")?;
        assert!(ctx_m.open);
        assert_eq!(ctx_m.panel_rects.len(), 2);
        for panel in &ctx_m.panel_rects {
            assert!(panel.x >= 0.0 && panel.right() <= 1024.0 + 0.5);
            assert!(panel.y >= 0.0 && panel.bottom() <= 768.0 + 0.5);
        }

        let _ = session.update_tree(scene.accessibility);
        assert!(session.verify_tree_integrity().is_ok());
        let report = session.inspect();
        assert!(report.valid, "invalid UIA report: {report:?}");
        assert!(report.has_role(AccessibleRole::Tab));
        assert!(report.has_role(AccessibleRole::TabItem));
        assert!(report.has_role(AccessibleRole::Splitter));
        assert!(report.has_role(AccessibleRole::List));
        assert!(report.has_role(AccessibleRole::ListItem));
        assert!(report.has_role(AccessibleRole::Status));
        assert!(report.has_role(AccessibleRole::Menu));
        assert!(report.has_role(AccessibleRole::MenuItem));
    }

    // Updating StatusBar text emits a Polite LiveRegionAnnouncement in AccessibilitySession.
    let _ = status.set_label("hunks", "Error: 1 conflict");
    let _ = status.set_severity("hunks", StatusBarSeverity::Error);
    diff.set_mode(DiffViewMode::Unified);
    let updated_root = Widget::column(vec![
        Widget::diff_viewer(&diff)
            .width(Length::Fill)
            .height(Length::Fixed(240.0))
            .key("d2d_diff"),
        Widget::status_bar(&status).key("d2d_status"),
    ]);
    let scene_updated = build_scene(
        &updated_root,
        Size::new(1024.0, 768.0),
        &FluentTheme::dark(),
        &InputState::new(),
        &EstimatedTextMeasurer,
    );
    let events = session.update_tree(scene_updated.accessibility);
    assert!(events.iter().any(|ev| matches!(
        ev,
        AccessibilityEvent::LiveRegionAnnouncement {
            live_region: LiveRegion::Polite,
            ..
        }
    )));
    Ok(())
}
