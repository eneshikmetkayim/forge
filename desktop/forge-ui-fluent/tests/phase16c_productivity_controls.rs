//! Headless deterministic integration tests for Phase 16C Windows 11 Fluent 2 productivity
//! shell controls: `ShortcutRegistry`, `TabView`, `TreeView`, `CommandBar`/`MenuFlyout`,
//! `ProgressBar`/`ProgressRing`, and `Tooltip` with full UIA validation.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use forge_ui_core::{
    AccessibleRole, Edges, EstimatedTextMeasurer, InputState, KeyChord, KeyCode, KeyEvent,
    Modifiers, Point, PointerEvent, Rect, ShortcutId, ShortcutRegistry, Size, UiEvent,
};
use forge_ui_fluent::{
    ButtonVariant, CommandBarItem, CommandBarState, FluentTheme, MenuFlyoutItem, MenuFlyoutOutcome,
    MenuFlyoutState, ProgressState, ProgressStatus, TOOLTIP_VIEWPORT_MARGIN, TabItem, TabViewState,
    TooltipPlacement, TooltipState, TreeViewState, Widget, build_scene,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn shortcut_registry_scoped_precedence_conflict_rejection_and_windows_hints() -> TestResult {
    let mut registry = ShortcutRegistry::new();
    registry.register_global(
        "file.save",
        KeyChord::ctrl(KeyCode::char('s')),
        "Save workspace",
    )?;
    registry.register_global(
        "file.save_as",
        KeyChord::ctrl_shift(KeyCode::char('s')),
        "Save As",
    )?;
    registry.register_global(
        "tabs.close",
        KeyChord::ctrl(KeyCode::char('w')),
        "Close active tab",
    )?;
    registry.register_global("tabs.next", KeyChord::ctrl(KeyCode::Tab), "Next tab")?;
    registry.register_global(
        "tabs.prev",
        KeyChord::ctrl_shift(KeyCode::Tab),
        "Previous tab",
    )?;
    registry.register_global(
        "palette.open",
        KeyChord::ctrl(KeyCode::char('k')),
        "Command palette",
    )?;
    registry.register_global("debug.run", KeyChord::function(5), "Start Debugging")?;

    // Scoped binding overrides Global when its scope is active.
    registry.register_scoped(
        "editor",
        "editor.save_buffer",
        KeyChord::ctrl(KeyCode::char('S')),
        "Save active editor buffer",
    )?;
    registry.register_scoped(
        "terminal",
        "terminal.clear",
        KeyChord::ctrl(KeyCode::char('k')),
        "Clear terminal scrollback",
    )?;

    // Reject duplicate conflicting chords in same scope (case-insensitive normalization).
    assert!(
        registry
            .register_global(
                "file.save_conflict",
                KeyChord::ctrl(KeyCode::char('S')),
                "Conflicting save",
            )
            .is_err()
    );
    assert!(
        registry
            .register_scoped(
                "editor",
                "editor.save_conflict",
                KeyChord::ctrl(KeyCode::char('s')),
                "Conflicting scoped save",
            )
            .is_err()
    );

    // Deterministic scope priority order.
    let editor_hit = registry.match_key_event(
        KeyEvent::Shortcut(KeyChord::ctrl(KeyCode::char('s'))),
        &["editor", "terminal"],
    );
    assert_eq!(
        editor_hit.map(|b| b.id.as_str()),
        Some("editor.save_buffer")
    );

    let global_hit = registry.match_key_event(
        KeyEvent::Shortcut(KeyChord::ctrl(KeyCode::char('s'))),
        &["terminal"],
    );
    assert_eq!(global_hit.map(|b| b.id.as_str()), Some("file.save"));

    let term_hit = registry.match_key_event(
        KeyEvent::Shortcut(KeyChord::ctrl(KeyCode::char('k'))),
        &["terminal"],
    );
    assert_eq!(term_hit.map(|b| b.id.as_str()), Some("terminal.clear"));

    // Windows 11 shortcut hint formatting.
    assert_eq!(
        registry
            .hint_for(&ShortcutId::new("file.save_as"))
            .as_deref(),
        Some("Ctrl+Shift+S")
    );
    assert_eq!(
        registry.hint_for(&ShortcutId::new("tabs.next")).as_deref(),
        Some("Ctrl+Tab")
    );
    assert_eq!(
        registry.hint_for(&ShortcutId::new("tabs.prev")).as_deref(),
        Some("Ctrl+Shift+Tab")
    );
    assert_eq!(
        registry.hint_for(&ShortcutId::new("debug.run")).as_deref(),
        Some("F5")
    );
    Ok(())
}

#[test]
fn tab_view_lifecycle_reorder_shortcuts_dirty_indicator_and_uia_selection() -> TestResult {
    let mut tabs = TabViewState::new(vec![
        TabItem::new("pinned", "README.md")
            .closable(false)
            .tooltip("Repository documentation"),
        TabItem::new("main", "main.rs").modified(true),
        TabItem::new("scene", "scene.rs"),
    ]);
    let added_idx = tabs.add_tab(TabItem::new("tests", "tests.rs"));
    assert_eq!(added_idx, 3);
    assert_eq!(tabs.active_id(), Some("tests"));

    // Reorder active tab from index 3 to index 1 -> active follows it cleanly.
    assert!(tabs.move_tab(3, 1));
    assert_eq!(tabs.active_index, Some(1));
    assert_eq!(tabs.active_id(), Some("tests"));

    // Ctrl+Tab cycles forward to "main" (dirty); Ctrl+Shift+Tab cycles back to "tests".
    assert!(tabs.handle_key(KeyEvent::Shortcut(KeyChord::ctrl(KeyCode::Tab))));
    assert_eq!(tabs.active_id(), Some("main"));
    assert!(tabs.active_tab().is_some_and(|t| t.modified));
    assert!(tabs.handle_key(KeyEvent::Shortcut(KeyChord::ctrl_shift(KeyCode::Tab))));
    assert_eq!(tabs.active_id(), Some("tests"));

    // Ctrl+W closes active closable tab "tests" (index 1) -> deterministic neighbor shift to index 1 ("main").
    assert!(tabs.handle_key(KeyEvent::Shortcut(KeyChord::ctrl(KeyCode::char('w')))));
    assert_eq!(tabs.len(), 3);
    assert_eq!(tabs.active_index, Some(1));
    assert_eq!(tabs.active_id(), Some("main"));

    // Close rightmost tab ("scene", index 2) while active -> deterministic shift to new last ("main", index 1).
    assert!(tabs.select_id("scene"));
    assert!(tabs.close_active_tab().is_some());
    assert_eq!(tabs.active_id(), Some("main"));

    // Non-closable pinned tab rejects Ctrl+W.
    assert!(tabs.select_id("pinned"));
    assert!(!tabs.handle_key(KeyEvent::Shortcut(KeyChord::ctrl(KeyCode::char('w')))));
    assert_eq!(tabs.len(), 2);

    // Compile scene and validate UIA Tab / TabItem selection & dirty metadata.
    let theme = FluentTheme::dark();
    let input = InputState::new();
    let root = Widget::tab_view_from_state(&tabs).key("editor_tabs");
    let scene = build_scene(
        &root,
        Size::new(720.0, 120.0),
        &theme,
        &input,
        &EstimatedTextMeasurer,
    );
    scene.accessibility.verify_tree_integrity()?;
    assert_eq!(
        scene.accessibility.nodes_by_role(AccessibleRole::Tab).len(),
        1
    );
    let tab_items = scene.accessibility.nodes_by_role(AccessibleRole::TabItem);
    assert_eq!(tab_items.len(), 2);
    assert_eq!(tab_items[0].name, "README.md");
    assert_eq!(tab_items[0].selected, Some(true));
    assert_eq!(
        tab_items[0].help_text.as_deref(),
        Some("Repository documentation")
    );
    assert_eq!(tab_items[1].name, "main.rs");
    assert_eq!(tab_items[1].selected, Some(false));
    assert_eq!(tab_items[1].value.as_deref(), Some("Modified"));
    Ok(())
}

#[test]
fn tree_view_deep_navigation_5000_node_o_visible_projection_and_uia_expand_collapse() -> TestResult
{
    // 1. Deep hierarchy keyboard traversal + cycle rejection + UIA ExpandCollapse/depth.
    let mut tree = TreeViewState::new(260.0);
    let root = tree.add_root("forge");
    let desktop = tree.add_child(root, "desktop")?;
    let fluent = tree.add_child(desktop, "forge-ui-fluent")?;
    let leaf = tree.add_child(fluent, "tree_view.rs")?;

    assert!(tree.reparent(root, Some(leaf)).is_err());
    tree.verify_acyclic()?;

    // Expand root -> descend to desktop -> expand desktop -> descend to fluent -> expand fluent -> descend to leaf.
    assert_eq!(tree.selected, Some(root));
    assert!(tree.handle_key(KeyEvent::Right(Modifiers::NONE)));
    assert!(tree.handle_key(KeyEvent::Right(Modifiers::NONE)));
    assert_eq!(tree.selected, Some(desktop));
    assert!(tree.handle_key(KeyEvent::Right(Modifiers::NONE)));
    assert!(tree.handle_key(KeyEvent::Right(Modifiers::NONE)));
    assert_eq!(tree.selected, Some(fluent));
    assert!(tree.handle_key(KeyEvent::Right(Modifiers::NONE)));
    assert!(tree.handle_key(KeyEvent::Right(Modifiers::NONE)));
    assert_eq!(tree.selected, Some(leaf));

    // Up / Home / End navigation across flattened rows.
    assert!(tree.handle_key(KeyEvent::Up(Modifiers::NONE)));
    assert_eq!(tree.selected, Some(fluent));
    assert!(tree.handle_key(KeyEvent::Home(Modifiers::NONE)));
    assert_eq!(tree.selected, Some(root));
    assert!(tree.handle_key(KeyEvent::End(Modifiers::NONE)));
    assert_eq!(tree.selected, Some(leaf));

    let theme = FluentTheme::dark();
    let input = InputState::new();
    let scene = build_scene(
        &Widget::tree_view_from_state(&tree).key("workspace_tree"),
        Size::new(360.0, 300.0),
        &theme,
        &input,
        &EstimatedTextMeasurer,
    );
    scene.accessibility.verify_tree_integrity()?;
    assert_eq!(
        scene
            .accessibility
            .nodes_by_role(AccessibleRole::Tree)
            .len(),
        1
    );
    let items = scene.accessibility.nodes_by_role(AccessibleRole::TreeItem);
    assert_eq!(items.len(), 4);
    assert_eq!(items[0].tree_level, Some(1));
    assert_eq!(items[0].expanded, Some(true));
    assert_eq!(items[3].tree_level, Some(4));
    assert_eq!(items[3].expanded, None);
    assert_eq!(items[3].selected, Some(true));

    // 2. Large 5,000-node tree O(visible) collapsed projection proof!
    let mut huge = TreeViewState::new(280.0);
    for r in 0..10usize {
        let top = huge.add_root(format!("Module {r}"));
        for c in 0..499usize {
            let _ = huge.add_child(top, format!("File {r}_{c}.rs"))?;
        }
    }
    assert_eq!(huge.total_node_count(), 5_000);
    huge.verify_acyclic()?;

    // All 10 root branches collapsed -> strictly 10 nodes visited out of 5,000 (O(visible)!).
    let (collapsed_rows, visited) = huge.visible_rows_with_visit_count();
    assert_eq!(collapsed_rows.len(), 10);
    assert_eq!(
        visited, 10,
        "collapsed 5,000-node tree must visit strictly O(visible)=10 nodes, visited {visited}"
    );

    // Build scene for 5,000-node collapsed tree and verify bounded UIA/draw output.
    let huge_scene = build_scene(
        &Widget::tree_view_from_state(&huge).key("huge_tree"),
        Size::new(400.0, 300.0),
        &theme,
        &input,
        &EstimatedTextMeasurer,
    );
    huge_scene.accessibility.verify_tree_integrity()?;
    assert_eq!(
        huge_scene
            .accessibility
            .nodes_by_role(AccessibleRole::TreeItem)
            .len(),
        10
    );
    assert!(
        huge_scene.commands.len() < 80,
        "expected O(visible) draw commands for collapsed 5,000-node tree, got {}",
        huge_scene.commands.len()
    );
    Ok(())
}

#[test]
fn command_bar_overflow_spill_disabled_ignore_and_menu_flyout_keyboard_navigation() -> TestResult {
    let mut bar = CommandBarState::new(
        vec![
            CommandBarItem::action("new", "New File", "+").shortcut("Ctrl+N"),
            CommandBarItem::action("save", "Save", "S").shortcut("Ctrl+S"),
            CommandBarItem::separator(),
            CommandBarItem::action("deploy", "Deploy", "D").enabled(false),
            CommandBarItem::action("format", "Format Document", "F").shortcut("Ctrl+Shift+F"),
            CommandBarItem::action("inspect", "Inspect Metadata", "I"),
        ],
        vec![CommandBarItem::action("prefs", "Preferences", "G").shortcut("Ctrl+,")],
    );

    // Wide viewport fits all primary items; narrow viewport spills excess primary items to overflow.
    let wide = bar.partition_for_width(900.0);
    let narrow = bar.partition_for_width(240.0);
    assert!(wide.visible_primary_indices.len() > narrow.visible_primary_indices.len());
    assert!(narrow.overflow_items.len() > wide.overflow_items.len());

    // Disabled command is ignored cleanly.
    assert_eq!(bar.invoke_by_id("deploy"), None);
    assert_eq!(bar.invoke_by_id("save").as_deref(), Some("save"));

    // Open overflow on narrow viewport and verify scene UIA MenuBar / Menu / MenuItem export.
    assert!(bar.toggle_overflow(240.0));
    let theme = FluentTheme::dark();
    let input = InputState::new();
    let bar_scene = build_scene(
        &Widget::command_bar_from_state(&bar).key("top_bar"),
        Size::new(240.0, 320.0),
        &theme,
        &input,
        &EstimatedTextMeasurer,
    );
    bar_scene.accessibility.verify_tree_integrity()?;
    assert_eq!(
        bar_scene
            .accessibility
            .nodes_by_role(AccessibleRole::MenuBar)
            .len(),
        1
    );
    assert_eq!(
        bar_scene
            .accessibility
            .nodes_by_role(AccessibleRole::Menu)
            .len(),
        1
    );
    assert!(
        bar_scene
            .accessibility
            .nodes_by_role(AccessibleRole::MenuItem)
            .len()
            >= 4
    );
    let metrics = bar_scene.command_bar_by_key("top_bar");
    assert!(metrics.is_some_and(|m| m.overflow_popup_rect.is_some() && m.overflow_count >= 3));

    // Contextual MenuFlyout keyboard Down/Up/Enter invoke & Escape dismiss.
    let mut menu = MenuFlyoutState::new(vec![
        MenuFlyoutItem::action("copy", "Copy").shortcut("Ctrl+C"),
        MenuFlyoutItem::separator(),
        MenuFlyoutItem::action("locked", "Read-only Action").enabled(false),
        MenuFlyoutItem::action("rename", "Rename Symbol").shortcut("F2"),
    ]);
    menu.open_at(Point::new(500.0, 380.0));
    assert_eq!(menu.highlighted_index, Some(0));

    // Render near bottom-right corner -> popup clamps cleanly inside viewport.
    let menu_scene = build_scene(
        &Widget::menu_flyout_from_state(&menu).key("ctx_menu"),
        Size::new(520.0, 400.0),
        &theme,
        &input,
        &EstimatedTextMeasurer,
    );
    menu_scene.accessibility.verify_tree_integrity()?;
    let m_metrics = menu_scene.menu_flyout_by_key("ctx_menu");
    assert!(m_metrics.is_some());
    if let Some(m) = m_metrics
        && let Some(rect) = m.popup_rect
    {
        assert!(rect.right() <= 520.0);
        assert!(rect.bottom() <= 400.0);
    }

    // Disabled item ignored directly; Down skips separator & disabled -> lands on index 3 ("rename").
    assert_eq!(menu.invoke_index(2), None);
    assert_eq!(
        menu.handle_key(KeyEvent::Down(Modifiers::NONE)),
        MenuFlyoutOutcome::Navigated(3)
    );
    assert_eq!(
        menu.handle_key(KeyEvent::Enter),
        MenuFlyoutOutcome::Invoked(String::from("rename"))
    );
    assert!(!menu.is_open());

    // Open again -> Escape dismisses cleanly without invoking.
    menu.open_at(Point::new(40.0, 40.0));
    assert_eq!(
        menu.handle_key(KeyEvent::Escape),
        MenuFlyoutOutcome::Dismissed
    );
    assert!(!menu.is_open());
    Ok(())
}

#[test]
fn progress_bar_and_ring_nan_clamping_indeterminate_wrap_and_uia_ranges() -> TestResult {
    let nan_bar = ProgressState::determinate(f32::NAN).with_label("NaN Bar");
    let over_bar = ProgressState::determinate(1.75)
        .with_status(ProgressStatus::Paused)
        .with_label("Clamped Paused Bar");
    let err_ring = ProgressState::determinate(0.45)
        .with_status(ProgressStatus::Error)
        .with_label("Error Ring");
    let mut indet = ProgressState::indeterminate().with_label("Syncing");
    indet.cycle_duration_secs = 1.0;

    // Deterministic phase wrap with zero sleeps.
    assert!((indet.advance(0.3) - 0.3).abs() < 1e-4);
    assert!((indet.advance(1.0) - 0.3).abs() < 1e-4);
    assert!((indet.advance(f32::NAN) - 0.3).abs() < 1e-4);
    assert!((indet.advance(-5.0) - 0.3).abs() < 1e-4);

    let root = Widget::column(vec![
        Widget::progress_bar_from_state(&nan_bar),
        Widget::progress_bar_from_state(&over_bar),
        Widget::progress_bar_from_state(&indet),
        Widget::progress_ring_from_state(&err_ring),
        Widget::progress_ring_from_state(&indet),
    ])
    .padding(Edges::all(16.0));

    let theme = FluentTheme::dark();
    let input = InputState::new();
    let scene = build_scene(
        &root,
        Size::new(480.0, 320.0),
        &theme,
        &input,
        &EstimatedTextMeasurer,
    );
    scene.accessibility.verify_tree_integrity()?;

    let bars = scene
        .accessibility
        .nodes_by_role(AccessibleRole::ProgressBar);
    assert_eq!(bars.len(), 5);

    // NaN clamped to 0.0 / 100.0.
    assert_eq!(bars[0].range_min, Some(0.0));
    assert_eq!(bars[0].range_max, Some(100.0));
    assert_eq!(bars[0].range_value, Some(0.0));
    assert_eq!(bars[0].value.as_deref(), Some("0%"));

    // 1.75 clamped to 100.0 + Paused tag.
    assert_eq!(bars[1].range_value, Some(100.0));
    assert_eq!(bars[1].value.as_deref(), Some("100% (Paused)"));

    // Indeterminate has range_min=0, range_max=100, range_value=None.
    assert_eq!(bars[2].range_min, Some(0.0));
    assert_eq!(bars[2].range_max, Some(100.0));
    assert_eq!(bars[2].range_value, None);
    assert_eq!(bars[2].value.as_deref(), Some("Indeterminate"));

    // Determinate Error Ring exposes 45.0 / 100.0.
    assert_eq!(bars[3].range_value.map(f64::round), Some(45.0));
    assert_eq!(bars[3].value.as_deref(), Some("45% (Error)"));
    Ok(())
}

#[test]
fn tooltip_hover_delay_viewport_edge_clamping_and_uia_help_text_binding() -> TestResult {
    let mut tip = TooltipState::new(0.4, 0.15).with_placement(TooltipPlacement::Top);
    let viewport = Size::new(360.0, 220.0);

    // Hover near top-right corner to verify viewport edge clamping + auto-flip.
    tip.on_hover_enter(
        "Build and run diagnostics (F5)",
        Rect::new(310.0, 4.0, 44.0, 28.0),
        Some(String::from("run_btn")),
    );
    assert!(!tip.is_visible());
    assert!(!tip.advance(0.2));
    assert!(!tip.is_visible());
    assert!(tip.advance(0.25));
    assert!(tip.is_visible());

    let root = Widget::overlay(vec![
        Widget::column(vec![
            Widget::button("Run", ButtonVariant::Accent).key("run_btn"),
        ])
        .padding(Edges::all(12.0)),
        Widget::tooltip_overlay(&tip),
    ]);

    let theme = FluentTheme::dark();
    let mut input = InputState::new();
    let scene = build_scene(&root, viewport, &theme, &input, &EstimatedTextMeasurer);
    scene.accessibility.verify_tree_integrity()?;

    // Tooltip node exists and its clamped rect never escapes viewport margins.
    let tip_nodes = scene.accessibility.nodes_by_role(AccessibleRole::Tooltip);
    assert_eq!(tip_nodes.len(), 1);
    let bounds = tip_nodes[0].bounds;
    assert!(bounds.left() >= TOOLTIP_VIEWPORT_MARGIN);
    assert!(bounds.top() >= TOOLTIP_VIEWPORT_MARGIN);
    assert!(bounds.right() <= viewport.width - TOOLTIP_VIEWPORT_MARGIN + 0.01);
    assert!(bounds.bottom() <= viewport.height - TOOLTIP_VIEWPORT_MARGIN + 0.01);

    // UIA HelpText bound directly onto the target button node!
    let run_id = scene.node_by_key("run_btn");
    assert!(run_id.is_some());
    if let Some(id) = run_id {
        let btn_node = scene.accessibility.node(id);
        assert_eq!(
            btn_node.and_then(|n| n.help_text.as_deref()),
            Some("Build and run diagnostics (F5)")
        );
    }

    // Pointer leave triggers hide delay, then hides deterministically.
    tip.on_hover_leave();
    assert!(tip.is_visible());
    assert!(!tip.advance(0.1));
    assert!(tip.is_visible());
    assert!(tip.advance(0.1));
    assert!(!tip.is_visible());

    // Clicking button still works cleanly when tooltip overlay is non-blocking.
    if let Some(btn_rect) = scene.rect_by_key("run_btn") {
        let _ = input.handle_pointer(
            PointerEvent::Down(btn_rect.center()),
            &scene.interactive_nodes,
        );
        let events = input.handle_pointer(
            PointerEvent::Up(btn_rect.center()),
            &scene.interactive_nodes,
        );
        assert!(events.iter().any(|ev| matches!(ev, UiEvent::Activated(_))));
    }
    Ok(())
}
