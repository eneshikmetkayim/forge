//! Headless deterministic integration tests for Phase 14B Fluent 2 advanced controls:
//! `NavigationView`, virtualized 25k `DataGrid`, `ComboBox`, `ContentDialog` (strict focus
//! trap + fade/scale animation), and `InfoBar` / `ToastHost` with UIA tree validation.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use forge_ui_core::{
    AccessibleRole, DrawCommand, Edges, EstimatedTextMeasurer, InputState, KeyEvent, LiveRegion,
    Modifiers, PointerEvent, Size, TextAlign, UiEvent,
};
use forge_ui_fluent::{
    ButtonVariant, ComboBoxState, ContentDialogDefaultButton, ContentDialogResult,
    ContentDialogState, DataGridColumn, DataGridRow, DataGridState, FluentTheme, InfoBarSeverity,
    NavigationItem, NavigationPaneMode, NavigationViewState, SortDirection, TextStyle,
    ToastHostState, Widget, build_scene,
};

#[test]
fn navigation_view_responsive_modes_back_stack_keyboard_and_uia() {
    let mut nav = NavigationViewState::new(vec![
        NavigationItem::new("controls", "Controls", "C"),
        NavigationItem::new("datagrid", "DataGrid", "D").badge("25k"),
        NavigationItem::new("overlays", "Overlays", "O"),
        NavigationItem::new("theme", "Theme & Mica", "T"),
    ]);

    let make_tree = |state: &NavigationViewState| {
        Widget::navigation_view(
            "FORGE Gallery",
            state,
            Widget::card(vec![Widget::text(
                state
                    .selected_item()
                    .map_or("Unknown", |item| item.label.as_str()),
                TextStyle::Title,
            )])
            .key("page_card"),
        )
        .key("shell_nav")
    };

    let theme = FluentTheme::dark();
    let input = InputState::new();

    // Expanded at 1280 DIPs.
    let expanded_scene = build_scene(
        &make_tree(&nav),
        Size::new(1280.0, 720.0),
        &theme,
        &input,
        &EstimatedTextMeasurer,
    );
    assert!(expanded_scene.accessibility.verify_tree_integrity().is_ok());
    let m_exp = expanded_scene.navigation_view_by_key("shell_nav");
    assert!(m_exp.is_some());
    if let Some(m) = m_exp {
        assert_eq!(m.mode, NavigationPaneMode::Expanded);
        assert!(m.pane_rect.width >= 200.0);
        assert_eq!(m.item_rects.len(), 4);
    }
    let nav_nodes = expanded_scene
        .accessibility
        .nodes_by_role(AccessibleRole::Navigation);
    assert_eq!(nav_nodes.len(), 1);
    assert_eq!(nav_nodes[0].expanded, Some(true));
    assert_eq!(
        expanded_scene
            .accessibility
            .nodes_by_role(AccessibleRole::NavigationItem)
            .len(),
        4
    );

    // Compact at 800 DIPs.
    let compact_scene = build_scene(
        &make_tree(&nav),
        Size::new(800.0, 720.0),
        &theme,
        &input,
        &EstimatedTextMeasurer,
    );
    assert!(compact_scene.accessibility.verify_tree_integrity().is_ok());
    if let Some(m) = compact_scene.navigation_view_by_key("shell_nav") {
        assert_eq!(m.mode, NavigationPaneMode::Compact);
        assert!(m.pane_rect.width < 80.0);
    }

    // Minimal at 520 DIPs.
    let minimal_scene = build_scene(
        &make_tree(&nav),
        Size::new(520.0, 720.0),
        &theme,
        &input,
        &EstimatedTextMeasurer,
    );
    assert!(minimal_scene.accessibility.verify_tree_integrity().is_ok());
    if let Some(m) = minimal_scene.navigation_view_by_key("shell_nav") {
        assert_eq!(m.mode, NavigationPaneMode::Minimal);
        assert!(m.content_rect.width >= 500.0);
    }

    // Keyboard Down -> Enter -> Down -> Space -> Alt+Left back-stack restoration.
    assert!(nav.handle_key(KeyEvent::Down(Modifiers::NONE)));
    assert!(nav.handle_key(KeyEvent::Enter));
    assert_eq!(nav.selected_id(), Some("datagrid"));
    assert!(nav.handle_key(KeyEvent::Down(Modifiers::NONE)));
    assert!(nav.handle_key(KeyEvent::Space));
    assert_eq!(nav.selected_id(), Some("overlays"));
    assert!(nav.handle_key(KeyEvent::Left(Modifiers::ALT)));
    assert_eq!(nav.selected_id(), Some("datagrid"));
    assert!(nav.handle_action("shell_nav", "shell_nav::back", 1280.0));
    assert_eq!(nav.selected_id(), Some("controls"));
}

#[test]
fn virtualized_data_grid_25k_rows_proves_o_visible_bounds_sorting_and_uia() {
    let provider_calls = Arc::new(AtomicUsize::new(0));
    let calls_ref = Arc::clone(&provider_calls);

    let columns = vec![
        DataGridColumn::new("id", "Row ID", 100.0),
        DataGridColumn::new("service", "Service", 220.0),
        DataGridColumn::new("region", "Region", 140.0),
        DataGridColumn::new("latency", "Latency (ms)", 130.0).align(TextAlign::End),
    ];
    let mut grid = DataGridState::new(columns, 25_000, 32.0, 480.0, 356.0);
    grid.overscan = 2;
    grid.set_scroll_y(12_500.0 * 32.0);
    grid.select_row(Some(12_500));

    let widget = Widget::data_grid_from_state(&grid, move |logical_idx| {
        calls_ref.fetch_add(1, Ordering::Relaxed);
        DataGridRow::new([
            format!("#{:05}", logical_idx + 1),
            format!("forge-worker-{:05}", logical_idx + 1),
            String::from(["us-east", "eu-west", "ap-south"][logical_idx % 3]),
            format!(
                "{:.1}",
                f64::from(u16::try_from(logical_idx % 900).unwrap_or(0)) * 0.1
            ),
        ])
    })
    .key("telemetry_grid");

    let theme = FluentTheme::dark();
    let input = InputState::new();
    let scene = build_scene(
        &widget,
        Size::new(500.0, 400.0),
        &theme,
        &input,
        &EstimatedTextMeasurer,
    );

    // Strict O(visible) proof: body_h = 356 - 36 - 12 (h-scrollbar) = 308 -> ~10 visible + 4 overscan.
    let calls = provider_calls.load(Ordering::Relaxed);
    assert!(
        calls > 0 && calls <= 18,
        "expected O(visible) <= 18 provider calls for 25,000 rows, got {calls}"
    );

    let table_rows = scene.accessibility.nodes_by_role(AccessibleRole::TableRow);
    assert_eq!(table_rows.len(), calls);
    let headers = scene
        .accessibility
        .nodes_by_role(AccessibleRole::ColumnHeader);
    assert_eq!(headers.len(), 4);
    let table_cells = scene.accessibility.nodes_by_role(AccessibleRole::TableCell);
    assert_eq!(table_cells.len(), calls * 4);
    assert!(
        scene.commands.len() < 260,
        "expected O(visible) < 260 DrawCommands for 25,000-row DataGrid, got {}",
        scene.commands.len()
    );
    assert!(scene.accessibility.verify_tree_integrity().is_ok());

    let table = scene.accessibility.nodes_by_role(AccessibleRole::Table);
    assert_eq!(table.len(), 1);
    assert_eq!(table[0].row_count, Some(25_000));
    assert_eq!(table[0].col_count, Some(4));

    // Verify header hit-testing + stable sort cycle None -> Ascending -> Descending -> None.
    let metrics = scene.data_grid_by_key("telemetry_grid");
    assert!(metrics.is_some());
    if let Some(m) = metrics {
        let hdr0 = m.header_cell_rect(0);
        assert!(hdr0.is_some());
        if let Some(rect) = hdr0 {
            assert_eq!(m.hit_test_header(rect.center()), Some(0));
        }
    }

    assert_eq!(grid.toggle_sort(0), SortDirection::Ascending);
    assert_eq!(grid.toggle_sort(0), SortDirection::Descending);
    assert_eq!(grid.toggle_sort(0), SortDirection::None);

    // Keyboard Up/Down/PageUp/PageDown/Home/End navigation.
    assert!(grid.handle_key(KeyEvent::Down(Modifiers::NONE)));
    assert_eq!(grid.selected_row, Some(12_501));
    assert!(grid.handle_key(KeyEvent::PageDown(Modifiers::NONE)));
    assert_eq!(grid.selected_row, Some(12_511));
    assert!(grid.handle_key(KeyEvent::PageUp(Modifiers::NONE)));
    assert_eq!(grid.selected_row, Some(12_501));
    assert!(grid.handle_key(KeyEvent::Home(Modifiers::NONE)));
    assert_eq!(grid.selected_row, Some(0));
    assert!(grid.handle_key(KeyEvent::End(Modifiers::NONE)));
    assert_eq!(grid.selected_row, Some(24_999));
}

#[test]
fn combo_box_overlay_keyboard_type_ahead_escape_and_uia_expand_collapse() {
    let mut combo = ComboBoxState::new(
        "Backdrop Mode",
        "Select backdrop...",
        vec![
            String::from("Mica"),
            String::from("Mica Alt"),
            String::from("Acrylic"),
            String::from("Solid"),
        ],
    )
    .with_selected(Some(0));

    let theme = FluentTheme::dark();
    let mut input = InputState::new();
    let viewport = Size::new(500.0, 400.0);

    let build = |state: &ComboBoxState, inp: &InputState| {
        let root = Widget::column(vec![
            Widget::combo_box_from_state(state).key("backdrop_combo"),
            Widget::button("Underneath Button", ButtonVariant::Standard).key("under_btn"),
        ])
        .padding(Edges::all(20.0))
        .gap(8.0);
        build_scene(&root, viewport, &theme, inp, &EstimatedTextMeasurer)
    };

    // Collapsed UIA state: expanded = Some(false), value = Some("Mica").
    let collapsed = build(&combo, &input);
    assert!(collapsed.accessibility.verify_tree_integrity().is_ok());
    let combo_nodes = collapsed
        .accessibility
        .nodes_by_role(AccessibleRole::ComboBox);
    assert_eq!(combo_nodes.len(), 1);
    assert_eq!(combo_nodes[0].expanded, Some(false));
    assert_eq!(combo_nodes[0].value.as_deref(), Some("Mica"));

    // Focus ComboBox, open via Alt+Down, type-ahead 'a' -> highlights "Acrylic" (index 2).
    input.set_focused(collapsed.node_by_key("backdrop_combo"));
    assert!(combo.handle_key(KeyEvent::Down(Modifiers::ALT)));
    assert!(combo.handle_key(KeyEvent::Char('a')));
    assert_eq!(combo.highlighted_index, Some(2));

    // Expanded scene exposes UIA expanded = Some(true) + ListItem children, and dropdown
    // option sits above Underneath Button in z-order.
    let expanded = build(&combo, &input);
    assert!(expanded.accessibility.verify_tree_integrity().is_ok());
    let exp_nodes = expanded
        .accessibility
        .nodes_by_role(AccessibleRole::ComboBox);
    assert_eq!(exp_nodes[0].expanded, Some(true));
    assert_eq!(
        expanded
            .accessibility
            .nodes_by_role(AccessibleRole::ListItem)
            .len(),
        4
    );

    // Click option 2 ("Acrylic") directly via elevated popup interactive node.
    let opt2_rect = expanded.rect_by_key("backdrop_combo::option::2");
    assert!(opt2_rect.is_some());
    if let Some(rect) = opt2_rect {
        let _ = input.handle_pointer(
            PointerEvent::Down(rect.center()),
            &expanded.interactive_nodes,
        );
        let events =
            input.handle_pointer(PointerEvent::Up(rect.center()), &expanded.interactive_nodes);
        let activated = events.iter().find_map(|ev| match ev {
            UiEvent::Activated(id) => expanded.key_for_node(*id),
            _ => None,
        });
        assert_eq!(activated, Some("backdrop_combo::option::2"));
        assert!(combo.select(2));
    }
    assert_eq!(combo.selected_text(), Some("Acrylic"));
    assert!(!combo.is_expanded());

    // Open again, move down to "Solid", Escape cancels without mutating selection.
    assert!(combo.handle_key(KeyEvent::Space));
    assert!(combo.handle_key(KeyEvent::Down(Modifiers::NONE)));
    assert_eq!(combo.highlighted_index, Some(3));
    assert!(combo.handle_key(KeyEvent::Escape));
    assert!(!combo.is_expanded());
    assert_eq!(combo.selected_text(), Some("Acrylic"));
}

#[test]
fn content_dialog_strict_focus_trap_scrim_blocking_and_fade_scale_animation() {
    let mut dialog = ContentDialogState::new()
        .with_closable(true)
        .with_default_button(ContentDialogDefaultButton::Primary);
    dialog.open();
    let _ = dialog.advance(90.0); // Mid-flight animation.
    let mid_opacity = dialog.opacity();
    assert!(mid_opacity > 0.5 && mid_opacity < 1.0);

    let theme = FluentTheme::dark();
    let mut input = InputState::new();
    let viewport = Size::new(800.0, 600.0);

    let root = Widget::overlay(vec![
        Widget::column(vec![
            Widget::button("Background Action 1", ButtonVariant::Standard).key("bg_1"),
            Widget::button("Background Action 2", ButtonVariant::Standard).key("bg_2"),
        ])
        .padding(Edges::all(24.0))
        .gap(12.0),
        Widget::content_dialog_from_state(
            "Delete Workspace Snapshot?",
            "This action cannot be undone.",
            &dialog,
        )
        .primary_action("Delete", "dlg_primary")
        .secondary_action("Archive", "dlg_secondary")
        .close_action("Cancel", "dlg_close")
        .key("confirm_dialog"),
    ]);

    let scene = build_scene(&root, viewport, &theme, &input, &EstimatedTextMeasurer);
    assert!(scene.accessibility.verify_tree_integrity().is_ok());
    assert!(scene.accessibility.has_role(AccessibleRole::Dialog));

    let bg1_id = scene.node_by_key("bg_1");
    let bg2_id = scene.node_by_key("bg_2");
    let pri_id = scene.node_by_key("dlg_primary");
    let sec_id = scene.node_by_key("dlg_secondary");
    let cls_id = scene.node_by_key("dlg_close");
    assert!(pri_id.is_some() && sec_id.is_some() && cls_id.is_some());

    // Reconcile traps focus inside the dialog even if it previously sat on bg_1.
    input.set_focused(bg1_id);
    input.reconcile(&scene.interactive_nodes);
    assert_eq!(input.focused(), pri_id);

    // Tab cycles strictly Primary -> Secondary -> Close -> Primary (NEVER bg_1 or bg_2).
    let _ = input.handle_key(KeyEvent::Tab, &scene.interactive_nodes);
    assert_eq!(input.focused(), sec_id);
    let _ = input.handle_key(KeyEvent::Tab, &scene.interactive_nodes);
    assert_eq!(input.focused(), cls_id);
    let _ = input.handle_key(KeyEvent::Tab, &scene.interactive_nodes);
    assert_eq!(input.focused(), pri_id);

    // Shift+Tab cycles strictly backward Primary -> Close -> Secondary -> Primary.
    let _ = input.handle_key(KeyEvent::BackTab, &scene.interactive_nodes);
    assert_eq!(input.focused(), cls_id);
    let _ = input.handle_key(KeyEvent::BackTab, &scene.interactive_nodes);
    assert_eq!(input.focused(), sec_id);
    assert_ne!(input.focused(), bg1_id);
    assert_ne!(input.focused(), bg2_id);

    // Scrim blocks pointer clicks to background button bg_1!
    if let Some(bg1_rect) = scene.rect_by_key("bg_1") {
        let _ = input.handle_pointer(
            PointerEvent::Down(bg1_rect.center()),
            &scene.interactive_nodes,
        );
        let events = input.handle_pointer(
            PointerEvent::Up(bg1_rect.center()),
            &scene.interactive_nodes,
        );
        assert!(!events.iter().any(|ev| matches!(ev, UiEvent::Activated(_))));
        // Focus remained trapped inside dialog.
        assert_eq!(input.focused(), sec_id);
    }

    // Complete entrance animation -> opacity 1.0, then test Escape dismissal and fade-out.
    let full_opacity = dialog.advance(120.0);
    assert!((full_opacity - 1.0).abs() < 0.001);
    assert_eq!(dialog.handle_escape(), Some(ContentDialogResult::Close));
    let _ = dialog.advance(200.0);
    assert!(!dialog.is_visible());
}

#[test]
fn info_bar_and_toast_host_severities_deterministic_auto_dismiss_and_uia_live_region() {
    let mut toasts = ToastHostState::new();
    let t_info = toasts.push(
        "Update Available",
        "FORGE 0.2 ready to install",
        InfoBarSeverity::Informational,
        Some(2000.0),
    );
    let t_err = toasts.push(
        "Build Failed",
        "Check diagnostics log",
        InfoBarSeverity::Error,
        None,
    );
    assert_ne!(t_info, t_err);

    let root = Widget::overlay(vec![
        Widget::column(vec![
            Widget::info_bar("Connected", "Sync active", InfoBarSeverity::Success)
                .info_action("Details", "info_details")
                .dismiss_action("info_dismiss")
                .key("inline_info"),
            Widget::info_bar("Low Disk", "Less than 2 GB free", InfoBarSeverity::Warning)
                .key("warn_info"),
        ])
        .padding(Edges::all(16.0))
        .gap(8.0),
        Widget::toast_host(&toasts).key("gallery_toasts"),
    ]);

    let theme = FluentTheme::dark();
    let input = InputState::new();
    let scene = build_scene(
        &root,
        Size::new(900.0, 600.0),
        &theme,
        &input,
        &EstimatedTextMeasurer,
    );
    assert!(scene.accessibility.verify_tree_integrity().is_ok());

    // 2 inline InfoBars + 2 active Toasts = 4 UIA Alert nodes with exact LiveRegion settings.
    let alerts = scene.accessibility.nodes_by_role(AccessibleRole::Alert);
    assert_eq!(alerts.len(), 4);
    assert!(
        alerts
            .iter()
            .any(|n| n.name == "Build Failed" && n.live_region == LiveRegion::Assertive)
    );
    assert!(
        alerts
            .iter()
            .any(|n| n.name == "Connected" && n.live_region == LiveRegion::Polite)
    );
    assert!(scene.rect_by_key("info_details").is_some());
    assert!(scene.rect_by_key("info_dismiss").is_some());
    assert!(
        scene
            .rect_by_key(&format!("gallery_toasts::dismiss::{t_err}"))
            .is_some()
    );
    assert!(
        scene
            .commands
            .iter()
            .any(|c| matches!(c, DrawCommand::DrawText { text, .. } if text == "Build Failed"))
    );

    // Deterministically advance clock by 2100ms -> t_info expires automatically, t_err remains.
    let expired = toasts.advance(2100.0);
    assert_eq!(expired, vec![t_info]);
    assert_eq!(toasts.len(), 1);
    assert_eq!(toasts.entries()[0].id, t_err);
}
