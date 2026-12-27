//! End-to-end Phase 22A Direct2D display-list translation, UI Automation (`AccessibilitySession`),
//! and `FluentWindow` integration tests for the Fluent 2 Settings & Inspector shell.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use forge_foundation::Result;
use forge_ui_accessibility::{
    AccessibilityEvent, AccessibilitySession, role_to_uia_control_type_id,
};
use forge_ui_core::{
    AccessibleRole, InputState, KeyChord, KeyCode, KeyEvent, LiveRegion, PointerEvent, Size,
};
use forge_ui_d2d::{
    AppContext, DirectWriteTextMeasurer, FluentApp, FluentWindow, FluentWindowConfig, ViewContext,
    commands_to_primitives, primitives_are_well_formed,
};
use forge_ui_fluent::{
    BuiltScene, FluentTheme, KEY_SETTINGS_BREADCRUMB, KEY_SETTINGS_DISPLAY_EXPANDER,
    KEY_SETTINGS_LOCKED_TARGET, KEY_SETTINGS_PINNED_PREFIX, KEY_SETTINGS_SCALE_NUMBER_BOX,
    KEY_SETTINGS_SCALE_SLIDER, KEY_SETTINGS_SPLIT, SettingsInspectorState, ThemeMode, Widget,
    build_scene,
};
use forge_windows::{DrawPrimitive, WindowVisibility};

#[derive(Debug, Default)]
struct SettingsTestApp {
    inspector: SettingsInspectorState,
}

impl FluentApp for SettingsTestApp {
    fn view(&self, _ctx: &ViewContext<'_>) -> Widget {
        self.inspector.build_widget()
    }

    fn on_action(&mut self, action: &str, _ctx: &mut AppContext) {
        let _ = self.inspector.handle_action(action);
    }

    fn on_navigation_key(&mut self, key: &str, event: KeyEvent, _ctx: &mut AppContext) -> bool {
        self.inspector.handle_navigation_key(key, event, None)
    }

    fn on_global_key(&mut self, event: KeyEvent, _ctx: &mut AppContext) -> bool {
        self.inspector.handle_global_key(event)
    }

    fn on_pointer_event(
        &mut self,
        event: PointerEvent,
        scene: &BuiltScene,
        _ctx: &mut AppContext,
    ) -> bool {
        self.inspector.handle_pointer(event, scene)
    }

    fn on_escape(&mut self, _ctx: &mut AppContext) -> bool {
        self.inspector.drag_drop.cancel()
    }

    fn on_tick(&mut self, dt_ms: f32, _ctx: &mut AppContext) -> bool {
        self.inspector.advance(dt_ms)
    }
}

#[test]
fn d2d_bridge_translates_settings_inspector_across_light_dark_and_high_contrast() -> Result<()> {
    let measurer = DirectWriteTextMeasurer::new()?;
    let mut state = SettingsInspectorState::new();
    assert!(state.handle_action(&format!("{KEY_SETTINGS_DISPLAY_EXPANDER}::header")));
    let input = InputState::new();
    let viewport = Size::new(1120.0, 740.0);

    let mut clear_colors = Vec::new();
    for mode in [ThemeMode::Light, ThemeMode::Dark, ThemeMode::HighContrast] {
        let theme = FluentTheme::for_mode(mode);
        let widget = state.build_widget();
        let scene = build_scene(&widget, viewport, &theme, &input, &measurer);
        scene.accessibility.verify_tree_integrity()?;

        let primitives = commands_to_primitives(&scene.commands);
        assert!(primitives.len() > 1);
        assert!(
            primitives_are_well_formed(&primitives),
            "D2D primitives failed well-formed check in theme {mode:?}"
        );
        if let Some(DrawPrimitive::Clear(clear)) = primitives.first() {
            clear_colors.push(*clear);
        }
    }

    // Light, Dark, and High Contrast emit distinct canvas clear colors.
    assert_eq!(clear_colors.len(), 3);
    assert_ne!(clear_colors[0], clear_colors[1]);
    assert_ne!(clear_colors[0], clear_colors[2]);
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn uia_accessibility_session_verifies_settings_inspector_roles_states_and_live_events() -> Result<()>
{
    let measurer = DirectWriteTextMeasurer::new()?;
    let mut state = SettingsInspectorState::new();
    let input = InputState::new();
    let theme = FluentTheme::dark();
    let viewport = Size::new(1120.0, 740.0);
    let mut session = AccessibilitySession::new("FORGE Phase 22A Settings & Inspector");

    // 1. Initial frame verification.
    let scene1 = build_scene(&state.build_widget(), viewport, &theme, &input, &measurer);
    let _ = session.update_tree(scene1.accessibility.clone());
    session.verify_tree_integrity()?;
    let report = session.inspect();
    assert!(
        report.valid,
        "AccessibilityReport invalid: empty_bounds={:?}, unnamed={:?}",
        report.empty_bounds_nodes, report.unnamed_interactive_nodes
    );

    for (role, expected_uia_id) in [
        (AccessibleRole::Navigation, 50033),
        (AccessibleRole::NavigationItem, 50007),
        (AccessibleRole::Expander, 50026),
        (AccessibleRole::Slider, 50015),
        (AccessibleRole::SpinButton, 50016),
        (AccessibleRole::Splitter, 50027),
        (AccessibleRole::Status, 50020),
        (AccessibleRole::Button, 50000),
    ] {
        assert!(
            report.has_role(role),
            "expected AccessibleRole::{role:?} in Settings & Inspector UIA tree"
        );
        assert_eq!(role_to_uia_control_type_id(role), expected_uia_id);
    }

    // Verify Slider and NumberBox expose full RangeValue metadata (min, max, value, step).
    let slider_nodes = session.fragments_by_role(AccessibleRole::Slider);
    assert_eq!(slider_nodes.len(), 2);
    let scale_slider = slider_nodes
        .iter()
        .find(|n| n.name == "UI Scale (%)")
        .unwrap_or_else(|| unreachable!("UI Scale slider node must exist"));
    assert_eq!(scale_slider.range_min, Some(75.0));
    assert_eq!(scale_slider.range_max, Some(200.0));
    assert_eq!(scale_slider.range_value, Some(100.0));
    assert_eq!(scale_slider.range_step, Some(5.0));
    assert_eq!(scale_slider.value.as_deref(), Some("100"));

    let spin_nodes = session.fragments_by_role(AccessibleRole::SpinButton);
    assert_eq!(spin_nodes.len(), 2);
    let scale_spin = spin_nodes
        .iter()
        .find(|n| n.name == "UI Scale (%)")
        .unwrap_or_else(|| unreachable!("UI Scale spin button node must exist"));
    assert_eq!(scale_spin.range_min, Some(75.0));
    assert_eq!(scale_spin.range_max, Some(200.0));
    assert_eq!(scale_spin.range_value, Some(100.0));
    assert_eq!(scale_spin.range_step, Some(5.0));
    assert_eq!(scale_spin.value.as_deref(), Some("100"));

    // Verify UIA snapshot includes all child fragments cleanly.
    let snap = session.to_uia_snapshot();
    assert_eq!(snap.node_count, report.node_count);
    assert_eq!(snap.fragments.len(), report.node_count);
    assert!(snap.child_fragment_count > 10);

    // 2. Mutate controls (expand SettingsExpander, adjust synchronized Slider/NumberBox)
    //    and verify live UIA announcements fire for ExpandedChanged, ValueChanged, and Status.
    assert!(state.handle_action(&format!("{KEY_SETTINGS_DISPLAY_EXPANDER}::header")));
    assert!(state.set_ui_scale(125.0));

    let scene2 = build_scene(&state.build_widget(), viewport, &theme, &input, &measurer);
    let events = session.update_tree(scene2.accessibility.clone());
    session.verify_tree_integrity()?;
    assert!(session.inspect().valid);

    assert!(
        events.iter().any(|ev| matches!(
            ev,
            AccessibilityEvent::ExpandedChanged {
                role: AccessibleRole::Expander,
                expanded: true,
                ..
            }
        )),
        "expected ExpandedChanged event for SettingsExpander, got {events:?}"
    );
    assert!(
        events.iter().any(|ev| matches!(
            ev,
            AccessibilityEvent::ValueChanged { name, value: Some(v), .. }
                if name == "UI Scale (%)" && v == "125"
        )),
        "expected ValueChanged event for UI Scale Slider/NumberBox, got {events:?}"
    );
    assert!(
        events.iter().any(|ev| matches!(
            ev,
            AccessibilityEvent::LiveRegionAnnouncement {
                live_region: LiveRegion::Polite,
                ..
            }
        )),
        "expected LiveRegionAnnouncement for InfoBadge counter update, got {events:?}"
    );
    Ok(())
}

#[test]
fn fluent_window_hosts_settings_inspector_e2e_with_d2d_rendering() -> Result<()> {
    let mut window = FluentWindow::new(
        FluentWindowConfig::new("FORGE Phase 22A D2D + UIA E2E")
            .size(1120, 740)
            .visibility(WindowVisibility::Hidden)
            .initial_theme(ThemeMode::Dark)
            .mock_clipboard(true),
        SettingsTestApp::default(),
    )?;

    let frame1 = window.render_frame()?;
    assert_eq!(frame1.frames_rendered, 1);
    window.accessibility().verify_tree_integrity()?;
    assert!(window.accessibility().inspect().valid);

    // 1. Expand Display & Visuals via real pointer click.
    let exp_rect = window
        .last_scene()
        .and_then(|s| s.rect_by_key(&format!("{KEY_SETTINGS_DISPLAY_EXPANDER}::header")))
        .unwrap_or_else(|| unreachable!("expander header rect must exist"));
    let _ = window.simulate_pointer_click(exp_rect.center())?;
    assert!(window.app().inspector.display_expander.is_expanded());

    // 2. Scrub UI Scale Slider via pointer drag and confirm synchronized NumberBox.
    let track = window
        .last_scene()
        .and_then(|s| s.slider_by_key(KEY_SETTINGS_SCALE_SLIDER))
        .map_or_else(
            || unreachable!("scale slider track rect must exist"),
            |m| m.track_rect,
        );
    let drag_end = forge_ui_core::Point::new(track.x + track.width * 0.8, track.center().y);
    window.simulate_pointer_drag(track.center(), drag_end)?;
    assert!(window.app().inspector.ui_scale_slider.value() >= 170.0);
    assert!(
        (window.app().inspector.ui_scale_slider.value()
            - window.app().inspector.ui_scale_box.value())
        .abs()
            < 1e-9
    );

    // 3. Resize SplitPane via pointer drag and verify non-overlapping panes.
    let split_m = window
        .last_scene()
        .and_then(|s| s.split_pane_by_key(KEY_SETTINGS_SPLIT))
        .cloned()
        .unwrap_or_else(|| unreachable!("split pane metrics must exist"));
    let old_ratio = window.app().inspector.split_pane.ratio();
    window.simulate_pointer_drag(
        split_m.divider_rect.center(),
        split_m.divider_rect.center().offset(-60.0, 0.0),
    )?;
    assert!(window.app().inspector.split_pane.ratio() < old_ratio);

    // 4. Drag-and-drop reorder pinned slot #2 -> #0, then test rejection onto Locked Policy Zone.
    let slot2 = window
        .last_scene()
        .and_then(|s| s.rect_by_key(&format!("{KEY_SETTINGS_PINNED_PREFIX}2")))
        .unwrap_or_else(|| unreachable!("pinned slot 2 rect must exist"));
    let slot0 = window
        .last_scene()
        .and_then(|s| s.rect_by_key(&format!("{KEY_SETTINGS_PINNED_PREFIX}0")))
        .unwrap_or_else(|| unreachable!("pinned slot 0 rect must exist"));
    window.simulate_pointer_drag(slot2.center(), slot0.center())?;
    assert_eq!(window.app().inspector.pinned_items[0].id, "hdr");

    let locked = window
        .last_scene()
        .and_then(|s| s.rect_by_key(KEY_SETTINGS_LOCKED_TARGET))
        .unwrap_or_else(|| unreachable!("locked policy zone rect must exist"));
    window.simulate_pointer_drag(slot0.center(), locked.center())?;
    assert!(window.app().inspector.last_drop_rejected);
    assert_eq!(window.app().inspector.pinned_items[0].id, "hdr");

    // 5. Navigate BreadcrumbBar + verify Ctrl+Z / Ctrl+Y round-trip inside FluentWindow.
    let crumb0 = window
        .last_scene()
        .and_then(|s| s.rect_by_key(&format!("{KEY_SETTINGS_BREADCRUMB}::item::0")))
        .unwrap_or_else(|| unreachable!("breadcrumb item 0 must exist"));
    let _ = window.simulate_pointer_click(crumb0.center())?;
    assert_eq!(window.app().inspector.breadcrumb.items().len(), 1);
    let _ = window.simulate_key(KeyEvent::Shortcut(KeyChord::ctrl(KeyCode::char('z'))))?;
    assert_eq!(window.app().inspector.breadcrumb.items().len(), 3);
    let _ = window.simulate_key(KeyEvent::Shortcut(KeyChord::ctrl(KeyCode::char('y'))))?;
    assert_eq!(window.app().inspector.breadcrumb.items().len(), 1);

    // 6. Click NumberBox '+' spin button and verify live Direct2D rendering across Light & HighContrast.
    let inc_btn = window
        .last_scene()
        .and_then(|s| s.rect_by_key(&format!("{KEY_SETTINGS_SCALE_NUMBER_BOX}::inc")))
        .unwrap_or_else(|| unreachable!("number box inc button must exist"));
    let before_inc = window.app().inspector.ui_scale_box.value();
    let _ = window.simulate_pointer_click(inc_btn.center())?;
    assert!(
        (window.app().inspector.ui_scale_box.value() - (before_inc + 5.0).min(200.0)).abs() < 1e-9
    );

    for mode in [ThemeMode::Light, ThemeMode::HighContrast, ThemeMode::Dark] {
        window.set_theme(mode)?;
        let _ = window.render_frame()?;
        window.accessibility().verify_tree_integrity()?;
        assert!(window.accessibility().inspect().valid);
    }

    Ok(())
}
