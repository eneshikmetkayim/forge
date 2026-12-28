//! End-to-end `forge-ui-d2d` + `forge-ui-accessibility` bridge tests for Phase 32A
//! Workspace & Developer Shell controls (`CommandPalette`, `ToastHost`, `CodeEditor`),
//! verifying `Direct2D` primitive translation safety, UIA control-type mapping, and live
//! accessibility announcements across Light, Dark, and High-Contrast themes.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use forge_ui_accessibility::{
    AccessibilityEvent, AccessibilitySession, role_to_uia_control_type_id,
};
use forge_ui_core::{
    AccessibleRole, Edges, EstimatedTextMeasurer, InputState, Length, LiveRegion, Size,
};
use forge_ui_d2d::{commands_to_primitives, primitives_are_well_formed};
use forge_ui_fluent::{
    CodeEditorState, CommandPaletteItem, CommandPaletteState, FluentTheme, SyntaxLanguage,
    TextPosition, ToastHostState, ToastSeverity, Widget, build_scene,
};

#[test]
#[allow(clippy::too_many_lines)]
fn phase32a_d2d_primitives_and_uia_session_verify_workspace_controls_across_all_themes() {
    assert_eq!(
        role_to_uia_control_type_id(AccessibleRole::SearchBox),
        50004
    );
    assert_eq!(
        role_to_uia_control_type_id(AccessibleRole::LiveRegion),
        50026
    );
    assert_eq!(
        role_to_uia_control_type_id(AccessibleRole::CodeEditor),
        50030
    );

    let mut palette = CommandPaletteState::new(vec![
        CommandPaletteItem::new("editor.rust", "Switch to Rust")
            .category("Language")
            .shortcut_hint("Alt+1"),
        CommandPaletteItem::new("editor.json", "Switch to JSON")
            .category("Language")
            .shortcut_hint("Alt+3"),
    ]);
    let _ = palette.open();

    let mut toasts = ToastHostState::new().with_max_visible(3);
    let _ = toasts.push_toast(
        "Workspace Ready",
        "Phase 32A shell initialized",
        ToastSeverity::Success,
        Some(4_000),
        false,
        Some(String::from("View")),
        Some(String::from("ws.view")),
    );

    let mut editor = CodeEditorState::new(
        "app.rs",
        SyntaxLanguage::Rust,
        "pub fn main() {\n    let x: usize = 42;\n}\n",
    );
    editor.set_cursor(TextPosition::new(0, 14));

    let root = Widget::overlay(vec![
        Widget::column(vec![
            Widget::code_editor(&editor)
                .width(Length::Fill)
                .height(Length::Fixed(260.0))
                .key("d2d_code_editor"),
        ])
        .padding(Edges::all(12.0)),
        Widget::toast_stack(&toasts).key("d2d_toast_stack"),
        Widget::command_palette(&palette).key("d2d_command_palette"),
    ]);

    let mut session = AccessibilitySession::new("FORGE Phase 32A D2D Bridge");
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
        let primitives = commands_to_primitives(&scene.commands);
        assert!(
            primitives_are_well_formed(&primitives),
            "malformed D2D primitives for {:?}",
            theme.mode
        );

        let _ = session.update_tree(scene.accessibility);
        assert!(session.verify_tree_integrity().is_ok());
        let report = session.inspect();
        assert!(report.valid, "invalid UIA report: {report:?}");
        assert!(report.has_role(AccessibleRole::Dialog));
        assert!(report.has_role(AccessibleRole::SearchBox));
        assert!(report.has_role(AccessibleRole::ListItem));
        assert!(report.has_role(AccessibleRole::LiveRegion));
        assert!(report.has_role(AccessibleRole::Alert));
        assert!(report.has_role(AccessibleRole::CodeEditor));
    }

    // Pushing an error toast emits an Assertive LiveRegionAnnouncement in AccessibilitySession.
    let _ = toasts.push_toast(
        "Build Fault",
        "Simulated error toast",
        ToastSeverity::Error,
        None,
        true,
        None,
        None,
    );
    let root_with_err = Widget::overlay(vec![
        Widget::code_editor(&editor).key("d2d_code_editor"),
        Widget::toast_stack(&toasts).key("d2d_toast_stack"),
    ]);
    let scene_err = build_scene(
        &root_with_err,
        Size::new(960.0, 620.0),
        &FluentTheme::dark(),
        &InputState::new(),
        &EstimatedTextMeasurer,
    );
    let events = session.update_tree(scene_err.accessibility);
    assert!(events.iter().any(|ev| matches!(
        ev,
        AccessibilityEvent::LiveRegionAnnouncement {
            live_region: LiveRegion::Assertive,
            ..
        }
    )));
}
