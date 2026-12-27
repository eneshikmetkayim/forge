//! Headless deterministic integration tests for Phase 20A Fluent 2 Windows 11 Explorer &
//! Settings controls (`BreadcrumbBar`, `Expander`, `SettingsCard`, `SettingsExpander`, and
//! `InfoBadge`) including UI Automation metadata and tree integrity verification.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use forge_ui_core::{AccessibleRole, KeyEvent, LiveRegion, Modifiers, NodeId, Rect};
use forge_ui_fluent::{
    BreadcrumbBar, BreadcrumbEntry, BreadcrumbItem, ExpandDirection, Expander, FluentTheme,
    InfoBadge, InfoBadgeSeverity, InfoBadgeVariant, SettingsActionSlot, SettingsCard,
    SettingsExpander,
};

#[test]
fn breadcrumb_bar_explorer_overflow_navigation_and_uia_links() {
    let mut bar = BreadcrumbBar::from_segments([
        ("sys", "System"),
        ("display", "Display"),
        ("advanced", "Advanced display"),
        ("hdr", "HDR"),
        ("calibration", "Color calibration"),
    ])
    .with_label("Settings breadcrumb")
    .with_max_visible(3);

    assert!(bar.is_overflowed());
    assert_eq!(
        bar.path_string(" > "),
        "System > Display > Advanced display > HDR > Color calibration"
    );

    let entries = bar.visible_entries();
    assert_eq!(entries.len(), 4);
    assert!(matches!(
        &entries[0],
        BreadcrumbEntry::Item { index: 0, item, is_current: false } if item.id == "sys"
    ));
    assert!(matches!(
        &entries[1],
        BreadcrumbEntry::Ellipsis { hidden_items }
            if hidden_items.len() == 2
                && hidden_items[0].id == "display"
                && hidden_items[1].id == "advanced"
    ));
    assert!(matches!(
        &entries[2],
        BreadcrumbEntry::Item { index: 3, item, is_current: false } if item.id == "hdr"
    ));
    assert!(matches!(
        &entries[3],
        BreadcrumbEntry::Item { index: 4, item, is_current: true } if item.id == "calibration"
    ));

    // UIA breadcrumb/link export while overflowed.
    let uia_before = bar.uia_metadata();
    assert_eq!(uia_before.container_name, "Settings breadcrumb");
    assert_eq!(uia_before.total_segments, 5);
    assert!(uia_before.is_overflowed);
    assert_eq!(uia_before.links.len(), 3);
    assert_eq!(uia_before.links[0].position_in_set, 1);
    assert_eq!(uia_before.links[1].position_in_set, 4);
    assert_eq!(uia_before.links[2].position_in_set, 5);
    assert_eq!(uia_before.links[2].size_of_set, 5);
    assert!(uia_before.links[2].is_current);

    let tree_before = bar.export_accessibility_tree(10, Rect::new(0.0, 0.0, 640.0, 32.0));
    assert!(tree_before.verify_tree_integrity().is_ok());
    assert_eq!(
        tree_before.nodes_by_role(AccessibleRole::Navigation).len(),
        1
    );
    assert_eq!(
        tree_before
            .nodes_by_role(AccessibleRole::NavigationItem)
            .len(),
        3
    );
    assert_eq!(tree_before.nodes_by_role(AccessibleRole::Button).len(), 1);

    // Click ellipsis opens overflow menu without mutating trail; clicking a hidden item ID navigates.
    assert!(bar.click_visible(1).is_none());
    assert!(bar.is_overflow_open());
    let nav_hidden = bar
        .navigate_to_id("display")
        .unwrap_or_else(|| unreachable!("hidden segment 'display' must be navigable by id"));
    assert_eq!(nav_hidden.target_index, 1);
    assert_eq!(nav_hidden.item.label, "Display");
    assert_eq!(nav_hidden.path.len(), 2);
    assert!(!bar.is_overflow_open());
    assert!(!bar.is_overflowed());

    // Push deeper segment and navigate via keyboard Left + Space.
    bar.push(BreadcrumbItem::new("night_light", "Night light"));
    assert_eq!(bar.items().len(), 3);
    assert_eq!(bar.focused_visible_index(), 2);
    assert!(bar.handle_key(KeyEvent::Left(Modifiers::NONE)).is_none());
    assert_eq!(bar.focused_visible_index(), 1);
    let nav_key = bar
        .handle_key(KeyEvent::Space)
        .unwrap_or_else(|| unreachable!("Space must activate focused breadcrumb segment"));
    assert_eq!(nav_key.item.id, "display");
    assert_eq!(nav_key.path.len(), 2);

    // Disabled breadcrumb ignores clicks and keys.
    let mut disabled = bar.with_enabled(false);
    assert!(disabled.click_visible(0).is_none());
    assert!(disabled.handle_key(KeyEvent::Backspace).is_none());
    assert_eq!(disabled.items().len(), 2);
}

#[test]
fn expander_settings_card_and_settings_expander_workflow_with_uia() {
    // Standalone Expander with Up direction and deterministic animation progress.
    let mut exp = Expander::new("Developer mode")
        .with_body_summary("Install apps from any source, including loose files.")
        .with_direction(ExpandDirection::Up)
        .with_animation_duration_ms(160.0);

    assert!(!exp.is_expanded());
    assert!((exp.animation_progress() - 0.0).abs() < 1e-6);
    assert!(exp.handle_key(KeyEvent::Enter));
    assert!(exp.is_expanded());
    let p1 = exp.advance(40.0);
    let p2 = exp.advance(40.0);
    let p3 = exp.advance(80.0);
    assert!(p1 > 0.0 && p2 > p1 && (p3 - 1.0).abs() < 1e-6);

    // Collapse back via Space.
    assert!(exp.handle_key(KeyEvent::Space));
    assert!(!exp.is_expanded());
    let p_down = exp.advance(80.0);
    assert!(p_down > 0.0 && p_down < 1.0);
    assert!((exp.advance(80.0) - 0.0).abs() < 1e-6);

    // Windows 11 SettingsExpander hosting nested SettingsCards and InfoBadges.
    let updates_badge = InfoBadge::numeric(5)
        .with_severity(InfoBadgeSeverity::Attention)
        .with_accessible_nouns("unread notification", "unread notifications");
    let alerts_badge = InfoBadge::numeric(128)
        .with_severity(InfoBadgeSeverity::Caution)
        .with_max_display(99);

    let card_notifications = SettingsCard::new("notifications", "Notifications")
        .with_icon_glyph("🔔")
        .with_description("Alerts from apps and senders")
        .with_action(SettingsActionSlot::Toggle {
            label: String::from("Notifications"),
            is_on: true,
        })
        .with_badge(updates_badge)
        .with_clickable(true);

    let card_focus_assist = SettingsCard::new("focus", "Focus sessions")
        .with_icon_glyph("🌙")
        .with_description("Reduce distractions with timers and Do Not Disturb")
        .with_action_summary("Off")
        .with_badge(alerts_badge)
        .with_clickable(true);

    let card_policy = SettingsCard::new("policy", "Enterprise notification policy")
        .with_description("Managed by organization administrator")
        .with_clickable(true)
        .with_enabled(false);

    let mut settings_group = SettingsExpander::new("system.notifications", "System & alerts")
        .with_icon_glyph("⚙")
        .with_description("Configure Windows 11 notifications, sounds, and focus assist")
        .with_header_action(SettingsActionSlot::Button {
            label: String::from("Manage all"),
            action_key: String::from("open_all_notifications"),
        })
        .with_header_badge(InfoBadge::dot().with_severity(InfoBadgeSeverity::Informational))
        .with_direction(ExpandDirection::Down)
        .with_animation_duration_ms(120.0)
        .with_items([card_notifications, card_focus_assist, card_policy]);

    // Collapsed: UIA reports expanded = false and 0 visible child cards.
    let collapsed_tree =
        settings_group.export_accessibility_tree(500, Rect::new(0.0, 0.0, 720.0, 300.0));
    assert!(collapsed_tree.verify_tree_integrity().is_ok());
    assert_eq!(
        collapsed_tree.root_node().and_then(|n| n.expanded),
        Some(false)
    );
    assert_eq!(collapsed_tree.len(), 1);
    assert_eq!(settings_group.activate_item("notifications"), None);

    // Expand via Enter and complete deterministic animation.
    assert!(settings_group.handle_key(KeyEvent::Enter));
    assert!((settings_group.advance(120.0) - 1.0).abs() < 1e-6);
    assert!(settings_group.uia_expand_collapse().is_expanded);
    assert_eq!(settings_group.visible_items().len(), 3);
    assert_eq!(
        settings_group.activate_item("notifications"),
        Some("notifications")
    );
    assert_eq!(settings_group.activate_item("focus"), Some("focus"));
    assert_eq!(settings_group.activate_item("policy"), None);

    let expanded_tree =
        settings_group.export_accessibility_tree(500, Rect::new(0.0, 0.0, 720.0, 300.0));
    assert!(expanded_tree.verify_tree_integrity().is_ok());
    assert_eq!(
        expanded_tree.root_node().and_then(|n| n.expanded),
        Some(true)
    );
    assert_eq!(expanded_tree.len(), 4);
    assert_eq!(
        expanded_tree
            .node(NodeId::new(501))
            .and_then(|n| n.value.as_deref()),
        Some("Notifications: On")
    );
    assert_eq!(
        expanded_tree.node(NodeId::new(503)).map(|n| n.enabled),
        Some(false)
    );
}

#[test]
fn info_badge_all_variants_severities_contrast_and_accessible_labels() {
    let dark = FluentTheme::dark();
    let light = FluentTheme::light();

    let unread = InfoBadge::numeric(5)
        .with_severity(InfoBadgeSeverity::Attention)
        .with_accessible_nouns("unread notification", "unread notifications");
    assert_eq!(unread.variant, InfoBadgeVariant::Numeric(5));
    assert_eq!(unread.display_text().as_deref(), Some("5"));
    assert_eq!(unread.accessible_label(), "5 unread notifications");

    let overflow = InfoBadge::numeric(420)
        .with_max_display(99)
        .with_severity(InfoBadgeSeverity::Critical);
    assert_eq!(overflow.display_text().as_deref(), Some("99+"));
    assert_eq!(overflow.accessible_label(), "99+ items");

    let badge_node =
        overflow.to_accessible_node(NodeId::new(77), Rect::new(10.0, 10.0, 28.0, 18.0));
    assert_eq!(badge_node.role, AccessibleRole::Alert);
    assert_eq!(badge_node.live_region, LiveRegion::Assertive);
    assert_eq!(badge_node.name, "99+ items");
    assert_eq!(badge_node.value.as_deref(), Some("99+"));

    let icon_badge = InfoBadge::icon("!").with_severity(InfoBadgeSeverity::Caution);
    assert_eq!(icon_badge.display_text().as_deref(), Some("!"));
    assert_eq!(icon_badge.accessible_label(), "Caution (!)");

    let dot_badge = InfoBadge::dot().with_severity(InfoBadgeSeverity::Success);
    assert_eq!(dot_badge.display_text(), None);
    assert_eq!(dot_badge.accessible_label(), "Success indicator");

    for severity in InfoBadgeSeverity::all() {
        let dark_ratio = severity
            .background_color(&dark)
            .contrast_ratio(severity.foreground_color(&dark));
        let light_ratio = severity
            .background_color(&light)
            .contrast_ratio(severity.foreground_color(&light));
        assert!(
            dark_ratio >= 4.5,
            "dark theme InfoBadge severity {severity:?} contrast {dark_ratio:.2} < 4.5",
        );
        assert!(
            light_ratio >= 4.5,
            "light theme InfoBadge severity {severity:?} contrast {light_ratio:.2} < 4.5",
        );
    }
}
