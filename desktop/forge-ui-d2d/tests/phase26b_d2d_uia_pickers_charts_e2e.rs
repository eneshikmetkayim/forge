//! End-to-end Phase 26B Direct2D display-list translation (`commands_to_primitives` +
//! `primitives_are_well_formed`) and UI Automation (`AccessibilitySession`) verification for
//! `CalendarDatePicker`, `AutoSuggestBox`, `ColorPicker`, and vector `DataChart` across
//! Light, Dark, and High-Contrast themes.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use forge_foundation::Result;
use forge_ui_accessibility::{
    AccessibilityEvent, AccessibilitySession, role_to_uia_control_type_id,
};
use forge_ui_core::{AccessibleRole, InputState, KeyEvent, Length, LiveRegion, Modifiers, Size};
use forge_ui_d2d::{DirectWriteTextMeasurer, commands_to_primitives, primitives_are_well_formed};
use forge_ui_fluent::{
    AutoSuggestBox, CalendarDate, CalendarDatePicker, ChartColorToken, ChartKind, ChartPoint,
    ChartSeries, ColorPicker, DataChart, FluentTheme, RgbColor, ThemeMode, Widget, build_scene,
};
use forge_windows::DrawPrimitive;

fn build_phase26b_dashboard(
    date_picker: &CalendarDatePicker,
    auto_suggest: &AutoSuggestBox,
    color_picker: &ColorPicker,
    line_chart: &DataChart,
    bar_chart: &DataChart,
    sparkline: &DataChart,
) -> Widget {
    Widget::column(vec![
        Widget::row(vec![
            Widget::calendar_date_picker(date_picker).key("d2d_date_picker"),
            Widget::auto_suggest_box(auto_suggest).key("d2d_auto_suggest"),
            Widget::data_chart(sparkline)
                .width(Length::Fixed(180.0))
                .height(Length::Fixed(40.0))
                .key("d2d_sparkline"),
        ]),
        Widget::row(vec![
            Widget::color_picker(color_picker).key("d2d_color_picker"),
            Widget::column(vec![
                Widget::data_chart(line_chart)
                    .width(Length::Fill)
                    .height(Length::Fixed(210.0))
                    .key("d2d_line_chart"),
                Widget::data_chart(bar_chart)
                    .width(Length::Fill)
                    .height(Length::Fixed(210.0))
                    .key("d2d_bar_chart"),
            ]),
        ]),
    ])
}

#[test]
fn phase26b_d2d_translation_across_light_dark_and_high_contrast() -> Result<()> {
    let measurer = DirectWriteTextMeasurer::new()?;
    let mut date_picker = CalendarDatePicker::new(
        "Target Date",
        CalendarDate::parse_iso("2024-02-29").unwrap_or(CalendarDate::MIN),
    );
    let _ = date_picker.open_popup();

    let mut auto_suggest = AutoSuggestBox::new(
        "Dashboard Search",
        "Search metrics...",
        vec![
            String::from("Frame Time"),
            String::from("GC Pause"),
            String::from("JIT Frame Count"),
        ],
    );
    auto_suggest.set_query("frame");
    let _ = auto_suggest.handle_key(KeyEvent::Down(Modifiers::NONE));

    let color_picker = ColorPicker::new("Series Color", RgbColor::rgb(0, 95, 184))
        .with_show_alpha(true)
        .with_contrast_background(RgbColor::WHITE);

    let line_chart = DataChart::new("Latency (ms)", ChartKind::Line)
        .with_series(
            ChartSeries::new(
                "p95",
                vec![
                    ChartPoint::new("T0", 12.0),
                    ChartPoint::new("T1", f64::NAN),
                    ChartPoint::new("T2", 18.5),
                    ChartPoint::new("T3", 15.0),
                ],
            )
            .with_color_token(ChartColorToken::Accent),
        )
        .with_hovered_point(Some((0, 2)));

    let bar_chart = DataChart::new("Delta", ChartKind::Bar).with_series(
        ChartSeries::new(
            "Net",
            vec![
                ChartPoint::new("Q1", -15.0),
                ChartPoint::new("Q2", 28.0),
                ChartPoint::new("Q3", 12.0),
            ],
        )
        .with_color_token(ChartColorToken::Success),
    );

    let sparkline = DataChart::new("Trend", ChartKind::Sparkline).with_series(ChartSeries::new(
        "Trend",
        vec![
            ChartPoint::value_only(4.0),
            ChartPoint::value_only(6.0),
            ChartPoint::value_only(5.0),
            ChartPoint::value_only(9.0),
        ],
    ));

    let widget = build_phase26b_dashboard(
        &date_picker,
        &auto_suggest,
        &color_picker,
        &line_chart,
        &bar_chart,
        &sparkline,
    );
    let input = InputState::new();
    let viewport = Size::new(1120.0, 740.0);

    let mut clear_colors = Vec::new();
    for mode in [ThemeMode::Light, ThemeMode::Dark, ThemeMode::HighContrast] {
        let theme = FluentTheme::for_mode(mode);
        let scene = build_scene(&widget, viewport, &theme, &input, &measurer);
        scene.accessibility.verify_tree_integrity()?;

        let primitives = commands_to_primitives(&scene.commands);
        assert!(primitives.len() > 20);
        assert!(
            primitives_are_well_formed(&primitives),
            "D2D primitives failed well-formed check in theme {mode:?}"
        );
        if let Some(DrawPrimitive::Clear(clear)) = primitives.first() {
            clear_colors.push(*clear);
        }
    }

    assert_eq!(clear_colors.len(), 3);
    assert_ne!(clear_colors[0], clear_colors[1]);
    assert_ne!(clear_colors[0], clear_colors[2]);
    Ok(())
}

#[test]
fn phase26b_uia_accessibility_session_verifies_roles_integrity_and_live_events() -> Result<()> {
    let measurer = DirectWriteTextMeasurer::new()?;
    let mut date_picker = CalendarDatePicker::new(
        "Release Date",
        CalendarDate::parse_iso("2024-02-28").unwrap_or(CalendarDate::MIN),
    );
    let mut auto_suggest = AutoSuggestBox::new(
        "Command Search",
        "Search...",
        vec![
            String::from("Chart Export"),
            String::from("Color Theme"),
            String::from("Calendar Sync"),
        ],
    );
    let mut color_picker = ColorPicker::new("Accent", RgbColor::rgb(0, 95, 184))
        .with_contrast_background(RgbColor::WHITE);
    let line_chart = DataChart::new("Metrics", ChartKind::Line).with_series(ChartSeries::new(
        "RPS",
        vec![ChartPoint::new("A", 10.0), ChartPoint::new("B", 20.0)],
    ));
    let bar_chart = DataChart::new("Counts", ChartKind::Bar).with_series(ChartSeries::new(
        "Jobs",
        vec![ChartPoint::new("A", 5.0), ChartPoint::new("B", 9.0)],
    ));
    let sparkline = DataChart::new("Mini", ChartKind::Sparkline).with_series(ChartSeries::new(
        "Mini",
        vec![ChartPoint::value_only(1.0), ChartPoint::value_only(2.0)],
    ));

    let input = InputState::new();
    let theme = FluentTheme::dark();
    let viewport = Size::new(1120.0, 740.0);
    let mut session = AccessibilitySession::new("FORGE Phase 26B Dashboard");

    // Frame 1: collapsed pickers.
    let w1 = build_phase26b_dashboard(
        &date_picker,
        &auto_suggest,
        &color_picker,
        &line_chart,
        &bar_chart,
        &sparkline,
    );
    let scene1 = build_scene(&w1, viewport, &theme, &input, &measurer);
    let _ = session.update_tree(scene1.accessibility);
    session.verify_tree_integrity()?;
    let report1 = session.inspect();
    assert!(
        report1.valid,
        "AccessibilityReport invalid: empty_bounds={:?}, unnamed={:?}",
        report1.empty_bounds_nodes, report1.unnamed_interactive_nodes
    );

    for (role, uia_id) in [
        (AccessibleRole::ComboBox, 50003),
        (AccessibleRole::Slider, 50015),
        (AccessibleRole::TextInput, 50004),
        (AccessibleRole::Status, 50020),
        (AccessibleRole::Button, 50000),
    ] {
        assert!(report1.has_role(role));
        assert_eq!(role_to_uia_control_type_id(role), uia_id);
    }

    // Frame 2: open CalendarDatePicker, type query into AutoSuggestBox, change ColorPicker hex.
    assert!(date_picker.open_popup());
    auto_suggest.set_query("c");
    assert!(color_picker.apply_hex("#000000").is_ok());

    let w2 = build_phase26b_dashboard(
        &date_picker,
        &auto_suggest,
        &color_picker,
        &line_chart,
        &bar_chart,
        &sparkline,
    );
    let scene2 = build_scene(&w2, viewport, &theme, &input, &measurer);
    let events = session.update_tree(scene2.accessibility);
    session.verify_tree_integrity()?;
    assert!(session.inspect().valid);

    assert!(
        events.iter().any(|ev| matches!(
            ev,
            AccessibilityEvent::ExpandedChanged {
                role: AccessibleRole::ComboBox,
                expanded: true,
                ..
            }
        )),
        "expected ExpandedChanged event for opened CalendarDatePicker/AutoSuggestBox, got {events:?}"
    );
    assert!(
        events.iter().any(|ev| matches!(
            ev,
            AccessibilityEvent::LiveRegionAnnouncement {
                live_region: LiveRegion::Polite,
                ..
            }
        )),
        "expected LiveRegionAnnouncement for AutoSuggestBox / WCAG contrast update, got {events:?}"
    );

    let snap = session.to_uia_snapshot();
    assert_eq!(snap.node_count, session.inspect().node_count);
    assert!(snap.child_fragment_count > 40);
    Ok(())
}
