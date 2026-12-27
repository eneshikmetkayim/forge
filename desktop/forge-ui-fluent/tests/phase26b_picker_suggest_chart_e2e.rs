//! Comprehensive headless E2E tests for Phase 26B Fluent 2 controls:
//! `CalendarDatePicker`, `AutoSuggestBox`, WCAG 2.1 `ColorPicker`, and vector `DataChart`
//! (`Line`, `Bar`, `Sparkline`), verifying domain invariants, keyboard/pointer workflows,
//! UIA tree integrity, and zero-NaN / non-negative display-list emission across Light,
//! Dark, and High-Contrast themes.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use forge_ui_core::{
    AccessibleRole, DisplayList, DrawCommand, EstimatedTextMeasurer, InputState, KeyEvent, Length,
    LiveRegion, Modifiers, Rect, Size,
};
use forge_ui_fluent::{
    AutoSuggestBox, AutoSuggestOutcome, CALENDAR_GRID_CELLS, CalendarDate, CalendarDateError,
    CalendarDatePicker, ChartColorToken, ChartKind, ChartPoint, ChartSeries, ColorChannel,
    ColorParseError, ColorPicker, DataChart, FluentTheme, HsvColor, RgbColor, ThemeMode, Weekday,
    Widget, build_scene, contrast_ratio, days_in_month, is_leap_year, meets_wcag_aa,
    meets_wcag_aaa,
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
#[allow(clippy::too_many_lines)]
fn phase26b_calendar_date_picker_leap_years_bounds_navigation_and_grid_invariants() {
    // Century & quadrennial leap-year rules.
    assert!(!is_leap_year(1900));
    assert!(is_leap_year(2000));
    assert!(is_leap_year(2024));
    assert!(!is_leap_year(2023));
    assert_eq!(days_in_month(1900, 2), 28);
    assert_eq!(days_in_month(2000, 2), 29);
    assert_eq!(days_in_month(2024, 2), 29);
    assert_eq!(days_in_month(2023, 2), 28);

    // Leap year transition: 2024-02-28 -> 2024-02-29 -> 2024-03-01.
    let leap_start = CalendarDate::parse_iso("2024-02-28").unwrap_or(CalendarDate::MIN);
    assert_eq!(leap_start.format_iso(), "2024-02-28");
    let mut leap_picker = CalendarDatePicker::new("Launch Date", leap_start);
    assert!(leap_picker.open_popup());
    assert!(leap_picker.handle_key(KeyEvent::Right(Modifiers::NONE)));
    assert_eq!(leap_picker.focused_date.format_iso(), "2024-02-29");
    assert_eq!(leap_picker.focused_date.weekday(), Weekday::Thursday);
    assert!(leap_picker.handle_key(KeyEvent::Right(Modifiers::NONE)));
    assert_eq!(leap_picker.focused_date.format_iso(), "2024-03-01");
    assert_eq!(leap_picker.focused_date.weekday(), Weekday::Friday);
    assert_eq!(leap_picker.visible_month, 3);

    // Non-leap year transition: 2023-02-28 -> 2023-03-01.
    let non_leap_start = CalendarDate::parse_iso("2023-02-28").unwrap_or(CalendarDate::MIN);
    let mut non_leap_picker = CalendarDatePicker::new("Audit Date", non_leap_start);
    assert!(non_leap_picker.open_popup());
    assert!(non_leap_picker.handle_key(KeyEvent::Right(Modifiers::NONE)));
    assert_eq!(non_leap_picker.focused_date.format_iso(), "2023-03-01");
    assert_eq!(non_leap_picker.focused_date.weekday(), Weekday::Wednesday);

    // Strict ISO parsing rejects invalid dates.
    assert_eq!(
        CalendarDate::parse_iso("2023-02-29"),
        Err(CalendarDateError::InvalidDay)
    );
    assert_eq!(
        CalendarDate::parse_iso("1900-02-29"),
        Err(CalendarDateError::InvalidDay)
    );
    assert_eq!(
        CalendarDate::parse_iso("2024-04-31"),
        Err(CalendarDateError::InvalidDay)
    );
    assert_eq!(
        CalendarDate::parse_iso("2024-13-01"),
        Err(CalendarDateError::InvalidMonth)
    );
    assert_eq!(
        CalendarDate::parse_iso("2024/02/28"),
        Err(CalendarDateError::InvalidFormat)
    );

    // Min/max clamping & out-of-range rejection.
    let min_d = CalendarDate::parse_iso("2024-02-20").unwrap_or(CalendarDate::MIN);
    let max_d = CalendarDate::parse_iso("2024-03-10").unwrap_or(CalendarDate::MAX);
    let mut bounded =
        CalendarDatePicker::new("Window", leap_start).with_bounds(Some(min_d), Some(max_d));

    let too_early = CalendarDate::parse_iso("2024-02-19").unwrap_or(CalendarDate::MIN);
    let too_late = CalendarDate::parse_iso("2024-03-11").unwrap_or(CalendarDate::MAX);
    assert!(!bounded.select_date(too_early));
    assert!(!bounded.select_date(too_late));
    assert_eq!(bounded.selected_date, Some(leap_start));
    assert_eq!(
        bounded.try_select_iso("2024-03-15"),
        Err(CalendarDateError::OutOfRange)
    );
    assert_eq!(bounded.clamp_date(too_early), min_d);
    assert_eq!(bounded.clamp_date(too_late), max_d);

    // Keyboard navigation: Up/Down (±7d), PageUp/PageDown (±1m), Space commit, Escape cancel.
    assert!(bounded.open_popup());
    assert!(bounded.handle_key(KeyEvent::Up(Modifiers::NONE))); // 2024-02-21
    assert_eq!(bounded.focused_date.format_iso(), "2024-02-21");
    assert!(bounded.handle_key(KeyEvent::Up(Modifiers::NONE))); // clamps to 2024-02-20
    assert_eq!(bounded.focused_date, min_d);
    assert!(bounded.handle_key(KeyEvent::PageDown(Modifiers::NONE))); // clamps to 2024-03-10
    assert_eq!(bounded.focused_date, max_d);
    assert!(bounded.handle_key(KeyEvent::Escape));
    assert!(!bounded.is_open());
    assert_eq!(bounded.selected_date, Some(leap_start));

    assert!(bounded.open_popup());
    assert!(bounded.handle_key(KeyEvent::Down(Modifiers::NONE))); // 2024-03-06
    assert_eq!(bounded.focused_date.format_iso(), "2024-03-06");
    assert!(bounded.handle_key(KeyEvent::Space));
    assert!(!bounded.is_open());
    assert_eq!(
        bounded
            .selected_date
            .map(CalendarDate::format_iso)
            .as_deref(),
        Some("2024-03-06")
    );

    // 6x7 calendar grid invariants across Leap Feb 2024.
    let mut grid_picker =
        CalendarDatePicker::new("Feb 2024", leap_start).with_bounds(Some(min_d), Some(max_d));
    let grid = grid_picker.calendar_grid();
    assert_eq!(grid.len(), CALENDAR_GRID_CELLS);
    for (idx, cell) in grid.iter().enumerate() {
        assert_eq!(cell.row, idx / 7);
        assert_eq!(cell.col, idx % 7);
        assert_eq!(cell.in_current_month, !cell.is_leading && !cell.is_trailing);
        if idx > 0 {
            assert_eq!(cell.date.days_since(grid[idx - 1].date), 1);
        }
        assert_eq!(cell.is_disabled, !grid_picker.is_date_allowed(cell.date));
    }
    assert_eq!(grid.iter().filter(|c| c.in_current_month).count(), 29);
    assert!(grid.iter().any(|c| c.is_leading));
    assert!(grid.iter().any(|c| c.is_trailing));
    assert_eq!(grid.iter().filter(|c| c.is_selected).count(), 1);
    assert_eq!(grid.iter().filter(|c| c.is_focused).count(), 1);

    // Month/year navigation helpers.
    let _ = grid_picker.next_year();
    assert_eq!(grid_picker.visible_year, 2024); // clamped to max_d in 2024
    let mut unbounded = CalendarDatePicker::new("Unbounded", leap_start);
    assert!(unbounded.next_year());
    assert_eq!(unbounded.focused_date.format_iso(), "2025-02-28");
    assert!(unbounded.prev_year());
    assert_eq!(unbounded.focused_date.format_iso(), "2024-02-28");
    assert!(unbounded.prev_month());
    assert_eq!(unbounded.focused_date.format_iso(), "2024-01-28");
}

#[test]
fn phase26b_auto_suggest_box_ranking_keyboard_clear_and_empty_results() {
    let mut suggest = AutoSuggestBox::new(
        "Command Palette",
        "Search commands...",
        vec![
            String::from("Export DataChart PNG"),
            String::from("DataChart: Line"),
            String::from("datachart: bar"),
            String::from("Toggle DataChart Grid"),
            String::from("CalendarDatePicker"),
            String::from("ColorPicker"),
        ],
    )
    .with_max_visible_suggestions(3);

    // Prefix matches strictly precede substring matches (case-insensitive).
    suggest.set_query("DATA");
    let ranked = suggest.ranked_suggestions();
    assert_eq!(ranked.len(), 4);
    assert_eq!(ranked[0].text, "DataChart: Line");
    assert!(ranked[0].is_prefix_match);
    assert_eq!(ranked[1].text, "datachart: bar");
    assert!(ranked[1].is_prefix_match);
    assert_eq!(ranked[2].text, "Export DataChart PNG");
    assert!(!ranked[2].is_prefix_match);
    assert_eq!(ranked[3].text, "Toggle DataChart Grid");
    assert!(!ranked[3].is_prefix_match);

    // Visible list respects max_visible_suggestions while UIA reports total matches.
    let visible = suggest.visible_suggestions();
    assert_eq!(visible.len(), 3);
    let uia = suggest.uia_metadata();
    assert_eq!(uia.total_matches, 4);
    assert_eq!(uia.visible_matches, 3);
    assert_eq!(uia.announcement, "4 suggestions available");
    assert!(uia.expanded);

    // Keyboard Down/Up cycling with wrap-around, then Escape closes without losing query.
    assert_eq!(
        suggest.handle_key(KeyEvent::Down(Modifiers::NONE)),
        AutoSuggestOutcome::None
    );
    assert_eq!(suggest.highlighted_index, Some(0));
    assert_eq!(
        suggest.handle_key(KeyEvent::Up(Modifiers::NONE)),
        AutoSuggestOutcome::None
    );
    assert_eq!(suggest.highlighted_index, Some(2));
    assert_eq!(
        suggest.handle_key(KeyEvent::Down(Modifiers::NONE)),
        AutoSuggestOutcome::None
    );
    assert_eq!(suggest.highlighted_index, Some(0));
    assert_eq!(
        suggest.handle_key(KeyEvent::Escape),
        AutoSuggestOutcome::Dismissed
    );
    assert!(!suggest.popup_open);
    assert_eq!(suggest.query, "DATA");

    // Enter with closed popup submits raw query.
    assert_eq!(
        suggest.handle_key(KeyEvent::Enter),
        AutoSuggestOutcome::QuerySubmitted(String::from("DATA"))
    );

    // Down re-opens and selects index 1 via Enter.
    let _ = suggest.handle_key(KeyEvent::Down(Modifiers::NONE));
    let _ = suggest.handle_key(KeyEvent::Down(Modifiers::NONE));
    assert_eq!(suggest.highlighted_index, Some(1));
    assert_eq!(
        suggest.handle_key(KeyEvent::Enter),
        AutoSuggestOutcome::SuggestionChosen(String::from("datachart: bar"))
    );
    assert_eq!(suggest.query, "datachart: bar");
    assert!(!suggest.popup_open);

    // Clear resets query & popup.
    assert_eq!(suggest.clear(), AutoSuggestOutcome::Cleared);
    assert_eq!(suggest.query, "");
    assert!(!suggest.popup_open);

    // Empty-result behavior.
    suggest.set_query("zzzz-no-match");
    assert!(suggest.popup_open);
    assert_eq!(suggest.visible_suggestions().len(), 0);
    assert_eq!(suggest.uia_metadata().announcement, "No suggestions");
    assert_eq!(
        suggest.handle_key(KeyEvent::Down(Modifiers::NONE)),
        AutoSuggestOutcome::None
    );
    assert_eq!(suggest.highlighted_index, None);
    assert_eq!(
        suggest.handle_key(KeyEvent::Enter),
        AutoSuggestOutcome::QuerySubmitted(String::from("zzzz-no-match"))
    );
}

#[test]
fn phase26b_color_picker_hsv_rgb_hex_and_exact_wcag_21_contrast() {
    // Dense RGB <-> HSV round-trip accuracy across primary, gray, and chromatic samples.
    for r in (0_u16..=255).step_by(17) {
        for g in (0_u16..=255).step_by(51) {
            for b in (0_u16..=255).step_by(51) {
                #[allow(clippy::cast_possible_truncation)]
                let rgb = RgbColor::rgba(r as u8, g as u8, b as u8, 204);
                let hsv = rgb.to_hsv();
                assert!(hsv.h.is_finite() && (0.0..=360.0).contains(&hsv.h));
                assert!(hsv.s.is_finite() && (0.0..=1.0).contains(&hsv.s));
                assert!(hsv.v.is_finite() && (0.0..=1.0).contains(&hsv.v));
                assert!(hsv.a.is_finite() && (0.0..=1.0).contains(&hsv.a));
                assert_eq!(hsv.to_rgb(), rgb, "round-trip mismatch for {rgb:?}");
            }
        }
    }

    // NaN / Infinity safety on HsvColor.
    let sanitized = HsvColor::new(f32::NAN, -5.0, 2.5, f32::INFINITY);
    assert!((sanitized.h - 0.0).abs() < f32::EPSILON);
    assert!((sanitized.s - 0.0).abs() < f32::EPSILON);
    assert!((sanitized.v - 1.0).abs() < f32::EPSILON);
    assert!((sanitized.a - 0.0).abs() < f32::EPSILON);

    // Strict #RRGGBB & #AARRGGBB hex parsing + invalid-hex rejection.
    assert_eq!(RgbColor::from_hex("#005fb8"), Ok(RgbColor::rgb(0, 95, 184)));
    assert_eq!(
        RgbColor::from_hex("#80C42B1C"),
        Ok(RgbColor::rgba(196, 43, 28, 128))
    );
    for invalid in [
        "",
        "005FB8",
        "#FFF",
        "#12345",
        "#1234567",
        "#123456789",
        " #005FB8",
        "#005FB8 ",
        "#ZZZZZZ",
        "#00GG11",
    ] {
        assert!(
            RgbColor::from_hex(invalid).is_err(),
            "expected error for invalid hex {invalid:?}"
        );
    }
    assert_eq!(
        RgbColor::from_hex("#12345G"),
        Err(ColorParseError::InvalidHexDigit)
    );

    // Exact WCAG 2.1 contrast ratios and AA/AAA thresholds.
    let bw = contrast_ratio(RgbColor::BLACK, RgbColor::WHITE);
    let wb = contrast_ratio(RgbColor::WHITE, RgbColor::BLACK);
    assert!((bw - 21.0).abs() < 1e-4, "expected 21.0, got {bw}");
    assert!((bw - wb).abs() < 1e-6);

    let same = contrast_ratio(RgbColor::rgb(0, 95, 184), RgbColor::rgb(0, 95, 184));
    assert!((same - 1.0).abs() < 1e-5, "expected 1.0, got {same}");

    assert!(meets_wcag_aa(4.5, false));
    assert!(!meets_wcag_aa(4.49, false));
    assert!(meets_wcag_aa(3.0, true));
    assert!(!meets_wcag_aa(2.99, true));
    assert!(meets_wcag_aaa(7.0, false));
    assert!(!meets_wcag_aaa(6.99, false));
    assert!(meets_wcag_aaa(4.5, true));
    assert!(!meets_wcag_aaa(4.49, true));
    assert!(!meets_wcag_aa(f32::NAN, false));
    assert!(!meets_wcag_aaa(f32::NAN, true));

    // Interactive ColorPicker sync: hex, swatch selection, keyboard channel stepping.
    let mut picker = ColorPicker::new("Surface Accent", RgbColor::rgb(0, 95, 184))
        .with_show_alpha(true)
        .with_contrast_background(RgbColor::WHITE);
    assert_eq!(picker.hex_input(), "#FF005FB8");
    assert!(picker.contrast_report().aa_normal);

    assert!(picker.apply_hex("#invalid").is_err());
    assert_eq!(picker.rgb(), RgbColor::rgb(0, 95, 184));

    assert!(picker.apply_hex("#FF000000").is_ok());
    assert!(picker.contrast_report().aaa_normal);
    assert_eq!(picker.contrast_report().level_label(), "AAA");

    assert!(picker.select_swatch(2));
    assert_eq!(picker.rgb(), picker.swatches[2]);

    picker.active_channel = ColorChannel::Alpha;
    assert!(picker.handle_key(KeyEvent::PageDown(Modifiers::NONE)));
    assert!(picker.hsv().a < 1.0);
    assert_eq!(picker.hex_input().len(), 9);
}

#[test]
#[allow(clippy::too_many_lines)]
fn phase26b_data_chart_kinds_edge_cases_hit_testing_and_theme_display_lists() {
    let bounds = Rect::new(16.0, 16.0, 480.0, 240.0);

    // Construct comprehensive edge-case datasets for Line, Bar, and Sparkline.
    let scenarios: Vec<(&str, DataChart)> = vec![
        (
            "line_normal_multi",
            DataChart::new("CPU & Memory (%)", ChartKind::Line)
                .with_series(
                    ChartSeries::new(
                        "CPU",
                        vec![
                            ChartPoint::new("00s", 22.0),
                            ChartPoint::new("10s", 48.0),
                            ChartPoint::new("20s", 64.0),
                            ChartPoint::new("30s", 39.0),
                        ],
                    )
                    .with_color_token(ChartColorToken::Accent),
                )
                .with_series(
                    ChartSeries::new(
                        "Memory",
                        vec![
                            ChartPoint::new("00s", 55.0),
                            ChartPoint::new("10s", 58.0),
                            ChartPoint::new("20s", 61.0),
                            ChartPoint::new("30s", 60.0),
                        ],
                    )
                    .with_color_token(ChartColorToken::Success),
                )
                .with_hovered_point(Some((0, 2))),
        ),
        (
            "bar_negative_and_positive",
            DataChart::new("Net Delta", ChartKind::Bar)
                .with_series(
                    ChartSeries::new(
                        "Delta",
                        vec![
                            ChartPoint::new("Q1", -25.0),
                            ChartPoint::new("Q2", 0.0),
                            ChartPoint::new("Q3", 40.0),
                            ChartPoint::new("Q4", -12.5),
                        ],
                    )
                    .with_color_token(ChartColorToken::Warning),
                )
                .with_hovered_point(Some((0, 0))),
        ),
        (
            "sparkline_normal",
            DataChart::new("Latency Spark", ChartKind::Sparkline).with_series(
                ChartSeries::new(
                    "p95",
                    vec![
                        ChartPoint::value_only(12.0),
                        ChartPoint::value_only(14.5),
                        ChartPoint::value_only(11.0),
                        ChartPoint::value_only(19.2),
                    ],
                )
                .with_color_token(ChartColorToken::Accent),
            ),
        ),
        ("line_empty", DataChart::new("Empty Line", ChartKind::Line)),
        (
            "bar_empty_series",
            DataChart::new("Empty Bar", ChartKind::Bar)
                .with_series(ChartSeries::new("None", Vec::new())),
        ),
        (
            "line_single_point",
            DataChart::new("Single Point", ChartKind::Line)
                .with_series(ChartSeries::new("One", vec![ChartPoint::new("Now", 73.0)])),
        ),
        (
            "bar_constant_value",
            DataChart::new("Constant Bar", ChartKind::Bar).with_series(ChartSeries::new(
                "Flat",
                vec![
                    ChartPoint::new("A", 50.0),
                    ChartPoint::new("B", 50.0),
                    ChartPoint::new("C", 50.0),
                ],
            )),
        ),
        (
            "line_constant_zero",
            DataChart::new("All Zero", ChartKind::Line).with_series(ChartSeries::new(
                "Zero",
                vec![ChartPoint::new("A", 0.0), ChartPoint::new("B", 0.0)],
            )),
        ),
        (
            "line_nan_and_inf_filtered",
            DataChart::new("Noisy Telemetry", ChartKind::Line)
                .with_y_bounds(Some(f64::NAN), Some(f64::INFINITY))
                .with_series(
                    ChartSeries::new(
                        "Sensor",
                        vec![
                            ChartPoint::new("T0", f64::NAN),
                            ChartPoint::new("T1", 10.0),
                            ChartPoint::new("T2", f64::INFINITY),
                            ChartPoint::new("T3", -5.0),
                            ChartPoint::new("T4", f64::NEG_INFINITY),
                            ChartPoint::new("T5", 25.0),
                        ],
                    )
                    .with_color_token(ChartColorToken::Danger),
                ),
        ),
        (
            "sparkline_all_nan",
            DataChart::new("All NaN Spark", ChartKind::Sparkline).with_series(ChartSeries::new(
                "Corrupt",
                vec![
                    ChartPoint::value_only(f64::NAN),
                    ChartPoint::value_only(f64::INFINITY),
                ],
            )),
        ),
    ];

    for mode in [ThemeMode::Light, ThemeMode::Dark, ThemeMode::HighContrast] {
        let theme = FluentTheme::for_mode(mode);
        for (name, chart) in &scenarios {
            let mut dl = DisplayList::new();
            let layout = chart.emit_to_display_list(bounds, &theme, &mut dl);
            assert!(
                layout.y_min.is_finite() && layout.y_max.is_finite() && layout.y_max > layout.y_min,
                "invalid y bounds for {name} in {mode:?}: [{}, {}]",
                layout.y_min,
                layout.y_max
            );
            assert_commands_well_formed(dl.commands());

            // Verify every plotted point & bar has finite coordinates and positive bar extents.
            for pt in &layout.plotted_points {
                assert!(pt.position.x.is_finite() && pt.position.y.is_finite());
                assert!(pt.value.is_finite());
                if let Some(bar) = pt.bar_rect {
                    assert!(bar.width > 0.0 && bar.height > 0.0);
                    let hit = layout.hit_test_point(bar.center().x, bar.center().y);
                    assert!(hit.is_some(), "bar hit_test failed for {name}");
                } else {
                    let hit = layout.hit_test_point(pt.position.x, pt.position.y);
                    assert!(hit.is_some(), "point hit_test failed for {name}");
                }
            }
            // NaN pointer coordinates must never hit or panic.
            assert!(layout.hit_test_point(f32::NAN, 10.0).is_none());
            assert!(layout.hit_test_point(10.0, f32::INFINITY).is_none());
        }
    }

    // Verify exact hit-testing returns the expected point & series on Line and Bar charts.
    let line_chart = &scenarios[0].1;
    let line_layout = line_chart.compute_layout(bounds);
    let target = &line_layout.plotted_points[2]; // CPU @ 20s = 64.0
    let hit = line_chart
        .hit_test_point(bounds, target.position.x + 1.0, target.position.y - 1.0)
        .unwrap_or_else(|| unreachable!("expected line tooltip hit"));
    assert_eq!(hit.series_name, "CPU");
    assert_eq!(hit.label, "20s");
    assert!((hit.value - 64.0).abs() < 1e-9);

    let bar_chart = &scenarios[1].1;
    let bar_layout = bar_chart.compute_layout(bounds);
    let neg_bar = bar_layout.plotted_points[0]
        .bar_rect
        .unwrap_or_else(|| unreachable!("expected bar rect for Q1"));
    assert!(neg_bar.bottom() > bar_layout.baseline_y);
    let bar_hit = bar_chart
        .hit_test_point(bounds, neg_bar.center().x, neg_bar.center().y)
        .unwrap_or_else(|| unreachable!("expected bar tooltip hit"));
    assert_eq!(bar_hit.label, "Q1");
    assert!((bar_hit.value - (-25.0)).abs() < 1e-9);
    assert!((bar_hit.distance - 0.0).abs() < f32::EPSILON);
}

#[test]
fn phase26b_full_fluent2_scene_integrates_all_four_controls_across_all_themes() {
    let mut date_picker = CalendarDatePicker::new(
        "Milestone Date",
        CalendarDate::parse_iso("2024-02-29").unwrap_or(CalendarDate::MIN),
    );
    let _ = date_picker.open_popup();

    let mut auto_suggest = AutoSuggestBox::new(
        "Metric Filter",
        "Filter telemetry...",
        vec![
            String::from("Latency p95"),
            String::from("Latency p99"),
            String::from("CPU Usage"),
        ],
    );
    auto_suggest.set_query("lat");
    let _ = auto_suggest.handle_key(KeyEvent::Down(Modifiers::NONE));

    let color_picker = ColorPicker::new("Series Accent", RgbColor::rgb(0, 95, 184))
        .with_show_alpha(true)
        .with_contrast_background(RgbColor::WHITE);

    let chart = DataChart::new("Frame Time (ms)", ChartKind::Line).with_series(
        ChartSeries::new(
            "D2D Frame",
            vec![
                ChartPoint::new("F1", 4.2),
                ChartPoint::new("F2", 5.8),
                ChartPoint::new("F3", 3.9),
            ],
        )
        .with_color_token(ChartColorToken::Accent),
    );

    let root = Widget::column(vec![
        Widget::row(vec![
            Widget::calendar_date_picker(&date_picker).key("p26b_date"),
            Widget::auto_suggest_box(&auto_suggest).key("p26b_suggest"),
        ]),
        Widget::row(vec![
            Widget::color_picker(&color_picker).key("p26b_color"),
            Widget::data_chart(&chart)
                .width(Length::Fill)
                .height(Length::Fixed(240.0))
                .key("p26b_chart"),
        ]),
    ]);

    let input = InputState::new();
    let viewport = Size::new(1080.0, 720.0);

    for mode in [ThemeMode::Light, ThemeMode::Dark, ThemeMode::HighContrast] {
        let theme = FluentTheme::for_mode(mode);
        let scene = build_scene(&root, viewport, &theme, &input, &EstimatedTextMeasurer);
        assert_commands_well_formed(&scene.commands);
        assert!(scene.accessibility.verify_tree_integrity().is_ok());

        let dp = scene
            .date_picker_by_key("p26b_date")
            .unwrap_or_else(|| unreachable!("date picker metrics missing"));
        assert!(dp.open);
        assert_eq!(dp.day_cell_rects.len(), CALENDAR_GRID_CELLS);
        let first_day = dp.day_cell_rects[0];
        assert_eq!(dp.hit_test_day(first_day.1.center()), Some(first_day.0));

        let sb = scene
            .auto_suggest_box_by_key("p26b_suggest")
            .unwrap_or_else(|| unreachable!("auto suggest metrics missing"));
        assert!(sb.popup_open);
        assert_eq!(sb.visible_count, 2);
        assert!(sb.clear_rect.is_some());
        assert_eq!(
            sb.hit_test_suggestion(sb.suggestion_rects[0].1.center()),
            Some(0)
        );

        let cp = scene
            .color_picker_by_key("p26b_color")
            .unwrap_or_else(|| unreachable!("color picker metrics missing"));
        assert!(cp.alpha_rect.is_some());
        assert!(cp.swatch_rects.len() >= 4);
        assert!(cp.contrast_ratio >= 4.5);

        let dc = scene
            .data_chart_by_key("p26b_chart")
            .unwrap_or_else(|| unreachable!("data chart metrics missing"));
        assert_eq!(dc.series_count, 1);
        assert_eq!(dc.layout.plotted_points.len(), 3);
        assert!(dc.rect.width > 0.0 && dc.rect.height > 0.0);

        // Verify UIA roles & live-region status announcements exist in the tree.
        assert!(scene.accessibility.has_role(AccessibleRole::ComboBox));
        assert!(scene.accessibility.has_role(AccessibleRole::ListItem));
        assert!(scene.accessibility.has_role(AccessibleRole::Slider));
        assert!(scene.accessibility.has_role(AccessibleRole::TextInput));
        let statuses = scene.accessibility.nodes_by_role(AccessibleRole::Status);
        assert!(
            statuses.iter().any(|n| n.live_region == LiveRegion::Polite
                && n.value.as_deref() == Some("2 suggestions available")),
            "expected polite live-region announcement for AutoSuggestBox"
        );
    }
}
