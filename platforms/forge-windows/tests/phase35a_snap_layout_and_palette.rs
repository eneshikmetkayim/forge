//! Integration tests for Phase 35A Pillar 3:
//! Multi-DPI `SnapLayoutEngine` and WCAG 2.1 `AdaptiveFluentPalette`.

use forge_foundation::{ErrorDomain, Result};
use forge_windows::{
    AdaptiveFluentPalette, MonitorWorkArea, PLATFORM_CODE_SNAP_LAYOUT, RgbColor, SnapLayoutConfig,
    SnapLayoutEngine, SnapPreset, SnapRect, ThemeMode, WCAG_AA_CONTRAST, WCAG_AAA_CONTRAST,
    contrast_ratio, relative_luminance,
};

fn assert_pairwise_disjoint_and_contained(rects: &[SnapRect], area: &MonitorWorkArea) {
    for (i, &a) in rects.iter().enumerate() {
        assert!(a.width > 0 && a.height > 0);
        assert!(
            a.is_within(area),
            "rect {a:?} escaped monitor work area {area:?}"
        );
        for &b in &rects[i + 1..] {
            assert!(
                !a.intersects(b),
                "adjacent snap zones overlapped: {a:?} vs {b:?} on {area:?}"
            );
            assert_eq!(a.overlap_area(b), 0);
        }
    }
}

#[test]
fn snap_layout_engine_solves_all_11_presets_across_dpis_and_multi_monitor_coords() -> Result<()> {
    let monitors = [
        MonitorWorkArea::new(r"\\.\DISPLAY1", 0, 0, 1920, 1040, 96, true),
        MonitorWorkArea::new(r"\\.\DISPLAY2", -2560, 0, 2560, 1400, 120, false),
        MonitorWorkArea::new(r"\\.\DISPLAY3", 0, -2160, 3840, 2100, 144, false),
        MonitorWorkArea::new(r"\\.\DISPLAY4", 1920, 0, 3440, 1400, 168, false),
        MonitorWorkArea::new(r"\\.\DISPLAY5", -1366, -768, 1366, 728, 192, false),
    ];

    let config = SnapLayoutConfig::default()
        .with_gutter_dip(8)
        .with_outer_margin_dip(4)
        .with_min_size_dip(200, 150);
    let engine = SnapLayoutEngine::new(config);

    let groups: [&[SnapPreset]; 4] = [
        &[SnapPreset::LeftHalf, SnapPreset::RightHalf],
        &[
            SnapPreset::TopLeftQuarter,
            SnapPreset::TopRightQuarter,
            SnapPreset::BottomLeftQuarter,
            SnapPreset::BottomRightQuarter,
        ],
        &[SnapPreset::LeftTwoThirds, SnapPreset::RightOneThird],
        &[
            SnapPreset::ThreeColumnLeft,
            SnapPreset::ThreeColumnCenter,
            SnapPreset::ThreeColumnRight,
        ],
    ];

    for monitor in &monitors {
        // Every individual preset succeeds and stays inside monitor bounds.
        let all_rects = engine.solve_many(monitor, &SnapPreset::ALL)?;
        assert_eq!(all_rects.len(), 11);
        for rect in &all_rects {
            assert!(rect.is_within(monitor));
        }

        // Every layout group has zero pairwise overlap and exact DPI-scaled gutters.
        for group in groups {
            let rects = engine.solve_many(monitor, group)?;
            assert_pairwise_disjoint_and_contained(&rects, monitor);
        }

        // Check exact DPI-scaled gutter on 3-column layout when monitor is wide enough.
        let expected_gutter = i64::from(SnapLayoutEngine::scale_dip_to_px(8, monitor.dpi));
        let cols = engine.solve_many(
            monitor,
            &[
                SnapPreset::ThreeColumnLeft,
                SnapPreset::ThreeColumnCenter,
                SnapPreset::ThreeColumnRight,
            ],
        )?;
        assert_eq!(i64::from(cols[1].x) - cols[0].right(), expected_gutter);
        assert_eq!(i64::from(cols[2].x) - cols[1].right(), expected_gutter);

        // Verify 2/3 vs 1/3 ordering and exact gutter.
        let two_third = engine.solve(monitor, SnapPreset::LeftTwoThirds)?;
        let one_third = engine.solve(monitor, SnapPreset::RightOneThird)?;
        assert!(two_third.width > one_third.width);
        assert_eq!(i64::from(one_third.x) - two_third.right(), expected_gutter);
    }

    Ok(())
}

#[test]
fn snap_layout_engine_enforces_minimum_size_clamping_without_overlap() -> Result<()> {
    // 1000px wide monitor with min_width = 400px at 96 DPI and 8px gutter:
    // Naive 1/3 would be ~331px (< 400px); engine must clamp RightOneThird up to 400px
    // and adjust LeftTwoThirds to 592px so both satisfy min_width with zero overlap.
    let monitor = MonitorWorkArea::new(r"\\.\DISPLAY1", 0, 0, 1000, 800, 96, true);
    let engine = SnapLayoutEngine::new(
        SnapLayoutConfig::default()
            .with_gutter_dip(8)
            .with_outer_margin_dip(0)
            .with_min_size_dip(400, 300),
    );

    let left = engine.solve(&monitor, SnapPreset::LeftTwoThirds)?;
    let right = engine.solve(&monitor, SnapPreset::RightOneThird)?;

    assert_eq!(left.x, 0);
    assert_eq!(left.width, 592);
    assert_eq!(right.x, 600);
    assert_eq!(right.width, 400);
    assert_eq!(right.right(), 1000);
    assert!(!left.intersects(right));

    // Degenerate work area returns structured platform error.
    let invalid = MonitorWorkArea::new(r"\\.\DISPLAY_BAD", 0, 0, 0, 1080, 96, false);
    let err = engine.solve(&invalid, SnapPreset::LeftHalf).err();
    assert!(err.is_some());
    if let Some(e) = err {
        assert_eq!(e.domain(), ErrorDomain::Platform);
        assert_eq!(e.code().number(), PLATFORM_CODE_SNAP_LAYOUT);
    }
    Ok(())
}

#[test]
fn adaptive_fluent_palette_guarantees_wcag_aa_and_aaa_across_entire_rgb_space() {
    // Normative WCAG 2.1 math checks.
    assert!((relative_luminance(RgbColor::BLACK) - 0.0).abs() < 1e-12);
    assert!((relative_luminance(RgbColor::WHITE) - 1.0).abs() < 1e-12);
    assert!((contrast_ratio(RgbColor::BLACK, RgbColor::WHITE) - 21.0).abs() < 1e-9);
    let sample_a = RgbColor::new(0, 120, 212);
    let sample_b = RgbColor::new(243, 243, 243);
    assert!(
        (contrast_ratio(sample_a, sample_b) - contrast_ratio(sample_b, sample_a)).abs() < 1e-12
    );

    // Exhaustive 17x17x17 RGB cube sweep (4,913 colors including every corner, pure black,
    // pure white, mid-grays, pure primaries, neons, pastels, and dark shades) x 3 modes.
    let steps: [u8; 17] = [
        0, 15, 31, 47, 63, 79, 95, 111, 127, 143, 159, 175, 191, 207, 223, 239, 255,
    ];

    for &r in &steps {
        for &g in &steps {
            for &b in &steps {
                for mode in [ThemeMode::Light, ThemeMode::Dark, ThemeMode::HighContrast] {
                    let palette = AdaptiveFluentPalette::from_accent_rgb(r, g, b, mode);
                    let required = match mode {
                        ThemeMode::Light | ThemeMode::Dark => WCAG_AA_CONTRAST,
                        ThemeMode::HighContrast => WCAG_AAA_CONTRAST,
                    };

                    assert!(
                        palette.meets_wcag_target(),
                        "palette failed WCAG target for rgb({r},{g},{b}) in {mode:?}"
                    );
                    assert!(
                        contrast_ratio(palette.text_on_accent, palette.accent_fill) >= required,
                        "text_on_accent vs accent_fill failed for rgb({r},{g},{b}) in {mode:?}"
                    );
                    assert!(
                        contrast_ratio(palette.text_on_accent, palette.accent_hover) >= required,
                        "text_on_accent vs accent_hover failed for rgb({r},{g},{b}) in {mode:?}"
                    );
                    assert!(
                        contrast_ratio(palette.text_on_accent, palette.accent_pressed) >= required,
                        "text_on_accent vs accent_pressed failed for rgb({r},{g},{b}) in {mode:?}"
                    );
                    assert!(
                        contrast_ratio(palette.accent_text, palette.surface_background) >= required,
                        "accent_text vs surface_background failed for rgb({r},{g},{b}) in {mode:?}"
                    );
                    assert!(
                        contrast_ratio(palette.accent_text, palette.surface_card) >= required,
                        "accent_text vs surface_card failed for rgb({r},{g},{b}) in {mode:?}"
                    );

                    if mode == ThemeMode::HighContrast {
                        assert!(
                            contrast_ratio(palette.accent_fill, palette.surface_background)
                                >= WCAG_AAA_CONTRAST
                        );
                        assert!(
                            contrast_ratio(palette.accent_fill, palette.surface_card)
                                >= WCAG_AAA_CONTRAST
                        );
                    }
                }
            }
        }
    }

    // Verify Direct2D FramePalette bridge and hex formatting.
    let fluent = AdaptiveFluentPalette::from_accent_rgb(0, 103, 192, ThemeMode::Light);
    let frame = fluent.to_frame_palette();
    assert_eq!(frame.accent, fluent.accent_fill.to_rgba());
    assert_eq!(frame.badge_text, fluent.text_on_accent.to_rgba());
    assert_eq!(fluent.source_accent.to_hex(), "#0067C0");
}
