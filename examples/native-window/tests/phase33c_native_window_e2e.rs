//! Phase 33C End-to-End & Headless Snapshot verification for `examples/native-window`.
//!
//! Verifies:
//! 1. Deterministic headless rendering/state across Light, Dark, and High-Contrast themes
//!    (including WCAG AAA contrast verification on High-Contrast).
//! 2. Per-Monitor V2 DPI scaling (`96`, `120`, `144`, `192` DPI) and safety clamping of
//!    degenerate/extreme DPI values (`0`, `12`, `4096`).
//! 3. Keyboard shortcut handling (`Ctrl+1` Light, `Ctrl+2` Dark, `Ctrl+3` High-Contrast,
//!    `Ctrl+B` Mica -> Acrylic -> Solid -> Mica cycle) and modifier isolation.
//! 4. Multi-monitor placement clamping (negative-coordinate secondary monitors, unplugged
//!    monitor recovery, oversized window clamping) and strict `1024x768` CI bounds safety.
//! 5. Real hidden `Direct2DSurface` rendering across all themes and DPI scales inside
//!    CI-safe `1024x768` bounds, plus `--smoke-test --theme high-contrast --backdrop solid`
//!    process verification.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use std::collections::BTreeSet;
use std::error::Error;
use std::process::Command;

use forge_native_window::{
    AppThemeMode, BackdropPreset, CI_MONITOR_HEIGHT, CI_MONITOR_WIDTH, InteractiveWindowState,
    StateTransition, WindowShortcut, resolve_shortcut,
};
use forge_windows::{
    DpiScale, MAX_VALID_DPI, MIN_CLAMPED_DPI, MonitorWorkArea, PlatformProbe, STANDARD_DPI,
    SurfaceBuilder, Win32Event, Win32Key, Win32Modifiers, WindowPlacement, WindowVisibility,
};

const CTRL: Win32Modifiers = Win32Modifiers {
    shift: false,
    ctrl: true,
    alt: false,
};

#[test]
fn keyboard_shortcuts_drive_themes_and_backdrop_cycle_deterministically() {
    let monitors = [InteractiveWindowState::ci_1024x768_monitor()];
    let mut state =
        InteractiveWindowState::ci_safe_default(AppThemeMode::Dark, BackdropPreset::Mica);

    // Without Ctrl, keys must not trigger shortcuts.
    let no_mod = Win32Modifiers::default();
    assert_eq!(resolve_shortcut(Win32Key::Other(0x0031), no_mod), None);
    assert_eq!(resolve_shortcut(Win32Key::CharKey('B'), no_mod), None);

    // Ctrl+Alt must not trigger shortcuts (AltGr safety).
    let ctrl_alt = Win32Modifiers {
        shift: false,
        ctrl: true,
        alt: true,
    };
    assert_eq!(resolve_shortcut(Win32Key::CharKey('B'), ctrl_alt), None);

    // Ctrl+1 -> Light
    let t1 = state.handle_event(
        Win32Event::KeyDown {
            key: Win32Key::Other(0x0031),
            modifiers: CTRL,
        },
        &monitors,
    );
    assert_eq!(t1, Some(StateTransition::ThemeChanged(AppThemeMode::Light)));
    assert_eq!(state.theme(), AppThemeMode::Light);

    // Ctrl+2 -> Dark
    let t2 = state.handle_event(
        Win32Event::KeyDown {
            key: Win32Key::Other(0x0032),
            modifiers: CTRL,
        },
        &monitors,
    );
    assert_eq!(t2, Some(StateTransition::ThemeChanged(AppThemeMode::Dark)));
    assert_eq!(state.theme(), AppThemeMode::Dark);

    // Ctrl+3 -> High-Contrast (also verify numpad VK_NUMPAD3 = 0x0063)
    assert_eq!(
        resolve_shortcut(Win32Key::Other(0x0063), CTRL),
        Some(WindowShortcut::SelectHighContrastTheme)
    );
    let t3 = state.handle_event(
        Win32Event::KeyDown {
            key: Win32Key::Other(0x0033),
            modifiers: CTRL,
        },
        &monitors,
    );
    assert_eq!(
        t3,
        Some(StateTransition::ThemeChanged(AppThemeMode::HighContrast))
    );
    assert_eq!(state.theme(), AppThemeMode::HighContrast);
    assert!(
        state.theme().primary_text_contrast_ratio() >= 20.0,
        "High-Contrast white-on-black must achieve WCAG AAA 21:1 contrast"
    );

    // Ctrl+B cycles Mica -> Acrylic -> Solid -> Mica
    let b1 = state.handle_event(
        Win32Event::KeyDown {
            key: Win32Key::CharKey('B'),
            modifiers: CTRL,
        },
        &monitors,
    );
    assert_eq!(
        b1,
        Some(StateTransition::BackdropChanged(BackdropPreset::Acrylic))
    );

    let b2 = state.handle_event(
        Win32Event::KeyDown {
            key: Win32Key::CharKey('b'),
            modifiers: CTRL,
        },
        &monitors,
    );
    assert_eq!(
        b2,
        Some(StateTransition::BackdropChanged(BackdropPreset::Solid))
    );

    let b3 = state.handle_event(
        Win32Event::KeyDown {
            key: Win32Key::CharKey('B'),
            modifiers: CTRL,
        },
        &monitors,
    );
    assert_eq!(
        b3,
        Some(StateTransition::BackdropChanged(BackdropPreset::Mica))
    );
}

#[test]
fn headless_snapshots_are_deterministic_and_distinct_across_themes_and_dpis() {
    let mut hashes = BTreeSet::new();
    let dpis = [96_u32, 120, 144, 192];

    for theme in AppThemeMode::all() {
        for dpi in dpis {
            let mut state_a = InteractiveWindowState::ci_safe_default(theme, BackdropPreset::Mica);
            let mut state_b = InteractiveWindowState::ci_safe_default(theme, BackdropPreset::Mica);

            let clamped_a = state_a.set_dpi_clamped(dpi);
            let clamped_b = state_b.set_dpi_clamped(dpi);
            assert_eq!(clamped_a, clamped_b);
            assert_eq!(clamped_a.dpi(), dpi);

            let snap_a = state_a.snapshot();
            let snap_b = state_b.snapshot();
            assert_eq!(
                snap_a, snap_b,
                "headless snapshots must be byte-for-byte deterministic"
            );
            assert!(snap_a.fits_ci_1024x768);
            assert!(snap_a.primitive_count >= 10);
            assert_eq!(snap_a.dpi, dpi);
            assert_eq!(snap_a.scale_percent, dpi * 100 / STANDARD_DPI);

            assert!(
                hashes.insert(snap_a.display_list_hash),
                "expected distinct display list hash for theme={theme:?}, dpi={dpi}"
            );
        }
    }

    assert_eq!(hashes.len(), AppThemeMode::all().len() * dpis.len());

    // Extreme/degenerate DPI clamping safety.
    let mut state =
        InteractiveWindowState::ci_safe_default(AppThemeMode::Dark, BackdropPreset::Mica);
    assert_eq!(state.set_dpi_clamped(0), DpiScale::STANDARD);
    assert_eq!(state.set_dpi_clamped(12).dpi(), MIN_CLAMPED_DPI);
    assert_eq!(state.set_dpi_clamped(4096).dpi(), MAX_VALID_DPI);
}

#[test]
fn multi_monitor_placement_clamping_and_1024x768_ci_bounds_are_enforced() {
    let ci_monitor = InteractiveWindowState::ci_1024x768_monitor();
    let left_monitor = MonitorWorkArea::new(r"\\.\DISPLAY2", -1920, 0, 1920, 1080, 144, false);

    // 1. Oversized offscreen window is clamped cleanly inside 1024x768 CI monitor.
    let mut oversized = InteractiveWindowState::new(
        "CI Bounds Check",
        AppThemeMode::Dark,
        BackdropPreset::Solid,
        192,
        WindowPlacement::new(1400, 900, 1600, 1200, false, 192),
    );
    let clamped = oversized.clamp_placement(core::slice::from_ref(&ci_monitor));
    assert!(clamped.x >= 0);
    assert!(clamped.y >= 0);
    assert!(clamped.right() <= i64::from(CI_MONITOR_WIDTH));
    assert!(clamped.bottom() <= i64::from(CI_MONITOR_HEIGHT));
    assert_eq!(clamped.width, CI_MONITOR_WIDTH);
    assert_eq!(clamped.height, CI_MONITOR_HEIGHT);
    assert!(oversized.snapshot().fits_ci_1024x768);

    // 2. Negative-coordinate secondary monitor placement is preserved while connected.
    let mut on_left = InteractiveWindowState::new(
        "Multi-Monitor Check",
        AppThemeMode::Light,
        BackdropPreset::Mica,
        144,
        WindowPlacement::new(-1600, 80, 800, 500, false, 144),
    );
    let preserved = on_left.clamp_placement(&[ci_monitor.clone(), left_monitor]);
    assert_eq!(preserved.x, -1600);
    assert_eq!(preserved.y, 80);
    assert_eq!(preserved.dpi, 144);

    // 3. Unplugging the left monitor recovers the window onto the 1024x768 primary monitor.
    let recovered = on_left.clamp_placement(&[ci_monitor]);
    assert!(recovered.x >= 0);
    assert!(recovered.right() <= i64::from(CI_MONITOR_WIDTH));
    assert!(recovered.bottom() <= i64::from(CI_MONITOR_HEIGHT));
    assert_eq!(recovered.dpi, STANDARD_DPI);
    assert!(on_left.snapshot().fits_ci_1024x768);
}

#[test]
fn hidden_direct2d_surface_renders_all_themes_and_dpis_within_1024x768_bounds()
-> Result<(), Box<dyn Error>> {
    let _ = PlatformProbe::enable_high_dpi()?;
    let ci_monitor = InteractiveWindowState::ci_1024x768_monitor();

    let mut state =
        InteractiveWindowState::ci_safe_default(AppThemeMode::Light, BackdropPreset::Mica);
    let initial = state.clamp_placement(core::slice::from_ref(&ci_monitor));
    assert!(state.snapshot().fits_ci_1024x768);

    let mut surface = SurfaceBuilder::new("FORGE Phase 33C Native Window E2E")
        .size(initial.width, initial.height)
        .visibility(WindowVisibility::Hidden)
        .titlebar_theme(state.theme().titlebar_theme())
        .backdrop(state.backdrop().to_material())
        .build()?;

    // Exercise Light, Dark, High-Contrast via shortcuts + 96/120/144/192 DPI scaling + backdrop cycle.
    let sequence: [(Win32Key, u32); 4] = [
        (Win32Key::Other(0x0031), 96),
        (Win32Key::Other(0x0032), 120),
        (Win32Key::Other(0x0033), 144),
        (Win32Key::CharKey('B'), 192),
    ];

    for (idx, (key, dpi)) in sequence.into_iter().enumerate() {
        let _ = state.handle_event(
            Win32Event::KeyDown {
                key,
                modifiers: CTRL,
            },
            core::slice::from_ref(&ci_monitor),
        );
        let clamped_dpi = state.set_dpi_clamped(dpi);
        surface.set_titlebar_theme(state.theme().titlebar_theme())?;
        let _backdrop_status = surface.set_backdrop(state.backdrop().to_material());
        surface.set_dpi_scale(clamped_dpi);

        let primitives = state.build_display_list();
        let frame_stats = surface.render_primitives(&primitives)?;
        state.record_frame_rendered();
        assert_eq!(frame_stats.frames_rendered, u64::try_from(idx + 1)?);
        assert!(frame_stats.pixel_width <= CI_MONITOR_WIDTH);
        assert!(frame_stats.pixel_height <= CI_MONITOR_HEIGHT);
    }

    // Resize within CI-safe 1024x768 limits and verify final redraw.
    let resized = surface.resize(900, 540)?;
    assert_eq!(resized.width, 900);
    assert_eq!(resized.height, 540);
    let _ = state.handle_event(Win32Event::Resized(resized), &[ci_monitor]);
    assert!(state.snapshot().fits_ci_1024x768);

    let final_stats = surface.render_primitives(&state.build_display_list())?;
    assert_eq!(final_stats.frames_rendered, 5);
    let _ = surface.poll_events()?;
    drop(surface);
    Ok(())
}

#[test]
fn cli_smoke_test_supports_high_contrast_theme_and_solid_backdrop() -> Result<(), Box<dyn Error>> {
    let exe = env!("CARGO_BIN_EXE_forge-native-window");
    let output = Command::new(exe)
        .args([
            "--smoke-test",
            "--theme",
            "high-contrast",
            "--backdrop",
            "solid",
        ])
        .output()?;

    let stdout = String::from_utf8(output.stdout)?;
    let stderr = String::from_utf8(output.stderr)?;

    assert!(
        output.status.success(),
        "expected exit 0, got {:?}\nstdout:\n{stdout}\nstderr:\n{stderr}",
        output.status
    );
    assert!(stdout.contains("FORGE VS-006 Smoke Test: PASS"));
    assert!(stdout.contains("active_surface_theme=high-contrast"));
    assert!(stdout.contains("active_backdrop=solid"));
    assert!(stdout.contains("fits_ci_1024x768=true"));
    assert!(stdout.contains("frames_rendered=2"));
    Ok(())
}
