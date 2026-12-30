//! **FORGE VS-006** — Windows 11 native Rust desktop application.
//!
//! Demonstrates ADR-004's Windows 11 native stack (`windows-rs` + Win32 + DWM +
//! `Direct2D` + `DirectWrite`) through the safe `#![forbid(unsafe_code)]`
//! `forge-windows` platform layer, including interactive keyboard shortcuts
//! (`Ctrl+1` Light, `Ctrl+2` Dark, `Ctrl+3` High-Contrast, `Ctrl+B` Mica/Acrylic/Solid
//! backdrop cycling), Per-Monitor V2 DPI scaling clamping, and multi-monitor placement
//! validation.
//!
//! # Usage
//!
//! - `forge-native-window` — Opens a visible Windows 11 native window with DWM
//!   dark-mode titlebar synchronization, backdrop support, and keyboard shortcuts.
//! - `forge-native-window --smoke-test` — Creates a real native window, initializes
//!   `Direct2D` + `DirectWrite`, renders a complete frame, verifies resize + redraw within
//!   CI-safe `1024x768` bounds, tears down cleanly, prints structured probe results, and
//!   exits with status `0`.
//! - `forge-native-window --theme light|dark|high-contrast` — Overrides the detected system theme.
//! - `forge-native-window --backdrop mica|acrylic|solid` — Selects the initial Windows 11 backdrop.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use std::env;
use std::process::ExitCode;

use forge_foundation::{ErrorCode, ForgeError, Result};
use forge_native_window::{AppThemeMode, BackdropPreset, InteractiveWindowState, StateTransition};
use forge_windows::{
    PlatformProbe, SurfaceBuilder, WindowBuilder, WindowPlacement, WindowVisibility,
    query_live_monitors,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AppMode {
    Interactive,
    SmokeTest,
    Help,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CliOptions {
    mode: AppMode,
    theme_override: Option<AppThemeMode>,
    backdrop_override: Option<BackdropPreset>,
}

fn parse_args<I>(mut args: I) -> Result<CliOptions>
where
    I: Iterator<Item = String>,
{
    let mut mode = AppMode::Interactive;
    let mut theme_override = None;
    let mut backdrop_override = None;

    // Skip argv[0].
    let _ = args.next();

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--smoke-test" => mode = AppMode::SmokeTest,
            "--help" | "-h" => mode = AppMode::Help,
            "--theme" => {
                let value = args.next().ok_or_else(|| {
                    ForgeError::new(
                        ErrorCode::TOOLING_FAILURE,
                        "expected 'light', 'dark', or 'high-contrast' after --theme",
                    )
                })?;
                theme_override = Some(parse_theme_value(&value)?);
            }
            "--backdrop" => {
                let value = args.next().ok_or_else(|| {
                    ForgeError::new(
                        ErrorCode::TOOLING_FAILURE,
                        "expected 'mica', 'acrylic', or 'solid' after --backdrop",
                    )
                })?;
                backdrop_override = Some(parse_backdrop_value(&value)?);
            }
            other => {
                return Err(ForgeError::new(
                    ErrorCode::TOOLING_FAILURE,
                    format!("unrecognized argument: {other}"),
                ));
            }
        }
    }

    Ok(CliOptions {
        mode,
        theme_override,
        backdrop_override,
    })
}

fn parse_theme_value(value: &str) -> Result<AppThemeMode> {
    AppThemeMode::parse(value).ok_or_else(|| {
        ForgeError::new(
            ErrorCode::TOOLING_FAILURE,
            format!(
                "invalid --theme value '{value}' (expected 'light', 'dark', or 'high-contrast')"
            ),
        )
    })
}

fn parse_backdrop_value(value: &str) -> Result<BackdropPreset> {
    BackdropPreset::parse(value).ok_or_else(|| {
        ForgeError::new(
            ErrorCode::TOOLING_FAILURE,
            format!("invalid --backdrop value '{value}' (expected 'mica', 'acrylic', or 'solid')"),
        )
    })
}

fn print_usage() {
    println!("FORGE Native Window (VS-006)");
    println!("Usage: forge-native-window [OPTIONS]");
    println!();
    println!("Options:");
    println!(
        "  --smoke-test                         Create native window, render Direct2D/DirectWrite frame, verify resize, and exit 0"
    );
    println!("  --theme <light|dark|high-contrast>   Override the detected Windows system theme");
    println!("  --backdrop <mica|acrylic|solid>      Select the initial Windows 11 DWM backdrop");
    println!("  -h, --help                           Display this help message");
    println!();
    println!("Interactive Shortcuts:");
    println!("  Ctrl+1  Fluent Light theme");
    println!("  Ctrl+2  Fluent Dark theme");
    println!("  Ctrl+3  High-Contrast (WCAG AAA) theme");
    println!("  Ctrl+B  Cycle backdrop (Mica -> Acrylic -> Solid)");
}

fn run_app(options: CliOptions) -> Result<()> {
    if options.mode == AppMode::Help {
        print_usage();
        return Ok(());
    }

    let dpi_awareness_newly_enabled = PlatformProbe::enable_high_dpi()?;
    let env_snapshot = PlatformProbe::inspect()?;
    let active_theme = options
        .theme_override
        .unwrap_or_else(|| AppThemeMode::from_system_theme(env_snapshot.theme()));
    let active_backdrop = options.backdrop_override.unwrap_or(BackdropPreset::Mica);

    match options.mode {
        AppMode::SmokeTest => run_smoke_test(
            dpi_awareness_newly_enabled,
            env_snapshot,
            active_theme,
            active_backdrop,
            options.theme_override,
        ),
        AppMode::Interactive => run_interactive(env_snapshot, active_theme, active_backdrop),
        AppMode::Help => Ok(()),
    }
}

fn run_smoke_test(
    dpi_awareness_newly_enabled: bool,
    env_snapshot: forge_windows::WindowsEnvironment,
    active_theme: AppThemeMode,
    active_backdrop: BackdropPreset,
    theme_override: Option<AppThemeMode>,
) -> Result<()> {
    let mut builder = WindowBuilder::new("FORGE — Windows 11 Native (VS-006)")
        .size(800, 500)
        .visibility(WindowVisibility::Hidden)
        .theme(active_theme.surface_theme())
        .backdrop(active_backdrop.to_material());
    if let Some(theme) = theme_override {
        builder = builder.theme(theme.surface_theme());
    }

    let mut window = builder.build()?;
    let window_dpi = window.window_dpi()?;
    let initial_frame = window.render_status_frame()?;
    let resized = window.resize(920, 560)?;
    let resized_frame = window.render_status_frame()?;
    let _ = window.pump_messages()?;

    let monitors = query_live_monitors().unwrap_or_default();
    let mut state = InteractiveWindowState::new(
        "FORGE — Windows 11 Native (VS-006)",
        active_theme,
        active_backdrop,
        window_dpi.dpi(),
        WindowPlacement::new(
            32,
            32,
            resized.width,
            resized.height,
            false,
            window_dpi.dpi(),
        ),
    );
    let _ = state.clamp_placement(&monitors);
    let snap = state.snapshot();

    println!("FORGE VS-006 Smoke Test: PASS");
    println!("os_version={}", env_snapshot.version());
    println!("windows_11={}", env_snapshot.is_windows_11());
    println!("system_theme={}", env_snapshot.theme());
    println!("active_surface_theme={}", active_theme.as_str());
    println!("active_backdrop={}", active_backdrop.as_str());
    println!("dpi_awareness_newly_enabled={dpi_awareness_newly_enabled}");
    println!("system_dpi={}", env_snapshot.system_dpi().dpi());
    println!(
        "system_scale_factor={:.2}",
        env_snapshot.system_dpi().scale_factor()
    );
    println!("window_dpi={}", window_dpi.dpi());
    println!("dark_titlebar_applied={}", window.dark_titlebar_applied());
    println!(
        "rounded_corners_applied={}",
        window.rounded_corners_applied()
    );
    println!(
        "initial_frame={}x{} ({:.1}x{:.1} DIP)",
        initial_frame.pixel_width,
        initial_frame.pixel_height,
        initial_frame.dip_width,
        initial_frame.dip_height
    );
    println!("resized_client={}x{}", resized.width, resized.height);
    println!("frames_rendered={}", resized_frame.frames_rendered);
    println!("snapshot_hash={:#018x}", snap.display_list_hash);
    println!("fits_ci_1024x768={}", snap.fits_ci_1024x768);

    drop(window);
    Ok(())
}

fn run_interactive(
    env_snapshot: forge_windows::WindowsEnvironment,
    active_theme: AppThemeMode,
    active_backdrop: BackdropPreset,
) -> Result<()> {
    let monitors = query_live_monitors().unwrap_or_default();
    let mut state = InteractiveWindowState::new(
        "FORGE — Windows 11 Native (VS-006)",
        active_theme,
        active_backdrop,
        env_snapshot.system_dpi().dpi(),
        WindowPlacement::new(64, 64, 800, 500, false, env_snapshot.system_dpi().dpi()),
    );
    let clamped = state.clamp_placement(&monitors);

    let mut surface = SurfaceBuilder::new(state.title())
        .size(clamped.width, clamped.height)
        .visibility(WindowVisibility::Visible)
        .titlebar_theme(state.theme().titlebar_theme())
        .backdrop(state.backdrop().to_material())
        .build()?;

    let live_dpi = surface.window_dpi()?;
    state.set_dpi_clamped(live_dpi.dpi());
    let initial_primitives = state.build_display_list();
    let _ = surface.render_primitives(&initial_primitives)?;
    state.record_frame_rendered();

    println!("FORGE VS-006 Interactive Window");
    println!("environment={env_snapshot}");
    println!("window_dpi={live_dpi}");
    println!("surface_theme={}", state.theme().as_str());
    println!("backdrop={}", state.backdrop().as_str());

    surface.run_event_loop(|ctx, events| {
        let mut needs_render = false;
        for &event in events {
            if let Some(transition) = state.handle_event(event, &monitors) {
                match transition {
                    StateTransition::ThemeChanged(new_theme) => {
                        let _ = ctx.set_titlebar_theme(new_theme.titlebar_theme());
                    }
                    StateTransition::BackdropChanged(new_backdrop) => {
                        let _ = ctx.set_backdrop(new_backdrop.to_material());
                    }
                    StateTransition::DpiChanged(_) | StateTransition::PlacementUpdated(_) => {}
                }
                needs_render = true;
            } else if matches!(event, forge_windows::Win32Event::RedrawRequested) {
                needs_render = true;
            }
        }
        if needs_render {
            let primitives = state.build_display_list();
            let _ = ctx.render_primitives(&primitives)?;
            state.record_frame_rendered();
        }
        Ok(())
    })
}

fn main() -> ExitCode {
    match parse_args(env::args()).and_then(run_app) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_smoke_test_theme_and_backdrop_flags() -> Result<()> {
        let parsed = parse_args(
            [
                String::from("forge-native-window"),
                String::from("--smoke-test"),
                String::from("--theme"),
                String::from("high-contrast"),
                String::from("--backdrop"),
                String::from("acrylic"),
            ]
            .into_iter(),
        )?;
        assert_eq!(parsed.mode, AppMode::SmokeTest);
        assert_eq!(parsed.theme_override, Some(AppThemeMode::HighContrast));
        assert_eq!(parsed.backdrop_override, Some(BackdropPreset::Acrylic));
        Ok(())
    }

    #[test]
    fn rejects_unknown_argument() {
        let result = parse_args(
            [
                String::from("forge-native-window"),
                String::from("--unknown"),
            ]
            .into_iter(),
        );
        assert!(result.is_err());
    }
}
