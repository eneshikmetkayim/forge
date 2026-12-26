//! **FORGE VS-006** — Windows 11 native Rust desktop application.
//!
//! Demonstrates ADR-004's Windows 11 native stack (`windows-rs` + Win32 + DWM +
//! `Direct2D` + `DirectWrite`) through the safe `#![forbid(unsafe_code)]`
//! `forge-windows` platform layer.
//!
//! # Usage
//!
//! - `forge-native-window` — Opens a visible Windows 11 native window with DWM
//!   dark-mode titlebar synchronization and runs the interactive message loop.
//! - `forge-native-window --smoke-test` — Creates a real native window, initializes
//!   `Direct2D` + `DirectWrite`, renders a complete frame, verifies resize + redraw,
//!   tears down cleanly, prints structured probe results, and exits with status `0`.
//! - `forge-native-window --theme light|dark` — Overrides the detected system theme.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use std::env;
use std::process::ExitCode;

use forge_foundation::{ErrorCode, ForgeError, Result};
use forge_windows::{PlatformProbe, SurfaceTheme, WindowBuilder, WindowVisibility};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AppMode {
    Interactive,
    SmokeTest,
    Help,
}

#[derive(Debug, Clone, Copy)]
struct CliOptions {
    mode: AppMode,
    theme_override: Option<SurfaceTheme>,
}

fn parse_args<I>(mut args: I) -> Result<CliOptions>
where
    I: Iterator<Item = String>,
{
    let mut mode = AppMode::Interactive;
    let mut theme_override = None;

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
                        "expected 'light' or 'dark' after --theme",
                    )
                })?;
                theme_override = Some(parse_theme_value(&value)?);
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
    })
}

fn parse_theme_value(value: &str) -> Result<SurfaceTheme> {
    match value {
        "light" => Ok(SurfaceTheme::light()),
        "dark" => Ok(SurfaceTheme::dark()),
        other => Err(ForgeError::new(
            ErrorCode::TOOLING_FAILURE,
            format!("invalid --theme value '{other}' (expected 'light' or 'dark')"),
        )),
    }
}

fn print_usage() {
    println!("FORGE Native Window (VS-006)");
    println!("Usage: forge-native-window [OPTIONS]");
    println!();
    println!("Options:");
    println!(
        "  --smoke-test          Create native window, render Direct2D/DirectWrite frame, verify resize, and exit 0"
    );
    println!("  --theme <light|dark>  Override the detected Windows system theme");
    println!("  -h, --help            Display this help message");
}

fn run_app(options: CliOptions) -> Result<()> {
    if options.mode == AppMode::Help {
        print_usage();
        return Ok(());
    }

    let dpi_awareness_newly_enabled = PlatformProbe::enable_high_dpi()?;
    let env_snapshot = PlatformProbe::inspect()?;

    let visibility = match options.mode {
        AppMode::SmokeTest => WindowVisibility::Hidden,
        AppMode::Interactive | AppMode::Help => WindowVisibility::Visible,
    };

    let mut builder = WindowBuilder::new("FORGE — Windows 11 Native (VS-006)")
        .size(800, 500)
        .visibility(visibility);
    if let Some(theme) = options.theme_override {
        builder = builder.theme(theme);
    }

    let mut window = builder.build()?;
    let window_dpi = window.window_dpi()?;

    match options.mode {
        AppMode::SmokeTest => {
            let initial_frame = window.render_status_frame()?;
            let resized = window.resize(920, 560)?;
            let resized_frame = window.render_status_frame()?;
            let _ = window.pump_messages()?;

            println!("FORGE VS-006 Smoke Test: PASS");
            println!("os_version={}", env_snapshot.version());
            println!("windows_11={}", env_snapshot.is_windows_11());
            println!("system_theme={}", env_snapshot.theme());
            println!("active_surface_theme={}", window.theme().name());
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

            drop(window);
            Ok(())
        }
        AppMode::Interactive => {
            println!("FORGE VS-006 Interactive Window");
            println!("environment={env_snapshot}");
            println!("window_dpi={window_dpi}");
            println!("surface_theme={}", window.theme().name());
            window.run()
        }
        AppMode::Help => Ok(()),
    }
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
    fn parses_smoke_test_and_theme_flags() -> Result<()> {
        let parsed = parse_args(
            [
                String::from("forge-native-window"),
                String::from("--smoke-test"),
                String::from("--theme"),
                String::from("dark"),
            ]
            .into_iter(),
        )?;
        assert_eq!(parsed.mode, AppMode::SmokeTest);
        assert_eq!(parsed.theme_override, Some(SurfaceTheme::dark()));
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
