//! **FORGE Phase 9A** — Windows 11 Native Fluent 2 Component Gallery (`forge-fluent-gallery`).
//!
//! Demonstrates FORGE's custom `Direct2D` / `DirectWrite` rendering engine and Fluent 2
//! desktop UI framework (ADR-004) built 100% with `#![forbid(unsafe_code)]` crates:
//! `forge-ui-core`, `forge-ui-fluent`, and `forge-ui-d2d`.
//!
//! # Usage
//!
//! - `forge-fluent-gallery` — Opens the interactive Windows 11 Fluent 2 gallery window.
//! - `forge-fluent-gallery --smoke-test` — Creates the native Windows 11 window, renders
//!   the initial `Direct2D` Fluent 2 scene, simulates clicking the Increment button via
//!   hit-tested coordinates (`0 -> 1` + progress bar update), toggles Light/Dark theme +
//!   DWM titlebar live, renders updated frames, tears down cleanly, prints a structured
//!   verification summary, and exits `0`.
//! - `forge-fluent-gallery --theme light|dark` — Overrides the initial Fluent 2 theme.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use std::env;
use std::process::ExitCode;

use forge_foundation::{ErrorCode, ForgeError, Result};
use forge_ui_core::{CrossAlign, Edges, Length, UiEvent};
use forge_ui_d2d::{AppContext, FluentApp, FluentWindow, FluentWindowConfig, ViewContext};
use forge_ui_fluent::{
    BadgeTone, ButtonVariant, FluentSpacing, TextStyle, TextTone, ThemeMode, Widget,
};
use forge_windows::WindowVisibility;

const COUNTER_GOAL: u32 = 10;
const ACTION_INCREMENT: &str = "increment";
const ACTION_RESET: &str = "reset";
const ACTION_TOGGLE_THEME: &str = "toggle_theme";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AppMode {
    Interactive,
    SmokeTest,
    Help,
}

#[derive(Debug, Clone, Copy)]
struct CliOptions {
    mode: AppMode,
    theme_override: Option<ThemeMode>,
}

#[derive(Debug, Default)]
struct FluentGalleryApp {
    counter: u32,
}

impl FluentGalleryApp {
    fn progress(&self) -> f32 {
        let clamped = u16::try_from(self.counter.min(COUNTER_GOAL)).unwrap_or(10);
        let goal = u16::try_from(COUNTER_GOAL).unwrap_or(10);
        f32::from(clamped) / f32::from(goal)
    }

    fn build_header(ctx: &ViewContext<'_>) -> Widget {
        let os_badge = if ctx.environment.is_windows_11() {
            format!("Windows 11 · {}", ctx.environment.version().build())
        } else {
            format!("Windows · {}", ctx.environment.version())
        };
        let dpi_badge = format!("{} DPI ({}%)", ctx.dpi.dpi(), ctx.dpi.scale_percent());
        let theme_badge = format!("Theme: {}", ctx.theme.mode.as_str());

        Widget::row(vec![
            Widget::column(vec![
                Widget::text("FORGE Fluent 2 Gallery", TextStyle::Title),
                Widget::text(
                    "Custom Direct2D + DirectWrite Desktop UI Engine (ADR-004 · Zero WinUI 3)",
                    TextStyle::Body,
                )
                .tone(TextTone::Secondary),
            ])
            .gap(FluentSpacing::XS)
            .width(Length::Auto),
            Widget::spacer(),
            Widget::row(vec![
                Widget::badge(os_badge, BadgeTone::Accent),
                Widget::badge(dpi_badge, BadgeTone::Neutral),
                Widget::badge(theme_badge, BadgeTone::Success),
                Widget::button("Toggle Theme", ButtonVariant::Standard).key(ACTION_TOGGLE_THEME),
            ])
            .gap(FluentSpacing::SM)
            .width(Length::Auto),
        ])
        .cross_align(CrossAlign::Center)
    }

    fn build_typography_card() -> Widget {
        Widget::card(vec![
            Widget::text(
                "Typography Ramp (DirectWrite · Segoe UI)",
                TextStyle::Subtitle,
            ),
            Widget::text("Display 40 · Hero Heading", TextStyle::Display),
            Widget::text("Title 28 · Page Header", TextStyle::Title),
            Widget::text("Subtitle 20 · Section Header", TextStyle::Subtitle),
            Widget::text(
                "Body Strong 14 · Emphasized controls and interactive button captions",
                TextStyle::BodyStrong,
            ),
            Widget::text(
                "Body 14 · Primary reading surface text with WCAG-verified contrast",
                TextStyle::Body,
            )
            .tone(TextTone::Secondary),
            Widget::text(
                "Caption 12 · Compact metadata, status badges, and footer telemetry",
                TextStyle::Caption,
            )
            .tone(TextTone::Secondary),
        ])
        .gap(FluentSpacing::XS)
    }

    fn build_counter_card(&self) -> Widget {
        let progress = self.progress();
        let progress_pct = (progress * 100.0).round();

        Widget::card(vec![
            Widget::row(vec![
                Widget::text("Interactive Counter & Progress", TextStyle::Subtitle),
                Widget::spacer(),
                Widget::badge(
                    format!("{} / {} ({:.0}%)", self.counter, COUNTER_GOAL, progress_pct),
                    BadgeTone::Accent,
                ),
            ]),
            Widget::text(
                format!(
                    "Current count: {} — click Increment or press Tab + Enter/Space to advance.",
                    self.counter
                ),
                TextStyle::Body,
            )
            .tone(TextTone::Secondary),
            Widget::progress_bar(progress),
            Widget::row(vec![
                Widget::button("Increment (+1)", ButtonVariant::Accent).key(ACTION_INCREMENT),
                Widget::button("Reset", ButtonVariant::Standard).key(ACTION_RESET),
                Widget::button("Disabled Action", ButtonVariant::Standard)
                    .enabled(false)
                    .key("disabled_demo"),
                Widget::button("Subtle Theme Flip", ButtonVariant::Subtle).key(ACTION_TOGGLE_THEME),
            ])
            .gap(FluentSpacing::SM),
        ])
        .gap(FluentSpacing::MD)
    }

    fn build_status_card(ctx: &ViewContext<'_>) -> Widget {
        Widget::card(vec![
            Widget::text("Semantic Status & Controls", TextStyle::Subtitle),
            Widget::row(vec![
                Widget::badge("Success · Ready", BadgeTone::Success),
                Widget::badge("Warning · Preview", BadgeTone::Warning),
                Widget::badge("Danger · Fault", BadgeTone::Danger),
                Widget::spacer(),
                Widget::text(
                    format!(
                        "Viewport: {:.0}x{:.0} DIP · Frames: {}",
                        ctx.viewport.width, ctx.viewport.height, ctx.frames_rendered
                    ),
                    TextStyle::Caption,
                )
                .tone(TextTone::Secondary),
            ])
            .gap(FluentSpacing::SM),
        ])
        .gap(FluentSpacing::SM)
    }
}

impl FluentApp for FluentGalleryApp {
    fn view(&self, ctx: &ViewContext<'_>) -> Widget {
        Widget::column(vec![
            Self::build_header(ctx),
            Widget::divider(),
            self.build_counter_card(),
            Self::build_typography_card(),
            Self::build_status_card(ctx),
        ])
        .padding(Edges::all(FluentSpacing::XL))
        .gap(FluentSpacing::LG)
        .height(Length::Fill)
    }

    fn on_action(&mut self, action: &str, ctx: &mut AppContext) {
        match action {
            ACTION_INCREMENT => {
                self.counter = self.counter.saturating_add(1);
            }
            ACTION_RESET => {
                self.counter = 0;
            }
            ACTION_TOGGLE_THEME => {
                ctx.toggle_theme();
            }
            _ => {}
        }
    }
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
                theme_override = Some(parse_theme_mode(&value)?);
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

fn parse_theme_mode(value: &str) -> Result<ThemeMode> {
    match value {
        "light" => Ok(ThemeMode::Light),
        "dark" => Ok(ThemeMode::Dark),
        other => Err(ForgeError::new(
            ErrorCode::TOOLING_FAILURE,
            format!("invalid --theme value '{other}' (expected 'light' or 'dark')"),
        )),
    }
}

fn print_usage() {
    println!("FORGE Fluent 2 Gallery (Phase 9A)");
    println!("Usage: forge-fluent-gallery [OPTIONS]");
    println!();
    println!("Options:");
    println!(
        "  --smoke-test          Render Fluent 2 Direct2D frames, verify click + theme toggle, and exit 0"
    );
    println!("  --theme <light|dark>  Override the initial Windows system theme");
    println!("  -h, --help            Display this help message");
}

fn run_smoke_test(mut window: FluentWindow<FluentGalleryApp>) -> Result<()> {
    let initial_theme = window.theme().mode;
    let counter_before = window.app().counter;
    let initial_frame = window.render_frame()?;

    let inc_rect = window
        .last_scene()
        .and_then(|scene| scene.rect_by_key(ACTION_INCREMENT))
        .ok_or_else(|| {
            ForgeError::new(
                ErrorCode::INTERNAL_INVARIANT,
                "Increment button rect not found in built Fluent 2 scene",
            )
        })?;

    let click_events = window.simulate_pointer_click(inc_rect.center())?;
    let activated = click_events
        .iter()
        .any(|ev| matches!(ev, UiEvent::Activated(_)));
    if !activated || window.app().counter != counter_before + 1 {
        return Err(ForgeError::new(
            ErrorCode::INTERNAL_INVARIANT,
            format!(
                "expected Increment click to advance counter {} -> {}, got {} (activated={activated})",
                counter_before,
                counter_before + 1,
                window.app().counter
            ),
        ));
    }

    let counter_after = window.app().counter;
    let progress_after = window.app().progress();

    let toggled_theme = window.toggle_theme()?;
    if toggled_theme == initial_theme {
        return Err(ForgeError::new(
            ErrorCode::INTERNAL_INVARIANT,
            "theme toggle did not switch Light/Dark polarity",
        ));
    }
    let themed_frame = window.render_frame()?;

    let resized = window.resize(1040, 740)?;
    let final_frame = window.render_frame()?;
    let dpi = window.window_dpi()?;
    let env = *window.environment();

    println!("FORGE Phase 9A Fluent Gallery Smoke Test: PASS");
    println!("os_version={}", env.version());
    println!("windows_11={}", env.is_windows_11());
    println!("window_dpi={}", dpi.dpi());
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
    println!(
        "increment_button_center=({:.1},{:.1})",
        inc_rect.center().x,
        inc_rect.center().y
    );
    println!("counter_before={counter_before}");
    println!("counter_after={counter_after}");
    println!("progress_after={progress_after:.2}");
    println!("theme_before={initial_theme}");
    println!("theme_after={toggled_theme}");
    println!("themed_frame_number={}", themed_frame.frames_rendered);
    println!("resized_client={}x{}", resized.width, resized.height);
    println!("frames_rendered={}", final_frame.frames_rendered);

    drop(window);
    Ok(())
}

fn run_app(options: CliOptions) -> Result<()> {
    if options.mode == AppMode::Help {
        print_usage();
        return Ok(());
    }

    let visibility = match options.mode {
        AppMode::SmokeTest => WindowVisibility::Hidden,
        AppMode::Interactive | AppMode::Help => WindowVisibility::Visible,
    };

    let mut config = FluentWindowConfig::new("FORGE — Fluent 2 Gallery (Phase 9A)")
        .size(960, 700)
        .visibility(visibility);
    if let Some(mode) = options.theme_override {
        config = config.initial_theme(mode);
    }

    let mut window = FluentWindow::new(config, FluentGalleryApp::default())?;
    match options.mode {
        AppMode::SmokeTest => run_smoke_test(window),
        AppMode::Interactive => {
            println!("FORGE Phase 9A Fluent 2 Gallery");
            println!("environment={}", window.environment());
            println!("theme={}", window.theme().mode);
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
                String::from("forge-fluent-gallery"),
                String::from("--smoke-test"),
                String::from("--theme"),
                String::from("light"),
            ]
            .into_iter(),
        )?;
        assert_eq!(parsed.mode, AppMode::SmokeTest);
        assert_eq!(parsed.theme_override, Some(ThemeMode::Light));
        Ok(())
    }

    #[test]
    fn rejects_invalid_argument() {
        let result = parse_args(
            [
                String::from("forge-fluent-gallery"),
                String::from("--bogus"),
            ]
            .into_iter(),
        );
        assert!(result.is_err());
    }
}
