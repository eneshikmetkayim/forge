//! **FORGE Phase 9B** — Windows 11 Native Fluent 2 Interactive Controls & UIA Gallery
//! (`forge-fluent-gallery`).
//!
//! Demonstrates FORGE's custom `Direct2D` / `DirectWrite` rendering engine, Fluent 2
//! interactive controls (`TextBox`, `ScrollView`, `ToggleSwitch`, `CheckBox`, `ModalDialog`,
//! `Button`, `ProgressBar`), Win32 clipboard/keyboard integration, and Windows UI Automation
//! accessibility bridge (ADR-004) built 100% with `#![forbid(unsafe_code)]` crates.
//!
//! # Usage
//!
//! - `forge-fluent-gallery` — Opens the interactive Windows 11 Fluent 2 gallery window.
//! - `forge-fluent-gallery --smoke-test` — Deterministically verifies Direct2D rendering,
//!   `AccessibilityTree` roles & bounds, `TextBox` editing + `MockClipboard` copy/paste,
//!   `ToggleSwitch` theme flip + DWM sync, `CheckBox` toggle, `ScrollView` wheel scrolling,
//!   `ModalDialog` open/dismiss, and Increment counter (`0 -> 1`), exiting `0`.
//! - `forge-fluent-gallery --theme light|dark` — Overrides the initial Fluent 2 theme.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use std::env;
use std::process::ExitCode;

use forge_foundation::{ErrorCode, ForgeError, Result};
use forge_ui_accessibility::AccessibilityEvent;
use forge_ui_core::{
    AccessibleRole, Clipboard, CrossAlign, Edges, KeyEvent, Length, Modifiers, Point, ScrollState,
    TextEditState, UiEvent,
};
use forge_ui_d2d::{AppContext, FluentApp, FluentWindow, FluentWindowConfig, ViewContext};
use forge_ui_fluent::{
    BadgeTone, ButtonVariant, FluentSpacing, TextStyle, TextTone, ThemeMode, Widget,
};
use forge_windows::WindowVisibility;

const COUNTER_GOAL: u32 = 10;
const KEY_SCROLL: &str = "gallery_scroll";
const KEY_TEXT_BOX: &str = "gallery_textbox";
const KEY_THEME_TOGGLE: &str = "theme_toggle_switch";
const KEY_BANNER_CHECK: &str = "banner_checkbox";
const KEY_OPEN_DIALOG: &str = "open_modal_dialog";
const KEY_DIALOG_CONFIRM: &str = "modal_confirm";
const KEY_DIALOG_DISMISS: &str = "modal_dismiss";
const ACTION_INCREMENT: &str = "increment";
const ACTION_RESET: &str = "reset";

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
    text_input: TextEditState,
    show_banner: bool,
    modal_open: bool,
    modal_confirmed_count: u32,
    scroll: ScrollState,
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
        let a11y_badge = format!("UIA · {} nodes", ctx.accessibility_node_count);

        Widget::row(vec![
            Widget::column(vec![
                Widget::text("FORGE Fluent 2 Gallery", TextStyle::Title),
                Widget::text(
                    "Phase 9B · Custom Direct2D/DirectWrite + Interactive Controls + UIA (ADR-004)",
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
                Widget::badge(a11y_badge, BadgeTone::Accent),
            ])
            .gap(FluentSpacing::SM)
            .width(Length::Auto),
        ])
        .cross_align(CrossAlign::Center)
    }

    fn build_controls_card(&self, ctx: &ViewContext<'_>) -> Widget {
        let preview = if self.text_input.is_empty() {
            String::from("Live preview: (empty — click TextBox and type or use Ctrl+A/C/V/X)")
        } else {
            format!("Live preview: {}", self.text_input.text())
        };
        let char_badge = format!("{} chars", self.text_input.len_chars());

        let mut children = vec![
            Widget::row(vec![
                Widget::text("Interactive Fluent 2 Controls", TextStyle::Subtitle),
                Widget::spacer(),
                Widget::badge(char_badge, BadgeTone::Neutral),
            ]),
            Widget::text_box(&self.text_input, "Type a Fluent 2 message...").key(KEY_TEXT_BOX),
            Widget::text(preview, TextStyle::Body).tone(TextTone::Secondary),
            Widget::row(vec![
                Widget::toggle_switch("Dark Theme", ctx.theme.is_dark())
                    .on_off_labels("Dark", "Light")
                    .key(KEY_THEME_TOGGLE),
                Widget::check_box("Show status banner", self.show_banner).key(KEY_BANNER_CHECK),
                Widget::spacer(),
                Widget::button("Open Modal Dialog", ButtonVariant::Standard).key(KEY_OPEN_DIALOG),
            ])
            .gap(FluentSpacing::LG),
        ];

        if self.show_banner {
            children.push(Widget::row(vec![
                Widget::badge("BANNER ACTIVE", BadgeTone::Success),
                Widget::text(
                    format!(
                        "Optional banner enabled · Modal confirmations: {}",
                        self.modal_confirmed_count
                    ),
                    TextStyle::BodyStrong,
                )
                .tone(TextTone::Success),
            ]));
        }

        Widget::card(children).gap(FluentSpacing::MD)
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
            ])
            .gap(FluentSpacing::SM),
        ])
        .gap(FluentSpacing::MD)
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

    fn build_status_card(&self, ctx: &ViewContext<'_>) -> Widget {
        Widget::card(vec![
            Widget::text("Semantic Status & Scroll Telemetry", TextStyle::Subtitle),
            Widget::row(vec![
                Widget::badge("Success · Ready", BadgeTone::Success),
                Widget::badge("Warning · Preview", BadgeTone::Warning),
                Widget::badge("Danger · Fault", BadgeTone::Danger),
                Widget::spacer(),
                Widget::text(
                    format!(
                        "Viewport: {:.0}x{:.0} DIP · Scroll: {:.0}px · Frames: {}",
                        ctx.viewport.width,
                        ctx.viewport.height,
                        self.scroll.offset_y,
                        ctx.frames_rendered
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
        let content = Widget::scroll_view(
            self.scroll,
            vec![
                Self::build_header(ctx),
                Widget::divider(),
                self.build_controls_card(ctx),
                self.build_counter_card(),
                Self::build_typography_card(),
                self.build_status_card(ctx),
            ],
        )
        .padding(Edges::all(FluentSpacing::XL))
        .gap(FluentSpacing::LG)
        .key(KEY_SCROLL);

        if self.modal_open {
            Widget::overlay(vec![
                content,
                Widget::modal_dialog(
                    "FORGE Fluent 2 Dialog",
                    "This modal dialog runs over the custom Direct2D engine with backdrop scrim, focus trapping, and UIA Dialog role.",
                    "Confirm",
                    KEY_DIALOG_CONFIRM,
                )
                .secondary_action("Dismiss", KEY_DIALOG_DISMISS)
                .key("gallery_modal"),
            ])
        } else {
            content
        }
    }

    fn on_action(&mut self, action: &str, ctx: &mut AppContext) {
        match action {
            ACTION_INCREMENT => {
                self.counter = self.counter.saturating_add(1);
            }
            ACTION_RESET => {
                self.counter = 0;
            }
            KEY_THEME_TOGGLE => {
                ctx.toggle_theme();
            }
            KEY_BANNER_CHECK => {
                self.show_banner = !self.show_banner;
            }
            KEY_OPEN_DIALOG => {
                self.modal_open = true;
            }
            KEY_DIALOG_CONFIRM => {
                self.modal_confirmed_count = self.modal_confirmed_count.saturating_add(1);
                self.modal_open = false;
            }
            KEY_DIALOG_DISMISS => {
                self.modal_open = false;
            }
            _ => {}
        }
    }

    fn on_text_input(
        &mut self,
        key: &str,
        event: KeyEvent,
        clipboard: &mut dyn Clipboard,
        _ctx: &mut AppContext,
    ) -> bool {
        if key == KEY_TEXT_BOX {
            self.text_input.handle_key(event, clipboard)
        } else {
            false
        }
    }

    fn on_scroll(
        &mut self,
        scroll_key: &str,
        delta_y: f32,
        metrics: ScrollState,
        _ctx: &mut AppContext,
    ) -> bool {
        if scroll_key == KEY_SCROLL {
            self.scroll
                .set_metrics(metrics.content_height, metrics.viewport_height);
            let before = self.scroll.offset_y;
            let after = self.scroll.scroll_by(delta_y);
            (after - before).abs() > f32::EPSILON
        } else {
            false
        }
    }

    fn on_escape(&mut self, _ctx: &mut AppContext) -> bool {
        if self.modal_open {
            self.modal_open = false;
            true
        } else {
            false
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
    println!("FORGE Fluent 2 Gallery (Phase 9B)");
    println!("Usage: forge-fluent-gallery [OPTIONS]");
    println!();
    println!("Options:");
    println!(
        "  --smoke-test          Verify Phase 9B controls, MockClipboard, ScrollView, UIA, and Direct2D rendering"
    );
    println!("  --theme <light|dark>  Override the initial Windows system theme");
    println!("  -h, --help            Display this help message");
}

fn require_rect(window: &FluentWindow<FluentGalleryApp>, key: &str) -> Result<forge_ui_core::Rect> {
    window
        .last_scene()
        .and_then(|scene| scene.rect_by_key(key))
        .ok_or_else(|| {
            ForgeError::new(
                ErrorCode::INTERNAL_INVARIANT,
                format!("expected widget rect for key '{key}' in built Fluent 2 scene"),
            )
        })
}

fn verify_initial_accessibility(window: &FluentWindow<FluentGalleryApp>) -> Result<usize> {
    let report = window.accessibility().inspect();
    let required_roles = [
        AccessibleRole::Button,
        AccessibleRole::TextInput,
        AccessibleRole::ToggleSwitch,
        AccessibleRole::CheckBox,
        AccessibleRole::ProgressBar,
        AccessibleRole::ScrollArea,
    ];
    if !report.valid {
        return Err(ForgeError::new(
            ErrorCode::INTERNAL_INVARIANT,
            format!("AccessibilityReport failed validation: {report:?}"),
        ));
    }
    for role in required_roles {
        if !report.has_role(role) {
            return Err(ForgeError::new(
                ErrorCode::INTERNAL_INVARIANT,
                format!("missing required AccessibleRole::{role:?} in AccessibilityTree"),
            ));
        }
    }
    Ok(report.node_count)
}

fn verify_textbox_and_clipboard(window: &mut FluentWindow<FluentGalleryApp>) -> Result<String> {
    let textbox_rect = require_rect(window, KEY_TEXT_BOX)?;
    let _ = window.simulate_pointer_click(textbox_rect.center())?;
    window.simulate_text("FORGE!")?;
    let _ = window.simulate_key(KeyEvent::Backspace)?;
    if window.app().text_input.text() != "FORGE" {
        return Err(ForgeError::new(
            ErrorCode::INTERNAL_INVARIANT,
            format!(
                "expected TextBox 'FORGE' after typing + Backspace, got '{}'",
                window.app().text_input.text()
            ),
        ));
    }
    let _ = window.simulate_key(KeyEvent::SelectAll)?;
    let _ = window.simulate_key(KeyEvent::Copy)?;
    let _ = window.simulate_key(KeyEvent::End(Modifiers::NONE))?;
    window.simulate_text(" ")?;
    let _ = window.simulate_key(KeyEvent::Paste)?;
    if window.app().text_input.text() != "FORGE FORGE" {
        return Err(ForgeError::new(
            ErrorCode::INTERNAL_INVARIANT,
            format!(
                "expected TextBox 'FORGE FORGE' after MockClipboard copy/paste, got '{}'",
                window.app().text_input.text()
            ),
        ));
    }
    Ok(window.app().text_input.text().to_owned())
}

fn verify_modal_and_increment(
    window: &mut FluentWindow<FluentGalleryApp>,
    counter_before: u32,
) -> Result<()> {
    window.app_mut().scroll.set_offset(0.0);
    let _ = window.render_frame()?;
    let open_dlg_rect = require_rect(window, KEY_OPEN_DIALOG)?;
    let _ = window.simulate_pointer_click(open_dlg_rect.center())?;
    if !window.app().modal_open
        || !window
            .accessibility()
            .inspect()
            .has_role(AccessibleRole::Dialog)
    {
        return Err(ForgeError::new(
            ErrorCode::INTERNAL_INVARIANT,
            "ModalDialog did not open with AccessibleRole::Dialog",
        ));
    }
    let confirm_rect = require_rect(window, KEY_DIALOG_CONFIRM)?;
    let _ = window.simulate_pointer_click(confirm_rect.center())?;
    if window.app().modal_open || window.app().modal_confirmed_count != 1 {
        return Err(ForgeError::new(
            ErrorCode::INTERNAL_INVARIANT,
            "ModalDialog confirm action did not close dialog cleanly",
        ));
    }

    let inc_rect = require_rect(window, ACTION_INCREMENT)?;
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
    Ok(())
}

fn run_smoke_test(mut window: FluentWindow<FluentGalleryApp>) -> Result<()> {
    let initial_theme = window.theme().mode;
    let counter_before = window.app().counter;
    let initial_frame = window.render_frame()?;

    // 1. Verify AccessibilityTree roles & valid bounds.
    let a11y_nodes = verify_initial_accessibility(&window)?;

    // 2. Click & type into TextBox + Backspace + MockClipboard copy/paste.
    let final_text = verify_textbox_and_clipboard(&mut window)?;

    // 3. Click ToggleSwitch (dark -> light + DWM titlebar sync) and CheckBox (false -> true).
    let toggle_rect = require_rect(&window, KEY_THEME_TOGGLE)?;
    let _ = window.simulate_pointer_click(toggle_rect.center())?;
    let theme_after = window.theme().mode;
    if theme_after == initial_theme {
        return Err(ForgeError::new(
            ErrorCode::INTERNAL_INVARIANT,
            "ToggleSwitch click did not switch theme Light/Dark polarity",
        ));
    }

    let check_rect = require_rect(&window, KEY_BANNER_CHECK)?;
    let _ = window.simulate_pointer_click(check_rect.center())?;
    if !window.app().show_banner {
        return Err(ForgeError::new(
            ErrorCode::INTERNAL_INVARIANT,
            "CheckBox click did not flip show_banner false -> true",
        ));
    }

    // 4. Scroll ScrollView via mouse wheel and verify offset_y > 0.
    let scrolled = window.simulate_wheel(Point::new(300.0, 300.0), 96.0)?;
    let scroll_offset_after = window.app().scroll.offset_y;
    if !scrolled || scroll_offset_after <= 0.0 {
        return Err(ForgeError::new(
            ErrorCode::INTERNAL_INVARIANT,
            format!(
                "expected ScrollView mouse wheel to increase offset_y > 0, got scrolled={scrolled}, offset_y={scroll_offset_after}"
            ),
        ));
    }

    // 5. Open & confirm ModalDialog, then click Increment (0 -> 1).
    verify_modal_and_increment(&mut window, counter_before)?;

    let counter_after = window.app().counter;
    let progress_after = window.app().progress();
    let checked_announcements = window
        .accessibility()
        .announcements()
        .iter()
        .filter(|ev| matches!(ev, AccessibilityEvent::CheckedChanged { .. }))
        .count();

    let resized = window.resize(1040, 740)?;
    let final_frame = window.render_frame()?;
    let dpi = window.window_dpi()?;
    let env = *window.environment();

    println!("FORGE Phase 9B Fluent Gallery Smoke Test: PASS");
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
    println!("accessibility_nodes={a11y_nodes}");
    println!("checked_announcements={checked_announcements}");
    println!("textbox_final={final_text}");
    println!("theme_before={initial_theme}");
    println!("theme_after={theme_after}");
    println!("checkbox_after={}", window.app().show_banner);
    println!("scroll_offset_after={scroll_offset_after:.1}");
    println!(
        "modal_confirmed_count={}",
        window.app().modal_confirmed_count
    );
    println!("counter_before={counter_before}");
    println!("counter_after={counter_after}");
    println!("progress_after={progress_after:.2}");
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

    let (visibility, initial_theme, mock_clipboard) = match options.mode {
        AppMode::SmokeTest => (
            WindowVisibility::Hidden,
            options.theme_override.or(Some(ThemeMode::Dark)),
            true,
        ),
        AppMode::Interactive | AppMode::Help => {
            (WindowVisibility::Visible, options.theme_override, false)
        }
    };

    let mut config = FluentWindowConfig::new("FORGE — Fluent 2 Gallery (Phase 9B)")
        .size(960, 620)
        .visibility(visibility)
        .mock_clipboard(mock_clipboard);
    if let Some(mode) = initial_theme {
        config = config.initial_theme(mode);
    }

    let mut window = FluentWindow::new(config, FluentGalleryApp::default())?;
    match options.mode {
        AppMode::SmokeTest => run_smoke_test(window),
        AppMode::Interactive => {
            println!("FORGE Phase 9B Fluent 2 Gallery");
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
