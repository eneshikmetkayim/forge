//! **FORGE Phase 9C** — Windows 11 Native Fluent 2 Mica Backdrop, Deterministic Animation
//! Engine, O(visible) 10,000-Row Virtualized `ListView` & UIA Child-Fragment Gallery
//! (`forge-fluent-gallery`).
//!
//! Demonstrates FORGE's custom `Direct2D` / `DirectWrite` rendering engine, Windows 11
//! `BackdropMaterial::Mica` with graceful solid fallback, deterministic `AnimationTimeline`
//! motion curves, O(visible) 10,000-row virtualized `ListView`, Fluent 2 interactive
//! controls (`TextBox`, `ScrollView`, `ToggleSwitch`, `CheckBox`, `ModalDialog`, `Button`,
//! `ProgressBar`), Win32 clipboard/keyboard integration, and expanded Windows UI Automation
//! child-fragment tree (ADR-004) built 100% with `#![forbid(unsafe_code)]` crates.
//!
//! # Usage
//!
//! - `forge-fluent-gallery` — Opens the interactive Windows 11 Fluent 2 gallery window.
//! - `forge-fluent-gallery --smoke-test` — Deterministically verifies Mica backdrop status,
//!   animation stepping (`0ms -> 100ms -> 300ms`), 10,000-row virtualized `ListView`
//!   O(visible) UIA child-fragment bounds (`<= 25`), row click & keyboard navigation,
//!   `AccessibilityTree::verify_tree_integrity()`, and all Phase 9A/9B checks, exiting `0`.
//! - `forge-fluent-gallery --theme light|dark` — Overrides the initial Fluent 2 theme.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use std::env;
use std::process::ExitCode;

use forge_foundation::{ErrorCode, ForgeError, Result};
use forge_ui_accessibility::AccessibilityEvent;
use forge_ui_core::{
    AccessibleRole, Clipboard, CrossAlign, Easing, Edges, KeyEvent, Length, Modifiers, Point,
    ScrollState, TextEditState, UiEvent,
};
use forge_ui_d2d::{AppContext, FluentApp, FluentWindow, FluentWindowConfig, ViewContext};
use forge_ui_fluent::{
    BadgeTone, ButtonVariant, FluentSpacing, ListViewState, TextStyle, TextTone, ThemeMode,
    VirtualItem, Widget,
};
use forge_windows::{BackdropMaterial, UiaControlKind, WindowVisibility};

const COUNTER_GOAL: u32 = 10;
const VIRTUAL_LIST_ROWS: usize = 10_000;
const VIRTUAL_ROW_HEIGHT: f32 = 32.0;
const VIRTUAL_LIST_VIEWPORT_HEIGHT: f32 = 256.0;
const ANIM_DURATION_MS: f32 = 240.0;

const KEY_SCROLL: &str = "gallery_scroll";
const KEY_TEXT_BOX: &str = "gallery_textbox";
const KEY_THEME_TOGGLE: &str = "theme_toggle_switch";
const KEY_BANNER_CHECK: &str = "banner_checkbox";
const KEY_OPEN_DIALOG: &str = "open_modal_dialog";
const KEY_DIALOG_CONFIRM: &str = "modal_confirm";
const KEY_DIALOG_DISMISS: &str = "modal_dismiss";
const KEY_LIST_VIEW: &str = "gallery_virtual_list";
const ACTION_INCREMENT: &str = "increment";
const ACTION_RESET: &str = "reset";

const ANIM_THEME_THUMB: &str = "theme_toggle_thumb";
const ANIM_PROGRESS: &str = "counter_progress";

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

#[derive(Debug)]
struct FluentGalleryApp {
    counter: u32,
    text_input: TextEditState,
    show_banner: bool,
    modal_open: bool,
    modal_confirmed_count: u32,
    scroll: ScrollState,
    list: ListViewState,
    theme_dark: bool,
}

impl FluentGalleryApp {
    fn new(initial_dark: bool) -> Self {
        let mut list = ListViewState::new(
            VIRTUAL_LIST_ROWS,
            VIRTUAL_ROW_HEIGHT,
            VIRTUAL_LIST_VIEWPORT_HEIGHT,
        );
        list.overscan = 2;
        list.selected_index = Some(0);
        Self {
            counter: 0,
            text_input: TextEditState::new(),
            show_banner: false,
            modal_open: false,
            modal_confirmed_count: 0,
            scroll: ScrollState::default(),
            list,
            theme_dark: initial_dark,
        }
    }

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
        let backdrop_badge = if ctx.backdrop.applied {
            format!("Backdrop: {} (applied)", ctx.backdrop.requested)
        } else {
            format!("Backdrop: {} (solid fallback)", ctx.backdrop.requested)
        };
        let dpi_badge = format!("{} DPI ({}%)", ctx.dpi.dpi(), ctx.dpi.scale_percent());
        let theme_badge = format!("Theme: {}", ctx.theme.mode.as_str());
        let a11y_badge = format!("UIA · {} nodes", ctx.accessibility_node_count);

        Widget::row(vec![
            Widget::column(vec![
                Widget::text("FORGE Fluent 2 Gallery", TextStyle::Title),
                Widget::text(
                    "Phase 9C · Mica Backdrop + Deterministic Animation + 10k Virtualized ListView (ADR-004)",
                    TextStyle::Body,
                )
                .tone(TextTone::Secondary),
            ])
            .gap(FluentSpacing::XS)
            .width(Length::Auto),
            Widget::spacer(),
            Widget::row(vec![
                Widget::badge(os_badge, BadgeTone::Accent),
                Widget::badge(
                    backdrop_badge,
                    if ctx.backdrop.applied {
                        BadgeTone::Success
                    } else {
                        BadgeTone::Warning
                    },
                ),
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
        let thumb_t = ctx.animations.value_or(
            ANIM_THEME_THUMB,
            if ctx.theme.is_dark() { 1.0 } else { 0.0 },
        );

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
                    .thumb_progress(thumb_t)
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

    fn build_counter_card(&self, ctx: &ViewContext<'_>) -> Widget {
        let target_progress = self.progress();
        let animated_progress = ctx.animations.value_or(ANIM_PROGRESS, target_progress);
        let progress_pct = (animated_progress * 100.0).round();

        Widget::card(vec![
            Widget::row(vec![
                Widget::text(
                    "Interactive Counter & Animated Progress",
                    TextStyle::Subtitle,
                ),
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
            Widget::progress_bar(animated_progress),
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

    fn build_virtual_list_card(&self) -> Widget {
        let visible = self.list.visible_range();
        let selected_label = self.list.selected_index.map_or_else(
            || String::from("None"),
            |idx| format!("Row #{} of {VIRTUAL_LIST_ROWS}", idx + 1),
        );

        Widget::card(vec![
            Widget::row(vec![
                Widget::text(
                    "O(visible) Virtualized ListView (10,000 Rows)",
                    TextStyle::Subtitle,
                ),
                Widget::spacer(),
                Widget::badge(
                    format!("Visible {}..{} ({} materialized)", visible.start + 1, visible.end, visible.len()),
                    BadgeTone::Accent,
                ),
                Widget::badge(selected_label, BadgeTone::Success),
            ])
            .gap(FluentSpacing::SM),
            Widget::text(
                "Scroll with mouse wheel, click a row to select, or focus and use Up/Down/Home/End.",
                TextStyle::Caption,
            )
            .tone(TextTone::Secondary),
            Widget::list_view_from_state(&self.list, |idx| {
                VirtualItem::new(format!("Row #{}", idx + 1))
                    .subtitle(format!("Virtualized Fluent item {} of {VIRTUAL_LIST_ROWS}", idx + 1))
                    .badge(format!("#{:05}", idx + 1))
            })
            .key(KEY_LIST_VIEW),
        ])
        .gap(FluentSpacing::SM)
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
                        "Viewport: {:.0}x{:.0} DIP · Scroll: {:.0}px · Active Tweens: {} · Frames: {}",
                        ctx.viewport.width,
                        ctx.viewport.height,
                        self.scroll.offset_y,
                        ctx.animations.active_count(),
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
                self.build_counter_card(ctx),
                self.build_virtual_list_card(),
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
                let prev = self.progress();
                self.counter = self.counter.saturating_add(1);
                ctx.animate_to(
                    ANIM_PROGRESS,
                    prev,
                    self.progress(),
                    ANIM_DURATION_MS,
                    Easing::FluentDecelerate,
                );
            }
            ACTION_RESET => {
                let prev = self.progress();
                self.counter = 0;
                ctx.animate_to(
                    ANIM_PROGRESS,
                    prev,
                    0.0,
                    ANIM_DURATION_MS,
                    Easing::FluentDecelerate,
                );
            }
            KEY_THEME_TOGGLE => {
                let prev = if self.theme_dark { 1.0 } else { 0.0 };
                let target = if self.theme_dark { 0.0 } else { 1.0 };
                ctx.animate_to(
                    ANIM_THEME_THUMB,
                    prev,
                    target,
                    ANIM_DURATION_MS,
                    Easing::FluentDecelerate,
                );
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
        if scroll_key == KEY_LIST_VIEW {
            let before = self.list.scroll_offset_y;
            let after = self.list.scroll_by(delta_y);
            (after - before).abs() > f32::EPSILON
        } else if scroll_key == KEY_SCROLL {
            self.scroll
                .set_metrics(metrics.content_height, metrics.viewport_height);
            let before = self.scroll.offset_y;
            let after = self.scroll.scroll_by(delta_y);
            (after - before).abs() > f32::EPSILON
        } else {
            false
        }
    }

    fn on_list_select(&mut self, list_key: &str, index: usize, _ctx: &mut AppContext) -> bool {
        if list_key == KEY_LIST_VIEW {
            let changed = self.list.select(Some(index));
            self.list.ensure_visible(index);
            changed
        } else {
            false
        }
    }

    fn on_list_hover(&mut self, list_key: &str, index: Option<usize>) -> bool {
        if list_key == KEY_LIST_VIEW && self.list.hovered_index != index {
            self.list.hovered_index = index;
            true
        } else {
            false
        }
    }

    fn on_navigation_key(&mut self, key: &str, event: KeyEvent, _ctx: &mut AppContext) -> bool {
        if key == KEY_LIST_VIEW {
            self.list.handle_key(event)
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

    fn on_theme_changed(&mut self, mode: ThemeMode) {
        self.theme_dark = mode.is_dark();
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
    println!("FORGE Fluent 2 Gallery (Phase 9C)");
    println!("Usage: forge-fluent-gallery [OPTIONS]");
    println!();
    println!("Options:");
    println!(
        "  --smoke-test          Verify Phase 9C Mica backdrop, animations, 10k ListView, UIA, and Direct2D rendering"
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
    window.accessibility().verify_tree_integrity()?;
    let report = window.accessibility().inspect();
    let required_roles = [
        AccessibleRole::Button,
        AccessibleRole::TextInput,
        AccessibleRole::ToggleSwitch,
        AccessibleRole::CheckBox,
        AccessibleRole::ProgressBar,
        AccessibleRole::ScrollArea,
        AccessibleRole::List,
        AccessibleRole::ListItem,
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
) -> Result<(f32, f32, f32)> {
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

    // Deterministically step ProgressBar animation: 0ms -> 100ms -> 300ms.
    let _ = window.advance_animations(0.0)?;
    let p0 = window.animations().value_or(ANIM_PROGRESS, -1.0);
    let _ = window.advance_animations(100.0)?;
    let p100 = window.animations().value_or(ANIM_PROGRESS, -1.0);
    let active_after = window.advance_animations(300.0)?;
    let p300 = window.animations().value_or(ANIM_PROGRESS, -1.0);

    if p0.abs() > 0.001
        || !(p100 > p0 && p100 < p300)
        || (p300 - 0.10).abs() > 0.001
        || active_after != 0
    {
        return Err(ForgeError::new(
            ErrorCode::INTERNAL_INVARIANT,
            format!(
                "unexpected ProgressBar tween progression: t0={p0:.4}, t100={p100:.4}, t300={p300:.4}, active_after={active_after}"
            ),
        ));
    }
    Ok((p0, p100, p300))
}

struct VirtualListCheckReport {
    materialized_items: usize,
    uia_list_item_fragments: usize,
    selected_row_after_click: usize,
    selected_row_after_down: usize,
    selected_position_in_set: usize,
    selected_size_of_set: usize,
}

fn verify_virtualized_list_10k(
    window: &mut FluentWindow<FluentGalleryApp>,
) -> Result<VirtualListCheckReport> {
    // Scroll the outer ScrollView down so the 10,000-row ListView card sits cleanly in viewport.
    let list_initial_rect = require_rect(window, KEY_LIST_VIEW)?;
    let target_outer_scroll = (list_initial_rect.y - 40.0).max(0.0);
    window.app_mut().scroll.set_offset(target_outer_scroll);
    // Scroll the 10,000-row ListView deep into the list (row 5,000).
    window
        .app_mut()
        .list
        .set_scroll_offset(5_000.0 * VIRTUAL_ROW_HEIGHT);
    let _ = window.render_frame()?;

    // Also exercise mouse wheel scrolling directly over the ListView.
    let list_rect = require_rect(window, KEY_LIST_VIEW)?;
    let list_wheel_scrolled = window.simulate_wheel(list_rect.center(), 64.0)?;
    if !list_wheel_scrolled {
        return Err(ForgeError::new(
            ErrorCode::INTERNAL_INVARIANT,
            "mouse wheel over virtualized ListView did not scroll list",
        ));
    }

    // Verify O(visible) bounded materialization of ListItem UIA child fragments (<= 25 out of 10,000).
    let list_items = window
        .accessibility()
        .fragments_by_role(AccessibleRole::ListItem);
    let materialized_items = list_items.len();
    if materialized_items == 0 || materialized_items > 25 {
        return Err(ForgeError::new(
            ErrorCode::INTERNAL_INVARIANT,
            format!(
                "expected 1..=25 materialized ListItem UIA fragments out of {VIRTUAL_LIST_ROWS}, got {materialized_items}"
            ),
        ));
    }
    let uia_snap = window.accessibility().to_uia_snapshot();
    let uia_list_item_fragments = uia_snap.count_by_kind(UiaControlKind::ListItem);
    if uia_list_item_fragments != materialized_items {
        return Err(ForgeError::new(
            ErrorCode::INTERNAL_INVARIANT,
            format!(
                "UIA snapshot ListItem count ({uia_list_item_fragments}) diverged from AccessibilityTree ({materialized_items})"
            ),
        ));
    }

    // Click a visible row inside the ListView (2 rows below the top of the list viewport).
    let click_point = Point::new(list_rect.x + 60.0, list_rect.y + VIRTUAL_ROW_HEIGHT * 2.5);
    let _ = window.simulate_pointer_click(click_point)?;
    let selected_row_after_click = window.app().list.selected_index.ok_or_else(|| {
        ForgeError::new(
            ErrorCode::INTERNAL_INVARIANT,
            "clicking visible ListView row did not select a row",
        )
    })?;
    if selected_row_after_click < 5_000 {
        return Err(ForgeError::new(
            ErrorCode::INTERNAL_INVARIANT,
            format!("expected deep clicked row >= 5000, got {selected_row_after_click}"),
        ));
    }

    // Press Down key while ListView holds keyboard focus -> moves selection by +1.
    let _ = window.simulate_key(KeyEvent::Down(Modifiers::NONE))?;
    let selected_row_after_down = window.app().list.selected_index.ok_or_else(|| {
        ForgeError::new(
            ErrorCode::INTERNAL_INVARIANT,
            "keyboard Down on focused ListView cleared selection",
        )
    })?;
    if selected_row_after_down != selected_row_after_click + 1 {
        return Err(ForgeError::new(
            ErrorCode::INTERNAL_INVARIANT,
            format!(
                "expected Down key to advance selection {} -> {}, got {selected_row_after_down}",
                selected_row_after_click,
                selected_row_after_click + 1
            ),
        ));
    }

    // Verify full tree integrity (parent<->child symmetry, zero cycles) and set-position metadata.
    window.accessibility().verify_tree_integrity()?;
    let selected_fragment = window
        .accessibility()
        .fragments_by_role(AccessibleRole::ListItem)
        .into_iter()
        .find(|node| node.selected == Some(true))
        .ok_or_else(|| {
            ForgeError::new(
                ErrorCode::INTERNAL_INVARIANT,
                "expected selected ListItem fragment in AccessibilityTree",
            )
        })?;
    let pos = selected_fragment.position_in_set.unwrap_or(0);
    let size = selected_fragment.size_of_set.unwrap_or(0);
    if pos != selected_row_after_down + 1 || size != VIRTUAL_LIST_ROWS {
        return Err(ForgeError::new(
            ErrorCode::INTERNAL_INVARIANT,
            format!(
                "expected position_in_set={} of size_of_set={VIRTUAL_LIST_ROWS}, got {pos} of {size}",
                selected_row_after_down + 1
            ),
        ));
    }

    Ok(VirtualListCheckReport {
        materialized_items,
        uia_list_item_fragments,
        selected_row_after_click,
        selected_row_after_down,
        selected_position_in_set: pos,
        selected_size_of_set: size,
    })
}

fn verify_toggle_and_thumb_animation(
    window: &mut FluentWindow<FluentGalleryApp>,
    initial_theme: ThemeMode,
) -> Result<(ThemeMode, f32, f32, f32)> {
    let toggle_rect = require_rect(window, KEY_THEME_TOGGLE)?;
    let _ = window.simulate_pointer_click(toggle_rect.center())?;
    let theme_after = window.theme().mode;
    if theme_after == initial_theme {
        return Err(ForgeError::new(
            ErrorCode::INTERNAL_INVARIANT,
            "ToggleSwitch click did not switch theme Light/Dark polarity",
        ));
    }
    let _ = window.advance_animations(0.0)?;
    let thumb_t0 = window.animations().value_or(ANIM_THEME_THUMB, -1.0);
    let _ = window.advance_animations(100.0)?;
    let thumb_t100 = window.animations().value_or(ANIM_THEME_THUMB, -1.0);
    let thumb_active_after = window.advance_animations(300.0)?;
    let thumb_t300 = window.animations().value_or(ANIM_THEME_THUMB, -1.0);
    if (thumb_t0 - 1.0).abs() > 0.001
        || !(thumb_t100 < thumb_t0 && thumb_t100 > thumb_t300)
        || thumb_t300.abs() > 0.001
        || thumb_active_after != 0
    {
        return Err(ForgeError::new(
            ErrorCode::INTERNAL_INVARIANT,
            format!(
                "unexpected ToggleSwitch thumb tween: t0={thumb_t0:.4}, t100={thumb_t100:.4}, t300={thumb_t300:.4}, active={thumb_active_after}"
            ),
        ));
    }
    Ok((theme_after, thumb_t0, thumb_t100, thumb_t300))
}

struct SmokeReport<'a> {
    window: &'a FluentWindow<FluentGalleryApp>,
    backdrop: forge_windows::BackdropStatus,
    initial_frame: forge_windows::FrameStats,
    final_frame: forge_windows::FrameStats,
    resized: forge_windows::WindowSize,
    dpi: forge_windows::DpiInfo,
    a11y_nodes: usize,
    checked_announcements: usize,
    final_text: &'a str,
    initial_theme: ThemeMode,
    theme_after: ThemeMode,
    thumb_steps: (f32, f32, f32),
    prog_steps: (f32, f32, f32),
    scroll_offset_after: f32,
    counter_before: u32,
    list_report: &'a VirtualListCheckReport,
}

fn print_smoke_report(r: &SmokeReport<'_>) {
    let env = *r.window.environment();
    let (thumb_t0, thumb_t100, thumb_t300) = r.thumb_steps;
    let (prog_t0, prog_t100, prog_t300) = r.prog_steps;

    println!("FORGE Phase 9C Fluent Gallery Smoke Test: PASS");
    println!("os_version={}", env.version());
    println!("windows_11={}", env.is_windows_11());
    println!("window_dpi={}", r.dpi.dpi());
    println!("dark_titlebar_applied={}", r.window.dark_titlebar_applied());
    println!(
        "rounded_corners_applied={}",
        r.window.rounded_corners_applied()
    );
    println!("backdrop_requested={}", r.backdrop.requested);
    println!("backdrop_applied={}", r.backdrop.applied);
    println!("backdrop_fallback_solid={}", r.backdrop.fallback_solid);
    println!(
        "initial_frame={}x{} ({:.1}x{:.1} DIP)",
        r.initial_frame.pixel_width,
        r.initial_frame.pixel_height,
        r.initial_frame.dip_width,
        r.initial_frame.dip_height
    );
    println!("accessibility_nodes={}", r.a11y_nodes);
    println!("verify_tree_integrity=ok");
    println!("checked_announcements={}", r.checked_announcements);
    println!("textbox_final={}", r.final_text);
    println!("theme_before={}", r.initial_theme);
    println!("theme_after={}", r.theme_after);
    println!("anim_toggle_thumb=t0:{thumb_t0:.3},t100:{thumb_t100:.3},t300:{thumb_t300:.3}");
    println!("anim_progress=t0:{prog_t0:.3},t100:{prog_t100:.3},t300:{prog_t300:.3}");
    println!("checkbox_after={}", r.window.app().show_banner);
    println!("scroll_offset_after={:.1}", r.scroll_offset_after);
    println!(
        "modal_confirmed_count={}",
        r.window.app().modal_confirmed_count
    );
    println!("counter_before={}", r.counter_before);
    println!("counter_after={}", r.window.app().counter);
    println!("progress_after={:.2}", r.window.app().progress());
    println!("listview_total_rows={VIRTUAL_LIST_ROWS}");
    println!(
        "listview_materialized_items={}",
        r.list_report.materialized_items
    );
    println!(
        "listview_uia_fragments={}",
        r.list_report.uia_list_item_fragments
    );
    println!(
        "listview_selected_click={}",
        r.list_report.selected_row_after_click
    );
    println!(
        "listview_selected_down={}",
        r.list_report.selected_row_after_down
    );
    println!(
        "listview_set_position={}/{}",
        r.list_report.selected_position_in_set, r.list_report.selected_size_of_set
    );
    println!("resized_client={}x{}", r.resized.width, r.resized.height);
    println!("frames_rendered={}", r.final_frame.frames_rendered);
}

fn run_smoke_test(mut window: FluentWindow<FluentGalleryApp>) -> Result<()> {
    let initial_theme = window.theme().mode;
    let counter_before = window.app().counter;
    let initial_frame = window.render_frame()?;

    // 1. Verify Windows 11 Mica backdrop request / graceful fallback status.
    let backdrop = window.backdrop_status();
    if backdrop.requested != BackdropMaterial::Mica || backdrop.applied == backdrop.fallback_solid {
        return Err(ForgeError::new(
            ErrorCode::INTERNAL_INVARIANT,
            format!("unexpected Mica backdrop status: {backdrop:?}"),
        ));
    }

    // 2. Verify AccessibilityTree roles, bounds & verify_tree_integrity().
    let a11y_nodes = verify_initial_accessibility(&window)?;

    // 3. Click & type into TextBox + Backspace + MockClipboard copy/paste.
    let final_text = verify_textbox_and_clipboard(&mut window)?;

    // 4. Click ToggleSwitch (dark -> light + DWM titlebar sync) and step deterministic thumb tween.
    let (theme_after, thumb_t0, thumb_t100, thumb_t300) =
        verify_toggle_and_thumb_animation(&mut window, initial_theme)?;

    // 5. CheckBox (false -> true).
    let check_rect = require_rect(&window, KEY_BANNER_CHECK)?;
    let _ = window.simulate_pointer_click(check_rect.center())?;
    if !window.app().show_banner {
        return Err(ForgeError::new(
            ErrorCode::INTERNAL_INVARIANT,
            "CheckBox click did not flip show_banner false -> true",
        ));
    }

    // 6. Scroll outer ScrollView via mouse wheel and verify offset_y > 0.
    let scrolled = window.simulate_wheel(Point::new(300.0, 200.0), 96.0)?;
    let scroll_offset_after = window.app().scroll.offset_y;
    if !scrolled || scroll_offset_after <= 0.0 {
        return Err(ForgeError::new(
            ErrorCode::INTERNAL_INVARIANT,
            format!(
                "expected ScrollView mouse wheel to increase offset_y > 0, got scrolled={scrolled}, offset_y={scroll_offset_after}"
            ),
        ));
    }

    // 7. Open & confirm ModalDialog, click Increment (0 -> 1), and verify ProgressBar tween.
    let prog_steps = verify_modal_and_increment(&mut window, counter_before)?;

    // 8. Deep scroll 10,000-row virtualized ListView, verify O(visible) UIA fragments & selection.
    let list_report = verify_virtualized_list_10k(&mut window)?;

    let checked_announcements = window
        .accessibility()
        .announcements()
        .iter()
        .filter(|ev| matches!(ev, AccessibilityEvent::CheckedChanged { .. }))
        .count();

    let resized = window.resize(1040, 740)?;
    let final_frame = window.render_frame()?;
    let dpi = window.window_dpi()?;

    print_smoke_report(&SmokeReport {
        window: &window,
        backdrop,
        initial_frame,
        final_frame,
        resized,
        dpi,
        a11y_nodes,
        checked_announcements,
        final_text: &final_text,
        initial_theme,
        theme_after,
        thumb_steps: (thumb_t0, thumb_t100, thumb_t300),
        prog_steps,
        scroll_offset_after,
        counter_before,
        list_report: &list_report,
    });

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

    let mut config = FluentWindowConfig::new("FORGE — Fluent 2 Gallery (Phase 9C)")
        .size(960, 620)
        .visibility(visibility)
        .backdrop(BackdropMaterial::Mica)
        .mock_clipboard(mock_clipboard);
    if let Some(mode) = initial_theme {
        config = config.initial_theme(mode);
    }

    let initial_dark = initial_theme.is_none_or(ThemeMode::is_dark);
    let mut window = FluentWindow::new(config, FluentGalleryApp::new(initial_dark))?;
    let actual_dark = window.theme().is_dark();
    window.app_mut().theme_dark = actual_dark;
    window
        .animations_mut()
        .set_immediate(ANIM_THEME_THUMB, if actual_dark { 1.0 } else { 0.0 });
    window.animations_mut().set_immediate(ANIM_PROGRESS, 0.0);

    match options.mode {
        AppMode::SmokeTest => run_smoke_test(window),
        AppMode::Interactive => {
            println!("FORGE Phase 9C Fluent 2 Gallery");
            println!("environment={}", window.environment());
            println!("theme={}", window.theme().mode);
            println!("backdrop={:?}", window.backdrop_status());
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
