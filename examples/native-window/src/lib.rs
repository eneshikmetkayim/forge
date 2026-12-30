//! Pure-safe interactive state, keyboard shortcuts, DPI clamping, multi-monitor placement
//! validation, and deterministic headless `Direct2D` display-list generation for
//! `examples/native-window` (**FORGE VS-006 / Phase 33C**).

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use forge_windows::{
    BackdropMaterial, ColorRgba, DpiScale, DrawPrimitive, FramePalette, MonitorWorkArea,
    STANDARD_DPI, SurfaceTheme, SystemTheme, TextAlignment, TextStyleKind, Win32Event, Win32Key,
    Win32Modifiers, WindowPlacement, clamp_placement_to_monitors,
};

/// Default CI-safe maximum virtual monitor width (`1024` px on GitHub-hosted `windows-latest`).
pub const CI_MONITOR_WIDTH: u32 = 1024;

/// Default CI-safe maximum virtual monitor height (`768` px on GitHub-hosted `windows-latest`).
pub const CI_MONITOR_HEIGHT: u32 = 768;

/// Default minimum window client width enforced during placement clamping.
pub const DEFAULT_MIN_WIDTH: u32 = 320;

/// Default minimum window client height enforced during placement clamping.
pub const DEFAULT_MIN_HEIGHT: u32 = 240;

/// Supported visual theme modes for `forge-native-window`, including High-Contrast WCAG AAA.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum AppThemeMode {
    /// Windows 11 Fluent Light theme (`Ctrl+1`).
    Light,
    /// Windows 11 Fluent Dark theme (`Ctrl+2`).
    #[default]
    Dark,
    /// High-Contrast Black WCAG AAA theme (`Ctrl+3`).
    HighContrast,
}

impl AppThemeMode {
    /// Returns all supported theme modes in canonical shortcut order (`Ctrl+1`, `Ctrl+2`, `Ctrl+3`).
    pub const fn all() -> [Self; 3] {
        [Self::Light, Self::Dark, Self::HighContrast]
    }

    /// Parses a CLI theme string (`"light"`, `"dark"`, or `"high-contrast"`).
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "light" => Some(Self::Light),
            "dark" => Some(Self::Dark),
            "high-contrast" | "high_contrast" => Some(Self::HighContrast),
            _ => None,
        }
    }

    /// Converts a detected Windows [`SystemTheme`] to [`Self::Light`] or [`Self::Dark`].
    pub const fn from_system_theme(theme: SystemTheme) -> Self {
        match theme {
            SystemTheme::Light => Self::Light,
            SystemTheme::Dark => Self::Dark,
        }
    }

    /// Returns the canonical lowercase label (`"light"`, `"dark"`, or `"high-contrast"`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Light => "light",
            Self::Dark => "dark",
            Self::HighContrast => "high-contrast",
        }
    }

    /// Returns the matching DWM titlebar [`SystemTheme`] polarity.
    pub const fn titlebar_theme(self) -> SystemTheme {
        match self {
            Self::Light => SystemTheme::Light,
            Self::Dark | Self::HighContrast => SystemTheme::Dark,
        }
    }

    /// Returns the matching [`SurfaceTheme`] for `AppWindow` chrome synchronization.
    pub fn surface_theme(self) -> SurfaceTheme {
        match self {
            Self::Light => SurfaceTheme::light(),
            Self::Dark | Self::HighContrast => SurfaceTheme::dark(),
        }
    }

    /// Returns the complete [`FramePalette`] used for `Direct2D` display-list rendering.
    pub fn palette(self) -> FramePalette {
        match self {
            Self::Light => *SurfaceTheme::light().palette(),
            Self::Dark => *SurfaceTheme::dark().palette(),
            Self::HighContrast => FramePalette {
                background: ColorRgba::from_rgb_u8(0, 0, 0),
                card_fill: ColorRgba::from_rgb_u8(0, 0, 0),
                card_border: ColorRgba::from_rgb_u8(255, 255, 0),
                accent: ColorRgba::from_rgb_u8(26, 235, 255),
                text_primary: ColorRgba::from_rgb_u8(255, 255, 255),
                text_secondary: ColorRgba::from_rgb_u8(255, 255, 0),
                badge_fill: ColorRgba::from_rgb_u8(0, 0, 0),
                badge_text: ColorRgba::from_rgb_u8(26, 235, 255),
            },
        }
    }

    /// Computes the WCAG 2.1 relative contrast ratio between primary text and card background.
    pub fn primary_text_contrast_ratio(self) -> f32 {
        let palette = self.palette();
        wcag_contrast_ratio(palette.text_primary, palette.card_fill)
    }
}

/// Interactive Windows 11 backdrop preset cycled by `Ctrl+B` (`Mica -> Acrylic -> Solid -> Mica`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum BackdropPreset {
    /// Windows 11 Mica material (`DWMSBT_MAINWINDOW`).
    #[default]
    Mica,
    /// Windows 11 Desktop Acrylic material (`DWMSBT_TRANSIENTWINDOW`).
    Acrylic,
    /// Solid opaque Fluent fill (`DWMSBT_NONE`).
    Solid,
}

impl BackdropPreset {
    /// Parses a CLI backdrop preset string (`"mica"`, `"acrylic"`, or `"solid"` / `"none"`).
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "mica" => Some(Self::Mica),
            "acrylic" => Some(Self::Acrylic),
            "solid" | "none" => Some(Self::Solid),
            _ => None,
        }
    }

    /// Advances to the next backdrop in the `Ctrl+B` cycle (`Mica -> Acrylic -> Solid -> Mica`).
    #[must_use]
    pub const fn next(self) -> Self {
        match self {
            Self::Mica => Self::Acrylic,
            Self::Acrylic => Self::Solid,
            Self::Solid => Self::Mica,
        }
    }

    /// Converts this preset into a [`BackdropMaterial`] for `forge-windows` DWM APIs.
    pub const fn to_material(self) -> BackdropMaterial {
        match self {
            Self::Mica => BackdropMaterial::Mica,
            Self::Acrylic => BackdropMaterial::Acrylic,
            Self::Solid => BackdropMaterial::None,
        }
    }

    /// Returns the canonical lowercase label (`"mica"`, `"acrylic"`, or `"solid"`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Mica => "mica",
            Self::Acrylic => "acrylic",
            Self::Solid => "solid",
        }
    }
}

/// Keyboard shortcut recognized by `forge-native-window`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WindowShortcut {
    /// `Ctrl+1`: Switch to Fluent Light theme.
    SelectLightTheme,
    /// `Ctrl+2`: Switch to Fluent Dark theme.
    SelectDarkTheme,
    /// `Ctrl+3`: Switch to WCAG AAA High-Contrast theme.
    SelectHighContrastTheme,
    /// `Ctrl+B`: Cycle backdrop preset (`Mica -> Acrylic -> Solid -> Mica`).
    CycleBackdrop,
}

/// Resolves a Win32 key-down event into a [`WindowShortcut`], if matched.
///
/// Accepts both top-row digit virtual keys (`0x31..=0x33`), numpad digit virtual keys
/// (`0x61..=0x63`), and synthetic character keys (`'1'`, `'2'`, `'3'`, `'B'`, `'b'`).
pub const fn resolve_shortcut(key: Win32Key, modifiers: Win32Modifiers) -> Option<WindowShortcut> {
    if !modifiers.ctrl || modifiers.alt {
        return None;
    }

    match key {
        Win32Key::Other(0x0031 | 0x0061) | Win32Key::CharKey('1') => {
            Some(WindowShortcut::SelectLightTheme)
        }
        Win32Key::Other(0x0032 | 0x0062) | Win32Key::CharKey('2') => {
            Some(WindowShortcut::SelectDarkTheme)
        }
        Win32Key::Other(0x0033 | 0x0063) | Win32Key::CharKey('3') => {
            Some(WindowShortcut::SelectHighContrastTheme)
        }
        Win32Key::CharKey('B' | 'b') => Some(WindowShortcut::CycleBackdrop),
        _ => None,
    }
}

/// State mutation produced by handling a [`Win32Event`] inside [`InteractiveWindowState`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StateTransition {
    /// Theme changed to the new [`AppThemeMode`].
    ThemeChanged(AppThemeMode),
    /// Backdrop preset cycled to the new [`BackdropPreset`].
    BackdropChanged(BackdropPreset),
    /// Window DPI updated and clamped to the new [`DpiScale`].
    DpiChanged(DpiScale),
    /// Window client size / placement updated.
    PlacementUpdated(WindowPlacement),
}

/// Deterministic headless verification snapshot of [`InteractiveWindowState`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeadlessSnapshot {
    /// Active visual theme mode.
    pub theme: AppThemeMode,
    /// Active DWM backdrop preset.
    pub backdrop: BackdropPreset,
    /// Effective clamped DPI value (e.g. `96`, `120`, `144`, `192`).
    pub dpi: u32,
    /// Integer scaling percentage (`100`, `125`, `150`, `200`, ...).
    pub scale_percent: u32,
    /// Active window placement in virtual desktop pixels.
    pub placement: WindowPlacement,
    /// Logical DIP width multiplied by 10 (rounded) for deterministic integer comparison.
    pub dip_width_x10: u32,
    /// Logical DIP height multiplied by 10 (rounded) for deterministic integer comparison.
    pub dip_height_x10: u32,
    /// Number of `Direct2D` primitives emitted for the frame.
    pub primitive_count: usize,
    /// Deterministic FNV-1a 64-bit hash of the rendered display list.
    pub display_list_hash: u64,
    /// Whether `placement` fits completely inside a standard `1024x768` CI monitor (`0..1024`, `0..768`).
    pub fits_ci_1024x768: bool,
}

/// Pure-safe interactive state machine for `forge-native-window`.
///
/// Tracks active theme, backdrop preset, clamped Per-Monitor V2 DPI scaling, multi-monitor
/// placement bounds, and deterministic `Direct2D` display-list generation without requiring
/// any `unsafe` code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InteractiveWindowState {
    title: String,
    theme: AppThemeMode,
    backdrop: BackdropPreset,
    dpi: DpiScale,
    placement: WindowPlacement,
    min_width: u32,
    min_height: u32,
    frames_rendered: u64,
}

impl InteractiveWindowState {
    /// Creates a new [`InteractiveWindowState`], clamping `raw_dpi` into `[48, 960]` (mapping
    /// `0` to `96` DPI).
    pub fn new(
        title: impl Into<String>,
        theme: AppThemeMode,
        backdrop: BackdropPreset,
        raw_dpi: u32,
        mut placement: WindowPlacement,
    ) -> Self {
        let dpi = DpiScale::from_dpi_clamped(raw_dpi);
        placement.dpi = dpi.dpi();
        Self {
            title: title.into(),
            theme,
            backdrop,
            dpi,
            placement,
            min_width: DEFAULT_MIN_WIDTH,
            min_height: DEFAULT_MIN_HEIGHT,
            frames_rendered: 0,
        }
    }

    /// Creates a CI-safe default state sized to `800x500` at `96` DPI (well within `1024x768`).
    pub fn ci_safe_default(theme: AppThemeMode, backdrop: BackdropPreset) -> Self {
        Self::new(
            "FORGE — Windows 11 Native (VS-006)",
            theme,
            backdrop,
            STANDARD_DPI,
            WindowPlacement::new(64, 64, 800, 500, false, STANDARD_DPI),
        )
    }

    /// Returns a standard `1024x768` CI monitor work area matching GitHub-hosted `windows-latest`.
    pub fn ci_1024x768_monitor() -> MonitorWorkArea {
        MonitorWorkArea::new(
            r"\\.\DISPLAY1",
            0,
            0,
            CI_MONITOR_WIDTH,
            CI_MONITOR_HEIGHT,
            STANDARD_DPI,
            true,
        )
    }

    /// Returns the window title string.
    pub fn title(&self) -> &str {
        &self.title
    }

    /// Returns the active [`AppThemeMode`].
    pub const fn theme(&self) -> AppThemeMode {
        self.theme
    }

    /// Returns the active [`BackdropPreset`].
    pub const fn backdrop(&self) -> BackdropPreset {
        self.backdrop
    }

    /// Returns the active clamped [`DpiScale`].
    pub const fn dpi(&self) -> DpiScale {
        self.dpi
    }

    /// Returns the current [`WindowPlacement`].
    pub const fn placement(&self) -> WindowPlacement {
        self.placement
    }

    /// Returns the cumulative count of recorded frames.
    pub const fn frames_rendered(&self) -> u64 {
        self.frames_rendered
    }

    /// Increments the frame counter by one.
    pub const fn record_frame_rendered(&mut self) {
        self.frames_rendered = self.frames_rendered.saturating_add(1);
    }

    /// Updates the active theme explicitly.
    pub const fn set_theme(&mut self, theme: AppThemeMode) {
        self.theme = theme;
    }

    /// Updates the active backdrop preset explicitly.
    pub const fn set_backdrop(&mut self, backdrop: BackdropPreset) {
        self.backdrop = backdrop;
    }

    /// Applies a raw DPI value with [`DpiScale::from_dpi_clamped`] safety clamping and updates
    /// [`WindowPlacement::dpi`].
    pub const fn set_dpi_clamped(&mut self, raw_dpi: u32) -> DpiScale {
        let clamped = DpiScale::from_dpi_clamped(raw_dpi);
        self.dpi = clamped;
        self.placement.dpi = clamped.dpi();
        clamped
    }

    /// Clamps the active [`WindowPlacement`] onto `monitors`, enforcing minimum dimensions
    /// (`320x240`) and synchronizing DPI with the chosen target monitor.
    pub fn clamp_placement(&mut self, monitors: &[MonitorWorkArea]) -> WindowPlacement {
        let clamped =
            clamp_placement_to_monitors(self.placement, monitors, self.min_width, self.min_height);
        self.placement = clamped;
        self.dpi = DpiScale::from_dpi_clamped(clamped.dpi);
        clamped
    }

    /// Applies a [`WindowShortcut`] directly and returns the resulting [`StateTransition`].
    pub const fn apply_shortcut(&mut self, shortcut: WindowShortcut) -> StateTransition {
        match shortcut {
            WindowShortcut::SelectLightTheme => {
                self.theme = AppThemeMode::Light;
                StateTransition::ThemeChanged(self.theme)
            }
            WindowShortcut::SelectDarkTheme => {
                self.theme = AppThemeMode::Dark;
                StateTransition::ThemeChanged(self.theme)
            }
            WindowShortcut::SelectHighContrastTheme => {
                self.theme = AppThemeMode::HighContrast;
                StateTransition::ThemeChanged(self.theme)
            }
            WindowShortcut::CycleBackdrop => {
                self.backdrop = self.backdrop.next();
                StateTransition::BackdropChanged(self.backdrop)
            }
        }
    }

    /// Processes a single [`Win32Event`] and updates state deterministically.
    pub fn handle_event(
        &mut self,
        event: Win32Event,
        monitors: &[MonitorWorkArea],
    ) -> Option<StateTransition> {
        match event {
            Win32Event::KeyDown { key, modifiers } => {
                let shortcut = resolve_shortcut(key, modifiers)?;
                Some(self.apply_shortcut(shortcut))
            }
            Win32Event::DpiChanged(raw_dpi) => {
                let clamped = self.set_dpi_clamped(raw_dpi);
                Some(StateTransition::DpiChanged(clamped))
            }
            Win32Event::Resized(size) => {
                if size.is_empty() {
                    return None;
                }
                self.placement.width = size.width;
                self.placement.height = size.height;
                if !monitors.is_empty() {
                    self.placement = clamp_placement_to_monitors(
                        self.placement,
                        monitors,
                        self.min_width,
                        self.min_height,
                    );
                }
                Some(StateTransition::PlacementUpdated(self.placement))
            }
            Win32Event::ThemeChanged(sys_theme) => {
                self.theme = AppThemeMode::from_system_theme(sys_theme);
                Some(StateTransition::ThemeChanged(self.theme))
            }
            _ => None,
        }
    }

    /// Builds a deterministic, DPI-scaled `Direct2D` + `DirectWrite` display list representing
    /// the current window state (theme palette, backdrop status, DPI scale, placement, and
    /// keyboard shortcuts).
    pub fn build_display_list(&self) -> Vec<DrawPrimitive> {
        let palette = self.theme.palette();
        let dip_w = self
            .dpi
            .px_to_dip(u32_to_f32(self.placement.width))
            .max(240.0);
        let dip_h = self
            .dpi
            .px_to_dip(u32_to_f32(self.placement.height))
            .max(180.0);

        let margin = self.dpi.snap_to_pixel(20.0);
        let card_w = (dip_w - margin * 2.0).max(200.0);
        let card_h = (dip_h - margin * 2.0).max(140.0);
        let content_x = self.dpi.snap_to_pixel(margin + 20.0);
        let content_w = (card_w - 40.0).max(160.0);
        let border_width = if self.theme == AppThemeMode::HighContrast {
            2.0
        } else {
            1.0
        };

        let mut primitives = vec![
            DrawPrimitive::Clear(palette.background),
            DrawPrimitive::FillRoundedRect {
                x: margin,
                y: margin,
                width: card_w,
                height: card_h,
                radius_x: 10.0,
                radius_y: 10.0,
                color: palette.card_fill,
            },
            DrawPrimitive::StrokeRoundedRect {
                x: margin,
                y: margin,
                width: card_w,
                height: card_h,
                radius_x: 10.0,
                radius_y: 10.0,
                color: palette.card_border,
                stroke_width: border_width,
            },
            DrawPrimitive::FillRoundedRect {
                x: content_x,
                y: self.dpi.snap_to_pixel(margin + 18.0),
                width: 176.0,
                height: 24.0,
                radius_x: 6.0,
                radius_y: 6.0,
                color: palette.badge_fill,
            },
        ];

        self.push_text_primitives(
            &mut primitives,
            &palette,
            margin,
            content_x,
            content_w,
            border_width,
            dip_w,
            dip_h,
        );
        primitives
    }

    #[allow(clippy::too_many_arguments)]
    fn push_text_primitives(
        &self,
        primitives: &mut Vec<DrawPrimitive>,
        palette: &FramePalette,
        margin: f32,
        content_x: f32,
        content_w: f32,
        border_width: f32,
        dip_w: f32,
        dip_h: f32,
    ) {
        let status_line = format!(
            "Theme: {} | Backdrop: {} | DPI: {} ({}%)",
            self.theme.as_str(),
            self.backdrop.as_str(),
            self.dpi.dpi(),
            self.dpi.scale_percent()
        );
        let placement_line = format!(
            "Placement: ({}, {}) {}x{} px ({:.1}x{:.1} DIP)",
            self.placement.x,
            self.placement.y,
            self.placement.width,
            self.placement.height,
            dip_w,
            dip_h
        );
        let shortcuts_line =
            "Shortcuts: Ctrl+1 Light | Ctrl+2 Dark | Ctrl+3 High-Contrast | Ctrl+B Cycle Backdrop";

        primitives.extend([
            DrawPrimitive::DrawText {
                x: content_x,
                y: self.dpi.snap_to_pixel(margin + 18.0),
                width: 176.0,
                height: 24.0,
                text: String::from("VS-006 · DIRECT2D"),
                style: TextStyleKind::Caption,
                color: palette.badge_text,
                align: TextAlignment::Center,
            },
            DrawPrimitive::DrawText {
                x: content_x,
                y: self.dpi.snap_to_pixel(margin + 52.0),
                width: content_w,
                height: 36.0,
                text: self.title.clone(),
                style: TextStyleKind::Title,
                color: palette.text_primary,
                align: TextAlignment::Leading,
            },
            DrawPrimitive::DrawText {
                x: content_x,
                y: self.dpi.snap_to_pixel(margin + 96.0),
                width: content_w,
                height: 24.0,
                text: status_line,
                style: TextStyleKind::BodyStrong,
                color: palette.accent,
                align: TextAlignment::Leading,
            },
            DrawPrimitive::DrawText {
                x: content_x,
                y: self.dpi.snap_to_pixel(margin + 126.0),
                width: content_w,
                height: 24.0,
                text: placement_line,
                style: TextStyleKind::Body,
                color: palette.text_primary,
                align: TextAlignment::Leading,
            },
            DrawPrimitive::DrawLine {
                x1: content_x,
                y1: self.dpi.snap_to_pixel(margin + 158.0),
                x2: content_x + content_w,
                y2: self.dpi.snap_to_pixel(margin + 158.0),
                color: palette.card_border,
                stroke_width: border_width,
            },
            DrawPrimitive::DrawText {
                x: content_x,
                y: self.dpi.snap_to_pixel(margin + 168.0),
                width: content_w,
                height: 28.0,
                text: String::from(shortcuts_line),
                style: TextStyleKind::Caption,
                color: palette.text_secondary,
                align: TextAlignment::Leading,
            },
        ]);
    }

    /// Captures a deterministic [`HeadlessSnapshot`] including the FNV-1a display-list hash
    /// and `1024x768` CI bounds check.
    pub fn snapshot(&self) -> HeadlessSnapshot {
        let primitives = self.build_display_list();
        let dip_w = self.dpi.px_to_dip(u32_to_f32(self.placement.width));
        let dip_h = self.dpi.px_to_dip(u32_to_f32(self.placement.height));
        let fits_ci_1024x768 = self.placement.x >= 0
            && self.placement.y >= 0
            && self.placement.width > 0
            && self.placement.height > 0
            && self.placement.right() <= i64::from(CI_MONITOR_WIDTH)
            && self.placement.bottom() <= i64::from(CI_MONITOR_HEIGHT);

        HeadlessSnapshot {
            theme: self.theme,
            backdrop: self.backdrop,
            dpi: self.dpi.dpi(),
            scale_percent: self.dpi.scale_percent(),
            placement: self.placement,
            dip_width_x10: round_positive_x10(dip_w),
            dip_height_x10: round_positive_x10(dip_h),
            primitive_count: primitives.len(),
            display_list_hash: hash_display_list(&primitives),
            fits_ci_1024x768,
        }
    }
}

fn u32_to_f32(value: u32) -> f32 {
    u16::try_from(value).map_or(f32::from(u16::MAX), f32::from)
}

#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
fn round_positive_x10(value: f32) -> u32 {
    if !value.is_finite() || value <= 0.0 {
        return 0;
    }
    (value * 10.0)
        .round()
        .clamp(0.0, f32::from(u16::MAX) * 10.0) as u32
}

fn wcag_contrast_ratio(fg: ColorRgba, bg: ColorRgba) -> f32 {
    let l1 = relative_luminance(fg);
    let l2 = relative_luminance(bg);
    let (hi, lo) = if l1 >= l2 { (l1, l2) } else { (l2, l1) };
    (hi + 0.05) / (lo + 0.05)
}

fn relative_luminance(c: ColorRgba) -> f32 {
    let r = srgb_to_linear(c.r);
    let g = srgb_to_linear(c.g);
    let b = srgb_to_linear(c.b);
    0.2126 * r + 0.7152 * g + 0.0722 * b
}

fn srgb_to_linear(channel: f32) -> f32 {
    if channel <= 0.03928 {
        channel / 12.92
    } else {
        ((channel + 0.055) / 1.055).powf(2.4)
    }
}

/// Computes a deterministic 64-bit FNV-1a hash over a `Direct2D` display list.
pub fn hash_display_list(primitives: &[DrawPrimitive]) -> u64 {
    const FNV_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
    let mut hash = FNV_OFFSET_BASIS;
    for primitive in primitives {
        match primitive {
            DrawPrimitive::Clear(color) => {
                fnv_mix_u8(&mut hash, 1);
                fnv_mix_color(&mut hash, *color);
            }
            DrawPrimitive::FillRoundedRect {
                x,
                y,
                width,
                height,
                radius_x,
                radius_y,
                color,
            } => {
                fnv_mix_u8(&mut hash, 2);
                for v in [*x, *y, *width, *height, *radius_x, *radius_y] {
                    fnv_mix_f32(&mut hash, v);
                }
                fnv_mix_color(&mut hash, *color);
            }
            DrawPrimitive::StrokeRoundedRect {
                x,
                y,
                width,
                height,
                radius_x,
                radius_y,
                color,
                stroke_width,
            } => {
                fnv_mix_u8(&mut hash, 3);
                for v in [*x, *y, *width, *height, *radius_x, *radius_y, *stroke_width] {
                    fnv_mix_f32(&mut hash, v);
                }
                fnv_mix_color(&mut hash, *color);
            }
            DrawPrimitive::DrawText {
                x,
                y,
                width,
                height,
                text,
                style,
                color,
                align,
            } => {
                fnv_mix_u8(&mut hash, 4);
                for v in [*x, *y, *width, *height] {
                    fnv_mix_f32(&mut hash, v);
                }
                fnv_mix_bytes(&mut hash, text.as_bytes());
                fnv_mix_u8(&mut hash, text_style_tag(*style));
                fnv_mix_color(&mut hash, *color);
                fnv_mix_u8(&mut hash, text_align_tag(*align));
            }
            DrawPrimitive::DrawLine {
                x1,
                y1,
                x2,
                y2,
                color,
                stroke_width,
            } => {
                fnv_mix_u8(&mut hash, 5);
                for v in [*x1, *y1, *x2, *y2, *stroke_width] {
                    fnv_mix_f32(&mut hash, v);
                }
                fnv_mix_color(&mut hash, *color);
            }
            DrawPrimitive::PushClip {
                x,
                y,
                width,
                height,
            } => {
                fnv_mix_u8(&mut hash, 6);
                for v in [*x, *y, *width, *height] {
                    fnv_mix_f32(&mut hash, v);
                }
            }
            DrawPrimitive::PopClip => {
                fnv_mix_u8(&mut hash, 7);
            }
        }
    }
    hash
}

const fn text_style_tag(style: TextStyleKind) -> u8 {
    match style {
        TextStyleKind::Caption => 1,
        TextStyleKind::Body => 2,
        TextStyleKind::BodyStrong => 3,
        TextStyleKind::Subtitle => 4,
        TextStyleKind::Title => 5,
        TextStyleKind::Display => 6,
    }
}

const fn text_align_tag(align: TextAlignment) -> u8 {
    match align {
        TextAlignment::Leading => 1,
        TextAlignment::Center => 2,
        TextAlignment::Trailing => 3,
    }
}

fn fnv_mix_u8(hash: &mut u64, byte: u8) {
    const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;
    *hash ^= u64::from(byte);
    *hash = hash.wrapping_mul(FNV_PRIME);
}

fn fnv_mix_bytes(hash: &mut u64, bytes: &[u8]) {
    for &b in bytes {
        fnv_mix_u8(hash, b);
    }
}

fn fnv_mix_f32(hash: &mut u64, value: f32) {
    let normalized = if value == 0.0 { 0.0_f32 } else { value };
    fnv_mix_bytes(hash, &normalized.to_le_bytes());
}

fn fnv_mix_color(hash: &mut u64, color: ColorRgba) {
    fnv_mix_f32(hash, color.r);
    fnv_mix_f32(hash, color.g);
    fnv_mix_f32(hash, color.b);
    fnv_mix_f32(hash, color.a);
}
