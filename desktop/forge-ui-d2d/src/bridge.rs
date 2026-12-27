//! Translation layer between `forge-ui-core` / `forge-ui-fluent` types and
//! `forge-windows` `Direct2D` / `DirectWrite` / Win32 clipboard & input primitives.

use forge_foundation::Result;
use forge_ui_core::{
    Clipboard, Color, DpiScale, DrawCommand, EstimatedTextMeasurer, KeyChord, KeyCode, KeyEvent,
    Modifiers, Point, Size, TextAlign, TextMeasurer, TextStyleId,
};
use forge_ui_fluent::{FluentTheme, TextStyle, ThemeMode};
use forge_windows::{
    ColorRgba, DirectWriteMeasurer, DpiInfo, DpiScale as PlatformDpiScale, DrawPrimitive,
    SystemClipboard, SystemTheme, SystemThemeInfo, TextAlignment, TextStyleKind, Win32Key,
    Win32Modifiers,
};

/// Vertical scroll distance in DIPs applied per standard Win32 mouse wheel notch (`WHEEL_DELTA = 120`).
pub const WHEEL_SCROLL_STEP_DIP: f32 = 48.0;

/// Converts a `forge-ui-core` [`Color`] to a `forge-windows` [`ColorRgba`].
pub const fn to_color_rgba(color: Color) -> ColorRgba {
    ColorRgba::new(color.r, color.g, color.b, color.a)
}

/// Converts a `forge-ui-core` [`TextAlign`] to a `DirectWrite` [`TextAlignment`].
pub const fn to_text_alignment(align: TextAlign) -> TextAlignment {
    match align {
        TextAlign::Start => TextAlignment::Leading,
        TextAlign::Center => TextAlignment::Center,
        TextAlign::End => TextAlignment::Trailing,
    }
}

/// Maps a [`TextStyleId`] (from [`TextStyle::style_id`]) to a `DirectWrite` [`TextStyleKind`].
pub const fn to_text_style_kind(style_id: TextStyleId) -> TextStyleKind {
    match TextStyle::from_style_id(style_id) {
        Some(TextStyle::Caption) => TextStyleKind::Caption,
        Some(TextStyle::Body) | None => TextStyleKind::Body,
        Some(TextStyle::BodyStrong) => TextStyleKind::BodyStrong,
        Some(TextStyle::Subtitle) => TextStyleKind::Subtitle,
        Some(TextStyle::Title) => TextStyleKind::Title,
        Some(TextStyle::Display) => TextStyleKind::Display,
    }
}

/// Converts a Windows [`SystemTheme`] to a Fluent 2 [`ThemeMode`].
pub const fn system_theme_to_mode(theme: SystemTheme) -> ThemeMode {
    match theme {
        SystemTheme::Light => ThemeMode::Light,
        SystemTheme::Dark => ThemeMode::Dark,
    }
}

/// Converts a Fluent 2 [`ThemeMode`] to a Windows [`SystemTheme`] for DWM titlebar chrome.
pub const fn mode_to_system_theme(mode: ThemeMode) -> SystemTheme {
    match mode {
        ThemeMode::Light => SystemTheme::Light,
        ThemeMode::Dark | ThemeMode::HighContrast => SystemTheme::Dark,
    }
}

/// Maps a live Windows 11 [`SystemThemeInfo`] probe to the corresponding Fluent 2
/// [`ThemeMode`], prioritizing [`ThemeMode::HighContrast`] when Windows High Contrast is active.
pub const fn system_theme_info_to_mode(info: SystemThemeInfo) -> ThemeMode {
    if info.high_contrast {
        ThemeMode::HighContrast
    } else if info.apps_use_light_theme {
        ThemeMode::Light
    } else {
        ThemeMode::Dark
    }
}

/// Builds a [`FluentTheme`] from live Windows 11 [`SystemThemeInfo`], applying the user's
/// DWM accent color ramp in Light/Dark modes and preserving WCAG AAA colors in High Contrast.
pub fn theme_from_system_info(info: SystemThemeInfo) -> FluentTheme {
    let mode = system_theme_info_to_mode(info);
    FluentTheme::for_mode_with_accent(mode, info.accent_argb)
}

/// Converts a platform [`DpiInfo`] to a validated `forge-ui-core` [`DpiScale`].
pub const fn dpi_info_to_scale(dpi: DpiInfo) -> DpiScale {
    DpiScale::from_dpi_clamped(dpi.dpi())
}

/// Converts a `forge-windows` [`PlatformDpiScale`] to a `forge-ui-core` [`DpiScale`].
pub const fn platform_dpi_to_core(dpi: PlatformDpiScale) -> DpiScale {
    DpiScale::from_dpi_clamped(dpi.dpi())
}

/// Converts a `forge-ui-core` [`DpiScale`] into a [`DpiInfo`] for `Direct2D` render targets.
pub fn core_dpi_to_info(scale: DpiScale) -> DpiInfo {
    DpiInfo {
        dpi: scale.dpi(),
        scale_factor: scale.scale_factor(),
    }
}

/// Converts [`Win32Modifiers`] to OS-independent [`Modifiers`].
pub const fn translate_modifiers(modifiers: Win32Modifiers) -> Modifiers {
    Modifiers::new(modifiers.shift, modifiers.ctrl, modifiers.alt)
}

/// Translates a [`Win32Key`] and [`Win32Modifiers`] pair into a `forge-ui-core` [`KeyEvent`],
/// including `Shift+Tab` and `Ctrl+A/C/V/X` clipboard shortcuts.
pub const fn translate_key(key: Win32Key, win_modifiers: Win32Modifiers) -> Option<KeyEvent> {
    let mods = translate_modifiers(win_modifiers);
    match key {
        Win32Key::Backspace => Some(KeyEvent::Backspace),
        Win32Key::Delete => Some(KeyEvent::Delete),
        Win32Key::Left => Some(KeyEvent::Left(mods)),
        Win32Key::Right => Some(KeyEvent::Right(mods)),
        Win32Key::Up => Some(KeyEvent::Up(mods)),
        Win32Key::Down => Some(KeyEvent::Down(mods)),
        Win32Key::Home => Some(KeyEvent::Home(mods)),
        Win32Key::End => Some(KeyEvent::End(mods)),
        Win32Key::Tab => {
            if mods.ctrl {
                Some(KeyEvent::Shortcut(KeyChord::new(mods, KeyCode::Tab)))
            } else if mods.shift {
                Some(KeyEvent::BackTab)
            } else {
                Some(KeyEvent::Tab)
            }
        }
        Win32Key::Enter => Some(KeyEvent::Enter),
        Win32Key::Space => Some(KeyEvent::Space),
        Win32Key::Escape => Some(KeyEvent::Escape),
        Win32Key::CharKey(letter) => {
            if mods.ctrl
                && !mods.alt
                && !mods.shift
                && let Some(clip) = KeyEvent::from_ctrl_shortcut(letter, mods)
            {
                return Some(clip);
            }
            if mods.ctrl || mods.alt {
                Some(KeyEvent::Shortcut(KeyChord::new(
                    mods,
                    KeyCode::char(letter),
                )))
            } else {
                None
            }
        }
        Win32Key::Other(0x21) => Some(KeyEvent::PageUp(mods)),
        Win32Key::Other(0x22) => Some(KeyEvent::PageDown(mods)),
        Win32Key::Other(vk @ 0x70..=0x87) => {
            #[allow(clippy::cast_possible_truncation)]
            let f_num = (vk - 0x6F) as u8;
            Some(KeyEvent::Shortcut(KeyChord::new(mods, KeyCode::F(f_num))))
        }
        Win32Key::Other(_) => None,
    }
}

/// Converts a Win32 `WM_MOUSEWHEEL` signed delta (multiples of `120`, positive = scroll up)
/// into a UI scroll offset delta in DIPs (positive = scroll down).
pub fn wheel_delta_to_dip(delta: i16) -> f32 {
    -(f32::from(delta) / 120.0) * WHEEL_SCROLL_STEP_DIP
}

/// Converts physical client-area pixel coordinates into DIP [`Point`] coordinates using
/// the window's effective [`DpiInfo`].
pub fn physical_px_to_dip(x_px: i32, y_px: i32, dpi: DpiInfo) -> Point {
    let scale = dpi.scale_factor().max(0.5);
    let x = i32_to_f32(x_px) / scale;
    let y = i32_to_f32(y_px) / scale;
    Point::new(x, y)
}

fn i32_to_f32(value: i32) -> f32 {
    let fallback = if value < 0 { i16::MIN } else { i16::MAX };
    let clamped = i16::try_from(value).unwrap_or(fallback);
    f32::from(clamped)
}

/// Translates a slice of `forge-ui-core` [`DrawCommand`]s into `forge-windows`
/// [`DrawPrimitive`]s ready for `Direct2D` submission.
pub fn commands_to_primitives(commands: &[DrawCommand]) -> Vec<DrawPrimitive> {
    commands
        .iter()
        .map(|command| match command {
            DrawCommand::Clear(color) => DrawPrimitive::Clear(to_color_rgba(*color)),
            DrawCommand::FillRoundedRect {
                rect,
                radius,
                color,
            } => DrawPrimitive::FillRoundedRect {
                x: rect.x,
                y: rect.y,
                width: rect.width,
                height: rect.height,
                radius_x: radius.x,
                radius_y: radius.y,
                color: to_color_rgba(*color),
            },
            DrawCommand::StrokeRoundedRect {
                rect,
                radius,
                color,
                stroke_width,
            } => DrawPrimitive::StrokeRoundedRect {
                x: rect.x,
                y: rect.y,
                width: rect.width,
                height: rect.height,
                radius_x: radius.x,
                radius_y: radius.y,
                color: to_color_rgba(*color),
                stroke_width: *stroke_width,
            },
            DrawCommand::DrawText {
                rect,
                text,
                style_id,
                color,
                align,
            } => DrawPrimitive::DrawText {
                x: rect.x,
                y: rect.y,
                width: rect.width,
                height: rect.height,
                text: text.clone(),
                style: to_text_style_kind(*style_id),
                color: to_color_rgba(*color),
                align: to_text_alignment(*align),
            },
            DrawCommand::DrawLine {
                from,
                to,
                color,
                stroke_width,
            } => DrawPrimitive::DrawLine {
                x1: from.x,
                y1: from.y,
                x2: to.x,
                y2: to.y,
                color: to_color_rgba(*color),
                stroke_width: *stroke_width,
            },
            DrawCommand::PushClip(rect) => DrawPrimitive::PushClip {
                x: rect.x,
                y: rect.y,
                width: rect.width,
                height: rect.height,
            },
            DrawCommand::PopClip => DrawPrimitive::PopClip,
        })
        .collect()
}

/// Real Windows clipboard adapter implementing [`forge_ui_core::Clipboard`] via
/// `forge_windows::SystemClipboard`.
#[derive(Debug, Clone, Copy, Default)]
pub struct WindowsClipboard {
    inner: SystemClipboard,
}

impl WindowsClipboard {
    /// Creates a new [`WindowsClipboard`] adapter.
    pub const fn new() -> Self {
        Self {
            inner: SystemClipboard::new(),
        }
    }
}

impl Clipboard for WindowsClipboard {
    fn get_text(&mut self) -> Option<String> {
        self.inner.read_text().ok().flatten()
    }

    fn set_text(&mut self, text: &str) -> bool {
        self.inner.write_text(text).is_ok()
    }
}

/// Real `DirectWrite`-backed implementation of [`forge_ui_core::TextMeasurer`].
#[derive(Debug, Clone)]
pub struct DirectWriteTextMeasurer {
    inner: DirectWriteMeasurer,
}

impl DirectWriteTextMeasurer {
    /// Initializes a new [`DirectWriteTextMeasurer`].
    ///
    /// # Errors
    ///
    /// Returns a platform [`ForgeError`](forge_foundation::ForgeError) if `DirectWrite`
    /// factory initialization fails.
    pub fn new() -> Result<Self> {
        Ok(Self {
            inner: DirectWriteMeasurer::new()?,
        })
    }

    /// Wraps an existing [`DirectWriteMeasurer`] obtained from a [`forge_windows::Direct2DSurface`].
    pub const fn from_inner(inner: DirectWriteMeasurer) -> Self {
        Self { inner }
    }
}

impl TextMeasurer for DirectWriteTextMeasurer {
    fn measure_text(&self, text: &str, style_id: TextStyleId, max_width: f32) -> Size {
        let style = to_text_style_kind(style_id);
        match self.inner.measure_text(text, style, max_width) {
            Ok(metrics) => Size::new(metrics.width, metrics.height),
            Err(_) => EstimatedTextMeasurer.measure_text(text, style_id, max_width),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn directwrite_text_measurer_scales_across_fluent_typography_ramp() -> Result<()> {
        let measurer = DirectWriteTextMeasurer::new()?;
        let caption = measurer.measure_text("FORGE", TextStyle::Caption.style_id(), 400.0);
        let body = measurer.measure_text("FORGE", TextStyle::Body.style_id(), 400.0);
        let title = measurer.measure_text("FORGE", TextStyle::Title.style_id(), 400.0);
        let display = measurer.measure_text("FORGE", TextStyle::Display.style_id(), 400.0);

        assert!(caption.width > 0.0 && caption.height > 0.0);
        assert!(body.height >= caption.height);
        assert!(title.height > body.height);
        assert!(display.height > title.height);
        Ok(())
    }

    #[test]
    fn translates_shortcuts_modifiers_and_wheel_delta() {
        let ctrl = Win32Modifiers {
            shift: false,
            ctrl: true,
            alt: false,
        };
        let shift = Win32Modifiers {
            shift: true,
            ctrl: false,
            alt: false,
        };
        assert_eq!(
            translate_key(Win32Key::CharKey('C'), ctrl),
            Some(KeyEvent::Copy)
        );
        assert_eq!(
            translate_key(Win32Key::CharKey('V'), ctrl),
            Some(KeyEvent::Paste)
        );
        assert_eq!(translate_key(Win32Key::Tab, shift), Some(KeyEvent::BackTab));
        assert_eq!(
            translate_key(Win32Key::Left, shift),
            Some(KeyEvent::Left(Modifiers::SHIFT))
        );
        assert!((wheel_delta_to_dip(-120) - WHEEL_SCROLL_STEP_DIP).abs() < 0.01);
        assert!((wheel_delta_to_dip(120) + WHEEL_SCROLL_STEP_DIP).abs() < 0.01);
    }

    #[test]
    fn maps_system_theme_info_and_dpi_scale_bridges() -> Result<()> {
        let light_info = SystemThemeInfo {
            apps_use_light_theme: true,
            system_uses_light_theme: true,
            high_contrast: false,
            accent_argb: Some(0xFF_00_78_D4),
        };
        assert_eq!(system_theme_info_to_mode(light_info), ThemeMode::Light);
        let light_theme = theme_from_system_info(light_info);
        assert_eq!(light_theme.mode, ThemeMode::Light);
        assert!(
            light_theme
                .text_on_accent
                .contrast_ratio(light_theme.accent_fill)
                >= 4.5
        );

        let hc_info = SystemThemeInfo {
            apps_use_light_theme: true,
            system_uses_light_theme: false,
            high_contrast: true,
            accent_argb: Some(0xFF_00_00_00),
        };
        assert_eq!(system_theme_info_to_mode(hc_info), ThemeMode::HighContrast);
        assert_eq!(
            theme_from_system_info(hc_info),
            FluentTheme::high_contrast()
        );
        assert_eq!(
            mode_to_system_theme(ThemeMode::HighContrast),
            SystemTheme::Dark
        );

        let platform_dpi = PlatformDpiScale::try_new(144)?;
        let core_dpi = platform_dpi_to_core(platform_dpi);
        assert_eq!(core_dpi.dpi(), 144);
        assert_eq!(dpi_info_to_scale(core_dpi_to_info(core_dpi)), core_dpi);
        Ok(())
    }
}
