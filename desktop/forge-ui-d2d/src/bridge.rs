//! Translation layer between `forge-ui-core` / `forge-ui-fluent` types and
//! `forge-windows` `Direct2D` / `DirectWrite` / Win32 clipboard & input primitives.

use forge_foundation::Result;
use forge_ui_core::{
    Clipboard, Color, DrawCommand, EstimatedTextMeasurer, KeyEvent, Modifiers, Point, Size,
    TextAlign, TextMeasurer, TextStyleId,
};
use forge_ui_fluent::{TextStyle, ThemeMode};
use forge_windows::{
    ColorRgba, DirectWriteMeasurer, DpiInfo, DrawPrimitive, SystemClipboard, SystemTheme,
    TextAlignment, TextStyleKind, Win32Key, Win32Modifiers,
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

/// Converts a Fluent 2 [`ThemeMode`] to a Windows [`SystemTheme`].
pub const fn mode_to_system_theme(mode: ThemeMode) -> SystemTheme {
    match mode {
        ThemeMode::Light => SystemTheme::Light,
        ThemeMode::Dark => SystemTheme::Dark,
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
            if mods.shift {
                Some(KeyEvent::BackTab)
            } else {
                Some(KeyEvent::Tab)
            }
        }
        Win32Key::Enter => Some(KeyEvent::Enter),
        Win32Key::Space => Some(KeyEvent::Space),
        Win32Key::Escape => Some(KeyEvent::Escape),
        Win32Key::CharKey(letter) => KeyEvent::from_ctrl_shortcut(letter, mods),
        Win32Key::Other(0x21) => Some(KeyEvent::PageUp(mods)),
        Win32Key::Other(0x22) => Some(KeyEvent::PageDown(mods)),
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
}
