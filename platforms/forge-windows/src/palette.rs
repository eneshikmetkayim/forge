//! Pure-safe Windows 11 **Adaptive Fluent 2 Color Palette Generator** with normative
//! **WCAG 2.1** relative luminance and contrast ratio enforcement.
//!
//! [`AdaptiveFluentPalette::from_accent_rgb`] derives accessible Fluent 2 surfaces,
//! accent fills (rest/hover/pressed), accent text, and foreground text for ANY input RGB
//! accent color `(r, g, b)` across [`ThemeMode::Light`], [`ThemeMode::Dark`], and
//! [`ThemeMode::HighContrast`]:
//! - Light & Dark modes guarantee **`>= 4.5:1` (WCAG AA)** contrast for primary text on
//!   accent, hover/pressed accent states, accent text on surfaces, and body text.
//! - High-Contrast mode guarantees **`>= 7.0:1` (WCAG AAA)** contrast for primary text on
//!   accent, accent fills on surfaces, accent text, and body text.

use forge_win32::{ColorRgba, FramePalette};
use serde::{Deserialize, Serialize};

/// Minimum WCAG 2.1 AA contrast ratio for normal text (`4.5:1`).
pub const WCAG_AA_CONTRAST: f64 = 4.5;

/// Minimum WCAG 2.1 AAA contrast ratio for normal text and High-Contrast mode (`7.0:1`).
pub const WCAG_AAA_CONTRAST: f64 = 7.0;

/// 24-bit sRGB color triplet (`r`, `g`, `b` in `0..=255`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RgbColor {
    /// Red channel (`0..=255`).
    pub r: u8,
    /// Green channel (`0..=255`).
    pub g: u8,
    /// Blue channel (`0..=255`).
    pub b: u8,
}

impl RgbColor {
    /// Pure sRGB black (`#000000`).
    pub const BLACK: Self = Self { r: 0, g: 0, b: 0 };

    /// Pure sRGB white (`#FFFFFF`).
    pub const WHITE: Self = Self {
        r: 255,
        g: 255,
        b: 255,
    };

    /// Constructs an [`RgbColor`] from 8-bit sRGB channels.
    pub const fn new(r: u8, g: u8, b: u8) -> Self {
        Self { r, g, b }
    }

    /// Converts this [`RgbColor`] to an opaque [`ColorRgba`] suitable for `Direct2D`.
    pub fn to_rgba(self) -> ColorRgba {
        ColorRgba::from_rgb_u8(self.r, self.g, self.b)
    }

    /// Formats this color as an uppercase `#RRGGBB` CSS/Fluent hex string.
    pub fn to_hex(self) -> String {
        format!("#{:02X}{:02X}{:02X}", self.r, self.g, self.b)
    }
}

/// Windows 11 appearance mode targeted by [`AdaptiveFluentPalette`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ThemeMode {
    /// Windows 11 Fluent Light theme (enforces WCAG AA `>= 4.5:1`).
    Light,
    /// Windows 11 Fluent Dark theme (enforces WCAG AA `>= 4.5:1`).
    Dark,
    /// Windows 11 High Contrast theme (enforces WCAG AAA `>= 7.0:1`).
    HighContrast,
}

impl ThemeMode {
    /// Returns the normative minimum WCAG 2.1 contrast ratio required for this mode
    /// (`4.5` for Light/Dark, `7.0` for `HighContrast`).
    pub const fn min_contrast_ratio(self) -> f64 {
        match self {
            Self::Light | Self::Dark => WCAG_AA_CONTRAST,
            Self::HighContrast => WCAG_AAA_CONTRAST,
        }
    }
}

/// Computes the WCAG 2.1 relative luminance `L` in `[0.0, 1.0]` for an sRGB [`RgbColor`].
///
/// Uses the exact IEC 61966-2-1 / WCAG 2.1 sRGB linearization transfer function:
/// - `c_lin = c / 12.92` when `c <= 0.04045`
/// - `c_lin = ((c + 0.055) / 1.055)^2.4` otherwise
/// - `L = 0.2126 * R_lin + 0.7152 * G_lin + 0.0722 * B_lin`
pub fn relative_luminance(color: RgbColor) -> f64 {
    let r = srgb_channel_to_linear(color.r);
    let g = srgb_channel_to_linear(color.g);
    let b = srgb_channel_to_linear(color.b);
    0.2126 * r + 0.7152 * g + 0.0722 * b
}

/// Computes the exact WCAG 2.1 contrast ratio `(L1 + 0.05) / (L2 + 0.05)` in `[1.0, 21.0]`
/// between foreground `fg` and background `bg`.
///
/// Contrast ratio is symmetric: `contrast_ratio(fg, bg) == contrast_ratio(bg, fg)`.
pub fn contrast_ratio(fg: RgbColor, bg: RgbColor) -> f64 {
    let l1 = relative_luminance(fg);
    let l2 = relative_luminance(bg);
    let (lighter, darker) = if l1 >= l2 { (l1, l2) } else { (l2, l1) };
    (lighter + 0.05) / (darker + 0.05)
}

/// WCAG-compliant Windows 11 Adaptive Fluent 2 color palette derived from any user accent RGB.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct AdaptiveFluentPalette {
    /// Active Windows theme mode (`Light`, `Dark`, or `HighContrast`).
    pub mode: ThemeMode,
    /// Original unadjusted input accent color.
    pub source_accent: RgbColor,
    /// Primary window canvas surface color.
    pub surface_background: RgbColor,
    /// Elevated card/panel surface color.
    pub surface_card: RgbColor,
    /// Subtle divider/stroke border color.
    pub surface_border: RgbColor,
    /// Primary text color rendered over `surface_background` and `surface_card`.
    pub text_primary: RgbColor,
    /// Secondary muted text color rendered over `surface_background` and `surface_card`.
    pub text_secondary: RgbColor,
    /// Accessible primary accent fill color (buttons, toggles, selection highlights).
    pub accent_fill: RgbColor,
    /// Accessible hover-state accent fill color.
    pub accent_hover: RgbColor,
    /// Accessible pressed-state accent fill color.
    pub accent_pressed: RgbColor,
    /// Accessible accent foreground color rendered over `surface_background` / `surface_card`.
    pub accent_text: RgbColor,
    /// Accessible primary text color rendered on top of `accent_fill` / `accent_hover` / `accent_pressed`.
    pub text_on_accent: RgbColor,
}

impl AdaptiveFluentPalette {
    /// Generates a WCAG-verified Fluent 2 palette from any 24-bit accent RGB `(r, g, b)`
    /// for `mode`.
    ///
    /// Automatically adjusts accent foreground/surface shades so:
    /// - `contrast_ratio(text_on_accent, accent_fill)` (and `accent_hover` / `accent_pressed`)
    ///   is `>= 4.5:1` in [`ThemeMode::Light`] / [`ThemeMode::Dark`] and `>= 7.0:1` in
    ///   [`ThemeMode::HighContrast`].
    /// - `accent_text` achieves the same WCAG target against both `surface_background` and
    ///   `surface_card`.
    /// - `text_primary` and `text_secondary` achieve the same WCAG target against both
    ///   `surface_background` and `surface_card`.
    pub fn from_accent_rgb(r: u8, g: u8, b: u8, mode: ThemeMode) -> Self {
        let source_accent = RgbColor::new(r, g, b);
        let target_ratio = mode.min_contrast_ratio();

        match mode {
            ThemeMode::Light => build_light_palette(source_accent, target_ratio),
            ThemeMode::Dark => build_dark_palette(source_accent, target_ratio),
            ThemeMode::HighContrast => build_high_contrast_palette(source_accent, target_ratio),
        }
    }

    /// Returns `true` if every foreground/background pair in this palette satisfies
    /// `self.mode.min_contrast_ratio()` (`>= 4.5:1` for Light/Dark, `>= 7.0:1` for
    /// `HighContrast`).
    pub fn meets_wcag_target(&self) -> bool {
        let min_ratio = self.mode.min_contrast_ratio();
        let pairs = [
            (self.text_on_accent, self.accent_fill),
            (self.text_on_accent, self.accent_hover),
            (self.text_on_accent, self.accent_pressed),
            (self.accent_text, self.surface_background),
            (self.accent_text, self.surface_card),
            (self.text_primary, self.surface_background),
            (self.text_primary, self.surface_card),
            (self.text_secondary, self.surface_background),
            (self.text_secondary, self.surface_card),
        ];
        pairs
            .iter()
            .all(|&(fg, bg)| contrast_ratio(fg, bg) >= min_ratio)
    }

    /// Converts this adaptive palette into a [`FramePalette`] ready for `Direct2D` rendering.
    pub fn to_frame_palette(&self) -> FramePalette {
        FramePalette {
            background: self.surface_background.to_rgba(),
            card_fill: self.surface_card.to_rgba(),
            card_border: self.surface_border.to_rgba(),
            accent: self.accent_fill.to_rgba(),
            text_primary: self.text_primary.to_rgba(),
            text_secondary: self.text_secondary.to_rgba(),
            badge_fill: self.accent_fill.to_rgba(),
            badge_text: self.text_on_accent.to_rgba(),
        }
    }
}

fn build_light_palette(source_accent: RgbColor, target_ratio: f64) -> AdaptiveFluentPalette {
    let surface_background = RgbColor::new(243, 243, 243);
    let surface_card = RgbColor::new(255, 255, 255);
    let surface_border = RgbColor::new(214, 214, 214);
    let text_primary = RgbColor::new(26, 26, 26);
    let text_secondary = RgbColor::new(92, 92, 92);

    let (accent_fill, text_on_accent) = solve_accent_fill_and_text(source_accent, target_ratio);
    let (accent_hover, accent_pressed) =
        derive_accent_states(accent_fill, text_on_accent, target_ratio);
    let accent_text = adjust_for_contrast(
        source_accent,
        RgbColor::BLACK,
        surface_background,
        target_ratio,
    );

    AdaptiveFluentPalette {
        mode: ThemeMode::Light,
        source_accent,
        surface_background,
        surface_card,
        surface_border,
        text_primary,
        text_secondary,
        accent_fill,
        accent_hover,
        accent_pressed,
        accent_text,
        text_on_accent,
    }
}

fn build_dark_palette(source_accent: RgbColor, target_ratio: f64) -> AdaptiveFluentPalette {
    let surface_background = RgbColor::new(32, 32, 32);
    let surface_card = RgbColor::new(44, 44, 44);
    let surface_border = RgbColor::new(72, 72, 72);
    let text_primary = RgbColor::new(255, 255, 255);
    let text_secondary = RgbColor::new(197, 197, 197);

    let (accent_fill, text_on_accent) = solve_accent_fill_and_text(source_accent, target_ratio);
    let (accent_hover, accent_pressed) =
        derive_accent_states(accent_fill, text_on_accent, target_ratio);
    let accent_text =
        adjust_for_contrast(source_accent, RgbColor::WHITE, surface_card, target_ratio);

    AdaptiveFluentPalette {
        mode: ThemeMode::Dark,
        source_accent,
        surface_background,
        surface_card,
        surface_border,
        text_primary,
        text_secondary,
        accent_fill,
        accent_hover,
        accent_pressed,
        accent_text,
        text_on_accent,
    }
}

fn build_high_contrast_palette(
    source_accent: RgbColor,
    target_ratio: f64,
) -> AdaptiveFluentPalette {
    let surface_background = RgbColor::BLACK;
    let surface_card = RgbColor::new(16, 16, 16);
    let surface_border = RgbColor::WHITE;
    let text_primary = RgbColor::WHITE;
    let text_secondary = RgbColor::new(224, 224, 224);
    let text_on_accent = RgbColor::BLACK;

    let accent_fill = adjust_for_dual_contrast(
        source_accent,
        RgbColor::WHITE,
        text_on_accent,
        surface_card,
        target_ratio,
    );
    let accent_hover = adjust_for_dual_contrast(
        blend_rgb(accent_fill, RgbColor::WHITE, 0.16),
        RgbColor::WHITE,
        text_on_accent,
        surface_card,
        target_ratio,
    );
    let accent_pressed = adjust_for_dual_contrast(
        blend_rgb(accent_fill, RgbColor::BLACK, 0.08),
        RgbColor::WHITE,
        text_on_accent,
        surface_card,
        target_ratio,
    );
    let accent_text =
        adjust_for_contrast(source_accent, RgbColor::WHITE, surface_card, target_ratio);

    AdaptiveFluentPalette {
        mode: ThemeMode::HighContrast,
        source_accent,
        surface_background,
        surface_card,
        surface_border,
        text_primary,
        text_secondary,
        accent_fill,
        accent_hover,
        accent_pressed,
        accent_text,
        text_on_accent,
    }
}

fn solve_accent_fill_and_text(accent: RgbColor, min_ratio: f64) -> (RgbColor, RgbColor) {
    let cr_white = contrast_ratio(RgbColor::WHITE, accent);
    let cr_black = contrast_ratio(RgbColor::BLACK, accent);
    let (text_on_accent, adjust_toward) = if cr_white >= cr_black {
        (RgbColor::WHITE, RgbColor::BLACK)
    } else {
        (RgbColor::BLACK, RgbColor::WHITE)
    };
    let adjusted_fill = adjust_for_contrast(accent, adjust_toward, text_on_accent, min_ratio);
    (adjusted_fill, text_on_accent)
}

fn derive_accent_states(
    accent_fill: RgbColor,
    text_on_accent: RgbColor,
    min_ratio: f64,
) -> (RgbColor, RgbColor) {
    let adjust_toward = if text_on_accent == RgbColor::WHITE {
        RgbColor::BLACK
    } else {
        RgbColor::WHITE
    };

    let raw_hover = blend_rgb(accent_fill, text_on_accent, 0.08);
    let raw_pressed = blend_rgb(accent_fill, adjust_toward, 0.14);

    let hover = adjust_for_contrast(raw_hover, adjust_toward, text_on_accent, min_ratio);
    let pressed = adjust_for_contrast(raw_pressed, adjust_toward, text_on_accent, min_ratio);
    (hover, pressed)
}

fn adjust_for_contrast(
    source: RgbColor,
    toward: RgbColor,
    against: RgbColor,
    min_ratio: f64,
) -> RgbColor {
    if contrast_ratio(source, against) >= min_ratio {
        return source;
    }

    let mut lo = 0.0_f64;
    let mut hi = 1.0_f64;
    for _ in 0..24 {
        let mid = f64::midpoint(lo, hi);
        let candidate = blend_rgb(source, toward, mid);
        if contrast_ratio(candidate, against) >= min_ratio {
            hi = mid;
        } else {
            lo = mid;
        }
    }

    let result = blend_rgb(source, toward, hi);
    if contrast_ratio(result, against) >= min_ratio {
        result
    } else {
        toward
    }
}

fn adjust_for_dual_contrast(
    source: RgbColor,
    toward: RgbColor,
    against_a: RgbColor,
    against_b: RgbColor,
    min_ratio: f64,
) -> RgbColor {
    let passes = |c: RgbColor| {
        contrast_ratio(c, against_a) >= min_ratio && contrast_ratio(c, against_b) >= min_ratio
    };
    if passes(source) {
        return source;
    }

    let mut lo = 0.0_f64;
    let mut hi = 1.0_f64;
    for _ in 0..24 {
        let mid = f64::midpoint(lo, hi);
        let candidate = blend_rgb(source, toward, mid);
        if passes(candidate) {
            hi = mid;
        } else {
            lo = mid;
        }
    }

    let result = blend_rgb(source, toward, hi);
    if passes(result) { result } else { toward }
}

fn blend_rgb(from: RgbColor, to: RgbColor, t: f64) -> RgbColor {
    let t = t.clamp(0.0, 1.0);
    let r = f64::from(from.r) + (f64::from(to.r) - f64::from(from.r)) * t;
    let g = f64::from(from.g) + (f64::from(to.g) - f64::from(from.g)) * t;
    let b = f64::from(from.b) + (f64::from(to.b) - f64::from(from.b)) * t;
    RgbColor::new(round_f64_to_u8(r), round_f64_to_u8(g), round_f64_to_u8(b))
}

fn round_f64_to_u8(value: f64) -> u8 {
    if !value.is_finite() || value <= 0.0 {
        return 0;
    }
    if value >= 255.0 {
        return 255;
    }
    let target = value.round();
    let mut lo = 0_u8;
    let mut hi = 255_u8;
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        if f64::from(mid) < target {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    lo
}

fn srgb_channel_to_linear(channel: u8) -> f64 {
    let s = f64::from(channel) / 255.0;
    if s <= 0.04045 {
        s / 12.92
    } else {
        ((s + 0.055) / 1.055).powf(2.4)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wcag_luminance_and_contrast_match_spec_endpoints() {
        assert!((relative_luminance(RgbColor::BLACK) - 0.0).abs() < 1e-12);
        assert!((relative_luminance(RgbColor::WHITE) - 1.0).abs() < 1e-12);
        assert!((contrast_ratio(RgbColor::BLACK, RgbColor::WHITE) - 21.0).abs() < 1e-9);
        assert!((contrast_ratio(RgbColor::WHITE, RgbColor::WHITE) - 1.0).abs() < 1e-9);
    }

    #[test]
    fn windows_blue_produces_wcag_compliant_palettes_in_all_modes() {
        for mode in [ThemeMode::Light, ThemeMode::Dark, ThemeMode::HighContrast] {
            let palette = AdaptiveFluentPalette::from_accent_rgb(0, 120, 212, mode);
            assert!(
                palette.meets_wcag_target(),
                "palette for {mode:?} must satisfy WCAG target"
            );
            assert!(
                contrast_ratio(palette.text_on_accent, palette.accent_fill)
                    >= mode.min_contrast_ratio()
            );
        }
    }
}
