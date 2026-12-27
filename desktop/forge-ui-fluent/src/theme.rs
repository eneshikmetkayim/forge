//! Fluent 2 color tokens, accent ramps, typography ramp, corner radii, and spacing scale.

pub use forge_ui_core::ThemeMode;
use forge_ui_core::{Color, CornerRadius, TextStyleId};
use serde::{Deserialize, Serialize};

/// Deterministic Fluent 2 accent color ramp generated from a Windows 11 ARGB (`0xAARRGGBB`)
/// accent color, including WCAG 2.1 AA contrast-checked foreground text tokens.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct FluentAccentRamp {
    /// Original packed ARGB (`0xAARRGGBB`) source accent color.
    pub source_argb: u32,
    /// Primary accent fill color.
    pub primary: Color,
    /// Hovered accent fill color.
    pub hover: Color,
    /// Pressed accent fill color.
    pub pressed: Color,
    /// Subtle translucent accent surface tint (for selection pills and accent badges).
    pub subtle: Color,
    /// WCAG 2.1 AA (`>= 4.5:1`) contrast-checked foreground text color placed atop [`Self::primary`].
    pub text_on_accent: Color,
}

impl FluentAccentRamp {
    /// Generates a deterministic [`FluentAccentRamp`] from any packed ARGB (`0xAARRGGBB`)
    /// color value (such as the live Windows 11 DWM accent color).
    ///
    /// Guarantees:
    /// - `primary`, `hover`, and `pressed` are strictly distinct even for extreme inputs
    ///   (`#000000` black or `#FFFFFF` white).
    /// - `text_on_accent` selects either `Color::WHITE` or `Color::BLACK`, whichever yields
    ///   higher WCAG 2.1 contrast against `primary` (mathematically `>= 4.58:1` for all sRGB colors).
    pub fn from_argb(argb: u32) -> Self {
        let r = u8::try_from((argb >> 16) & 0xFF).unwrap_or(0);
        let g = u8::try_from((argb >> 8) & 0xFF).unwrap_or(0);
        let b = u8::try_from(argb & 0xFF).unwrap_or(0);
        let primary = Color::from_rgb_u8(r, g, b);
        let luminance = primary.relative_luminance();

        let (hover, pressed) = if luminance > 0.85 {
            (
                primary.lerp(Color::BLACK, 0.12),
                primary.lerp(Color::BLACK, 0.24),
            )
        } else if luminance < 0.10 {
            (
                primary.lerp(Color::WHITE, 0.14),
                primary.lerp(Color::WHITE, 0.26),
            )
        } else {
            (
                primary.lerp(Color::WHITE, 0.14),
                primary.lerp(Color::BLACK, 0.18),
            )
        };

        let subtle = primary.with_alpha(0.16);
        let white_contrast = primary.contrast_ratio(Color::WHITE);
        let black_contrast = primary.contrast_ratio(Color::BLACK);
        let text_on_accent = if white_contrast >= black_contrast {
            Color::WHITE
        } else {
            Color::BLACK
        };

        Self {
            source_argb: argb,
            primary,
            hover,
            pressed,
            subtle,
            text_on_accent,
        }
    }

    /// Returns the WCAG 2.1 contrast ratio between [`Self::primary`] and
    /// [`Self::text_on_accent`].
    pub fn contrast_ratio(self) -> f32 {
        self.primary.contrast_ratio(self.text_on_accent)
    }

    /// Returns `true` when [`Self::text_on_accent`] satisfies WCAG 2.1 AA (`>= 4.5:1`)
    /// normal-text contrast on [`Self::primary`].
    pub fn meets_wcag_aa(self) -> bool {
        self.contrast_ratio() >= 4.5
    }

    /// Returns an opaque subtle badge background tinted with [`Self::primary`] appropriate
    /// for `mode`.
    pub fn badge_background_for_mode(self, mode: ThemeMode) -> Color {
        match mode {
            ThemeMode::Light => self.primary.lerp(Color::WHITE, 0.86),
            ThemeMode::Dark => self.primary.lerp(Color::BLACK, 0.74),
            ThemeMode::HighContrast => Color::BLACK,
        }
    }
}

/// Standard Fluent 2 corner radius scale in DIPs.
#[derive(Debug, Clone, Copy)]
pub struct FluentCornerRadius;

impl FluentCornerRadius {
    /// Standard interactive control radius (`4.0` DIPs — buttons, inputs).
    pub const CONTROL: f32 = 4.0;
    /// Standard card and surface overlay radius (`8.0` DIPs).
    pub const CARD: f32 = 8.0;
    /// Compact pill radius for badges and progress bars (`10.0` DIPs).
    pub const PILL: f32 = 10.0;

    /// Returns [`CornerRadius::uniform`] for interactive controls (`4.0`).
    pub const fn control() -> CornerRadius {
        CornerRadius::uniform(Self::CONTROL)
    }

    /// Returns [`CornerRadius::uniform`] for cards and overlays (`8.0`).
    pub const fn card() -> CornerRadius {
        CornerRadius::uniform(Self::CARD)
    }

    /// Returns [`CornerRadius::uniform`] for pills and badges (`10.0`).
    pub const fn pill() -> CornerRadius {
        CornerRadius::uniform(Self::PILL)
    }
}

/// Standard Fluent 2 layout spacing ramp in DIPs (`4`, `8`, `12`, `16`, `24`).
#[derive(Debug, Clone, Copy)]
pub struct FluentSpacing;

impl FluentSpacing {
    /// Extra-small spacing (`4.0` DIPs).
    pub const XS: f32 = 4.0;
    /// Small spacing (`8.0` DIPs).
    pub const SM: f32 = 8.0;
    /// Medium spacing (`12.0` DIPs).
    pub const MD: f32 = 12.0;
    /// Large spacing (`16.0` DIPs).
    pub const LG: f32 = 16.0;
    /// Extra-large spacing (`24.0` DIPs).
    pub const XL: f32 = 24.0;
}

/// Font weight used by the Fluent 2 typography ramp.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FontWeight {
    /// Regular weight (`400`).
    Regular,
    /// Semi-bold weight (`600`).
    SemiBold,
}

/// Fluent 2 typography ramp mapped to Segoe UI Variable / Segoe UI sizes and weights.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TextStyle {
    /// 12 DIP Regular caption / badge text.
    Caption,
    /// 14 DIP Regular body copy.
    Body,
    /// 14 DIP semi-bold emphasized body and button labels.
    BodyStrong,
    /// 20 DIP semi-bold section subtitle.
    Subtitle,
    /// 28 DIP semi-bold page title.
    Title,
    /// 40 DIP semi-bold hero display heading.
    Display,
}

/// Concrete typographic parameters for a [`TextStyle`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct TextStyleMetrics {
    /// Preferred Windows 11 typeface family (`"Segoe UI Variable Text"` / `"Segoe UI"`).
    pub font_family: &'static str,
    /// Font size in DIPs.
    pub font_size: f32,
    /// Font weight.
    pub font_weight: FontWeight,
    /// Recommended single-line height in DIPs.
    pub line_height: f32,
}

impl TextStyle {
    /// Returns all six Fluent 2 typography ramp styles in ascending visual order.
    pub const fn all() -> [Self; 6] {
        [
            Self::Caption,
            Self::Body,
            Self::BodyStrong,
            Self::Subtitle,
            Self::Title,
            Self::Display,
        ]
    }

    /// Converts this [`TextStyle`] into its deterministic [`TextStyleId`].
    pub const fn style_id(self) -> TextStyleId {
        match self {
            Self::Caption => TextStyleId::new(0),
            Self::Body => TextStyleId::new(1),
            Self::BodyStrong => TextStyleId::new(2),
            Self::Subtitle => TextStyleId::new(3),
            Self::Title => TextStyleId::new(4),
            Self::Display => TextStyleId::new(5),
        }
    }

    /// Resolves a [`TextStyleId`] back to its [`TextStyle`], if valid.
    pub const fn from_style_id(id: TextStyleId) -> Option<Self> {
        match id.raw() {
            0 => Some(Self::Caption),
            1 => Some(Self::Body),
            2 => Some(Self::BodyStrong),
            3 => Some(Self::Subtitle),
            4 => Some(Self::Title),
            5 => Some(Self::Display),
            _ => None,
        }
    }

    /// Returns the Segoe UI typography metrics for this style.
    pub const fn metrics(self) -> TextStyleMetrics {
        match self {
            Self::Caption => TextStyleMetrics {
                font_family: "Segoe UI",
                font_size: 12.0,
                font_weight: FontWeight::Regular,
                line_height: 16.0,
            },
            Self::Body => TextStyleMetrics {
                font_family: "Segoe UI",
                font_size: 14.0,
                font_weight: FontWeight::Regular,
                line_height: 20.0,
            },
            Self::BodyStrong => TextStyleMetrics {
                font_family: "Segoe UI",
                font_size: 14.0,
                font_weight: FontWeight::SemiBold,
                line_height: 20.0,
            },
            Self::Subtitle => TextStyleMetrics {
                font_family: "Segoe UI",
                font_size: 20.0,
                font_weight: FontWeight::SemiBold,
                line_height: 28.0,
            },
            Self::Title => TextStyleMetrics {
                font_family: "Segoe UI",
                font_size: 28.0,
                font_weight: FontWeight::SemiBold,
                line_height: 36.0,
            },
            Self::Display => TextStyleMetrics {
                font_family: "Segoe UI",
                font_size: 40.0,
                font_weight: FontWeight::SemiBold,
                line_height: 52.0,
            },
        }
    }
}

/// Complete Fluent 2 layered surface, control, typography, and semantic color tokens.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct FluentTheme {
    /// Polarity (`Light` or `Dark`).
    pub mode: ThemeMode,
    /// Root window canvas background color.
    pub canvas_bg: Color,
    /// Elevated card surface background color.
    pub card_bg: Color,
    /// Hovered card surface background color.
    pub card_bg_hover: Color,
    /// Subtle card border stroke color.
    pub card_stroke: Color,
    /// Default interactive control fill color.
    pub control_fill: Color,
    /// Hovered interactive control fill color.
    pub control_fill_hover: Color,
    /// Pressed interactive control fill color.
    pub control_fill_pressed: Color,
    /// Disabled interactive control fill color.
    pub control_fill_disabled: Color,
    /// Interactive control border stroke color.
    pub control_stroke: Color,
    /// Primary Fluent accent fill color.
    pub accent_fill: Color,
    /// Hovered Fluent accent fill color.
    pub accent_fill_hover: Color,
    /// Pressed Fluent accent fill color.
    pub accent_fill_pressed: Color,
    /// Primary foreground text color.
    pub text_primary: Color,
    /// Secondary muted foreground text color.
    pub text_secondary: Color,
    /// Disabled foreground text color.
    pub text_disabled: Color,
    /// Foreground text color placed atop [`Self::accent_fill`].
    pub text_on_accent: Color,
    /// Keyboard focus indicator stroke color.
    pub focus_ring: Color,
    /// Semantic positive/success status color.
    pub success: Color,
    /// Semantic caution/warning status color.
    pub warning: Color,
    /// Semantic error/danger status color.
    pub danger: Color,
    /// Track fill color for determinate progress bars.
    pub progress_track: Color,
    /// Subtle neutral badge background fill.
    pub badge_neutral_bg: Color,
    /// Subtle accent badge background fill.
    pub badge_accent_bg: Color,
}

impl FluentTheme {
    /// Returns the Windows 11 Fluent 2 Light design token palette.
    pub fn light() -> Self {
        Self {
            mode: ThemeMode::Light,
            canvas_bg: Color::from_rgb_u8(243, 243, 243),
            card_bg: Color::from_rgb_u8(255, 255, 255),
            card_bg_hover: Color::from_rgb_u8(249, 249, 249),
            card_stroke: Color::from_rgb_u8(229, 229, 229),
            control_fill: Color::from_rgb_u8(251, 251, 251),
            control_fill_hover: Color::from_rgb_u8(244, 244, 244),
            control_fill_pressed: Color::from_rgb_u8(234, 234, 234),
            control_fill_disabled: Color::from_rgb_u8(245, 245, 245),
            control_stroke: Color::from_rgb_u8(209, 209, 209),
            accent_fill: Color::from_rgb_u8(0, 95, 184),
            accent_fill_hover: Color::from_rgb_u8(25, 110, 191),
            accent_fill_pressed: Color::from_rgb_u8(0, 78, 152),
            text_primary: Color::from_rgb_u8(26, 26, 26),
            text_secondary: Color::from_rgb_u8(93, 93, 93),
            text_disabled: Color::from_rgb_u8(158, 158, 158),
            text_on_accent: Color::from_rgb_u8(255, 255, 255),
            focus_ring: Color::from_rgb_u8(0, 95, 184),
            success: Color::from_rgb_u8(15, 123, 15),
            warning: Color::from_rgb_u8(157, 93, 0),
            danger: Color::from_rgb_u8(196, 43, 28),
            progress_track: Color::from_rgb_u8(224, 224, 224),
            badge_neutral_bg: Color::from_rgb_u8(236, 236, 236),
            badge_accent_bg: Color::from_rgb_u8(232, 243, 253),
        }
    }

    /// Returns the Windows 11 Fluent 2 Dark design token palette.
    pub fn dark() -> Self {
        Self {
            mode: ThemeMode::Dark,
            canvas_bg: Color::from_rgb_u8(32, 32, 32),
            card_bg: Color::from_rgb_u8(44, 44, 44),
            card_bg_hover: Color::from_rgb_u8(53, 53, 53),
            card_stroke: Color::from_rgb_u8(61, 61, 61),
            control_fill: Color::from_rgb_u8(54, 54, 54),
            control_fill_hover: Color::from_rgb_u8(64, 64, 64),
            control_fill_pressed: Color::from_rgb_u8(47, 47, 47),
            control_fill_disabled: Color::from_rgb_u8(42, 42, 42),
            control_stroke: Color::from_rgb_u8(82, 82, 82),
            accent_fill: Color::from_rgb_u8(96, 205, 255),
            accent_fill_hover: Color::from_rgb_u8(117, 212, 255),
            accent_fill_pressed: Color::from_rgb_u8(76, 194, 255),
            text_primary: Color::from_rgb_u8(255, 255, 255),
            text_secondary: Color::from_rgb_u8(197, 197, 197),
            text_disabled: Color::from_rgb_u8(120, 120, 120),
            text_on_accent: Color::from_rgb_u8(0, 0, 0),
            focus_ring: Color::from_rgb_u8(255, 255, 255),
            success: Color::from_rgb_u8(108, 203, 95),
            warning: Color::from_rgb_u8(252, 225, 0),
            danger: Color::from_rgb_u8(255, 153, 164),
            progress_track: Color::from_rgb_u8(68, 68, 68),
            badge_neutral_bg: Color::from_rgb_u8(58, 58, 58),
            badge_accent_bg: Color::from_rgb_u8(24, 58, 84),
        }
    }

    /// Returns the Windows 11 High Contrast accessibility token palette (WCAG AAA >= 7:1).
    pub fn high_contrast() -> Self {
        Self {
            mode: ThemeMode::HighContrast,
            canvas_bg: Color::from_rgb_u8(0, 0, 0),
            card_bg: Color::from_rgb_u8(0, 0, 0),
            card_bg_hover: Color::from_rgb_u8(24, 24, 24),
            card_stroke: Color::from_rgb_u8(255, 255, 255),
            control_fill: Color::from_rgb_u8(0, 0, 0),
            control_fill_hover: Color::from_rgb_u8(36, 36, 36),
            control_fill_pressed: Color::from_rgb_u8(64, 64, 64),
            control_fill_disabled: Color::from_rgb_u8(0, 0, 0),
            control_stroke: Color::from_rgb_u8(255, 255, 255),
            accent_fill: Color::from_rgb_u8(142, 227, 240),
            accent_fill_hover: Color::from_rgb_u8(184, 240, 248),
            accent_fill_pressed: Color::from_rgb_u8(102, 212, 232),
            text_primary: Color::from_rgb_u8(255, 255, 255),
            text_secondary: Color::from_rgb_u8(255, 255, 0),
            text_disabled: Color::from_rgb_u8(166, 166, 166),
            text_on_accent: Color::from_rgb_u8(0, 0, 0),
            focus_ring: Color::from_rgb_u8(255, 255, 0),
            success: Color::from_rgb_u8(118, 255, 122),
            warning: Color::from_rgb_u8(255, 255, 0),
            danger: Color::from_rgb_u8(255, 138, 150),
            progress_track: Color::from_rgb_u8(64, 64, 64),
            badge_neutral_bg: Color::from_rgb_u8(32, 32, 32),
            badge_accent_bg: Color::from_rgb_u8(0, 56, 72),
        }
    }

    /// Selects the [`FluentTheme`] corresponding to `mode`.
    pub fn for_mode(mode: ThemeMode) -> Self {
        match mode {
            ThemeMode::Light => Self::light(),
            ThemeMode::Dark => Self::dark(),
            ThemeMode::HighContrast => Self::high_contrast(),
        }
    }

    /// Applies a [`FluentAccentRamp`] onto this theme, updating primary/hover/pressed accent
    /// fills, contrast-checked `text_on_accent`, and accent badge fill.
    #[must_use]
    pub fn with_accent_ramp(mut self, ramp: FluentAccentRamp) -> Self {
        self.accent_fill = ramp.primary;
        self.accent_fill_hover = ramp.hover;
        self.accent_fill_pressed = ramp.pressed;
        self.text_on_accent = ramp.text_on_accent;
        self.badge_accent_bg = ramp.badge_background_for_mode(self.mode);
        if self.mode == ThemeMode::Light {
            self.focus_ring = ramp.primary;
        }
        self
    }

    /// Builds a [`FluentTheme`] for `mode`, applying `accent_argb` via
    /// [`FluentAccentRamp::from_argb`] for Light and Dark modes while preserving strict
    /// accessibility contrast in [`ThemeMode::HighContrast`].
    pub fn for_mode_with_accent(mode: ThemeMode, accent_argb: Option<u32>) -> Self {
        let base = Self::for_mode(mode);
        if mode.is_high_contrast() {
            return base;
        }
        match accent_argb {
            Some(argb) => base.with_accent_ramp(FluentAccentRamp::from_argb(argb)),
            None => base,
        }
    }

    /// Returns `true` when this theme is Dark mode.
    pub const fn is_dark(&self) -> bool {
        self.mode.is_dark()
    }

    /// Returns `true` when this theme is High Contrast mode.
    pub const fn is_high_contrast(&self) -> bool {
        self.mode.is_high_contrast()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn light_and_dark_tokens_meet_contrast_and_completeness() {
        let light = FluentTheme::light();
        let dark = FluentTheme::dark();

        assert_ne!(light.canvas_bg, dark.canvas_bg);
        assert_ne!(light.card_bg, dark.card_bg);
        assert_ne!(light.accent_fill, dark.accent_fill);
        assert_ne!(light.text_primary, dark.text_primary);
        assert_ne!(light.control_fill, light.control_fill_hover);
        assert_ne!(light.control_fill_hover, light.control_fill_pressed);
        assert_ne!(dark.control_fill, dark.control_fill_hover);
        assert_ne!(dark.control_fill_hover, dark.control_fill_pressed);

        // Verify WCAG AA (>= 4.5:1) contrast for primary text, secondary text, and accent labels.
        assert!(light.text_primary.contrast_ratio(light.card_bg) >= 12.0);
        assert!(light.text_secondary.contrast_ratio(light.card_bg) >= 5.5);
        assert!(light.text_on_accent.contrast_ratio(light.accent_fill) >= 6.0);

        assert!(dark.text_primary.contrast_ratio(dark.card_bg) >= 12.0);
        assert!(dark.text_secondary.contrast_ratio(dark.card_bg) >= 7.0);
        assert!(dark.text_on_accent.contrast_ratio(dark.accent_fill) >= 10.0);
    }

    #[test]
    fn typography_ramp_round_trips_style_ids() {
        for style in TextStyle::all() {
            let id = style.style_id();
            assert_eq!(TextStyle::from_style_id(id), Some(style));
            let metrics = style.metrics();
            assert!(metrics.font_size >= 12.0);
            assert!(metrics.line_height > metrics.font_size);
        }
        assert_eq!(TextStyle::from_style_id(TextStyleId::new(99)), None);
    }

    #[test]
    fn high_contrast_theme_satisfies_wcag_aaa_contrast() {
        let hc = FluentTheme::high_contrast();
        assert!(hc.is_high_contrast());
        assert_eq!(FluentTheme::for_mode(ThemeMode::HighContrast), hc);
        assert!(hc.text_primary.contrast_ratio(hc.canvas_bg) >= 20.0);
        assert!(hc.text_secondary.contrast_ratio(hc.card_bg) >= 15.0);
        assert!(hc.text_on_accent.contrast_ratio(hc.accent_fill) >= 12.0);
        assert!(hc.focus_ring.contrast_ratio(hc.canvas_bg) >= 15.0);
    }

    #[test]
    fn fluent_accent_ramp_meets_wcag_aa_across_light_dark_and_extreme_accents() {
        let sample_accents = [
            0xFF_00_78_D4_u32, // Windows 11 default blue
            0xFF_00_5F_B8,     // Deep Fluent blue
            0xFF_60_CD_FF,     // Light Fluent cyan
            0xFF_E7_48_56,     // Red accent
            0xFF_00_B2_94,     // Mint teal
            0xFF_FF_B9_00,     // Bright gold/yellow
            0xFF_74_4D_A9,     // Iris purple
            0xFF_80_80_80,     // Exact mid-gray
            0xFF_76_76_76,     // WCAG crossover gray
            0xFF_00_00_00,     // Pure black extreme
            0xFF_FF_FF_FF,     // Pure white extreme
            0xFF_FF_FF_00,     // Pure yellow extreme
            0xFF_00_FF_00,     // Pure green extreme
            0xFF_00_00_FF,     // Pure blue extreme
        ];

        for argb in sample_accents {
            let ramp = FluentAccentRamp::from_argb(argb);
            assert_eq!(ramp.source_argb, argb);
            assert!(
                ramp.meets_wcag_aa(),
                "accent 0x{argb:08X} failed WCAG AA contrast: {:.2}",
                ramp.contrast_ratio()
            );
            assert_ne!(
                ramp.primary, ramp.hover,
                "hover must differ from primary for 0x{argb:08X}"
            );
            assert_ne!(
                ramp.primary, ramp.pressed,
                "pressed must differ from primary for 0x{argb:08X}"
            );
            assert_ne!(
                ramp.hover, ramp.pressed,
                "hover and pressed must differ for 0x{argb:08X}"
            );
            assert!((ramp.subtle.a - 0.16).abs() < 1e-4);

            let light = FluentTheme::for_mode_with_accent(ThemeMode::Light, Some(argb));
            assert_eq!(light.accent_fill, ramp.primary);
            assert_eq!(light.text_on_accent, ramp.text_on_accent);

            let dark = FluentTheme::for_mode_with_accent(ThemeMode::Dark, Some(argb));
            assert_eq!(dark.accent_fill, ramp.primary);
            assert_eq!(dark.text_on_accent, ramp.text_on_accent);
        }

        // High Contrast preserves its dedicated accessible palette even when an accent is present.
        let hc = FluentTheme::for_mode_with_accent(ThemeMode::HighContrast, Some(0xFF_00_00_00));
        assert_eq!(hc, FluentTheme::high_contrast());
    }
}
