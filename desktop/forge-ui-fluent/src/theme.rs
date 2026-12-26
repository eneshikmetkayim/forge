//! Fluent 2 color tokens, typography ramp, corner radii, and spacing scale.

use core::fmt;

use forge_ui_core::{Color, CornerRadius, TextStyleId};
use serde::{Deserialize, Serialize};

/// Active Fluent 2 theme polarity (`Light` or `Dark`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThemeMode {
    /// Windows 11 Fluent 2 Light mode.
    Light,
    /// Windows 11 Fluent 2 Dark mode.
    Dark,
}

impl ThemeMode {
    /// Returns `true` when the theme polarity is [`ThemeMode::Dark`].
    pub const fn is_dark(self) -> bool {
        matches!(self, Self::Dark)
    }

    /// Returns `true` when the theme polarity is [`ThemeMode::Light`].
    pub const fn is_light(self) -> bool {
        matches!(self, Self::Light)
    }

    /// Returns the opposite polarity (`Light` <-> `Dark`).
    #[must_use]
    pub const fn toggled(self) -> Self {
        match self {
            Self::Light => Self::Dark,
            Self::Dark => Self::Light,
        }
    }

    /// Returns the canonical lowercase theme label (`"light"` or `"dark"`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Light => "light",
            Self::Dark => "dark",
        }
    }
}

impl fmt::Display for ThemeMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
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

    /// Selects the [`FluentTheme`] corresponding to `mode`.
    pub fn for_mode(mode: ThemeMode) -> Self {
        match mode {
            ThemeMode::Light => Self::light(),
            ThemeMode::Dark => Self::dark(),
        }
    }

    /// Returns `true` when this theme is Dark mode.
    pub const fn is_dark(&self) -> bool {
        self.mode.is_dark()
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
}
