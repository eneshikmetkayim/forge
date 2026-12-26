//! Fluent 2–inspired Light and Dark surface color tokens for FORGE native Windows 11 apps.

use forge_win32::{ColorRgba, FramePalette, SystemTheme, TitlebarAppearance};
use serde::{Deserialize, Serialize};

/// Safe Fluent 2–inspired color token set synchronized with Windows 11 Light/Dark themes.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct SurfaceTheme {
    system_theme: SystemTheme,
    palette: FramePalette,
}

impl SurfaceTheme {
    /// Returns the Windows 11 Fluent Light surface theme.
    pub fn light() -> Self {
        Self {
            system_theme: SystemTheme::Light,
            palette: FramePalette {
                background: ColorRgba::from_rgb_u8(243, 243, 243),
                card_fill: ColorRgba::from_rgb_u8(255, 255, 255),
                card_border: ColorRgba::from_rgb_u8(229, 229, 229),
                accent: ColorRgba::from_rgb_u8(0, 103, 192),
                text_primary: ColorRgba::from_rgb_u8(26, 26, 26),
                text_secondary: ColorRgba::from_rgb_u8(93, 93, 93),
                badge_fill: ColorRgba::from_rgb_u8(232, 243, 253),
                badge_text: ColorRgba::from_rgb_u8(0, 90, 158),
            },
        }
    }

    /// Returns the Windows 11 Fluent Dark surface theme.
    pub fn dark() -> Self {
        Self {
            system_theme: SystemTheme::Dark,
            palette: FramePalette {
                background: ColorRgba::from_rgb_u8(32, 32, 32),
                card_fill: ColorRgba::from_rgb_u8(44, 44, 44),
                card_border: ColorRgba::from_rgb_u8(61, 61, 61),
                accent: ColorRgba::from_rgb_u8(96, 205, 255),
                text_primary: ColorRgba::from_rgb_u8(255, 255, 255),
                text_secondary: ColorRgba::from_rgb_u8(197, 197, 197),
                badge_fill: ColorRgba::from_rgb_u8(24, 58, 84),
                badge_text: ColorRgba::from_rgb_u8(153, 235, 255),
            },
        }
    }

    /// Selects the matching [`SurfaceTheme`] for a detected [`SystemTheme`].
    pub fn from_system_theme(theme: SystemTheme) -> Self {
        match theme {
            SystemTheme::Light => Self::light(),
            SystemTheme::Dark => Self::dark(),
        }
    }

    /// Returns the underlying [`SystemTheme`] polarity (`Light` or `Dark`).
    pub const fn system_theme(&self) -> SystemTheme {
        self.system_theme
    }

    /// Returns `true` if this is a dark surface theme.
    pub const fn is_dark(&self) -> bool {
        self.system_theme.is_dark()
    }

    /// Returns the canonical lowercase theme label (`"light"` or `"dark"`).
    pub const fn name(&self) -> &'static str {
        self.system_theme.as_str()
    }

    /// Returns the [`FramePalette`] used by the `Direct2D` renderer.
    pub const fn palette(&self) -> &FramePalette {
        &self.palette
    }

    /// Returns the corresponding DWM titlebar appearance for this surface theme.
    pub(crate) const fn titlebar_appearance(&self) -> TitlebarAppearance {
        match self.system_theme {
            SystemTheme::Light => TitlebarAppearance::Light,
            SystemTheme::Dark => TitlebarAppearance::Dark,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn light_and_dark_themes_have_distinct_palettes() {
        let light = SurfaceTheme::light();
        let dark = SurfaceTheme::dark();

        assert!(!light.is_dark());
        assert!(dark.is_dark());
        assert_eq!(light.name(), "light");
        assert_eq!(dark.name(), "dark");
        assert_ne!(light.palette().background, dark.palette().background);
        assert_ne!(light.palette().card_fill, dark.palette().card_fill);
        assert_eq!(SurfaceTheme::from_system_theme(SystemTheme::Light), light);
        assert_eq!(SurfaceTheme::from_system_theme(SystemTheme::Dark), dark);
    }
}
