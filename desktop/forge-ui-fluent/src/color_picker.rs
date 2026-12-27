//! Fluent 2 `ColorPicker` with pure-safe bidirectional RGB <-> HSV color math, strict
//! `#RRGGBB` / `#AARRGGBB` hex parsing & formatting, exact WCAG 2.1 relative luminance &
//! contrast-ratio calculation, swatch palette selection, and keyboard channel stepping.

use core::fmt;

use forge_ui_core::{Color, KeyEvent};
use serde::{Deserialize, Serialize};

/// WCAG 2.1 AA minimum contrast ratio for normal-sized text (`4.5:1`).
pub const WCAG_AA_NORMAL_THRESHOLD: f32 = 4.5;
/// WCAG 2.1 AA minimum contrast ratio for large text (`3.0:1`).
pub const WCAG_AA_LARGE_THRESHOLD: f32 = 3.0;
/// WCAG 2.1 AAA minimum contrast ratio for normal-sized text (`7.0:1`).
pub const WCAG_AAA_NORMAL_THRESHOLD: f32 = 7.0;
/// WCAG 2.1 AAA minimum contrast ratio for large text (`4.5:1`).
pub const WCAG_AAA_LARGE_THRESHOLD: f32 = 4.5;

/// Error returned when parsing a hex color string fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ColorParseError {
    /// Input did not match strict `#RRGGBB` (7 chars) or `#AARRGGBB` (9 chars) format.
    InvalidFormat,
    /// Input contained a non-hexadecimal ASCII character.
    InvalidHexDigit,
}

impl fmt::Display for ColorParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidFormat => f.write_str("expected strict #RRGGBB or #AARRGGBB hex color"),
            Self::InvalidHexDigit => f.write_str("hex color contains non-hexadecimal digits"),
        }
    }
}

impl std::error::Error for ColorParseError {}

/// 8-bit sRGB color with alpha channel (`0..=255`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RgbColor {
    /// Red channel (`0..=255`).
    pub r: u8,
    /// Green channel (`0..=255`).
    pub g: u8,
    /// Blue channel (`0..=255`).
    pub b: u8,
    /// Alpha channel (`0..=255`, where `255` is fully opaque).
    pub a: u8,
}

impl RgbColor {
    /// Opaque black (`#000000`).
    pub const BLACK: Self = Self::rgb(0, 0, 0);
    /// Opaque white (`#FFFFFF`).
    pub const WHITE: Self = Self::rgb(255, 255, 255);
    /// Fully transparent black (`#00000000`).
    pub const TRANSPARENT: Self = Self::rgba(0, 0, 0, 0);

    /// Creates an opaque [`RgbColor`] (`a = 255`).
    pub const fn rgb(r: u8, g: u8, b: u8) -> Self {
        Self { r, g, b, a: 255 }
    }

    /// Creates an [`RgbColor`] with explicit RGBA channels.
    pub const fn rgba(r: u8, g: u8, b: u8, a: u8) -> Self {
        Self { r, g, b, a }
    }

    /// Converts this 8-bit color into a normalized `forge-ui-core` [`Color`].
    pub fn to_core_color(self) -> Color {
        Color::from_rgba_u8(self.r, self.g, self.b, self.a)
    }

    /// Converts a normalized `forge-ui-core` [`Color`] into an 8-bit [`RgbColor`] with
    /// NaN-safe `[0.0, 1.0]` clamping and rounding.
    pub fn from_core_color(color: Color) -> Self {
        Self {
            r: unit_to_u8(color.r),
            g: unit_to_u8(color.g),
            b: unit_to_u8(color.b),
            a: unit_to_u8(color.a),
        }
    }

    /// Parses a strict `#RRGGBB` or `#AARRGGBB` hexadecimal color string.
    ///
    /// # Errors
    ///
    /// Returns [`ColorParseError::InvalidFormat`] if the string does not start with `#` or
    /// is not 7 or 9 bytes long, or [`ColorParseError::InvalidHexDigit`] if any byte is not
    /// an ASCII hexadecimal digit.
    pub fn from_hex(input: &str) -> Result<Self, ColorParseError> {
        let bytes = input.as_bytes();
        if bytes.first() != Some(&b'#') {
            return Err(ColorParseError::InvalidFormat);
        }
        match bytes.len() {
            7 => {
                let r = parse_hex_byte(bytes[1], bytes[2])?;
                let g = parse_hex_byte(bytes[3], bytes[4])?;
                let b = parse_hex_byte(bytes[5], bytes[6])?;
                Ok(Self::rgb(r, g, b))
            }
            9 => {
                let a = parse_hex_byte(bytes[1], bytes[2])?;
                let r = parse_hex_byte(bytes[3], bytes[4])?;
                let g = parse_hex_byte(bytes[5], bytes[6])?;
                let b = parse_hex_byte(bytes[7], bytes[8])?;
                Ok(Self::rgba(r, g, b, a))
            }
            _ => Err(ColorParseError::InvalidFormat),
        }
    }

    /// Formats this color as uppercase `#RRGGBB`.
    pub fn to_hex_rgb(self) -> String {
        format!("#{:02X}{:02X}{:02X}", self.r, self.g, self.b)
    }

    /// Formats this color as uppercase `#AARRGGBB`.
    pub fn to_hex_argb(self) -> String {
        format!("#{:02X}{:02X}{:02X}{:02X}", self.a, self.r, self.g, self.b)
    }

    /// Converts this [`RgbColor`] into an [`HsvColor`].
    pub fn to_hsv(self) -> HsvColor {
        let red = f64::from(self.r) / 255.0;
        let green = f64::from(self.g) / 255.0;
        let blue = f64::from(self.b) / 255.0;
        let alpha = f64::from(self.a) / 255.0;

        let max = red.max(green).max(blue);
        let min = red.min(green).min(blue);
        let delta = max - min;

        let hue = if delta <= 1e-12 {
            0.0
        } else if (max - red).abs() <= 1e-12 {
            let mut raw_h = 60.0 * ((green - blue) / delta);
            if raw_h < 0.0 {
                raw_h += 360.0;
            }
            raw_h
        } else if (max - green).abs() <= 1e-12 {
            60.0 * (((blue - red) / delta) + 2.0)
        } else {
            60.0 * (((red - green) / delta) + 4.0)
        };

        let sat = if max <= 1e-12 { 0.0 } else { delta / max };

        #[allow(clippy::cast_possible_truncation)]
        HsvColor::new(hue as f32, sat as f32, max as f32, alpha as f32)
    }

    /// Computes the exact WCAG 2.1 relative luminance (`0.0..=1.0`) of this sRGB color.
    pub fn relative_luminance(self) -> f32 {
        relative_luminance(self)
    }
}

/// NaN-safe HSV + Alpha color (`h` in `[0.0, 360.0]`, `s`/`v`/`a` in `[0.0, 1.0]`).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct HsvColor {
    /// Hue in degrees (`0.0..=360.0`).
    pub h: f32,
    /// Saturation (`0.0..=1.0`).
    pub s: f32,
    /// Value / brightness (`0.0..=1.0`).
    pub v: f32,
    /// Alpha opacity (`0.0..=1.0`).
    pub a: f32,
}

impl HsvColor {
    /// Creates a sanitized, NaN-safe [`HsvColor`] clamped to `h in [0.0, 360.0]` and
    /// `s, v, a in [0.0, 1.0]`.
    pub const fn new(h: f32, s: f32, v: f32, a: f32) -> Self {
        Self {
            h: sanitize_hue(h),
            s: sanitize_unit(s),
            v: sanitize_unit(v),
            a: sanitize_unit(a),
        }
    }

    /// Returns a sanitized copy with all channels finite and within valid bounds.
    #[must_use]
    pub const fn sanitized(self) -> Self {
        Self::new(self.h, self.s, self.v, self.a)
    }

    /// Converts this [`HsvColor`] into an 8-bit [`RgbColor`] using exact sector arithmetic.
    pub fn to_rgb(self) -> RgbColor {
        let clean = self.sanitized();
        let hue = f64::from(clean.h) % 360.0;
        let sat = f64::from(clean.s);
        let val = f64::from(clean.v);

        let chroma = val * sat;
        let secondary = chroma * (1.0 - (((hue / 60.0) % 2.0) - 1.0).abs());
        let match_v = val - chroma;

        let (rp, gp, bp) = if hue < 60.0 {
            (chroma, secondary, 0.0)
        } else if hue < 120.0 {
            (secondary, chroma, 0.0)
        } else if hue < 180.0 {
            (0.0, chroma, secondary)
        } else if hue < 240.0 {
            (0.0, secondary, chroma)
        } else if hue < 300.0 {
            (secondary, 0.0, chroma)
        } else {
            (chroma, 0.0, secondary)
        };

        RgbColor {
            r: unit_f64_to_u8(rp + match_v),
            g: unit_f64_to_u8(gp + match_v),
            b: unit_f64_to_u8(bp + match_v),
            a: unit_to_u8(clean.a),
        }
    }

    /// Converts this [`HsvColor`] into a normalized `forge-ui-core` [`Color`].
    pub fn to_core_color(self) -> Color {
        self.to_rgb().to_core_color()
    }
}

/// Computes the exact WCAG 2.1 relative luminance (`0.0..=1.0`) for an sRGB [`RgbColor`].
pub fn relative_luminance(color: RgbColor) -> f32 {
    fn linearize(channel: u8) -> f64 {
        let c = f64::from(channel) / 255.0;
        if c <= 0.04045 {
            c / 12.92
        } else {
            ((c + 0.055) / 1.055).powf(2.4)
        }
    }
    let lum =
        0.2126 * linearize(color.r) + 0.7152 * linearize(color.g) + 0.0722 * linearize(color.b);
    #[allow(clippy::cast_possible_truncation)]
    (lum.clamp(0.0, 1.0) as f32)
}

/// Computes the symmetric WCAG 2.1 contrast ratio (`1.0..=21.0`) between `fg` and `bg`.
///
/// Black (`#000000`) against white (`#FFFFFF`) returns exactly `21.0`; identical colors
/// return exactly `1.0`.
pub fn contrast_ratio(fg: RgbColor, bg: RgbColor) -> f32 {
    let l1 = f64::from(relative_luminance(fg));
    let l2 = f64::from(relative_luminance(bg));
    let lighter = l1.max(l2);
    let darker = l1.min(l2);
    #[allow(clippy::cast_possible_truncation)]
    (((lighter + 0.05) / (darker + 0.05)) as f32)
}

/// Returns `true` when `ratio` meets WCAG 2.1 AA (`>= 4.5` for normal text, `>= 3.0` for large text).
pub fn meets_wcag_aa(ratio: f32, large_text: bool) -> bool {
    let threshold = if large_text {
        WCAG_AA_LARGE_THRESHOLD
    } else {
        WCAG_AA_NORMAL_THRESHOLD
    };
    ratio.is_finite() && ratio >= threshold
}

/// Returns `true` when `ratio` meets WCAG 2.1 AAA (`>= 7.0` for normal text, `>= 4.5` for large text).
pub fn meets_wcag_aaa(ratio: f32, large_text: bool) -> bool {
    let threshold = if large_text {
        WCAG_AAA_LARGE_THRESHOLD
    } else {
        WCAG_AAA_NORMAL_THRESHOLD
    };
    ratio.is_finite() && ratio >= threshold
}

/// Summary of WCAG 2.1 AA / AAA compliance for a foreground/background color pair.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[allow(clippy::struct_excessive_bools)]
pub struct WcagContrastReport {
    /// Exact WCAG 2.1 contrast ratio (`1.0..=21.0`).
    pub ratio: f32,
    /// Passes WCAG 2.1 AA for normal text (`>= 4.5:1`).
    pub aa_normal: bool,
    /// Passes WCAG 2.1 AA for large text (`>= 3.0:1`).
    pub aa_large: bool,
    /// Passes WCAG 2.1 AAA for normal text (`>= 7.0:1`).
    pub aaa_normal: bool,
    /// Passes WCAG 2.1 AAA for large text (`>= 4.5:1`).
    pub aaa_large: bool,
}

impl WcagContrastReport {
    /// Evaluates WCAG 2.1 contrast compliance between `fg` and `bg`.
    pub fn evaluate(fg: RgbColor, bg: RgbColor) -> Self {
        let ratio = contrast_ratio(fg, bg);
        Self {
            ratio,
            aa_normal: meets_wcag_aa(ratio, false),
            aa_large: meets_wcag_aa(ratio, true),
            aaa_normal: meets_wcag_aaa(ratio, false),
            aaa_large: meets_wcag_aaa(ratio, true),
        }
    }

    /// Returns a concise human-readable compliance badge label (`"AAA"`, `"AA"`, `"AA Large"`, or `"Fail"`).
    pub const fn level_label(self) -> &'static str {
        if self.aaa_normal {
            "AAA"
        } else if self.aa_normal {
            "AA"
        } else if self.aa_large {
            "AA Large"
        } else {
            "Fail"
        }
    }
}

/// Active HSV/Alpha channel targeted by keyboard stepping on a [`ColorPicker`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ColorChannel {
    /// Hue channel (`0..=360` degrees).
    #[default]
    Hue,
    /// Saturation channel (`0.0..=1.0`).
    Saturation,
    /// Value / brightness channel (`0.0..=1.0`).
    Value,
    /// Alpha opacity channel (`0.0..=1.0`).
    Alpha,
}

/// Returns the curated default Fluent 2 accent swatch palette.
pub fn default_fluent_swatches() -> Vec<RgbColor> {
    vec![
        RgbColor::rgb(0, 95, 184),   // Fluent Blue
        RgbColor::rgb(0, 120, 212),  // Windows 11 Accent Blue
        RgbColor::rgb(15, 123, 15),  // Success Green
        RgbColor::rgb(157, 93, 0),   // Caution Amber
        RgbColor::rgb(196, 43, 28),  // Critical Red
        RgbColor::rgb(116, 77, 169), // Iris Purple
        RgbColor::rgb(0, 130, 114),  // Teal
        RgbColor::rgb(26, 26, 26),   // Charcoal
    ]
}

/// Interactive Fluent 2 `ColorPicker` state with synced HSV/RGB/Hex values, swatch palette,
/// live WCAG 2.1 contrast inspection, and keyboard channel controls.
///
/// # Examples
///
/// ```
/// use forge_ui_fluent::{ColorPicker, RgbColor, contrast_ratio, meets_wcag_aaa};
///
/// let mut picker = ColorPicker::new("Accent Color", RgbColor::rgb(0, 95, 184));
/// assert_eq!(picker.hex_input(), "#005FB8");
/// assert!(picker.contrast_report().aa_normal);
///
/// assert!(picker.apply_hex("#000000").is_ok());
/// let ratio = contrast_ratio(picker.rgb(), RgbColor::WHITE);
/// assert!((ratio - 21.0).abs() < 0.01);
/// assert!(meets_wcag_aaa(ratio, false));
/// ```
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ColorPicker {
    /// Accessible UIA label.
    pub label: String,
    hsv: HsvColor,
    hex_input: String,
    /// Whether the alpha slider and `#AARRGGBB` formatting are enabled.
    pub show_alpha: bool,
    /// Preset swatch palette buttons.
    pub swatches: Vec<RgbColor>,
    /// Reference background color used for live WCAG 2.1 contrast reporting.
    pub contrast_background: RgbColor,
    /// Active channel modified by keyboard arrow/page keys.
    pub active_channel: ColorChannel,
    /// Whether the control accepts interaction.
    pub enabled: bool,
}

impl ColorPicker {
    /// Creates an enabled [`ColorPicker`] initialized to `initial` color with default Fluent 2
    /// swatches and a white WCAG contrast reference background.
    pub fn new(label: impl Into<String>, initial: RgbColor) -> Self {
        let hsv = initial.to_hsv();
        Self {
            label: label.into(),
            hsv,
            hex_input: initial.to_hex_rgb(),
            show_alpha: false,
            swatches: default_fluent_swatches(),
            contrast_background: RgbColor::WHITE,
            active_channel: ColorChannel::Hue,
            enabled: true,
        }
    }

    /// Enables or disables the alpha channel slider and `#AARRGGBB` hex formatting.
    #[must_use]
    pub fn with_show_alpha(mut self, show_alpha: bool) -> Self {
        self.show_alpha = show_alpha;
        self.sync_hex();
        self
    }

    /// Replaces the preset swatch palette.
    #[must_use]
    pub fn with_swatches(mut self, swatches: Vec<RgbColor>) -> Self {
        self.swatches = swatches;
        self
    }

    /// Sets the reference background color used for live WCAG 2.1 contrast calculation.
    #[must_use]
    pub const fn with_contrast_background(mut self, background: RgbColor) -> Self {
        self.contrast_background = background;
        self
    }

    /// Sets whether the picker is enabled.
    #[must_use]
    pub const fn with_enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }

    /// Returns the current [`HsvColor`].
    pub const fn hsv(&self) -> HsvColor {
        self.hsv
    }

    /// Returns the current [`RgbColor`].
    pub fn rgb(&self) -> RgbColor {
        self.hsv.to_rgb()
    }

    /// Returns the current normalized `forge-ui-core` [`Color`].
    pub fn core_color(&self) -> Color {
        self.rgb().to_core_color()
    }

    /// Returns the synchronized hex string (`#RRGGBB` or `#AARRGGBB` when `show_alpha` is `true`).
    pub fn hex_input(&self) -> &str {
        &self.hex_input
    }

    /// Sets the color from an [`RgbColor`] and synchronizes `hsv` and `hex_input`.
    pub fn set_rgb(&mut self, color: RgbColor) {
        self.hsv = color.to_hsv();
        self.sync_hex();
    }

    /// Sets the color from a NaN-safe sanitized [`HsvColor`] and synchronizes `hex_input`.
    pub fn set_hsv(&mut self, color: HsvColor) {
        self.hsv = color.sanitized();
        self.sync_hex();
    }

    /// Updates hue (`0.0..=360.0`, NaN-safe) and synchronizes `hex_input`.
    pub fn set_hue(&mut self, h: f32) {
        self.hsv.h = sanitize_hue(h);
        self.sync_hex();
    }

    /// Updates saturation (`0.0..=1.0`, NaN-safe) and synchronizes `hex_input`.
    pub fn set_saturation(&mut self, s: f32) {
        self.hsv.s = sanitize_unit(s);
        self.sync_hex();
    }

    /// Updates value / brightness (`0.0..=1.0`, NaN-safe) and synchronizes `hex_input`.
    pub fn set_value(&mut self, v: f32) {
        self.hsv.v = sanitize_unit(v);
        self.sync_hex();
    }

    /// Updates alpha (`0.0..=1.0`, NaN-safe) and synchronizes `hex_input`.
    pub fn set_alpha(&mut self, a: f32) {
        self.hsv.a = sanitize_unit(a);
        self.sync_hex();
    }

    /// Parses and applies a strict `#RRGGBB` or `#AARRGGBB` hex string, preserving the
    /// prior color unchanged if validation fails.
    ///
    /// # Errors
    ///
    /// Returns [`ColorParseError`] if `hex` is invalid.
    pub fn apply_hex(&mut self, hex: &str) -> Result<RgbColor, ColorParseError> {
        let parsed = RgbColor::from_hex(hex)?;
        self.hsv = parsed.to_hsv();
        if hex.len() == 9 {
            self.hex_input = parsed.to_hex_argb();
        } else {
            self.sync_hex();
        }
        Ok(parsed)
    }

    /// Selects preset swatch `index`, returning `true` if `index` was valid and enabled.
    pub fn select_swatch(&mut self, index: usize) -> bool {
        if !self.enabled {
            return false;
        }
        let Some(&swatch) = self.swatches.get(index) else {
            return false;
        };
        let prev = self.rgb();
        self.set_rgb(swatch);
        prev != swatch
    }

    /// Computes the live [`WcagContrastReport`] of the current color against `contrast_background`.
    pub fn contrast_report(&self) -> WcagContrastReport {
        WcagContrastReport::evaluate(self.rgb(), self.contrast_background)
    }

    /// Computes a [`WcagContrastReport`] of the current color against any `background`.
    pub fn contrast_against(&self, background: RgbColor) -> WcagContrastReport {
        WcagContrastReport::evaluate(self.rgb(), background)
    }

    /// Processes keyboard increment/decrement for [`Self::active_channel`] (`Left`/`Down`
    /// decrement, `Right`/`Up` increment, `PageUp`/`PageDown` large step, `Home`/`End` min/max).
    pub fn handle_key(&mut self, key: KeyEvent) -> bool {
        if !self.enabled {
            return false;
        }
        let prev = self.hsv;
        match self.active_channel {
            ColorChannel::Hue => match key {
                KeyEvent::Right(_) | KeyEvent::Up(_) => self.set_hue(self.hsv.h + 5.0),
                KeyEvent::Left(_) | KeyEvent::Down(_) => self.set_hue(self.hsv.h - 5.0),
                KeyEvent::PageUp(_) => self.set_hue(self.hsv.h + 30.0),
                KeyEvent::PageDown(_) => self.set_hue(self.hsv.h - 30.0),
                KeyEvent::Home(_) => self.set_hue(0.0),
                KeyEvent::End(_) => self.set_hue(360.0),
                _ => return false,
            },
            ColorChannel::Saturation => match key {
                KeyEvent::Right(_) | KeyEvent::Up(_) => self.set_saturation(self.hsv.s + 0.05),
                KeyEvent::Left(_) | KeyEvent::Down(_) => self.set_saturation(self.hsv.s - 0.05),
                KeyEvent::PageUp(_) => self.set_saturation(self.hsv.s + 0.2),
                KeyEvent::PageDown(_) => self.set_saturation(self.hsv.s - 0.2),
                KeyEvent::Home(_) => self.set_saturation(0.0),
                KeyEvent::End(_) => self.set_saturation(1.0),
                _ => return false,
            },
            ColorChannel::Value => match key {
                KeyEvent::Right(_) | KeyEvent::Up(_) => self.set_value(self.hsv.v + 0.05),
                KeyEvent::Left(_) | KeyEvent::Down(_) => self.set_value(self.hsv.v - 0.05),
                KeyEvent::PageUp(_) => self.set_value(self.hsv.v + 0.2),
                KeyEvent::PageDown(_) => self.set_value(self.hsv.v - 0.2),
                KeyEvent::Home(_) => self.set_value(0.0),
                KeyEvent::End(_) => self.set_value(1.0),
                _ => return false,
            },
            ColorChannel::Alpha => {
                if !self.show_alpha {
                    return false;
                }
                match key {
                    KeyEvent::Right(_) | KeyEvent::Up(_) => self.set_alpha(self.hsv.a + 0.05),
                    KeyEvent::Left(_) | KeyEvent::Down(_) => self.set_alpha(self.hsv.a - 0.05),
                    KeyEvent::PageUp(_) => self.set_alpha(self.hsv.a + 0.2),
                    KeyEvent::PageDown(_) => self.set_alpha(self.hsv.a - 0.2),
                    KeyEvent::Home(_) => self.set_alpha(0.0),
                    KeyEvent::End(_) => self.set_alpha(1.0),
                    _ => return false,
                }
            }
        }
        self.hsv != prev
    }

    fn sync_hex(&mut self) {
        let rgb = self.rgb();
        self.hex_input = if self.show_alpha {
            rgb.to_hex_argb()
        } else {
            rgb.to_hex_rgb()
        };
    }
}

const fn sanitize_hue(h: f32) -> f32 {
    if h.is_finite() {
        h.clamp(0.0, 360.0)
    } else {
        0.0
    }
}

const fn sanitize_unit(v: f32) -> f32 {
    if v.is_finite() {
        v.clamp(0.0, 1.0)
    } else {
        0.0
    }
}

fn unit_to_u8(v: f32) -> u8 {
    let clean = sanitize_unit(v);
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    ((clean * 255.0).round() as u8)
}

fn unit_f64_to_u8(v: f64) -> u8 {
    let clean = if v.is_finite() {
        v.clamp(0.0, 1.0)
    } else {
        0.0
    };
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    ((clean * 255.0).round() as u8)
}

fn parse_hex_byte(hi: u8, lo: u8) -> Result<u8, ColorParseError> {
    let h = hex_nibble(hi)?;
    let l = hex_nibble(lo)?;
    Ok((h << 4) | l)
}

const fn hex_nibble(byte: u8) -> Result<u8, ColorParseError> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(ColorParseError::InvalidHexDigit),
    }
}

#[cfg(test)]
mod tests {
    use forge_ui_core::Modifiers;

    use super::*;

    #[test]
    fn rgb_hsv_round_trip_and_hex_validation() {
        let samples = [
            RgbColor::BLACK,
            RgbColor::WHITE,
            RgbColor::rgb(255, 0, 0),
            RgbColor::rgb(0, 255, 0),
            RgbColor::rgb(0, 0, 255),
            RgbColor::rgb(0, 95, 184),
            RgbColor::rgba(196, 43, 28, 128),
            RgbColor::rgb(123, 200, 77),
        ];
        for rgb in samples {
            let hsv = rgb.to_hsv();
            assert_eq!(hsv.to_rgb(), rgb);
            assert_eq!(RgbColor::from_hex(&rgb.to_hex_argb()), Ok(rgb));
        }

        let nan_hsv = HsvColor::new(f32::NAN, f32::INFINITY, f32::NEG_INFINITY, f32::NAN);
        assert!(nan_hsv.h.is_finite() && (0.0..=360.0).contains(&nan_hsv.h));
        assert!(nan_hsv.s.is_finite() && (0.0..=1.0).contains(&nan_hsv.s));
        assert!(nan_hsv.v.is_finite() && (0.0..=1.0).contains(&nan_hsv.v));
        assert!(nan_hsv.a.is_finite() && (0.0..=1.0).contains(&nan_hsv.a));

        assert_eq!(
            RgbColor::from_hex("005FB8"),
            Err(ColorParseError::InvalidFormat)
        );
        assert_eq!(
            RgbColor::from_hex("#FFF"),
            Err(ColorParseError::InvalidFormat)
        );
        assert_eq!(
            RgbColor::from_hex("#GG0000"),
            Err(ColorParseError::InvalidHexDigit)
        );
    }

    #[test]
    fn wcag_contrast_and_keyboard_stepping() {
        assert!((contrast_ratio(RgbColor::BLACK, RgbColor::WHITE) - 21.0).abs() < 1e-4);
        assert!((contrast_ratio(RgbColor::WHITE, RgbColor::WHITE) - 1.0).abs() < 1e-4);
        assert!(meets_wcag_aa(4.5, false));
        assert!(!meets_wcag_aa(4.49, false));
        assert!(meets_wcag_aa(3.0, true));
        assert!(meets_wcag_aaa(7.0, false));
        assert!(!meets_wcag_aaa(6.99, false));
        assert!(meets_wcag_aaa(4.5, true));

        let mut picker = ColorPicker::new("Theme", RgbColor::rgb(0, 120, 212));
        let h0 = picker.hsv().h;
        assert!(picker.handle_key(KeyEvent::Right(Modifiers::NONE)));
        assert!((picker.hsv().h - (h0 + 5.0).min(360.0)).abs() < 1e-4);
    }
}
