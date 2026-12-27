//! Per-Monitor V2 high-DPI scaling primitives and live Windows 11 DPI queries.

use core::fmt;

use forge_foundation::{ErrorCode, ErrorDomain, ForgeError, Result};
use forge_win32::{DpiInfo, PLATFORM_CODE_OS_PROBE, STANDARD_DPI};
use serde::{Deserialize, Serialize};

/// Minimum valid Windows DPI accepted by [`DpiScale::from_dpi_clamped`].
pub const MIN_CLAMPED_DPI: u32 = 48;
/// Maximum valid Windows DPI accepted by [`DpiScale::try_new`] and [`DpiScale::from_dpi_clamped`].
pub const MAX_VALID_DPI: u32 = 960;

/// Validated Per-Monitor V2 DPI scale factor relative to the Windows 96 DPI (100%) baseline.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct DpiScale {
    dpi: u32,
}

impl Default for DpiScale {
    fn default() -> Self {
        Self::STANDARD
    }
}

impl DpiScale {
    /// Standard Windows 100% scale (`96` DPI = `1.0x`).
    pub const STANDARD: Self = Self { dpi: STANDARD_DPI };

    /// Creates a validated [`DpiScale`] from a raw Windows DPI value.
    ///
    /// Rejects `0` DPI and values exceeding [`MAX_VALID_DPI`] (`960`, 1000%).
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] in [`ErrorDomain::Platform`] if `dpi` is zero or above
    /// [`MAX_VALID_DPI`].
    pub fn try_new(dpi: u32) -> Result<Self> {
        if dpi == 0 || dpi > MAX_VALID_DPI {
            return Err(ForgeError::new(
                ErrorCode::new(ErrorDomain::Platform, PLATFORM_CODE_OS_PROBE),
                format!("invalid DPI value {dpi} (expected 1..={MAX_VALID_DPI})"),
            )
            .with_context("DpiScale::try_new"));
        }
        Ok(Self { dpi })
    }

    /// Creates a [`DpiScale`] by mapping `0` to [`Self::STANDARD`] (`96` DPI) and clamping
    /// non-zero values into `[MIN_CLAMPED_DPI, MAX_VALID_DPI]`.
    pub const fn from_dpi_clamped(dpi: u32) -> Self {
        if dpi == 0 {
            Self::STANDARD
        } else if dpi < MIN_CLAMPED_DPI {
            Self {
                dpi: MIN_CLAMPED_DPI,
            }
        } else if dpi > MAX_VALID_DPI {
            Self { dpi: MAX_VALID_DPI }
        } else {
            Self { dpi }
        }
    }

    /// Converts a [`DpiInfo`] probe result into a [`DpiScale`].
    pub const fn from_dpi_info(info: DpiInfo) -> Self {
        Self::from_dpi_clamped(info.dpi())
    }

    /// Converts this [`DpiScale`] into a [`DpiInfo`] suitable for `Direct2D` render targets.
    pub fn to_dpi_info(self) -> DpiInfo {
        DpiInfo {
            dpi: self.dpi,
            scale_factor: self.scale_factor(),
        }
    }

    /// Returns the raw Windows DPI value (e.g. `96`, `120`, `144`, `168`, `192`).
    pub const fn dpi(self) -> u32 {
        self.dpi
    }

    /// Returns the floating-point display scale factor (`dpi / 96.0`).
    pub fn scale_factor(self) -> f32 {
        let dpi_u16 = u16::try_from(self.dpi).unwrap_or(u16::MAX);
        f32::from(dpi_u16) / f32::from(96_u16)
    }

    /// Returns the integer scaling percentage (e.g. `100`, `125`, `150`, `175`, `200`).
    pub const fn scale_percent(self) -> u32 {
        self.dpi.saturating_mul(100) / STANDARD_DPI
    }

    /// Converts a logical device-independent pixel (DIP) value into physical pixels.
    pub fn dip_to_px(self, dip: f32) -> f32 {
        if !dip.is_finite() {
            return 0.0;
        }
        dip * self.scale_factor()
    }

    /// Converts a physical pixel coordinate or extent into logical DIPs.
    pub fn px_to_dip(self, px: f32) -> f32 {
        if !px.is_finite() {
            return 0.0;
        }
        px / self.scale_factor()
    }

    /// Snaps a logical DIP coordinate to the nearest physical pixel boundary and returns
    /// the resulting aligned DIP coordinate.
    pub fn snap_to_pixel(self, dip: f32) -> f32 {
        if !dip.is_finite() {
            return 0.0;
        }
        let scale = self.scale_factor();
        (dip * scale).round() / scale
    }
}

impl From<DpiInfo> for DpiScale {
    fn from(info: DpiInfo) -> Self {
        Self::from_dpi_info(info)
    }
}

impl From<DpiScale> for DpiInfo {
    fn from(scale: DpiScale) -> Self {
        scale.to_dpi_info()
    }
}

impl fmt::Display for DpiScale {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} DPI ({:.2}x / {}%)",
            self.dpi,
            self.scale_factor(),
            self.scale_percent()
        )
    }
}

/// Queries the live Windows 11 system DPI as a validated [`DpiScale`].
///
/// Falls back safely to [`DpiScale::STANDARD`] (`96` DPI / `1.0x`) if the OS reports an
/// invalid zero DPI value.
pub fn query_system_dpi() -> DpiScale {
    forge_win32::query_system_dpi().map_or(DpiScale::STANDARD, DpiScale::from_dpi_info)
}

/// Queries the live Windows 11 system DPI as a validated [`DpiScale`], returning an error
/// if Windows reports an invalid zero DPI value.
///
/// # Errors
///
/// Returns a [`ForgeError`] in [`ErrorDomain::Platform`] if `GetDpiForSystem` returns `0`.
pub fn try_query_system_dpi() -> Result<DpiScale> {
    let info = forge_win32::query_system_dpi()?;
    DpiScale::try_new(info.dpi())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn live_windows_11_system_dpi_query_succeeds() -> Result<()> {
        let dpi = query_system_dpi();
        assert!(dpi.dpi() >= STANDARD_DPI);
        assert!(dpi.scale_factor() >= 1.0);
        assert!(dpi.scale_percent() >= 100);

        let checked = try_query_system_dpi()?;
        assert_eq!(checked, dpi);
        Ok(())
    }

    #[test]
    fn dpi_scale_validation_and_conversions_across_standard_factors() -> Result<()> {
        assert!(DpiScale::try_new(0).is_err());
        assert!(DpiScale::try_new(MAX_VALID_DPI + 1).is_err());
        assert_eq!(DpiScale::from_dpi_clamped(0), DpiScale::STANDARD);

        let cases = [
            (96_u32, 1.0_f32, 100_u32),
            (120, 1.25, 125),
            (144, 1.5, 150),
            (168, 1.75, 175),
            (192, 2.0, 200),
        ];

        for (raw, expected_factor, expected_pct) in cases {
            let scale = DpiScale::try_new(raw)?;
            assert!((scale.scale_factor() - expected_factor).abs() < 1e-6);
            assert_eq!(scale.scale_percent(), expected_pct);

            let px = scale.dip_to_px(100.0);
            assert!((px - 100.0 * expected_factor).abs() < 1e-4);
            let round_trip = scale.px_to_dip(px);
            assert!((round_trip - 100.0).abs() < 1e-4);

            let snapped = scale.snap_to_pixel(13.3);
            let snapped_px = scale.dip_to_px(snapped);
            assert!((snapped_px - snapped_px.round()).abs() < 1e-4);
        }
        Ok(())
    }
}
