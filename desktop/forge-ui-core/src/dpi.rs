//! OS-independent Per-Monitor V2 high-DPI scaling and pixel-snapping math.

use core::fmt;

use forge_foundation::{ErrorCode, ForgeError, Result};
use serde::{Deserialize, Serialize};

use crate::geometry::{Point, Rect, Size};

/// Standard Windows baseline DPI (100% scaling = `1.0x`).
pub const STANDARD_DPI: u32 = 96;
/// Minimum clamped DPI when using [`DpiScale::from_dpi_clamped`].
pub const MIN_CLAMPED_DPI: u32 = 48;
/// Maximum valid DPI accepted by [`DpiScale::try_new`] and [`DpiScale::from_dpi_clamped`].
pub const MAX_VALID_DPI: u32 = 960;

/// Validated display DPI scale relative to the 96 DPI (100%) baseline.
///
/// Provides DIP <-> physical pixel conversion and edge-exact physical pixel snapping
/// (`snap_to_pixel`, `snap_point`, `snap_size`, `snap_rect`) for crisp Fluent 2 rendering
/// across 100% (`96`), 125% (`120`), 150% (`144`), 175% (`168`), and 200% (`192`) DPI.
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
    /// Standard 100% scale (`96` DPI = `1.0x`).
    pub const STANDARD: Self = Self { dpi: STANDARD_DPI };

    /// Creates a validated [`DpiScale`] from a raw DPI value, rejecting `0` or values
    /// exceeding [`MAX_VALID_DPI`].
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] in [`ErrorDomain::Foundation`] if `dpi` is zero or above
    /// [`MAX_VALID_DPI`].
    pub fn try_new(dpi: u32) -> Result<Self> {
        if dpi == 0 || dpi > MAX_VALID_DPI {
            return Err(ForgeError::new(
                ErrorCode::INVALID_CONTRACT,
                format!("invalid DPI value {dpi} (expected 1..={MAX_VALID_DPI})"),
            )
            .with_context("DpiScale::try_new"));
        }
        Ok(Self { dpi })
    }

    /// Creates a [`DpiScale`] safely, mapping `0` to [`Self::STANDARD`] (`96` DPI) and
    /// clamping non-zero values into `[MIN_CLAMPED_DPI, MAX_VALID_DPI]`.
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

    /// Returns the raw DPI value (e.g. `96`, `120`, `144`, `168`, `192`).
    pub const fn dpi(self) -> u32 {
        self.dpi
    }

    /// Returns the display scale factor relative to 96 DPI (`dpi / 96.0`).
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

    /// Snaps a logical DIP coordinate to the nearest physical pixel boundary, returning the
    /// aligned coordinate in DIPs.
    pub fn snap_to_pixel(self, dip: f32) -> f32 {
        if !dip.is_finite() {
            return 0.0;
        }
        let scale = self.scale_factor();
        (dip * scale).round() / scale
    }

    /// Snaps both coordinates of a [`Point`] to the nearest physical pixel boundary.
    pub fn snap_point(self, point: Point) -> Point {
        Point::new(self.snap_to_pixel(point.x), self.snap_to_pixel(point.y))
    }

    /// Snaps a [`Size`] to whole physical pixels, preserving non-negativity.
    pub fn snap_size(self, size: Size) -> Size {
        Size::new(
            self.snap_to_pixel(size.width.max(0.0)),
            self.snap_to_pixel(size.height.max(0.0)),
        )
    }

    /// Snaps all four edges (`left`, `top`, `right`, `bottom`) of `rect` to exact physical
    /// pixel boundaries so adjacent rectangles share seamless pixel edges with zero gaps.
    pub fn snap_rect(self, rect: Rect) -> Rect {
        let left = self.snap_to_pixel(rect.left());
        let top = self.snap_to_pixel(rect.top());
        let right = self.snap_to_pixel(rect.right());
        let bottom = self.snap_to_pixel(rect.bottom());
        Rect::from_ltrb(left, top, right, bottom)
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

#[cfg(test)]
mod tests {
    use forge_foundation::ErrorDomain;

    use super::*;

    #[test]
    fn dpi_scale_rejects_zero_and_out_of_range_and_clamps_safely() {
        let err = DpiScale::try_new(0).err();
        assert!(err.is_some());
        if let Some(e) = err {
            assert_eq!(e.domain(), ErrorDomain::Foundation);
        }
        assert!(DpiScale::try_new(MAX_VALID_DPI + 1).is_err());

        assert_eq!(DpiScale::from_dpi_clamped(0), DpiScale::STANDARD);
        assert_eq!(DpiScale::from_dpi_clamped(12).dpi(), MIN_CLAMPED_DPI);
        assert_eq!(DpiScale::from_dpi_clamped(5000).dpi(), MAX_VALID_DPI);
    }

    #[test]
    fn dpi_scale_round_trips_and_snaps_rects_across_windows_11_scales() -> Result<()> {
        let scales = [
            (96_u32, 1.0_f32, 100_u32),
            (120, 1.25, 125),
            (144, 1.5, 150),
            (168, 1.75, 175),
            (192, 2.0, 200),
        ];

        for (raw_dpi, expected_factor, expected_pct) in scales {
            let dpi = DpiScale::try_new(raw_dpi)?;
            assert!((dpi.scale_factor() - expected_factor).abs() < 1e-6);
            assert_eq!(dpi.scale_percent(), expected_pct);

            // Round-trip dip <-> px across fractional and large values.
            for dip in [0.0_f32, 1.0, 12.5, 137.25, 960.0] {
                let px = dpi.dip_to_px(dip);
                let back = dpi.px_to_dip(px);
                assert!(
                    (back - dip).abs() < 1e-4,
                    "round-trip drift at {raw_dpi} DPI for {dip}: {back}"
                );
            }

            // Snapped edges must land on integer physical pixels.
            let raw_rect = Rect::new(10.3, 20.7, 100.4, 45.6);
            let snapped = dpi.snap_rect(raw_rect);
            for edge in [
                snapped.left(),
                snapped.top(),
                snapped.right(),
                snapped.bottom(),
            ] {
                let px = dpi.dip_to_px(edge);
                assert!(
                    (px - px.round()).abs() < 1e-3,
                    "edge {edge} did not land on whole pixel at {raw_dpi} DPI (px={px})"
                );
            }

            // Adjacent rectangles snapped with snap_rect must share exact boundary (zero seam).
            let left_tile = Rect::new(10.3, 20.7, 50.4, 30.2);
            let right_tile = Rect::new(left_tile.right(), 20.7, 50.4, 30.2);
            let s_left = dpi.snap_rect(left_tile);
            let s_right = dpi.snap_rect(right_tile);
            assert!(
                (s_left.right() - s_right.left()).abs() < 1e-5,
                "seam detected between adjacent tiles at {raw_dpi} DPI"
            );
        }

        // Non-finite inputs degrade safely to 0.0 without NaN propagation.
        let hi = DpiScale::try_new(144)?;
        assert_eq!(hi.dip_to_px(f32::NAN), 0.0);
        assert_eq!(hi.px_to_dip(f32::INFINITY), 0.0);
        assert_eq!(hi.snap_to_pixel(f32::NEG_INFINITY), 0.0);
        Ok(())
    }
}
