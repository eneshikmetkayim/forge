//! Pure-safe Windows 11 multi-DPI **Snap Layouts** geometry solver (`SnapLayoutEngine`).
//!
//! Computes exact, pixel-snapped window rectangles inside a [`MonitorWorkArea`] for all
//! 11 canonical Windows 11 snap zones (halves, quadrants, 2/3 + 1/3, and 3-column
//! layouts) with DPI-scaled gaps/gutters, minimum window size clamping, multi-monitor
//! negative-coordinate safety, and a strict zero-overlap guarantee between adjacent zones.

use forge_foundation::{ErrorCode, ErrorDomain, ForgeError, Result};
use forge_win32::STANDARD_DPI;
use serde::{Deserialize, Serialize};

use crate::dpi::DpiScale;
use crate::placement::MonitorWorkArea;

/// Platform error code for invalid Snap Layouts work-area or geometry inputs.
pub const PLATFORM_CODE_SNAP_LAYOUT: u16 = 130;

/// Default gap/gutter in logical DIPs (at 96 DPI / 100% scale) between adjacent snapped zones.
pub const DEFAULT_SNAP_GUTTER_DIP: u32 = 8;

/// Default outer margin in logical DIPs around the monitor work-area boundary.
pub const DEFAULT_SNAP_OUTER_MARGIN_DIP: u32 = 0;

/// Default minimum snapped window width in logical DIPs (at 96 DPI).
pub const DEFAULT_SNAP_MIN_WIDTH_DIP: u32 = 240;

/// Default minimum snapped window height in logical DIPs (at 96 DPI).
pub const DEFAULT_SNAP_MIN_HEIGHT_DIP: u32 = 180;

/// Canonical Windows 11 Snap Layout zone presets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SnapPreset {
    /// Left 50% of the monitor work area.
    LeftHalf,
    /// Right 50% of the monitor work area.
    RightHalf,
    /// Top-left 50% × 50% quadrant.
    TopLeftQuarter,
    /// Top-right 50% × 50% quadrant.
    TopRightQuarter,
    /// Bottom-left 50% × 50% quadrant.
    BottomLeftQuarter,
    /// Bottom-right 50% × 50% quadrant.
    BottomRightQuarter,
    /// Left two-thirds (2/3) of the monitor work area.
    LeftTwoThirds,
    /// Right one-third (1/3) of the monitor work area.
    RightOneThird,
    /// Left column of a three-column layout (1/3 width).
    ThreeColumnLeft,
    /// Center column of a three-column layout (1/3 width).
    ThreeColumnCenter,
    /// Right column of a three-column layout (1/3 width).
    ThreeColumnRight,
}

impl SnapPreset {
    /// All 11 supported Windows 11 [`SnapPreset`] variants in canonical order.
    pub const ALL: [Self; 11] = [
        Self::LeftHalf,
        Self::RightHalf,
        Self::TopLeftQuarter,
        Self::TopRightQuarter,
        Self::BottomLeftQuarter,
        Self::BottomRightQuarter,
        Self::LeftTwoThirds,
        Self::RightOneThird,
        Self::ThreeColumnLeft,
        Self::ThreeColumnCenter,
        Self::ThreeColumnRight,
    ];
}

/// Pixel-snapped integer window rectangle in virtual desktop coordinates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SnapRect {
    /// Left coordinate in virtual desktop pixels (may be negative on secondary monitors).
    pub x: i32,
    /// Top coordinate in virtual desktop pixels (may be negative on secondary monitors).
    pub y: i32,
    /// Window width in physical pixels.
    pub width: u32,
    /// Window height in physical pixels.
    pub height: u32,
}

impl SnapRect {
    /// Constructs a [`SnapRect`] with explicit pixel coordinates and extents.
    pub const fn new(x: i32, y: i32, width: u32, height: u32) -> Self {
        Self {
            x,
            y,
            width,
            height,
        }
    }

    /// Returns the exclusive right edge (`x + width`) computed without `i32` overflow.
    pub const fn right(self) -> i64 {
        (self.x as i64) + (self.width as i64)
    }

    /// Returns the exclusive bottom edge (`y + height`) computed without `i32` overflow.
    pub const fn bottom(self) -> i64 {
        (self.y as i64) + (self.height as i64)
    }

    /// Computes the overlapping pixel area between `self` and `other` (`0` when disjoint).
    pub fn overlap_area(self, other: Self) -> i128 {
        if self.width == 0 || self.height == 0 || other.width == 0 || other.height == 0 {
            return 0;
        }
        let left = i64::from(self.x).max(i64::from(other.x));
        let top = i64::from(self.y).max(i64::from(other.y));
        let right = self.right().min(other.right());
        let bottom = self.bottom().min(other.bottom());
        let overlap_w = (right - left).max(0);
        let overlap_h = (bottom - top).max(0);
        i128::from(overlap_w) * i128::from(overlap_h)
    }

    /// Returns `true` if `self` and `other` share a non-zero overlapping pixel area.
    pub fn intersects(self, other: Self) -> bool {
        self.overlap_area(other) > 0
    }

    /// Returns `true` if `self` lies completely inside `area`'s bounds.
    pub fn is_within(self, area: &MonitorWorkArea) -> bool {
        i64::from(self.x) >= i64::from(area.x)
            && i64::from(self.y) >= i64::from(area.y)
            && self.right() <= area.right()
            && self.bottom() <= area.bottom()
    }
}

/// DPI-independent configuration for [`SnapLayoutEngine`] specified in logical DIPs
/// (at the Windows 96 DPI = 100% baseline).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SnapLayoutConfig {
    /// Gap/gutter between adjacent snapped windows in DIPs (scaled by monitor DPI).
    pub gutter_dip: u32,
    /// Outer margin inset from all four edges of the monitor work area in DIPs.
    pub outer_margin_dip: u32,
    /// Minimum snapped window width in DIPs (scaled by monitor DPI).
    pub min_width_dip: u32,
    /// Minimum snapped window height in DIPs (scaled by monitor DPI).
    pub min_height_dip: u32,
}

impl Default for SnapLayoutConfig {
    fn default() -> Self {
        Self {
            gutter_dip: DEFAULT_SNAP_GUTTER_DIP,
            outer_margin_dip: DEFAULT_SNAP_OUTER_MARGIN_DIP,
            min_width_dip: DEFAULT_SNAP_MIN_WIDTH_DIP,
            min_height_dip: DEFAULT_SNAP_MIN_HEIGHT_DIP,
        }
    }
}

impl SnapLayoutConfig {
    /// Sets the logical DIP gutter between adjacent snapped windows.
    #[must_use]
    pub const fn with_gutter_dip(mut self, gutter_dip: u32) -> Self {
        self.gutter_dip = gutter_dip;
        self
    }

    /// Sets the logical DIP outer margin inset from monitor work-area edges.
    #[must_use]
    pub const fn with_outer_margin_dip(mut self, outer_margin_dip: u32) -> Self {
        self.outer_margin_dip = outer_margin_dip;
        self
    }

    /// Sets the minimum window width and height in logical DIPs.
    #[must_use]
    pub const fn with_min_size_dip(mut self, min_width_dip: u32, min_height_dip: u32) -> Self {
        self.min_width_dip = min_width_dip;
        self.min_height_dip = min_height_dip;
        self
    }
}

/// Pure-safe Windows 11 multi-DPI Snap Layouts geometry solver.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SnapLayoutEngine {
    config: SnapLayoutConfig,
}

impl SnapLayoutEngine {
    /// Creates a [`SnapLayoutEngine`] with explicit [`SnapLayoutConfig`].
    pub const fn new(config: SnapLayoutConfig) -> Self {
        Self { config }
    }

    /// Returns the active [`SnapLayoutConfig`].
    pub const fn config(self) -> SnapLayoutConfig {
        self.config
    }

    /// Converts a logical DIP measurement into physical pixels for `dpi` using exact
    /// half-up integer rounding relative to the 96 DPI baseline.
    ///
    /// Invalid `0` or out-of-range DPI values are clamped via [`DpiScale::from_dpi_clamped`].
    pub fn scale_dip_to_px(dip: u32, dpi: u32) -> u32 {
        let clamped_dpi = DpiScale::from_dpi_clamped(dpi).dpi();
        let numerator = u64::from(dip)
            .saturating_mul(u64::from(clamped_dpi))
            .saturating_add(u64::from(STANDARD_DPI / 2));
        let scaled = numerator / u64::from(STANDARD_DPI);
        u32::try_from(scaled).unwrap_or(u32::MAX)
    }

    /// Computes the exact pixel-snapped [`SnapRect`] for `preset` inside `work_area`.
    ///
    /// # Guarantees
    ///
    /// - The returned rectangle lies strictly inside `work_area`.
    /// - Adjacent zones within the same layout group (halves, four quadrants, 2/3 + 1/3,
    ///   or three columns) have **zero overlap** and exact DPI-scaled gutters.
    /// - Minimum window size (`min_width_dip`, `min_height_dip`) is enforced whenever the
    ///   work area can accommodate the partition without causing overlap (including shifting
    ///   the 2/3–1/3 divider so `RightOneThird` honors minimum width).
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] in [`ErrorDomain::Platform`] with
    /// [`PLATFORM_CODE_SNAP_LAYOUT`] if `work_area` is invalid (`width < 3` or `height < 2`).
    pub fn solve(self, work_area: &MonitorWorkArea, preset: SnapPreset) -> Result<SnapRect> {
        if work_area.width < 3 || work_area.height < 2 {
            return Err(ForgeError::new(
                ErrorCode::new(ErrorDomain::Platform, PLATFORM_CODE_SNAP_LAYOUT),
                format!(
                    "monitor work area `{}` dimensions ({}x{}) are too small for snap layouts (minimum 3x2)",
                    work_area.id, work_area.width, work_area.height
                ),
            )
            .with_context("SnapLayoutEngine::solve"));
        }

        let gutter_px = Self::scale_dip_to_px(self.config.gutter_dip, work_area.dpi);
        let outer_px = Self::scale_dip_to_px(self.config.outer_margin_dip, work_area.dpi);
        let min_width_px = Self::scale_dip_to_px(self.config.min_width_dip, work_area.dpi);
        let min_height_px = Self::scale_dip_to_px(self.config.min_height_dip, work_area.dpi);

        // Inset outer margin safely while preserving at least 3px width and 2px height.
        let margin_x = outer_px.min(work_area.width.saturating_sub(3) / 2);
        let margin_y = outer_px.min(work_area.height.saturating_sub(2) / 2);

        let inner_x = i64::from(work_area.x) + i64::from(margin_x);
        let inner_y = i64::from(work_area.y) + i64::from(margin_y);
        let inner_w = work_area.width - margin_x.saturating_mul(2);
        let inner_h = work_area.height - margin_y.saturating_mul(2);

        let (x, y, width, height) = match preset {
            SnapPreset::LeftHalf => {
                let ((lx, lw), _) = split_two(inner_x, inner_w, gutter_px, min_width_px, 1, 2);
                (lx, inner_y, lw, inner_h)
            }
            SnapPreset::RightHalf => {
                let (_, (rx, rw)) = split_two(inner_x, inner_w, gutter_px, min_width_px, 1, 2);
                (rx, inner_y, rw, inner_h)
            }
            SnapPreset::TopLeftQuarter => {
                let ((lx, lw), _) = split_two(inner_x, inner_w, gutter_px, min_width_px, 1, 2);
                let ((ty, th), _) = split_two(inner_y, inner_h, gutter_px, min_height_px, 1, 2);
                (lx, ty, lw, th)
            }
            SnapPreset::TopRightQuarter => {
                let (_, (rx, rw)) = split_two(inner_x, inner_w, gutter_px, min_width_px, 1, 2);
                let ((ty, th), _) = split_two(inner_y, inner_h, gutter_px, min_height_px, 1, 2);
                (rx, ty, rw, th)
            }
            SnapPreset::BottomLeftQuarter => {
                let ((lx, lw), _) = split_two(inner_x, inner_w, gutter_px, min_width_px, 1, 2);
                let (_, (by, bh)) = split_two(inner_y, inner_h, gutter_px, min_height_px, 1, 2);
                (lx, by, lw, bh)
            }
            SnapPreset::BottomRightQuarter => {
                let (_, (rx, rw)) = split_two(inner_x, inner_w, gutter_px, min_width_px, 1, 2);
                let (_, (by, bh)) = split_two(inner_y, inner_h, gutter_px, min_height_px, 1, 2);
                (rx, by, rw, bh)
            }
            SnapPreset::LeftTwoThirds => {
                let ((lx, lw), _) = split_two(inner_x, inner_w, gutter_px, min_width_px, 2, 3);
                (lx, inner_y, lw, inner_h)
            }
            SnapPreset::RightOneThird => {
                let (_, (rx, rw)) = split_two(inner_x, inner_w, gutter_px, min_width_px, 2, 3);
                (rx, inner_y, rw, inner_h)
            }
            SnapPreset::ThreeColumnLeft => {
                let [left, _, _] = split_three(inner_x, inner_w, gutter_px, min_width_px);
                (left.0, inner_y, left.1, inner_h)
            }
            SnapPreset::ThreeColumnCenter => {
                let [_, center, _] = split_three(inner_x, inner_w, gutter_px, min_width_px);
                (center.0, inner_y, center.1, inner_h)
            }
            SnapPreset::ThreeColumnRight => {
                let [_, _, right] = split_three(inner_x, inner_w, gutter_px, min_width_px);
                (right.0, inner_y, right.1, inner_h)
            }
        };

        Ok(SnapRect::new(
            clamp_i64_to_i32(x),
            clamp_i64_to_i32(y),
            width,
            height,
        ))
    }

    /// Solves a slice of [`SnapPreset`] zones against `work_area` in order.
    ///
    /// # Errors
    ///
    /// Returns [`PLATFORM_CODE_SNAP_LAYOUT`] if `work_area` is invalid.
    pub fn solve_many(
        self,
        work_area: &MonitorWorkArea,
        presets: &[SnapPreset],
    ) -> Result<Vec<SnapRect>> {
        let mut rects = Vec::with_capacity(presets.len());
        for &preset in presets {
            rects.push(self.solve(work_area, preset)?);
        }
        Ok(rects)
    }
}

/// Splits an integer interval `[origin, origin + total)` into two non-overlapping
/// sub-intervals with ratio `num / den`, gap `gutter`, and minimum zone extent `min_size`.
fn split_two(
    origin: i64,
    total: u32,
    gutter: u32,
    min_size: u32,
    num: u32,
    den: u32,
) -> ((i64, u32), (i64, u32)) {
    let effective_min = min_size.min(total / 2).max(1);
    let max_gutter = total.saturating_sub(effective_min.saturating_mul(2));
    let effective_gutter = gutter.min(max_gutter);
    let avail = total - effective_gutter;

    let raw_first = (u64::from(avail)
        .saturating_mul(u64::from(num))
        .saturating_add(u64::from(den / 2)))
        / u64::from(den);
    let nominal_first = u32::try_from(raw_first).unwrap_or(avail / 2);
    let first_len = nominal_first.clamp(effective_min, avail - effective_min);
    let second_len = avail - first_len;

    let second_origin = origin + i64::from(first_len) + i64::from(effective_gutter);
    ((origin, first_len), (second_origin, second_len))
}

/// Splits an integer interval `[origin, origin + total)` into three non-overlapping
/// pixel-snapped columns with gap `gutter` and minimum column width `min_size`.
fn split_three(origin: i64, total: u32, gutter: u32, min_size: u32) -> [(i64, u32); 3] {
    let effective_min = min_size.min(total / 3).max(1);
    let max_total_gutter = total.saturating_sub(effective_min.saturating_mul(3));
    let effective_gutter = gutter.min(max_total_gutter / 2);
    let avail = total - effective_gutter.saturating_mul(2);

    let base = avail / 3;
    let rem = avail % 3;
    let w0 = base;
    let w1 = base + u32::from(rem >= 1);
    let w2 = base + u32::from(rem >= 2);

    let x0 = origin;
    let x1 = x0 + i64::from(w0) + i64::from(effective_gutter);
    let x2 = x1 + i64::from(w1) + i64::from(effective_gutter);
    [(x0, w0), (x1, w1), (x2, w2)]
}

fn clamp_i64_to_i32(value: i64) -> i32 {
    i32::try_from(value.clamp(i64::from(i32::MIN), i64::from(i32::MAX))).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dpi_scaling_rounds_accurately_for_standard_windows_scales() {
        assert_eq!(SnapLayoutEngine::scale_dip_to_px(8, 96), 8);
        assert_eq!(SnapLayoutEngine::scale_dip_to_px(8, 120), 10);
        assert_eq!(SnapLayoutEngine::scale_dip_to_px(8, 144), 12);
        assert_eq!(SnapLayoutEngine::scale_dip_to_px(8, 168), 14);
        assert_eq!(SnapLayoutEngine::scale_dip_to_px(8, 192), 16);
    }

    #[test]
    fn halves_have_zero_overlap_and_exact_dpi_gutter() -> Result<()> {
        let monitor = MonitorWorkArea::new(r"\\.\DISPLAY1", 0, 0, 1920, 1040, 144, true);
        let engine = SnapLayoutEngine::new(SnapLayoutConfig::default());
        let left = engine.solve(&monitor, SnapPreset::LeftHalf)?;
        let right = engine.solve(&monitor, SnapPreset::RightHalf)?;

        assert!(!left.intersects(right));
        assert!(left.is_within(&monitor));
        assert!(right.is_within(&monitor));
        // 8 DIP @ 144 DPI (150%) = 12 px gutter
        assert_eq!(i64::from(right.x) - left.right(), 12);
        assert_eq!(left.x, 0);
        assert_eq!(right.right(), 1920);
        Ok(())
    }
}
