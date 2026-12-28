//! Pure-safe Windows 11 multi-monitor [`WindowPlacement`] persistence, offscreen clamping,
//! and lossless wire serialization.

use std::collections::HashSet;

use forge_foundation::{ErrorCode, ErrorDomain, ForgeError, Result};
use forge_win32::{STANDARD_DPI, Win32MonitorInfo, enumerate_monitors};
use serde::{Deserialize, Serialize};

use crate::dpi::{DpiScale, MAX_VALID_DPI};

/// Platform error code for invalid or corrupted window placement persistence payloads.
pub const PLATFORM_CODE_PLACEMENT: u16 = 90;

/// Current wire-format schema version for [`WindowPlacement::to_wire_string`].
pub const PLACEMENT_WIRE_VERSION: u32 = 1;

/// Fallback work-area width used when clamping with an empty monitor list.
pub const FALLBACK_WORK_AREA_WIDTH: u32 = 1280;
/// Fallback work-area height used when clamping with an empty monitor list.
pub const FALLBACK_WORK_AREA_HEIGHT: u32 = 720;

/// Work-area geometry and DPI metadata for a Windows display monitor (excluding taskbar).
///
/// Negative `x`/`y` coordinates are normal on multi-monitor desktops where a secondary
/// monitor sits to the left of or above the primary display.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct MonitorWorkArea {
    /// Stable display identifier (e.g. `r"\\.\DISPLAY1"`).
    pub id: String,
    /// Left coordinate of the work area in virtual desktop pixels (may be negative).
    pub x: i32,
    /// Top coordinate of the work area in virtual desktop pixels (may be negative).
    pub y: i32,
    /// Work-area width in pixels.
    pub width: u32,
    /// Work-area height in pixels.
    pub height: u32,
    /// Effective Per-Monitor DPI for this display (`96` = 100%).
    pub dpi: u32,
    /// Whether this monitor is the Windows primary display.
    pub is_primary: bool,
}

impl MonitorWorkArea {
    /// Constructs a [`MonitorWorkArea`] with explicit geometry, DPI, and primary flag.
    pub fn new(
        id: impl Into<String>,
        x: i32,
        y: i32,
        width: u32,
        height: u32,
        dpi: u32,
        is_primary: bool,
    ) -> Self {
        Self {
            id: id.into(),
            x,
            y,
            width,
            height,
            dpi,
            is_primary,
        }
    }

    /// Returns `true` when this monitor has positive non-zero width and height.
    pub const fn is_valid(&self) -> bool {
        self.width > 0 && self.height > 0
    }

    /// Returns the exclusive right edge (`x + width`) computed without `i32` overflow.
    pub const fn right(&self) -> i64 {
        (self.x as i64) + (self.width as i64)
    }

    /// Returns the exclusive bottom edge (`y + height`) computed without `i32` overflow.
    pub const fn bottom(&self) -> i64 {
        (self.y as i64) + (self.height as i64)
    }

    /// Computes the overlapping pixel area between this work area and `placement`.
    pub fn intersection_area(&self, placement: &WindowPlacement) -> i128 {
        if !self.is_valid() || placement.width == 0 || placement.height == 0 {
            return 0;
        }
        let left = i64::from(self.x).max(i64::from(placement.x));
        let top = i64::from(self.y).max(i64::from(placement.y));
        let right = self.right().min(placement.right());
        let bottom = self.bottom().min(placement.bottom());
        let overlap_w = (right - left).max(0);
        let overlap_h = (bottom - top).max(0);
        i128::from(overlap_w) * i128::from(overlap_h)
    }
}

/// Persisted top-level window rectangle, maximized state, and DPI snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct WindowPlacement {
    /// Restored left coordinate in virtual desktop pixels (may be negative).
    pub x: i32,
    /// Restored top coordinate in virtual desktop pixels (may be negative).
    pub y: i32,
    /// Restored window width in pixels.
    pub width: u32,
    /// Restored window height in pixels.
    pub height: u32,
    /// Whether the window should reopen maximized after applying restored bounds.
    pub maximized: bool,
    /// Last observed window DPI (`96` = 100%).
    pub dpi: u32,
}

impl WindowPlacement {
    /// Constructs a [`WindowPlacement`] with explicit geometry, maximized state, and DPI.
    pub const fn new(x: i32, y: i32, width: u32, height: u32, maximized: bool, dpi: u32) -> Self {
        Self {
            x,
            y,
            width,
            height,
            maximized,
            dpi,
        }
    }

    /// Returns the exclusive right edge (`x + width`) computed without `i32` overflow.
    pub const fn right(&self) -> i64 {
        (self.x as i64) + (self.width as i64)
    }

    /// Returns the exclusive bottom edge (`y + height`) computed without `i32` overflow.
    pub const fn bottom(&self) -> i64 {
        (self.y as i64) + (self.height as i64)
    }

    /// Deterministically clamps this [`WindowPlacement`] onto `monitors` using
    /// [`clamp_placement_to_monitors`].
    #[must_use]
    pub fn clamp_to_monitors(
        self,
        monitors: &[MonitorWorkArea],
        min_width: u32,
        min_height: u32,
    ) -> Self {
        clamp_placement_to_monitors(self, monitors, min_width, min_height)
    }

    /// Serializes this placement into a deterministic, lossless canonical JSON wire string.
    pub fn to_wire_string(&self) -> String {
        format!(
            "{{\"version\":{PLACEMENT_WIRE_VERSION},\"x\":{},\"y\":{},\"width\":{},\"height\":{},\"maximized\":{},\"dpi\":{}}}",
            self.x, self.y, self.width, self.height, self.maximized, self.dpi
        )
    }

    /// Parses a [`WindowPlacement`] from a wire string produced by [`Self::to_wire_string`].
    ///
    /// Strictly rejects malformed syntax, unsupported versions, missing or duplicate keys,
    /// unknown fields, zero dimensions, or out-of-range DPI values.
    ///
    /// # Errors
    ///
    /// Returns a structured [`ForgeError`] in [`ErrorDomain::Platform`] with
    /// [`PLATFORM_CODE_PLACEMENT`] if the payload is corrupted or invalid.
    pub fn from_wire_string(input: &str) -> Result<Self> {
        let inner = extract_wire_object_body(input)?;

        let mut seen = HashSet::with_capacity(7);
        let mut version: Option<u32> = None;
        let mut x: Option<i32> = None;
        let mut y: Option<i32> = None;
        let mut width: Option<u32> = None;
        let mut height: Option<u32> = None;
        let mut maximized: Option<bool> = None;
        let mut dpi: Option<u32> = None;

        for entry in inner.split(',') {
            let entry = entry.trim();
            if entry.is_empty() {
                return Err(placement_error(
                    "WindowPlacement::from_wire_string",
                    "malformed window placement JSON: empty member or trailing comma",
                ));
            }
            let (raw_key, raw_val) = entry.split_once(':').ok_or_else(|| {
                placement_error(
                    "WindowPlacement::from_wire_string",
                    format!("malformed window placement member `{entry}`: missing `:`"),
                )
            })?;
            let key = parse_json_key(raw_key.trim())?;
            if !seen.insert(key) {
                return Err(placement_error(
                    "WindowPlacement::from_wire_string",
                    format!("duplicate window placement field `{key}`"),
                ));
            }
            let val = raw_val.trim();
            match key {
                "version" => version = Some(parse_u32_field("version", val)?),
                "x" => x = Some(parse_i32_field("x", val)?),
                "y" => y = Some(parse_i32_field("y", val)?),
                "width" => width = Some(parse_u32_field("width", val)?),
                "height" => height = Some(parse_u32_field("height", val)?),
                "maximized" => maximized = Some(parse_bool_field("maximized", val)?),
                "dpi" => dpi = Some(parse_u32_field("dpi", val)?),
                other => {
                    return Err(placement_error(
                        "WindowPlacement::from_wire_string",
                        format!("unknown window placement field `{other}`"),
                    ));
                }
            }
        }

        validate_parsed_placement(version, x, y, width, height, maximized, dpi)
    }
}

/// Queries the host Windows 11 desktop's live connected display monitors via
/// `EnumDisplayMonitors`, `GetMonitorInfoW`, and `GetDpiForMonitor`, converting each
/// display into a [`MonitorWorkArea`] ready for [`WindowPlacement::clamp_to_monitors`].
///
/// # Errors
///
/// Returns a [`ForgeError`] in [`ErrorDomain::Platform`] if Windows display enumeration fails.
pub fn query_live_monitors() -> Result<Vec<MonitorWorkArea>> {
    let raw = enumerate_monitors()?;
    Ok(raw.into_iter().map(monitor_work_area_from_win32).collect())
}

fn monitor_work_area_from_win32(info: Win32MonitorInfo) -> MonitorWorkArea {
    let dpi = if info.dpi_x > 0 {
        DpiScale::from_dpi_clamped(info.dpi_x).dpi()
    } else {
        STANDARD_DPI
    };
    MonitorWorkArea::new(
        info.device_name,
        info.work_rect.left,
        info.work_rect.top,
        info.work_rect.width(),
        info.work_rect.height(),
        dpi,
        info.is_primary,
    )
}

/// Deterministically clamps a persisted [`WindowPlacement`] onto the available
/// [`MonitorWorkArea`] set so a restored window is guaranteed never to appear invisibly
/// offscreen.
///
/// # Behavior
///
/// - **Multi-monitor selection:** Picks the valid monitor (`width > 0 && height > 0`) with
///   the largest intersection area with `placement` (preserving negative-coordinate left/top
///   secondary monitors cleanly).
/// - **Unplugged monitor recovery:** When `placement` has zero intersection with every
///   connected monitor, falls back to the primary monitor (or the first valid monitor if
///   none is marked `is_primary`).
/// - **Oversized & undersized bounds:** Enforces `min_width` / `min_height` while clamping
///   final width and height to fit completely within the target monitor's work area.
/// - **Empty monitor fallback:** When `monitors` contains no valid monitors, clamps into a
///   safe `(0, 0)` fallback work area so windows never restore to negative offscreen space.
pub fn clamp_placement_to_monitors(
    placement: WindowPlacement,
    monitors: &[MonitorWorkArea],
    min_width: u32,
    min_height: u32,
) -> WindowPlacement {
    let valid_monitors: Vec<&MonitorWorkArea> = monitors
        .iter()
        .filter(|monitor| monitor.is_valid())
        .collect();

    let Some(target) = select_target_monitor(&placement, &valid_monitors) else {
        let safe_min_w = min_width.max(1);
        let safe_min_h = min_height.max(1);
        let fallback_w = FALLBACK_WORK_AREA_WIDTH.max(safe_min_w);
        let fallback_h = FALLBACK_WORK_AREA_HEIGHT.max(safe_min_h);
        let width = placement.width.clamp(safe_min_w, fallback_w);
        let height = placement.height.clamp(safe_min_h, fallback_h);
        let max_x = i64::from(fallback_w) - i64::from(width);
        let max_y = i64::from(fallback_h) - i64::from(height);
        let x = clamp_i64_to_i32(i64::from(placement.x).clamp(0, max_x));
        let y = clamp_i64_to_i32(i64::from(placement.y).clamp(0, max_y));
        let dpi = if placement.dpi == 0 {
            STANDARD_DPI
        } else {
            DpiScale::from_dpi_clamped(placement.dpi).dpi()
        };
        return WindowPlacement {
            x,
            y,
            width,
            height,
            maximized: placement.maximized,
            dpi,
        };
    };

    let target_w = target.width.max(1);
    let target_h = target.height.max(1);
    let effective_min_w = min_width.max(1).min(target_w);
    let effective_min_h = min_height.max(1).min(target_h);

    let width = placement.width.clamp(effective_min_w, target_w);
    let height = placement.height.clamp(effective_min_h, target_h);

    let min_x = i64::from(target.x);
    let max_x = target.right() - i64::from(width);
    let clamped_x = clamp_i64_to_i32(i64::from(placement.x).clamp(min_x, max_x));

    let min_y = i64::from(target.y);
    let max_y = target.bottom() - i64::from(height);
    let clamped_y = clamp_i64_to_i32(i64::from(placement.y).clamp(min_y, max_y));

    let dpi = if target.dpi > 0 {
        DpiScale::from_dpi_clamped(target.dpi).dpi()
    } else {
        DpiScale::from_dpi_clamped(placement.dpi).dpi()
    };

    WindowPlacement {
        x: clamped_x,
        y: clamped_y,
        width,
        height,
        maximized: placement.maximized,
        dpi,
    }
}

fn select_target_monitor<'a>(
    placement: &WindowPlacement,
    valid_monitors: &[&'a MonitorWorkArea],
) -> Option<&'a MonitorWorkArea> {
    if valid_monitors.is_empty() {
        return None;
    }

    let mut best_overlap: Option<(&'a MonitorWorkArea, i128)> = None;
    for &monitor in valid_monitors {
        let area = monitor.intersection_area(placement);
        if area > 0 {
            let replace = match best_overlap {
                None => true,
                Some((current_best, best_area)) => {
                    area > best_area
                        || (area == best_area && monitor.is_primary && !current_best.is_primary)
                }
            };
            if replace {
                best_overlap = Some((monitor, area));
            }
        }
    }

    if let Some((monitor, _)) = best_overlap {
        return Some(monitor);
    }

    valid_monitors
        .iter()
        .copied()
        .find(|monitor| monitor.is_primary)
        .or_else(|| valid_monitors.first().copied())
}

fn clamp_i64_to_i32(value: i64) -> i32 {
    i32::try_from(value.clamp(i64::from(i32::MIN), i64::from(i32::MAX))).unwrap_or(0)
}

fn extract_wire_object_body(input: &str) -> Result<&str> {
    let trimmed = input.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return Err(placement_error(
            "WindowPlacement::from_wire_string",
            "window placement payload must be non-empty and must not contain NUL bytes",
        ));
    }

    let inner = trimmed
        .strip_prefix('{')
        .and_then(|s| s.strip_suffix('}'))
        .ok_or_else(|| {
            placement_error(
                "WindowPlacement::from_wire_string",
                "window placement payload must be a JSON object enclosed in `{...}`",
            )
        })?
        .trim();

    if inner.is_empty() {
        return Err(placement_error(
            "WindowPlacement::from_wire_string",
            "window placement JSON object must not be empty",
        ));
    }
    Ok(inner)
}

fn validate_parsed_placement(
    version: Option<u32>,
    x: Option<i32>,
    y: Option<i32>,
    width: Option<u32>,
    height: Option<u32>,
    maximized: Option<bool>,
    dpi: Option<u32>,
) -> Result<WindowPlacement> {
    let version = require_field("version", version)?;
    if version != PLACEMENT_WIRE_VERSION {
        return Err(placement_error(
            "WindowPlacement::from_wire_string",
            format!(
                "unsupported window placement wire version {version} (expected {PLACEMENT_WIRE_VERSION})"
            ),
        ));
    }

    let width = require_field("width", width)?;
    let height = require_field("height", height)?;
    if width == 0 || height == 0 {
        return Err(placement_error(
            "WindowPlacement::from_wire_string",
            format!("window placement dimensions must be non-zero (got {width}x{height})"),
        ));
    }

    let dpi = require_field("dpi", dpi)?;
    if dpi == 0 || dpi > MAX_VALID_DPI {
        return Err(placement_error(
            "WindowPlacement::from_wire_string",
            format!("window placement dpi {dpi} out of valid range 1..={MAX_VALID_DPI}"),
        ));
    }

    Ok(WindowPlacement {
        x: require_field("x", x)?,
        y: require_field("y", y)?,
        width,
        height,
        maximized: require_field("maximized", maximized)?,
        dpi,
    })
}

fn parse_json_key(raw: &str) -> Result<&str> {
    let key = raw
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .ok_or_else(|| {
            placement_error(
                "WindowPlacement::from_wire_string",
                format!("window placement field key `{raw}` must be double-quoted"),
            )
        })?;
    if key.is_empty() || key.contains('"') || key.contains('\\') {
        return Err(placement_error(
            "WindowPlacement::from_wire_string",
            format!("invalid window placement field key `{raw}`"),
        ));
    }
    Ok(key)
}

fn parse_i32_field(name: &str, raw: &str) -> Result<i32> {
    if raw.starts_with('+') {
        return Err(placement_error(
            "WindowPlacement::from_wire_string",
            format!("invalid JSON integer for `{name}`: `{raw}`"),
        ));
    }
    raw.parse::<i32>().map_err(|_| {
        placement_error(
            "WindowPlacement::from_wire_string",
            format!("invalid i32 value for `{name}`: `{raw}`"),
        )
    })
}

fn parse_u32_field(name: &str, raw: &str) -> Result<u32> {
    if raw.starts_with('+') {
        return Err(placement_error(
            "WindowPlacement::from_wire_string",
            format!("invalid JSON integer for `{name}`: `{raw}`"),
        ));
    }
    raw.parse::<u32>().map_err(|_| {
        placement_error(
            "WindowPlacement::from_wire_string",
            format!("invalid u32 value for `{name}`: `{raw}`"),
        )
    })
}

fn parse_bool_field(name: &str, raw: &str) -> Result<bool> {
    match raw {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err(placement_error(
            "WindowPlacement::from_wire_string",
            format!("invalid boolean value for `{name}`: `{raw}`"),
        )),
    }
}

fn require_field<T>(name: &str, value: Option<T>) -> Result<T> {
    value.ok_or_else(|| {
        placement_error(
            "WindowPlacement::from_wire_string",
            format!("missing required window placement field `{name}`"),
        )
    })
}

fn placement_error(context: &str, message: impl Into<String>) -> ForgeError {
    ForgeError::new(
        ErrorCode::new(ErrorDomain::Platform, PLATFORM_CODE_PLACEMENT),
        message,
    )
    .with_context(context)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn primary_monitor() -> MonitorWorkArea {
        MonitorWorkArea::new(r"\\.\DISPLAY1", 0, 0, 1920, 1040, 120, true)
    }

    fn left_monitor() -> MonitorWorkArea {
        MonitorWorkArea::new(r"\\.\DISPLAY2", -1920, 0, 1920, 1080, 96, false)
    }

    fn top_monitor() -> MonitorWorkArea {
        MonitorWorkArea::new(r"\\.\DISPLAY3", 0, -1080, 2560, 1080, 144, false)
    }

    #[test]
    fn preserves_valid_negative_coordinate_left_and_top_monitors() {
        let monitors = [primary_monitor(), left_monitor(), top_monitor()];

        let on_left = WindowPlacement::new(-1500, 120, 1000, 700, false, 96);
        let clamped_left = clamp_placement_to_monitors(on_left, &monitors, 320, 240);
        assert_eq!(clamped_left, on_left);

        let on_top = WindowPlacement::new(300, -900, 1200, 720, true, 144);
        let clamped_top = clamp_placement_to_monitors(on_top, &monitors, 320, 240);
        assert_eq!(clamped_top, on_top);

        // Partially hanging off the left edge of the left monitor gets pulled flush inside.
        let hanging_left = WindowPlacement::new(-2200, -40, 900, 600, false, 96);
        let recovered_left = clamp_placement_to_monitors(hanging_left, &monitors, 320, 240);
        assert_eq!(recovered_left.x, -1920);
        assert_eq!(recovered_left.y, 0);
        assert_eq!(recovered_left.width, 900);
        assert_eq!(recovered_left.height, 600);
        assert_eq!(recovered_left.dpi, 96);
    }

    #[test]
    fn recovers_unplugged_secondary_monitor_onto_primary_work_area() {
        // Only primary remains; saved window was on an unplugged right monitor at x = 2600.
        let monitors = [primary_monitor()];
        let unplugged = WindowPlacement::new(2600, 200, 1000, 700, false, 144);
        let clamped = clamp_placement_to_monitors(unplugged, &monitors, 400, 300);

        assert!(clamped.x >= 0);
        assert!(clamped.right() <= 1920);
        assert!(clamped.y >= 0);
        assert!(clamped.bottom() <= 1040);
        assert_eq!(clamped.width, 1000);
        assert_eq!(clamped.height, 700);
        assert_eq!(clamped.dpi, 120);
    }

    #[test]
    fn clamps_oversized_and_undersized_windows_and_handles_empty_monitor_list() {
        let compact_monitor = MonitorWorkArea::new(r"\\.\DISPLAY1", 0, 0, 1280, 720, 96, true);
        let oversized = WindowPlacement::new(500, 400, 3840, 2160, false, 192);
        let clamped = clamp_placement_to_monitors(oversized, &[compact_monitor], 400, 300);
        assert_eq!(clamped.x, 0);
        assert_eq!(clamped.y, 0);
        assert_eq!(clamped.width, 1280);
        assert_eq!(clamped.height, 720);
        assert_eq!(clamped.dpi, 96);

        // Empty monitor list still recovers safely onscreen with non-zero dimensions and valid DPI.
        let offscreen = WindowPlacement::new(-4000, -3000, 100, 50, true, 0);
        let fallback = clamp_placement_to_monitors(offscreen, &[], 400, 300);
        assert_eq!(fallback.x, 0);
        assert_eq!(fallback.y, 0);
        assert_eq!(fallback.width, 400);
        assert_eq!(fallback.height, 300);
        assert!(fallback.maximized);
        assert_eq!(fallback.dpi, STANDARD_DPI);
    }

    #[test]
    fn wire_string_round_trips_losslessly_and_rejects_corrupted_payloads() -> Result<()> {
        let original = WindowPlacement::new(-1440, -320, 1280, 800, true, 144);
        let wire = original.to_wire_string();
        assert_eq!(
            wire,
            r#"{"version":1,"x":-1440,"y":-320,"width":1280,"height":800,"maximized":true,"dpi":144}"#
        );
        let parsed = WindowPlacement::from_wire_string(&wire)?;
        assert_eq!(parsed, original);

        let corrupted_cases = [
            "",
            "   ",
            "{}",
            "not-json",
            r#"{"version":2,"x":0,"y":0,"width":800,"height":600,"maximized":false,"dpi":96}"#,
            r#"{"version":1,"x":0,"y":0,"width":0,"height":600,"maximized":false,"dpi":96}"#,
            r#"{"version":1,"x":0,"y":0,"width":800,"height":600,"maximized":false,"dpi":0}"#,
            r#"{"version":1,"x":0,"y":0,"width":800,"height":600,"maximized":false,"dpi":9999}"#,
            r#"{"version":1,"x":0,"y":0,"width":800,"height":600,"maximized":"yes","dpi":96}"#,
            r#"{"version":1,"x":0,"y":0,"width":800,"height":600,"maximized":false}"#,
            r#"{"version":1,"x":0,"x":1,"y":0,"width":800,"height":600,"maximized":false,"dpi":96}"#,
            r#"{"version":1,"x":0,"y":0,"width":800,"height":600,"maximized":false,"dpi":96,"extra":1}"#,
            r#"{"version":1,"x":0,"y":0,"width":800,"height":600,"maximized":false,"dpi":96,}"#,
        ];

        for bad in corrupted_cases {
            let err = WindowPlacement::from_wire_string(bad)
                .err()
                .unwrap_or_else(|| unreachable!("expected `{bad}` to be rejected"));
            assert_eq!(err.domain(), ErrorDomain::Platform);
            assert_eq!(err.code().number(), PLATFORM_CODE_PLACEMENT);
        }
        Ok(())
    }
}
