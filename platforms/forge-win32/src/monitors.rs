//! Live Windows 11 multi-monitor display enumeration via `EnumDisplayMonitors`,
//! `GetMonitorInfoW`, and `GetDpiForMonitor`.

use forge_foundation::Result;
use serde::{Deserialize, Serialize};

/// Signed Win32 pixel rectangle (`left`, `top`, `right`, `bottom`) in virtual desktop coordinates.
///
/// Secondary displays placed to the left of or above the primary monitor legitimately have
/// negative `left` or `top` coordinates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Win32Rect {
    /// Inclusive left coordinate in virtual desktop pixels.
    pub left: i32,
    /// Inclusive top coordinate in virtual desktop pixels.
    pub top: i32,
    /// Exclusive right coordinate in virtual desktop pixels.
    pub right: i32,
    /// Exclusive bottom coordinate in virtual desktop pixels.
    pub bottom: i32,
}

impl Win32Rect {
    /// Constructs a [`Win32Rect`] from its edges.
    pub const fn new(left: i32, top: i32, right: i32, bottom: i32) -> Self {
        Self {
            left,
            top,
            right,
            bottom,
        }
    }

    /// Returns the horizontal width (`right - left`) saturated to `0` if inverted.
    pub fn width(self) -> u32 {
        let span = i64::from(self.right) - i64::from(self.left);
        u32::try_from(span.max(0)).unwrap_or(u32::MAX)
    }

    /// Returns the vertical height (`bottom - top`) saturated to `0` if inverted.
    pub fn height(self) -> u32 {
        let span = i64::from(self.bottom) - i64::from(self.top);
        u32::try_from(span.max(0)).unwrap_or(u32::MAX)
    }

    /// Returns `true` when both `width` and `height` are strictly positive.
    pub const fn is_valid(self) -> bool {
        self.right > self.left && self.bottom > self.top
    }
}

/// Geometry, identity, and Per-Monitor DPI metadata for a connected Windows display monitor.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Win32MonitorInfo {
    /// Windows display device name (e.g. `r"\\.\DISPLAY1"`).
    pub device_name: String,
    /// Whether this display is the Windows primary monitor (`MONITORINFOF_PRIMARY`).
    pub is_primary: bool,
    /// Full display bounds in virtual desktop pixels (`rcMonitor`).
    pub monitor_rect: Win32Rect,
    /// Usable work-area bounds excluding taskbar and docked appbars (`rcWork`).
    pub work_rect: Win32Rect,
    /// Horizontal effective DPI (`GetDpiForMonitor(MDT_EFFECTIVE_DPI)` or system DPI fallback).
    pub dpi_x: u32,
    /// Vertical effective DPI (`GetDpiForMonitor(MDT_EFFECTIVE_DPI)` or system DPI fallback).
    pub dpi_y: u32,
}

/// Enumerates all currently active display monitors on the host Windows desktop using
/// `EnumDisplayMonitors`, `GetMonitorInfoW`, and `GetDpiForMonitor`.
///
/// # Errors
///
/// Returns a [`ForgeError`](forge_foundation::ForgeError) in
/// [`ErrorDomain::Platform`](forge_foundation::ErrorDomain::Platform) if
/// `EnumDisplayMonitors` fails and reports zero displays.
pub fn enumerate_monitors() -> Result<Vec<Win32MonitorInfo>> {
    ffi::enumerate_monitors()
}

#[allow(unsafe_code)]
mod ffi {
    use core::mem::size_of;
    use std::panic::{AssertUnwindSafe, catch_unwind};

    use windows::Win32::Foundation::{LPARAM, RECT};
    use windows::Win32::Graphics::Gdi::{
        EnumDisplayMonitors, GetMonitorInfoW, HDC, HMONITOR, MONITORINFO, MONITORINFOEXW,
    };
    use windows::Win32::UI::HiDpi::{GetDpiForMonitor, MDT_EFFECTIVE_DPI};
    use windows::Win32::UI::WindowsAndMessaging::MONITORINFOF_PRIMARY;
    use windows_core::BOOL;

    use super::{Win32MonitorInfo, Win32Rect};
    use crate::clipboard::decode_utf16_nul;
    use crate::error::{PLATFORM_CODE_MONITORS, from_windows_error};
    use crate::probe::{DpiInfo, STANDARD_DPI, query_system_dpi};

    struct EnumContext {
        monitors: Vec<Win32MonitorInfo>,
        fallback_dpi: u32,
    }

    const fn rect_to_win32(rect: RECT) -> Win32Rect {
        Win32Rect {
            left: rect.left,
            top: rect.top,
            right: rect.right,
            bottom: rect.bottom,
        }
    }

    /// # Safety
    ///
    /// Invoked exclusively as the `MONITORENUMPROC` callback from `EnumDisplayMonitors`.
    /// `lparam` must either be null or point to a valid, exclusively-borrowed `EnumContext`
    /// that outlives the synchronous `EnumDisplayMonitors` call.
    unsafe extern "system" fn monitor_enum_proc(
        hmonitor: HMONITOR,
        _hdc: HDC,
        _clip_rect: *mut RECT,
        lparam: LPARAM,
    ) -> BOOL {
        let result = catch_unwind(AssertUnwindSafe(|| {
            let ctx_ptr = lparam.0 as *mut EnumContext;
            if ctx_ptr.is_null() || hmonitor.is_invalid() {
                return BOOL(0);
            }

            let Ok(cb_size) = u32::try_from(size_of::<MONITORINFOEXW>()) else {
                return BOOL(0);
            };
            let mut info = MONITORINFOEXW::default();
            info.monitorInfo.cbSize = cb_size;

            // SAFETY: `MONITORINFOEXW` starts with `monitorInfo: MONITORINFO` and its
            // `cbSize` is initialized to `size_of::<MONITORINFOEXW>()`, which is the
            // documented Win32 convention for `GetMonitorInfoW` to populate `szDevice`.
            let ok = unsafe {
                GetMonitorInfoW(hmonitor, (&raw mut info).cast::<MONITORINFO>()).as_bool()
            };
            if !ok {
                return BOOL(1);
            }

            let mut dpi_x: u32 = 0;
            let mut dpi_y: u32 = 0;
            // SAFETY: `hmonitor` is a live monitor handle passed by `EnumDisplayMonitors`,
            // and `dpi_x`/`dpi_y` are valid stack-allocated `u32` out-parameters.
            let dpi_ok = unsafe {
                GetDpiForMonitor(hmonitor, MDT_EFFECTIVE_DPI, &raw mut dpi_x, &raw mut dpi_y)
            }
            .is_ok();

            // SAFETY: `ctx_ptr` was validated non-null above and points to the stack-local
            // `EnumContext` owned exclusively by `enumerate_monitors` during this synchronous
            // `EnumDisplayMonitors` invocation.
            let ctx = unsafe { &mut *ctx_ptr };

            let effective_dpi_x = if dpi_ok && dpi_x > 0 {
                dpi_x
            } else {
                ctx.fallback_dpi
            };
            let effective_dpi_y = if dpi_ok && dpi_y > 0 {
                dpi_y
            } else {
                ctx.fallback_dpi
            };

            let raw_name = decode_utf16_nul(&info.szDevice);
            let device_name = if raw_name.trim().is_empty() {
                format!(r"\\.\DISPLAY{}", ctx.monitors.len().saturating_add(1))
            } else {
                raw_name
            };

            let is_primary = (info.monitorInfo.dwFlags & MONITORINFOF_PRIMARY) != 0;
            ctx.monitors.push(Win32MonitorInfo {
                device_name,
                is_primary,
                monitor_rect: rect_to_win32(info.monitorInfo.rcMonitor),
                work_rect: rect_to_win32(info.monitorInfo.rcWork),
                dpi_x: effective_dpi_x,
                dpi_y: effective_dpi_y,
            });
            BOOL(1)
        }));

        result.unwrap_or(BOOL(0))
    }

    pub(super) fn enumerate_monitors() -> forge_foundation::Result<Vec<Win32MonitorInfo>> {
        let fallback_dpi = query_system_dpi().map_or(STANDARD_DPI, DpiInfo::dpi);
        let mut ctx = EnumContext {
            monitors: Vec::new(),
            fallback_dpi,
        };

        // SAFETY: `monitor_enum_proc` is a valid `MONITORENUMPROC` that catches panics and
        // never stores `ctx` beyond the synchronous `EnumDisplayMonitors` call. Passing `None`
        // for `hdc` and `lprcclip` enumerates all displays on the virtual desktop.
        let ok = unsafe {
            EnumDisplayMonitors(
                None,
                None,
                Some(monitor_enum_proc),
                LPARAM((&raw mut ctx) as isize),
            )
        };

        if !ok.as_bool() && ctx.monitors.is_empty() {
            return Err(from_windows_error(
                PLATFORM_CODE_MONITORS,
                "EnumDisplayMonitors",
                windows_core::Error::from_thread(),
            ));
        }

        Ok(ctx.monitors)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn win32_rect_computes_dimensions_and_handles_negative_and_inverted_bounds() {
        let left_display = Win32Rect::new(-1920, -200, 0, 880);
        assert!(left_display.is_valid());
        assert_eq!(left_display.width(), 1920);
        assert_eq!(left_display.height(), 1080);

        let inverted = Win32Rect::new(100, 100, 50, 100);
        assert!(!inverted.is_valid());
        assert_eq!(inverted.width(), 0);
        assert_eq!(inverted.height(), 0);
    }

    #[test]
    fn live_enumerate_monitors_returns_valid_primary_display() -> Result<()> {
        let monitors = enumerate_monitors()?;
        assert!(
            !monitors.is_empty(),
            "Windows host must report at least one display monitor"
        );
        assert!(
            monitors.iter().any(|m| m.is_primary),
            "at least one monitor must be marked primary"
        );
        for monitor in &monitors {
            assert_ne!(monitor.device_name, "");
            assert!(monitor.monitor_rect.is_valid());
            assert!(monitor.work_rect.is_valid());
            assert!(monitor.dpi_x >= 96);
            assert!(monitor.dpi_y >= 96);
        }
        Ok(())
    }
}
