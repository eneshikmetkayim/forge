//! Windows 11 OS version, Light/Dark theme, and Per-Monitor DPI v2 probes.

use core::fmt;
use serde::{Deserialize, Serialize};
use windows::Win32::Foundation::HWND;

use crate::error::{PLATFORM_CODE_OS_PROBE, from_ntstatus, from_windows_error, platform_message};

/// Standard Windows baseline DPI (100% scaling).
pub const STANDARD_DPI: u32 = 96;

/// Minimum Windows build number corresponding to Windows 11 (21H2 / 22000).
pub const WINDOWS_11_MIN_BUILD: u32 = 22000;

/// Unmasked Windows OS version reported directly by `ntdll.dll!RtlGetVersion`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct WindowsVersion {
    major: u32,
    minor: u32,
    build: u32,
}

impl WindowsVersion {
    /// Creates a [`WindowsVersion`] from its major, minor, and build numbers.
    pub const fn new(major: u32, minor: u32, build: u32) -> Self {
        Self {
            major,
            minor,
            build,
        }
    }

    /// Returns the OS major version number (e.g. `10`).
    pub const fn major(self) -> u32 {
        self.major
    }

    /// Returns the OS minor version number (e.g. `0`).
    pub const fn minor(self) -> u32 {
        self.minor
    }

    /// Returns the OS build number (e.g. `26100` on Windows 11 24H2).
    pub const fn build(self) -> u32 {
        self.build
    }

    /// Returns `true` if this version represents Windows 11 or newer (`build >= 22000`).
    pub const fn is_windows_11(self) -> bool {
        self.major > 10 || (self.major == 10 && self.build >= WINDOWS_11_MIN_BUILD)
    }
}

impl fmt::Display for WindowsVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.build)
    }
}

/// Active Windows user application theme preference (`AppsUseLightTheme`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SystemTheme {
    /// Windows Light theme (`AppsUseLightTheme != 0`).
    Light,
    /// Windows Dark theme (`AppsUseLightTheme == 0`).
    Dark,
}

impl SystemTheme {
    /// Returns `true` when the active theme is [`SystemTheme::Dark`].
    pub const fn is_dark(self) -> bool {
        matches!(self, Self::Dark)
    }

    /// Returns `true` when the active theme is [`SystemTheme::Light`].
    pub const fn is_light(self) -> bool {
        matches!(self, Self::Light)
    }

    /// Returns the canonical lowercase name (`"light"` or `"dark"`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Light => "light",
            Self::Dark => "dark",
        }
    }
}

impl fmt::Display for SystemTheme {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Complete Windows 11 user appearance preference snapshot queried from the registry
/// (`Personalize`, `DWM`) and `SystemParametersInfoW(SPI_GETHIGHCONTRAST)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SystemThemeInfo {
    /// Whether Windows applications prefer light mode (`AppsUseLightTheme != 0`).
    pub apps_use_light_theme: bool,
    /// Whether Windows shell chrome prefers light mode (`SystemUsesLightTheme != 0`).
    pub system_uses_light_theme: bool,
    /// Whether Windows High Contrast accessibility mode is enabled (`HCF_HIGHCONTRASTON`).
    pub high_contrast: bool,
    /// Windows 11 DWM accent color packed as `0xAARRGGBB`, if present in the registry.
    pub accent_argb: Option<u32>,
}

impl SystemThemeInfo {
    /// Returns the application light/dark polarity as a [`SystemTheme`].
    pub const fn app_theme(self) -> SystemTheme {
        if self.apps_use_light_theme {
            SystemTheme::Light
        } else {
            SystemTheme::Dark
        }
    }

    /// Returns the shell chrome light/dark polarity as a [`SystemTheme`].
    pub const fn system_theme(self) -> SystemTheme {
        if self.system_uses_light_theme {
            SystemTheme::Light
        } else {
            SystemTheme::Dark
        }
    }

    /// Unpacks [`Self::accent_argb`] into `(r, g, b)` 8-bit sRGB channels, if present.
    pub const fn accent_rgb(self) -> Option<(u8, u8, u8)> {
        match self.accent_argb {
            Some(argb) => {
                let r = ((argb >> 16) & 0xFF) as u8;
                let g = ((argb >> 8) & 0xFF) as u8;
                let b = (argb & 0xFF) as u8;
                Some((r, g, b))
            }
            None => None,
        }
    }
}

/// Converts a Windows DWM `AccentColor` DWORD (`0xAABBGGRR` ABGR byte order) into canonical
/// opaque `0xFFRRGGBB` ARGB byte order.
pub(crate) const fn abgr_to_argb(abgr: u32) -> u32 {
    let r = abgr & 0xFF;
    let g = (abgr >> 8) & 0xFF;
    let b = (abgr >> 16) & 0xFF;
    0xFF00_0000 | (r << 16) | (g << 8) | b
}

/// Normalizes a Windows DWM `ColorizationColor` DWORD (`0xAARRGGBB`) to opaque `0xFFRRGGBB`.
pub(crate) const fn normalize_colorization_argb(argb: u32) -> u32 {
    0xFF00_0000 | (argb & 0x00FF_FFFF)
}

/// Dots-per-inch (DPI) and corresponding display scale factor relative to 96 DPI.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct DpiInfo {
    /// Raw Windows DPI value (96 = 100%, 144 = 150%, 192 = 200%).
    pub dpi: u32,
    /// Display scale factor (`dpi / 96.0`).
    pub scale_factor: f32,
}

impl DpiInfo {
    /// Constructs a [`DpiInfo`] from a raw Windows DPI value.
    ///
    /// # Errors
    ///
    /// Returns an [`ErrorDomain::Platform`](forge_foundation::ErrorDomain::Platform) error
    /// if `dpi` is zero.
    pub fn try_from_dpi(dpi: u32) -> forge_foundation::Result<Self> {
        if dpi == 0 {
            return Err(platform_message(
                PLATFORM_CODE_OS_PROBE,
                "DpiInfo::try_from_dpi",
                "Windows reported a zero DPI value",
            ));
        }
        let dpi_u16 = u16::try_from(dpi).unwrap_or(u16::MAX);
        let scale_factor = f32::from(dpi_u16) / f32::from(96_u16);
        Ok(Self { dpi, scale_factor })
    }

    /// Returns the raw DPI value.
    pub const fn dpi(self) -> u32 {
        self.dpi
    }

    /// Returns the scale factor relative to 96 DPI (`1.0` at 96 DPI).
    pub const fn scale_factor(self) -> f32 {
        self.scale_factor
    }

    /// Returns the integer scaling percentage (e.g. `100`, `125`, `150`, `200`).
    pub const fn scale_percent(self) -> u32 {
        self.dpi.saturating_mul(100) / STANDARD_DPI
    }
}

impl fmt::Display for DpiInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} DPI ({:.2}x / {}%)",
            self.dpi,
            self.scale_factor,
            self.scale_percent()
        )
    }
}

/// Queries the true Windows version using `ntdll.dll!RtlGetVersion`.
///
/// Unlike deprecated `GetVersionExW`, `RtlGetVersion` is not subject to application
/// compatibility manifest version lying.
///
/// # Errors
///
/// Returns a [`ForgeError`](forge_foundation::ForgeError) in
/// [`ErrorDomain::Platform`](forge_foundation::ErrorDomain::Platform) if `RtlGetVersion`
/// returns a failing `NTSTATUS`.
pub fn query_windows_version() -> forge_foundation::Result<WindowsVersion> {
    ffi::rtl_get_version()
}

/// Detects the current Windows Light/Dark application theme from the registry key
/// `HKCU\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize\AppsUseLightTheme`.
///
/// Falls back safely to [`SystemTheme::Light`] if the registry value is absent or
/// inaccessible (matching Windows default behavior on fresh user profiles).
pub fn query_system_theme() -> SystemTheme {
    ffi::read_apps_use_light_theme().unwrap_or(SystemTheme::Light)
}

/// Queries live Windows 11 appearance preferences: application/system light-vs-dark mode,
/// High Contrast accessibility mode (`SPI_GETHIGHCONTRAST`), and DWM accent color
/// (`AccentColor` / `ColorizationColor`).
///
/// Uses safe fallback defaults if any optional registry key is absent and never panics.
///
/// # Errors
///
/// Currently returns `Ok` with safe fallbacks if individual registry values are absent;
/// returns [`forge_foundation::Result`] for forward compatibility with strict platform probes.
pub fn query_system_theme_info() -> forge_foundation::Result<SystemThemeInfo> {
    Ok(ffi::read_system_theme_info())
}

/// Enables Per-Monitor DPI Awareness v2 for the current process.
///
/// Returns `Ok(true)` if Per-Monitor DPI Awareness v2 was newly enabled by this call, or
/// `Ok(false)` if the process already had a DPI awareness context configured (Win32
/// returns `ERROR_ACCESS_DENIED` in that case).
///
/// # Errors
///
/// Returns a [`ForgeError`](forge_foundation::ForgeError) in
/// [`ErrorDomain::Platform`](forge_foundation::ErrorDomain::Platform) if
/// `SetProcessDpiAwarenessContext` fails for any reason other than already being set.
pub fn enable_per_monitor_dpi_awareness_v2() -> forge_foundation::Result<bool> {
    ffi::set_per_monitor_dpi_awareness_v2()
}

/// Queries the system-wide DPI via `GetDpiForSystem`.
///
/// # Errors
///
/// Returns a [`ForgeError`](forge_foundation::ForgeError) in
/// [`ErrorDomain::Platform`](forge_foundation::ErrorDomain::Platform) if Windows returns
/// a zero DPI value.
pub fn query_system_dpi() -> forge_foundation::Result<DpiInfo> {
    let dpi = ffi::get_dpi_for_system();
    DpiInfo::try_from_dpi(dpi)
}

/// Queries the effective DPI for a specific Win32 `HWND` via `GetDpiForWindow`.
///
/// # Errors
///
/// Returns a [`ForgeError`](forge_foundation::ForgeError) in
/// [`ErrorDomain::Platform`](forge_foundation::ErrorDomain::Platform) if `hwnd` is null
/// or Windows returns a zero DPI value.
pub fn query_window_dpi(hwnd: HWND) -> forge_foundation::Result<DpiInfo> {
    if hwnd.is_invalid() {
        return Err(platform_message(
            PLATFORM_CODE_OS_PROBE,
            "GetDpiForWindow",
            "cannot query DPI for an invalid HWND",
        ));
    }
    let dpi = ffi::get_dpi_for_window(hwnd);
    DpiInfo::try_from_dpi(dpi)
}

#[allow(unsafe_code)]
mod ffi {
    use core::mem::size_of;

    use windows::Wdk::System::SystemServices::RtlGetVersion;
    use windows::Win32::Foundation::{E_ACCESSDENIED, ERROR_SUCCESS, HWND};
    use windows::Win32::System::Registry::{HKEY_CURRENT_USER, RRF_RT_REG_DWORD, RegGetValueW};
    use windows::Win32::System::SystemInformation::OSVERSIONINFOW;
    use windows::Win32::UI::Accessibility::{HCF_HIGHCONTRASTON, HIGHCONTRASTW};
    use windows::Win32::UI::HiDpi::{
        DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2, GetDpiForSystem, GetDpiForWindow,
        SetProcessDpiAwarenessContext,
    };
    use windows::Win32::UI::WindowsAndMessaging::{
        SPI_GETHIGHCONTRAST, SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS, SystemParametersInfoW,
    };
    use windows_core::{PCWSTR, w};

    use super::{
        PLATFORM_CODE_OS_PROBE, SystemTheme, SystemThemeInfo, WindowsVersion, abgr_to_argb,
        from_ntstatus, from_windows_error, normalize_colorization_argb, platform_message,
    };

    pub(super) fn rtl_get_version() -> forge_foundation::Result<WindowsVersion> {
        let struct_size = u32::try_from(size_of::<OSVERSIONINFOW>()).map_err(|_| {
            platform_message(
                PLATFORM_CODE_OS_PROBE,
                "RtlGetVersion",
                "OSVERSIONINFOW size exceeded u32::MAX",
            )
        })?;

        let mut info = OSVERSIONINFOW {
            dwOSVersionInfoSize: struct_size,
            ..Default::default()
        };

        // SAFETY: `info` is a stack-allocated, properly aligned `OSVERSIONINFOW` whose
        // `dwOSVersionInfoSize` is initialized to its exact byte size. `RtlGetVersion`
        // writes only within that struct and retains no pointer after returning.
        let status = unsafe { RtlGetVersion(&raw mut info) };
        if status.is_err() {
            return Err(from_ntstatus(
                PLATFORM_CODE_OS_PROBE,
                "RtlGetVersion",
                status,
            ));
        }

        Ok(WindowsVersion::new(
            info.dwMajorVersion,
            info.dwMinorVersion,
            info.dwBuildNumber,
        ))
    }

    fn read_hkcu_dword(subkey: PCWSTR, value_name: PCWSTR) -> Option<u32> {
        let mut raw_value: u32 = 0;
        let mut data_size = u32::try_from(size_of::<u32>()).ok()?;

        // SAFETY: `raw_value` and `data_size` are valid stack locals sized for a single
        // `REG_DWORD` (`u32`). `RRF_RT_REG_DWORD` ensures `RegGetValueW` writes at most
        // 4 bytes into `raw_value` and does not retain any pointers after returning.
        let status = unsafe {
            RegGetValueW(
                HKEY_CURRENT_USER,
                subkey,
                value_name,
                RRF_RT_REG_DWORD,
                None,
                Some((&raw mut raw_value).cast()),
                Some(&raw mut data_size),
            )
        };

        if status == ERROR_SUCCESS {
            Some(raw_value)
        } else {
            None
        }
    }

    pub(super) fn read_apps_use_light_theme() -> Option<SystemTheme> {
        let raw_value = read_hkcu_dword(
            w!(r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize"),
            w!("AppsUseLightTheme"),
        )?;

        if raw_value == 0 {
            Some(SystemTheme::Dark)
        } else {
            Some(SystemTheme::Light)
        }
    }

    fn read_high_contrast() -> bool {
        let Ok(cb_size) = u32::try_from(size_of::<HIGHCONTRASTW>()) else {
            return false;
        };
        let mut hc = HIGHCONTRASTW {
            cbSize: cb_size,
            ..Default::default()
        };

        // SAFETY: `hc` is a stack-allocated, properly aligned `HIGHCONTRASTW` whose
        // `cbSize` matches its exact byte size. `SystemParametersInfoW` with
        // `SPI_GETHIGHCONTRAST` writes only into `hc` and retains no pointer after return.
        let ok = unsafe {
            SystemParametersInfoW(
                SPI_GETHIGHCONTRAST,
                cb_size,
                Some((&raw mut hc).cast()),
                SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS(0),
            )
        };

        ok.is_ok() && (hc.dwFlags & HCF_HIGHCONTRASTON).0 != 0
    }

    pub(super) fn read_system_theme_info() -> SystemThemeInfo {
        let personalize_key = w!(r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize");
        let dwm_key = w!(r"Software\Microsoft\Windows\DWM");

        let apps_use_light_theme =
            read_hkcu_dword(personalize_key, w!("AppsUseLightTheme")).is_none_or(|v| v != 0);
        let system_uses_light_theme =
            read_hkcu_dword(personalize_key, w!("SystemUsesLightTheme")).is_none_or(|v| v != 0);
        let high_contrast = read_high_contrast();

        let accent_argb = read_hkcu_dword(dwm_key, w!("AccentColor"))
            .map(abgr_to_argb)
            .or_else(|| {
                read_hkcu_dword(dwm_key, w!("ColorizationColor")).map(normalize_colorization_argb)
            });

        SystemThemeInfo {
            apps_use_light_theme,
            system_uses_light_theme,
            high_contrast,
            accent_argb,
        }
    }

    pub(super) fn set_per_monitor_dpi_awareness_v2() -> forge_foundation::Result<bool> {
        // SAFETY: `DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2` is a documented pseudo-handle
        // constant accepted by `SetProcessDpiAwarenessContext`.
        match unsafe { SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2) } {
            Ok(()) => Ok(true),
            Err(err) if err.code() == E_ACCESSDENIED => Ok(false),
            Err(err) => Err(from_windows_error(
                PLATFORM_CODE_OS_PROBE,
                "SetProcessDpiAwarenessContext",
                err,
            )),
        }
    }

    pub(super) fn get_dpi_for_system() -> u32 {
        // SAFETY: `GetDpiForSystem` takes no arguments and is safe to call from any thread.
        unsafe { GetDpiForSystem() }
    }

    pub(super) fn get_dpi_for_window(hwnd: HWND) -> u32 {
        // SAFETY: Caller verified `hwnd` is non-null; `GetDpiForWindow` returns `0` if
        // `hwnd` is no longer a valid window handle.
        unsafe { GetDpiForWindow(hwnd) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_version_probe_detects_windows_11() -> forge_foundation::Result<()> {
        let version = query_windows_version()?;
        assert!(version.major() >= 10);
        assert!(
            version.build() >= WINDOWS_11_MIN_BUILD,
            "expected Windows 11 build >= 22000, got {version}"
        );
        assert!(version.is_windows_11());
        assert_ne!(version.to_string(), "");
        Ok(())
    }

    #[test]
    fn system_theme_and_dpi_probes_return_valid_values() -> forge_foundation::Result<()> {
        let _newly_enabled = enable_per_monitor_dpi_awareness_v2()?;
        // Calling a second time must be idempotent and never fail.
        let _second_call = enable_per_monitor_dpi_awareness_v2()?;

        let theme = query_system_theme();
        assert!(theme.is_light() ^ theme.is_dark());
        assert!(matches!(theme.as_str(), "light" | "dark"));

        let dpi = query_system_dpi()?;
        assert!(dpi.dpi() >= STANDARD_DPI);
        assert!(dpi.scale_factor() >= 1.0);
        assert!(dpi.scale_percent() >= 100);
        Ok(())
    }

    #[test]
    fn dpi_info_rejects_zero() {
        let result = DpiInfo::try_from_dpi(0);
        assert!(result.is_err());
    }

    #[test]
    fn windows_11_version_threshold_logic() {
        assert!(!WindowsVersion::new(10, 0, 19045).is_windows_11());
        assert!(!WindowsVersion::new(10, 0, 20348).is_windows_11());
        assert!(WindowsVersion::new(10, 0, 22000).is_windows_11());
        assert!(WindowsVersion::new(10, 0, 26100).is_windows_11());
        assert!(WindowsVersion::new(11, 0, 1000).is_windows_11());
    }

    #[test]
    fn system_theme_info_probe_and_color_conversions() -> forge_foundation::Result<()> {
        let info = query_system_theme_info()?;
        assert_eq!(info.app_theme(), query_system_theme());
        if let Some(argb) = info.accent_argb {
            assert_eq!(argb >> 24, 0xFF, "normalized accent ARGB must be opaque");
            assert!(info.accent_rgb().is_some());
        }

        // Verify ABGR -> ARGB conversion for standard Windows 11 blue (#0078D4).
        let argb = abgr_to_argb(0xFF_D4_78_00);
        assert_eq!(argb, 0xFF_00_78_D4);
        assert_eq!(
            SystemThemeInfo {
                apps_use_light_theme: false,
                system_uses_light_theme: false,
                high_contrast: false,
                accent_argb: Some(argb),
            }
            .accent_rgb(),
            Some((0x00, 0x78, 0xD4))
        );

        // Verify ColorizationColor ARGB alpha normalization.
        assert_eq!(normalize_colorization_argb(0xC4_00_78_D4), 0xFF_00_78_D4);
        Ok(())
    }
}
