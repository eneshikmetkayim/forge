//! Safe Windows 11 environment inspection (`PlatformProbe` and `WindowsEnvironment`).

use core::fmt;
use forge_foundation::Result;
use forge_win32::{
    DpiInfo, SystemTheme, SystemThemeInfo, WindowsVersion, enable_per_monitor_dpi_awareness_v2,
    query_system_dpi as win32_query_system_dpi, query_system_theme as win32_query_system_theme,
    query_system_theme_info, query_windows_version,
};
use serde::{Deserialize, Serialize};

use crate::dpi::DpiScale;

/// Snapshot of the host Windows 11 environment returned by [`PlatformProbe::inspect`].
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct WindowsEnvironment {
    version: WindowsVersion,
    theme: SystemTheme,
    system_dpi: DpiInfo,
}

impl WindowsEnvironment {
    /// Creates a [`WindowsEnvironment`] from explicit component values.
    pub const fn new(version: WindowsVersion, theme: SystemTheme, system_dpi: DpiInfo) -> Self {
        Self {
            version,
            theme,
            system_dpi,
        }
    }

    /// Returns the unmasked Windows OS version (`major.minor.build`).
    pub const fn version(&self) -> WindowsVersion {
        self.version
    }

    /// Returns `true` when the host OS is Windows 11 or newer (`build >= 22000`).
    pub const fn is_windows_11(&self) -> bool {
        self.version.is_windows_11()
    }

    /// Returns the active Windows user Light/Dark application theme.
    pub const fn theme(&self) -> SystemTheme {
        self.theme
    }

    /// Returns the system-wide DPI and display scale factor.
    pub const fn system_dpi(&self) -> DpiInfo {
        self.system_dpi
    }
}

impl fmt::Display for WindowsEnvironment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let os_label = if self.is_windows_11() {
            "Windows 11"
        } else {
            "Windows"
        };
        write!(
            f,
            "{os_label} ({}) | theme={} | dpi={}",
            self.version, self.theme, self.system_dpi
        )
    }
}

/// Safe entry point for inspecting Windows 11 host capabilities and activating high-DPI
/// awareness.
#[derive(Debug, Clone, Copy)]
pub struct PlatformProbe;

impl PlatformProbe {
    /// Activates Per-Monitor DPI Awareness v2 for the current process.
    ///
    /// Returns `Ok(true)` if newly enabled or `Ok(false)` if already configured.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`](forge_foundation::ForgeError) in
    /// [`ErrorDomain::Platform`](forge_foundation::ErrorDomain::Platform) if Windows
    /// rejects the DPI awareness request for an unexpected reason.
    pub fn enable_high_dpi() -> Result<bool> {
        enable_per_monitor_dpi_awareness_v2()
    }

    /// Queries the host Windows version, Light/Dark theme, and system DPI in a single
    /// [`WindowsEnvironment`] snapshot.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`](forge_foundation::ForgeError) in
    /// [`ErrorDomain::Platform`](forge_foundation::ErrorDomain::Platform) if OS version
    /// or system DPI inspection fails.
    pub fn inspect() -> Result<WindowsEnvironment> {
        let version = query_windows_version()?;
        let theme = win32_query_system_theme();
        let system_dpi = win32_query_system_dpi()?;
        Ok(WindowsEnvironment::new(version, theme, system_dpi))
    }

    /// Queries the true Windows version (`major`, `minor`, `build`).
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`](forge_foundation::ForgeError) in
    /// [`ErrorDomain::Platform`](forge_foundation::ErrorDomain::Platform) if `RtlGetVersion`
    /// fails.
    pub fn windows_version() -> Result<WindowsVersion> {
        query_windows_version()
    }

    /// Queries the active Windows Light/Dark application theme with safe fallback.
    pub fn system_theme() -> SystemTheme {
        win32_query_system_theme()
    }

    /// Queries live Windows 11 appearance preferences including app/system theme polarity,
    /// High Contrast accessibility mode, and DWM accent color.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`](forge_foundation::ForgeError) in
    /// [`ErrorDomain::Platform`](forge_foundation::ErrorDomain::Platform) if platform theme
    /// probing fails.
    pub fn system_theme_info() -> Result<SystemThemeInfo> {
        query_system_theme()
    }

    /// Queries the system-wide DPI and scale factor.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`](forge_foundation::ForgeError) in
    /// [`ErrorDomain::Platform`](forge_foundation::ErrorDomain::Platform) if Windows
    /// reports an invalid DPI.
    pub fn system_dpi() -> Result<DpiInfo> {
        win32_query_system_dpi()
    }

    /// Queries the system-wide DPI as a validated [`DpiScale`].
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`](forge_foundation::ForgeError) in
    /// [`ErrorDomain::Platform`](forge_foundation::ErrorDomain::Platform) if Windows
    /// reports an invalid DPI.
    pub fn system_dpi_scale() -> Result<DpiScale> {
        let info = win32_query_system_dpi()?;
        DpiScale::try_new(info.dpi())
    }
}

/// Queries live Windows 11 user appearance preferences (Light/Dark app & system theme,
/// High Contrast mode, and DWM accent ARGB color) cleanly without panicking.
///
/// # Errors
///
/// Returns a [`ForgeError`](forge_foundation::ForgeError) in
/// [`ErrorDomain::Platform`](forge_foundation::ErrorDomain::Platform) if platform probing
/// fails.
pub fn query_system_theme() -> Result<SystemThemeInfo> {
    query_system_theme_info()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn platform_probe_inspects_windows_11_environment() -> Result<()> {
        let _ = PlatformProbe::enable_high_dpi()?;
        let env = PlatformProbe::inspect()?;

        assert!(
            env.is_windows_11(),
            "expected Windows 11 (build >= 22000), got {}",
            env.version()
        );
        assert!(env.version().build() >= 22000);
        assert!(env.system_dpi().dpi() >= 96);
        assert!(env.system_dpi().scale_factor() >= 1.0);
        assert!(matches!(
            env.theme(),
            SystemTheme::Light | SystemTheme::Dark
        ));
        assert!(env.to_string().contains("Windows 11"));

        let theme_info = query_system_theme()?;
        assert_eq!(theme_info.app_theme(), env.theme());
        assert_eq!(PlatformProbe::system_theme_info()?, theme_info);

        let dpi_scale = PlatformProbe::system_dpi_scale()?;
        assert_eq!(dpi_scale.dpi(), env.system_dpi().dpi());
        Ok(())
    }
}
