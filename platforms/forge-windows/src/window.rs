//! Safe high-level [`WindowBuilder`] and [`AppWindow`] wrapping `forge-win32`.

use forge_foundation::{Result, WorkspaceInfo};
use forge_win32::{
    BackdropMaterial, BackdropStatus, CornerStyle, Direct2DContext, DpiInfo, FrameContent,
    FrameStats, HwndRenderer, Win32Window, WindowConfig, WindowSize, WindowVisibility,
};

use crate::probe::{PlatformProbe, WindowsEnvironment};
use crate::theme::SurfaceTheme;

/// Fluent builder for constructing a safe native Windows 11 [`AppWindow`].
#[derive(Debug, Clone)]
pub struct WindowBuilder {
    title: String,
    subtitle: String,
    size: WindowSize,
    visibility: WindowVisibility,
    theme: Option<SurfaceTheme>,
    corners: CornerStyle,
    backdrop: BackdropMaterial,
    resizable: bool,
}

impl WindowBuilder {
    /// Starts a new [`WindowBuilder`] with the given window title.
    pub fn new(title: impl Into<String>) -> Self {
        Self {
            title: title.into(),
            subtitle: String::from("Native Rust + Win32 + Direct2D / DirectWrite (ADR-004)"),
            size: WindowSize::new(960, 560),
            visibility: WindowVisibility::Visible,
            theme: None,
            corners: CornerStyle::Rounded,
            backdrop: BackdropMaterial::None,
            resizable: true,
        }
    }

    /// Sets the subtitle rendered inside the `Direct2D` status card.
    #[must_use]
    pub fn subtitle(mut self, subtitle: impl Into<String>) -> Self {
        self.subtitle = subtitle.into();
        self
    }

    /// Sets the initial client-area width and height in physical pixels.
    #[must_use]
    pub const fn size(mut self, width: u32, height: u32) -> Self {
        self.size = WindowSize::new(width, height);
        self
    }

    /// Sets the initial window visibility (`Visible` or `Hidden`).
    #[must_use]
    pub const fn visibility(mut self, visibility: WindowVisibility) -> Self {
        self.visibility = visibility;
        self
    }

    /// Overrides the surface and DWM titlebar theme instead of following the Windows
    /// system theme.
    #[must_use]
    pub const fn theme(mut self, theme: SurfaceTheme) -> Self {
        self.theme = Some(theme);
        self
    }

    /// Sets the Windows 11 DWM corner preference (`Rounded` or `Default`).
    #[must_use]
    pub const fn corners(mut self, corners: CornerStyle) -> Self {
        self.corners = corners;
        self
    }

    /// Requests a Windows 11 DWM system backdrop (`None`, `Mica`, `MicaAlt`, or `Acrylic`).
    #[must_use]
    pub const fn backdrop(mut self, material: BackdropMaterial) -> Self {
        self.backdrop = material;
        self
    }

    /// Controls whether the window border allows interactive resizing.
    #[must_use]
    pub const fn resizable(mut self, resizable: bool) -> Self {
        self.resizable = resizable;
        self
    }

    /// Creates the native Win32 window, synchronizes DWM attributes, and initializes its
    /// `Direct2D` + `DirectWrite` renderer.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`](forge_foundation::ForgeError) in
    /// [`ErrorDomain::Platform`](forge_foundation::ErrorDomain::Platform) if environment
    /// probing, window creation, or `Direct2D`/`DirectWrite` initialization fails.
    pub fn build(self) -> Result<AppWindow> {
        let environment = PlatformProbe::inspect()?;
        let surface_theme = self
            .theme
            .unwrap_or_else(|| SurfaceTheme::from_system_theme(environment.theme()));

        let config = WindowConfig {
            title: self.title.clone(),
            size: self.size,
            visibility: self.visibility,
            titlebar: surface_theme.titlebar_appearance(),
            corners: self.corners,
            backdrop: self.backdrop,
            resizable: self.resizable,
        };

        let window = Win32Window::create(&config)?;
        let d2d_context = Direct2DContext::new()?;
        let renderer = d2d_context.create_hwnd_renderer(&window)?;

        Ok(AppWindow {
            title: self.title,
            subtitle: self.subtitle,
            environment,
            theme: surface_theme,
            window,
            _d2d_context: d2d_context,
            renderer,
        })
    }
}

/// Safe, high-level Windows 11 native application window with integrated `Direct2D` and
/// `DirectWrite` rendering.
///
/// Raw Win32 handles (`HWND`) and `unsafe` calls are strictly encapsulated inside
/// `forge-win32`. Dropping [`AppWindow`] cleanly releases the `Direct2D` render target and
/// destroys the native window.
#[derive(Debug)]
pub struct AppWindow {
    title: String,
    subtitle: String,
    environment: WindowsEnvironment,
    theme: SurfaceTheme,
    // Field drop order: drop `renderer` before `window` so `ID2D1HwndRenderTarget` is
    // released prior to `DestroyWindow`.
    renderer: HwndRenderer,
    _d2d_context: Direct2DContext,
    window: Win32Window,
}

impl AppWindow {
    /// Returns the Windows 11 environment snapshot captured when the window was built.
    pub const fn environment(&self) -> &WindowsEnvironment {
        &self.environment
    }

    /// Crate-private accessor for platform adapters (such as [`crate::shell::Win32TrayIconHandle`])
    /// that bind Win32 shell resources to this window without exposing raw `HWND`s publicly.
    pub(crate) const fn raw_win32_window(&self) -> &Win32Window {
        &self.window
    }

    /// Returns the active [`SurfaceTheme`].
    pub const fn theme(&self) -> &SurfaceTheme {
        &self.theme
    }

    /// Returns whether DWM accepted the immersive dark-mode titlebar attribute.
    pub const fn dark_titlebar_applied(&self) -> bool {
        self.window.dark_titlebar_applied()
    }

    /// Returns whether DWM accepted the Windows 11 rounded-corners attribute.
    pub const fn rounded_corners_applied(&self) -> bool {
        self.window.rounded_corners_applied()
    }

    /// Returns the most recent Windows 11 DWM system backdrop status.
    pub fn backdrop_status(&self) -> BackdropStatus {
        self.window.backdrop_status()
    }

    /// Updates the Windows 11 DWM system backdrop (`DWMWA_SYSTEMBACKDROP_TYPE`), degrading
    /// gracefully to solid Fluent fill (`fallback_solid: true`) if unsupported.
    pub fn set_backdrop(&mut self, material: BackdropMaterial) -> BackdropStatus {
        let status = self.window.set_backdrop(material);
        self.window.request_redraw();
        status
    }

    /// Switches the window's active [`SurfaceTheme`] and updates the DWM titlebar chrome.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`](forge_foundation::ForgeError) in
    /// [`ErrorDomain::Platform`](forge_foundation::ErrorDomain::Platform) if updating the
    /// DWM titlebar attribute fails.
    pub fn set_theme(&mut self, theme: SurfaceTheme) -> Result<()> {
        self.window
            .set_titlebar_appearance(theme.titlebar_appearance())?;
        self.theme = theme;
        self.window.request_redraw();
        Ok(())
    }

    /// Queries the current DPI of this window.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`](forge_foundation::ForgeError) in
    /// [`ErrorDomain::Platform`](forge_foundation::ErrorDomain::Platform) if `GetDpiForWindow`
    /// fails.
    pub fn window_dpi(&self) -> Result<DpiInfo> {
        self.window.dpi()
    }

    /// Queries the current client-area size in physical pixels.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`](forge_foundation::ForgeError) in
    /// [`ErrorDomain::Platform`](forge_foundation::ErrorDomain::Platform) if `GetClientRect`
    /// fails.
    pub fn client_size(&self) -> Result<WindowSize> {
        self.window.client_size()
    }

    /// Returns the cumulative number of frames rendered by this window.
    pub const fn frames_rendered(&self) -> u64 {
        self.renderer.frames_rendered()
    }

    /// Shows the native window.
    pub fn show(&self) {
        self.window.show();
    }

    /// Hides the native window.
    pub fn hide(&self) {
        self.window.hide();
    }

    /// Resizes the window's client area, pumps the resulting `WM_SIZE` message, and
    /// resizes the `Direct2D` render target cleanly.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`](forge_foundation::ForgeError) in
    /// [`ErrorDomain::Platform`](forge_foundation::ErrorDomain::Platform) if resizing the
    /// Win32 window or `Direct2D` render target fails.
    pub fn resize(&mut self, width: u32, height: u32) -> Result<WindowSize> {
        let target = WindowSize::new(width, height);
        self.window.resize_client(target)?;
        let _ = self.window.pump_pending_messages()?;
        let observed = self
            .window
            .take_pending_resize()
            .unwrap_or(self.window.client_size()?);
        self.renderer.resize(observed)?;
        Ok(observed)
    }

    /// Processes any queued Win32 messages without blocking, synchronizing `Direct2D`
    /// render-target resize and DPI changes if observed.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`](forge_foundation::ForgeError) in
    /// [`ErrorDomain::Platform`](forge_foundation::ErrorDomain::Platform) if synchronizing
    /// the render target fails.
    pub fn pump_messages(&mut self) -> Result<usize> {
        let count = self.window.pump_pending_messages()?;
        if let Some(new_size) = self.window.take_pending_resize() {
            self.renderer.resize(new_size)?;
        }
        if let Some(new_dpi) = self.window.last_dpi_change()
            && let Ok(dpi_info) = DpiInfo::try_from_dpi(new_dpi)
        {
            self.renderer.set_dpi(dpi_info);
        }
        Ok(count)
    }

    /// Renders a complete theme-aware Fluent-inspired FORGE status frame using `Direct2D`
    /// and `DirectWrite`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`](forge_foundation::ForgeError) in
    /// [`ErrorDomain::Platform`](forge_foundation::ErrorDomain::Platform) if rendering fails.
    pub fn render_status_frame(&mut self) -> Result<FrameStats> {
        let dpi = self.window.dpi()?;
        self.renderer.set_dpi(dpi);
        let content = self.build_status_content(dpi);
        self.renderer.render_frame(self.theme.palette(), &content)
    }

    /// Runs the interactive Win32 message loop until the user closes the window,
    /// automatically handling `WM_SIZE`, `WM_DPICHANGED`, and `WM_PAINT`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`](forge_foundation::ForgeError) in
    /// [`ErrorDomain::Platform`](forge_foundation::ErrorDomain::Platform) if message
    /// retrieval, render-target resize, or frame rendering fails.
    pub fn run(&mut self) -> Result<()> {
        let title = self.title.clone();
        let subtitle = self.subtitle.clone();
        let environment = self.environment;
        let palette = *self.theme.palette();
        let theme_name = self.theme.name();
        let renderer = &mut self.renderer;

        self.window.run(|win, pending_resize| {
            if let Some(new_size) = pending_resize {
                renderer.resize(new_size)?;
            }
            let dpi = win.dpi()?;
            renderer.set_dpi(dpi);
            let content = build_frame_content(
                &title,
                &subtitle,
                &environment,
                theme_name,
                dpi,
                renderer.pixel_size(),
                renderer.frames_rendered().saturating_add(1),
            );
            let _stats = renderer.render_frame(&palette, &content)?;
            Ok(())
        })
    }

    fn build_status_content(&self, window_dpi: DpiInfo) -> FrameContent {
        build_frame_content(
            &self.title,
            &self.subtitle,
            &self.environment,
            self.theme.name(),
            window_dpi,
            self.renderer.pixel_size(),
            self.renderer.frames_rendered().saturating_add(1),
        )
    }
}

fn build_frame_content(
    title: &str,
    subtitle: &str,
    env: &WindowsEnvironment,
    theme_name: &str,
    window_dpi: DpiInfo,
    pixel_size: WindowSize,
    next_frame_number: u64,
) -> FrameContent {
    let workspace = WorkspaceInfo::current();
    let os_edition = if env.is_windows_11() {
        "Windows 11"
    } else {
        "Windows"
    };

    FrameContent {
        title: String::from(title),
        subtitle: String::from(subtitle),
        status_badge: String::from("VS-006 · DIRECT2D"),
        info_lines: vec![
            format!(
                "Platform: {} {} (target {})",
                os_edition,
                env.version(),
                workspace.primary_target()
            ),
            format!("Theme: {} (system preference: {})", theme_name, env.theme()),
            format!("DPI: window {} | system {}", window_dpi, env.system_dpi()),
            format!(
                "Surface: {}x{} px | Direct2D + DirectWrite | frame #{}",
                pixel_size.width, pixel_size.height, next_frame_number
            ),
            format!(
                "Workspace: {} v{} | Reference Runtime: {}",
                workspace.codename(),
                workspace.workspace_version(),
                workspace.reference_runtime()
            ),
        ],
        footer: String::from(
            "ADR-004: Custom Direct2D / DirectWrite Surface · Zero WinUI 3 · Zero unsafe in forge-windows",
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn app_window_end_to_end_render_resize_and_teardown() -> Result<()> {
        let _ = PlatformProbe::enable_high_dpi()?;

        let mut app = WindowBuilder::new("FORGE VS-006 Integration Test")
            .size(720, 460)
            .visibility(WindowVisibility::Hidden)
            .theme(SurfaceTheme::dark())
            .backdrop(BackdropMaterial::Mica)
            .build()?;

        assert!(app.environment().is_windows_11());
        assert!(app.window_dpi()?.dpi() >= 96);
        let initial_backdrop = app.backdrop_status();
        assert_eq!(initial_backdrop.requested, BackdropMaterial::Mica);
        assert_ne!(initial_backdrop.applied, initial_backdrop.fallback_solid);
        let acrylic = app.set_backdrop(BackdropMaterial::Acrylic);
        assert_eq!(acrylic.requested, BackdropMaterial::Acrylic);
        assert_ne!(acrylic.applied, acrylic.fallback_solid);

        let frame1 = app.render_status_frame()?;
        assert_eq!(frame1.frames_rendered, 1);
        assert_eq!(app.frames_rendered(), 1);
        assert!(frame1.pixel_width > 0);
        assert!(frame1.pixel_height > 0);

        let resized = app.resize(840, 520)?;
        assert_eq!(resized, WindowSize::new(840, 520));

        let _ = app.pump_messages()?;
        app.set_theme(SurfaceTheme::light())?;
        assert!(!app.theme().is_dark());
        let frame2 = app.render_status_frame()?;
        assert_eq!(frame2.frames_rendered, 2);
        assert_eq!(frame2.pixel_width, 840);
        assert_eq!(frame2.pixel_height, 520);

        drop(app);
        Ok(())
    }
}
