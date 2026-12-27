//! Safe `#![forbid(unsafe_code)]` `Direct2D` display-list surface and `DirectWrite`
//! text measurer wrapping `forge-win32`.

use forge_foundation::Result;
use forge_win32::{
    BackdropMaterial, BackdropStatus, CornerStyle, Direct2DContext, DpiInfo, DrawPrimitive,
    FrameStats, HwndRenderer, SystemTheme, TextMetrics, TextStyleKind, TitlebarAppearance,
    UiaSnapshot, Win32Event, Win32Window, WindowConfig, WindowSize, WindowVisibility,
};

use crate::dpi::DpiScale;
use crate::probe::{PlatformProbe, WindowsEnvironment};

/// Safe standalone `DirectWrite` text measurer usable without creating a Win32 window.
#[derive(Debug, Clone)]
pub struct DirectWriteMeasurer {
    context: Direct2DContext,
}

impl DirectWriteMeasurer {
    /// Initializes a `DirectWrite`-backed text measurer.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`](forge_foundation::ForgeError) in
    /// [`ErrorDomain::Platform`](forge_foundation::ErrorDomain::Platform) if `Direct2D` or
    /// `DirectWrite` factory initialization fails.
    pub fn new() -> Result<Self> {
        Ok(Self {
            context: Direct2DContext::new()?,
        })
    }

    /// Measures `text` with `DirectWrite` using the Fluent 2 [`TextStyleKind`] ramp slot
    /// and `max_width` wrapping constraint in DIPs.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`](forge_foundation::ForgeError) in
    /// [`ErrorDomain::Platform`](forge_foundation::ErrorDomain::Platform) if text layout
    /// creation or metrics extraction fails.
    pub fn measure_text(
        &self,
        text: &str,
        style: TextStyleKind,
        max_width: f32,
    ) -> Result<TextMetrics> {
        self.context.measure_text(text, style, max_width)
    }
}

/// Fluent builder for constructing a safe [`Direct2DSurface`].
#[derive(Debug, Clone)]
pub struct SurfaceBuilder {
    title: String,
    size: WindowSize,
    visibility: WindowVisibility,
    titlebar_theme: Option<SystemTheme>,
    corners: CornerStyle,
    backdrop: BackdropMaterial,
    resizable: bool,
}

impl SurfaceBuilder {
    /// Creates a new [`SurfaceBuilder`] with the given native window title.
    pub fn new(title: impl Into<String>) -> Self {
        Self {
            title: title.into(),
            size: WindowSize::new(960, 640),
            visibility: WindowVisibility::Visible,
            titlebar_theme: None,
            corners: CornerStyle::Rounded,
            backdrop: BackdropMaterial::None,
            resizable: true,
        }
    }

    /// Sets the initial client-area dimensions in physical pixels.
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

    /// Sets the initial DWM titlebar light/dark theme (defaults to detected system theme).
    #[must_use]
    pub const fn titlebar_theme(mut self, theme: SystemTheme) -> Self {
        self.titlebar_theme = Some(theme);
        self
    }

    /// Sets the Windows 11 DWM corner preference.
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

    /// Controls whether the native window allows interactive resizing.
    #[must_use]
    pub const fn resizable(mut self, resizable: bool) -> Self {
        self.resizable = resizable;
        self
    }

    /// Creates the native Win32 window and binds its `Direct2D` + `DirectWrite` display-list
    /// renderer.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`](forge_foundation::ForgeError) in
    /// [`ErrorDomain::Platform`](forge_foundation::ErrorDomain::Platform) if environment
    /// probing, window creation, or `Direct2D`/`DirectWrite` initialization fails.
    pub fn build(self) -> Result<Direct2DSurface> {
        let environment = PlatformProbe::inspect()?;
        let active_theme = self.titlebar_theme.unwrap_or_else(|| environment.theme());
        let titlebar = match active_theme {
            SystemTheme::Light => TitlebarAppearance::Light,
            SystemTheme::Dark => TitlebarAppearance::Dark,
        };

        let config = WindowConfig {
            title: self.title,
            size: self.size,
            visibility: self.visibility,
            titlebar,
            corners: self.corners,
            backdrop: self.backdrop,
            resizable: self.resizable,
        };

        let window = Win32Window::create(&config)?;
        let active_dpi = window.dpi()?;
        let context = Direct2DContext::new()?;
        let renderer = context.create_hwnd_renderer(&window)?;

        Ok(Direct2DSurface {
            environment,
            active_dpi,
            renderer,
            context,
            window,
        })
    }
}

/// Safe native Windows 11 rendering surface exposing `Direct2D` display-list rendering,
/// `DirectWrite` text measurement, and Win32 pointer/keyboard/theme event delivery.
#[derive(Debug)]
pub struct Direct2DSurface {
    environment: WindowsEnvironment,
    active_dpi: DpiInfo,
    // Field drop order: drop `renderer` before `window` so `ID2D1HwndRenderTarget` is
    // released prior to `DestroyWindow`.
    renderer: HwndRenderer,
    context: Direct2DContext,
    window: Win32Window,
}

impl Direct2DSurface {
    /// Returns the Windows 11 environment snapshot captured when the surface was created.
    pub const fn environment(&self) -> &WindowsEnvironment {
        &self.environment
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

    /// Applies a Windows 11 DWM system backdrop (`DWMWA_SYSTEMBACKDROP_TYPE`), degrading
    /// gracefully to solid Fluent fill (`fallback_solid: true`) if unsupported.
    pub fn set_backdrop(&mut self, material: BackdropMaterial) -> BackdropStatus {
        let status = self.window.set_backdrop(material);
        self.window.request_redraw();
        status
    }

    /// Updates the DWM immersive dark-mode titlebar attribute (`Light` or `Dark`).
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`](forge_foundation::ForgeError) in
    /// [`ErrorDomain::Platform`](forge_foundation::ErrorDomain::Platform) if updating DWM
    /// fails.
    pub fn set_titlebar_theme(&mut self, theme: SystemTheme) -> Result<()> {
        let appearance = match theme {
            SystemTheme::Light => TitlebarAppearance::Light,
            SystemTheme::Dark => TitlebarAppearance::Dark,
        };
        self.window.set_titlebar_appearance(appearance)?;
        self.window.request_redraw();
        Ok(())
    }

    /// Queries the current DPI of this window from Windows (`GetDpiForWindow`).
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`](forge_foundation::ForgeError) in
    /// [`ErrorDomain::Platform`](forge_foundation::ErrorDomain::Platform) if `GetDpiForWindow`
    /// fails.
    pub fn window_dpi(&self) -> Result<DpiInfo> {
        self.window.dpi()
    }

    /// Returns the active [`DpiInfo`] synchronized with the `Direct2D` render target
    /// (including updates from `WM_DPICHANGED` or [`Self::set_dpi`]).
    pub const fn active_dpi(&self) -> DpiInfo {
        self.active_dpi
    }

    /// Returns the active [`DpiScale`] synchronized with this surface.
    pub const fn dpi_scale(&self) -> DpiScale {
        DpiScale::from_dpi_info(self.active_dpi)
    }

    /// Updates the surface's active DPI and synchronizes the `Direct2D` render target
    /// (`ID2D1RenderTarget::SetDpi`).
    pub fn set_dpi(&mut self, dpi: DpiInfo) {
        self.active_dpi = dpi;
        self.renderer.set_dpi(dpi);
    }

    /// Updates the surface's active DPI from a validated [`DpiScale`].
    pub fn set_dpi_scale(&mut self, scale: DpiScale) {
        self.set_dpi(scale.to_dpi_info());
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

    /// Returns the current render target size in device-independent pixels (DIPs).
    pub fn dip_size(&self) -> (f32, f32) {
        self.renderer.dip_size()
    }

    /// Returns the cumulative count of frames rendered by this surface.
    pub const fn frames_rendered(&self) -> u64 {
        self.renderer.frames_rendered()
    }

    /// Creates a cloneable [`DirectWriteMeasurer`] sharing this surface's `DirectWrite`
    /// factory.
    pub fn measurer(&self) -> DirectWriteMeasurer {
        DirectWriteMeasurer {
            context: self.context.clone(),
        }
    }

    /// Measures `text` with `DirectWrite` using `style` and `max_width` in DIPs.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`](forge_foundation::ForgeError) in
    /// [`ErrorDomain::Platform`](forge_foundation::ErrorDomain::Platform) if `DirectWrite`
    /// measurement fails.
    pub fn measure_text(
        &self,
        text: &str,
        style: TextStyleKind,
        max_width: f32,
    ) -> Result<TextMetrics> {
        self.renderer.measure_text(text, style, max_width)
    }

    /// Replays a slice of [`DrawPrimitive`] commands on the `Direct2D` render target.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`](forge_foundation::ForgeError) in
    /// [`ErrorDomain::Platform`](forge_foundation::ErrorDomain::Platform) if rendering fails.
    pub fn render_primitives(&mut self, primitives: &[DrawPrimitive]) -> Result<FrameStats> {
        self.renderer.set_dpi(self.active_dpi);
        self.renderer.render_display_list(primitives)
    }

    /// Resizes the window's client area, pumps pending Win32 messages, and resizes the
    /// `Direct2D` render target.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`](forge_foundation::ForgeError) in
    /// [`ErrorDomain::Platform`](forge_foundation::ErrorDomain::Platform) if resizing fails.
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

    /// Synchronizes any pending render-target resize or DPI updates and drains all queued
    /// [`Win32Event`]s without blocking.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`](forge_foundation::ForgeError) in
    /// [`ErrorDomain::Platform`](forge_foundation::ErrorDomain::Platform) if render-target
    /// synchronization fails.
    pub fn poll_events(&mut self) -> Result<Vec<Win32Event>> {
        let _ = self.window.pump_pending_messages()?;
        if let Some(new_size) = self.window.take_pending_resize() {
            self.renderer.resize(new_size)?;
        }
        if let Some(new_dpi) = self.window.last_dpi_change()
            && let Ok(dpi_info) = DpiInfo::try_from_dpi(new_dpi)
        {
            self.active_dpi = dpi_info;
            self.renderer.set_dpi(dpi_info);
        }
        Ok(self.window.drain_events())
    }

    /// Shows the native window.
    pub fn show(&self) {
        self.window.show();
    }

    /// Hides the native window.
    pub fn hide(&self) {
        self.window.hide();
    }

    /// Marks the client area for repaint.
    pub fn request_redraw(&self) {
        self.window.request_redraw();
    }

    /// Requests the window event loop to exit cleanly.
    pub fn request_close(&self) {
        self.window.request_close();
    }

    /// Returns `true` if a close has been requested.
    pub fn should_close(&self) -> bool {
        self.window.should_close()
    }

    /// Publishes an updated Windows UI Automation [`UiaSnapshot`] served on `WM_GETOBJECT`.
    pub fn update_uia_snapshot(&self, snapshot: UiaSnapshot) {
        self.window.update_uia_snapshot(snapshot);
    }

    /// Returns a clone of the latest Windows UI Automation [`UiaSnapshot`].
    pub fn uia_snapshot(&self) -> UiaSnapshot {
        self.window.uia_snapshot()
    }

    /// Runs the blocking Win32 event loop until the window closes, synchronizing render
    /// target resize/DPI automatically before invoking `on_events` with a safe
    /// [`SurfaceLoopContext`].
    ///
    /// # Errors
    ///
    /// Propagates any [`ForgeError`](forge_foundation::ForgeError) from Win32 message
    /// retrieval, render-target synchronization, or `on_events`.
    pub fn run_event_loop<F>(&mut self, mut on_events: F) -> Result<()>
    where
        F: FnMut(&mut SurfaceLoopContext<'_>, &[Win32Event]) -> Result<()>,
    {
        let renderer = &mut self.renderer;
        let active_dpi = &mut self.active_dpi;
        let environment = self.environment;
        self.window.run_event_loop(|win, events| {
            for event in events {
                match *event {
                    Win32Event::Resized(size) => renderer.resize(size)?,
                    Win32Event::DpiChanged(raw_dpi) => {
                        if let Ok(dpi_info) = DpiInfo::try_from_dpi(raw_dpi) {
                            *active_dpi = dpi_info;
                            renderer.set_dpi(dpi_info);
                        }
                    }
                    _ => {}
                }
            }
            let mut ctx = SurfaceLoopContext {
                environment,
                active_dpi: *active_dpi,
                renderer,
                window: win,
            };
            on_events(&mut ctx, events)
        })
    }
}

/// Safe handle passed to [`Direct2DSurface::run_event_loop`] callbacks without exposing
/// raw Win32 handles or `forge-win32` internals.
#[derive(Debug)]
pub struct SurfaceLoopContext<'a> {
    environment: WindowsEnvironment,
    active_dpi: DpiInfo,
    renderer: &'a mut HwndRenderer,
    window: &'a Win32Window,
}

impl SurfaceLoopContext<'_> {
    /// Returns the captured [`WindowsEnvironment`].
    pub const fn environment(&self) -> &WindowsEnvironment {
        &self.environment
    }

    /// Queries the live window DPI.
    ///
    /// # Errors
    ///
    /// Returns a platform [`ForgeError`](forge_foundation::ForgeError) if querying DPI fails.
    pub fn window_dpi(&self) -> Result<DpiInfo> {
        self.window.dpi()
    }

    /// Returns the active [`DpiInfo`] synchronized with the render target (including any
    /// `WM_DPICHANGED` update in the current event batch).
    pub const fn active_dpi(&self) -> DpiInfo {
        self.active_dpi
    }

    /// Returns the active [`DpiScale`] synchronized with the render target.
    pub const fn dpi_scale(&self) -> DpiScale {
        DpiScale::from_dpi_info(self.active_dpi)
    }

    /// Returns the current render target size in DIPs.
    pub fn dip_size(&self) -> (f32, f32) {
        self.renderer.dip_size()
    }

    /// Measures `text` with `DirectWrite`.
    ///
    /// # Errors
    ///
    /// Returns a platform [`ForgeError`](forge_foundation::ForgeError) if measurement fails.
    pub fn measure_text(
        &self,
        text: &str,
        style: TextStyleKind,
        max_width: f32,
    ) -> Result<TextMetrics> {
        self.renderer.measure_text(text, style, max_width)
    }

    /// Replays a slice of [`DrawPrimitive`] commands on the `Direct2D` render target.
    ///
    /// # Errors
    ///
    /// Returns a platform [`ForgeError`](forge_foundation::ForgeError) if rendering fails.
    pub fn render_primitives(&mut self, primitives: &[DrawPrimitive]) -> Result<FrameStats> {
        self.renderer.set_dpi(self.active_dpi);
        self.renderer.render_display_list(primitives)
    }

    /// Updates the native DWM titlebar light/dark appearance live.
    ///
    /// # Errors
    ///
    /// Returns a platform [`ForgeError`](forge_foundation::ForgeError) if updating DWM fails.
    pub fn set_titlebar_theme(&self, theme: SystemTheme) -> Result<()> {
        let appearance = match theme {
            SystemTheme::Light => TitlebarAppearance::Light,
            SystemTheme::Dark => TitlebarAppearance::Dark,
        };
        self.window.apply_titlebar_appearance(appearance)
    }

    /// Returns the current Windows 11 DWM system backdrop status.
    pub fn backdrop_status(&self) -> BackdropStatus {
        self.window.backdrop_status()
    }

    /// Updates the native Windows 11 DWM system backdrop live, falling back gracefully
    /// to solid Fluent fill when unsupported.
    pub fn set_backdrop(&self, material: BackdropMaterial) -> BackdropStatus {
        self.window.apply_backdrop(material)
    }

    /// Requests the message loop to exit cleanly.
    pub fn request_close(&self) {
        self.window.request_close();
    }

    /// Publishes an updated Windows UI Automation [`UiaSnapshot`] served on `WM_GETOBJECT`.
    pub fn update_uia_snapshot(&self, snapshot: UiaSnapshot) {
        self.window.update_uia_snapshot(snapshot);
    }
}

#[cfg(test)]
mod tests {
    use forge_win32::{ColorRgba, TextAlignment};

    use super::*;

    #[test]
    fn directwrite_measurer_and_surface_render_display_list() -> Result<()> {
        let measurer = DirectWriteMeasurer::new()?;
        let body = measurer.measure_text("Fluent 2 Typography", TextStyleKind::Body, 500.0)?;
        let display =
            measurer.measure_text("Fluent 2 Typography", TextStyleKind::Display, 500.0)?;
        assert!(body.width > 0.0);
        assert!(display.height > body.height);

        let mut surface = SurfaceBuilder::new("FORGE Surface Integration Test")
            .size(640, 420)
            .visibility(WindowVisibility::Hidden)
            .titlebar_theme(SystemTheme::Dark)
            .build()?;

        let primitives = vec![
            DrawPrimitive::Clear(ColorRgba::from_rgb_u8(32, 32, 32)),
            DrawPrimitive::FillRoundedRect {
                x: 20.0,
                y: 20.0,
                width: 240.0,
                height: 80.0,
                radius_x: 8.0,
                radius_y: 8.0,
                color: ColorRgba::from_rgb_u8(44, 44, 44),
            },
            DrawPrimitive::DrawText {
                x: 32.0,
                y: 36.0,
                width: 216.0,
                height: 32.0,
                text: String::from("Safe Direct2D Surface"),
                style: TextStyleKind::BodyStrong,
                color: ColorRgba::from_rgb_u8(255, 255, 255),
                align: TextAlignment::Leading,
            },
        ];

        let stats = surface.render_primitives(&primitives)?;
        assert_eq!(stats.frames_rendered, 1);

        surface.set_titlebar_theme(SystemTheme::Light)?;
        let resized = surface.resize(760, 480)?;
        assert_eq!(resized, WindowSize::new(760, 480));
        let _ = surface.poll_events()?;
        let stats2 = surface.render_primitives(&primitives)?;
        assert_eq!(stats2.frames_rendered, 2);
        Ok(())
    }
}
