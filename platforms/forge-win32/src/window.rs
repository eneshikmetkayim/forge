//! Native Win32 window lifecycle, DWM titlebar/corner attributes, input events, and
//! message loop.

use core::cell::{Cell, RefCell};
use core::fmt;
use core::pin::Pin;
use std::collections::VecDeque;
use std::sync::{Arc, RwLock};

use serde::{Deserialize, Serialize};
use windows::Win32::Foundation::HWND;

use crate::error::{PLATFORM_CODE_WINDOW, platform_message};
use crate::probe::{DpiInfo, SystemTheme, query_system_theme, query_window_dpi};
use crate::uia::UiaSnapshot;

/// Initial visibility of a native Win32 window.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WindowVisibility {
    /// Window is created hidden (`SW_HIDE`), ideal for smoke tests and offscreen warm-up.
    Hidden,
    /// Window is shown normally (`SW_SHOWNORMAL`) upon creation.
    Visible,
}

/// DWM titlebar color theme applied via `DWMWA_USE_IMMERSIVE_DARK_MODE`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TitlebarAppearance {
    /// Light DWM titlebar chrome.
    Light,
    /// Immersive dark DWM titlebar chrome.
    Dark,
}

/// Windows 11 DWM corner preference applied via `DWMWA_WINDOW_CORNER_PREFERENCE`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CornerStyle {
    /// Let DWM select the default corner style (`DWMWCP_DEFAULT`).
    Default,
    /// Request standard Windows 11 rounded corners (`DWMWCP_ROUND`).
    Rounded,
}

/// Windows 11 system backdrop material applied via `DWMWA_SYSTEMBACKDROP_TYPE` (`38`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackdropMaterial {
    /// Solid Fluent surface without DWM translucent backdrop (`DWMSBT_NONE = 1`).
    #[default]
    None,
    /// Windows 11 Mica material (`DWMSBT_MAINWINDOW = 2`).
    Mica,
    /// Windows 11 Mica Alt (tabbed) material (`DWMSBT_TABBEDWINDOW = 4`).
    MicaAlt,
    /// Windows 11 Desktop Acrylic material (`DWMSBT_TRANSIENTWINDOW = 3`).
    Acrylic,
}

impl BackdropMaterial {
    /// Returns the canonical lowercase identifier for this backdrop material.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Mica => "mica",
            Self::MicaAlt => "mica_alt",
            Self::Acrylic => "acrylic",
        }
    }

    /// Returns the Win32 `DWM_SYSTEMBACKDROP_TYPE` integer constant for this material.
    pub const fn dwm_type_id(self) -> i32 {
        match self {
            Self::None => 1,
            Self::Mica => 2,
            Self::Acrylic => 3,
            Self::MicaAlt => 4,
        }
    }
}

impl fmt::Display for BackdropMaterial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Result of requesting a Windows 11 DWM system backdrop via `DWMWA_SYSTEMBACKDROP_TYPE`.
///
/// When the host OS build or DWM session does not support system backdrops, FORGE
/// degrades gracefully to solid Fluent surface fills (`applied: false, fallback_solid: true`)
/// without failing window creation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct BackdropStatus {
    /// Backdrop material requested on the window.
    pub requested: BackdropMaterial,
    /// `true` when `DwmSetWindowAttribute(DWMWA_SYSTEMBACKDROP_TYPE)` succeeded.
    pub applied: bool,
    /// `true` when DWM rejected or does not support the requested backdrop and the
    /// surface should fall back to solid Fluent surface fills.
    pub fallback_solid: bool,
}

impl BackdropStatus {
    /// Returns `true` when rendering should use an opaque solid Fluent surface fill.
    pub const fn uses_solid_fill(self) -> bool {
        self.fallback_solid || matches!(self.requested, BackdropMaterial::None)
    }
}

/// Client-area dimensions of a native Win32 window in physical pixels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct WindowSize {
    /// Client width in physical pixels.
    pub width: u32,
    /// Client height in physical pixels.
    pub height: u32,
}

impl WindowSize {
    /// Creates a [`WindowSize`] with the given pixel `width` and `height`.
    pub const fn new(width: u32, height: u32) -> Self {
        Self { width, height }
    }

    /// Returns `true` if either dimension is zero (e.g. minimized window).
    pub const fn is_empty(self) -> bool {
        self.width == 0 || self.height == 0
    }
}

/// Keyboard modifier state captured via `GetKeyState` during Win32 key events.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Win32Modifiers {
    /// Whether `VK_SHIFT` is held.
    pub shift: bool,
    /// Whether `VK_CONTROL` is held.
    pub ctrl: bool,
    /// Whether `VK_MENU` (Alt) is held.
    pub alt: bool,
}

/// Keyboard key translated from `WM_KEYDOWN` virtual-key codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Win32Key {
    /// `VK_BACK` key.
    Backspace,
    /// `VK_DELETE` key.
    Delete,
    /// `VK_LEFT` arrow key.
    Left,
    /// `VK_RIGHT` arrow key.
    Right,
    /// `VK_UP` arrow key.
    Up,
    /// `VK_DOWN` arrow key.
    Down,
    /// `VK_HOME` key.
    Home,
    /// `VK_END` key.
    End,
    /// `VK_TAB` key.
    Tab,
    /// `VK_RETURN` key.
    Enter,
    /// `VK_SPACE` key.
    Space,
    /// `VK_ESCAPE` key.
    Escape,
    /// Uppercase ASCII letter virtual key (`'A'..='Z'`), useful for `Ctrl+A/C/V/X` shortcuts.
    CharKey(char),
    /// Unmapped Win32 virtual-key code.
    Other(u16),
}

/// Safe, typed Win32 window, pointer, keyboard, and theme events queued by `wndproc`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Win32Event {
    /// Client-area pointer move (`WM_MOUSEMOVE`) in physical pixels.
    PointerMove {
        /// Horizontal coordinate in physical client pixels.
        x_px: i32,
        /// Vertical coordinate in physical client pixels.
        y_px: i32,
    },
    /// Primary mouse button press (`WM_LBUTTONDOWN`) in physical pixels.
    PointerDown {
        /// Horizontal coordinate in physical client pixels.
        x_px: i32,
        /// Vertical coordinate in physical client pixels.
        y_px: i32,
    },
    /// Primary mouse button release (`WM_LBUTTONUP`) in physical pixels.
    PointerUp {
        /// Horizontal coordinate in physical client pixels.
        x_px: i32,
        /// Vertical coordinate in physical client pixels.
        y_px: i32,
    },
    /// Pointer exited the client area (`WM_MOUSELEAVE`).
    PointerLeave,
    /// Vertical mouse wheel scroll (`WM_MOUSEWHEEL`) at client pixel coordinates.
    PointerWheel {
        /// Horizontal coordinate in physical client pixels.
        x_px: i32,
        /// Vertical coordinate in physical client pixels.
        y_px: i32,
        /// Signed Win32 wheel delta (multiples of `WHEEL_DELTA = 120`; positive = scroll up).
        delta: i16,
    },
    /// Key pressed (`WM_KEYDOWN`) with active modifier flags.
    KeyDown {
        /// Decoded virtual key.
        key: Win32Key,
        /// Active Shift/Ctrl/Alt modifier flags.
        modifiers: Win32Modifiers,
    },
    /// Printable character input (`WM_CHAR`).
    Char(char),
    /// Window client area resized (`WM_SIZE`).
    Resized(WindowSize),
    /// Window DPI updated (`WM_DPICHANGED`).
    DpiChanged(u32),
    /// Windows system Light/Dark preference changed (`WM_SETTINGCHANGE`).
    ThemeChanged(SystemTheme),
    /// Window client area requires repaint (`WM_PAINT`).
    RedrawRequested,
}

/// Configuration used to construct a [`Win32Window`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowConfig {
    /// Native window caption displayed in the titlebar and taskbar.
    pub title: String,
    /// Desired initial client-area size in physical pixels.
    pub size: WindowSize,
    /// Initial visibility state.
    pub visibility: WindowVisibility,
    /// Initial DWM titlebar light/dark appearance.
    pub titlebar: TitlebarAppearance,
    /// Requested Windows 11 DWM corner rounding preference.
    pub corners: CornerStyle,
    /// Requested Windows 11 DWM system backdrop material (`None`, `Mica`, `MicaAlt`, `Acrylic`).
    pub backdrop: BackdropMaterial,
    /// Whether the window includes a thick resizable border and maximize box.
    pub resizable: bool,
}

impl Default for WindowConfig {
    fn default() -> Self {
        Self {
            title: String::from("FORGE — Windows 11 Native"),
            size: WindowSize::new(960, 600),
            visibility: WindowVisibility::Visible,
            titlebar: TitlebarAppearance::Dark,
            corners: CornerStyle::Rounded,
            backdrop: BackdropMaterial::None,
            resizable: true,
        }
    }
}

/// Per-window message-loop state referenced by `wndproc` via `GWLP_USERDATA`.
///
/// Pinned inside [`Win32Window`] so its address stays fixed for the entire lifetime of
/// the underlying `HWND`. `Win32Window::drop` destroys the `HWND` and zeroes
/// `GWLP_USERDATA` before this state is deallocated.
#[derive(Debug)]
pub(crate) struct WindowState {
    close_requested: Cell<bool>,
    destroyed: Cell<bool>,
    in_message_loop: Cell<bool>,
    needs_paint: Cell<bool>,
    tracking_mouse_leave: Cell<bool>,
    pending_resize: Cell<Option<WindowSize>>,
    latest_dpi: Cell<u32>,
    last_theme: Cell<SystemTheme>,
    events: RefCell<VecDeque<Win32Event>>,
    uia_snapshot: Arc<RwLock<UiaSnapshot>>,
}

impl WindowState {
    fn new(title: &str) -> Self {
        Self {
            close_requested: Cell::new(false),
            destroyed: Cell::new(false),
            in_message_loop: Cell::new(false),
            needs_paint: Cell::new(false),
            tracking_mouse_leave: Cell::new(false),
            pending_resize: Cell::new(None),
            latest_dpi: Cell::new(0),
            last_theme: Cell::new(query_system_theme()),
            events: RefCell::new(VecDeque::new()),
            uia_snapshot: Arc::new(RwLock::new(UiaSnapshot::new(title))),
        }
    }

    fn push_event(&self, event: Win32Event) {
        if let Ok(mut queue) = self.events.try_borrow_mut() {
            queue.push_back(event);
        }
    }

    fn drain_events(&self) -> Vec<Win32Event> {
        self.events
            .try_borrow_mut()
            .map_or_default(|mut queue| queue.drain(..).collect())
    }
}

/// RAII wrapper around a native Win32 top-level window (`HWND`).
///
/// Destroying [`Win32Window`] automatically invokes `DestroyWindow` if the window has not
/// already been destroyed, detaching `GWLP_USERDATA` before dropping internal state.
#[derive(Debug)]
pub struct Win32Window {
    hwnd: HWND,
    style: u32,
    ex_style: u32,
    dark_titlebar_applied: bool,
    rounded_corners_applied: bool,
    backdrop_status: Cell<BackdropStatus>,
    state: Pin<Box<WindowState>>,
}

impl Win32Window {
    /// Registers the shared FORGE window class (once per process) and creates a native
    /// Win32 window with the requested configuration.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`](forge_foundation::ForgeError) in
    /// [`ErrorDomain::Platform`](forge_foundation::ErrorDomain::Platform) if the window
    /// dimensions are zero, class registration fails, or `CreateWindowExW` fails.
    pub fn create(config: &WindowConfig) -> forge_foundation::Result<Self> {
        if config.size.is_empty() {
            return Err(platform_message(
                PLATFORM_CODE_WINDOW,
                "Win32Window::create",
                "window client width and height must both be greater than zero",
            ));
        }

        ffi::create_window(config)
    }

    /// Returns the underlying Win32 `HWND`.
    pub const fn hwnd(&self) -> HWND {
        self.hwnd
    }

    /// Returns whether DWM accepted the initial immersive dark-mode titlebar attribute.
    pub const fn dark_titlebar_applied(&self) -> bool {
        self.dark_titlebar_applied
    }

    /// Returns whether DWM accepted the Windows 11 rounded-corners attribute.
    pub const fn rounded_corners_applied(&self) -> bool {
        self.rounded_corners_applied
    }

    /// Returns the most recent Windows 11 DWM system backdrop status.
    pub fn backdrop_status(&self) -> BackdropStatus {
        self.backdrop_status.get()
    }

    /// Applies a Windows 11 DWM system backdrop (`DWMWA_SYSTEMBACKDROP_TYPE`), degrading
    /// gracefully to solid Fluent fill (`applied: false, fallback_solid: true`) if the
    /// OS build or DWM session does not support it.
    pub fn set_backdrop(&mut self, material: BackdropMaterial) -> BackdropStatus {
        self.apply_backdrop(material)
    }

    /// Applies a Windows 11 DWM system backdrop on a live window handle without requiring
    /// mutable ownership (for use inside event-loop callbacks).
    pub fn apply_backdrop(&self, material: BackdropMaterial) -> BackdropStatus {
        let status = ffi::apply_system_backdrop(self.hwnd, material);
        self.backdrop_status.set(status);
        status
    }

    /// Updates the DWM immersive dark-mode titlebar attribute (`DWMWA_USE_IMMERSIVE_DARK_MODE`).
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`](forge_foundation::ForgeError) in
    /// [`ErrorDomain::Platform`](forge_foundation::ErrorDomain::Platform) if
    /// `DwmSetWindowAttribute` fails.
    pub fn set_titlebar_appearance(
        &mut self,
        appearance: TitlebarAppearance,
    ) -> forge_foundation::Result<()> {
        self.apply_titlebar_appearance(appearance)?;
        self.dark_titlebar_applied = true;
        Ok(())
    }

    /// Applies the DWM immersive dark-mode titlebar attribute on a live window handle
    /// without requiring mutable ownership (for use inside event-loop callbacks).
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`](forge_foundation::ForgeError) in
    /// [`ErrorDomain::Platform`](forge_foundation::ErrorDomain::Platform) if
    /// `DwmSetWindowAttribute` fails.
    pub fn apply_titlebar_appearance(
        &self,
        appearance: TitlebarAppearance,
    ) -> forge_foundation::Result<()> {
        ffi::apply_dark_titlebar(self.hwnd, matches!(appearance, TitlebarAppearance::Dark))
    }

    /// Updates the Windows 11 DWM corner preference (`DWMWA_WINDOW_CORNER_PREFERENCE`).
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`](forge_foundation::ForgeError) in
    /// [`ErrorDomain::Platform`](forge_foundation::ErrorDomain::Platform) if
    /// `DwmSetWindowAttribute` fails.
    pub fn set_corner_style(&mut self, style: CornerStyle) -> forge_foundation::Result<()> {
        ffi::apply_corner_style(self.hwnd, style)?;
        self.rounded_corners_applied = true;
        Ok(())
    }

    /// Queries the current client-area dimensions in physical pixels via `GetClientRect`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`](forge_foundation::ForgeError) in
    /// [`ErrorDomain::Platform`](forge_foundation::ErrorDomain::Platform) if
    /// `GetClientRect` fails.
    pub fn client_size(&self) -> forge_foundation::Result<WindowSize> {
        ffi::get_client_size(self.hwnd)
    }

    /// Queries the effective DPI for this window via `GetDpiForWindow`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`](forge_foundation::ForgeError) in
    /// [`ErrorDomain::Platform`](forge_foundation::ErrorDomain::Platform) if
    /// `GetDpiForWindow` returns zero.
    pub fn dpi(&self) -> forge_foundation::Result<DpiInfo> {
        query_window_dpi(self.hwnd)
    }

    /// Shows the window (`SW_SHOWNORMAL`) and triggers an initial update.
    pub fn show(&self) {
        ffi::show_window(self.hwnd, true);
    }

    /// Hides the window (`SW_HIDE`).
    pub fn hide(&self) {
        ffi::show_window(self.hwnd, false);
    }

    /// Resizes the window so its client area matches `size` in physical pixels.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`](forge_foundation::ForgeError) in
    /// [`ErrorDomain::Platform`](forge_foundation::ErrorDomain::Platform) if `size` is
    /// empty or `SetWindowPos` fails.
    pub fn resize_client(&self, size: WindowSize) -> forge_foundation::Result<()> {
        if size.is_empty() {
            return Err(platform_message(
                PLATFORM_CODE_WINDOW,
                "Win32Window::resize_client",
                "target client size must have non-zero width and height",
            ));
        }
        ffi::resize_client_area(self.hwnd, self.style, self.ex_style, size)
    }

    /// Marks the entire client area as needing repaint (`InvalidateRect`).
    pub fn request_redraw(&self) {
        self.state.needs_paint.set(true);
        ffi::invalidate_client(self.hwnd);
    }

    /// Returns `true` if a close has been requested (via `WM_CLOSE`, `WM_QUIT`, or
    /// [`Self::request_close`]).
    pub fn should_close(&self) -> bool {
        self.state.close_requested.get() || self.state.destroyed.get()
    }

    /// Programmatically requests the window's message loop to exit cleanly.
    pub fn request_close(&self) {
        self.state.close_requested.set(true);
    }

    /// Takes the most recent pending client resize observed from `WM_SIZE`, if any.
    pub fn take_pending_resize(&self) -> Option<WindowSize> {
        self.state.pending_resize.take()
    }

    /// Takes and clears the pending repaint flag observed from `WM_PAINT` or resize.
    pub fn take_needs_paint(&self) -> bool {
        self.state.needs_paint.replace(false)
    }

    /// Returns the most recent DPI reported via `WM_DPICHANGED`, if one has occurred.
    pub fn last_dpi_change(&self) -> Option<u32> {
        let dpi = self.state.latest_dpi.get();
        if dpi == 0 { None } else { Some(dpi) }
    }

    /// Drains all queued [`Win32Event`]s captured since the last call.
    pub fn drain_events(&self) -> Vec<Win32Event> {
        self.state.drain_events()
    }

    /// Publishes an updated [`UiaSnapshot`] served to Windows UI Automation clients via
    /// `WM_GETOBJECT`.
    pub fn update_uia_snapshot(&self, snapshot: UiaSnapshot) {
        if let Ok(mut guard) = self.state.uia_snapshot.write() {
            *guard = snapshot;
        }
    }

    /// Returns a clone of the latest [`UiaSnapshot`] published on this window.
    pub fn uia_snapshot(&self) -> UiaSnapshot {
        self.state
            .uia_snapshot
            .read()
            .map_or_else(|_| UiaSnapshot::new("FORGE"), |guard| guard.clone())
    }

    /// Drains all currently queued Win32 messages for this thread without blocking.
    ///
    /// Returns the number of dispatched messages.
    ///
    /// # Errors
    ///
    /// Currently infallible in normal Win32 operation; returns
    /// [`forge_foundation::Result`] for forward compatibility with platform event hooks.
    pub fn pump_pending_messages(&self) -> forge_foundation::Result<usize> {
        Ok(ffi::pump_pending_messages(&self.state))
    }

    /// Runs a blocking Win32 message loop until the window is closed, invoking `on_frame`
    /// whenever the window needs an initial draw, resize synchronization, or repaint.
    ///
    /// # Errors
    ///
    /// Propagates any [`ForgeError`](forge_foundation::ForgeError) returned by `on_frame`
    /// or `GetMessageW`.
    pub fn run<F>(&self, mut on_frame: F) -> forge_foundation::Result<()>
    where
        F: FnMut(&Self, Option<WindowSize>) -> forge_foundation::Result<()>,
    {
        // Render an initial frame immediately before blocking in `GetMessageW`.
        let initial_resize = self.take_pending_resize();
        let _ = self.take_needs_paint();
        on_frame(self, initial_resize)?;

        self.state.in_message_loop.set(true);
        let loop_result = ffi::run_message_loop(self, &mut on_frame);
        self.state.in_message_loop.set(false);
        loop_result
    }

    /// Runs a blocking Win32 message loop forwarding batched [`Win32Event`]s (pointer,
    /// keyboard, resize, DPI, live theme changes, and repaint requests) to `on_events`.
    ///
    /// # Errors
    ///
    /// Propagates any [`ForgeError`](forge_foundation::ForgeError) returned by `on_events`
    /// or `GetMessageW`.
    pub fn run_event_loop<F>(&self, mut on_events: F) -> forge_foundation::Result<()>
    where
        F: FnMut(&Self, &[Win32Event]) -> forge_foundation::Result<()>,
    {
        let mut initial = self.drain_events();
        if initial.is_empty() {
            initial.push(Win32Event::RedrawRequested);
        }
        let _ = self.take_needs_paint();
        on_events(self, &initial)?;

        self.state.in_message_loop.set(true);
        let loop_result = ffi::run_event_message_loop(self, &mut on_events);
        self.state.in_message_loop.set(false);
        loop_result
    }
}

impl Drop for Win32Window {
    fn drop(&mut self) {
        ffi::destroy_window(self.hwnd, &self.state);
    }
}

#[allow(unsafe_code)]
mod ffi {
    use core::ffi::c_void;
    use core::mem::size_of;
    use core::pin::Pin;
    use std::panic::{AssertUnwindSafe, catch_unwind};
    use std::sync::{Mutex, OnceLock};

    use windows::Win32::Foundation::{
        ERROR_CLASS_ALREADY_EXISTS, HWND, LPARAM, LRESULT, POINT, RECT, WPARAM,
    };
    use windows::Win32::Graphics::Dwm::{
        DWM_SYSTEMBACKDROP_TYPE, DWM_WINDOW_CORNER_PREFERENCE, DWMSBT_MAINWINDOW, DWMSBT_NONE,
        DWMSBT_TABBEDWINDOW, DWMSBT_TRANSIENTWINDOW, DWMWA_SYSTEMBACKDROP_TYPE,
        DWMWA_USE_IMMERSIVE_DARK_MODE, DWMWA_WINDOW_CORNER_PREFERENCE, DWMWCP_DEFAULT,
        DWMWCP_ROUND, DwmSetWindowAttribute,
    };
    use windows::Win32::Graphics::Gdi::{
        BeginPaint, EndPaint, InvalidateRect, PAINTSTRUCT, ScreenToClient, UpdateWindow,
    };
    use windows::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows::Win32::UI::HiDpi::{AdjustWindowRectExForDpi, GetDpiForWindow};
    use windows::Win32::UI::Input::KeyboardAndMouse::{
        GetKeyState, ReleaseCapture, SetCapture, TME_LEAVE, TRACKMOUSEEVENT, TrackMouseEvent,
        VK_BACK, VK_CONTROL, VK_DELETE, VK_DOWN, VK_END, VK_ESCAPE, VK_HOME, VK_LEFT, VK_MENU,
        VK_RETURN, VK_RIGHT, VK_SHIFT, VK_SPACE, VK_TAB, VK_UP,
    };
    use windows::Win32::UI::WindowsAndMessaging::{
        CREATESTRUCTW, CS_HREDRAW, CS_VREDRAW, CW_USEDEFAULT, CreateWindowExW, DefWindowProcW,
        DestroyWindow, DispatchMessageW, GWLP_USERDATA, GetClientRect, GetMessageW,
        GetWindowLongPtrW, IDC_ARROW, LoadCursorW, MSG, PM_REMOVE, PeekMessageW, PostQuitMessage,
        RegisterClassExW, SW_HIDE, SW_SHOWNORMAL, SWP_NOACTIVATE, SWP_NOMOVE, SWP_NOZORDER,
        SetWindowLongPtrW, SetWindowPos, ShowWindow, TranslateMessage, WINDOW_EX_STYLE,
        WINDOW_STYLE, WM_CHAR, WM_CLOSE, WM_DPICHANGED, WM_GETOBJECT, WM_KEYDOWN, WM_LBUTTONDOWN,
        WM_LBUTTONUP, WM_MOUSEMOVE, WM_MOUSEWHEEL, WM_NCCREATE, WM_NCDESTROY, WM_PAINT, WM_QUIT,
        WM_SETTINGCHANGE, WM_SIZE, WNDCLASSEXW, WS_CAPTION, WS_MAXIMIZEBOX, WS_MINIMIZEBOX,
        WS_OVERLAPPED, WS_OVERLAPPEDWINDOW, WS_SYSMENU,
    };
    use windows_core::{BOOL, HSTRING, PCWSTR, w};

    use super::{
        BackdropMaterial, BackdropStatus, CornerStyle, TitlebarAppearance, Win32Event, Win32Key,
        Win32Modifiers, Win32Window, WindowConfig, WindowSize, WindowState, WindowVisibility,
    };
    use crate::error::{PLATFORM_CODE_WINDOW, from_windows_error, platform_message};
    use crate::probe::{DpiInfo, STANDARD_DPI, query_system_dpi, query_system_theme};

    const WINDOW_CLASS_NAME: PCWSTR = w!("ForgeWin32WindowClass");
    const WM_MOUSELEAVE: u32 = 0x02A3;
    static REGISTERED_CLASS_ATOM: OnceLock<u16> = OnceLock::new();
    static CLASS_REGISTRATION_LOCK: Mutex<()> = Mutex::new(());

    fn unpack_signed_point(lparam: LPARAM) -> (i32, i32) {
        let raw = lparam.0.cast_unsigned();
        let low = u16::try_from(raw & 0xFFFF).unwrap_or(0);
        let high = u16::try_from((raw >> 16) & 0xFFFF).unwrap_or(0);
        let x = i32::from(i16::from_ne_bytes(low.to_ne_bytes()));
        let y = i32::from(i16::from_ne_bytes(high.to_ne_bytes()));
        (x, y)
    }

    fn current_modifiers() -> Win32Modifiers {
        // SAFETY: `GetKeyState` queries the synchronous key state of standard virtual keys
        // on the calling UI thread without dereferencing any pointers.
        unsafe {
            Win32Modifiers {
                shift: GetKeyState(i32::from(VK_SHIFT.0)) < 0,
                ctrl: GetKeyState(i32::from(VK_CONTROL.0)) < 0,
                alt: GetKeyState(i32::from(VK_MENU.0)) < 0,
            }
        }
    }

    fn decode_virtual_key(wparam: WPARAM) -> Win32Key {
        let vk = u16::try_from(wparam.0 & 0xFFFF).unwrap_or(0);
        if vk == VK_BACK.0 {
            Win32Key::Backspace
        } else if vk == VK_DELETE.0 {
            Win32Key::Delete
        } else if vk == VK_LEFT.0 {
            Win32Key::Left
        } else if vk == VK_RIGHT.0 {
            Win32Key::Right
        } else if vk == VK_UP.0 {
            Win32Key::Up
        } else if vk == VK_DOWN.0 {
            Win32Key::Down
        } else if vk == VK_HOME.0 {
            Win32Key::Home
        } else if vk == VK_END.0 {
            Win32Key::End
        } else if vk == VK_TAB.0 {
            Win32Key::Tab
        } else if vk == VK_RETURN.0 {
            Win32Key::Enter
        } else if vk == VK_SPACE.0 {
            Win32Key::Space
        } else if vk == VK_ESCAPE.0 {
            Win32Key::Escape
        } else if (0x0041..=0x005A).contains(&vk)
            && let Some(ch) = char::from_u32(u32::from(vk))
        {
            Win32Key::CharKey(ch)
        } else {
            Win32Key::Other(vk)
        }
    }

    fn unpack_wheel_delta(wparam: WPARAM) -> i16 {
        let high = u16::try_from((wparam.0 >> 16) & 0xFFFF).unwrap_or(0);
        i16::from_ne_bytes(high.to_ne_bytes())
    }

    fn is_immersive_color_set(lparam: LPARAM) -> bool {
        let ptr = lparam.0 as *const u16;
        if ptr.is_null() {
            return false;
        }
        // SAFETY: During `WM_SETTINGCHANGE`, a non-null `lparam` points to a null-terminated
        // UTF-16 setting name string (such as `"ImmersiveColorSet"`).
        let text = unsafe { PCWSTR::from_raw(ptr).to_string() };
        matches!(text, Ok(name) if name == "ImmersiveColorSet")
    }

    fn arm_mouse_leave_tracking(hwnd: HWND) {
        let cb_size = u32::try_from(size_of::<TRACKMOUSEEVENT>()).unwrap_or(0);
        let mut tme = TRACKMOUSEEVENT {
            cbSize: cb_size,
            dwFlags: TME_LEAVE,
            hwndTrack: hwnd,
            dwHoverTime: 0,
        };
        // SAFETY: `tme` is a valid stack-allocated `TRACKMOUSEEVENT` referencing our live `hwnd`.
        unsafe {
            let _ = TrackMouseEvent(&raw mut tme);
        }
    }

    fn ensure_window_class_registered() -> forge_foundation::Result<u16> {
        if let Some(&atom) = REGISTERED_CLASS_ATOM.get() {
            return Ok(atom);
        }

        let _guard = CLASS_REGISTRATION_LOCK.lock().map_err(|_| {
            platform_message(
                PLATFORM_CODE_WINDOW,
                "RegisterClassExW",
                "window class registration mutex poisoned",
            )
        })?;

        if let Some(&atom) = REGISTERED_CLASS_ATOM.get() {
            return Ok(atom);
        }

        // SAFETY: Passing `None` retrieves the `HMODULE` of the current executable image.
        let module = unsafe { GetModuleHandleW(None) }
            .map_err(|err| from_windows_error(PLATFORM_CODE_WINDOW, "GetModuleHandleW", err))?;

        // SAFETY: `IDC_ARROW` is a built-in system cursor resource identifier.
        let cursor = unsafe { LoadCursorW(None, IDC_ARROW) }
            .map_err(|err| from_windows_error(PLATFORM_CODE_WINDOW, "LoadCursorW", err))?;

        let cb_size = u32::try_from(size_of::<WNDCLASSEXW>()).map_err(|_| {
            platform_message(
                PLATFORM_CODE_WINDOW,
                "RegisterClassExW",
                "WNDCLASSEXW size exceeded u32::MAX",
            )
        })?;

        let wc = WNDCLASSEXW {
            cbSize: cb_size,
            style: CS_HREDRAW | CS_VREDRAW,
            lpfnWndProc: Some(window_proc),
            hInstance: module.into(),
            hCursor: cursor,
            lpszClassName: WINDOW_CLASS_NAME,
            ..Default::default()
        };

        // SAFETY: `wc` is fully initialized with a `'static` class name string and valid
        // `extern "system"` `window_proc`. `RegisterClassExW` returns a non-zero atom on
        // success or `0` on failure. Access is serialized by `CLASS_REGISTRATION_LOCK`.
        let atom = unsafe { RegisterClassExW(&raw const wc) };
        if atom == 0 {
            let last_err = windows_core::Error::from_thread();
            if let Some(&existing) = REGISTERED_CLASS_ATOM.get() {
                return Ok(existing);
            }
            if last_err.code() == ERROR_CLASS_ALREADY_EXISTS.to_hresult() {
                // Class was already registered in this process (idempotent success).
                let sentinel = 1u16;
                let _ = REGISTERED_CLASS_ATOM.set(sentinel);
                return Ok(sentinel);
            }
            return Err(from_windows_error(
                PLATFORM_CODE_WINDOW,
                "RegisterClassExW",
                last_err,
            ));
        }

        let _ = REGISTERED_CLASS_ATOM.set(atom);
        Ok(atom)
    }

    fn compute_outer_window_size(
        client: WindowSize,
        style: WINDOW_STYLE,
        ex_style: WINDOW_EX_STYLE,
        dpi: u32,
    ) -> forge_foundation::Result<(i32, i32)> {
        let width_i32 = i32::try_from(client.width).map_err(|_| {
            platform_message(
                PLATFORM_CODE_WINDOW,
                "AdjustWindowRectExForDpi",
                "client width exceeded i32::MAX",
            )
        })?;
        let height_i32 = i32::try_from(client.height).map_err(|_| {
            platform_message(
                PLATFORM_CODE_WINDOW,
                "AdjustWindowRectExForDpi",
                "client height exceeded i32::MAX",
            )
        })?;

        let mut rect = RECT {
            left: 0,
            top: 0,
            right: width_i32,
            bottom: height_i32,
        };

        // SAFETY: `rect` is a valid stack-allocated `RECT`. `AdjustWindowRectExForDpi`
        // adjusts `rect` in place and does not retain any pointers.
        unsafe { AdjustWindowRectExForDpi(&raw mut rect, style, false, ex_style, dpi) }.map_err(
            |err| from_windows_error(PLATFORM_CODE_WINDOW, "AdjustWindowRectExForDpi", err),
        )?;

        Ok((rect.right - rect.left, rect.bottom - rect.top))
    }

    pub(super) fn create_window(config: &WindowConfig) -> forge_foundation::Result<Win32Window> {
        let _atom = ensure_window_class_registered()?;

        // SAFETY: Passing `None` retrieves the `HMODULE` for the current process image.
        let module = unsafe { GetModuleHandleW(None) }
            .map_err(|err| from_windows_error(PLATFORM_CODE_WINDOW, "GetModuleHandleW", err))?;

        let style = if config.resizable {
            WS_OVERLAPPEDWINDOW
        } else {
            WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX | WS_MAXIMIZEBOX
        };
        let ex_style = WINDOW_EX_STYLE(0);

        let initial_dpi = query_system_dpi().map_or(STANDARD_DPI, DpiInfo::dpi);
        let (outer_w, outer_h) =
            compute_outer_window_size(config.size, style, ex_style, initial_dpi)?;

        let state = Box::pin(WindowState::new(&config.title));
        let state_ptr: *const WindowState = &raw const *state;
        let title_wide = HSTRING::from(config.title.as_str());

        // SAFETY: `WINDOW_CLASS_NAME` is a registered class in this module, `title_wide`
        // stays alive for the duration of `CreateWindowExW`, and `state_ptr` points to a
        // pinned heap allocation owned by the returned `Win32Window` (which destroys the
        // `HWND` before dropping `state`).
        let hwnd = unsafe {
            CreateWindowExW(
                ex_style,
                WINDOW_CLASS_NAME,
                &title_wide,
                style,
                CW_USEDEFAULT,
                CW_USEDEFAULT,
                outer_w,
                outer_h,
                None,
                None,
                Some(module.into()),
                Some(state_ptr.cast::<c_void>()),
            )
        }
        .map_err(|err| from_windows_error(PLATFORM_CODE_WINDOW, "CreateWindowExW", err))?;

        let dark_titlebar_applied =
            apply_dark_titlebar(hwnd, matches!(config.titlebar, TitlebarAppearance::Dark)).is_ok();
        let rounded_corners_applied = apply_corner_style(hwnd, config.corners).is_ok();
        let backdrop_status = apply_system_backdrop(hwnd, config.backdrop);

        match config.visibility {
            WindowVisibility::Visible => show_window(hwnd, true),
            WindowVisibility::Hidden => show_window(hwnd, false),
        }

        Ok(Win32Window {
            hwnd,
            style: style.0,
            ex_style: ex_style.0,
            dark_titlebar_applied,
            rounded_corners_applied,
            backdrop_status: core::cell::Cell::new(backdrop_status),
            state,
        })
    }

    pub(super) fn apply_system_backdrop(hwnd: HWND, material: BackdropMaterial) -> BackdropStatus {
        let backdrop_type: DWM_SYSTEMBACKDROP_TYPE = match material {
            BackdropMaterial::None => DWMSBT_NONE,
            BackdropMaterial::Mica => DWMSBT_MAINWINDOW,
            BackdropMaterial::Acrylic => DWMSBT_TRANSIENTWINDOW,
            BackdropMaterial::MicaAlt => DWMSBT_TABBEDWINDOW,
        };
        let Ok(size) = u32::try_from(size_of::<DWM_SYSTEMBACKDROP_TYPE>()) else {
            return BackdropStatus {
                requested: material,
                applied: false,
                fallback_solid: true,
            };
        };

        // SAFETY: `hwnd` is a valid top-level window handle and `backdrop_type` is a
        // stack-local `DWM_SYSTEMBACKDROP_TYPE` matching `DWMWA_SYSTEMBACKDROP_TYPE` (38)
        // with its exact byte size passed via `size`.
        let result = unsafe {
            DwmSetWindowAttribute(
                hwnd,
                DWMWA_SYSTEMBACKDROP_TYPE,
                (&raw const backdrop_type).cast::<c_void>(),
                size,
            )
        };

        match result {
            Ok(()) => BackdropStatus {
                requested: material,
                applied: true,
                fallback_solid: false,
            },
            Err(_) => BackdropStatus {
                requested: material,
                applied: false,
                fallback_solid: true,
            },
        }
    }

    pub(super) fn apply_dark_titlebar(hwnd: HWND, enabled: bool) -> forge_foundation::Result<()> {
        let value = BOOL::from(enabled);
        let size = u32::try_from(size_of::<BOOL>()).map_err(|_| {
            platform_message(
                PLATFORM_CODE_WINDOW,
                "DwmSetWindowAttribute(DWMWA_USE_IMMERSIVE_DARK_MODE)",
                "BOOL size exceeded u32::MAX",
            )
        })?;

        // SAFETY: `hwnd` is a valid top-level window handle and `value` is a stack-local
        // `BOOL` whose exact byte size is passed via `size`.
        unsafe {
            DwmSetWindowAttribute(
                hwnd,
                DWMWA_USE_IMMERSIVE_DARK_MODE,
                (&raw const value).cast::<c_void>(),
                size,
            )
        }
        .map_err(|err| {
            from_windows_error(
                PLATFORM_CODE_WINDOW,
                "DwmSetWindowAttribute(DWMWA_USE_IMMERSIVE_DARK_MODE)",
                err,
            )
        })
    }

    pub(super) fn apply_corner_style(
        hwnd: HWND,
        style: CornerStyle,
    ) -> forge_foundation::Result<()> {
        let preference = match style {
            CornerStyle::Default => DWMWCP_DEFAULT,
            CornerStyle::Rounded => DWMWCP_ROUND,
        };
        let size = u32::try_from(size_of::<DWM_WINDOW_CORNER_PREFERENCE>()).map_err(|_| {
            platform_message(
                PLATFORM_CODE_WINDOW,
                "DwmSetWindowAttribute(DWMWA_WINDOW_CORNER_PREFERENCE)",
                "DWM_WINDOW_CORNER_PREFERENCE size exceeded u32::MAX",
            )
        })?;

        // SAFETY: `hwnd` is a valid top-level window handle and `preference` is a stack
        // local matching `DWMWA_WINDOW_CORNER_PREFERENCE` (`DWM_WINDOW_CORNER_PREFERENCE`).
        unsafe {
            DwmSetWindowAttribute(
                hwnd,
                DWMWA_WINDOW_CORNER_PREFERENCE,
                (&raw const preference).cast::<c_void>(),
                size,
            )
        }
        .map_err(|err| {
            from_windows_error(
                PLATFORM_CODE_WINDOW,
                "DwmSetWindowAttribute(DWMWA_WINDOW_CORNER_PREFERENCE)",
                err,
            )
        })
    }

    pub(super) fn get_client_size(hwnd: HWND) -> forge_foundation::Result<WindowSize> {
        let mut rect = RECT::default();
        // SAFETY: `rect` is a valid stack-allocated `RECT` written by `GetClientRect`.
        unsafe { GetClientRect(hwnd, &raw mut rect) }
            .map_err(|err| from_windows_error(PLATFORM_CODE_WINDOW, "GetClientRect", err))?;

        let width = u32::try_from(rect.right.saturating_sub(rect.left)).unwrap_or(0);
        let height = u32::try_from(rect.bottom.saturating_sub(rect.top)).unwrap_or(0);
        Ok(WindowSize::new(width, height))
    }

    pub(super) fn show_window(hwnd: HWND, visible: bool) {
        let cmd = if visible { SW_SHOWNORMAL } else { SW_HIDE };
        // SAFETY: `hwnd` is owned by `Win32Window` and remains valid while `&self` is live.
        unsafe {
            let _ = ShowWindow(hwnd, cmd);
            if visible {
                let _ = UpdateWindow(hwnd);
            }
        }
    }

    pub(super) fn resize_client_area(
        hwnd: HWND,
        raw_style: u32,
        raw_ex_style: u32,
        target_client: WindowSize,
    ) -> forge_foundation::Result<()> {
        // SAFETY: `hwnd` is a valid window owned by `Win32Window`.
        let raw_dpi = unsafe { GetDpiForWindow(hwnd) };
        let dpi = if raw_dpi == 0 { STANDARD_DPI } else { raw_dpi };

        let (outer_w, outer_h) = compute_outer_window_size(
            target_client,
            WINDOW_STYLE(raw_style),
            WINDOW_EX_STYLE(raw_ex_style),
            dpi,
        )?;

        // SAFETY: `hwnd` is a valid window owned by `Win32Window`; `SetWindowPos`
        // resizes the window synchronously and delivers `WM_SIZE` to `window_proc`.
        unsafe {
            SetWindowPos(
                hwnd,
                None,
                0,
                0,
                outer_w,
                outer_h,
                SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE,
            )
        }
        .map_err(|err| from_windows_error(PLATFORM_CODE_WINDOW, "SetWindowPos", err))
    }

    pub(super) fn invalidate_client(hwnd: HWND) {
        // SAFETY: `hwnd` is valid while `Win32Window` is alive; `None` invalidates the
        // entire client area without erasing background (Direct2D paints the full frame).
        unsafe {
            let _ = InvalidateRect(Some(hwnd), None, false);
        }
    }

    pub(super) fn pump_pending_messages(state: &Pin<Box<WindowState>>) -> usize {
        let mut count = 0_usize;
        let mut msg = MSG::default();
        loop {
            // SAFETY: `msg` is a valid stack-allocated `MSG`; `PeekMessageW` with
            // `PM_REMOVE` removes the next queued thread message without blocking.
            let has_msg = unsafe { PeekMessageW(&raw mut msg, None, 0, 0, PM_REMOVE) }.as_bool();
            if !has_msg {
                break;
            }
            if msg.message == WM_QUIT {
                state.close_requested.set(true);
                break;
            }
            // SAFETY: `msg` was populated by `PeekMessageW` and is dispatched on the
            // owning UI thread.
            unsafe {
                let _ = TranslateMessage(&raw const msg);
                let _ = DispatchMessageW(&raw const msg);
            }
            count = count.saturating_add(1);
        }
        count
    }

    pub(super) fn run_message_loop<F>(
        window: &Win32Window,
        on_frame: &mut F,
    ) -> forge_foundation::Result<()>
    where
        F: FnMut(&Win32Window, Option<WindowSize>) -> forge_foundation::Result<()>,
    {
        let mut msg = MSG::default();
        while !window.should_close() {
            // SAFETY: `msg` is a valid stack-allocated `MSG` struct. `GetMessageW` blocks
            // until a message arrives, returning `> 0` for normal messages, `0` for
            // `WM_QUIT`, and `-1` on error.
            let result = unsafe { GetMessageW(&raw mut msg, None, 0, 0) };
            if result.0 == -1 {
                return Err(from_windows_error(
                    PLATFORM_CODE_WINDOW,
                    "GetMessageW",
                    windows_core::Error::from_thread(),
                ));
            }
            if result.0 == 0 {
                window.state.close_requested.set(true);
                break;
            }

            // SAFETY: `msg` was populated by `GetMessageW` on this UI thread.
            unsafe {
                let _ = TranslateMessage(&raw const msg);
                let _ = DispatchMessageW(&raw const msg);
            }

            let pending_resize = window.take_pending_resize();
            let needs_paint = window.take_needs_paint();
            if !window.should_close() && (pending_resize.is_some() || needs_paint) {
                on_frame(window, pending_resize)?;
            }
        }
        Ok(())
    }

    pub(super) fn run_event_message_loop<F>(
        window: &Win32Window,
        on_events: &mut F,
    ) -> forge_foundation::Result<()>
    where
        F: FnMut(&Win32Window, &[Win32Event]) -> forge_foundation::Result<()>,
    {
        let mut msg = MSG::default();
        while !window.should_close() {
            // SAFETY: `msg` is a valid stack-allocated `MSG` struct.
            let result = unsafe { GetMessageW(&raw mut msg, None, 0, 0) };
            if result.0 == -1 {
                return Err(from_windows_error(
                    PLATFORM_CODE_WINDOW,
                    "GetMessageW",
                    windows_core::Error::from_thread(),
                ));
            }
            if result.0 == 0 {
                window.state.close_requested.set(true);
                break;
            }

            // SAFETY: `msg` was populated by `GetMessageW` on this UI thread.
            unsafe {
                let _ = TranslateMessage(&raw const msg);
                let _ = DispatchMessageW(&raw const msg);
            }

            let _ = pump_pending_messages(&window.state);
            let mut batch = window.drain_events();
            let needs_paint = window.take_needs_paint();
            if needs_paint && !batch.contains(&Win32Event::RedrawRequested) {
                batch.push(Win32Event::RedrawRequested);
            }
            if !window.should_close() && !batch.is_empty() {
                on_events(window, &batch)?;
            }
        }
        Ok(())
    }

    pub(super) fn destroy_window(hwnd: HWND, state: &Pin<Box<WindowState>>) {
        if !state.destroyed.get() && !hwnd.is_invalid() {
            // SAFETY: Clearing `GWLP_USERDATA` before destroying ensures `window_proc`
            // never dereferences `state` during or after teardown.
            unsafe {
                let _ = SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
                let _ = DestroyWindow(hwnd);
            }
            state.destroyed.set(true);
        }
    }

    fn state_from_hwnd<'a>(hwnd: HWND) -> Option<&'a WindowState> {
        // SAFETY: `GWLP_USERDATA` is either `0` or the pinned `WindowState` pointer stored
        // during `WM_NCCREATE` and cleared before `WindowState` is dropped.
        let ptr = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) } as *const WindowState;
        if ptr.is_null() {
            None
        } else {
            // SAFETY: `ptr` is non-null, properly aligned, and points to a live pinned
            // `WindowState` owned by the `Win32Window` on this thread.
            Some(unsafe { &*ptr })
        }
    }

    extern "system" fn window_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        let handled = catch_unwind(AssertUnwindSafe(|| {
            handle_window_message(hwnd, msg, wparam, lparam)
        }));

        match handled {
            Ok(result) => result,
            Err(_) => {
                // SAFETY: Fallback to `DefWindowProcW` so a panic never unwinds across
                // the `extern "system"` Win32 ABI boundary.
                unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
            }
        }
    }

    fn handle_input_message(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> Option<LRESULT> {
        match msg {
            WM_MOUSEMOVE => {
                if let Some(state) = state_from_hwnd(hwnd) {
                    if !state.tracking_mouse_leave.get() {
                        arm_mouse_leave_tracking(hwnd);
                        state.tracking_mouse_leave.set(true);
                    }
                    let (x_px, y_px) = unpack_signed_point(lparam);
                    state.push_event(Win32Event::PointerMove { x_px, y_px });
                }
                Some(LRESULT(0))
            }
            WM_MOUSELEAVE => {
                if let Some(state) = state_from_hwnd(hwnd) {
                    state.tracking_mouse_leave.set(false);
                    state.push_event(Win32Event::PointerLeave);
                }
                Some(LRESULT(0))
            }
            WM_LBUTTONDOWN => {
                // SAFETY: Captures mouse release even if pointer drags outside the window.
                unsafe {
                    let _ = SetCapture(hwnd);
                }
                if let Some(state) = state_from_hwnd(hwnd) {
                    let (x_px, y_px) = unpack_signed_point(lparam);
                    state.push_event(Win32Event::PointerDown { x_px, y_px });
                }
                Some(LRESULT(0))
            }
            WM_LBUTTONUP => {
                // SAFETY: Releases capture previously acquired in `WM_LBUTTONDOWN`.
                unsafe {
                    let _ = ReleaseCapture();
                }
                if let Some(state) = state_from_hwnd(hwnd) {
                    let (x_px, y_px) = unpack_signed_point(lparam);
                    state.push_event(Win32Event::PointerUp { x_px, y_px });
                }
                Some(LRESULT(0))
            }
            WM_MOUSEWHEEL => {
                if let Some(state) = state_from_hwnd(hwnd) {
                    let (screen_x, screen_y) = unpack_signed_point(lparam);
                    let mut pt = POINT {
                        x: screen_x,
                        y: screen_y,
                    };
                    // SAFETY: `hwnd` is a valid window handle and `pt` is a stack-local `POINT`.
                    unsafe {
                        let _ = ScreenToClient(hwnd, &raw mut pt);
                    }
                    let delta = unpack_wheel_delta(wparam);
                    state.push_event(Win32Event::PointerWheel {
                        x_px: pt.x,
                        y_px: pt.y,
                        delta,
                    });
                }
                Some(LRESULT(0))
            }
            WM_KEYDOWN => {
                if let Some(state) = state_from_hwnd(hwnd) {
                    state.push_event(Win32Event::KeyDown {
                        key: decode_virtual_key(wparam),
                        modifiers: current_modifiers(),
                    });
                }
                Some(LRESULT(0))
            }
            WM_CHAR => {
                if let Some(state) = state_from_hwnd(hwnd) {
                    let code_unit = u32::try_from(wparam.0 & 0xFFFF).unwrap_or(0);
                    if let Some(ch) = char::from_u32(code_unit)
                        && !ch.is_control()
                    {
                        state.push_event(Win32Event::Char(ch));
                    }
                }
                Some(LRESULT(0))
            }
            _ => None,
        }
    }

    fn handle_dpi_changed(hwnd: HWND, wparam: WPARAM, lparam: LPARAM) {
        if let Some(state) = state_from_hwnd(hwnd) {
            let new_dpi = u32::try_from(wparam.0 & 0xFFFF).unwrap_or(STANDARD_DPI);
            state.latest_dpi.set(new_dpi);
            state.needs_paint.set(true);
            state.push_event(Win32Event::DpiChanged(new_dpi));
        }
        let suggested_rect = lparam.0 as *const RECT;
        if !suggested_rect.is_null() {
            // SAFETY: During `WM_DPICHANGED`, Windows passes a pointer to the
            // suggested new window `RECT` in `lparam`.
            let rect = unsafe { *suggested_rect };
            // SAFETY: Apply the Windows-suggested DPI bounds to `hwnd`.
            unsafe {
                let _ = SetWindowPos(
                    hwnd,
                    None,
                    rect.left,
                    rect.top,
                    rect.right - rect.left,
                    rect.bottom - rect.top,
                    SWP_NOZORDER | SWP_NOACTIVATE,
                );
            }
        }
    }

    fn handle_window_message(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
        if let Some(result) = handle_input_message(hwnd, msg, wparam, lparam) {
            return result;
        }
        match msg {
            WM_NCCREATE => {
                let create_struct = lparam.0 as *const CREATESTRUCTW;
                if !create_struct.is_null() {
                    // SAFETY: During `WM_NCCREATE`, Win32 passes a valid `CREATESTRUCTW`
                    // pointer in `lparam` whose `lpCreateParams` holds our pinned
                    // `WindowState` pointer.
                    let user_data = unsafe { (*create_struct).lpCreateParams as isize };
                    // SAFETY: Storing the pinned pointer in `GWLP_USERDATA` associates
                    // `WindowState` with `hwnd` until `WM_NCDESTROY` or `Drop`.
                    unsafe {
                        let _ = SetWindowLongPtrW(hwnd, GWLP_USERDATA, user_data);
                    }
                }
                // SAFETY: Forward `WM_NCCREATE` to `DefWindowProcW` to complete creation.
                unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
            }
            WM_SETTINGCHANGE => {
                if let Some(state) = state_from_hwnd(hwnd) {
                    let current_theme = query_system_theme();
                    if is_immersive_color_set(lparam) || current_theme != state.last_theme.get() {
                        state.last_theme.set(current_theme);
                        state.needs_paint.set(true);
                        state.push_event(Win32Event::ThemeChanged(current_theme));
                    }
                }
                // SAFETY: Allow `DefWindowProcW` to process standard setting changes.
                unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
            }
            WM_SIZE => {
                if let Some(state) = state_from_hwnd(hwnd) {
                    let raw = lparam.0.cast_unsigned();
                    let width = u32::try_from(raw & 0xFFFF).unwrap_or(0);
                    let height = u32::try_from((raw >> 16) & 0xFFFF).unwrap_or(0);
                    let size = WindowSize::new(width, height);
                    state.pending_resize.set(Some(size));
                    state.needs_paint.set(true);
                    state.push_event(Win32Event::Resized(size));
                }
                LRESULT(0)
            }
            WM_DPICHANGED => {
                handle_dpi_changed(hwnd, wparam, lparam);
                LRESULT(0)
            }
            WM_PAINT => {
                let mut ps = PAINTSTRUCT::default();
                // SAFETY: `BeginPaint` / `EndPaint` validate the dirty client region so
                // Windows does not re-issue `WM_PAINT` continuously.
                unsafe {
                    let _hdc = BeginPaint(hwnd, &raw mut ps);
                    let _ = EndPaint(hwnd, &raw const ps);
                }
                if let Some(state) = state_from_hwnd(hwnd) {
                    state.needs_paint.set(true);
                    state.push_event(Win32Event::RedrawRequested);
                }
                LRESULT(0)
            }
            WM_CLOSE => {
                if let Some(state) = state_from_hwnd(hwnd) {
                    state.close_requested.set(true);
                    if state.in_message_loop.get() {
                        // SAFETY: Wakes the active `GetMessageW` loop on this thread.
                        unsafe { PostQuitMessage(0) };
                    }
                }
                LRESULT(0)
            }
            WM_GETOBJECT => {
                if let Some(state) = state_from_hwnd(hwnd)
                    && let Some(lres) =
                        crate::uia::handle_wm_getobject(hwnd, wparam, lparam, &state.uia_snapshot)
                {
                    return lres;
                }
                // SAFETY: Forward non-UIA `WM_GETOBJECT` requests to `DefWindowProcW`.
                unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
            }
            WM_NCDESTROY => {
                if let Some(state) = state_from_hwnd(hwnd) {
                    state.destroyed.set(true);
                }
                // SAFETY: Detach `GWLP_USERDATA` on final window destruction.
                unsafe {
                    let _ = SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
                    DefWindowProcW(hwnd, msg, wparam, lparam)
                }
            }
            _ => {
                // SAFETY: All unhandled messages are forwarded to `DefWindowProcW`.
                unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn create_resize_pump_and_drop_hidden_window() -> forge_foundation::Result<()> {
        let config = WindowConfig {
            title: String::from("FORGE Win32 Lifecycle Test"),
            size: WindowSize::new(640, 400),
            visibility: WindowVisibility::Hidden,
            titlebar: TitlebarAppearance::Dark,
            corners: CornerStyle::Rounded,
            backdrop: BackdropMaterial::Mica,
            resizable: true,
        };

        let mut window = Win32Window::create(&config)?;
        assert!(!window.hwnd().is_invalid());

        let initial_backdrop = window.backdrop_status();
        assert_eq!(initial_backdrop.requested, BackdropMaterial::Mica);
        assert_ne!(initial_backdrop.applied, initial_backdrop.fallback_solid);

        let acrylic = window.set_backdrop(BackdropMaterial::Acrylic);
        assert_eq!(acrylic.requested, BackdropMaterial::Acrylic);
        assert_ne!(acrylic.applied, acrylic.fallback_solid);
        let mica_alt = window.set_backdrop(BackdropMaterial::MicaAlt);
        assert_eq!(mica_alt.requested, BackdropMaterial::MicaAlt);
        assert_ne!(mica_alt.applied, mica_alt.fallback_solid);
        let solid = window.set_backdrop(BackdropMaterial::None);
        assert_eq!(solid.requested, BackdropMaterial::None);
        assert!(solid.uses_solid_fill());

        let initial = window.client_size()?;
        assert!(initial.width > 0);
        assert!(initial.height > 0);

        let dpi = window.dpi()?;
        assert!(dpi.dpi() >= 96);

        window.resize_client(WindowSize::new(800, 500))?;
        let _dispatched = window.pump_pending_messages()?;

        let resized = window.client_size()?;
        assert_eq!(resized.width, 800);
        assert_eq!(resized.height, 500);

        let pending = window.take_pending_resize();
        assert_eq!(pending, Some(WindowSize::new(800, 500)));

        let events = window.drain_events();
        assert!(
            events.contains(&Win32Event::Resized(WindowSize::new(800, 500))),
            "expected Resized event in queue: {events:?}"
        );

        window.request_close();
        assert!(window.should_close());
        drop(window);
        Ok(())
    }

    #[test]
    fn zero_window_size_is_rejected() {
        let config = WindowConfig {
            size: WindowSize::new(0, 400),
            ..WindowConfig::default()
        };
        assert!(Win32Window::create(&config).is_err());
    }

    #[test]
    fn concurrent_window_class_registration_is_thread_safe() -> forge_foundation::Result<()> {
        use std::sync::{Arc, Barrier};
        use std::thread;

        const THREAD_COUNT: usize = 8;
        let barrier = Arc::new(Barrier::new(THREAD_COUNT));
        let mut handles = Vec::with_capacity(THREAD_COUNT);

        for idx in 0..THREAD_COUNT {
            let b = Arc::clone(&barrier);
            handles.push(thread::spawn(move || -> forge_foundation::Result<()> {
                b.wait();
                let config = WindowConfig {
                    title: format!("FORGE Concurrent Window {idx}"),
                    size: WindowSize::new(320, 200),
                    visibility: WindowVisibility::Hidden,
                    titlebar: TitlebarAppearance::Dark,
                    corners: CornerStyle::Rounded,
                    backdrop: BackdropMaterial::None,
                    resizable: false,
                };
                let win = Win32Window::create(&config)?;
                assert!(!win.hwnd().is_invalid());
                drop(win);
                Ok(())
            }));
        }

        for handle in handles {
            let res = handle.join().map_err(|_| {
                platform_message(
                    PLATFORM_CODE_WINDOW,
                    "concurrent_window_class_registration_is_thread_safe",
                    "worker thread panicked",
                )
            })?;
            res?;
        }

        Ok(())
    }
}
