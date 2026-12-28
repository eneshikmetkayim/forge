//! Low-level Windows 11 FFI, Win32 windowing, DWM, `Direct2D`/`DirectWrite`, clipboard,
//! and Windows UI Automation isolation.
//!
//! `forge-win32` sits at Layer 2 (`platforms/`) of the FORGE dependency graph. It is the
//! sole boundary permitted to invoke `unsafe` Win32, COM, DWM, `Direct2D`, `DirectWrite`,
//! clipboard, and UI Automation APIs via `windows-rs` (`0.101.x`) per ADR-004.
//!
//! Higher-level crates—including `forge-windows` and desktop applications—consume safe,
//! idiomatic Rust wrappers that never expose raw Win32 handles or require `unsafe`.
//!
//! # Examples
//!
//! ```
//! use forge_win32::{query_system_dpi, query_system_theme, query_windows_version};
//!
//! # fn main() -> forge_foundation::Result<()> {
//! let version = query_windows_version()?;
//! assert!(version.major() >= 10);
//! let _theme = query_system_theme();
//! let dpi = query_system_dpi()?;
//! assert!(dpi.dpi() >= 96);
//! # Ok(())
//! # }
//! ```

#![deny(missing_docs)]

pub mod clipboard;
pub mod direct2d;
pub mod error;
pub mod file_dialog;
pub mod jit_mem;
pub mod monitors;
pub mod probe;
pub mod tls;
pub mod tray;
pub mod uia;
pub mod window;

pub use clipboard::{
    MAX_CLIPBOARD_UTF16_BYTES, clipboard_clear, clipboard_get_text, clipboard_has_unicode_text,
    clipboard_sequence_number, clipboard_set_text, decode_utf16_nul, encode_utf16_nul,
    read_clipboard_text, write_clipboard_text,
};
pub use direct2d::{
    ColorRgba, Direct2DContext, DrawPrimitive, FrameContent, FramePalette, FrameStats,
    HwndRenderer, TextAlignment, TextMetrics, TextStyleKind,
};
pub use error::{
    PLATFORM_CODE_ACCESSIBILITY, PLATFORM_CODE_CLIPBOARD, PLATFORM_CODE_DIRECT2D,
    PLATFORM_CODE_FILE_DIALOG, PLATFORM_CODE_JIT_MEM, PLATFORM_CODE_MONITORS,
    PLATFORM_CODE_OS_PROBE, PLATFORM_CODE_TLS, PLATFORM_CODE_TRAY, PLATFORM_CODE_WINDOW,
    from_hresult, from_ntstatus, from_win32_error, from_windows_error,
};
pub use file_dialog::{
    Win32FileDialogKind, Win32FileDialogResult, Win32FileDialogSpec, Win32FileFilter,
    probe_com_file_dialog_available, show_file_dialog, show_open_dialog, show_save_dialog,
};
pub use jit_mem::{
    ExecutableCodeRegion, JIT_PAGE_SIZE, UnwindFunctionSpec, UnwindRegistrationSpec,
    WritableCodeBuffer, lookup_registered_function,
};
pub use monitors::{Win32MonitorInfo, Win32Rect, enumerate_monitors};
pub use probe::{
    DpiInfo, STANDARD_DPI, SystemTheme, SystemThemeInfo, WindowsVersion,
    enable_per_monitor_dpi_awareness_v2, query_system_dpi, query_system_theme,
    query_system_theme_info, query_window_dpi, query_windows_version,
};
pub use tls::{
    MAX_HANDSHAKE_BUFFER_BYTES, MAX_SNI_HOSTNAME_LEN, TlsClientHelloSummary, Win32SchannelProbe,
    Win32TlsConfig, Win32TlsConnectionInfo, Win32TlsStream, Win32TlsVersion,
    inspect_tls_client_hello, probe_schannel_available, validate_server_name,
};
pub use tray::{
    DEFAULT_TRAY_CALLBACK_MESSAGE, TRAY_BALLOON_BODY_BUF_LEN, TRAY_BALLOON_TITLE_BUF_LEN,
    TRAY_TOOLTIP_BUF_LEN, Win32TrayIcon, decode_utf16_fixed, encode_utf16_fixed,
};
pub use uia::{
    UiaControlKind, UiaFragmentRecord, UiaSnapshot, uia_clients_are_listening, uia_control_type_id,
};
pub use window::{
    BackdropMaterial, BackdropStatus, CornerStyle, TitlebarAppearance, Win32Event, Win32Key,
    Win32Modifiers, Win32Window, WindowConfig, WindowSize, WindowVisibility,
};
