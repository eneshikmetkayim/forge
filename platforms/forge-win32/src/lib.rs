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
pub mod jit_mem;
pub mod probe;
pub mod uia;
pub mod window;

pub use clipboard::{read_clipboard_text, write_clipboard_text};
pub use direct2d::{
    ColorRgba, Direct2DContext, DrawPrimitive, FrameContent, FramePalette, FrameStats,
    HwndRenderer, TextAlignment, TextMetrics, TextStyleKind,
};
pub use error::{
    PLATFORM_CODE_ACCESSIBILITY, PLATFORM_CODE_CLIPBOARD, PLATFORM_CODE_DIRECT2D,
    PLATFORM_CODE_JIT_MEM, PLATFORM_CODE_OS_PROBE, PLATFORM_CODE_WINDOW, from_hresult,
    from_ntstatus, from_win32_error, from_windows_error,
};
pub use jit_mem::{
    ExecutableCodeRegion, JIT_PAGE_SIZE, UnwindFunctionSpec, UnwindRegistrationSpec,
    WritableCodeBuffer, lookup_registered_function,
};
pub use probe::{
    DpiInfo, STANDARD_DPI, SystemTheme, SystemThemeInfo, WindowsVersion,
    enable_per_monitor_dpi_awareness_v2, query_system_dpi, query_system_theme,
    query_system_theme_info, query_window_dpi, query_windows_version,
};
pub use uia::{
    UiaControlKind, UiaFragmentRecord, UiaSnapshot, uia_clients_are_listening, uia_control_type_id,
};
pub use window::{
    BackdropMaterial, BackdropStatus, CornerStyle, TitlebarAppearance, Win32Event, Win32Key,
    Win32Modifiers, Win32Window, WindowConfig, WindowSize, WindowVisibility,
};
