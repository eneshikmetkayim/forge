//! Safe, idiomatic Rust-native Windows 11 platform layer for **FORGE**.
//!
//! `forge-windows` sits at Layer 2 (`platforms/`) on top of `forge-win32` and
//! `forge-foundation`. It is strictly `#![forbid(unsafe_code)]` and never exposes raw
//! Win32 handles (`HWND`), COM pointers, or `windows-rs` types to downstream callers.
//!
//! # Key Types
//!
//! - [`PlatformProbe`] & [`WindowsEnvironment`]: Safe inspection of true Windows 11
//!   version/build (`RtlGetVersion`), system Light/Dark theme, and Per-Monitor DPI v2.
//! - [`SurfaceTheme`]: Fluent 2–inspired Light and Dark color tokens synchronized with
//!   Windows DWM titlebar appearance.
//! - [`WindowBuilder`] & [`AppWindow`]: Safe native Windows 11 window backed by our
//!   custom `Direct2D` + `DirectWrite` renderer (ADR-004).
//! - [`SystemClipboard`]: Safe Win32 Unicode clipboard helper.
//! - [`UiaSnapshot`] & [`UiaControlKind`]: Safe Windows UI Automation snapshot bridge.
//!
//! # Examples
//!
//! ```
//! use forge_windows::{PlatformProbe, SurfaceTheme};
//!
//! # fn main() -> forge_foundation::Result<()> {
//! let _ = PlatformProbe::enable_high_dpi()?;
//! let env = PlatformProbe::inspect()?;
//! assert!(env.version().major() >= 10);
//! assert!(env.system_dpi().dpi() >= 96);
//!
//! let surface = SurfaceTheme::from_system_theme(env.theme());
//! assert_eq!(surface.system_theme(), env.theme());
//! # Ok(())
//! # }
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod accessibility;
pub mod clipboard;
pub mod dpi;
pub mod file_dialog;
pub mod jit_mem;
pub mod paths;
pub mod probe;
pub mod surface;
pub mod theme;
pub mod window;

pub use accessibility::{
    UiaControlKind, UiaFragmentRecord, UiaSnapshot, uia_clients_are_listening, uia_control_type_id,
};
pub use clipboard::SystemClipboard;
pub use dpi::{DpiScale, MAX_VALID_DPI, MIN_CLAMPED_DPI, query_system_dpi, try_query_system_dpi};
pub use file_dialog::{
    FileDialogFilter, FileDialogKind, FileDialogResult, FileDialogService, FileDialogSpec,
    MockFileDialogService, PLATFORM_CODE_FILE_DIALOG,
};
pub use forge_win32::{
    BackdropMaterial, BackdropStatus, ColorRgba, CornerStyle, DpiInfo, DrawPrimitive, FramePalette,
    FrameStats, STANDARD_DPI, SystemTheme, SystemThemeInfo, TextAlignment, TextMetrics,
    TextStyleKind, Win32Event, Win32Key, Win32Modifiers, WindowSize, WindowVisibility,
    WindowsVersion,
};
pub use jit_mem::{
    ExecutableCodeBuffer, JIT_PAGE_SIZE, UnwindFunctionEntry, UnwindRegionSpec,
    verify_unwind_entry_registered,
};
pub use paths::{AppPaths, KnownFolder, PLATFORM_CODE_PATHS};
pub use probe::{PlatformProbe, WindowsEnvironment, query_system_theme};
pub use surface::{Direct2DSurface, DirectWriteMeasurer, SurfaceBuilder, SurfaceLoopContext};
pub use theme::SurfaceTheme;
pub use window::{AppWindow, WindowBuilder};
