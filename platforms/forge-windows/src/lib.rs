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
//! - [`ClipboardService`], [`InMemoryClipboard`], [`WindowsClipboard`], & [`SystemClipboard`]:
//!   Safe Win32 Unicode clipboard service and deterministic in-memory test double.
//! - [`MonitorWorkArea`], [`WindowPlacement`], & [`clamp_placement_to_monitors`]:
//!   Multi-monitor window placement persistence and offscreen clamping.
//! - [`TrayIconSpec`], [`ToastNotificationSpec`], & [`ShellNotificationService`]:
//!   Strongly-typed Windows 11 system tray and toast notification contracts.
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
pub mod lifecycle;
pub mod palette;
pub mod paths;
pub mod placement;
pub mod probe;
pub mod protocol;
pub mod shell;
pub mod snap_layout;
pub mod surface;
pub mod theme;
pub mod tls;
pub mod window;

pub use accessibility::{
    UiaControlKind, UiaFragmentRecord, UiaSnapshot, uia_clients_are_listening, uia_control_type_id,
};
pub use clipboard::{
    ClipboardService, DEFAULT_MAX_CLIPBOARD_BYTES, InMemoryClipboard, SystemClipboard,
    Win32ClipboardBackend, WindowsClipboard,
};
pub use dpi::{DpiScale, MAX_VALID_DPI, MIN_CLAMPED_DPI, query_system_dpi, try_query_system_dpi};
pub use file_dialog::{
    FileDialogFilter, FileDialogKind, FileDialogResult, FileDialogService, FileDialogSpec,
    MockFileDialogService, PLATFORM_CODE_FILE_DIALOG, Win32FileDialogBackend,
    probe_native_dialogs_available,
};
pub use forge_win32::{
    BackdropMaterial, BackdropStatus, ColorRgba, CornerStyle, DEFAULT_TRAY_CALLBACK_MESSAGE,
    DpiInfo, DrawPrimitive, FramePalette, FrameStats, MAX_CLIPBOARD_UTF16_BYTES,
    MAX_HANDSHAKE_BUFFER_BYTES, MAX_SNI_HOSTNAME_LEN, PLATFORM_CODE_CLIPBOARD, PLATFORM_CODE_TLS,
    STANDARD_DPI, SystemTheme, SystemThemeInfo, TRAY_BALLOON_BODY_BUF_LEN,
    TRAY_BALLOON_TITLE_BUF_LEN, TRAY_TOOLTIP_BUF_LEN, TextAlignment, TextMetrics, TextStyleKind,
    TlsClientHelloSummary, Win32Event, Win32Key, Win32Modifiers, Win32MonitorInfo, Win32Rect,
    WindowSize, WindowVisibility, WindowsVersion, decode_utf16_fixed, decode_utf16_nul,
    encode_utf16_fixed, encode_utf16_nul, inspect_tls_client_hello, validate_server_name,
};
pub use jit_mem::{
    ExecutableCodeBuffer, JIT_PAGE_SIZE, UnwindFunctionEntry, UnwindRegionSpec,
    verify_unwind_entry_registered,
};
pub use lifecycle::{
    ACTIVATION_WIRE_HEADER_LEN, ACTIVATION_WIRE_MAGIC, ACTIVATION_WIRE_VERSION, ActivationPayload,
    AppInstanceId, InstanceRole, MAX_ACTIVATION_ARGS, MAX_ACTIVATION_FRAME_BYTES,
    MAX_ACTIVATION_STRING_BYTES, MAX_APP_INSTANCE_ID_LEN, MAX_PENDING_FORWARDED_ACTIVATIONS,
    PLATFORM_CODE_LIFECYCLE, PowerAwareBudget, PowerProfile, SingleInstanceCoordinator,
};
pub use palette::{
    AdaptiveFluentPalette, RgbColor, ThemeMode, WCAG_AA_CONTRAST, WCAG_AAA_CONTRAST,
    contrast_ratio, relative_luminance,
};
pub use paths::{AppPaths, KnownFolder, PLATFORM_CODE_PATHS};
pub use placement::{
    FALLBACK_WORK_AREA_HEIGHT, FALLBACK_WORK_AREA_WIDTH, MonitorWorkArea, PLACEMENT_WIRE_VERSION,
    PLATFORM_CODE_PLACEMENT, WindowPlacement, clamp_placement_to_monitors, query_live_monitors,
};
pub use probe::{PlatformProbe, WindowsEnvironment, query_system_theme};
pub use protocol::{
    FileAssociationSpec, MAX_FILE_ASSOC_NAME_LEN, MAX_FILE_EXTENSION_LEN, MAX_PROTOCOL_SCHEME_LEN,
    PLATFORM_CODE_PROTOCOL, ProtocolRegistrationSpec, RESERVED_WINDOWS_SCHEMES,
    SHELL_INJECTION_METACHARS, render_appx_extensions_xml, validate_file_extension,
    validate_no_command_injection, validate_protocol_scheme, validate_protocol_uri,
    xml_escape as protocol_xml_escape,
};
pub use shell::{
    DismissedToast, InMemoryShellNotificationService, MAX_TOAST_ACTIONS, MAX_TRAY_TOOLTIP_UTF16,
    PLATFORM_CODE_SHELL, ShellNotificationService, ToastAction, ToastDismissReason,
    ToastNotificationSpec, ToastScenario, TrayIconSpec, TrayMenuItem, TrayWin32Mapping,
    Win32TrayIconHandle,
};
pub use snap_layout::{
    DEFAULT_SNAP_GUTTER_DIP, DEFAULT_SNAP_MIN_HEIGHT_DIP, DEFAULT_SNAP_MIN_WIDTH_DIP,
    DEFAULT_SNAP_OUTER_MARGIN_DIP, PLATFORM_CODE_SNAP_LAYOUT, SnapLayoutConfig, SnapLayoutEngine,
    SnapPreset, SnapRect,
};
pub use surface::{Direct2DSurface, DirectWriteMeasurer, SurfaceBuilder, SurfaceLoopContext};
pub use theme::SurfaceTheme;
pub use tls::{
    WindowsSchannelStatus, WindowsTlsConfig, WindowsTlsConnectionInfo, WindowsTlsStream,
    WindowsTlsVersion, probe_windows_tls,
};
pub use window::{AppWindow, WindowBuilder};
