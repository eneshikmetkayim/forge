//! Error mapping between `windows-rs` (`HRESULT`, `WIN32_ERROR`, `NTSTATUS`) and
//! [`forge_foundation::ForgeError`].

use forge_foundation::{ErrorCode, ErrorDomain, ForgeError};
use windows::Win32::Foundation::{NTSTATUS, WIN32_ERROR};
use windows_core::HRESULT;

/// Platform error number for OS version, registry, and DPI probe failures.
pub const PLATFORM_CODE_OS_PROBE: u16 = 10;
/// Platform error number for Win32 windowing, DWM, and message-loop failures.
pub const PLATFORM_CODE_WINDOW: u16 = 20;
/// Platform error number for `Direct2D` and `DirectWrite` rendering failures.
pub const PLATFORM_CODE_DIRECT2D: u16 = 30;
/// Platform error number for Win32 clipboard operations.
pub const PLATFORM_CODE_CLIPBOARD: u16 = 40;
/// Platform error number for Windows UI Automation provider operations.
pub const PLATFORM_CODE_ACCESSIBILITY: u16 = 50;
/// Platform error number for JIT W^X executable memory and x64 SEH unwind registration.
pub const PLATFORM_CODE_JIT_MEM: u16 = 60;
/// Platform error number for COM file and folder dialog operations.
pub const PLATFORM_CODE_FILE_DIALOG: u16 = 80;
/// Platform error number for live multi-monitor display enumeration.
pub const PLATFORM_CODE_MONITORS: u16 = 90;
/// Platform error number for Win32 `Shell_NotifyIconW` system tray operations.
pub const PLATFORM_CODE_TRAY: u16 = 100;
/// Platform error number for Windows `SChannel` SSPI TLS 1.2/1.3 operations.
pub const PLATFORM_CODE_TLS: u16 = 110;

/// Maps a [`windows_core::Error`] into a [`ForgeError`] in [`ErrorDomain::Platform`].
pub fn from_windows_error(
    code_number: u16,
    operation: &str,
    err: windows_core::Error,
) -> ForgeError {
    let hresult = err.code().0.cast_unsigned();
    ForgeError::new(
        ErrorCode::new(ErrorDomain::Platform, code_number),
        format!("{operation} failed (HRESULT 0x{hresult:08X})"),
    )
    .with_context(operation)
    .with_source(err)
}

/// Maps a raw [`HRESULT`] into a [`ForgeError`] in [`ErrorDomain::Platform`].
pub fn from_hresult(code_number: u16, operation: &str, hresult: HRESULT) -> ForgeError {
    from_windows_error(code_number, operation, windows_core::Error::from(hresult))
}

/// Maps a [`WIN32_ERROR`] status code into a [`ForgeError`] in [`ErrorDomain::Platform`].
pub fn from_win32_error(code_number: u16, operation: &str, err: WIN32_ERROR) -> ForgeError {
    from_hresult(code_number, operation, err.to_hresult())
}

/// Maps an [`NTSTATUS`] status code into a [`ForgeError`] in [`ErrorDomain::Platform`].
pub fn from_ntstatus(code_number: u16, operation: &str, status: NTSTATUS) -> ForgeError {
    let raw = status.0.cast_unsigned();
    ForgeError::new(
        ErrorCode::new(ErrorDomain::Platform, code_number),
        format!("{operation} failed (NTSTATUS 0x{raw:08X})"),
    )
    .with_context(operation)
}

/// Constructs a [`ForgeError`] in [`ErrorDomain::Platform`] with no underlying Win32 code.
pub(crate) fn platform_message(
    code_number: u16,
    operation: &str,
    message: impl Into<String>,
) -> ForgeError {
    ForgeError::new(ErrorCode::new(ErrorDomain::Platform, code_number), message)
        .with_context(operation)
}

#[cfg(test)]
mod tests {
    use std::error::Error;

    use forge_foundation::{ErrorDomain, ExecutionPlane};
    use windows::Win32::Foundation::{
        E_ACCESSDENIED, ERROR_INVALID_PARAMETER, STATUS_UNSUCCESSFUL,
    };

    use super::*;

    #[test]
    fn maps_hresult_to_platform_domain() {
        let err = from_hresult(PLATFORM_CODE_DIRECT2D, "D2D1CreateFactory", E_ACCESSDENIED);
        assert_eq!(err.domain(), ErrorDomain::Platform);
        assert_eq!(err.execution_plane(), ExecutionPlane::RustNative);
        assert_eq!(err.code().number(), PLATFORM_CODE_DIRECT2D);
        assert_eq!(err.context(), Some("D2D1CreateFactory"));
        assert!(err.message().contains("0x80070005"));
        assert!(err.source().is_some());
    }

    #[test]
    fn maps_win32_error_to_platform_domain() {
        let err = from_win32_error(
            PLATFORM_CODE_WINDOW,
            "RegisterClassExW",
            ERROR_INVALID_PARAMETER,
        );
        assert_eq!(err.domain(), ErrorDomain::Platform);
        assert_eq!(err.code().number(), PLATFORM_CODE_WINDOW);
        assert!(err.message().contains("RegisterClassExW"));
        assert!(err.source().is_some());
    }

    #[test]
    fn maps_ntstatus_to_platform_domain() {
        let err = from_ntstatus(PLATFORM_CODE_OS_PROBE, "RtlGetVersion", STATUS_UNSUCCESSFUL);
        assert_eq!(err.domain(), ErrorDomain::Platform);
        assert_eq!(err.code().number(), PLATFORM_CODE_OS_PROBE);
        assert!(err.message().contains("0xC0000001"));
    }
}
