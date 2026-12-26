//! Safe Win32 Unicode (`CF_UNICODETEXT`) clipboard helpers with RAII `CloseClipboard` guard.

use forge_foundation::Result;

/// Reads plain UTF-8 text from the Windows clipboard (`CF_UNICODETEXT`), returning
/// `Ok(None)` when the clipboard does not contain Unicode text.
///
/// # Errors
///
/// Returns a platform [`ForgeError`](forge_foundation::ForgeError) if opening or locking
/// the Windows clipboard fails.
pub fn read_clipboard_text() -> Result<Option<String>> {
    ffi::read_text()
}

/// Replaces the Windows clipboard contents with plain UTF-8 `text` encoded as
/// `CF_UNICODETEXT`.
///
/// # Errors
///
/// Returns a platform [`ForgeError`](forge_foundation::ForgeError) if opening, emptying,
/// allocating global memory for, or writing to the Windows clipboard fails.
pub fn write_clipboard_text(text: &str) -> Result<()> {
    ffi::write_text(text)
}

/// Encodes `text` as a NUL-terminated UTF-16 buffer suitable for `CF_UNICODETEXT`.
pub(crate) fn encode_utf16_nul(text: &str) -> Vec<u16> {
    let mut encoded: Vec<u16> = text.encode_utf16().collect();
    encoded.push(0);
    encoded
}

/// Decodes a UTF-16 slice up to the first NUL terminator into a UTF-8 `String`.
pub(crate) fn decode_utf16_nul(units: &[u16]) -> String {
    let end = units
        .iter()
        .position(|&unit| unit == 0)
        .unwrap_or(units.len());
    String::from_utf16_lossy(&units[..end])
}

#[allow(unsafe_code)]
mod ffi {
    use core::mem::size_of;
    use core::ptr;
    use core::slice;

    use windows::Win32::Foundation::{GlobalFree, HANDLE, HGLOBAL};
    use windows::Win32::System::DataExchange::{
        CloseClipboard, EmptyClipboard, GetClipboardData, IsClipboardFormatAvailable,
        OpenClipboard, SetClipboardData,
    };
    use windows::Win32::System::Memory::{
        GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalSize, GlobalUnlock,
    };

    use super::{decode_utf16_nul, encode_utf16_nul};
    use crate::error::{PLATFORM_CODE_CLIPBOARD, from_windows_error, platform_message};

    /// Standard Win32 `CF_UNICODETEXT` clipboard format identifier (`13`).
    const CF_UNICODETEXT: u32 = 13;

    /// RAII guard guaranteeing `CloseClipboard` is always called once `OpenClipboard` succeeds.
    struct ClipboardGuard;

    impl ClipboardGuard {
        fn open() -> forge_foundation::Result<Self> {
            // SAFETY: Passing `None` associates the open clipboard with the current task.
            unsafe { OpenClipboard(None) }
                .map_err(|err| from_windows_error(PLATFORM_CODE_CLIPBOARD, "OpenClipboard", err))?;
            Ok(Self)
        }
    }

    impl Drop for ClipboardGuard {
        fn drop(&mut self) {
            // SAFETY: `ClipboardGuard` is constructed only after `OpenClipboard` succeeds,
            // so closing once on drop pairs 1:1 with the open call.
            unsafe {
                let _ = CloseClipboard();
            }
        }
    }

    pub(super) fn read_text() -> forge_foundation::Result<Option<String>> {
        // SAFETY: `IsClipboardFormatAvailable` is a read-only query requiring no open handle.
        let available = unsafe { IsClipboardFormatAvailable(CF_UNICODETEXT) }.is_ok();
        if !available {
            return Ok(None);
        }

        let _guard = ClipboardGuard::open()?;

        // SAFETY: Clipboard is currently open via `_guard`; `CF_UNICODETEXT` yields an
        // OS-owned `HGLOBAL` handle valid until `CloseClipboard`.
        let Ok(handle) = (unsafe { GetClipboardData(CF_UNICODETEXT) }) else {
            return Ok(None);
        };
        let hglobal = HGLOBAL(handle.0);

        // SAFETY: `hglobal` is a valid global memory handle owned by the clipboard while
        // `_guard` is open. `GlobalSize` returns the allocated byte capacity.
        let byte_len = unsafe { GlobalSize(hglobal) };
        if byte_len < size_of::<u16>() {
            return Ok(None);
        }

        // SAFETY: Locking `hglobal` returns a pointer valid until `GlobalUnlock`.
        let locked = unsafe { GlobalLock(hglobal) };
        if locked.is_null() {
            return Err(from_windows_error(
                PLATFORM_CODE_CLIPBOARD,
                "GlobalLock(CF_UNICODETEXT)",
                windows_core::Error::from_thread(),
            ));
        }

        let unit_len = byte_len / size_of::<u16>();
        // SAFETY: `locked` is non-null, properly aligned for `GlobalAlloc` memory (at least
        // 8-byte aligned on Windows), and spans at least `unit_len` `u16` elements while locked.
        let units = unsafe { slice::from_raw_parts(locked.cast::<u16>(), unit_len) };
        let text = decode_utf16_nul(units);

        // SAFETY: Unlocks the handle previously locked above before `_guard` closes clipboard.
        unsafe {
            let _ = GlobalUnlock(hglobal);
        }
        Ok(Some(text))
    }

    pub(super) fn write_text(text: &str) -> forge_foundation::Result<()> {
        let units = encode_utf16_nul(text);
        let byte_len = units.len().checked_mul(size_of::<u16>()).ok_or_else(|| {
            platform_message(
                PLATFORM_CODE_CLIPBOARD,
                "write_clipboard_text",
                "UTF-16 clipboard payload size overflowed usize",
            )
        })?;

        let _guard = ClipboardGuard::open()?;

        // SAFETY: Clipboard is open via `_guard`; emptying clears prior ownership cleanly.
        unsafe { EmptyClipboard() }
            .map_err(|err| from_windows_error(PLATFORM_CODE_CLIPBOARD, "EmptyClipboard", err))?;

        // SAFETY: `GMEM_MOVEABLE` allocates a moveable global memory object of `byte_len`
        // bytes required by `SetClipboardData`.
        let hglobal = unsafe { GlobalAlloc(GMEM_MOVEABLE, byte_len) }
            .map_err(|err| from_windows_error(PLATFORM_CODE_CLIPBOARD, "GlobalAlloc", err))?;

        // SAFETY: `hglobal` was just allocated with `byte_len` bytes.
        let locked = unsafe { GlobalLock(hglobal) };
        if locked.is_null() {
            let err = windows_core::Error::from_thread();
            // SAFETY: Ownership was not transferred to the clipboard, so free `hglobal`.
            unsafe {
                let _ = GlobalFree(Some(hglobal));
            }
            return Err(from_windows_error(
                PLATFORM_CODE_CLIPBOARD,
                "GlobalLock",
                err,
            ));
        }

        // SAFETY: `locked` has capacity for `units.len()` `u16` values and does not overlap `units`.
        unsafe {
            ptr::copy_nonoverlapping(units.as_ptr(), locked.cast::<u16>(), units.len());
            let _ = GlobalUnlock(hglobal);
        }

        // SAFETY: Clipboard is open and emptied; on success, Windows takes ownership of `hglobal`.
        if let Err(err) = unsafe { SetClipboardData(CF_UNICODETEXT, Some(HANDLE(hglobal.0))) } {
            // SAFETY: Because `SetClipboardData` failed, our process still owns `hglobal`.
            unsafe {
                let _ = GlobalFree(Some(hglobal));
            }
            return Err(from_windows_error(
                PLATFORM_CODE_CLIPBOARD,
                "SetClipboardData(CF_UNICODETEXT)",
                err,
            ));
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utf16_nul_round_trip_handles_ascii_unicode_and_embedded_nul() {
        let encoded = encode_utf16_nul("FORGE Türkçe 🚀");
        assert_eq!(encoded.last().copied(), Some(0));
        assert_eq!(decode_utf16_nul(&encoded), "FORGE Türkçe 🚀");

        let with_extra = [u16::from(b'A'), u16::from(b'B'), 0, u16::from(b'Z')];
        assert_eq!(decode_utf16_nul(&with_extra), "AB");
    }
}
