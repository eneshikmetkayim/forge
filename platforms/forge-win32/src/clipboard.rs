//! Safe Win32 Unicode (`CF_UNICODETEXT`) clipboard helpers with bounded contention retry,
//! payload size caps, and RAII `CloseClipboard` / `GlobalUnlock` guards.

use forge_foundation::Result;

/// Maximum UTF-16 byte payload read from or written to the Windows clipboard (`16 MiB`).
pub const MAX_CLIPBOARD_UTF16_BYTES: usize = 16 * 1024 * 1024;

/// Returns the current Windows clipboard sequence number (`GetClipboardSequenceNumber`).
///
/// This is a non-destructive, lock-free query that increments whenever any process modifies
/// the clipboard.
pub fn clipboard_sequence_number() -> u32 {
    ffi::sequence_number()
}

/// Returns `true` if the Windows clipboard currently contains `CF_UNICODETEXT` data
/// (`IsClipboardFormatAvailable(CF_UNICODETEXT)`).
///
/// This is a non-destructive query that does not open or modify the clipboard.
pub fn clipboard_has_unicode_text() -> bool {
    ffi::has_unicode_text()
}

/// Reads plain UTF-8 text from the Windows clipboard (`CF_UNICODETEXT`), returning
/// `Ok(None)` when the clipboard does not contain Unicode text.
///
/// Retries briefly on transient `OpenClipboard` contention, enforces
/// [`MAX_CLIPBOARD_UTF16_BYTES`] on locked clipboard data, and guarantees `GlobalUnlock`
/// and `CloseClipboard` via RAII guards.
///
/// # Errors
///
/// Returns a platform [`ForgeError`](forge_foundation::ForgeError) if opening or locking
/// the Windows clipboard fails or if the clipboard payload exceeds [`MAX_CLIPBOARD_UTF16_BYTES`].
pub fn clipboard_get_text() -> Result<Option<String>> {
    ffi::read_text()
}

/// Replaces the Windows clipboard contents with plain UTF-8 `text` encoded as
/// `CF_UNICODETEXT`.
///
/// Retries briefly on transient `OpenClipboard` contention, enforces
/// [`MAX_CLIPBOARD_UTF16_BYTES`], and frees the allocated `HGLOBAL` if `SetClipboardData`
/// fails (per Win32 ownership rules).
///
/// # Errors
///
/// Returns a platform [`ForgeError`](forge_foundation::ForgeError) if opening, emptying,
/// allocating global memory for, or writing to the Windows clipboard fails, or if the
/// encoded UTF-16 payload exceeds [`MAX_CLIPBOARD_UTF16_BYTES`].
pub fn clipboard_set_text(text: &str) -> Result<()> {
    ffi::write_text(text)
}

/// Empties the Windows clipboard (`EmptyClipboard`) inside an RAII-guarded session.
///
/// # Errors
///
/// Returns a platform [`ForgeError`](forge_foundation::ForgeError) if opening or emptying
/// the Windows clipboard fails.
pub fn clipboard_clear() -> Result<()> {
    ffi::clear()
}

/// Alias for [`clipboard_get_text`], preserved for backwards compatibility.
///
/// # Errors
///
/// Returns a platform [`ForgeError`](forge_foundation::ForgeError) if opening or locking
/// the Windows clipboard fails.
pub fn read_clipboard_text() -> Result<Option<String>> {
    clipboard_get_text()
}

/// Alias for [`clipboard_set_text`], preserved for backwards compatibility.
///
/// # Errors
///
/// Returns a platform [`ForgeError`](forge_foundation::ForgeError) if opening, emptying,
/// allocating global memory for, or writing to the Windows clipboard fails.
pub fn write_clipboard_text(text: &str) -> Result<()> {
    clipboard_set_text(text)
}

/// Encodes `text` as a NUL-terminated UTF-16 buffer suitable for `CF_UNICODETEXT`.
pub fn encode_utf16_nul(text: &str) -> Vec<u16> {
    let mut encoded: Vec<u16> = text.encode_utf16().collect();
    encoded.push(0);
    encoded
}

/// Decodes a UTF-16 slice up to the first NUL terminator into a UTF-8 `String`.
pub fn decode_utf16_nul(units: &[u16]) -> String {
    let end = units
        .iter()
        .position(|&unit| unit == 0)
        .unwrap_or(units.len());
    String::from_utf16_lossy(&units[..end])
}

#[allow(unsafe_code)]
mod ffi {
    use core::ffi::c_void;
    use core::mem::size_of;
    use core::ptr;
    use core::slice;
    use std::thread;
    use std::time::Duration;

    use windows::Win32::Foundation::{GlobalFree, HANDLE, HGLOBAL};
    use windows::Win32::System::DataExchange::{
        CloseClipboard, EmptyClipboard, GetClipboardData, GetClipboardSequenceNumber,
        IsClipboardFormatAvailable, OpenClipboard, SetClipboardData,
    };
    use windows::Win32::System::Memory::{
        GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalSize, GlobalUnlock,
    };

    use super::{MAX_CLIPBOARD_UTF16_BYTES, decode_utf16_nul, encode_utf16_nul};
    use crate::error::{PLATFORM_CODE_CLIPBOARD, from_windows_error, platform_message};

    /// Standard Win32 `CF_UNICODETEXT` clipboard format identifier (`13`).
    const CF_UNICODETEXT: u32 = 13;
    /// Bounded retry count for transient `OpenClipboard` contention with other processes.
    const OPEN_CLIPBOARD_MAX_ATTEMPTS: u32 = 5;
    /// Delay between `OpenClipboard` retry attempts.
    const OPEN_CLIPBOARD_RETRY_DELAY: Duration = Duration::from_millis(5);

    /// RAII guard guaranteeing `CloseClipboard` is always called once `OpenClipboard` succeeds.
    struct ClipboardGuard;

    impl ClipboardGuard {
        fn open() -> forge_foundation::Result<Self> {
            let mut last_err = None;
            for attempt in 0..OPEN_CLIPBOARD_MAX_ATTEMPTS {
                // SAFETY: Passing `None` associates the open clipboard with the current task.
                match unsafe { OpenClipboard(None) } {
                    Ok(()) => return Ok(Self),
                    Err(err) => {
                        last_err = Some(err);
                        if attempt + 1 < OPEN_CLIPBOARD_MAX_ATTEMPTS {
                            thread::sleep(OPEN_CLIPBOARD_RETRY_DELAY);
                        }
                    }
                }
            }

            let err = last_err.unwrap_or_else(windows_core::Error::from_thread);
            Err(from_windows_error(
                PLATFORM_CODE_CLIPBOARD,
                "OpenClipboard",
                err,
            ))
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

    /// RAII guard guaranteeing `GlobalUnlock` is called for a locked `HGLOBAL`.
    struct GlobalLockGuard {
        handle: HGLOBAL,
        ptr: *mut c_void,
    }

    impl GlobalLockGuard {
        fn lock(handle: HGLOBAL, context: &str) -> forge_foundation::Result<Self> {
            // SAFETY: `handle` is a valid global memory handle owned by the caller or the
            // open clipboard; `GlobalLock` returns a non-null pointer on success.
            let ptr = unsafe { GlobalLock(handle) };
            if ptr.is_null() {
                return Err(from_windows_error(
                    PLATFORM_CODE_CLIPBOARD,
                    context,
                    windows_core::Error::from_thread(),
                ));
            }
            Ok(Self { handle, ptr })
        }

        const fn as_ptr(&self) -> *mut c_void {
            self.ptr
        }
    }

    impl Drop for GlobalLockGuard {
        fn drop(&mut self) {
            // SAFETY: `GlobalLockGuard` is constructed only after `GlobalLock` succeeded,
            // so unlocking once on drop balances the lock count 1:1.
            unsafe {
                let _ = GlobalUnlock(self.handle);
            }
        }
    }

    pub(super) fn sequence_number() -> u32 {
        // SAFETY: `GetClipboardSequenceNumber` takes no arguments, performs a read-only
        // query, and requires no open clipboard handle.
        unsafe { GetClipboardSequenceNumber() }
    }

    pub(super) fn has_unicode_text() -> bool {
        // SAFETY: `IsClipboardFormatAvailable` is a read-only query requiring no open handle.
        unsafe { IsClipboardFormatAvailable(CF_UNICODETEXT) }.is_ok()
    }

    pub(super) fn read_text() -> forge_foundation::Result<Option<String>> {
        if !has_unicode_text() {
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
        if byte_len > MAX_CLIPBOARD_UTF16_BYTES {
            return Err(platform_message(
                PLATFORM_CODE_CLIPBOARD,
                "clipboard_get_text",
                format!(
                    "clipboard UTF-16 payload of {byte_len} bytes exceeds safety cap of {MAX_CLIPBOARD_UTF16_BYTES} bytes"
                ),
            ));
        }

        let lock = GlobalLockGuard::lock(hglobal, "GlobalLock(CF_UNICODETEXT)")?;
        let unit_len = byte_len / size_of::<u16>();
        // SAFETY: `lock.as_ptr()` is non-null, properly aligned for `GlobalAlloc` memory
        // (at least 8-byte aligned on Windows), and spans at least `unit_len` `u16` elements
        // for the lifetime of `lock`.
        let units = unsafe { slice::from_raw_parts(lock.as_ptr().cast::<u16>(), unit_len) };
        let text = decode_utf16_nul(units);
        drop(lock);
        Ok(Some(text))
    }

    pub(super) fn write_text(text: &str) -> forge_foundation::Result<()> {
        let units = encode_utf16_nul(text);
        let byte_len = units.len().checked_mul(size_of::<u16>()).ok_or_else(|| {
            platform_message(
                PLATFORM_CODE_CLIPBOARD,
                "clipboard_set_text",
                "UTF-16 clipboard payload size overflowed usize",
            )
        })?;
        if byte_len > MAX_CLIPBOARD_UTF16_BYTES {
            return Err(platform_message(
                PLATFORM_CODE_CLIPBOARD,
                "clipboard_set_text",
                format!(
                    "UTF-16 clipboard payload of {byte_len} bytes exceeds safety cap of {MAX_CLIPBOARD_UTF16_BYTES} bytes"
                ),
            ));
        }

        let _guard = ClipboardGuard::open()?;

        // SAFETY: Clipboard is open via `_guard`; emptying clears prior ownership cleanly.
        unsafe { EmptyClipboard() }
            .map_err(|err| from_windows_error(PLATFORM_CODE_CLIPBOARD, "EmptyClipboard", err))?;

        // SAFETY: `GMEM_MOVEABLE` allocates a moveable global memory object of `byte_len`
        // bytes required by `SetClipboardData`.
        let hglobal = unsafe { GlobalAlloc(GMEM_MOVEABLE, byte_len) }
            .map_err(|err| from_windows_error(PLATFORM_CODE_CLIPBOARD, "GlobalAlloc", err))?;

        let lock = match GlobalLockGuard::lock(hglobal, "GlobalLock") {
            Ok(guard) => guard,
            Err(err) => {
                // SAFETY: Ownership was not transferred to the clipboard, so free `hglobal`.
                unsafe {
                    let _ = GlobalFree(Some(hglobal));
                }
                return Err(err);
            }
        };

        // SAFETY: `lock.as_ptr()` has capacity for `units.len()` `u16` values and does not
        // overlap `units`.
        unsafe {
            ptr::copy_nonoverlapping(units.as_ptr(), lock.as_ptr().cast::<u16>(), units.len());
        }
        drop(lock);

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

    pub(super) fn clear() -> forge_foundation::Result<()> {
        let _guard = ClipboardGuard::open()?;
        // SAFETY: Clipboard is open via `_guard`; `EmptyClipboard` releases prior data.
        unsafe { EmptyClipboard() }
            .map_err(|err| from_windows_error(PLATFORM_CODE_CLIPBOARD, "EmptyClipboard", err))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utf16_nul_round_trip_handles_empty_ascii_unicode_and_embedded_nul() {
        let empty = encode_utf16_nul("");
        assert_eq!(empty, vec![0]);
        assert_eq!(decode_utf16_nul(&empty), "");
        assert_eq!(decode_utf16_nul(&[]), "");

        let encoded = encode_utf16_nul("FORGE Türkçe ğüşıöçİĞÜŞÖÇ 🚀");
        assert_eq!(encoded.last().copied(), Some(0));
        assert_eq!(decode_utf16_nul(&encoded), "FORGE Türkçe ğüşıöçİĞÜŞÖÇ 🚀");

        let with_extra = [u16::from(b'A'), u16::from(b'B'), 0, u16::from(b'Z')];
        assert_eq!(decode_utf16_nul(&with_extra), "AB");
    }

    #[test]
    fn non_destructive_clipboard_probes_succeed_without_mutating_state() {
        let seq_before = clipboard_sequence_number();
        let _has_text = clipboard_has_unicode_text();
        let seq_after = clipboard_sequence_number();
        assert_eq!(seq_before, seq_after);
    }
}
