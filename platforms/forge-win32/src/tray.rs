//! Real Win32 `Shell_NotifyIconW` system tray lifecycle with RAII `NIM_DELETE` cleanup
//! and surrogate-safe fixed-capacity UTF-16 buffer encoding helpers.

use forge_foundation::Result;
use windows::Win32::Foundation::HWND;

use crate::clipboard::decode_utf16_nul;
use crate::error::{PLATFORM_CODE_TRAY, platform_message};
use crate::window::Win32Window;

/// Fixed `NOTIFYICONDATAW::szTip` capacity in UTF-16 code units (127 payload + trailing NUL).
pub const TRAY_TOOLTIP_BUF_LEN: usize = 128;

/// Fixed `NOTIFYICONDATAW::szInfoTitle` capacity in UTF-16 code units (63 payload + trailing NUL).
pub const TRAY_BALLOON_TITLE_BUF_LEN: usize = 64;

/// Fixed `NOTIFYICONDATAW::szInfo` capacity in UTF-16 code units (255 payload + trailing NUL).
pub const TRAY_BALLOON_BODY_BUF_LEN: usize = 256;

/// Default custom Win32 callback message ID (`WM_APP + 1`) for tray icon notifications.
pub const DEFAULT_TRAY_CALLBACK_MESSAGE: u32 = 0x8001;

/// Encodes `text` into a fixed-size, NUL-terminated UTF-16 buffer of length `N`.
///
/// - Guarantees a trailing NUL (`0`) whenever `N > 0`.
/// - Stops cleanly before an embedded `'\0'` character.
/// - Never splits a UTF-16 surrogate pair across the buffer boundary: if a 2-unit
///   supplementary character (such as an emoji) would exceed `N - 1` code units, encoding
///   stops before that character so the buffer always contains valid UTF-16.
pub fn encode_utf16_fixed<const N: usize>(text: &str) -> [u16; N] {
    let mut buf = [0_u16; N];
    if N <= 1 {
        return buf;
    }

    let max_units = N - 1;
    let mut pos = 0_usize;
    let mut scratch = [0_u16; 2];

    for ch in text.chars() {
        if ch == '\0' {
            break;
        }
        let encoded = ch.encode_utf16(&mut scratch);
        if pos + encoded.len() > max_units {
            break;
        }
        buf[pos..pos + encoded.len()].copy_from_slice(encoded);
        pos += encoded.len();
    }

    buf[pos] = 0;
    buf
}

/// Decodes a fixed-size NUL-terminated UTF-16 buffer produced by [`encode_utf16_fixed`].
pub fn decode_utf16_fixed(buf: &[u16]) -> String {
    decode_utf16_nul(buf)
}

/// RAII handle to a live Windows notification-area (system tray) icon managed via
/// `Shell_NotifyIconW`.
///
/// Automatically invokes `Shell_NotifyIconW(NIM_DELETE, ...)` on [`Drop`] if the icon has
/// not already been removed, ensuring tray icons are never leaked.
#[derive(Debug)]
pub struct Win32TrayIcon {
    hwnd: HWND,
    id: u32,
    callback_message: u32,
    tooltip: String,
    active: bool,
}

impl Win32TrayIcon {
    /// Registers a new Windows system tray icon (`NIM_ADD` + `NOTIFYICON_VERSION_4`) owned
    /// by `hwnd`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`](forge_foundation::ForgeError) in
    /// [`ErrorDomain::Platform`](forge_foundation::ErrorDomain::Platform) if `hwnd` is
    /// invalid or `Shell_NotifyIconW(NIM_ADD, ...)` fails.
    pub fn add(hwnd: HWND, id: u32, callback_message: u32, tooltip: &str) -> Result<Self> {
        if hwnd.is_invalid() {
            return Err(platform_message(
                PLATFORM_CODE_TRAY,
                "Win32TrayIcon::add",
                "cannot register system tray icon for an invalid HWND",
            ));
        }

        ffi::add_tray_icon(hwnd, id, callback_message, tooltip)?;
        let tip_buf = encode_utf16_fixed::<TRAY_TOOLTIP_BUF_LEN>(tooltip);
        Ok(Self {
            hwnd,
            id,
            callback_message,
            tooltip: decode_utf16_fixed(&tip_buf),
            active: true,
        })
    }

    /// Registers a new Windows system tray icon associated with an existing [`Win32Window`].
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`](forge_foundation::ForgeError) in
    /// [`ErrorDomain::Platform`](forge_foundation::ErrorDomain::Platform) if
    /// `Shell_NotifyIconW(NIM_ADD, ...)` fails.
    pub fn add_for_window(
        window: &Win32Window,
        id: u32,
        callback_message: u32,
        tooltip: &str,
    ) -> Result<Self> {
        Self::add(window.hwnd(), id, callback_message, tooltip)
    }

    /// Returns the numeric Win32 tray icon identifier (`uID`).
    pub const fn id(&self) -> u32 {
        self.id
    }

    /// Returns the Win32 callback message registered for tray events (`uCallbackMessage`).
    pub const fn callback_message(&self) -> u32 {
        self.callback_message
    }

    /// Returns `true` while this tray icon is still registered with the Windows shell.
    pub const fn is_active(&self) -> bool {
        self.active
    }

    /// Returns the bounded hover tooltip currently configured on this tray icon.
    pub fn tooltip(&self) -> &str {
        &self.tooltip
    }

    /// Updates the tray icon's hover tooltip via `Shell_NotifyIconW(NIM_MODIFY, ...)` with
    /// `NIF_TIP` and bounded 127-code-unit UTF-16 truncation.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`](forge_foundation::ForgeError) if the icon was already removed
    /// or `Shell_NotifyIconW(NIM_MODIFY, ...)` fails.
    pub fn update_tooltip(&mut self, tooltip: &str) -> Result<()> {
        if !self.active {
            return Err(platform_message(
                PLATFORM_CODE_TRAY,
                "Win32TrayIcon::update_tooltip",
                "cannot update tooltip on a removed tray icon",
            ));
        }

        ffi::modify_tray_tooltip(self.hwnd, self.id, tooltip)?;
        let tip_buf = encode_utf16_fixed::<TRAY_TOOLTIP_BUF_LEN>(tooltip);
        self.tooltip = decode_utf16_fixed(&tip_buf);
        Ok(())
    }

    /// Displays a Windows shell balloon/info notification via `Shell_NotifyIconW(NIM_MODIFY, ...)`
    /// with `NIF_INFO` and bounded UTF-16 title (`63` units) and body (`255` units).
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`](forge_foundation::ForgeError) if the icon was already removed
    /// or `Shell_NotifyIconW(NIM_MODIFY, ...)` fails.
    pub fn show_balloon(&mut self, title: &str, body: &str) -> Result<()> {
        if !self.active {
            return Err(platform_message(
                PLATFORM_CODE_TRAY,
                "Win32TrayIcon::show_balloon",
                "cannot display balloon notification on a removed tray icon",
            ));
        }

        ffi::show_tray_balloon(self.hwnd, self.id, title, body)
    }

    /// Removes the tray icon from the Windows notification area (`NIM_DELETE`).
    ///
    /// Calling `remove` more than once is idempotent and returns `Ok(())`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`](forge_foundation::ForgeError) if `Shell_NotifyIconW(NIM_DELETE, ...)`
    /// reports a failure.
    pub fn remove(&mut self) -> Result<()> {
        if !self.active {
            return Ok(());
        }
        self.active = false;
        ffi::delete_tray_icon(self.hwnd, self.id)
    }
}

impl Drop for Win32TrayIcon {
    fn drop(&mut self) {
        if self.active {
            self.active = false;
            let _ = ffi::delete_tray_icon(self.hwnd, self.id);
        }
    }
}

#[allow(unsafe_code)]
mod ffi {
    use core::mem::size_of;

    use windows::Win32::Foundation::HWND;
    use windows::Win32::UI::Shell::{
        NIF_ICON, NIF_INFO, NIF_MESSAGE, NIF_TIP, NIIF_INFO, NIM_ADD, NIM_DELETE, NIM_MODIFY,
        NIM_SETVERSION, NOTIFYICON_VERSION_4, NOTIFYICONDATAW, Shell_NotifyIconW,
    };
    use windows::Win32::UI::WindowsAndMessaging::{IDI_APPLICATION, LoadIconW};

    use super::{
        TRAY_BALLOON_BODY_BUF_LEN, TRAY_BALLOON_TITLE_BUF_LEN, TRAY_TOOLTIP_BUF_LEN,
        encode_utf16_fixed,
    };
    use crate::error::{PLATFORM_CODE_TRAY, from_windows_error, platform_message};

    fn new_notify_icon_data(hwnd: HWND, id: u32) -> forge_foundation::Result<NOTIFYICONDATAW> {
        let cb_size = u32::try_from(size_of::<NOTIFYICONDATAW>()).map_err(|_| {
            platform_message(
                PLATFORM_CODE_TRAY,
                "NOTIFYICONDATAW",
                "NOTIFYICONDATAW size exceeded u32::MAX",
            )
        })?;
        Ok(NOTIFYICONDATAW {
            cbSize: cb_size,
            hWnd: hwnd,
            uID: id,
            ..Default::default()
        })
    }

    pub(super) fn add_tray_icon(
        hwnd: HWND,
        id: u32,
        callback_message: u32,
        tooltip: &str,
    ) -> forge_foundation::Result<()> {
        // SAFETY: `IDI_APPLICATION` is a built-in shared system icon resource identifier;
        // shared system icons loaded with `hInstance = None` must not be destroyed.
        let icon = unsafe { LoadIconW(None, IDI_APPLICATION) }
            .map_err(|err| from_windows_error(PLATFORM_CODE_TRAY, "LoadIconW", err))?;

        let mut data = new_notify_icon_data(hwnd, id)?;
        data.uFlags = NIF_MESSAGE | NIF_TIP | NIF_ICON;
        data.uCallbackMessage = callback_message;
        data.hIcon = icon;
        data.szTip = encode_utf16_fixed::<TRAY_TOOLTIP_BUF_LEN>(tooltip);

        // SAFETY: `data` is a fully initialized, stack-allocated `NOTIFYICONDATAW` whose
        // `cbSize` matches its exact size and whose `szTip` is NUL-terminated.
        if !unsafe { Shell_NotifyIconW(NIM_ADD, &raw const data) }.as_bool() {
            return Err(from_windows_error(
                PLATFORM_CODE_TRAY,
                "Shell_NotifyIconW(NIM_ADD)",
                windows_core::Error::from_thread(),
            ));
        }

        data.Anonymous.uVersion = NOTIFYICON_VERSION_4;
        // SAFETY: `data` identifies the tray icon just added via `NIM_ADD`; `NIM_SETVERSION`
        // requests modern Windows Vista+/11 `NOTIFYICON_VERSION_4` callback semantics.
        let _ = unsafe { Shell_NotifyIconW(NIM_SETVERSION, &raw const data) };
        Ok(())
    }

    pub(super) fn modify_tray_tooltip(
        hwnd: HWND,
        id: u32,
        tooltip: &str,
    ) -> forge_foundation::Result<()> {
        let mut data = new_notify_icon_data(hwnd, id)?;
        data.uFlags = NIF_TIP;
        data.szTip = encode_utf16_fixed::<TRAY_TOOLTIP_BUF_LEN>(tooltip);

        // SAFETY: `data` is a valid stack-allocated `NOTIFYICONDATAW` with NUL-terminated `szTip`.
        if !unsafe { Shell_NotifyIconW(NIM_MODIFY, &raw const data) }.as_bool() {
            return Err(from_windows_error(
                PLATFORM_CODE_TRAY,
                "Shell_NotifyIconW(NIM_MODIFY/NIF_TIP)",
                windows_core::Error::from_thread(),
            ));
        }
        Ok(())
    }

    pub(super) fn show_tray_balloon(
        hwnd: HWND,
        id: u32,
        title: &str,
        body: &str,
    ) -> forge_foundation::Result<()> {
        let mut data = new_notify_icon_data(hwnd, id)?;
        data.uFlags = NIF_INFO;
        data.szInfoTitle = encode_utf16_fixed::<TRAY_BALLOON_TITLE_BUF_LEN>(title);
        data.szInfo = encode_utf16_fixed::<TRAY_BALLOON_BODY_BUF_LEN>(body);
        data.dwInfoFlags = NIIF_INFO;

        // SAFETY: `data` is a valid stack-allocated `NOTIFYICONDATAW` with NUL-terminated
        // `szInfoTitle` and `szInfo` buffers.
        if !unsafe { Shell_NotifyIconW(NIM_MODIFY, &raw const data) }.as_bool() {
            return Err(from_windows_error(
                PLATFORM_CODE_TRAY,
                "Shell_NotifyIconW(NIM_MODIFY/NIF_INFO)",
                windows_core::Error::from_thread(),
            ));
        }
        Ok(())
    }

    pub(super) fn delete_tray_icon(hwnd: HWND, id: u32) -> forge_foundation::Result<()> {
        let data = new_notify_icon_data(hwnd, id)?;
        // SAFETY: `data` identifies the tray icon by `(hWnd, uID)` for `NIM_DELETE`.
        if !unsafe { Shell_NotifyIconW(NIM_DELETE, &raw const data) }.as_bool() {
            return Err(from_windows_error(
                PLATFORM_CODE_TRAY,
                "Shell_NotifyIconW(NIM_DELETE)",
                windows_core::Error::from_thread(),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_utf16_fixed_handles_ascii_turkish_surrogate_pairs_and_truncation() {
        // ASCII + Turkish Unicode round-trip.
        let turkish = "FORGE — ğüşıöçİĞÜŞÖÇ İstanbul";
        let buf = encode_utf16_fixed::<TRAY_TOOLTIP_BUF_LEN>(turkish);
        assert_eq!(buf[TRAY_TOOLTIP_BUF_LEN - 1], 0);
        assert_eq!(decode_utf16_fixed(&buf), turkish);

        // Surrogate pair boundary: buffer of 4 u16s holds at most 3 code units + NUL.
        // "AB🚀" needs 1 + 1 + 2 = 4 code units, so 🚀 MUST NOT be split into a lone surrogate.
        let small = encode_utf16_fixed::<4>("AB🚀");
        assert_eq!(small, [u16::from(b'A'), u16::from(b'B'), 0, 0]);
        assert_eq!(decode_utf16_fixed(&small), "AB");

        // Buffer of 5 u16s fits "AB🚀" (4 code units) + trailing NUL.
        let fits = encode_utf16_fixed::<5>("AB🚀");
        assert_eq!(fits[4], 0);
        assert_eq!(decode_utf16_fixed(&fits), "AB🚀");

        // Exact max-length truncation guarantees trailing NUL.
        let oversized = "x".repeat(200);
        let tip = encode_utf16_fixed::<TRAY_TOOLTIP_BUF_LEN>(&oversized);
        assert_eq!(tip[TRAY_TOOLTIP_BUF_LEN - 1], 0);
        assert_eq!(decode_utf16_fixed(&tip).len(), TRAY_TOOLTIP_BUF_LEN - 1);

        // Embedded NUL stops cleanly.
        let with_nul = encode_utf16_fixed::<16>("hello\0world");
        assert_eq!(decode_utf16_fixed(&with_nul), "hello");

        // Degenerate buffer sizes 0 and 1 never panic.
        assert_eq!(encode_utf16_fixed::<0>("abc"), []);
        assert_eq!(encode_utf16_fixed::<1>("abc"), [0]);
    }

    #[test]
    fn tray_icon_rejects_invalid_hwnd() {
        let result = Win32TrayIcon::add(HWND::default(), 1, DEFAULT_TRAY_CALLBACK_MESSAGE, "Test");
        assert!(result.is_err());
    }
}
