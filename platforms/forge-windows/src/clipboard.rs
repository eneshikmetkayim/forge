//! Safe `#![forbid(unsafe_code)]` Windows Unicode clipboard wrapper backed by `forge-win32`.

use forge_foundation::Result;

/// Safe handle to the Windows system clipboard (`CF_UNICODETEXT`).
///
/// Automated tests should prefer an in-memory mock clipboard so test runs never
/// overwrite the developer's active system clipboard.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClipboard;

impl SystemClipboard {
    /// Creates a [`SystemClipboard`] handle.
    pub const fn new() -> Self {
        Self
    }

    /// Reads plain UTF-8 text from the Windows clipboard, returning `Ok(None)` when no
    /// Unicode text is currently stored.
    ///
    /// # Errors
    ///
    /// Returns a platform [`ForgeError`](forge_foundation::ForgeError) if accessing the
    /// Windows clipboard fails.
    pub fn read_text(&self) -> Result<Option<String>> {
        forge_win32::read_clipboard_text()
    }

    /// Replaces the Windows clipboard with plain UTF-8 `text`.
    ///
    /// # Errors
    ///
    /// Returns a platform [`ForgeError`](forge_foundation::ForgeError) if updating the
    /// Windows clipboard fails.
    pub fn write_text(&self, text: &str) -> Result<()> {
        forge_win32::write_clipboard_text(text)
    }
}
