//! Safe `#![forbid(unsafe_code)]` Windows Unicode clipboard service and deterministic
//! in-memory implementation backed by `forge-win32`.

use forge_foundation::{ErrorCode, ErrorDomain, ForgeError, Result};
use forge_win32::PLATFORM_CODE_CLIPBOARD;

/// Default maximum UTF-8 byte length accepted by [`InMemoryClipboard`] and
/// [`WindowsClipboard`] (`16 MiB`) to prevent accidental unbounded clipboard pastes.
pub const DEFAULT_MAX_CLIPBOARD_BYTES: usize = 16 * 1024 * 1024;

/// Safe, testable contract for reading, writing, and clearing plain UTF-8 clipboard text.
///
/// Automated tests should use [`InMemoryClipboard`] so parallel test runs never clobber
/// the developer's or CI host's live OS clipboard.
pub trait ClipboardService {
    /// Reads plain UTF-8 text from the clipboard, returning `Ok(None)` when the clipboard
    /// is empty or does not currently hold Unicode text.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] in [`ErrorDomain::Platform`] if reading fails or if the
    /// clipboard text exceeds the configured size guard.
    fn get_text(&self) -> Result<Option<String>>;

    /// Replaces the clipboard contents with plain UTF-8 `text`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] in [`ErrorDomain::Platform`] if `text` exceeds the
    /// configured byte limit or if updating the clipboard fails.
    fn set_text(&mut self, text: &str) -> Result<()>;

    /// Clears the current clipboard text content.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] in [`ErrorDomain::Platform`] if clearing the clipboard fails.
    fn clear(&mut self) -> Result<()>;
}

/// Deterministic in-memory [`ClipboardService`] for headless automated testing.
///
/// Enforces a configurable `max_text_bytes` UTF-8 byte guard without ever splitting
/// multi-byte UTF-8 sequences or touching the live Windows clipboard.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InMemoryClipboard {
    text: Option<String>,
    max_text_bytes: usize,
}

impl Default for InMemoryClipboard {
    fn default() -> Self {
        Self::new()
    }
}

impl InMemoryClipboard {
    /// Creates an empty [`InMemoryClipboard`] with [`DEFAULT_MAX_CLIPBOARD_BYTES`] limit.
    pub const fn new() -> Self {
        Self {
            text: None,
            max_text_bytes: DEFAULT_MAX_CLIPBOARD_BYTES,
        }
    }

    /// Creates an empty [`InMemoryClipboard`] with an explicit UTF-8 byte limit.
    pub const fn with_max_text_bytes(max_text_bytes: usize) -> Self {
        Self {
            text: None,
            max_text_bytes,
        }
    }

    /// Creates an [`InMemoryClipboard`] pre-populated with `text` after validating it
    /// against [`DEFAULT_MAX_CLIPBOARD_BYTES`].
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] in [`ErrorDomain::Platform`] if `text` exceeds
    /// [`DEFAULT_MAX_CLIPBOARD_BYTES`].
    pub fn with_initial_text(text: impl Into<String>) -> Result<Self> {
        let mut clipboard = Self::new();
        let initial = text.into();
        clipboard.set_text(&initial)?;
        Ok(clipboard)
    }

    /// Returns the configured maximum UTF-8 byte length accepted by this clipboard.
    pub const fn max_text_bytes(&self) -> usize {
        self.max_text_bytes
    }

    /// Updates the maximum UTF-8 byte length enforced on future [`Self::set_text`] calls.
    pub const fn set_max_text_bytes(&mut self, max_text_bytes: usize) {
        self.max_text_bytes = max_text_bytes;
    }

    /// Returns `true` when no text is currently stored.
    pub const fn is_empty(&self) -> bool {
        self.text.is_none()
    }
}

impl ClipboardService for InMemoryClipboard {
    fn get_text(&self) -> Result<Option<String>> {
        if let Some(text) = &self.text {
            validate_byte_limit(
                "InMemoryClipboard::get_text",
                text.len(),
                self.max_text_bytes,
            )?;
        }
        Ok(self.text.clone())
    }

    fn set_text(&mut self, text: &str) -> Result<()> {
        validate_byte_limit(
            "InMemoryClipboard::set_text",
            text.len(),
            self.max_text_bytes,
        )?;
        self.text = Some(text.to_owned());
        Ok(())
    }

    fn clear(&mut self) -> Result<()> {
        self.text = None;
        Ok(())
    }
}

/// Safe Windows 11 [`ClipboardService`] delegating to `forge-win32`'s RAII-guarded
/// `CF_UNICODETEXT` helpers with a configurable `max_text_bytes` safety guard.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WindowsClipboard {
    max_text_bytes: usize,
}

impl Default for WindowsClipboard {
    fn default() -> Self {
        Self::new()
    }
}

impl WindowsClipboard {
    /// Creates a [`WindowsClipboard`] with [`DEFAULT_MAX_CLIPBOARD_BYTES`] limit.
    pub const fn new() -> Self {
        Self {
            max_text_bytes: DEFAULT_MAX_CLIPBOARD_BYTES,
        }
    }

    /// Creates a [`WindowsClipboard`] with an explicit UTF-8 byte limit.
    pub const fn with_max_text_bytes(max_text_bytes: usize) -> Self {
        Self { max_text_bytes }
    }

    /// Returns the configured maximum UTF-8 byte length accepted on reads and writes.
    pub const fn max_text_bytes(&self) -> usize {
        self.max_text_bytes
    }

    /// Returns the non-destructive Windows clipboard sequence number
    /// (`GetClipboardSequenceNumber`).
    pub fn sequence_number(&self) -> u32 {
        forge_win32::clipboard_sequence_number()
    }

    /// Returns `true` when the Windows clipboard currently contains `CF_UNICODETEXT` data
    /// without opening or mutating the clipboard.
    pub fn has_text_format(&self) -> bool {
        forge_win32::clipboard_has_unicode_text()
    }
}

impl ClipboardService for WindowsClipboard {
    fn get_text(&self) -> Result<Option<String>> {
        let Some(text) = forge_win32::clipboard_get_text()? else {
            return Ok(None);
        };
        validate_byte_limit(
            "WindowsClipboard::get_text",
            text.len(),
            self.max_text_bytes,
        )?;
        Ok(Some(text))
    }

    fn set_text(&mut self, text: &str) -> Result<()> {
        validate_byte_limit(
            "WindowsClipboard::set_text",
            text.len(),
            self.max_text_bytes,
        )?;
        forge_win32::clipboard_set_text(text)
    }

    fn clear(&mut self) -> Result<()> {
        forge_win32::clipboard_clear()
    }
}

/// Production Windows 11 [`ClipboardService`] backend delegating to `forge-win32`'s
/// contention-retried, RAII-guarded Win32 `CF_UNICODETEXT` operations and non-destructive
/// sequence/format probes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Win32ClipboardBackend {
    max_text_bytes: usize,
}

impl Default for Win32ClipboardBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl Win32ClipboardBackend {
    /// Creates a [`Win32ClipboardBackend`] with [`DEFAULT_MAX_CLIPBOARD_BYTES`] limit.
    pub const fn new() -> Self {
        Self {
            max_text_bytes: DEFAULT_MAX_CLIPBOARD_BYTES,
        }
    }

    /// Creates a [`Win32ClipboardBackend`] with an explicit UTF-8 byte limit.
    pub const fn with_max_text_bytes(max_text_bytes: usize) -> Self {
        Self { max_text_bytes }
    }

    /// Returns the configured maximum UTF-8 byte length accepted on reads and writes.
    pub const fn max_text_bytes(&self) -> usize {
        self.max_text_bytes
    }

    /// Returns the non-destructive Windows clipboard sequence number
    /// (`GetClipboardSequenceNumber`).
    pub fn sequence_number(&self) -> u32 {
        forge_win32::clipboard_sequence_number()
    }

    /// Returns `true` when the Windows clipboard currently holds `CF_UNICODETEXT` without
    /// opening or modifying clipboard state.
    pub fn has_text_format(&self) -> bool {
        forge_win32::clipboard_has_unicode_text()
    }
}

impl ClipboardService for Win32ClipboardBackend {
    fn get_text(&self) -> Result<Option<String>> {
        let Some(text) = forge_win32::clipboard_get_text()? else {
            return Ok(None);
        };
        validate_byte_limit(
            "Win32ClipboardBackend::get_text",
            text.len(),
            self.max_text_bytes,
        )?;
        Ok(Some(text))
    }

    fn set_text(&mut self, text: &str) -> Result<()> {
        validate_byte_limit(
            "Win32ClipboardBackend::set_text",
            text.len(),
            self.max_text_bytes,
        )?;
        forge_win32::clipboard_set_text(text)
    }

    fn clear(&mut self) -> Result<()> {
        forge_win32::clipboard_clear()
    }
}

/// Safe handle to the Windows system clipboard (`CF_UNICODETEXT`).
///
/// Automated tests should prefer [`InMemoryClipboard`] so test runs never overwrite the
/// developer's active system clipboard.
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
    /// Returns a platform [`ForgeError`] if accessing the Windows clipboard fails.
    pub fn read_text(&self) -> Result<Option<String>> {
        forge_win32::read_clipboard_text()
    }

    /// Replaces the Windows clipboard with plain UTF-8 `text`.
    ///
    /// # Errors
    ///
    /// Returns a platform [`ForgeError`] if updating the Windows clipboard fails.
    pub fn write_text(&self, text: &str) -> Result<()> {
        forge_win32::write_clipboard_text(text)
    }
}

fn validate_byte_limit(context: &str, actual_bytes: usize, max_bytes: usize) -> Result<()> {
    if actual_bytes > max_bytes {
        return Err(ForgeError::new(
            ErrorCode::new(ErrorDomain::Platform, PLATFORM_CODE_CLIPBOARD),
            format!(
                "clipboard text payload of {actual_bytes} UTF-8 bytes exceeds max_text_bytes limit of {max_bytes}"
            ),
        )
        .with_context(context));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn in_memory_clipboard_round_trips_turkish_unicode_and_clear() -> Result<()> {
        let mut clipboard = InMemoryClipboard::new();
        assert!(clipboard.is_empty());
        assert_eq!(clipboard.get_text()?, None);

        let turkish = "İstanbul ığüşöçİĞÜŞÖÇ — FORGE Windows 11 🚀";
        clipboard.set_text(turkish)?;
        assert!(!clipboard.is_empty());
        assert_eq!(clipboard.get_text()?.as_deref(), Some(turkish));

        // Empty string is distinct from cleared state.
        clipboard.set_text("")?;
        assert_eq!(clipboard.get_text()?.as_deref(), Some(""));

        clipboard.clear()?;
        assert!(clipboard.is_empty());
        assert_eq!(clipboard.get_text()?, None);
        Ok(())
    }

    #[test]
    fn in_memory_clipboard_enforces_max_text_bytes_without_corrupting_prior_value() -> Result<()> {
        let mut clipboard = InMemoryClipboard::with_max_text_bytes(8);
        // "İstanbul" is 9 UTF-8 bytes ('İ' is 2 bytes + 7 ASCII bytes).
        assert_eq!("İstanbul".len(), 9);
        clipboard.set_text("şğü")?; // 6 UTF-8 bytes -> accepted
        assert_eq!(clipboard.get_text()?.as_deref(), Some("şğü"));

        let err = clipboard
            .set_text("İstanbul")
            .err()
            .unwrap_or_else(|| unreachable!("9-byte UTF-8 string must exceed 8-byte limit"));
        assert_eq!(err.domain(), ErrorDomain::Platform);
        assert_eq!(err.code().number(), PLATFORM_CODE_CLIPBOARD);
        // Prior clipboard text remains intact on rejected write.
        assert_eq!(clipboard.get_text()?.as_deref(), Some("şğü"));

        // Lowering limit also guards reads.
        clipboard.set_max_text_bytes(4);
        assert!(clipboard.get_text().is_err());
        Ok(())
    }

    #[test]
    fn windows_clipboard_rejects_oversized_write_before_touching_os() {
        let mut win_clip = WindowsClipboard::with_max_text_bytes(4);
        assert_eq!(win_clip.max_text_bytes(), 4);
        let res = win_clip.set_text("12345");
        assert!(res.is_err());
    }
}
