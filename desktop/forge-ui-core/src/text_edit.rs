//! UTF-8 char-boundary-safe editable text buffer and OS-independent clipboard contract.

use serde::{Deserialize, Serialize};

use crate::input::KeyEvent;

/// OS-independent plain-text clipboard interface.
///
/// Production desktop apps supply `SystemClipboard` (backed by Win32 `CF_UNICODETEXT`),
/// whereas automated tests supply [`MockClipboard`] so CI never overwrites the
/// developer's system clipboard.
pub trait Clipboard {
    /// Reads plain UTF-8 text from the clipboard, returning `None` if unavailable or empty.
    fn get_text(&mut self) -> Option<String>;

    /// Writes plain UTF-8 text to the clipboard, returning `true` if stored successfully.
    fn set_text(&mut self, text: &str) -> bool;
}

/// Deterministic in-memory [`Clipboard`] used by automated unit and integration tests.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MockClipboard {
    contents: Option<String>,
}

impl MockClipboard {
    /// Creates an empty [`MockClipboard`].
    pub const fn new() -> Self {
        Self { contents: None }
    }

    /// Creates a [`MockClipboard`] pre-populated with `text`.
    pub fn with_text(text: impl Into<String>) -> Self {
        Self {
            contents: Some(text.into()),
        }
    }

    /// Returns the currently stored clipboard text, if any.
    pub fn contents(&self) -> Option<&str> {
        self.contents.as_deref()
    }

    /// Clears the in-memory clipboard.
    pub fn clear(&mut self) {
        self.contents = None;
    }
}

impl Clipboard for MockClipboard {
    fn get_text(&mut self) -> Option<String> {
        self.contents.clone()
    }

    fn set_text(&mut self, text: &str) -> bool {
        self.contents = Some(text.to_owned());
        true
    }
}

/// UTF-8 char-boundary-safe single-line editable text state supporting caret navigation,
/// shift-selection, select-all, and clipboard operations.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TextEditState {
    text: String,
    caret: usize,
    selection_anchor: Option<usize>,
}

impl TextEditState {
    /// Creates an empty [`TextEditState`] with caret at byte index `0`.
    pub const fn new() -> Self {
        Self {
            text: String::new(),
            caret: 0,
            selection_anchor: None,
        }
    }

    /// Creates a [`TextEditState`] initialized with `text` and caret positioned at the end.
    pub fn with_text(text: impl Into<String>) -> Self {
        let content = sanitize_single_line(&text.into());
        let caret = content.len();
        Self {
            text: content,
            caret,
            selection_anchor: None,
        }
    }

    /// Returns the current UTF-8 text buffer.
    pub fn text(&self) -> &str {
        &self.text
    }

    /// Returns `true` when the text buffer is empty.
    pub fn is_empty(&self) -> bool {
        self.text.is_empty()
    }

    /// Returns the length of the buffer in UTF-8 bytes.
    pub fn len_bytes(&self) -> usize {
        self.text.len()
    }

    /// Returns the number of Unicode scalar values (`char`s) in the buffer.
    pub fn len_chars(&self) -> usize {
        self.text.chars().count()
    }

    /// Returns the current caret position as a valid UTF-8 byte offset (`0..=text.len()`).
    pub const fn caret(&self) -> usize {
        self.caret
    }

    /// Returns the current caret position counted in Unicode scalar values.
    pub fn caret_char_index(&self) -> usize {
        self.text[..self.caret].chars().count()
    }

    /// Returns the ordered `(start, end)` UTF-8 byte range of the active selection, if
    /// non-empty.
    pub fn selection_range(&self) -> Option<(usize, usize)> {
        let anchor = self.selection_anchor?;
        match anchor.cmp(&self.caret) {
            core::cmp::Ordering::Equal => None,
            core::cmp::Ordering::Less => Some((anchor, self.caret)),
            core::cmp::Ordering::Greater => Some((self.caret, anchor)),
        }
    }

    /// Returns the currently selected text slice, if any.
    pub fn selected_text(&self) -> Option<&str> {
        let (start, end) = self.selection_range()?;
        self.text.get(start..end)
    }

    /// Clears any active selection without moving the caret.
    pub fn clear_selection(&mut self) {
        self.selection_anchor = None;
    }

    /// Replaces the entire text buffer, moving the caret to the end and clearing selection.
    pub fn set_text(&mut self, text: impl Into<String>) {
        self.text = sanitize_single_line(&text.into());
        self.caret = self.text.len();
        self.selection_anchor = None;
    }

    /// Moves the caret to `byte_index`, clamping safely to a valid UTF-8 char boundary.
    pub fn set_caret(&mut self, byte_index: usize) {
        self.caret = snap_char_boundary(&self.text, byte_index);
        self.selection_anchor = None;
    }

    /// Inserts a single character at the caret, replacing any active selection.
    ///
    /// Control characters (such as `\r`, `\n`, `\0`) are ignored for single-line safety.
    pub fn insert_char(&mut self, ch: char) -> bool {
        if ch.is_control() {
            return false;
        }
        let _ = self.delete_selection();
        self.text.insert(self.caret, ch);
        self.caret += ch.len_utf8();
        true
    }

    /// Inserts a UTF-8 string slice at the caret, replacing any active selection.
    ///
    /// Line breaks and control characters are stripped for single-line input safety.
    pub fn insert_str(&mut self, s: &str) -> bool {
        let clean = sanitize_single_line(s);
        if clean.is_empty() {
            return false;
        }
        let _ = self.delete_selection();
        self.text.insert_str(self.caret, &clean);
        self.caret += clean.len();
        true
    }

    /// Deletes the active selection if one exists, returning `true` when text was removed.
    pub fn delete_selection(&mut self) -> bool {
        let Some((start, end)) = self.selection_range() else {
            self.selection_anchor = None;
            return false;
        };
        self.text.replace_range(start..end, "");
        self.caret = start;
        self.selection_anchor = None;
        true
    }

    /// Deletes the active selection or the Unicode scalar value immediately preceding the caret.
    pub fn backspace(&mut self) -> bool {
        if self.delete_selection() {
            return true;
        }
        if self.caret == 0 {
            return false;
        }
        let prev = prev_char_boundary(&self.text, self.caret);
        self.text.replace_range(prev..self.caret, "");
        self.caret = prev;
        true
    }

    /// Deletes the active selection or the Unicode scalar value immediately following the caret.
    pub fn delete(&mut self) -> bool {
        if self.delete_selection() {
            return true;
        }
        if self.caret >= self.text.len() {
            return false;
        }
        let next = next_char_boundary(&self.text, self.caret);
        self.text.replace_range(self.caret..next, "");
        true
    }

    /// Moves the caret one character left, optionally extending the selection.
    pub fn move_left(&mut self, extend_selection: bool) {
        if extend_selection {
            if self.selection_anchor.is_none() {
                self.selection_anchor = Some(self.caret);
            }
            self.caret = prev_char_boundary(&self.text, self.caret);
        } else if let Some((start, _)) = self.selection_range() {
            self.caret = start;
            self.selection_anchor = None;
        } else {
            self.caret = prev_char_boundary(&self.text, self.caret);
            self.selection_anchor = None;
        }
    }

    /// Moves the caret one character right, optionally extending the selection.
    pub fn move_right(&mut self, extend_selection: bool) {
        if extend_selection {
            if self.selection_anchor.is_none() {
                self.selection_anchor = Some(self.caret);
            }
            self.caret = next_char_boundary(&self.text, self.caret);
        } else if let Some((_, end)) = self.selection_range() {
            self.caret = end;
            self.selection_anchor = None;
        } else {
            self.caret = next_char_boundary(&self.text, self.caret);
            self.selection_anchor = None;
        }
    }

    /// Moves the caret to the start of the buffer (`0`), optionally extending the selection.
    pub fn move_home(&mut self, extend_selection: bool) {
        if extend_selection {
            if self.selection_anchor.is_none() {
                self.selection_anchor = Some(self.caret);
            }
        } else {
            self.selection_anchor = None;
        }
        self.caret = 0;
    }

    /// Moves the caret to the end of the buffer, optionally extending the selection.
    pub fn move_end(&mut self, extend_selection: bool) {
        if extend_selection {
            if self.selection_anchor.is_none() {
                self.selection_anchor = Some(self.caret);
            }
        } else {
            self.selection_anchor = None;
        }
        self.caret = self.text.len();
    }

    /// Selects the entire buffer when non-empty.
    pub fn select_all(&mut self) {
        if self.text.is_empty() {
            self.caret = 0;
            self.selection_anchor = None;
        } else {
            self.selection_anchor = Some(0);
            self.caret = self.text.len();
        }
    }

    /// Copies the currently selected text to `clipboard`, returning `true` when copied.
    pub fn copy(&self, clipboard: &mut dyn Clipboard) -> bool {
        if let Some(selected) = self.selected_text() {
            clipboard.set_text(selected)
        } else {
            false
        }
    }

    /// Copies the currently selected text to `clipboard` and removes it from the buffer.
    pub fn cut(&mut self, clipboard: &mut dyn Clipboard) -> bool {
        if let Some(selected) = self.selected_text() {
            let copied = selected.to_owned();
            if clipboard.set_text(&copied) {
                return self.delete_selection();
            }
        }
        false
    }

    /// Reads text from `clipboard` and inserts it at the caret (replacing any selection).
    pub fn paste(&mut self, clipboard: &mut dyn Clipboard) -> bool {
        if let Some(pasted) = clipboard.get_text() {
            self.insert_str(&pasted)
        } else {
            false
        }
    }

    /// Applies a [`KeyEvent`] to this editable text buffer using `clipboard` for copy/cut/paste
    /// shortcuts, returning `true` if text, caret, selection, or clipboard was affected.
    pub fn handle_key(&mut self, key: KeyEvent, clipboard: &mut dyn Clipboard) -> bool {
        let before_caret = self.caret;
        let before_anchor = self.selection_anchor;
        match key {
            KeyEvent::Char(ch) => self.insert_char(ch),
            KeyEvent::Backspace => self.backspace(),
            KeyEvent::Delete => self.delete(),
            KeyEvent::Left(mods) => {
                self.move_left(mods.shift);
                self.caret != before_caret || self.selection_anchor != before_anchor
            }
            KeyEvent::Right(mods) => {
                self.move_right(mods.shift);
                self.caret != before_caret || self.selection_anchor != before_anchor
            }
            KeyEvent::Home(mods) => {
                self.move_home(mods.shift);
                self.caret != before_caret || self.selection_anchor != before_anchor
            }
            KeyEvent::End(mods) => {
                self.move_end(mods.shift);
                self.caret != before_caret || self.selection_anchor != before_anchor
            }
            KeyEvent::SelectAll => {
                self.select_all();
                self.caret != before_caret || self.selection_anchor != before_anchor
            }
            KeyEvent::Copy => self.copy(clipboard),
            KeyEvent::Cut => self.cut(clipboard),
            KeyEvent::Paste => self.paste(clipboard),
            KeyEvent::Up(_)
            | KeyEvent::Down(_)
            | KeyEvent::PageUp(_)
            | KeyEvent::PageDown(_)
            | KeyEvent::Tab
            | KeyEvent::BackTab
            | KeyEvent::Enter
            | KeyEvent::Space
            | KeyEvent::Escape
            | KeyEvent::Shortcut(_) => false,
        }
    }
}

fn sanitize_single_line(input: &str) -> String {
    input.chars().filter(|ch| !ch.is_control()).collect()
}

fn snap_char_boundary(text: &str, index: usize) -> usize {
    let mut clamped = index.min(text.len());
    while clamped > 0 && !text.is_char_boundary(clamped) {
        clamped -= 1;
    }
    clamped
}

fn prev_char_boundary(text: &str, byte_index: usize) -> usize {
    let clamped = snap_char_boundary(text, byte_index);
    if clamped == 0 {
        return 0;
    }
    text[..clamped]
        .char_indices()
        .next_back()
        .map_or(0, |(idx, _)| idx)
}

fn next_char_boundary(text: &str, byte_index: usize) -> usize {
    let clamped = snap_char_boundary(text, byte_index);
    if clamped >= text.len() {
        return text.len();
    }
    text[clamped..]
        .chars()
        .next()
        .map_or(text.len(), |ch| clamped + ch.len_utf8())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::input::Modifiers;

    #[test]
    fn utf8_char_boundary_editing_selection_and_clipboard() {
        let mut edit = TextEditState::with_text("Türkçe");
        let mut clipboard = MockClipboard::new();

        // Append multi-byte emoji safely.
        assert!(edit.insert_char(' '));
        assert!(edit.insert_char('🚀'));
        assert_eq!(edit.text(), "Türkçe 🚀");

        // Backspace deletes whole multi-byte emoji cleanly.
        assert!(edit.backspace());
        assert_eq!(edit.text(), "Türkçe ");

        // Shift+Left selects trailing space + 'e', then Cut into MockClipboard.
        assert!(edit.handle_key(KeyEvent::Left(Modifiers::SHIFT), &mut clipboard));
        assert!(edit.handle_key(KeyEvent::Left(Modifiers::SHIFT), &mut clipboard));
        assert_eq!(edit.selected_text(), Some("e "));
        assert!(edit.handle_key(KeyEvent::Cut, &mut clipboard));
        assert_eq!(clipboard.contents(), Some("e "));
        assert_eq!(edit.text(), "Türkç");

        // Home + Delete removes 'T', then Paste restores "e " at start.
        assert!(edit.handle_key(KeyEvent::Home(Modifiers::NONE), &mut clipboard));
        assert!(edit.handle_key(KeyEvent::Delete, &mut clipboard));
        assert_eq!(edit.text(), "ürkç");
        assert!(edit.handle_key(KeyEvent::Paste, &mut clipboard));
        assert_eq!(edit.text(), "e ürkç");

        // SelectAll + Copy + End + Paste duplicates text.
        assert!(edit.handle_key(KeyEvent::SelectAll, &mut clipboard));
        assert_eq!(edit.selected_text(), Some("e ürkç"));
        assert!(edit.handle_key(KeyEvent::Copy, &mut clipboard));
        assert_eq!(clipboard.contents(), Some("e ürkç"));
        let _ = edit.handle_key(KeyEvent::End(Modifiers::NONE), &mut clipboard);
        assert!(edit.handle_key(KeyEvent::Paste, &mut clipboard));
        assert_eq!(edit.text(), "e ürkçe ürkç");
    }

    #[test]
    fn sanitize_strips_newlines_and_control_characters() {
        let mut edit = TextEditState::new();
        let mut clipboard = MockClipboard::with_text("Hello\r\nWorld\t!");
        assert!(edit.paste(&mut clipboard));
        assert_eq!(edit.text(), "HelloWorld!");
        assert!(!edit.insert_char('\n'));
    }
}
