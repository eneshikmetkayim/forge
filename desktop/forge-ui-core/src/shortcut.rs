//! Global and scoped keyboard accelerator routing (`KeyCode`, `KeyChord`, `ShortcutId`,
//! `ShortcutScope`, and `ShortcutRegistry`).
//!
//! `ShortcutRegistry` provides deterministic, conflict-checked keyboard shortcut lookup
//! with scoped context precedence (`Scoped(scope_id)` over `Global`) and Windows 11
//! canonical shortcut hint formatting (e.g., `"Ctrl+Shift+S"`, `"Ctrl+Tab"`, `"F5"`).

use core::fmt;
use std::collections::HashMap;

use forge_foundation::{ErrorCode, ForgeError, Result};
use serde::{Deserialize, Serialize};

use crate::input::{KeyEvent, Modifiers};

/// Strongly typed logical keyboard key code for accelerator chords.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyCode {
    /// Character key (ASCII letters normalize to uppercase via [`Self::normalized`]).
    Char(char),
    /// Tab key (`VK_TAB`).
    Tab,
    /// Enter / Return key (`VK_RETURN`).
    Enter,
    /// Spacebar (`VK_SPACE`).
    Space,
    /// Escape key (`VK_ESCAPE`).
    Escape,
    /// Backspace key (`VK_BACK`).
    Backspace,
    /// Delete key (`VK_DELETE`).
    Delete,
    /// Left arrow key (`VK_LEFT`).
    Left,
    /// Right arrow key (`VK_RIGHT`).
    Right,
    /// Up arrow key (`VK_UP`).
    Up,
    /// Down arrow key (`VK_DOWN`).
    Down,
    /// Home key (`VK_HOME`).
    Home,
    /// End key (`VK_END`).
    End,
    /// Page Up key (`VK_PRIOR`).
    PageUp,
    /// Page Down key (`VK_NEXT`).
    PageDown,
    /// Function key (`1..=24`, e.g. `KeyCode::F(5)` for `F5`).
    F(u8),
}

impl KeyCode {
    /// Creates a [`KeyCode::Char`] normalizing ASCII lowercase letters `'a'..='z'` to
    /// uppercase `'A'..='Z'`.
    pub const fn char(ch: char) -> Self {
        Self::Char(ch.to_ascii_uppercase())
    }

    /// Returns a normalized copy of this [`KeyCode`] (ASCII letters uppercased).
    #[must_use]
    pub const fn normalized(self) -> Self {
        match self {
            Self::Char(ch) => Self::Char(ch.to_ascii_uppercase()),
            other => other,
        }
    }

    /// Formats the key name according to Windows 11 Fluent 2 menu accelerator conventions.
    pub fn display_name(self) -> String {
        match self.normalized() {
            Self::Char(ch) => ch.to_string(),
            Self::Tab => String::from("Tab"),
            Self::Enter => String::from("Enter"),
            Self::Space => String::from("Space"),
            Self::Escape => String::from("Esc"),
            Self::Backspace => String::from("Backspace"),
            Self::Delete => String::from("Del"),
            Self::Left => String::from("Left"),
            Self::Right => String::from("Right"),
            Self::Up => String::from("Up"),
            Self::Down => String::from("Down"),
            Self::Home => String::from("Home"),
            Self::End => String::from("End"),
            Self::PageUp => String::from("PageUp"),
            Self::PageDown => String::from("PageDown"),
            Self::F(n) => format!("F{n}"),
        }
    }
}

impl fmt::Display for KeyCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.display_name())
    }
}

/// Strongly typed keyboard accelerator chord (`modifiers` + `key`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct KeyChord {
    /// Active keyboard modifiers (`ctrl`, `alt`, `shift`).
    pub modifiers: Modifiers,
    /// Logical key code.
    pub key: KeyCode,
}

impl KeyChord {
    /// Creates a [`KeyChord`] with normalized [`KeyCode`].
    pub const fn new(modifiers: Modifiers, key: KeyCode) -> Self {
        Self {
            modifiers,
            key: key.normalized(),
        }
    }

    /// Creates an unmodified [`KeyChord`] (e.g., `F5` or `Escape`).
    pub const fn plain(key: KeyCode) -> Self {
        Self::new(Modifiers::NONE, key)
    }

    /// Creates a `Ctrl+<key>` [`KeyChord`].
    pub const fn ctrl(key: KeyCode) -> Self {
        Self::new(Modifiers::CTRL, key)
    }

    /// Creates a `Ctrl+Shift+<key>` [`KeyChord`].
    pub const fn ctrl_shift(key: KeyCode) -> Self {
        Self::new(Modifiers::CTRL_SHIFT, key)
    }

    /// Creates an `Alt+<key>` [`KeyChord`].
    pub const fn alt(key: KeyCode) -> Self {
        Self::new(Modifiers::ALT, key)
    }

    /// Creates an unmodified function-key chord (`F1..=F24`).
    pub const fn function(number: u8) -> Self {
        Self::plain(KeyCode::F(number))
    }

    /// Returns a normalized copy of this [`KeyChord`].
    #[must_use]
    pub const fn normalized(self) -> Self {
        Self {
            modifiers: self.modifiers,
            key: self.key.normalized(),
        }
    }

    /// Extracts a normalized [`KeyChord`] from a [`KeyEvent`] when it represents a
    /// routable key or shortcut (plain printable [`KeyEvent::Char`] input returns `None`
    /// so text typing never collides with accelerator chords).
    pub const fn from_key_event(event: KeyEvent) -> Option<Self> {
        match event {
            KeyEvent::Shortcut(chord) => Some(chord.normalized()),
            KeyEvent::SelectAll => Some(Self::ctrl(KeyCode::Char('A'))),
            KeyEvent::Copy => Some(Self::ctrl(KeyCode::Char('C'))),
            KeyEvent::Paste => Some(Self::ctrl(KeyCode::Char('V'))),
            KeyEvent::Cut => Some(Self::ctrl(KeyCode::Char('X'))),
            KeyEvent::Tab => Some(Self::plain(KeyCode::Tab)),
            KeyEvent::BackTab => Some(Self::new(Modifiers::SHIFT, KeyCode::Tab)),
            KeyEvent::Enter => Some(Self::plain(KeyCode::Enter)),
            KeyEvent::Space => Some(Self::plain(KeyCode::Space)),
            KeyEvent::Escape => Some(Self::plain(KeyCode::Escape)),
            KeyEvent::Backspace => Some(Self::plain(KeyCode::Backspace)),
            KeyEvent::Delete => Some(Self::plain(KeyCode::Delete)),
            KeyEvent::Left(mods) => Some(Self::new(mods, KeyCode::Left)),
            KeyEvent::Right(mods) => Some(Self::new(mods, KeyCode::Right)),
            KeyEvent::Up(mods) => Some(Self::new(mods, KeyCode::Up)),
            KeyEvent::Down(mods) => Some(Self::new(mods, KeyCode::Down)),
            KeyEvent::Home(mods) => Some(Self::new(mods, KeyCode::Home)),
            KeyEvent::End(mods) => Some(Self::new(mods, KeyCode::End)),
            KeyEvent::PageUp(mods) => Some(Self::new(mods, KeyCode::PageUp)),
            KeyEvent::PageDown(mods) => Some(Self::new(mods, KeyCode::PageDown)),
            KeyEvent::Char(_) => None,
        }
    }

    /// Formats this chord as a human-readable Windows 11 shortcut hint (e.g.
    /// `"Ctrl+Shift+S"`, `"Ctrl+Tab"`, `"Alt+Left"`, `"F5"`).
    pub fn format_windows_hint(&self) -> String {
        let mut parts: Vec<String> = Vec::with_capacity(4);
        if self.modifiers.ctrl {
            parts.push(String::from("Ctrl"));
        }
        if self.modifiers.alt {
            parts.push(String::from("Alt"));
        }
        if self.modifiers.shift {
            parts.push(String::from("Shift"));
        }
        parts.push(self.key.display_name());
        parts.join("+")
    }
}

impl fmt::Display for KeyChord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.format_windows_hint())
    }
}

/// Strongly typed command identifier registered in a [`ShortcutRegistry`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ShortcutId(pub String);

impl ShortcutId {
    /// Creates a new [`ShortcutId`].
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }

    /// Returns the underlying string identifier.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl From<&str> for ShortcutId {
    fn from(value: &str) -> Self {
        Self(value.to_owned())
    }
}

impl From<String> for ShortcutId {
    fn from(value: String) -> Self {
        Self(value)
    }
}

impl fmt::Display for ShortcutId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Activation context scope for a [`ShortcutBinding`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShortcutScope {
    /// Active across the entire application window unless shadowed by a scoped binding.
    #[default]
    Global,
    /// Active only when the named context scope is in the active scope stack (e.g., `"editor"`, `"tabs"`).
    Scoped(String),
}

impl ShortcutScope {
    /// Creates a [`ShortcutScope::Scoped`] value for `scope_id`.
    pub fn scoped(scope_id: impl Into<String>) -> Self {
        Self::Scoped(scope_id.into())
    }
}

/// Registered keyboard shortcut entry associating a [`ShortcutId`] with a [`KeyChord`]
/// and [`ShortcutScope`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShortcutBinding {
    /// Unique command identifier.
    pub id: ShortcutId,
    /// Normalized keyboard chord.
    pub chord: KeyChord,
    /// Context scope (`Global` or `Scoped(scope_id)`).
    pub scope: ShortcutScope,
    /// Human-readable command description.
    pub description: String,
    /// Whether the binding is currently enabled for matching.
    pub enabled: bool,
}

/// Deterministic, conflict-checked global and scoped keyboard accelerator router.
///
/// Scoped bindings take deterministic priority over [`ShortcutScope::Global`] bindings
/// in the exact order scopes are provided to [`Self::match_chord`] /
/// [`Self::match_key_event`]. Duplicate conflicting chords within the same
/// [`ShortcutScope`] are rejected on registration.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShortcutRegistry {
    bindings: Vec<ShortcutBinding>,
    chord_index: HashMap<(ShortcutScope, KeyChord), usize>,
    id_index: HashMap<ShortcutId, usize>,
}

impl ShortcutRegistry {
    /// Creates an empty [`ShortcutRegistry`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a named shortcut binding for `chord` in `scope`.
    ///
    /// # Errors
    ///
    /// Returns [`ForgeError`] with [`ErrorCode::INVALID_CONTRACT`] if:
    /// - `id` is empty or already registered,
    /// - `scope` is `Scoped("")` (empty scope name), or
    /// - another command is already bound to the same normalized `chord` in the same `scope`.
    pub fn register(
        &mut self,
        id: impl Into<ShortcutId>,
        chord: KeyChord,
        scope: ShortcutScope,
        description: impl Into<String>,
    ) -> Result<()> {
        let id = id.into();
        if id.as_str().trim().is_empty() {
            return Err(ForgeError::new(
                ErrorCode::INVALID_CONTRACT,
                "shortcut id must not be empty",
            ));
        }
        if let ShortcutScope::Scoped(ref s) = scope
            && s.trim().is_empty()
        {
            return Err(ForgeError::new(
                ErrorCode::INVALID_CONTRACT,
                "shortcut scope name must not be empty",
            ));
        }
        let normalized = chord.normalized();
        if self.id_index.contains_key(&id) {
            return Err(ForgeError::new(
                ErrorCode::INVALID_CONTRACT,
                format!("duplicate shortcut id '{}'", id.as_str()),
            ));
        }
        let key = (scope.clone(), normalized);
        if let Some(&existing_idx) = self.chord_index.get(&key) {
            let existing_id = &self.bindings[existing_idx].id;
            return Err(ForgeError::new(
                ErrorCode::INVALID_CONTRACT,
                format!(
                    "conflicting shortcut chord '{}' in scope {:?}: already bound to '{}'",
                    normalized.format_windows_hint(),
                    scope,
                    existing_id
                ),
            ));
        }

        let idx = self.bindings.len();
        self.bindings.push(ShortcutBinding {
            id: id.clone(),
            chord: normalized,
            scope,
            description: description.into(),
            enabled: true,
        });
        self.chord_index.insert(key, idx);
        self.id_index.insert(id, idx);
        Ok(())
    }

    /// Convenience helper to register a [`ShortcutScope::Global`] shortcut binding.
    ///
    /// # Errors
    ///
    /// Propagates conflict or validation errors from [`Self::register`].
    pub fn register_global(
        &mut self,
        id: impl Into<ShortcutId>,
        chord: KeyChord,
        description: impl Into<String>,
    ) -> Result<()> {
        self.register(id, chord, ShortcutScope::Global, description)
    }

    /// Convenience helper to register a [`ShortcutScope::Scoped`] shortcut binding.
    ///
    /// # Errors
    ///
    /// Propagates conflict or validation errors from [`Self::register`].
    pub fn register_scoped(
        &mut self,
        scope_id: impl Into<String>,
        id: impl Into<ShortcutId>,
        chord: KeyChord,
        description: impl Into<String>,
    ) -> Result<()> {
        self.register(
            id,
            chord,
            ShortcutScope::Scoped(scope_id.into()),
            description,
        )
    }

    /// Removes the binding for `id`, rebuilding lookup indices cleanly. Returns `true` if
    /// a binding was removed.
    pub fn unregister(&mut self, id: &ShortcutId) -> bool {
        let Some(&idx) = self.id_index.get(id) else {
            return false;
        };
        let _ = self.bindings.remove(idx);
        self.rebuild_indices();
        true
    }

    /// Enables or disables a registered binding by `id`. Returns `true` if found.
    pub fn set_enabled(&mut self, id: &ShortcutId, enabled: bool) -> bool {
        let Some(&idx) = self.id_index.get(id) else {
            return false;
        };
        if let Some(binding) = self.bindings.get_mut(idx) {
            binding.enabled = enabled;
            return true;
        }
        false
    }

    /// Resolves `chord` deterministically against `active_scopes` (in priority order, first
    /// matching enabled scope wins), falling back to [`ShortcutScope::Global`].
    pub fn match_chord(&self, chord: KeyChord, active_scopes: &[&str]) -> Option<&ShortcutBinding> {
        let normalized = chord.normalized();
        for &scope_name in active_scopes {
            let scope_key = (ShortcutScope::Scoped(scope_name.to_owned()), normalized);
            if let Some(&idx) = self.chord_index.get(&scope_key)
                && let Some(binding) = self.bindings.get(idx)
                && binding.enabled
            {
                return Some(binding);
            }
        }
        let global_key = (ShortcutScope::Global, normalized);
        self.chord_index
            .get(&global_key)
            .and_then(|&idx| self.bindings.get(idx))
            .filter(|binding| binding.enabled)
    }

    /// Resolves a [`KeyEvent`] against `active_scopes` and [`ShortcutScope::Global`].
    pub fn match_key_event(
        &self,
        event: KeyEvent,
        active_scopes: &[&str],
    ) -> Option<&ShortcutBinding> {
        let chord = KeyChord::from_key_event(event)?;
        self.match_chord(chord, active_scopes)
    }

    /// Looks up a registered [`ShortcutBinding`] by its [`ShortcutId`].
    pub fn binding(&self, id: &ShortcutId) -> Option<&ShortcutBinding> {
        self.id_index
            .get(id)
            .and_then(|&idx| self.bindings.get(idx))
    }

    /// Formats the Windows 11 shortcut hint string (e.g., `"Ctrl+Shift+S"`) for `id`, if
    /// registered.
    pub fn hint_for(&self, id: &ShortcutId) -> Option<String> {
        self.binding(id).map(|b| b.chord.format_windows_hint())
    }

    /// Returns all registered bindings in deterministic registration order.
    pub fn bindings(&self) -> &[ShortcutBinding] {
        &self.bindings
    }

    /// Returns the total number of registered bindings.
    pub fn len(&self) -> usize {
        self.bindings.len()
    }

    /// Returns `true` when no shortcuts are registered.
    pub fn is_empty(&self) -> bool {
        self.bindings.is_empty()
    }

    fn rebuild_indices(&mut self) {
        self.chord_index.clear();
        self.id_index.clear();
        for (idx, binding) in self.bindings.iter().enumerate() {
            self.chord_index
                .insert((binding.scope.clone(), binding.chord), idx);
            self.id_index.insert(binding.id.clone(), idx);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_windows_shortcut_hints_and_normalizes_case() {
        let save_as = KeyChord::ctrl_shift(KeyCode::Char('s'));
        assert_eq!(save_as.format_windows_hint(), "Ctrl+Shift+S");
        assert_eq!(save_as, KeyChord::ctrl_shift(KeyCode::Char('S')));

        assert_eq!(
            KeyChord::ctrl(KeyCode::Tab).format_windows_hint(),
            "Ctrl+Tab"
        );
        assert_eq!(
            KeyChord::ctrl_shift(KeyCode::Tab).format_windows_hint(),
            "Ctrl+Shift+Tab"
        );
        assert_eq!(KeyChord::function(5).format_windows_hint(), "F5");
        assert_eq!(
            KeyChord::new(Modifiers::new(true, true, true), KeyCode::char('k'))
                .format_windows_hint(),
            "Ctrl+Alt+Shift+K"
        );
    }

    #[test]
    fn enforces_scoped_precedence_and_rejects_same_scope_conflicts() -> Result<()> {
        let mut reg = ShortcutRegistry::new();
        reg.register_global("file.save", KeyChord::ctrl(KeyCode::char('s')), "Save")?;
        reg.register_scoped(
            "editor",
            "editor.save_buffer",
            KeyChord::ctrl(KeyCode::char('S')),
            "Save active buffer",
        )?;
        reg.register_global("run.debug", KeyChord::function(5), "Start Debugging")?;

        // Duplicate chord in same scope is rejected.
        let conflict = reg.register_global(
            "file.save_dup",
            KeyChord::ctrl(KeyCode::char('S')),
            "Duplicate Save",
        );
        assert!(conflict.is_err());

        // Scoped binding shadows Global when "editor" scope is active.
        let scoped_hit = reg.match_key_event(
            KeyEvent::Shortcut(KeyChord::ctrl(KeyCode::char('s'))),
            &["editor"],
        );
        assert_eq!(
            scoped_hit.map(|b| b.id.as_str()),
            Some("editor.save_buffer")
        );

        // Falls back to Global when scope is not active.
        let global_hit = reg.match_key_event(
            KeyEvent::Shortcut(KeyChord::ctrl(KeyCode::char('s'))),
            &["tree"],
        );
        assert_eq!(global_hit.map(|b| b.id.as_str()), Some("file.save"));

        // Function key matches globally.
        let f5_hit = reg.match_key_event(KeyEvent::Shortcut(KeyChord::function(5)), &[]);
        assert_eq!(f5_hit.map(|b| b.id.as_str()), Some("run.debug"));

        // Hint lookup works by ShortcutId.
        assert_eq!(
            reg.hint_for(&ShortcutId::new("file.save")).as_deref(),
            Some("Ctrl+S")
        );
        Ok(())
    }
}
