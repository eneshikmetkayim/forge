//! Fluent 2 `ComboBox` state machine supporting dropdown open/close, keyboard navigation
//! (`Alt+Down`/`Space`/`Enter`/`Escape`/`Up`/`Down`/`Home`/`End`), and deterministic
//! type-ahead prefix filtering.

use forge_ui_core::KeyEvent;
use serde::{Deserialize, Serialize};

/// Deterministic timeout (in ms) after which the type-ahead prefix buffer clears.
pub const COMBO_TYPE_AHEAD_RESET_MS: f32 = 900.0;

/// Deterministic controller state for a Fluent 2 `ComboBox`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ComboBoxState {
    /// Ordered selectable option labels.
    pub items: Vec<String>,
    /// Currently committed selected option index, if any.
    pub selected_index: Option<usize>,
    /// Currently highlighted option index while the dropdown overlay is open.
    pub highlighted_index: Option<usize>,
    /// Whether the dropdown overlay list is currently expanded.
    pub expanded: bool,
    /// Placeholder label displayed when `selected_index` is `None`.
    pub placeholder: String,
    /// Accessible label describing the `ComboBox` purpose.
    pub label: String,
    /// Accumulated lowercase prefix characters for type-ahead filtering.
    pub type_ahead_buffer: String,
    /// Deterministic elapsed milliseconds since the last type-ahead character.
    pub type_ahead_elapsed_ms: f32,
    /// Whether the `ComboBox` accepts pointer and keyboard interaction.
    pub enabled: bool,
}

impl ComboBoxState {
    /// Creates an enabled, collapsed [`ComboBoxState`] with the given `label`, `placeholder`,
    /// and option `items`.
    pub fn new(
        label: impl Into<String>,
        placeholder: impl Into<String>,
        items: Vec<String>,
    ) -> Self {
        Self {
            items,
            selected_index: None,
            highlighted_index: None,
            expanded: false,
            placeholder: placeholder.into(),
            label: label.into(),
            type_ahead_buffer: String::new(),
            type_ahead_elapsed_ms: 0.0,
            enabled: true,
        }
    }

    /// Sets the initial selected index (clamped safely to `< items.len()`).
    #[must_use]
    pub fn with_selected(mut self, index: Option<usize>) -> Self {
        let clamped = index.filter(|&i| i < self.items.len());
        self.selected_index = clamped;
        self.highlighted_index = clamped;
        self
    }

    /// Returns the currently selected option text, if any.
    pub fn selected_text(&self) -> Option<&str> {
        self.selected_index
            .and_then(|idx| self.items.get(idx))
            .map(String::as_str)
    }

    /// Returns `true` when the dropdown popup list is expanded.
    pub const fn is_expanded(&self) -> bool {
        self.expanded
    }

    /// Opens the dropdown overlay list, initializing `highlighted_index` to the current
    /// selection (or `0` when non-empty).
    pub fn open(&mut self) -> bool {
        if !self.enabled || self.expanded {
            return false;
        }
        self.expanded = true;
        self.highlighted_index = self
            .selected_index
            .or_else(|| (!self.items.is_empty()).then_some(0));
        self.type_ahead_buffer.clear();
        self.type_ahead_elapsed_ms = 0.0;
        true
    }

    /// Closes the dropdown overlay list without altering `selected_index` (cancel semantics).
    pub fn close(&mut self) -> bool {
        if !self.expanded {
            return false;
        }
        self.expanded = false;
        self.highlighted_index = self.selected_index;
        self.type_ahead_buffer.clear();
        self.type_ahead_elapsed_ms = 0.0;
        true
    }

    /// Toggles the dropdown overlay open or closed.
    pub fn toggle(&mut self) -> bool {
        if self.expanded {
            self.close()
        } else {
            self.open()
        }
    }

    /// Commits option `index` as the active selection and closes the dropdown.
    pub fn select(&mut self, index: usize) -> bool {
        if !self.enabled || index >= self.items.len() {
            return false;
        }
        let changed = self.selected_index != Some(index) || self.expanded;
        self.selected_index = Some(index);
        self.highlighted_index = Some(index);
        self.expanded = false;
        self.type_ahead_buffer.clear();
        self.type_ahead_elapsed_ms = 0.0;
        changed
    }

    /// Deterministically advances the type-ahead reset timer by `dt_ms` milliseconds.
    pub fn tick(&mut self, dt_ms: f32) {
        if self.type_ahead_buffer.is_empty() || !dt_ms.is_finite() || dt_ms <= 0.0 {
            return;
        }
        self.type_ahead_elapsed_ms += dt_ms;
        if self.type_ahead_elapsed_ms >= COMBO_TYPE_AHEAD_RESET_MS {
            self.type_ahead_buffer.clear();
            self.type_ahead_elapsed_ms = 0.0;
        }
    }

    /// Applies a printable character to the case-insensitive type-ahead prefix filter.
    ///
    /// When the dropdown is open, updates `highlighted_index`. When closed, immediately
    /// updates `selected_index` (matching native Windows `ComboBox` behavior).
    pub fn handle_type_ahead(&mut self, ch: char) -> bool {
        if !self.enabled || ch.is_control() || self.items.is_empty() {
            return false;
        }
        let lower: String = ch.to_lowercase().collect();
        self.type_ahead_buffer.push_str(&lower);
        self.type_ahead_elapsed_ms = 0.0;

        let matched = self.find_prefix_match(&self.type_ahead_buffer).or_else(|| {
            if self.type_ahead_buffer.chars().count() > 1 {
                // Retry single-char cycling from the item after the current focus.
                self.type_ahead_buffer.clear();
                self.type_ahead_buffer.push_str(&lower);
                self.find_prefix_match_cycling(&lower)
            } else {
                None
            }
        });

        let Some(target) = matched else {
            return false;
        };

        if self.expanded {
            let changed = self.highlighted_index != Some(target);
            self.highlighted_index = Some(target);
            changed
        } else {
            let changed = self.selected_index != Some(target);
            self.selected_index = Some(target);
            self.highlighted_index = Some(target);
            changed
        }
    }

    fn find_prefix_match(&self, prefix_lower: &str) -> Option<usize> {
        self.items
            .iter()
            .position(|item| item.to_lowercase().starts_with(prefix_lower))
    }

    fn find_prefix_match_cycling(&self, prefix_lower: &str) -> Option<usize> {
        let len = self.items.len();
        let current = if self.expanded {
            self.highlighted_index
        } else {
            self.selected_index
        };
        let start = current.map_or(0, |idx| (idx + 1) % len);
        for offset in 0..len {
            let idx = (start + offset) % len;
            if self.items[idx].to_lowercase().starts_with(prefix_lower) {
                return Some(idx);
            }
        }
        None
    }

    /// Processes keyboard interaction (`Alt+Down`, `Alt+Up`, `Space`, `Enter`, `Escape`,
    /// `Up`, `Down`, `Home`, `End`, and printable type-ahead `Char`), returning `true` when
    /// state changed.
    pub fn handle_key(&mut self, key: KeyEvent) -> bool {
        if !self.enabled {
            return false;
        }
        match key {
            KeyEvent::Down(mods) if mods.alt => self.open(),
            KeyEvent::Up(mods) if mods.alt => self.close(),
            KeyEvent::Escape => self.close(),
            KeyEvent::Space | KeyEvent::Enter => {
                if self.expanded {
                    if let Some(target) = self.highlighted_index {
                        self.select(target)
                    } else {
                        self.close()
                    }
                } else {
                    self.open()
                }
            }
            KeyEvent::Down(_) => self.step_index(1),
            KeyEvent::Up(_) => self.step_index(-1),
            KeyEvent::Home(_) => self.jump_to(0),
            KeyEvent::End(_) => {
                let last = self.items.len().saturating_sub(1);
                self.jump_to(last)
            }
            KeyEvent::Char(ch) => self.handle_type_ahead(ch),
            _ => false,
        }
    }

    fn step_index(&mut self, delta: isize) -> bool {
        if self.items.is_empty() {
            return false;
        }
        let last = self.items.len() - 1;
        let base = if self.expanded {
            self.highlighted_index.or(self.selected_index)
        } else {
            self.selected_index
        };
        let next = match (base, delta.cmp(&0)) {
            (None, _) => 0,
            (Some(idx), core::cmp::Ordering::Greater) => (idx + 1).min(last),
            (Some(idx), core::cmp::Ordering::Less) => idx.saturating_sub(1),
            (Some(idx), core::cmp::Ordering::Equal) => idx,
        };
        self.jump_to(next)
    }

    fn jump_to(&mut self, target: usize) -> bool {
        if target >= self.items.len() {
            return false;
        }
        if self.expanded {
            let changed = self.highlighted_index != Some(target);
            self.highlighted_index = Some(target);
            changed
        } else {
            let changed = self.selected_index != Some(target);
            self.selected_index = Some(target);
            self.highlighted_index = Some(target);
            changed
        }
    }
}

#[cfg(test)]
mod tests {
    use forge_ui_core::Modifiers;

    use super::*;

    fn sample_combo() -> ComboBoxState {
        ComboBoxState::new(
            "Backdrop Material",
            "Choose material...",
            vec![
                String::from("Mica"),
                String::from("Mica Alt"),
                String::from("Acrylic"),
                String::from("Solid"),
            ],
        )
        .with_selected(Some(0))
    }

    #[test]
    fn keyboard_open_navigate_select_and_escape_cancel() {
        let mut combo = sample_combo();
        assert!(!combo.is_expanded());
        assert_eq!(combo.selected_text(), Some("Mica"));

        // Alt+Down opens dropdown.
        assert!(combo.handle_key(KeyEvent::Down(Modifiers::ALT)));
        assert!(combo.is_expanded());
        assert_eq!(combo.highlighted_index, Some(0));

        // Down highlights "Mica Alt" -> "Acrylic", Escape cancels without changing selection.
        assert!(combo.handle_key(KeyEvent::Down(Modifiers::NONE)));
        assert!(combo.handle_key(KeyEvent::Down(Modifiers::NONE)));
        assert_eq!(combo.highlighted_index, Some(2));
        assert!(combo.handle_key(KeyEvent::Escape));
        assert!(!combo.is_expanded());
        assert_eq!(combo.selected_index, Some(0));

        // Space opens, Down highlights "Mica Alt", Enter commits selection.
        assert!(combo.handle_key(KeyEvent::Space));
        assert!(combo.is_expanded());
        assert!(combo.handle_key(KeyEvent::Down(Modifiers::NONE)));
        assert!(combo.handle_key(KeyEvent::Enter));
        assert!(!combo.is_expanded());
        assert_eq!(combo.selected_text(), Some("Mica Alt"));
    }

    #[test]
    fn type_ahead_prefix_filtering_and_deterministic_buffer_reset() {
        let mut combo = sample_combo();
        assert!(combo.handle_key(KeyEvent::Space));
        // Type "ac" -> highlights "Acrylic" (index 2).
        assert!(combo.handle_key(KeyEvent::Char('a')));
        assert_eq!(combo.highlighted_index, Some(2));
        assert!(!combo.handle_key(KeyEvent::Char('c')));
        assert_eq!(combo.highlighted_index, Some(2));
        assert_eq!(combo.type_ahead_buffer, "ac");

        // Advance deterministic clock past timeout -> buffer clears cleanly.
        combo.tick(COMBO_TYPE_AHEAD_RESET_MS + 10.0);
        assert_eq!(combo.type_ahead_buffer, "");

        // Type "s" -> highlights "Solid" (index 3), Enter selects it.
        assert!(combo.handle_key(KeyEvent::Char('s')));
        assert_eq!(combo.highlighted_index, Some(3));
        assert!(combo.handle_key(KeyEvent::Enter));
        assert_eq!(combo.selected_text(), Some("Solid"));
    }
}
