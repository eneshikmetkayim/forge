//! Fluent 2 `TabView` closable & reorderable tab strip with dirty-dot indicator,
//! deterministic neighbor focus shift on close, and `Ctrl+Tab` / `Ctrl+Shift+Tab` /
//! `Ctrl+W` keyboard handling.

use forge_ui_core::{KeyChord, KeyCode, KeyEvent, Modifiers};
use serde::{Deserialize, Serialize};

/// Default height of the Fluent 2 `TabView` tab strip in DIPs.
pub const TAB_STRIP_HEIGHT: f32 = 38.0;

/// Single tab descriptor within a Fluent 2 `TabView`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TabItem {
    /// Stable programmatic tab identifier (e.g. `"main.rs"`).
    pub id: String,
    /// Visible tab title and accessible `TabItem` name.
    pub title: String,
    /// Optional leading glyph or file icon.
    pub icon: Option<String>,
    /// Whether this tab displays a close (`✕`) affordance and responds to `Ctrl+W`.
    pub closable: bool,
    /// Whether this tab has unsaved edits (renders a Fluent 2 dirty-dot indicator).
    pub modified: bool,
    /// Optional tooltip / UIA `HelpText` description.
    pub tooltip: Option<String>,
}

impl TabItem {
    /// Creates a closable, unmodified [`TabItem`] with the given `id` and `title`.
    pub fn new(id: impl Into<String>, title: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            title: title.into(),
            icon: None,
            closable: true,
            modified: false,
            tooltip: None,
        }
    }

    /// Attaches a leading icon glyph to this tab.
    #[must_use]
    pub fn icon(mut self, glyph: impl Into<String>) -> Self {
        self.icon = Some(glyph.into());
        self
    }

    /// Sets whether this tab can be closed by pointer click or `Ctrl+W`.
    #[must_use]
    pub const fn closable(mut self, value: bool) -> Self {
        self.closable = value;
        self
    }

    /// Sets the unsaved dirty-dot indicator state (`modified`).
    #[must_use]
    pub const fn modified(mut self, value: bool) -> Self {
        self.modified = value;
        self
    }

    /// Attaches tooltip / UIA help-text metadata to this tab.
    #[must_use]
    pub fn tooltip(mut self, text: impl Into<String>) -> Self {
        self.tooltip = Some(text.into());
        self
    }
}

/// Deterministic controller state for a Fluent 2 `TabView` strip.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TabViewState {
    /// Ordered tabs displayed left-to-right in the tab strip.
    pub tabs: Vec<TabItem>,
    /// Zero-based index of the currently active tab, if any.
    pub active_index: Option<usize>,
    /// Zero-based index of the currently hovered tab, if any.
    pub hovered_index: Option<usize>,
    /// Whether the trailing add-tab (`+`) button is shown.
    pub show_add_button: bool,
}

impl TabViewState {
    /// Creates a [`TabViewState`] initialized with `tabs`, selecting index `0` when non-empty.
    pub fn new(tabs: Vec<TabItem>) -> Self {
        let active_index = (!tabs.is_empty()).then_some(0);
        Self {
            tabs,
            active_index,
            hovered_index: None,
            show_add_button: true,
        }
    }

    /// Returns the number of tabs currently open.
    pub fn len(&self) -> usize {
        self.tabs.len()
    }

    /// Returns `true` when no tabs are open.
    pub fn is_empty(&self) -> bool {
        self.tabs.is_empty()
    }

    /// Returns the currently active [`TabItem`], if any.
    pub fn active_tab(&self) -> Option<&TabItem> {
        self.active_index.and_then(|idx| self.tabs.get(idx))
    }

    /// Returns the identifier of the currently active tab, if any.
    pub fn active_id(&self) -> Option<&str> {
        self.active_tab().map(|tab| tab.id.as_str())
    }

    /// Appends `tab`, activates it, and returns its new index.
    pub fn add_tab(&mut self, tab: TabItem) -> usize {
        let idx = self.tabs.len();
        self.tabs.push(tab);
        self.active_index = Some(idx);
        idx
    }

    /// Selects the tab at `index`. Returns `true` if the active index changed.
    pub fn select_index(&mut self, index: usize) -> bool {
        if index >= self.tabs.len() || self.active_index == Some(index) {
            return false;
        }
        self.active_index = Some(index);
        true
    }

    /// Selects the first tab matching `id`. Returns `true` if the active tab changed.
    pub fn select_id(&mut self, id: &str) -> bool {
        let Some(idx) = self.tabs.iter().position(|tab| tab.id == id) else {
            return false;
        };
        self.select_index(idx)
    }

    /// Closes the tab at `index` if it exists and is marked `closable == true`.
    ///
    /// Applies deterministic neighbor focus shift:
    /// - Closing the active tab focuses the right neighbor (same index), or the new rightmost
    ///   tab when closing the last tab, or `None` when the strip becomes empty.
    /// - Closing a tab to the left of the active tab decrements `active_index` by `1`.
    pub fn close_tab(&mut self, index: usize) -> Option<TabItem> {
        let tab = self.tabs.get(index)?;
        if !tab.closable {
            return None;
        }
        let removed = self.tabs.remove(index);
        if self.tabs.is_empty() {
            self.active_index = None;
            self.hovered_index = None;
        } else {
            self.active_index = match self.active_index {
                Some(active) if active == index => Some(index.min(self.tabs.len() - 1)),
                Some(active) if active > index => Some(active - 1),
                other => other.map(|idx| idx.min(self.tabs.len() - 1)),
            };
            if let Some(hovered) = self.hovered_index {
                self.hovered_index = match hovered.cmp(&index) {
                    core::cmp::Ordering::Equal => None,
                    core::cmp::Ordering::Greater => Some(hovered - 1),
                    core::cmp::Ordering::Less => Some(hovered),
                };
            }
        }
        Some(removed)
    }

    /// Closes the currently active tab if it is closable.
    pub fn close_active_tab(&mut self) -> Option<TabItem> {
        let idx = self.active_index?;
        self.close_tab(idx)
    }

    /// Reorders the tab at `from` to position `to`, preserving active-tab identity.
    ///
    /// Returns `true` when `from` and `to` are valid distinct indices.
    pub fn move_tab(&mut self, from: usize, to: usize) -> bool {
        if from >= self.tabs.len() || to >= self.tabs.len() || from == to {
            return false;
        }
        let item = self.tabs.remove(from);
        self.tabs.insert(to, item);

        if let Some(active) = self.active_index {
            self.active_index = Some(if active == from {
                to
            } else if from < active && active <= to {
                active - 1
            } else if to <= active && active < from {
                active + 1
            } else {
                active
            });
        }
        true
    }

    /// Cycles selection to the next tab, wrapping from the last tab back to `0` (`Ctrl+Tab`).
    pub fn select_next(&mut self) -> bool {
        if self.tabs.len() <= 1 {
            return false;
        }
        let next = match self.active_index {
            Some(idx) => (idx + 1) % self.tabs.len(),
            None => 0,
        };
        self.select_index(next)
    }

    /// Cycles selection to the previous tab, wrapping from `0` to the last tab
    /// (`Ctrl+Shift+Tab`).
    pub fn select_prev(&mut self) -> bool {
        if self.tabs.len() <= 1 {
            return false;
        }
        let prev = match self.active_index {
            Some(0) | None => self.tabs.len() - 1,
            Some(idx) => idx - 1,
        };
        self.select_index(prev)
    }

    /// Updates the `modified` dirty-dot indicator on tab `index`.
    pub fn set_modified(&mut self, index: usize, modified: bool) -> bool {
        let Some(tab) = self.tabs.get_mut(index) else {
            return false;
        };
        if tab.modified == modified {
            return false;
        }
        tab.modified = modified;
        true
    }

    /// Handles keyboard commands (`Ctrl+Tab`, `Ctrl+Shift+Tab`, `Ctrl+W`, `Left`, `Right`,
    /// `Home`, `End`), returning `true` when state changed.
    pub fn handle_key(&mut self, key: KeyEvent) -> bool {
        if let Some(chord) = KeyChord::from_key_event(key) {
            if chord == KeyChord::new(Modifiers::CTRL, KeyCode::Tab) {
                return self.select_next();
            }
            if chord == KeyChord::new(Modifiers::CTRL_SHIFT, KeyCode::Tab) {
                return self.select_prev();
            }
            if chord == KeyChord::ctrl(KeyCode::Char('W')) {
                return self.close_active_tab().is_some();
            }
        }
        match key {
            KeyEvent::Right(mods) if mods.is_none() => self.select_next(),
            KeyEvent::Left(mods) if mods.is_none() => self.select_prev(),
            KeyEvent::Home(mods) if mods.is_none() => self.select_index(0),
            KeyEvent::End(mods) if mods.is_none() => {
                if self.tabs.is_empty() {
                    false
                } else {
                    self.select_index(self.tabs.len() - 1)
                }
            }
            _ => false,
        }
    }

    /// Handles emitted scene action keys (`"{tab_key}::tab::{idx}"` or
    /// `"{tab_key}::close::{idx}"`), returning `true` when state changed.
    pub fn handle_action(&mut self, tab_key: &str, action: &str) -> bool {
        let Some(rest) = action
            .strip_prefix(tab_key)
            .and_then(|s| s.strip_prefix("::"))
        else {
            return false;
        };
        if let Some(idx_str) = rest.strip_prefix("tab::")
            && let Ok(idx) = idx_str.parse::<usize>()
        {
            return self.select_index(idx);
        }
        if let Some(idx_str) = rest.strip_prefix("close::")
            && let Ok(idx) = idx_str.parse::<usize>()
        {
            return self.close_tab(idx).is_some();
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tab_view_add_move_close_shift_and_shortcuts() {
        let mut tabs = TabViewState::new(vec![
            TabItem::new("a", "main.rs").closable(false),
            TabItem::new("b", "scene.rs").modified(true),
            TabItem::new("c", "lib.rs"),
        ]);
        assert_eq!(tabs.active_id(), Some("a"));

        // Ctrl+Tab cycles forward; Ctrl+Shift+Tab cycles backward.
        assert!(tabs.handle_key(KeyEvent::Shortcut(KeyChord::ctrl(KeyCode::Tab))));
        assert_eq!(tabs.active_id(), Some("b"));
        assert!(tabs.handle_key(KeyEvent::Shortcut(KeyChord::ctrl_shift(KeyCode::Tab))));
        assert_eq!(tabs.active_id(), Some("a"));

        // Reorder "a" (0) to index 2 -> active follows "a" to index 2.
        assert!(tabs.move_tab(0, 2));
        assert_eq!(tabs.active_index, Some(2));
        assert_eq!(tabs.active_id(), Some("a"));

        // Non-closable active tab refuses Ctrl+W.
        assert!(!tabs.handle_key(KeyEvent::Shortcut(KeyChord::ctrl(KeyCode::char('w')))));
        assert_eq!(tabs.len(), 3);

        // Select closable tab "b" (index 0), close via Ctrl+W -> shifts to neighbor "c" (index 0).
        assert!(tabs.select_id("b"));
        assert!(tabs.handle_key(KeyEvent::Shortcut(KeyChord::ctrl(KeyCode::char('w')))));
        assert_eq!(tabs.len(), 2);
        assert_eq!(tabs.active_id(), Some("c"));
    }
}
