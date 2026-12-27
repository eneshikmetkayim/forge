//! Fluent 2 `NavigationView` responsive pane display modes, item descriptors,
//! back-stack history, and keyboard navigation state machine.

use forge_ui_core::KeyEvent;
use serde::{Deserialize, Serialize};

/// Responsive breakpoint (in DIPs) at or above which `NavigationView` defaults to
/// [`NavigationPaneMode::Expanded`].
pub const NAV_BREAKPOINT_EXPANDED: f32 = 1008.0;

/// Responsive breakpoint (in DIPs) at or above which `NavigationView` defaults to
/// [`NavigationPaneMode::Compact`] (below this width it collapses to
/// [`NavigationPaneMode::Minimal`]).
pub const NAV_BREAKPOINT_COMPACT: f32 = 641.0;

/// Width of the left navigation pane in DIPs when [`NavigationPaneMode::Expanded`].
pub const NAV_PANE_WIDTH_EXPANDED: f32 = 236.0;

/// Width of the left navigation pane in DIPs when [`NavigationPaneMode::Compact`].
pub const NAV_PANE_WIDTH_COMPACT: f32 = 56.0;

/// Height of the top navigation bar in DIPs when [`NavigationPaneMode::Minimal`].
pub const NAV_HEADER_HEIGHT_MINIMAL: f32 = 44.0;

/// Responsive display mode for a Fluent 2 `NavigationView` left pane.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NavigationPaneMode {
    /// Full left pane showing icon, label, optional badge, and active selection pill.
    #[default]
    Expanded,
    /// Narrow icon-only left rail with active selection pill and hamburger toggle.
    Compact,
    /// Minimal collapsed header bar giving the content host full viewport width.
    Minimal,
}

impl NavigationPaneMode {
    /// Resolves the default Fluent 2 responsive [`NavigationPaneMode`] for `viewport_width`
    /// DIPs following Windows 11 `WinUI` 3 breakpoints (`>= 1008` Expanded, `>= 641` Compact,
    /// `< 641` Minimal).
    pub fn for_viewport_width(viewport_width: f32) -> Self {
        if viewport_width >= NAV_BREAKPOINT_EXPANDED {
            Self::Expanded
        } else if viewport_width >= NAV_BREAKPOINT_COMPACT {
            Self::Compact
        } else {
            Self::Minimal
        }
    }

    /// Returns the pane width in DIPs when displayed as a side rail (`0.0` when `Minimal`).
    pub const fn pane_width(self) -> f32 {
        match self {
            Self::Expanded => NAV_PANE_WIDTH_EXPANDED,
            Self::Compact => NAV_PANE_WIDTH_COMPACT,
            Self::Minimal => 0.0,
        }
    }

    /// Returns `true` when full navigation labels and badges are visible.
    pub const fn is_expanded(self) -> bool {
        matches!(self, Self::Expanded)
    }
}

/// A single destination item inside a Fluent 2 `NavigationView`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NavigationItem {
    /// Stable programmatic destination identifier (e.g., `"controls"`, `"datagrid"`).
    pub id: String,
    /// Human-readable navigation label and accessible name.
    pub label: String,
    /// Short icon glyph or monogram displayed in expanded and compact modes.
    pub icon: String,
    /// Optional compact trailing badge text (e.g., `"25k"` or `"3"`).
    pub badge: Option<String>,
    /// Whether this destination can be selected or focused.
    pub enabled: bool,
}

impl NavigationItem {
    /// Creates an enabled [`NavigationItem`] with `id`, `label`, and `icon`.
    pub fn new(id: impl Into<String>, label: impl Into<String>, icon: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            label: label.into(),
            icon: icon.into(),
            badge: None,
            enabled: true,
        }
    }

    /// Attaches a trailing badge caption to this item.
    #[must_use]
    pub fn badge(mut self, text: impl Into<String>) -> Self {
        self.badge = Some(text.into());
        self
    }

    /// Sets whether this navigation destination is enabled.
    #[must_use]
    pub const fn enabled(mut self, value: bool) -> Self {
        self.enabled = value;
        self
    }
}

/// Deterministic controller state for a Fluent 2 `NavigationView`, supporting responsive
/// collapse/expand, keyboard `Up`/`Down`/`Enter`/`Space`, and `Alt+Left` back-stack
/// history navigation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NavigationViewState {
    /// Ordered list of navigation destinations.
    pub items: Vec<NavigationItem>,
    /// Index of the currently active page in `items`.
    pub selected_index: usize,
    /// Index of the keyboard-highlighted navigation item in `items`.
    pub focused_index: usize,
    /// Navigation history stack storing previously visited `selected_index` values.
    pub back_stack: Vec<usize>,
    /// Optional manual user override for pane open (`Some(true)` = Expanded, `Some(false)` = collapsed).
    pub pane_open_override: Option<bool>,
    /// Most recently resolved responsive [`NavigationPaneMode`].
    pub pane_mode: NavigationPaneMode,
}

impl NavigationViewState {
    /// Creates a new [`NavigationViewState`] selecting the first enabled item (or `0`).
    pub fn new(items: Vec<NavigationItem>) -> Self {
        let initial = items.iter().position(|item| item.enabled).unwrap_or(0);
        Self {
            items,
            selected_index: initial,
            focused_index: initial,
            back_stack: Vec::new(),
            pane_open_override: None,
            pane_mode: NavigationPaneMode::Expanded,
        }
    }

    /// Computes the effective [`NavigationPaneMode`] for `viewport_width` DIPs, honoring
    /// any user toggle override.
    pub fn effective_mode(&self, viewport_width: f32) -> NavigationPaneMode {
        let responsive = NavigationPaneMode::for_viewport_width(viewport_width);
        match self.pane_open_override {
            Some(true) => NavigationPaneMode::Expanded,
            Some(false) => match responsive {
                NavigationPaneMode::Minimal => NavigationPaneMode::Minimal,
                NavigationPaneMode::Expanded | NavigationPaneMode::Compact => {
                    NavigationPaneMode::Compact
                }
            },
            None => responsive,
        }
    }

    /// Updates `self.pane_mode` for `viewport_width` DIPs and returns the resolved mode.
    pub fn sync_viewport_width(&mut self, viewport_width: f32) -> NavigationPaneMode {
        self.pane_mode = self.effective_mode(viewport_width);
        self.pane_mode
    }

    /// Toggles the navigation pane between expanded and collapsed states for `viewport_width`.
    pub fn toggle_pane(&mut self, viewport_width: f32) -> NavigationPaneMode {
        let current = self.effective_mode(viewport_width);
        self.pane_open_override = Some(!current.is_expanded());
        self.sync_viewport_width(viewport_width)
    }

    /// Clears any manual pane override so responsive viewport breakpoints take full control.
    pub fn reset_pane_override(&mut self, viewport_width: f32) -> NavigationPaneMode {
        self.pane_open_override = None;
        self.sync_viewport_width(viewport_width)
    }

    /// Returns the currently selected [`NavigationItem`], if any.
    pub fn selected_item(&self) -> Option<&NavigationItem> {
        self.items.get(self.selected_index)
    }

    /// Returns the stable string identifier of the currently selected item, if any.
    pub fn selected_id(&self) -> Option<&str> {
        self.selected_item().map(|item| item.id.as_str())
    }

    /// Returns `true` when at least one previous destination is stored in `back_stack`.
    pub fn can_go_back(&self) -> bool {
        !self.back_stack.is_empty()
    }

    /// Navigates to destination `index` if it exists, is enabled, and differs from
    /// `selected_index`, pushing the prior destination onto `back_stack`.
    pub fn select_index(&mut self, index: usize) -> bool {
        let Some(item) = self.items.get(index) else {
            return false;
        };
        if !item.enabled {
            return false;
        }
        self.focused_index = index;
        if self.selected_index == index {
            return false;
        }
        self.back_stack.push(self.selected_index);
        self.selected_index = index;
        true
    }

    /// Navigates to the destination matching `id`, recording the prior page in `back_stack`.
    pub fn select_id(&mut self, id: &str) -> bool {
        let Some(index) = self.items.iter().position(|item| item.id == id) else {
            return false;
        };
        self.select_index(index)
    }

    /// Navigates backward to the most recent destination in `back_stack`, returning `true`
    /// if the active destination changed.
    pub fn go_back(&mut self) -> bool {
        while let Some(previous) = self.back_stack.pop() {
            if self.items.get(previous).is_some_and(|item| item.enabled) {
                self.selected_index = previous;
                self.focused_index = previous;
                return true;
            }
        }
        false
    }

    /// Moves `focused_index` to the previous enabled item without wrapping.
    pub fn focus_prev(&mut self) -> bool {
        if self.items.is_empty() {
            return false;
        }
        let mut cursor = self.focused_index;
        while cursor > 0 {
            cursor -= 1;
            if self.items[cursor].enabled {
                self.focused_index = cursor;
                return true;
            }
        }
        false
    }

    /// Moves `focused_index` to the next enabled item without wrapping.
    pub fn focus_next(&mut self) -> bool {
        if self.items.is_empty() {
            return false;
        }
        let mut cursor = self.focused_index;
        while cursor + 1 < self.items.len() {
            cursor += 1;
            if self.items[cursor].enabled {
                self.focused_index = cursor;
                return true;
            }
        }
        false
    }

    /// Handles a [`KeyEvent`] for navigation (`Up`, `Down`, `Home`, `End`, `Enter`, `Space`,
    /// and `Alt+Left` back navigation), returning `true` if focus or selection changed.
    pub fn handle_key(&mut self, key: KeyEvent) -> bool {
        match key {
            KeyEvent::Up(_) => self.focus_prev(),
            KeyEvent::Down(_) => self.focus_next(),
            KeyEvent::Home(_) => {
                if let Some(first) = self.items.iter().position(|item| item.enabled)
                    && self.focused_index != first
                {
                    self.focused_index = first;
                    return true;
                }
                false
            }
            KeyEvent::End(_) => {
                if let Some(last) = self.items.iter().rposition(|item| item.enabled)
                    && self.focused_index != last
                {
                    self.focused_index = last;
                    return true;
                }
                false
            }
            KeyEvent::Enter | KeyEvent::Space => self.select_index(self.focused_index),
            KeyEvent::Left(mods) if mods.alt => self.go_back(),
            _ => false,
        }
    }

    /// Handles an emitted widget action key formatted by `NavigationView` scene lowering
    /// (`"{nav_key}::toggle"`, `"{nav_key}::back"`, or `"{nav_key}::item::{idx}"`), returning
    /// `true` when state changed.
    pub fn handle_action(&mut self, nav_key: &str, action: &str, viewport_width: f32) -> bool {
        let Some(rest) = action
            .strip_prefix(nav_key)
            .and_then(|s| s.strip_prefix("::"))
        else {
            return false;
        };
        if rest == "toggle" {
            let _ = self.toggle_pane(viewport_width);
            return true;
        }
        if rest == "back" {
            return self.go_back();
        }
        if let Some(idx_str) = rest.strip_prefix("item::")
            && let Ok(idx) = idx_str.parse::<usize>()
        {
            return self.select_index(idx);
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use forge_ui_core::Modifiers;

    use super::*;

    fn sample_nav() -> NavigationViewState {
        NavigationViewState::new(vec![
            NavigationItem::new("controls", "Controls", "C"),
            NavigationItem::new("datagrid", "DataGrid", "D").badge("25k"),
            NavigationItem::new("disabled", "Locked", "L").enabled(false),
            NavigationItem::new("overlays", "Overlays", "O"),
        ])
    }

    #[test]
    fn responsive_breakpoints_and_manual_toggle() {
        let mut nav = sample_nav();
        assert_eq!(
            nav.sync_viewport_width(1280.0),
            NavigationPaneMode::Expanded
        );
        assert_eq!(nav.sync_viewport_width(800.0), NavigationPaneMode::Compact);
        assert_eq!(nav.sync_viewport_width(500.0), NavigationPaneMode::Minimal);

        // Manual toggle expands from Minimal -> Expanded, then collapses back -> Minimal.
        assert_eq!(nav.toggle_pane(500.0), NavigationPaneMode::Expanded);
        assert_eq!(nav.toggle_pane(500.0), NavigationPaneMode::Minimal);

        // Manual collapse on wide viewport collapses Expanded -> Compact.
        nav.reset_pane_override(1280.0);
        assert_eq!(nav.toggle_pane(1280.0), NavigationPaneMode::Compact);
    }

    #[test]
    fn keyboard_selection_skips_disabled_and_alt_left_pops_back_stack() {
        let mut nav = sample_nav();
        assert_eq!(nav.selected_id(), Some("controls"));
        assert!(!nav.can_go_back());

        // Down -> focus index 1 ("datagrid"), Enter commits selection.
        assert!(nav.handle_key(KeyEvent::Down(Modifiers::NONE)));
        assert_eq!(nav.focused_index, 1);
        assert_eq!(nav.selected_index, 0);
        assert!(nav.handle_key(KeyEvent::Enter));
        assert_eq!(nav.selected_id(), Some("datagrid"));
        assert!(nav.can_go_back());

        // Down skips disabled index 2 -> lands on index 3 ("overlays"), Space commits.
        assert!(nav.handle_key(KeyEvent::Down(Modifiers::NONE)));
        assert_eq!(nav.focused_index, 3);
        assert!(nav.handle_key(KeyEvent::Space));
        assert_eq!(nav.selected_id(), Some("overlays"));
        assert_eq!(nav.back_stack, vec![0, 1]);

        // Alt+Left pops back stack step-by-step.
        assert!(nav.handle_key(KeyEvent::Left(Modifiers::ALT)));
        assert_eq!(nav.selected_id(), Some("datagrid"));
        assert!(nav.handle_key(KeyEvent::Left(Modifiers::ALT)));
        assert_eq!(nav.selected_id(), Some("controls"));
        assert!(!nav.can_go_back());
        assert!(!nav.handle_key(KeyEvent::Left(Modifiers::ALT)));
    }
}
