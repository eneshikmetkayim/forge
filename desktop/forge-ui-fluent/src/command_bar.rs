//! Fluent 2 `CommandBar` top toolbar (with primary actions, separators, overflow `...`
//! spilling, disabled items, and shortcut hints) and contextual `MenuFlyout` popup menu.

use forge_ui_core::{KeyEvent, Point};
use serde::{Deserialize, Serialize};

/// Default height of a Fluent 2 `CommandBar` strip in DIPs.
pub const COMMAND_BAR_HEIGHT: f32 = 40.0;

/// Width reserved for the `CommandBar` overflow (`...`) button in DIPs.
pub const COMMAND_BAR_OVERFLOW_BUTTON_WIDTH: f32 = 36.0;

/// Width of a vertical separator inside a `CommandBar` in DIPs.
pub const COMMAND_BAR_SEPARATOR_WIDTH: f32 = 10.0;

/// Height of a clickable item row inside a `MenuFlyout` or overflow menu in DIPs.
pub const MENU_FLYOUT_ITEM_HEIGHT: f32 = 32.0;

/// Height of a horizontal hairline separator inside a `MenuFlyout` in DIPs.
pub const MENU_FLYOUT_SEPARATOR_HEIGHT: f32 = 9.0;

/// An item within a Fluent 2 `CommandBar`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CommandBarItem {
    /// Interactive toolbar action with icon, label, optional shortcut hint, and enabled state.
    Action {
        /// Stable action identifier emitted when invoked.
        id: String,
        /// Visible button label and accessible name.
        label: String,
        /// Short icon glyph displayed before the label.
        icon: String,
        /// Optional Windows 11 shortcut hint (e.g. `"Ctrl+S"`).
        shortcut_hint: Option<String>,
        /// Optional tooltip / UIA `HelpText`.
        tooltip: Option<String>,
        /// Whether the action can be invoked.
        enabled: bool,
        /// Optional toggled/checked indicator state.
        checked: bool,
    },
    /// Vertical hairline separator dividing logical action groups.
    Separator,
}

impl CommandBarItem {
    /// Creates an enabled [`CommandBarItem::Action`].
    pub fn action(
        id: impl Into<String>,
        label: impl Into<String>,
        icon: impl Into<String>,
    ) -> Self {
        Self::Action {
            id: id.into(),
            label: label.into(),
            icon: icon.into(),
            shortcut_hint: None,
            tooltip: None,
            enabled: true,
            checked: false,
        }
    }

    /// Creates a [`CommandBarItem::Separator`].
    pub const fn separator() -> Self {
        Self::Separator
    }

    /// Attaches a Windows 11 shortcut hint string (e.g. `"Ctrl+S"`).
    #[must_use]
    pub fn shortcut(mut self, hint: impl Into<String>) -> Self {
        if let Self::Action { shortcut_hint, .. } = &mut self {
            *shortcut_hint = Some(hint.into());
        }
        self
    }

    /// Attaches tooltip / UIA help-text metadata.
    #[must_use]
    pub fn tooltip(mut self, text: impl Into<String>) -> Self {
        if let Self::Action { tooltip, .. } = &mut self {
            *tooltip = Some(text.into());
        }
        self
    }

    /// Sets whether this command action is enabled.
    #[must_use]
    pub const fn enabled(mut self, value: bool) -> Self {
        if let Self::Action { enabled, .. } = &mut self {
            *enabled = value;
        }
        self
    }

    /// Sets the checked/toggled state on this command action.
    #[must_use]
    pub const fn checked(mut self, value: bool) -> Self {
        if let Self::Action { checked, .. } = &mut self {
            *checked = value;
        }
        self
    }

    /// Estimates the horizontal width in DIPs required to render this primary toolbar item.
    pub fn estimated_width(&self) -> f32 {
        match self {
            Self::Separator => COMMAND_BAR_SEPARATOR_WIDTH,
            Self::Action { label, .. } => {
                #[allow(clippy::cast_precision_loss)]
                let label_w = (label.chars().count() as f32) * 7.5;
                (38.0 + label_w).clamp(64.0, 200.0)
            }
        }
    }

    /// Converts this toolbar item into a [`MenuFlyoutItem`] for overflow menu display.
    pub fn to_flyout_item(&self) -> MenuFlyoutItem {
        match self {
            Self::Separator => MenuFlyoutItem::Separator,
            Self::Action {
                id,
                label,
                icon,
                shortcut_hint,
                enabled,
                checked,
                ..
            } => MenuFlyoutItem::Action {
                id: id.clone(),
                label: label.clone(),
                icon: Some(icon.clone()),
                shortcut_hint: shortcut_hint.clone(),
                enabled: *enabled,
                checked: *checked,
            },
        }
    }
}

/// An item inside a Fluent 2 contextual [`MenuFlyoutState`] popup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum MenuFlyoutItem {
    /// Actionable menu row with optional leading icon and right-aligned shortcut hint.
    Action {
        /// Stable action identifier emitted on invoke.
        id: String,
        /// Visible label and accessible `MenuItem` name.
        label: String,
        /// Optional leading icon glyph.
        icon: Option<String>,
        /// Optional Windows 11 shortcut hint (e.g. `"Ctrl+Shift+S"`).
        shortcut_hint: Option<String>,
        /// Whether this menu item can be highlighted and invoked.
        enabled: bool,
        /// Whether a checkmark indicator is displayed.
        checked: bool,
    },
    /// Horizontal hairline separator between menu groups.
    Separator,
}

impl MenuFlyoutItem {
    /// Creates an enabled [`MenuFlyoutItem::Action`].
    pub fn action(id: impl Into<String>, label: impl Into<String>) -> Self {
        Self::Action {
            id: id.into(),
            label: label.into(),
            icon: None,
            shortcut_hint: None,
            enabled: true,
            checked: false,
        }
    }

    /// Creates a [`MenuFlyoutItem::Separator`].
    pub const fn separator() -> Self {
        Self::Separator
    }

    /// Attaches a leading icon glyph.
    #[must_use]
    pub fn icon(mut self, glyph: impl Into<String>) -> Self {
        if let Self::Action { icon, .. } = &mut self {
            *icon = Some(glyph.into());
        }
        self
    }

    /// Attaches a right-aligned Windows 11 shortcut hint string.
    #[must_use]
    pub fn shortcut(mut self, hint: impl Into<String>) -> Self {
        if let Self::Action { shortcut_hint, .. } = &mut self {
            *shortcut_hint = Some(hint.into());
        }
        self
    }

    /// Sets whether this menu item is enabled.
    #[must_use]
    pub const fn enabled(mut self, value: bool) -> Self {
        if let Self::Action { enabled, .. } = &mut self {
            *enabled = value;
        }
        self
    }

    /// Sets whether this menu item displays a checkmark.
    #[must_use]
    pub const fn checked(mut self, value: bool) -> Self {
        if let Self::Action { checked, .. } = &mut self {
            *checked = value;
        }
        self
    }

    /// Returns `true` when this item is an enabled [`Self::Action`].
    pub const fn is_enabled_action(&self) -> bool {
        matches!(self, Self::Action { enabled: true, .. })
    }
}

/// Result produced when processing a keyboard event in a [`MenuFlyoutState`] or
/// `CommandBar` overflow popup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum MenuFlyoutOutcome {
    /// The key event was ignored (menu closed or unrelated key).
    Ignored,
    /// Highlight moved to another enabled menu item.
    Navigated(usize),
    /// Menu was dismissed via `Escape`.
    Dismissed,
    /// An enabled menu action was invoked and the menu closed.
    Invoked(String),
}

/// Deterministic controller state for a Fluent 2 contextual `MenuFlyout`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MenuFlyoutState {
    /// Ordered menu items and separators.
    pub items: Vec<MenuFlyoutItem>,
    /// Whether the popup is currently open.
    pub open: bool,
    /// Anchor position in viewport DIPs where the popup opens.
    pub anchor: Point,
    /// Index of the currently keyboard-highlighted enabled item, if any.
    pub highlighted_index: Option<usize>,
    /// Most recently invoked action identifier, if any.
    pub last_invoked: Option<String>,
}

impl MenuFlyoutState {
    /// Creates a closed [`MenuFlyoutState`] with the given `items`.
    pub fn new(items: Vec<MenuFlyoutItem>) -> Self {
        Self {
            items,
            open: false,
            anchor: Point::ZERO,
            highlighted_index: None,
            last_invoked: None,
        }
    }

    /// Returns `true` when the flyout menu is open.
    pub const fn is_open(&self) -> bool {
        self.open
    }

    /// Opens the flyout at `anchor` and highlights the first enabled action.
    pub fn open_at(&mut self, anchor: Point) {
        self.anchor = anchor;
        self.open = true;
        self.highlighted_index = self
            .items
            .iter()
            .position(MenuFlyoutItem::is_enabled_action);
    }

    /// Closes the flyout and clears highlight state. Returns `true` if it was open.
    pub fn close(&mut self) -> bool {
        if !self.open {
            return false;
        }
        self.open = false;
        self.highlighted_index = None;
        true
    }

    /// Moves keyboard highlight to the next enabled action, skipping separators and
    /// disabled items and wrapping around.
    pub fn highlight_next(&mut self) -> Option<usize> {
        if !self.open || self.items.is_empty() {
            return None;
        }
        let len = self.items.len();
        let start = self.highlighted_index.map_or(0, |idx| (idx + 1) % len);
        for offset in 0..len {
            let candidate = (start + offset) % len;
            if self.items[candidate].is_enabled_action() {
                self.highlighted_index = Some(candidate);
                return Some(candidate);
            }
        }
        None
    }

    /// Moves keyboard highlight to the previous enabled action, skipping separators and
    /// disabled items and wrapping around.
    pub fn highlight_prev(&mut self) -> Option<usize> {
        if !self.open || self.items.is_empty() {
            return None;
        }
        let len = self.items.len();
        let start = self
            .highlighted_index
            .map_or(len - 1, |idx| (idx + len - 1) % len);
        for offset in 0..len {
            let candidate = (start + len - offset) % len;
            if self.items[candidate].is_enabled_action() {
                self.highlighted_index = Some(candidate);
                return Some(candidate);
            }
        }
        None
    }

    /// Invokes the item at `index` if it is an enabled [`MenuFlyoutItem::Action`], closing
    /// the flyout and returning its action identifier. Disabled items and separators are
    /// ignored cleanly.
    pub fn invoke_index(&mut self, index: usize) -> Option<String> {
        let Some(MenuFlyoutItem::Action {
            id, enabled: true, ..
        }) = self.items.get(index)
        else {
            return None;
        };
        let invoked = id.clone();
        self.last_invoked = Some(invoked.clone());
        self.open = false;
        self.highlighted_index = None;
        Some(invoked)
    }

    /// Invokes the currently highlighted enabled item.
    pub fn invoke_highlighted(&mut self) -> Option<String> {
        let idx = self.highlighted_index?;
        self.invoke_index(idx)
    }

    /// Processes `Up`, `Down`, `Home`, `End`, `Enter`, `Space`, and `Escape` keys while open.
    pub fn handle_key(&mut self, key: KeyEvent) -> MenuFlyoutOutcome {
        if !self.open {
            return MenuFlyoutOutcome::Ignored;
        }
        match key {
            KeyEvent::Down(_) => self
                .highlight_next()
                .map_or(MenuFlyoutOutcome::Ignored, MenuFlyoutOutcome::Navigated),
            KeyEvent::Up(_) => self
                .highlight_prev()
                .map_or(MenuFlyoutOutcome::Ignored, MenuFlyoutOutcome::Navigated),
            KeyEvent::Home(_) => {
                if let Some(first) = self
                    .items
                    .iter()
                    .position(MenuFlyoutItem::is_enabled_action)
                {
                    self.highlighted_index = Some(first);
                    MenuFlyoutOutcome::Navigated(first)
                } else {
                    MenuFlyoutOutcome::Ignored
                }
            }
            KeyEvent::End(_) => {
                if let Some(last) = self
                    .items
                    .iter()
                    .rposition(MenuFlyoutItem::is_enabled_action)
                {
                    self.highlighted_index = Some(last);
                    MenuFlyoutOutcome::Navigated(last)
                } else {
                    MenuFlyoutOutcome::Ignored
                }
            }
            KeyEvent::Enter | KeyEvent::Space => self
                .invoke_highlighted()
                .map_or(MenuFlyoutOutcome::Ignored, MenuFlyoutOutcome::Invoked),
            KeyEvent::Escape => {
                let _ = self.close();
                MenuFlyoutOutcome::Dismissed
            }
            _ => MenuFlyoutOutcome::Ignored,
        }
    }
}

/// Deterministic partition of [`CommandBarState`] items for a given toolbar width.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandBarPartition {
    /// Indices into `primary_items` that fit directly on the toolbar.
    pub visible_primary_indices: Vec<usize>,
    /// Flattened overflow items (spilled primary items + optional separator + secondary items).
    pub overflow_items: Vec<MenuFlyoutItem>,
}

impl CommandBarPartition {
    /// Returns `true` when the overflow (`...`) button must be displayed.
    pub fn has_overflow(&self) -> bool {
        !self.overflow_items.is_empty()
    }
}

/// Deterministic controller state for a Fluent 2 top `CommandBar`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandBarState {
    /// Primary toolbar items displayed inline when space permits, spilling to overflow when narrow.
    pub primary_items: Vec<CommandBarItem>,
    /// Secondary items always hosted inside the overflow (`...`) menu.
    pub secondary_items: Vec<CommandBarItem>,
    /// Whether the overflow (`...`) popup menu is currently expanded.
    pub overflow_open: bool,
    /// Highlighted item index inside the overflow popup menu, if open.
    pub overflow_highlighted: Option<usize>,
    /// Most recently invoked command identifier, if any.
    pub last_invoked: Option<String>,
}

impl CommandBarState {
    /// Creates a [`CommandBarState`] with primary toolbar items and optional secondary overflow
    /// items.
    pub const fn new(
        primary_items: Vec<CommandBarItem>,
        secondary_items: Vec<CommandBarItem>,
    ) -> Self {
        Self {
            primary_items,
            secondary_items,
            overflow_open: false,
            overflow_highlighted: None,
            last_invoked: None,
        }
    }

    /// Deterministically partitions `primary_items` into visible inline toolbar items and
    /// spilled overflow menu items for `available_width` DIPs.
    pub fn partition_for_width(&self, available_width: f32) -> CommandBarPartition {
        let gap = 4.0_f32;
        let inner_width = (available_width - 16.0).max(0.0);

        let total_primary_width: f32 = self
            .primary_items
            .iter()
            .enumerate()
            .map(|(idx, item)| item.estimated_width() + if idx > 0 { gap } else { 0.0 })
            .sum();

        let needs_overflow_button =
            !self.secondary_items.is_empty() || total_primary_width > inner_width + 0.5;
        let budget = if needs_overflow_button {
            (inner_width - COMMAND_BAR_OVERFLOW_BUTTON_WIDTH - gap).max(0.0)
        } else {
            inner_width
        };

        let mut used = 0.0_f32;
        let mut visible_primary_indices = Vec::new();
        let mut spilled_primary = Vec::new();
        let mut spilling = false;

        for (idx, item) in self.primary_items.iter().enumerate() {
            let item_w = item.estimated_width();
            let extra_gap = if visible_primary_indices.is_empty() {
                0.0
            } else {
                gap
            };
            if !spilling && used + extra_gap + item_w <= budget + 0.5 {
                used += extra_gap + item_w;
                visible_primary_indices.push(idx);
            } else {
                spilling = true;
                if !matches!(item, CommandBarItem::Separator) {
                    spilled_primary.push(item.to_flyout_item());
                }
            }
        }

        // Trim any trailing separator left dangling on the visible bar.
        while let Some(&last_idx) = visible_primary_indices.last() {
            if matches!(
                self.primary_items.get(last_idx),
                Some(CommandBarItem::Separator)
            ) {
                let _ = visible_primary_indices.pop();
            } else {
                break;
            }
        }

        let mut overflow_items = spilled_primary;
        if !overflow_items.is_empty() && !self.secondary_items.is_empty() {
            overflow_items.push(MenuFlyoutItem::Separator);
        }
        for sec in &self.secondary_items {
            overflow_items.push(sec.to_flyout_item());
        }

        CommandBarPartition {
            visible_primary_indices,
            overflow_items,
        }
    }

    /// Toggles the overflow menu open/closed for `available_width`.
    pub fn toggle_overflow(&mut self, available_width: f32) -> bool {
        let part = self.partition_for_width(available_width);
        if !part.has_overflow() {
            self.overflow_open = false;
            self.overflow_highlighted = None;
            return false;
        }
        self.overflow_open = !self.overflow_open;
        self.overflow_highlighted = if self.overflow_open {
            part.overflow_items
                .iter()
                .position(MenuFlyoutItem::is_enabled_action)
        } else {
            None
        };
        true
    }

    /// Closes the overflow menu if open.
    pub fn close_overflow(&mut self) -> bool {
        if !self.overflow_open {
            return false;
        }
        self.overflow_open = false;
        self.overflow_highlighted = None;
        true
    }

    /// Invokes a command action by `id` if it exists in primary or secondary items and is
    /// enabled. Disabled items are cleanly ignored and return `None`.
    pub fn invoke_by_id(&mut self, id: &str) -> Option<String> {
        let is_enabled = self
            .primary_items
            .iter()
            .chain(self.secondary_items.iter())
            .any(|item| {
                matches!(
                    item,
                    CommandBarItem::Action {
                        id: item_id,
                        enabled: true,
                        ..
                    } if item_id == id
                )
            });
        if !is_enabled {
            return None;
        }
        let invoked = id.to_owned();
        self.last_invoked = Some(invoked.clone());
        self.overflow_open = false;
        self.overflow_highlighted = None;
        Some(invoked)
    }

    /// Handles emitted scene action keys (`"{bar_key}::overflow"` or
    /// `"{bar_key}::cmd::{id}"`), returning `Some(invoked_id)` when a command executed.
    pub fn handle_action(
        &mut self,
        bar_key: &str,
        action: &str,
        available_width: f32,
    ) -> Option<String> {
        let rest = action
            .strip_prefix(bar_key)
            .and_then(|s| s.strip_prefix("::"))?;
        if rest == "overflow" {
            let _ = self.toggle_overflow(available_width);
            return None;
        }
        if let Some(cmd_id) = rest.strip_prefix("cmd::") {
            return self.invoke_by_id(cmd_id);
        }
        None
    }

    /// Processes keyboard navigation inside an open overflow menu.
    pub fn handle_overflow_key(
        &mut self,
        key: KeyEvent,
        available_width: f32,
    ) -> MenuFlyoutOutcome {
        if !self.overflow_open {
            return MenuFlyoutOutcome::Ignored;
        }
        let part = self.partition_for_width(available_width);
        let mut flyout = MenuFlyoutState {
            items: part.overflow_items,
            open: true,
            anchor: Point::ZERO,
            highlighted_index: self.overflow_highlighted,
            last_invoked: None,
        };
        let outcome = flyout.handle_key(key);
        self.overflow_open = flyout.open;
        self.overflow_highlighted = flyout.highlighted_index;
        if let MenuFlyoutOutcome::Invoked(ref id) = outcome {
            self.last_invoked = Some(id.clone());
        }
        outcome
    }
}

#[cfg(test)]
mod tests {
    use forge_ui_core::Modifiers;

    use super::*;

    #[test]
    fn command_bar_spills_to_overflow_and_ignores_disabled_actions() {
        let mut bar = CommandBarState::new(
            vec![
                CommandBarItem::action("new", "New File", "+").shortcut("Ctrl+N"),
                CommandBarItem::action("save", "Save", "S").shortcut("Ctrl+S"),
                CommandBarItem::separator(),
                CommandBarItem::action("deploy", "Deploy", "D").enabled(false),
                CommandBarItem::action("format", "Format Document", "F"),
            ],
            vec![CommandBarItem::action("settings", "Settings", "G")],
        );

        let wide = bar.partition_for_width(800.0);
        assert_eq!(wide.visible_primary_indices.len(), 5);
        assert_eq!(wide.overflow_items.len(), 1);

        let narrow = bar.partition_for_width(220.0);
        assert!(narrow.visible_primary_indices.len() < 4);
        assert!(narrow.overflow_items.len() > 1);

        // Disabled command is ignored.
        assert_eq!(bar.invoke_by_id("deploy"), None);
        assert_eq!(bar.invoke_by_id("save").as_deref(), Some("save"));
    }

    #[test]
    fn menu_flyout_keyboard_navigation_skips_disabled_and_separators() {
        let mut menu = MenuFlyoutState::new(vec![
            MenuFlyoutItem::action("cut", "Cut").shortcut("Ctrl+X"),
            MenuFlyoutItem::separator(),
            MenuFlyoutItem::action("disabled_item", "Locked").enabled(false),
            MenuFlyoutItem::action("paste", "Paste").shortcut("Ctrl+V"),
        ]);
        menu.open_at(Point::new(100.0, 100.0));
        assert_eq!(menu.highlighted_index, Some(0));

        // Down skips separator (1) and disabled item (2) -> lands on "paste" (3).
        assert_eq!(
            menu.handle_key(KeyEvent::Down(Modifiers::NONE)),
            MenuFlyoutOutcome::Navigated(3)
        );
        assert_eq!(
            menu.handle_key(KeyEvent::Enter),
            MenuFlyoutOutcome::Invoked(String::from("paste"))
        );
        assert!(!menu.is_open());

        // Re-open and dismiss with Escape.
        menu.open_at(Point::new(100.0, 100.0));
        assert_eq!(
            menu.handle_key(KeyEvent::Escape),
            MenuFlyoutOutcome::Dismissed
        );
        assert!(!menu.is_open());
    }
}
