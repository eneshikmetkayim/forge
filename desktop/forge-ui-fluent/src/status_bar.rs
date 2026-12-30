//! Fluent 2 [`StatusBarState`] multi-segment status bar and viewport-clamped nested
//! [`ContextMenuState`] popup menu.
//!
//! - [`StatusBarState`] organizes status indicators and clickable action segments into
//!   `Left`, `Center`, and `Right` alignment slots with semantic severity tinting
//!   (`Neutral` / `Info` / `Warning` / `Error`) and UIA `Status` summary text.
//! - [`ContextMenuState`] opens popup menus clamped strictly inside the window viewport
//!   (flipping left and/or up near edges so menus never clip outside window bounds),
//!   supports nested submenus, disabled/separator skipping, and full keyboard navigation
//!   (`Up`, `Down`, `Right`, `Left`, `Home`, `End`, `Enter`, `Space`, `Escape`).

use forge_ui_core::{Color, KeyEvent, Point, Rect, Size};
use serde::{Deserialize, Serialize};

use crate::theme::FluentTheme;

/// Default Fluent 2 status bar height in DIPs.
pub const STATUS_BAR_HEIGHT_PX: f32 = 26.0;

/// Minimum context menu popup width in DIPs.
pub const CONTEXT_MENU_MIN_WIDTH_PX: f32 = 180.0;

/// Maximum context menu popup width in DIPs.
pub const CONTEXT_MENU_MAX_WIDTH_PX: f32 = 300.0;

/// Row height for actionable items inside a [`ContextMenuState`] popup in DIPs.
pub const CONTEXT_MENU_ITEM_HEIGHT_PX: f32 = 30.0;

/// Height for separator hairlines inside a [`ContextMenuState`] popup in DIPs.
pub const CONTEXT_MENU_SEPARATOR_HEIGHT_PX: f32 = 9.0;

/// Inner vertical/horizontal padding of a [`ContextMenuState`] popup surface in DIPs.
pub const CONTEXT_MENU_PADDING_PX: f32 = 4.0;

/// Minimum safety margin from viewport edges when clamping context menus in DIPs.
pub const CONTEXT_MENU_VIEWPORT_MARGIN_PX: f32 = 6.0;

/// Horizontal alignment slot inside a [`StatusBarState`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StatusBarAlignment {
    /// Leading left-aligned segment slot.
    #[default]
    Left,
    /// Centered status segment slot.
    Center,
    /// Trailing right-aligned segment slot.
    Right,
}

/// Semantic severity tint for a [`StatusBarItem`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StatusBarSeverity {
    /// Neutral default status surface.
    #[default]
    Neutral,
    /// Informational accent tint.
    Info,
    /// Caution / warning tint.
    Warning,
    /// Critical / error tint.
    Error,
}

impl StatusBarSeverity {
    /// Resolves the segment pill background tint for `theme`.
    pub fn background_color(self, theme: &FluentTheme) -> Color {
        if theme.is_high_contrast() {
            return match self {
                Self::Neutral => theme.card_bg,
                Self::Info => theme.badge_accent_bg,
                Self::Warning | Self::Error => theme.canvas_bg,
            };
        }
        match self {
            Self::Neutral => Color::new(0.0, 0.0, 0.0, 0.0),
            Self::Info => theme.accent_fill.with_alpha(0.16),
            Self::Warning => theme.warning.with_alpha(0.18),
            Self::Error => theme.danger.with_alpha(0.20),
        }
    }

    /// Resolves the foreground text color for `theme`.
    pub const fn foreground_color(self, theme: &FluentTheme) -> Color {
        match self {
            Self::Neutral => theme.text_secondary,
            Self::Info => theme.accent_fill,
            Self::Warning => theme.warning,
            Self::Error => theme.danger,
        }
    }

    /// Resolves a short accessible severity prefix when non-neutral.
    pub const fn accessible_prefix(self) -> Option<&'static str> {
        match self {
            Self::Neutral => None,
            Self::Info => Some("Info"),
            Self::Warning => Some("Warning"),
            Self::Error => Some("Error"),
        }
    }
}

/// A single segment displayed in a [`StatusBarState`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusBarItem {
    /// Stable segment identifier emitted on click when `clickable == true`.
    pub id: String,
    /// Visible segment text.
    pub label: String,
    /// Optional tooltip / UIA `HelpText` description.
    pub tooltip: Option<String>,
    /// Alignment slot (`Left`, `Center`, or `Right`).
    pub alignment: StatusBarAlignment,
    /// Semantic severity tint (`Neutral`, `Info`, `Warning`, `Error`).
    pub severity: StatusBarSeverity,
    /// Whether clicking or activating this segment emits an action.
    pub clickable: bool,
    /// Whether this segment is enabled.
    pub enabled: bool,
}

impl StatusBarItem {
    /// Creates a left-aligned, neutral, non-clickable [`StatusBarItem`].
    pub fn new(id: impl Into<String>, label: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            label: label.into(),
            tooltip: None,
            alignment: StatusBarAlignment::Left,
            severity: StatusBarSeverity::Neutral,
            clickable: false,
            enabled: true,
        }
    }

    /// Sets the horizontal alignment slot.
    #[must_use]
    pub const fn alignment(mut self, alignment: StatusBarAlignment) -> Self {
        self.alignment = alignment;
        self
    }

    /// Sets the semantic severity tint.
    #[must_use]
    pub const fn severity(mut self, severity: StatusBarSeverity) -> Self {
        self.severity = severity;
        self
    }

    /// Configures whether this segment acts as a clickable status action button.
    #[must_use]
    pub const fn clickable(mut self, clickable: bool) -> Self {
        self.clickable = clickable;
        self
    }

    /// Sets whether this segment is enabled.
    #[must_use]
    pub const fn enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }

    /// Attaches a tooltip / UIA `HelpText` description.
    #[must_use]
    pub fn tooltip(mut self, text: impl Into<String>) -> Self {
        self.tooltip = Some(text.into());
        self
    }
}

/// Deterministic controller state for a multi-segment Fluent 2 `StatusBar`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusBarState {
    /// Ordered status bar items across `Left`, `Center`, and `Right` slots.
    pub items: Vec<StatusBarItem>,
    /// Identifier of the most recently invoked clickable segment, if any.
    pub last_invoked: Option<String>,
    /// Whether the status bar as a whole is enabled.
    pub enabled: bool,
}

impl StatusBarState {
    /// Creates an enabled [`StatusBarState`] initialized with `items`.
    pub const fn new(items: Vec<StatusBarItem>) -> Self {
        Self {
            items,
            last_invoked: None,
            enabled: true,
        }
    }

    /// Appends a segment item to the status bar.
    pub fn add_item(&mut self, item: StatusBarItem) {
        self.items.push(item);
    }

    /// Updates an existing segment with matching `id`, or appends it if absent.
    pub fn upsert_item(&mut self, item: StatusBarItem) {
        if let Some(existing) = self.items.iter_mut().find(|cur| cur.id == item.id) {
            *existing = item;
        } else {
            self.items.push(item);
        }
    }

    /// Removes the segment matching `id`, returning `true` if removed.
    pub fn remove_item(&mut self, id: &str) -> bool {
        let before = self.items.len();
        self.items.retain(|item| item.id != id);
        self.items.len() != before
    }

    /// Updates the label of the segment matching `id`.
    pub fn set_label(&mut self, id: &str, label: impl Into<String>) -> bool {
        if let Some(item) = self.items.iter_mut().find(|cur| cur.id == id) {
            item.label = label.into();
            true
        } else {
            false
        }
    }

    /// Updates the severity tint of the segment matching `id`.
    pub fn set_severity(&mut self, id: &str, severity: StatusBarSeverity) -> bool {
        if let Some(item) = self.items.iter_mut().find(|cur| cur.id == id) {
            item.severity = severity;
            true
        } else {
            false
        }
    }

    /// Returns references to all items assigned to `alignment` in insertion order.
    pub fn items_in_slot(&self, alignment: StatusBarAlignment) -> Vec<&StatusBarItem> {
        self.items
            .iter()
            .filter(|item| item.alignment == alignment)
            .collect()
    }

    /// Invokes clickable segment `id` if present, clickable, and enabled.
    pub fn invoke(&mut self, id: &str) -> Option<String> {
        if !self.enabled {
            return None;
        }
        let valid = self
            .items
            .iter()
            .any(|item| item.id == id && item.clickable && item.enabled);
        if !valid {
            return None;
        }
        let invoked = id.to_owned();
        self.last_invoked = Some(invoked.clone());
        Some(invoked)
    }

    /// Handles emitted scene action keys (`"{bar_key}::item::{id}"`), returning the invoked id.
    pub fn handle_action(&mut self, bar_key: &str, action: &str) -> Option<String> {
        let item_id = action
            .strip_prefix(bar_key)
            .and_then(|s| s.strip_prefix("::item::"))?;
        self.invoke(item_id)
    }

    /// Builds a concise UI Automation `Status` role summary concatenating all segments in
    /// reading order (`Left`, then `Center`, then `Right`).
    pub fn uia_summary(&self) -> String {
        let mut parts = Vec::with_capacity(self.items.len());
        for slot in [
            StatusBarAlignment::Left,
            StatusBarAlignment::Center,
            StatusBarAlignment::Right,
        ] {
            for item in self.items_in_slot(slot) {
                if let Some(prefix) = item.severity.accessible_prefix() {
                    parts.push(format!("{prefix}: {}", item.label));
                } else {
                    parts.push(item.label.clone());
                }
            }
        }
        if parts.is_empty() {
            String::from("Ready")
        } else {
            parts.join(" | ")
        }
    }
}

// ---------------------------------------------------------------------------
// Viewport-Clamped Nested ContextMenu
// ---------------------------------------------------------------------------

/// An entry inside a viewport-clamped [`ContextMenuState`] popup or submenu.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ContextMenuItem {
    /// Actionable menu row with optional icon, shortcut hint, enabled, and checked state.
    Action {
        /// Stable action identifier emitted when invoked.
        id: String,
        /// Visible label and accessible `MenuItem` name.
        label: String,
        /// Optional leading icon glyph.
        icon: Option<String>,
        /// Optional right-aligned keyboard shortcut hint (e.g. `"Ctrl+C"`).
        shortcut_hint: Option<String>,
        /// Whether this action can be highlighted and invoked.
        enabled: bool,
        /// Whether a checkmark indicator is displayed.
        checked: bool,
    },
    /// Nested cascading submenu containing child [`ContextMenuItem`]s.
    Submenu {
        /// Stable submenu identifier.
        id: String,
        /// Visible submenu heading and accessible `MenuItem` name.
        label: String,
        /// Optional leading icon glyph.
        icon: Option<String>,
        /// Child menu entries rendered in a cascading viewport-clamped panel.
        items: Vec<Self>,
        /// Whether this submenu can be highlighted and opened.
        enabled: bool,
    },
    /// Horizontal hairline separator between menu groups.
    Separator,
}

impl ContextMenuItem {
    /// Creates an enabled [`ContextMenuItem::Action`].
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

    /// Creates an enabled nested [`ContextMenuItem::Submenu`].
    pub fn submenu(id: impl Into<String>, label: impl Into<String>, items: Vec<Self>) -> Self {
        Self::Submenu {
            id: id.into(),
            label: label.into(),
            icon: None,
            items,
            enabled: true,
        }
    }

    /// Creates a [`ContextMenuItem::Separator`].
    pub const fn separator() -> Self {
        Self::Separator
    }

    /// Attaches a leading icon glyph to an action or submenu item.
    #[must_use]
    pub fn icon(mut self, glyph: impl Into<String>) -> Self {
        match &mut self {
            Self::Action { icon, .. } | Self::Submenu { icon, .. } => {
                *icon = Some(glyph.into());
            }
            Self::Separator => {}
        }
        self
    }

    /// Attaches a right-aligned shortcut hint to an action item.
    #[must_use]
    pub fn shortcut(mut self, hint: impl Into<String>) -> Self {
        if let Self::Action { shortcut_hint, .. } = &mut self {
            *shortcut_hint = Some(hint.into());
        }
        self
    }

    /// Sets whether this menu entry is enabled.
    #[must_use]
    pub const fn enabled(mut self, value: bool) -> Self {
        match &mut self {
            Self::Action { enabled, .. } | Self::Submenu { enabled, .. } => {
                *enabled = value;
            }
            Self::Separator => {}
        }
        self
    }

    /// Sets whether this action item displays a checkmark indicator.
    #[must_use]
    pub const fn checked(mut self, value: bool) -> Self {
        if let Self::Action { checked, .. } = &mut self {
            *checked = value;
        }
        self
    }

    /// Returns `true` when this entry can receive keyboard focus (enabled `Action` or `Submenu`).
    pub const fn is_focusable(&self) -> bool {
        matches!(
            self,
            Self::Action { enabled: true, .. } | Self::Submenu { enabled: true, .. }
        )
    }

    /// Returns `true` when this entry is an enabled [`Self::Submenu`].
    pub const fn is_enabled_submenu(&self) -> bool {
        matches!(self, Self::Submenu { enabled: true, .. })
    }

    /// Returns the child item slice if this entry is a [`Self::Submenu`].
    pub fn submenu_items(&self) -> Option<&[Self]> {
        match self {
            Self::Submenu { items, .. } => Some(items.as_slice()),
            Self::Action { .. } | Self::Separator => None,
        }
    }

    /// Returns the stable item identifier (`None` for separators).
    pub fn id(&self) -> Option<&str> {
        match self {
            Self::Action { id, .. } | Self::Submenu { id, .. } => Some(id.as_str()),
            Self::Separator => None,
        }
    }

    /// Returns the display label (`None` for separators).
    pub fn label(&self) -> Option<&str> {
        match self {
            Self::Action { label, .. } | Self::Submenu { label, .. } => Some(label.as_str()),
            Self::Separator => None,
        }
    }
}

/// Outcome returned by [`ContextMenuState`] keyboard or activation operations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ContextMenuOutcome {
    /// Event ignored (menu closed, disabled target, or unhandled key).
    Ignored,
    /// Keyboard highlight moved to another item index in the active menu panel.
    Navigated(usize),
    /// A nested submenu opened (carrying its submenu `id`).
    SubmenuOpened(String),
    /// The deepest open submenu closed, returning focus to its parent menu.
    SubmenuClosed,
    /// An enabled action was invoked and the context menu closed.
    Invoked(String),
    /// The context menu was dismissed via `Escape`.
    Dismissed,
}

/// Resolved viewport-clamped geometry for one open popup panel (root or nested submenu).
#[derive(Debug, Clone, PartialEq)]
pub struct ContextMenuPanel {
    /// Nesting depth (`0` = root popup, `1` = first-level submenu, ...).
    pub depth: usize,
    /// Clamped outer rectangle in viewport DIPs guaranteed not to clip outside the viewport.
    pub rect: Rect,
    /// Highlighted item index within this panel, if any.
    pub highlighted_index: Option<usize>,
    /// Index of the child submenu currently expanded from this panel, if any.
    pub open_submenu_index: Option<usize>,
    /// Index path prefix from root leading to this panel's items.
    pub path_prefix: Vec<usize>,
}

/// Deterministic controller state for a viewport-clamped Fluent 2 `ContextMenu` supporting
/// automatic left/up edge flipping, nested submenus, disabled/separator skipping, and full
/// keyboard navigation (`Up`, `Down`, `Right`, `Left`, `Enter`, `Escape`).
///
/// # Examples
///
/// ```
/// use forge_ui_core::{KeyEvent, Modifiers};
/// use forge_ui_fluent::{ContextMenuItem, ContextMenuOutcome, ContextMenuState};
///
/// let mut menu = ContextMenuState::new(vec![
///     ContextMenuItem::action("copy", "Copy").shortcut("Ctrl+C"),
///     ContextMenuItem::separator(),
///     ContextMenuItem::action("locked", "Locked").enabled(false),
///     ContextMenuItem::submenu("split", "Split Pane", vec![
///         ContextMenuItem::action("split.h", "Split Right"),
///         ContextMenuItem::action("split.v", "Split Down"),
///     ]),
/// ]);
/// // Opening near the bottom-right corner automatically flips left and up inside 800x600.
/// menu.open_at(790.0, 590.0, 800.0, 600.0);
/// assert!(menu.popup_rect.right() <= 800.0);
/// assert!(menu.popup_rect.bottom() <= 600.0);
/// assert_eq!(menu.handle_key(KeyEvent::Down(Modifiers::NONE)), ContextMenuOutcome::Navigated(3));
/// assert_eq!(
///     menu.handle_key(KeyEvent::Right(Modifiers::NONE)),
///     ContextMenuOutcome::SubmenuOpened(String::from("split"))
/// );
/// assert_eq!(
///     menu.handle_key(KeyEvent::Enter),
///     ContextMenuOutcome::Invoked(String::from("split.h"))
/// );
/// ```
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ContextMenuState {
    /// Root menu entries (actions, nested submenus, and separators).
    pub items: Vec<ContextMenuItem>,
    /// Whether the popup menu is currently open.
    pub open: bool,
    /// Original requested anchor point in viewport DIPs.
    pub anchor: Point,
    /// Viewport dimensions captured when opened (used to clamp root and nested panels).
    pub viewport: Size,
    /// Viewport-clamped root popup bounding rectangle in DIPs.
    pub popup_rect: Rect,
    /// Stack of highlighted item indices across open menu levels (`[root_idx, sub_idx, ...]`).
    pub highlighted_path: Vec<usize>,
    /// Most recently invoked action identifier, if any.
    pub last_invoked: Option<String>,
}

impl ContextMenuState {
    /// Creates a closed [`ContextMenuState`] with the given root `items`.
    pub fn new(items: Vec<ContextMenuItem>) -> Self {
        Self {
            items,
            open: false,
            anchor: Point::ZERO,
            viewport: Size::ZERO,
            popup_rect: Rect::ZERO,
            highlighted_path: Vec::new(),
            last_invoked: None,
        }
    }

    /// Returns `true` when the context menu is currently open.
    pub const fn is_open(&self) -> bool {
        self.open
    }

    /// Returns the currently highlighted index in the deepest active menu level, if any.
    pub fn active_highlighted_index(&self) -> Option<usize> {
        self.highlighted_path.last().copied()
    }

    /// Returns the active submenu nesting depth (`0` = root menu, `1+` = nested submenu).
    pub fn active_depth(&self) -> usize {
        self.highlighted_path.len().saturating_sub(1)
    }

    /// Opens the context menu at `(x, y)` inside a `(viewport_w, viewport_h)` window,
    /// automatically flipping left and/or up so the popup NEVER clips outside window edges.
    pub fn open_at(&mut self, x: f32, y: f32, viewport_w: f32, viewport_h: f32) {
        let anchor_x = sanitize_coord(x);
        let anchor_y = sanitize_coord(y);
        let viewport_width = sanitize_dim(viewport_w);
        let viewport_height = sanitize_dim(viewport_h);

        self.anchor = Point::new(anchor_x, anchor_y);
        self.viewport = Size::new(viewport_width, viewport_height);
        self.open = true;

        let panel_size = measure_menu_panel_size(&self.items);
        self.popup_rect = clamp_popup_rect(anchor_x, anchor_y, panel_size, self.viewport);

        self.highlighted_path.clear();
        if let Some(first) = first_focusable_index(&self.items) {
            self.highlighted_path.push(first);
        }
    }

    /// Closes the context menu and any open submenus. Returns `true` if it was open.
    pub fn close(&mut self) -> bool {
        if !self.open {
            return false;
        }
        self.open = false;
        self.highlighted_path.clear();
        true
    }

    /// Returns resolved viewport-clamped [`ContextMenuPanel`] descriptors for the root popup
    /// and every currently expanded nested submenu.
    pub fn open_panels(&self) -> Vec<ContextMenuPanel> {
        if !self.open {
            return Vec::new();
        }
        let mut panels = Vec::with_capacity(self.highlighted_path.len().max(1));
        let root_open_sub = if self.highlighted_path.len() > 1 {
            self.highlighted_path.first().copied()
        } else {
            None
        };
        panels.push(ContextMenuPanel {
            depth: 0,
            rect: self.popup_rect,
            highlighted_index: self.highlighted_path.first().copied(),
            open_submenu_index: root_open_sub,
            path_prefix: Vec::new(),
        });

        let mut parent_items: &[ContextMenuItem] = &self.items;
        let mut parent_rect = self.popup_rect;
        let mut prefix = Vec::new();

        for depth in 1..self.highlighted_path.len() {
            let parent_idx = self.highlighted_path[depth - 1];
            let Some(sub_items) = parent_items
                .get(parent_idx)
                .and_then(ContextMenuItem::submenu_items)
            else {
                break;
            };
            let item_y = item_y_offset(parent_items, parent_idx);
            let sub_size = measure_menu_panel_size(sub_items);
            let sub_rect = clamp_submenu_rect(parent_rect, item_y, sub_size, self.viewport);
            prefix.push(parent_idx);
            let next_open_sub = if depth + 1 < self.highlighted_path.len() {
                self.highlighted_path.get(depth).copied()
            } else {
                None
            };
            panels.push(ContextMenuPanel {
                depth,
                rect: sub_rect,
                highlighted_index: self.highlighted_path.get(depth).copied(),
                open_submenu_index: next_open_sub,
                path_prefix: prefix.clone(),
            });
            parent_items = sub_items;
            parent_rect = sub_rect;
        }

        panels
    }

    /// Resolves the item slice at nesting `path_prefix` (empty slice = root menu items).
    pub fn items_at_prefix(&self, path_prefix: &[usize]) -> Option<&[ContextMenuItem]> {
        let mut cur: &[ContextMenuItem] = &self.items;
        for &idx in path_prefix {
            cur = cur.get(idx)?.submenu_items()?;
        }
        Some(cur)
    }

    /// Moves highlight to the next enabled action or submenu in the active menu level,
    /// skipping separators and disabled items and wrapping cleanly.
    pub fn highlight_next(&mut self) -> Option<usize> {
        if !self.open {
            return None;
        }
        let active_items = self.active_level_items()?;
        let current = self.highlighted_path.last().copied();
        let next = next_focusable_index(active_items, current)?;
        if let Some(slot) = self.highlighted_path.last_mut() {
            *slot = next;
        } else {
            self.highlighted_path.push(next);
        }
        Some(next)
    }

    /// Moves highlight to the previous enabled action or submenu in the active menu level,
    /// skipping separators and disabled items and wrapping cleanly.
    pub fn highlight_prev(&mut self) -> Option<usize> {
        if !self.open {
            return None;
        }
        let active_items = self.active_level_items()?;
        let current = self.highlighted_path.last().copied();
        let prev = prev_focusable_index(active_items, current)?;
        if let Some(slot) = self.highlighted_path.last_mut() {
            *slot = prev;
        } else {
            self.highlighted_path.push(prev);
        }
        Some(prev)
    }

    /// Opens the currently highlighted item if it is an enabled [`ContextMenuItem::Submenu`].
    pub fn open_highlighted_submenu(&mut self) -> Option<String> {
        if !self.open {
            return None;
        }
        let active_idx = self.highlighted_path.last().copied()?;
        let active_items = self.active_level_items()?;
        let ContextMenuItem::Submenu {
            id,
            items,
            enabled: true,
            ..
        } = active_items.get(active_idx)?
        else {
            return None;
        };
        let submenu_id = id.clone();
        let first_child = first_focusable_index(items)?;
        self.highlighted_path.push(first_child);
        Some(submenu_id)
    }

    /// Closes the deepest open submenu and returns focus to its parent menu item.
    pub fn close_submenu(&mut self) -> bool {
        if !self.open || self.highlighted_path.len() <= 1 {
            return false;
        }
        let _ = self.highlighted_path.pop();
        true
    }

    /// Activates the menu entry at `path` (e.g. `&[2]` or `&[3, 1]`):
    /// - Enabled `Action`: invokes, records `last_invoked`, closes menu -> `Invoked(id)`.
    /// - Enabled `Submenu`: expands the submenu -> `SubmenuOpened(id)`.
    /// - Disabled item, separator, or invalid path -> `Ignored`.
    pub fn activate_path(&mut self, path: &[usize]) -> ContextMenuOutcome {
        if !self.open || path.is_empty() {
            return ContextMenuOutcome::Ignored;
        }
        let Some((&last_idx, prefix)) = path.split_last() else {
            return ContextMenuOutcome::Ignored;
        };
        let Some(slice) = self.items_at_prefix(prefix) else {
            return ContextMenuOutcome::Ignored;
        };
        match slice.get(last_idx) {
            Some(ContextMenuItem::Action {
                id, enabled: true, ..
            }) => {
                let invoked = id.clone();
                self.last_invoked = Some(invoked.clone());
                self.open = false;
                self.highlighted_path.clear();
                ContextMenuOutcome::Invoked(invoked)
            }
            Some(ContextMenuItem::Submenu {
                id,
                items,
                enabled: true,
                ..
            }) => {
                let submenu_id = id.clone();
                let mut next_path = path.to_vec();
                if let Some(first_child) = first_focusable_index(items) {
                    next_path.push(first_child);
                }
                self.highlighted_path = next_path;
                ContextMenuOutcome::SubmenuOpened(submenu_id)
            }
            _ => ContextMenuOutcome::Ignored,
        }
    }

    /// Handles emitted scene action keys (`"{menu_key}::item::{dot_separated_path}"`).
    pub fn handle_action(&mut self, menu_key: &str, action: &str) -> ContextMenuOutcome {
        let Some(path_str) = action
            .strip_prefix(menu_key)
            .and_then(|s| s.strip_prefix("::item::"))
        else {
            return ContextMenuOutcome::Ignored;
        };
        let mut path = Vec::new();
        for seg in path_str.split('.') {
            let Ok(idx) = seg.parse::<usize>() else {
                return ContextMenuOutcome::Ignored;
            };
            path.push(idx);
        }
        self.activate_path(&path)
    }

    /// Processes `Up`, `Down`, `Right`, `Left`, `Home`, `End`, `Enter`, `Space`, and `Escape`
    /// keyboard navigation while the context menu is open.
    pub fn handle_key(&mut self, key: KeyEvent) -> ContextMenuOutcome {
        if !self.open {
            return ContextMenuOutcome::Ignored;
        }
        match key {
            KeyEvent::Down(_) => self
                .highlight_next()
                .map_or(ContextMenuOutcome::Ignored, ContextMenuOutcome::Navigated),
            KeyEvent::Up(_) => self
                .highlight_prev()
                .map_or(ContextMenuOutcome::Ignored, ContextMenuOutcome::Navigated),
            KeyEvent::Right(_) => self.open_highlighted_submenu().map_or(
                ContextMenuOutcome::Ignored,
                ContextMenuOutcome::SubmenuOpened,
            ),
            KeyEvent::Left(_) => {
                if self.close_submenu() {
                    ContextMenuOutcome::SubmenuClosed
                } else {
                    ContextMenuOutcome::Ignored
                }
            }
            KeyEvent::Home(_) => {
                if let Some(items) = self.active_level_items()
                    && let Some(first) = first_focusable_index(items)
                {
                    if let Some(slot) = self.highlighted_path.last_mut() {
                        *slot = first;
                    } else {
                        self.highlighted_path.push(first);
                    }
                    ContextMenuOutcome::Navigated(first)
                } else {
                    ContextMenuOutcome::Ignored
                }
            }
            KeyEvent::End(_) => {
                if let Some(items) = self.active_level_items()
                    && let Some(last) = last_focusable_index(items)
                {
                    if let Some(slot) = self.highlighted_path.last_mut() {
                        *slot = last;
                    } else {
                        self.highlighted_path.push(last);
                    }
                    ContextMenuOutcome::Navigated(last)
                } else {
                    ContextMenuOutcome::Ignored
                }
            }
            KeyEvent::Enter | KeyEvent::Space => {
                let path = self.highlighted_path.clone();
                self.activate_path(&path)
            }
            KeyEvent::Escape => {
                let _ = self.close();
                ContextMenuOutcome::Dismissed
            }
            _ => ContextMenuOutcome::Ignored,
        }
    }

    fn active_level_items(&self) -> Option<&[ContextMenuItem]> {
        let prefix_len = self.highlighted_path.len().saturating_sub(1);
        self.items_at_prefix(&self.highlighted_path[..prefix_len])
    }
}

fn sanitize_coord(v: f32) -> f32 {
    if v.is_finite() { v } else { 0.0 }
}

fn sanitize_dim(v: f32) -> f32 {
    if v.is_finite() && v > 0.0 { v } else { 0.0 }
}

fn first_focusable_index(items: &[ContextMenuItem]) -> Option<usize> {
    items.iter().position(ContextMenuItem::is_focusable)
}

fn last_focusable_index(items: &[ContextMenuItem]) -> Option<usize> {
    items.iter().rposition(ContextMenuItem::is_focusable)
}

fn next_focusable_index(items: &[ContextMenuItem], current: Option<usize>) -> Option<usize> {
    let len = items.len();
    if len == 0 {
        return None;
    }
    let start = current.map_or(0, |idx| (idx + 1) % len);
    for offset in 0..len {
        let candidate = (start + offset) % len;
        if items[candidate].is_focusable() {
            return Some(candidate);
        }
    }
    None
}

fn prev_focusable_index(items: &[ContextMenuItem], current: Option<usize>) -> Option<usize> {
    let len = items.len();
    if len == 0 {
        return None;
    }
    let start = current.map_or(len - 1, |idx| (idx + len - 1) % len);
    for offset in 0..len {
        let candidate = (start + len - offset) % len;
        if items[candidate].is_focusable() {
            return Some(candidate);
        }
    }
    None
}

/// Estimates deterministic panel `(width, height)` for a menu item list.
pub fn measure_menu_panel_size(items: &[ContextMenuItem]) -> Size {
    let mut max_w = CONTEXT_MENU_MIN_WIDTH_PX;
    let mut total_h = CONTEXT_MENU_PADDING_PX * 2.0;

    for item in items {
        match item {
            ContextMenuItem::Separator => {
                total_h += CONTEXT_MENU_SEPARATOR_HEIGHT_PX;
            }
            ContextMenuItem::Action {
                label,
                shortcut_hint,
                ..
            } => {
                total_h += CONTEXT_MENU_ITEM_HEIGHT_PX;
                #[allow(clippy::cast_precision_loss)]
                let label_w = (label.chars().count() as f32) * 7.6;
                #[allow(clippy::cast_precision_loss)]
                let shortcut_w = shortcut_hint
                    .as_deref()
                    .map_or(0.0, |s| (s.chars().count() as f32) * 7.0 + 18.0);
                max_w = max_w.max(54.0 + label_w + shortcut_w);
            }
            ContextMenuItem::Submenu { label, .. } => {
                total_h += CONTEXT_MENU_ITEM_HEIGHT_PX;
                #[allow(clippy::cast_precision_loss)]
                let label_w = (label.chars().count() as f32) * 7.6;
                max_w = max_w.max(72.0 + label_w);
            }
        }
    }

    Size::new(
        max_w.clamp(CONTEXT_MENU_MIN_WIDTH_PX, CONTEXT_MENU_MAX_WIDTH_PX),
        total_h.max(CONTEXT_MENU_ITEM_HEIGHT_PX + CONTEXT_MENU_PADDING_PX * 2.0),
    )
}

fn item_y_offset(items: &[ContextMenuItem], target_idx: usize) -> f32 {
    let mut y = CONTEXT_MENU_PADDING_PX;
    for item in items.iter().take(target_idx) {
        y += match item {
            ContextMenuItem::Separator => CONTEXT_MENU_SEPARATOR_HEIGHT_PX,
            ContextMenuItem::Action { .. } | ContextMenuItem::Submenu { .. } => {
                CONTEXT_MENU_ITEM_HEIGHT_PX
            }
        };
    }
    y
}

fn clamp_popup_rect(anchor_x: f32, anchor_y: f32, size: Size, viewport: Size) -> Rect {
    let vw = sanitize_dim(viewport.width);
    let vh = sanitize_dim(viewport.height);
    let margin = CONTEXT_MENU_VIEWPORT_MARGIN_PX;

    let eff_w = if vw > 0.0 {
        size.width
            .min((vw - margin * 2.0).max(0.0).max(vw.min(size.width)))
    } else {
        size.width
    };
    let eff_h = if vh > 0.0 {
        size.height
            .min((vh - margin * 2.0).max(0.0).max(vh.min(size.height)))
    } else {
        size.height
    };

    let x = if vw <= 0.0 {
        anchor_x.max(0.0)
    } else if anchor_x + eff_w <= vw - margin {
        anchor_x.max(margin.min((vw - eff_w).max(0.0)))
    } else {
        // Flip left of anchor when right edge would clip.
        let flipped = anchor_x - eff_w;
        let max_x = (vw - eff_w - margin).max(0.0);
        let min_x = margin.min(max_x);
        flipped.clamp(min_x, max_x)
    };

    let y = if vh <= 0.0 {
        anchor_y.max(0.0)
    } else if anchor_y + eff_h <= vh - margin {
        anchor_y.max(margin.min((vh - eff_h).max(0.0)))
    } else {
        // Flip above anchor when bottom edge would clip.
        let flipped = anchor_y - eff_h;
        let max_y = (vh - eff_h - margin).max(0.0);
        let min_y = margin.min(max_y);
        flipped.clamp(min_y, max_y)
    };

    Rect::new(x, y, eff_w.min(vw.max(eff_w)), eff_h.min(vh.max(eff_h)))
}

fn clamp_submenu_rect(parent_rect: Rect, item_y: f32, size: Size, viewport: Size) -> Rect {
    let vw = sanitize_dim(viewport.width);
    let vh = sanitize_dim(viewport.height);
    let margin = CONTEXT_MENU_VIEWPORT_MARGIN_PX;

    let eff_w = if vw > 0.0 {
        size.width.min(vw)
    } else {
        size.width
    };
    let eff_h = if vh > 0.0 {
        size.height.min(vh)
    } else {
        size.height
    };

    let right_x = parent_rect.right() - 2.0;
    let x = if vw <= 0.0 {
        right_x.max(0.0)
    } else if right_x + eff_w <= vw - margin {
        right_x.max(margin.min((vw - eff_w).max(0.0)))
    } else {
        // Flip submenu to the left side of the parent menu when right side clips.
        let left_x = parent_rect.x - eff_w + 2.0;
        let max_x = (vw - eff_w - margin).max(0.0);
        let min_x = margin.min(max_x);
        left_x.clamp(min_x, max_x)
    };

    let desired_y = parent_rect.y + item_y - CONTEXT_MENU_PADDING_PX;
    let y = if vh <= 0.0 {
        desired_y.max(0.0)
    } else if desired_y + eff_h <= vh - margin {
        desired_y.max(margin.min((vh - eff_h).max(0.0)))
    } else {
        let max_y = (vh - eff_h - margin).max(0.0);
        let min_y = margin.min(max_y);
        (desired_y + CONTEXT_MENU_ITEM_HEIGHT_PX - eff_h).clamp(min_y, max_y)
    };

    Rect::new(x, y, eff_w, eff_h)
}

#[cfg(test)]
mod tests {
    use forge_ui_core::Modifiers;

    use super::*;

    #[test]
    fn status_bar_slots_severity_and_uia_summary() {
        let mut bar = StatusBarState::new(vec![
            StatusBarItem::new("branch", "main")
                .alignment(StatusBarAlignment::Left)
                .severity(StatusBarSeverity::Info)
                .clickable(true),
            StatusBarItem::new("diag", "2 Warnings")
                .alignment(StatusBarAlignment::Center)
                .severity(StatusBarSeverity::Warning)
                .clickable(true),
            StatusBarItem::new("encoding", "UTF-8")
                .alignment(StatusBarAlignment::Right)
                .severity(StatusBarSeverity::Neutral),
            StatusBarItem::new("locked", "Locked")
                .alignment(StatusBarAlignment::Right)
                .clickable(true)
                .enabled(false),
        ]);

        assert_eq!(bar.items_in_slot(StatusBarAlignment::Left).len(), 1);
        assert_eq!(bar.items_in_slot(StatusBarAlignment::Center).len(), 1);
        assert_eq!(bar.items_in_slot(StatusBarAlignment::Right).len(), 2);

        assert_eq!(bar.invoke("branch").as_deref(), Some("branch"));
        assert_eq!(bar.invoke("encoding"), None); // not clickable
        assert_eq!(bar.invoke("locked"), None); // disabled

        let summary = bar.uia_summary();
        assert!(summary.contains("Info: main"));
        assert!(summary.contains("Warning: 2 Warnings"));
        assert!(summary.contains("UTF-8"));
    }

    #[test]
    fn context_menu_flips_at_edges_and_navigates_nested_submenus() {
        let mut menu = ContextMenuState::new(vec![
            ContextMenuItem::action("cut", "Cut").shortcut("Ctrl+X"),
            ContextMenuItem::separator(),
            ContextMenuItem::action("disabled", "Locked").enabled(false),
            ContextMenuItem::submenu(
                "layout",
                "Split Pane",
                vec![
                    ContextMenuItem::separator(),
                    ContextMenuItem::action("split.right", "Split Right"),
                    ContextMenuItem::action("split.down", "Split Down"),
                ],
            ),
        ]);

        // Open near bottom-right corner of 1024x768 viewport: must flip left and up.
        menu.open_at(1010.0, 755.0, 1024.0, 768.0);
        assert!(menu.is_open());
        assert!(menu.popup_rect.x >= 0.0);
        assert!(menu.popup_rect.y >= 0.0);
        assert!(menu.popup_rect.right() <= 1024.0);
        assert!(menu.popup_rect.bottom() <= 768.0);
        assert!(menu.popup_rect.x < 1010.0);
        assert!(menu.popup_rect.y < 755.0);

        // Down skips separator (1) and disabled (2) -> lands on submenu (3).
        assert_eq!(
            menu.handle_key(KeyEvent::Down(Modifiers::NONE)),
            ContextMenuOutcome::Navigated(3)
        );
        // Right opens submenu and skips leading separator (0) -> lands on split.right (1).
        assert_eq!(
            menu.handle_key(KeyEvent::Right(Modifiers::NONE)),
            ContextMenuOutcome::SubmenuOpened(String::from("layout"))
        );
        let panels = menu.open_panels();
        assert_eq!(panels.len(), 2);
        assert!(panels[1].rect.x >= 0.0 && panels[1].rect.right() <= 1024.0);
        assert!(panels[1].rect.y >= 0.0 && panels[1].rect.bottom() <= 768.0);

        // Left closes submenu cleanly back to root item 3.
        assert_eq!(
            menu.handle_key(KeyEvent::Left(Modifiers::NONE)),
            ContextMenuOutcome::SubmenuClosed
        );
        assert_eq!(menu.open_panels().len(), 1);
        assert_eq!(menu.active_highlighted_index(), Some(3));

        // Re-open submenu, Down to split.down (2), Enter invokes & closes menu.
        assert_eq!(
            menu.handle_key(KeyEvent::Right(Modifiers::NONE)),
            ContextMenuOutcome::SubmenuOpened(String::from("layout"))
        );
        assert_eq!(
            menu.handle_key(KeyEvent::Down(Modifiers::NONE)),
            ContextMenuOutcome::Navigated(2)
        );
        assert_eq!(
            menu.handle_key(KeyEvent::Enter),
            ContextMenuOutcome::Invoked(String::from("split.down"))
        );
        assert!(!menu.is_open());
        assert_eq!(menu.last_invoked.as_deref(), Some("split.down"));
    }
}
