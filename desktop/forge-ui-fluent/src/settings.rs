//! Signature Windows 11 Settings controls: [`Expander`], [`SettingsCard`], and
//! [`SettingsExpander`] with deterministic expand/collapse animation progress, keyboard
//! toggling, nested child cards, and UI Automation `ExpandCollapse` metadata.

use forge_ui_core::{
    AccessibilityTree, AccessibleNode, AccessibleRole, Easing, KeyEvent, NodeId, Rect,
};
use serde::{Deserialize, Serialize};

use crate::badge::InfoBadge;

/// Default deterministic expand/collapse animation duration in milliseconds (`180 ms`).
pub const EXPANDER_DEFAULT_ANIMATION_MS: f32 = 180.0;

/// Visual direction in which an [`Expander`] reveals its collapsible body content.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExpandDirection {
    /// Expands downward below the header (standard Windows 11 Settings behavior).
    #[default]
    Down,
    /// Expands upward above the header.
    Up,
}

impl ExpandDirection {
    /// Returns the canonical lowercase identifier for this direction.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Down => "down",
            Self::Up => "up",
        }
    }
}

/// UI Automation `ExpandCollapse` pattern metadata exported by [`Expander`] and
/// [`SettingsExpander`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct UiaExpandCollapseMetadata {
    /// Accessible header label.
    pub label: String,
    /// Current logical expanded state (`UIA ExpandCollapseState`).
    pub is_expanded: bool,
    /// Expansion direction (`down` or `up`).
    pub direction: ExpandDirection,
    /// Whether the control can currently be toggled.
    pub enabled: bool,
}

impl UiaExpandCollapseMetadata {
    /// Applies `ExpandCollapse` metadata onto an [`AccessibleNode`].
    pub fn apply_to_node(&self, node: &mut AccessibleNode) {
        node.expanded = Some(self.is_expanded);
        node.enabled = self.enabled;
        node.help_text = Some(format!("expand_direction:{}", self.direction.as_str()));
    }
}

/// Deterministic controller for a Fluent 2 collapsible [`Expander`] header + body section.
///
/// Tracks `is_expanded`, [`ExpandDirection`], deterministic animation progress in
/// `0.0..=1.0` advanced strictly via caller-provided `dt_ms` steps (zero wall-clock reads),
/// keyboard `Enter`/`Space` toggling, and UIA `ExpandCollapse` metadata.
///
/// # Examples
///
/// ```
/// use forge_ui_core::KeyEvent;
/// use forge_ui_fluent::{ExpandDirection, Expander};
///
/// let mut exp = Expander::new("Advanced options")
///     .with_direction(ExpandDirection::Down)
///     .with_animation_duration_ms(200.0);
/// assert!(!exp.is_expanded());
/// assert!((exp.animation_progress() - 0.0).abs() < 1e-6);
///
/// assert!(exp.handle_key(KeyEvent::Enter));
/// assert!(exp.is_expanded());
/// assert!(exp.advance(100.0) > 0.0);
/// assert!((exp.advance(100.0) - 1.0).abs() < 1e-6);
/// ```
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Expander {
    /// Header title and accessible UIA label.
    pub header: String,
    /// Optional concise body summary text.
    pub body_summary: Option<String>,
    /// Visual direction of expansion (`Down` or `Up`).
    pub direction: ExpandDirection,
    /// Whether the expander accepts click/keyboard toggle input.
    pub enabled: bool,
    is_expanded: bool,
    raw_progress: f32,
    animation_duration_ms: f32,
}

impl Default for Expander {
    fn default() -> Self {
        Self::new("Expander")
    }
}

impl Expander {
    /// Creates a collapsed [`Expander`] with `header` and [`ExpandDirection::Down`].
    pub fn new(header: impl Into<String>) -> Self {
        Self {
            header: header.into(),
            body_summary: None,
            direction: ExpandDirection::Down,
            enabled: true,
            is_expanded: false,
            raw_progress: 0.0,
            animation_duration_ms: EXPANDER_DEFAULT_ANIMATION_MS,
        }
    }

    /// Sets optional body summary text.
    #[must_use]
    pub fn with_body_summary(mut self, body_summary: impl Into<String>) -> Self {
        self.body_summary = Some(body_summary.into());
        self
    }

    /// Sets the initial expanded state immediately (snapping animation progress to `1.0` or `0.0`).
    #[must_use]
    pub const fn with_expanded(mut self, expanded: bool) -> Self {
        self.is_expanded = expanded;
        self.raw_progress = if expanded { 1.0 } else { 0.0 };
        self
    }

    /// Sets the [`ExpandDirection`].
    #[must_use]
    pub const fn with_direction(mut self, direction: ExpandDirection) -> Self {
        self.direction = direction;
        self
    }

    /// Sets whether the expander is interactive.
    #[must_use]
    pub const fn with_enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }

    /// Configures the deterministic animation duration in milliseconds (`0.0` snaps instantly).
    #[must_use]
    pub const fn with_animation_duration_ms(mut self, duration_ms: f32) -> Self {
        self.animation_duration_ms = if duration_ms.is_finite() && duration_ms > 0.0 {
            duration_ms
        } else {
            0.0
        };
        self
    }

    /// Returns `true` when the expander is logically expanded.
    pub const fn is_expanded(&self) -> bool {
        self.is_expanded
    }

    /// Returns the configured [`ExpandDirection`].
    pub const fn direction(&self) -> ExpandDirection {
        self.direction
    }

    /// Returns the configured animation duration in milliseconds.
    pub const fn animation_duration_ms(&self) -> f32 {
        self.animation_duration_ms
    }

    /// Returns the eased deterministic animation progress in `[0.0, 1.0]`.
    pub fn animation_progress(&self) -> f32 {
        Easing::EaseOutCubic.sample(self.raw_progress.clamp(0.0, 1.0))
    }

    /// Returns the linear (pre-easing) animation progress in `[0.0, 1.0]`.
    pub const fn raw_progress(&self) -> f32 {
        self.raw_progress
    }

    /// Returns `true` when the body should currently be rendered (either logically expanded
    /// or still animating closed).
    pub fn is_body_visible(&self) -> bool {
        self.is_expanded || self.raw_progress > 0.0
    }

    /// Toggles the expanded state when enabled, returning `true` if the state changed.
    pub fn toggle(&mut self) -> bool {
        self.set_expanded(!self.is_expanded)
    }

    /// Sets the target expanded state when enabled, returning `true` if it changed.
    ///
    /// If [`Self::animation_duration_ms`] is `0.0`, progress snaps immediately to `0.0` or `1.0`.
    pub fn set_expanded(&mut self, expanded: bool) -> bool {
        if !self.enabled || self.is_expanded == expanded {
            return false;
        }
        self.is_expanded = expanded;
        if self.animation_duration_ms <= 0.0 {
            self.raw_progress = if expanded { 1.0 } else { 0.0 };
        }
        true
    }

    /// Sets the expanded state and snaps animation progress immediately to `0.0` or `1.0`.
    pub fn set_expanded_immediate(&mut self, expanded: bool) -> bool {
        if !self.enabled {
            return false;
        }
        let target = if expanded { 1.0 } else { 0.0 };
        let changed = self.is_expanded != expanded || (self.raw_progress - target).abs() > 1e-6;
        self.is_expanded = expanded;
        self.raw_progress = target;
        changed
    }

    /// Deterministically advances expand/collapse animation progress by `dt_ms` milliseconds
    /// and returns the resulting eased [`Self::animation_progress`] in `[0.0, 1.0]`.
    pub fn advance(&mut self, dt_ms: f32) -> f32 {
        let target = if self.is_expanded { 1.0 } else { 0.0 };
        if !dt_ms.is_finite() || dt_ms <= 0.0 {
            return self.animation_progress();
        }
        if self.animation_duration_ms <= 0.0 {
            self.raw_progress = target;
            return self.animation_progress();
        }
        let step = (dt_ms / self.animation_duration_ms).clamp(0.0, 1.0);
        if self.is_expanded {
            self.raw_progress = (self.raw_progress + step).min(1.0);
        } else {
            self.raw_progress = (self.raw_progress - step).max(0.0);
        }
        self.animation_progress()
    }

    /// Handles keyboard activation (`Enter` or `Space` toggles when enabled).
    pub fn handle_key(&mut self, key: KeyEvent) -> bool {
        if !self.enabled {
            return false;
        }
        match key {
            KeyEvent::Enter | KeyEvent::Space => self.toggle(),
            _ => false,
        }
    }

    /// Exports UI Automation `ExpandCollapse` metadata for this expander.
    pub fn uia_expand_collapse(&self) -> UiaExpandCollapseMetadata {
        UiaExpandCollapseMetadata {
            label: self.header.clone(),
            is_expanded: self.is_expanded,
            direction: self.direction,
            enabled: self.enabled,
        }
    }

    /// Builds an [`AccessibleNode`] populated with `ExpandCollapse` metadata.
    pub fn to_accessible_node(&self, id: NodeId, bounds: Rect) -> AccessibleNode {
        let mut node = AccessibleNode::new(id, AccessibleRole::Button, &self.header, bounds);
        self.uia_expand_collapse().apply_to_node(&mut node);
        node.value.clone_from(&self.body_summary);
        node
    }
}

/// Optional trailing action control slot hosted on a [`SettingsCard`] or [`SettingsExpander`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SettingsActionSlot {
    /// No trailing action control.
    #[default]
    None,
    /// Read-only status or value summary (e.g., `"Dark"`, `"150%"`, `"Connected"`).
    Summary(String),
    /// Inline toggle switch summary.
    Toggle {
        /// Toggle accessible caption.
        label: String,
        /// Current on/off state.
        is_on: bool,
    },
    /// Inline action button.
    Button {
        /// Button caption.
        label: String,
        /// Stable action command key.
        action_key: String,
    },
}

impl SettingsActionSlot {
    /// Returns a concise textual summary suitable for UIA `Value` export.
    pub fn summary_text(&self) -> Option<String> {
        match self {
            Self::None => None,
            Self::Summary(text) => Some(text.clone()),
            Self::Toggle { label, is_on } => {
                Some(format!("{label}: {}", if *is_on { "On" } else { "Off" }))
            }
            Self::Button { label, .. } => Some(label.clone()),
        }
    }
}

/// Signature Windows 11 Settings app card displaying an icon glyph, title, description,
/// optional trailing action slot/summary, optional [`InfoBadge`], disabled state, and
/// clickable card navigation mode.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SettingsCard {
    /// Stable card identifier (emitted when activated in clickable mode).
    pub id: String,
    /// Optional leading Fluent icon glyph.
    pub icon_glyph: Option<String>,
    /// Primary setting heading.
    pub title: String,
    /// Optional explanatory subtitle beneath `title`.
    pub description: Option<String>,
    /// Optional trailing action control slot or summary.
    pub action: SettingsActionSlot,
    /// Optional Fluent 2 status/counter [`InfoBadge`].
    pub badge: Option<InfoBadge>,
    /// Whether the card is interactive.
    pub enabled: bool,
    /// Whether the entire card surface acts as a clickable navigation/command trigger.
    pub clickable: bool,
}

impl SettingsCard {
    /// Creates an enabled, non-clickable [`SettingsCard`] with `id` and `title`.
    pub fn new(id: impl Into<String>, title: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            icon_glyph: None,
            title: title.into(),
            description: None,
            action: SettingsActionSlot::None,
            badge: None,
            enabled: true,
            clickable: false,
        }
    }

    /// Sets the leading icon glyph.
    #[must_use]
    pub fn with_icon_glyph(mut self, glyph: impl Into<String>) -> Self {
        self.icon_glyph = Some(glyph.into());
        self
    }

    /// Sets the secondary description text.
    #[must_use]
    pub fn with_description(mut self, description: impl Into<String>) -> Self {
        self.description = Some(description.into());
        self
    }

    /// Sets a read-only trailing action summary (e.g. `"Mica Alt"` or `"125%"`).
    #[must_use]
    pub fn with_action_summary(mut self, summary: impl Into<String>) -> Self {
        self.action = SettingsActionSlot::Summary(summary.into());
        self
    }

    /// Sets an explicit [`SettingsActionSlot`].
    #[must_use]
    pub fn with_action(mut self, action: SettingsActionSlot) -> Self {
        self.action = action;
        self
    }

    /// Attaches an [`InfoBadge`] to this settings card.
    #[must_use]
    pub fn with_badge(mut self, badge: InfoBadge) -> Self {
        self.badge = Some(badge);
        self
    }

    /// Sets whether this card is enabled.
    #[must_use]
    pub const fn with_enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }

    /// Enables or disables clickable card mode.
    #[must_use]
    pub const fn with_clickable(mut self, clickable: bool) -> Self {
        self.clickable = clickable;
        self
    }

    /// Attempts to activate this card (succeeds only when `enabled && clickable`), returning
    /// its stable `id`.
    pub fn activate(&self) -> Option<&str> {
        if self.enabled && self.clickable {
            Some(self.id.as_str())
        } else {
            None
        }
    }

    /// Handles keyboard activation (`Enter` or `Space`) in clickable mode.
    pub fn handle_key(&self, key: KeyEvent) -> Option<&str> {
        match key {
            KeyEvent::Enter | KeyEvent::Space => self.activate(),
            _ => None,
        }
    }

    /// Exports an [`AccessibleNode`] representing this [`SettingsCard`].
    pub fn to_accessible_node(&self, id: NodeId, bounds: Rect) -> AccessibleNode {
        let role = if self.clickable {
            AccessibleRole::Button
        } else {
            AccessibleRole::Group
        };
        let mut node = AccessibleNode::new(id, role, &self.title, bounds);
        node.enabled = self.enabled;
        node.help_text.clone_from(&self.description);
        node.value = self.action.summary_text();
        node
    }
}

/// Signature Windows 11 Settings expandable group card combining a header [`SettingsCard`]
/// style surface, an internal [`Expander`] controller, and nested child [`SettingsCard`] items.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SettingsExpander {
    /// Stable expander identifier.
    pub id: String,
    /// Optional leading Fluent icon glyph.
    pub icon_glyph: Option<String>,
    /// Primary setting group heading.
    pub title: String,
    /// Optional explanatory subtitle beneath `title`.
    pub description: Option<String>,
    /// Optional trailing header action control slot.
    pub header_action: SettingsActionSlot,
    /// Optional [`InfoBadge`] displayed in the header.
    pub header_badge: Option<InfoBadge>,
    expander: Expander,
    items: Vec<SettingsCard>,
}

impl SettingsExpander {
    /// Creates a collapsed [`SettingsExpander`] with `id` and `title`.
    pub fn new(id: impl Into<String>, title: impl Into<String>) -> Self {
        let title_str = title.into();
        Self {
            id: id.into(),
            icon_glyph: None,
            expander: Expander::new(title_str.clone()),
            title: title_str,
            description: None,
            header_action: SettingsActionSlot::None,
            header_badge: None,
            items: Vec::new(),
        }
    }

    /// Sets the leading icon glyph.
    #[must_use]
    pub fn with_icon_glyph(mut self, glyph: impl Into<String>) -> Self {
        self.icon_glyph = Some(glyph.into());
        self
    }

    /// Sets the header description text.
    #[must_use]
    pub fn with_description(mut self, description: impl Into<String>) -> Self {
        self.description = Some(description.into());
        self
    }

    /// Sets the trailing header [`SettingsActionSlot`].
    #[must_use]
    pub fn with_header_action(mut self, action: SettingsActionSlot) -> Self {
        self.header_action = action;
        self
    }

    /// Attaches an [`InfoBadge`] to the header.
    #[must_use]
    pub fn with_header_badge(mut self, badge: InfoBadge) -> Self {
        self.header_badge = Some(badge);
        self
    }

    /// Sets the initial expanded state immediately.
    #[must_use]
    pub const fn with_expanded(mut self, expanded: bool) -> Self {
        self.expander.is_expanded = expanded;
        self.expander.raw_progress = if expanded { 1.0 } else { 0.0 };
        self
    }

    /// Sets the [`ExpandDirection`].
    #[must_use]
    pub const fn with_direction(mut self, direction: ExpandDirection) -> Self {
        self.expander.direction = direction;
        self
    }

    /// Sets the expand/collapse animation duration in milliseconds.
    #[must_use]
    pub const fn with_animation_duration_ms(mut self, duration_ms: f32) -> Self {
        self.expander.animation_duration_ms = if duration_ms.is_finite() && duration_ms > 0.0 {
            duration_ms
        } else {
            0.0
        };
        self
    }

    /// Enables or disables the entire [`SettingsExpander`].
    #[must_use]
    pub const fn with_enabled(mut self, enabled: bool) -> Self {
        self.expander.enabled = enabled;
        self
    }

    /// Appends a nested child [`SettingsCard`].
    #[must_use]
    pub fn with_item(mut self, card: SettingsCard) -> Self {
        self.items.push(card);
        self
    }

    /// Appends multiple nested child [`SettingsCard`] items.
    #[must_use]
    pub fn with_items<I>(mut self, items: I) -> Self
    where
        I: IntoIterator<Item = SettingsCard>,
    {
        self.items.extend(items);
        self
    }

    /// Returns whether this settings expander is enabled.
    pub const fn is_enabled(&self) -> bool {
        self.expander.enabled
    }

    /// Returns whether this settings expander is currently expanded.
    pub const fn is_expanded(&self) -> bool {
        self.expander.is_expanded()
    }

    /// Returns the configured [`ExpandDirection`].
    pub const fn direction(&self) -> ExpandDirection {
        self.expander.direction()
    }

    /// Returns the eased expand/collapse animation progress in `[0.0, 1.0]`.
    pub fn animation_progress(&self) -> f32 {
        self.expander.animation_progress()
    }

    /// Returns all configured child [`SettingsCard`] items regardless of expand state.
    pub fn items(&self) -> &[SettingsCard] {
        &self.items
    }

    /// Returns currently visible child [`SettingsCard`] items (empty when collapsed at `0.0`).
    pub fn visible_items(&self) -> &[SettingsCard] {
        if self.expander.is_body_visible() {
            &self.items
        } else {
            &[]
        }
    }

    /// Toggles expansion when enabled, returning `true` if the state changed.
    pub fn toggle(&mut self) -> bool {
        self.expander.toggle()
    }

    /// Sets target expansion state when enabled.
    pub fn set_expanded(&mut self, expanded: bool) -> bool {
        self.expander.set_expanded(expanded)
    }

    /// Advances the expand/collapse animation deterministically by `dt_ms` milliseconds.
    pub fn advance(&mut self, dt_ms: f32) -> f32 {
        self.expander.advance(dt_ms)
    }

    /// Handles keyboard toggle (`Enter`/`Space`) on the expander header.
    pub fn handle_key(&mut self, key: KeyEvent) -> bool {
        self.expander.handle_key(key)
    }

    /// Attempts to activate a nested clickable child [`SettingsCard`] by `item_id`.
    ///
    /// Succeeds only when the parent expander is enabled and expanded and the target child
    /// card is enabled and clickable.
    pub fn activate_item(&self, item_id: &str) -> Option<&str> {
        if !self.is_enabled() || !self.is_expanded() {
            return None;
        }
        self.items
            .iter()
            .find(|card| card.id == item_id)
            .and_then(SettingsCard::activate)
    }

    /// Exports UI Automation `ExpandCollapse` metadata for this settings expander.
    pub fn uia_expand_collapse(&self) -> UiaExpandCollapseMetadata {
        self.expander.uia_expand_collapse()
    }

    /// Exports a structurally valid [`AccessibilityTree`] containing the expander header
    /// (with `ExpandCollapse` metadata) and all visible nested child [`SettingsCard`] nodes.
    #[allow(clippy::cast_precision_loss)]
    pub fn export_accessibility_tree(&self, base_id: u32, bounds: Rect) -> AccessibilityTree {
        let root_id = NodeId::new(base_id);
        let mut root = self.expander.to_accessible_node(root_id, bounds);
        root.value = self.header_action.summary_text();
        if let Some(desc) = &self.description {
            root.help_text = Some(format!(
                "{desc} (expand_direction:{})",
                self.direction().as_str()
            ));
        }

        let visible = self.visible_items();
        let mut nodes = Vec::with_capacity(visible.len() + 1);
        let mut child_ids = Vec::with_capacity(visible.len());

        let header_h = 56.0_f32.min(bounds.height.max(0.0));
        let row_h = 48.0_f32;
        for (idx, card) in visible.iter().enumerate() {
            let offset = u32::try_from(idx + 1).unwrap_or(u32::MAX);
            let child_id = NodeId::new(base_id.saturating_add(offset));
            let child_rect = Rect::new(
                bounds.x + 16.0,
                bounds.y + header_h + (idx as f32) * row_h,
                (bounds.width - 16.0).max(0.0),
                row_h,
            );
            let mut child_node = card.to_accessible_node(child_id, child_rect);
            child_node.parent = Some(root_id);
            child_node.enabled = self.is_enabled() && card.enabled;
            child_node.position_in_set = Some(idx + 1);
            child_node.size_of_set = Some(visible.len());
            child_ids.push(child_id);
            nodes.push(child_node);
        }

        root.children = child_ids;
        nodes.insert(0, root);
        AccessibilityTree::new(root_id, nodes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expander_keyboard_toggle_animation_progress_and_uia_metadata() {
        let mut exp = Expander::new("Proxy settings")
            .with_direction(ExpandDirection::Up)
            .with_animation_duration_ms(200.0);
        assert!(!exp.is_expanded());
        assert!((exp.animation_progress() - 0.0).abs() < 1e-6);

        // Space toggles open and advances deterministically to 1.0.
        assert!(exp.handle_key(KeyEvent::Space));
        assert!(exp.is_expanded());
        let mid = exp.advance(100.0);
        assert!(mid > 0.5 && mid < 1.0);
        assert!((exp.advance(100.0) - 1.0).abs() < 1e-6);

        // Enter toggles closed and advances back to 0.0.
        assert!(exp.handle_key(KeyEvent::Enter));
        assert!(!exp.is_expanded());
        assert!(exp.is_body_visible());
        assert!((exp.advance(200.0) - 0.0).abs() < 1e-6);
        assert!(!exp.is_body_visible());

        // UIA metadata matches state.
        let meta = exp.uia_expand_collapse();
        assert!(!meta.is_expanded);
        assert_eq!(meta.direction, ExpandDirection::Up);
        let node = exp.to_accessible_node(NodeId::new(1), Rect::new(0.0, 0.0, 320.0, 48.0));
        assert_eq!(node.expanded, Some(false));
    }

    #[test]
    fn settings_card_and_settings_expander_nested_children_and_disabled_guards() {
        let clickable = SettingsCard::new("display", "Display")
            .with_icon_glyph("🖥")
            .with_description("Monitors, brightness, night light")
            .with_action_summary("150% HDR")
            .with_clickable(true);
        assert_eq!(clickable.activate(), Some("display"));
        assert_eq!(clickable.handle_key(KeyEvent::Enter), Some("display"));

        let disabled = SettingsCard::new("locked", "Managed by IT")
            .with_clickable(true)
            .with_enabled(false);
        assert_eq!(disabled.activate(), None);
        assert_eq!(disabled.handle_key(KeyEvent::Space), None);

        let mut group = SettingsExpander::new("personalization", "Personalization")
            .with_icon_glyph("🎨")
            .with_description("Background, colors, themes")
            .with_header_action(SettingsActionSlot::Summary(String::from("Dark")))
            .with_animation_duration_ms(100.0)
            .with_items([clickable, disabled]);

        // Collapsed -> child items hidden & cannot be activated.
        assert_eq!(group.visible_items(), []);
        assert_eq!(group.activate_item("display"), None);

        // Expand -> child items visible; enabled clickable child activates, disabled does not.
        assert!(group.handle_key(KeyEvent::Enter));
        assert!((group.advance(100.0) - 1.0).abs() < 1e-6);
        assert_eq!(group.visible_items().len(), 2);
        assert_eq!(group.activate_item("display"), Some("display"));
        assert_eq!(group.activate_item("locked"), None);

        let tree = group.export_accessibility_tree(200, Rect::new(0.0, 0.0, 600.0, 200.0));
        assert!(tree.verify_tree_integrity().is_ok());
        assert_eq!(tree.root_node().and_then(|n| n.expanded), Some(true));
        assert_eq!(tree.len(), 3);
    }
}
