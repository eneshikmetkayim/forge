//! Windows 11 Explorer-style Fluent 2 `BreadcrumbBar` clickable path trail with automatic
//! ellipsis overflow collapse, keyboard/click navigation, and UIA breadcrumb/link export.

use forge_ui_core::{AccessibilityTree, AccessibleNode, AccessibleRole, KeyEvent, NodeId, Rect};
use serde::{Deserialize, Serialize};

/// A single navigable path segment inside a [`BreadcrumbBar`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct BreadcrumbItem {
    /// Stable segment identifier (e.g. full path or route key).
    pub id: String,
    /// Human-readable segment label shown in the breadcrumb trail.
    pub label: String,
}

impl BreadcrumbItem {
    /// Creates a new [`BreadcrumbItem`] with `id` and `label`.
    pub fn new(id: impl Into<String>, label: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            label: label.into(),
        }
    }
}

/// A rendered entry produced by [`BreadcrumbBar::visible_entries`], either a clickable
/// segment or an overflow ellipsis collapsing intermediate segments.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BreadcrumbEntry {
    /// Visible clickable path segment referencing its 0-based index in the full trail.
    Item {
        /// 0-based index in [`BreadcrumbBar::items`].
        index: usize,
        /// Segment payload.
        item: BreadcrumbItem,
        /// Whether this entry is the current (terminal) segment.
        is_current: bool,
    },
    /// Collapsed intermediate segments rendered as an Explorer-style `...` overflow button.
    Ellipsis {
        /// Hidden path segments collapsed between root and trailing segments, in path order.
        hidden_items: Vec<BreadcrumbItem>,
    },
}

/// Result returned when the user activates a breadcrumb segment via click or keyboard.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct BreadcrumbNavigation {
    /// 0-based index of the activated segment.
    pub target_index: usize,
    /// The activated [`BreadcrumbItem`].
    pub item: BreadcrumbItem,
    /// Full truncated path ending at `target_index` (inclusive).
    pub path: Vec<BreadcrumbItem>,
}

/// UI Automation metadata for a single visible breadcrumb link.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct UiaBreadcrumbLink {
    /// Original 0-based segment index in the breadcrumb trail.
    pub index: usize,
    /// Stable segment identifier.
    pub id: String,
    /// Accessible link label.
    pub label: String,
    /// Whether this link represents the current terminal path segment.
    pub is_current: bool,
    /// 1-based `UIA PositionInSet` within the full path trail.
    pub position_in_set: usize,
    /// Total path segment count (`UIA SizeOfSet`).
    pub size_of_set: usize,
    /// Whether this link currently holds keyboard focus.
    pub focused: bool,
}

/// UI Automation metadata snapshot for a [`BreadcrumbBar`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct UiaBreadcrumbMetadata {
    /// Accessible container name for the breadcrumb navigation landmark.
    pub container_name: String,
    /// Total number of segments in the logical path.
    pub total_segments: usize,
    /// Whether intermediate segments are currently collapsed behind an ellipsis.
    pub is_overflowed: bool,
    /// Visible clickable breadcrumb link entries in visual order.
    pub links: Vec<UiaBreadcrumbLink>,
}

/// Deterministic controller for a Windows 11 Explorer-style Fluent 2 `BreadcrumbBar`.
///
/// Automatically collapses middle path segments behind an ellipsis button whenever
/// `items.len() > max_visible` while always preserving the root segment and trailing
/// segments. Supports pointer clicks, overflow menu selection, full keyboard navigation
/// (`Left`/`Right`/`Home`/`End`/`Enter`/`Space`/`Backspace`/`Escape`), and UIA export.
///
/// # Examples
///
/// ```
/// use forge_ui_fluent::{BreadcrumbBar, BreadcrumbEntry, BreadcrumbItem};
///
/// let mut bar = BreadcrumbBar::new(vec![
///     BreadcrumbItem::new("c", "C:"),
///     BreadcrumbItem::new("users", "Users"),
///     BreadcrumbItem::new("dev", "Dev"),
///     BreadcrumbItem::new("forge", "forge"),
///     BreadcrumbItem::new("desktop", "desktop"),
/// ])
/// .with_max_visible(3);
///
/// let visible = bar.visible_entries();
/// assert_eq!(visible.len(), 4); // C:, ..., forge, desktop
/// assert!(matches!(visible[1], BreadcrumbEntry::Ellipsis { .. }));
///
/// let nav = bar.click_visible(2).expect("clicking 'forge' navigates");
/// assert_eq!(nav.item.id, "forge");
/// assert_eq!(nav.path.len(), 4);
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BreadcrumbBar {
    /// Accessible landmark name exposed to UI Automation.
    pub label: String,
    /// Whether pointer and keyboard navigation are enabled.
    pub enabled: bool,
    items: Vec<BreadcrumbItem>,
    max_visible: Option<usize>,
    focused_visible_index: usize,
    overflow_open: bool,
}

impl Default for BreadcrumbBar {
    fn default() -> Self {
        Self::new(Vec::new())
    }
}

impl BreadcrumbBar {
    /// Creates a new [`BreadcrumbBar`] initialized with `items`.
    pub fn new(items: Vec<BreadcrumbItem>) -> Self {
        let initial_focus = items.len().saturating_sub(1);
        Self {
            label: String::from("Breadcrumb"),
            enabled: true,
            items,
            max_visible: None,
            focused_visible_index: initial_focus,
            overflow_open: false,
        }
    }

    /// Creates a [`BreadcrumbBar`] from an iterator of `(id, label)` pairs.
    pub fn from_segments<I, K, V>(segments: I) -> Self
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<String>,
    {
        let items = segments
            .into_iter()
            .map(|(id, label)| BreadcrumbItem::new(id, label))
            .collect();
        Self::new(items)
    }

    /// Sets the accessible UIA landmark label.
    #[must_use]
    pub fn with_label(mut self, label: impl Into<String>) -> Self {
        self.label = label.into();
        self
    }

    /// Configures the maximum number of visible path segments before middle segments collapse
    /// into an overflow ellipsis (clamped to `>= 2` when collapsing so both root and at least
    /// one trailing segment remain visible).
    #[must_use]
    pub fn with_max_visible(mut self, max_visible: usize) -> Self {
        self.max_visible = Some(max_visible.max(2));
        self.clamp_focus();
        self
    }

    /// Sets whether the breadcrumb bar accepts interaction.
    #[must_use]
    pub const fn with_enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }

    /// Returns the full logical path trail.
    pub fn items(&self) -> &[BreadcrumbItem] {
        &self.items
    }

    /// Returns the current terminal (rightmost) path segment, if any.
    pub fn current_item(&self) -> Option<&BreadcrumbItem> {
        self.items.last()
    }

    /// Returns the configured maximum visible path segment count, if any.
    pub const fn max_visible(&self) -> Option<usize> {
        self.max_visible
    }

    /// Updates `max_visible` dynamically (`None` disables overflow collapsing).
    pub fn set_max_visible(&mut self, max_visible: Option<usize>) {
        self.max_visible = max_visible.map(|limit| limit.max(2));
        if !self.is_overflowed() {
            self.overflow_open = false;
        }
        self.clamp_focus();
    }

    /// Appends a deeper path segment to the end of the trail.
    pub fn push(&mut self, item: BreadcrumbItem) {
        self.items.push(item);
        self.overflow_open = false;
        self.focused_visible_index = self.visible_entries().len().saturating_sub(1);
    }

    /// Removes and returns the terminal path segment.
    pub fn pop(&mut self) -> Option<BreadcrumbItem> {
        let removed = self.items.pop();
        if !self.is_overflowed() {
            self.overflow_open = false;
        }
        self.clamp_focus();
        removed
    }

    /// Returns `true` when middle path segments are currently collapsed behind an ellipsis.
    pub fn is_overflowed(&self) -> bool {
        self.max_visible
            .is_some_and(|limit| self.items.len() > limit.max(2))
    }

    /// Returns whether the overflow ellipsis popup menu is currently open.
    pub const fn is_overflow_open(&self) -> bool {
        self.overflow_open
    }

    /// Returns the index of the currently focused entry within [`Self::visible_entries`].
    pub const fn focused_visible_index(&self) -> usize {
        self.focused_visible_index
    }

    /// Formats the full logical path joined by `separator` (e.g. `" > "` or `"\\"`).
    pub fn path_string(&self, separator: &str) -> String {
        self.items
            .iter()
            .map(|item| item.label.as_str())
            .collect::<Vec<_>>()
            .join(separator)
    }

    /// Computes the ordered list of visible [`BreadcrumbEntry`] elements, preserving the
    /// root segment (`items[0]`) and trailing segments when `max_visible` is exceeded.
    pub fn visible_entries(&self) -> Vec<BreadcrumbEntry> {
        let total = self.items.len();
        if total == 0 {
            return Vec::new();
        }

        let Some(limit) = self.max_visible else {
            return self
                .items
                .iter()
                .enumerate()
                .map(|(index, item)| BreadcrumbEntry::Item {
                    index,
                    item: item.clone(),
                    is_current: index + 1 == total,
                })
                .collect();
        };

        let effective_limit = limit.max(2);
        if total <= effective_limit {
            return self
                .items
                .iter()
                .enumerate()
                .map(|(index, item)| BreadcrumbEntry::Item {
                    index,
                    item: item.clone(),
                    is_current: index + 1 == total,
                })
                .collect();
        }

        // Preserve root (index 0) + Ellipsis + trailing (effective_limit - 1) segments.
        let trailing_count = effective_limit - 1;
        let trailing_start = total - trailing_count;

        let mut entries = Vec::with_capacity(effective_limit + 1);
        entries.push(BreadcrumbEntry::Item {
            index: 0,
            item: self.items[0].clone(),
            is_current: false,
        });
        entries.push(BreadcrumbEntry::Ellipsis {
            hidden_items: self.items[1..trailing_start].to_vec(),
        });
        for (index, item) in self.items.iter().enumerate().skip(trailing_start) {
            entries.push(BreadcrumbEntry::Item {
                index,
                item: item.clone(),
                is_current: index + 1 == total,
            });
        }
        entries
    }

    /// Returns the slice of intermediate segments currently hidden inside the ellipsis menu.
    pub fn hidden_items(&self) -> &[BreadcrumbItem] {
        let total = self.items.len();
        let Some(limit) = self.max_visible else {
            return &[];
        };
        let effective_limit = limit.max(2);
        if total <= effective_limit {
            return &[];
        }
        let trailing_start = total - (effective_limit - 1);
        &self.items[1..trailing_start]
    }

    /// Navigates directly to segment `index`, truncating all deeper segments and returning
    /// the [`BreadcrumbNavigation`] target.
    pub fn navigate_to_index(&mut self, index: usize) -> Option<BreadcrumbNavigation> {
        if !self.enabled || index >= self.items.len() {
            return None;
        }
        self.items.truncate(index + 1);
        self.overflow_open = false;
        let visible_len = self.visible_entries().len();
        self.focused_visible_index = visible_len.saturating_sub(1);
        let item = self.items.get(index)?.clone();
        Some(BreadcrumbNavigation {
            target_index: index,
            item,
            path: self.items.clone(),
        })
    }

    /// Navigates to the first path segment matching `id`, truncating deeper segments.
    pub fn navigate_to_id(&mut self, id: &str) -> Option<BreadcrumbNavigation> {
        let index = self.items.iter().position(|item| item.id == id)?;
        self.navigate_to_index(index)
    }

    /// Handles clicking the entry at `visible_index` inside [`Self::visible_entries`].
    ///
    /// Clicking a segment navigates and returns `Some(BreadcrumbNavigation)`; clicking the
    /// overflow ellipsis toggles [`Self::is_overflow_open`] and returns `None`.
    pub fn click_visible(&mut self, visible_index: usize) -> Option<BreadcrumbNavigation> {
        if !self.enabled {
            return None;
        }
        let entries = self.visible_entries();
        let entry = entries.get(visible_index)?;
        self.focused_visible_index = visible_index;
        match entry {
            BreadcrumbEntry::Item { index, .. } => self.navigate_to_index(*index),
            BreadcrumbEntry::Ellipsis { .. } => {
                self.overflow_open = !self.overflow_open;
                None
            }
        }
    }

    /// Processes keyboard navigation (`Left`, `Right`, `Home`, `End`, `Enter`, `Space`,
    /// `Backspace`, `Escape`), returning `Some(BreadcrumbNavigation)` when a segment is
    /// activated.
    pub fn handle_key(&mut self, key: KeyEvent) -> Option<BreadcrumbNavigation> {
        if !self.enabled {
            return None;
        }
        let entries = self.visible_entries();
        if entries.is_empty() {
            return None;
        }
        self.clamp_focus();

        match key {
            KeyEvent::Left(_) => {
                self.focused_visible_index = self.focused_visible_index.saturating_sub(1);
                None
            }
            KeyEvent::Right(_) => {
                let last = entries.len().saturating_sub(1);
                if self.focused_visible_index < last {
                    self.focused_visible_index += 1;
                }
                None
            }
            KeyEvent::Home(_) => {
                self.focused_visible_index = 0;
                None
            }
            KeyEvent::End(_) => {
                self.focused_visible_index = entries.len().saturating_sub(1);
                None
            }
            KeyEvent::Enter | KeyEvent::Space => self.click_visible(self.focused_visible_index),
            KeyEvent::Backspace => {
                if self.items.len() > 1 {
                    self.navigate_to_index(self.items.len() - 2)
                } else {
                    None
                }
            }
            KeyEvent::Escape => {
                self.overflow_open = false;
                None
            }
            _ => None,
        }
    }

    /// Exports UI Automation breadcrumb/link metadata for all visible path segments.
    pub fn uia_metadata(&self) -> UiaBreadcrumbMetadata {
        let total = self.items.len();
        let entries = self.visible_entries();
        let mut links = Vec::with_capacity(entries.len());
        for (vis_idx, entry) in entries.into_iter().enumerate() {
            if let BreadcrumbEntry::Item {
                index,
                item,
                is_current,
            } = entry
            {
                links.push(UiaBreadcrumbLink {
                    index,
                    id: item.id,
                    label: item.label,
                    is_current,
                    position_in_set: index + 1,
                    size_of_set: total,
                    focused: vis_idx == self.focused_visible_index,
                });
            }
        }
        UiaBreadcrumbMetadata {
            container_name: self.label.clone(),
            total_segments: total,
            is_overflowed: self.is_overflowed(),
            links,
        }
    }

    /// Exports a structurally valid [`AccessibilityTree`] for this breadcrumb bar
    /// (`AccessibleRole::Navigation` container with `NavigationItem` links and optional
    /// overflow `Button`).
    #[allow(clippy::cast_precision_loss)]
    pub fn export_accessibility_tree(&self, base_id: u32, bounds: Rect) -> AccessibilityTree {
        let root_id = NodeId::new(base_id);
        let entries = self.visible_entries();
        let total_segments = self.items.len();

        let mut root =
            AccessibleNode::new(root_id, AccessibleRole::Navigation, &self.label, bounds);
        root.enabled = self.enabled;
        root.value = Some(self.path_string(" > "));

        let slot_count = entries.len().max(1) as f32;
        let slot_width = (bounds.width.max(0.0)) / slot_count;

        let mut nodes = Vec::with_capacity(entries.len() + 1);
        let mut child_ids = Vec::with_capacity(entries.len());

        for (vis_idx, entry) in entries.into_iter().enumerate() {
            let offset = u32::try_from(vis_idx + 1).unwrap_or(u32::MAX);
            let child_id = NodeId::new(base_id.saturating_add(offset));
            let child_bounds = Rect::new(
                bounds.x + (vis_idx as f32) * slot_width,
                bounds.y,
                slot_width,
                bounds.height.max(0.0),
            );
            child_ids.push(child_id);

            let mut node = match entry {
                BreadcrumbEntry::Item {
                    index,
                    item,
                    is_current,
                } => {
                    let mut link = AccessibleNode::new(
                        child_id,
                        AccessibleRole::NavigationItem,
                        item.label,
                        child_bounds,
                    );
                    link.value = Some(item.id);
                    link.selected = Some(is_current);
                    link.position_in_set = Some(index + 1);
                    link.size_of_set = Some(total_segments);
                    link.help_text = Some(if is_current {
                        String::from("Current breadcrumb segment")
                    } else {
                        String::from("Breadcrumb link")
                    });
                    link
                }
                BreadcrumbEntry::Ellipsis { hidden_items } => {
                    let mut btn = AccessibleNode::new(
                        child_id,
                        AccessibleRole::Button,
                        "More path segments",
                        child_bounds,
                    );
                    btn.expanded = Some(self.overflow_open);
                    btn.help_text = Some(format!("{} hidden path segments", hidden_items.len()));
                    btn
                }
            };
            node.parent = Some(root_id);
            node.enabled = self.enabled;
            node.focused = self.enabled && vis_idx == self.focused_visible_index;
            nodes.push(node);
        }

        root.children = child_ids;
        nodes.insert(0, root);
        AccessibilityTree::new(root_id, nodes)
    }

    fn clamp_focus(&mut self) {
        let len = self.visible_entries().len();
        if len == 0 {
            self.focused_visible_index = 0;
        } else if self.focused_visible_index >= len {
            self.focused_visible_index = len - 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use forge_ui_core::Modifiers;

    use super::*;

    fn sample_bar() -> BreadcrumbBar {
        BreadcrumbBar::from_segments([
            ("c", "C:"),
            ("users", "Users"),
            ("enes", "Enes"),
            ("repos", "Repos"),
            ("forge", "forge"),
            ("desktop", "desktop"),
        ])
    }

    #[test]
    fn breadcrumb_overflow_preserves_root_and_trailing_segments() {
        let bar = sample_bar().with_max_visible(3);
        assert!(bar.is_overflowed());
        assert_eq!(bar.hidden_items().len(), 3);
        assert_eq!(bar.hidden_items()[0].id, "users");
        assert_eq!(bar.hidden_items()[2].id, "repos");

        let visible = bar.visible_entries();
        assert_eq!(visible.len(), 4);
        assert!(matches!(
            &visible[0],
            BreadcrumbEntry::Item { index: 0, item, is_current: false } if item.label == "C:"
        ));
        assert!(matches!(
            &visible[1],
            BreadcrumbEntry::Ellipsis { hidden_items } if hidden_items.len() == 3
        ));
        assert!(matches!(
            &visible[2],
            BreadcrumbEntry::Item { index: 4, item, is_current: false } if item.label == "forge"
        ));
        assert!(matches!(
            &visible[3],
            BreadcrumbEntry::Item { index: 5, item, is_current: true } if item.label == "desktop"
        ));
    }

    #[test]
    fn breadcrumb_click_keyboard_navigation_and_uia_export() {
        let mut bar = sample_bar().with_max_visible(3);
        // Click ellipsis -> opens overflow popup without truncating.
        assert!(bar.click_visible(1).is_none());
        assert!(bar.is_overflow_open());
        assert_eq!(bar.items().len(), 6);

        // Escape closes overflow popup.
        assert!(bar.handle_key(KeyEvent::Escape).is_none());
        assert!(!bar.is_overflow_open());

        // Keyboard Home -> Enter navigates straight to root ("C:").
        assert!(bar.handle_key(KeyEvent::Home(Modifiers::NONE)).is_none());
        assert_eq!(bar.focused_visible_index(), 0);
        let nav = bar
            .handle_key(KeyEvent::Enter)
            .unwrap_or_else(|| unreachable!("Enter on root must navigate"));
        assert_eq!(nav.target_index, 0);
        assert_eq!(nav.item.id, "c");
        assert_eq!(nav.path.len(), 1);
        assert!(!bar.is_overflowed());

        // Push segments and verify Backspace navigates to parent.
        bar.push(BreadcrumbItem::new("work", "Work"));
        bar.push(BreadcrumbItem::new("docs", "Docs"));
        let parent = bar
            .handle_key(KeyEvent::Backspace)
            .unwrap_or_else(|| unreachable!("Backspace must navigate to parent"));
        assert_eq!(parent.item.id, "work");
        assert_eq!(bar.items().len(), 2);

        // UIA tree integrity check.
        let tree = bar.export_accessibility_tree(100, Rect::new(0.0, 0.0, 400.0, 32.0));
        assert!(tree.verify_tree_integrity().is_ok());
        assert_eq!(tree.nodes_by_role(AccessibleRole::Navigation).len(), 1);
        assert_eq!(tree.nodes_by_role(AccessibleRole::NavigationItem).len(), 2);
        let uia = bar.uia_metadata();
        assert_eq!(uia.total_segments, 2);
        assert_eq!(uia.links.len(), 2);
        assert!(uia.links[1].is_current);
    }
}
