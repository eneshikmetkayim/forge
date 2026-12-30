//! Pure-safe multi-pane tiling [`DockLayout`] binary split-tree workspace manager.
//!
//! Organizes workspace panes into a recursive binary split tree
//! (`DockNode::Split` / `DockNode::Pane`) with:
//! - NaN-safe, zero-size-safe deterministic rectangle partitioning (`compute_pane_rects`,
//!   `compute_layout`) clamping ratios to `0.1..=0.9` with zero overlap and zero overflow;
//! - Interactive operations (`split_pane`, `dock_tab`, `close_tab` with automatic empty
//!   branch collapse, `set_split_ratio`, `focus_next_pane`);
//! - Zero-dependency deterministic JSON persistence (`to_json` / `from_json`) alongside
//!   `serde::Serialize` / `serde::Deserialize`.

use core::fmt;

use forge_ui_core::Rect;
use serde::{Deserialize, Serialize};

/// Minimum allowed split ratio (`10%`) for [`DockNode::Split`].
pub const DOCK_MIN_RATIO: f32 = 0.1;

/// Maximum allowed split ratio (`90%`) for [`DockNode::Split`].
pub const DOCK_MAX_RATIO: f32 = 0.9;

/// Default split ratio (`50%`) for newly created splits.
pub const DOCK_DEFAULT_RATIO: f32 = 0.5;

/// Default minimum pane dimension along the split axis in DIPs.
pub const DOCK_DEFAULT_MIN_PANE_PX: f32 = 120.0;

/// Default split divider thickness in DIPs.
pub const DOCK_DEFAULT_DIVIDER_PX: f32 = 6.0;

/// Default height of each pane tab header strip in DIPs.
pub const DOCK_PANE_HEADER_HEIGHT_PX: f32 = 30.0;

/// Axis along which a [`DockNode::Split`] partitions its bounding rectangle.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DockAxis {
    /// Side-by-side split: `first` on the left, vertical divider, `second` on the right.
    #[default]
    Horizontal,
    /// Stacked split: `first` on top, horizontal divider, `second` on the bottom.
    Vertical,
}

impl DockAxis {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Horizontal => "horizontal",
            Self::Vertical => "vertical",
        }
    }

    fn parse(raw: &str) -> Option<Self> {
        match raw {
            "horizontal" => Some(Self::Horizontal),
            "vertical" => Some(Self::Vertical),
            _ => None,
        }
    }
}

/// Target docking zone when moving a tab onto a destination pane via [`DockLayout::dock_tab`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DockZone {
    /// Merge the tab into the target pane's tab strip and activate it.
    Center,
    /// Split the target pane horizontally, docking the tab on the left.
    Left,
    /// Split the target pane horizontally, docking the tab on the right.
    Right,
    /// Split the target pane vertically, docking the tab on top.
    Top,
    /// Split the target pane vertically, docking the tab on the bottom.
    Bottom,
}

/// Branch selector identifying a child step from the root along a [`DockNode::Split`] path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SplitBranch {
    /// Left (horizontal) or top (vertical) child subtree.
    First,
    /// Right (horizontal) or bottom (vertical) child subtree.
    Second,
}

/// A single tab hosted inside a [`DockNode::Pane`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DockTab {
    /// Stable tab identifier unique within the workspace.
    pub id: String,
    /// Human-readable tab header title.
    pub title: String,
    /// Whether this tab can be closed by the user.
    pub closable: bool,
    /// Whether this tab displays a dirty/unsaved modification dot.
    pub modified: bool,
}

impl DockTab {
    /// Creates a new closable, unmodified [`DockTab`].
    pub fn new(id: impl Into<String>, title: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            title: title.into(),
            closable: true,
            modified: false,
        }
    }

    /// Configures whether the tab is closable.
    #[must_use]
    pub const fn closable(mut self, value: bool) -> Self {
        self.closable = value;
        self
    }

    /// Configures whether the tab shows an unsaved/modified indicator.
    #[must_use]
    pub const fn modified(mut self, value: bool) -> Self {
        self.modified = value;
        self
    }
}

/// Recursive binary tiling tree node for [`DockLayout`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum DockNode {
    /// Binary split dividing available space along `axis` according to clamped `ratio`.
    Split {
        /// Split axis (`Horizontal` = left/right, `Vertical` = top/bottom).
        axis: DockAxis,
        /// Split fraction in `[0.1, 0.9]` allocated to `first`.
        ratio: f32,
        /// First child subtree (left or top).
        first: Box<Self>,
        /// Second child subtree (right or bottom).
        second: Box<Self>,
    },
    /// Leaf pane hosting one or more tabs.
    Pane {
        /// Stable pane identifier.
        id: String,
        /// Ordered tabs hosted in this pane.
        tabs: Vec<DockTab>,
        /// Zero-based index of the active tab within `tabs`.
        active_tab: usize,
    },
}

/// Solved bounding geometry for a leaf [`DockNode::Pane`].
#[derive(Debug, Clone, PartialEq)]
pub struct DockPaneRect {
    /// Pane identifier matching [`DockNode::Pane::id`].
    pub pane_id: String,
    /// Full outer bounding rectangle of the pane in DIPs.
    pub rect: Rect,
    /// Tab header strip rectangle along the top of the pane.
    pub header_rect: Rect,
    /// Inner pane body content rectangle below `header_rect`.
    pub content_rect: Rect,
    /// Active tab index within the pane.
    pub active_tab: usize,
    /// Total number of tabs hosted in the pane.
    pub tab_count: usize,
}

/// Solved bounding geometry for an internal [`DockNode::Split`] divider.
#[derive(Debug, Clone, PartialEq)]
pub struct DockDividerRect {
    /// Path of [`SplitBranch`] steps from the root to this split node.
    pub split_path: Vec<SplitBranch>,
    /// Axis of the enclosing split (`Horizontal` = vertical bar, `Vertical` = horizontal bar).
    pub axis: DockAxis,
    /// Sanitized ratio of the split node.
    pub ratio: f32,
    /// Divider rectangle in DIPs.
    pub rect: Rect,
}

/// Complete solved geometry for a [`DockLayout`] frame (panes + dividers).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct DockLayoutGeometry {
    /// Solved leaf pane rectangles in deterministic in-order traversal.
    pub panes: Vec<DockPaneRect>,
    /// Solved internal split divider rectangles.
    pub dividers: Vec<DockDividerRect>,
}

/// Error returned when parsing a [`DockLayout`] from JSON via [`DockLayout::from_json`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DockLayoutJsonError {
    /// Human-readable parse or validation failure description.
    pub message: String,
    /// Zero-based byte offset where parsing failed.
    pub offset: usize,
}

impl DockLayoutJsonError {
    fn new(message: impl Into<String>, offset: usize) -> Self {
        Self {
            message: message.into(),
            offset,
        }
    }
}

impl fmt::Display for DockLayoutJsonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "dock layout JSON error at byte {}: {}",
            self.offset, self.message
        )
    }
}

impl std::error::Error for DockLayoutJsonError {}

/// Multi-pane tiling [`DockLayout`] controller with recursive geometry solving, interactive
/// split/dock/close/focus mutations, automatic empty-branch collapse, and deterministic JSON
/// persistence.
///
/// # Examples
///
/// ```
/// use forge_ui_core::Rect;
/// use forge_ui_fluent::{DockAxis, DockLayout, DockTab, DockZone};
///
/// let mut dock = DockLayout::new("pane_1", vec![DockTab::new("main", "main.rs")]);
/// let right_pane = dock
///     .split_pane("pane_1", DockAxis::Horizontal, DockTab::new("diff", "diff.rs"))
///     .expect("split should succeed");
/// let rects = dock.compute_pane_rects(Rect::new(0.0, 0.0, 800.0, 400.0), 100.0, 6.0);
/// assert_eq!(rects.len(), 2);
///
/// let json = dock.to_json();
/// let restored = DockLayout::from_json(&json).expect("valid JSON");
/// assert_eq!(restored, dock);
/// assert!(dock.close_tab(&right_pane, "diff"));
/// assert_eq!(dock.pane_count(), 1);
/// ```
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DockLayout {
    /// Root node of the binary split tree (`None` only when all panes have been closed).
    pub root: Option<DockNode>,
    /// Identifier of the currently focused leaf pane, if any.
    pub focused_pane: Option<String>,
    /// Monotonic counter used to allocate deterministic unique pane identifiers.
    next_pane_seq: u64,
}

impl DockLayout {
    /// Creates a new [`DockLayout`] containing a single leaf pane initialized with `tabs`.
    pub fn new(pane_id: impl Into<String>, tabs: Vec<DockTab>) -> Self {
        let id = pane_id.into();
        let next_pane_seq = next_seq_after_id(&id).max(2);
        let focused_pane = Some(id.clone());
        Self {
            root: Some(DockNode::Pane {
                id,
                tabs,
                active_tab: 0,
            }),
            focused_pane,
            next_pane_seq,
        }
    }

    /// Creates a [`DockLayout`] from an explicit root [`DockNode`], sanitizing ratios,
    /// clamping active tab indices, and selecting the first leaf pane as focused.
    pub fn from_root(mut root: DockNode) -> Self {
        sanitize_node(&mut root);
        let mut ids = Vec::new();
        collect_pane_ids(&root, &mut ids);
        let next_pane_seq = ids
            .iter()
            .map(|id| next_seq_after_id(id))
            .max()
            .unwrap_or(1)
            .max(1);
        let focused_pane = ids.first().cloned();
        Self {
            root: Some(root),
            focused_pane,
            next_pane_seq,
        }
    }

    /// Returns the currently focused pane identifier, if any.
    pub fn focused_pane(&self) -> Option<&str> {
        self.focused_pane.as_deref()
    }

    /// Collects all leaf pane identifiers in deterministic in-order traversal.
    pub fn pane_ids(&self) -> Vec<String> {
        let mut out = Vec::new();
        if let Some(root) = &self.root {
            collect_pane_ids(root, &mut out);
        }
        out
    }

    /// Returns the total number of active leaf panes.
    pub fn pane_count(&self) -> usize {
        self.root.as_ref().map_or(0, count_panes)
    }

    /// Looks up a leaf [`DockNode::Pane`] by `pane_id`.
    pub fn find_pane(&self, pane_id: &str) -> Option<&DockNode> {
        self.root.as_ref().and_then(|node| find_pane(node, pane_id))
    }

    /// Returns the currently active [`DockTab`] of `pane_id`, if present.
    pub fn active_tab_of(&self, pane_id: &str) -> Option<&DockTab> {
        match self.find_pane(pane_id)? {
            DockNode::Pane {
                tabs, active_tab, ..
            } => tabs.get(*active_tab),
            DockNode::Split { .. } => None,
        }
    }

    /// Sets focus to `pane_id` if it exists in the tree. Returns `true` if focus is valid.
    pub fn focus_pane(&mut self, pane_id: &str) -> bool {
        if self.find_pane(pane_id).is_some() {
            self.focused_pane = Some(pane_id.to_owned());
            true
        } else {
            false
        }
    }

    /// Cycles keyboard focus to the next leaf pane in deterministic in-order traversal.
    pub fn focus_next_pane(&mut self) -> Option<&str> {
        let ids = self.pane_ids();
        if ids.is_empty() {
            self.focused_pane = None;
            return None;
        }
        let next_idx = self
            .focused_pane
            .as_deref()
            .and_then(|cur| ids.iter().position(|id| id == cur))
            .map_or(0, |idx| (idx + 1) % ids.len());
        self.focused_pane = Some(ids[next_idx].clone());
        self.focused_pane.as_deref()
    }

    /// Selects `tab_index` in `pane_id` and focuses `pane_id`. Returns `true` on success.
    pub fn select_tab(&mut self, pane_id: &str, tab_index: usize) -> bool {
        let Some(root) = &mut self.root else {
            return false;
        };
        if select_tab_in_node(root, pane_id, tab_index) {
            self.focused_pane = Some(pane_id.to_owned());
            true
        } else {
            false
        }
    }

    /// Appends `tab` to `pane_id` and makes it active. Returns `true` if `pane_id` exists.
    pub fn add_tab(&mut self, pane_id: &str, tab: DockTab) -> bool {
        let Some(root) = &mut self.root else {
            return false;
        };
        if append_tab_to_pane(root, pane_id, tab) {
            self.focused_pane = Some(pane_id.to_owned());
            true
        } else {
            false
        }
    }

    /// Splits `pane_id` along `axis`, creating a new sibling pane hosting `new_tab`.
    ///
    /// The existing pane becomes `first` and the new pane becomes `second` with ratio `0.5`.
    /// Returns the newly allocated pane identifier, or `None` if `pane_id` was not found.
    pub fn split_pane(
        &mut self,
        pane_id: &str,
        axis: DockAxis,
        new_tab: DockTab,
    ) -> Option<String> {
        let new_id = self.alloc_pane_id();
        let root = self.root.take()?;
        let (updated, created) = split_pane_in_node(root, pane_id, axis, &new_id, new_tab, false);
        self.root = Some(updated);
        if created {
            self.focused_pane = Some(new_id.clone());
            Some(new_id)
        } else {
            None
        }
    }

    /// Moves `tab_id` from its current pane to `target_pane` in the requested [`DockZone`].
    ///
    /// - `DockZone::Center`: merges the tab into `target_pane`'s tab strip and activates it.
    /// - `Left` / `Right` / `Top` / `Bottom`: splits `target_pane` placing `tab_id` in a new
    ///   adjacent pane on the requested side.
    /// - If the source pane becomes empty, its enclosing split branch collapses automatically.
    ///
    /// Returns `true` if the workspace changed.
    pub fn dock_tab(&mut self, tab_id: &str, target_pane: &str, zone: DockZone) -> bool {
        if self.find_pane(target_pane).is_none() {
            return false;
        }
        let Some((src_pane_id, src_tab_count)) = self
            .root
            .as_ref()
            .and_then(|node| find_tab_owner(node, tab_id))
        else {
            return false;
        };

        // Docking the sole tab of a pane onto itself in any zone is a no-op.
        if src_pane_id == target_pane && src_tab_count <= 1 {
            return false;
        }
        // Docking a tab into the center of its own pane simply activates it.
        if src_pane_id == target_pane && zone == DockZone::Center {
            let Some(root) = &mut self.root else {
                return false;
            };
            if activate_tab_by_id(root, target_pane, tab_id) {
                self.focused_pane = Some(target_pane.to_owned());
                return true;
            }
            return false;
        }

        let Some(root) = self.root.take() else {
            return false;
        };
        let (after_extract, extracted) = extract_tab_and_collapse(root, &src_pane_id, tab_id);
        let Some(tab) = extracted else {
            self.root = after_extract;
            return false;
        };
        let Some(mut surviving_root) = after_extract else {
            // Defensive fallback: should be unreachable because target_pane survived.
            self.root = Some(DockNode::Pane {
                id: target_pane.to_owned(),
                tabs: vec![tab],
                active_tab: 0,
            });
            self.focused_pane = Some(target_pane.to_owned());
            return true;
        };

        let changed = match zone {
            DockZone::Center => {
                let ok = append_tab_to_pane(&mut surviving_root, target_pane, tab);
                self.root = Some(surviving_root);
                if ok {
                    self.focused_pane = Some(target_pane.to_owned());
                }
                ok
            }
            DockZone::Left | DockZone::Right | DockZone::Top | DockZone::Bottom => {
                let (axis, new_first) = match zone {
                    DockZone::Left => (DockAxis::Horizontal, true),
                    DockZone::Right => (DockAxis::Horizontal, false),
                    DockZone::Top => (DockAxis::Vertical, true),
                    DockZone::Bottom => (DockAxis::Vertical, false),
                    DockZone::Center => unreachable!(),
                };
                let new_id = self.alloc_pane_id();
                let (updated, ok) =
                    split_pane_in_node(surviving_root, target_pane, axis, &new_id, tab, new_first);
                self.root = Some(updated);
                if ok {
                    self.focused_pane = Some(new_id);
                }
                ok
            }
        };
        self.reconcile_focus();
        changed
    }

    /// Closes `tab_id` inside `pane_id`.
    ///
    /// Non-closable tabs (`tab.closable == false`) are left intact and return `false`.
    /// When the last tab in a pane is closed, the empty pane and its enclosing split branch
    /// automatically collapse into the surviving sibling.
    pub fn close_tab(&mut self, pane_id: &str, tab_id: &str) -> bool {
        let Some(root) = self.root.take() else {
            return false;
        };
        let (updated, closed) = close_tab_and_collapse(root, pane_id, tab_id);
        self.root = updated;
        if closed {
            self.reconcile_focus();
        }
        closed
    }

    /// Updates the split ratio at `split_path`, clamping finite inputs to `0.1..=0.9`.
    ///
    /// Non-finite (`NaN` / infinity) inputs or invalid paths leave the tree unchanged and
    /// return `false`.
    pub fn set_split_ratio(&mut self, split_path: &[SplitBranch], ratio: f32) -> bool {
        if !ratio.is_finite() {
            return false;
        }
        let clamped = clamp_ratio(ratio);
        let Some(root) = &mut self.root else {
            return false;
        };
        set_split_ratio_in_node(root, split_path, clamped)
    }

    /// Deterministically solves bounding rectangles for every leaf pane in `bounds`.
    ///
    /// Protects against `NaN`, infinite, negative, or zero-size inputs and clamps ratios
    /// to `0.1..=0.9` with zero overlap and zero overflow.
    pub fn compute_pane_rects(
        &self,
        bounds: Rect,
        min_pane_px: f32,
        divider_px: f32,
    ) -> Vec<DockPaneRect> {
        self.compute_layout(bounds, min_pane_px, divider_px).panes
    }

    /// Deterministically solves both leaf pane rectangles and internal split divider
    /// rectangles for `bounds`.
    pub fn compute_layout(
        &self,
        bounds: Rect,
        min_pane_px: f32,
        divider_px: f32,
    ) -> DockLayoutGeometry {
        let mut geom = DockLayoutGeometry::default();
        let safe_bounds = sanitize_rect(bounds);
        if safe_bounds.width <= 0.0 || safe_bounds.height <= 0.0 {
            return geom;
        }
        let min_pane = sanitize_non_negative(min_pane_px);
        let divider = sanitize_non_negative(divider_px);
        if let Some(root) = &self.root {
            let mut path = Vec::new();
            solve_node(root, safe_bounds, min_pane, divider, &mut path, &mut geom);
        }
        geom
    }

    /// Handles emitted scene action keys (`"{dock_key}::tab::{pane_id}::{tab_idx}"`,
    /// `"{dock_key}::close::{pane_id}::{tab_id}"`, or `"{dock_key}::focus::{pane_id}"`).
    pub fn handle_action(&mut self, dock_key: &str, action: &str) -> bool {
        let Some(rest) = action
            .strip_prefix(dock_key)
            .and_then(|s| s.strip_prefix("::"))
        else {
            return false;
        };
        if let Some(tab_rest) = rest.strip_prefix("tab::")
            && let Some((pane_id, idx_str)) = tab_rest.rsplit_once("::")
            && let Ok(tab_idx) = idx_str.parse::<usize>()
        {
            return self.select_tab(pane_id, tab_idx);
        }
        if let Some(close_rest) = rest.strip_prefix("close::")
            && let Some((pane_id, tab_id)) = close_rest.split_once("::")
        {
            return self.close_tab(pane_id, tab_id);
        }
        if let Some(pane_id) = rest.strip_prefix("focus::") {
            return self.focus_pane(pane_id);
        }
        false
    }

    /// Serializes this [`DockLayout`] into deterministic canonical JSON without external
    /// JSON crate dependencies.
    pub fn to_json(&self) -> String {
        let mut out = String::with_capacity(256);
        out.push_str("{\"focused_pane\":");
        match &self.focused_pane {
            Some(id) => write_json_string(&mut out, id),
            None => out.push_str("null"),
        }
        out.push_str(",\"next_pane_seq\":");
        out.push_str(&self.next_pane_seq.to_string());
        out.push_str(",\"root\":");
        match &self.root {
            Some(node) => write_dock_node_json(&mut out, node),
            None => out.push_str("null"),
        }
        out.push('}');
        out
    }

    /// Deserializes a [`DockLayout`] from JSON produced by [`Self::to_json`], validating
    /// structure, clamping ratios to `0.1..=0.9`, and reconciling focus state.
    ///
    /// # Errors
    ///
    /// Returns [`DockLayoutJsonError`] if `input` is malformed JSON or missing required fields.
    pub fn from_json(input: &str) -> Result<Self, DockLayoutJsonError> {
        let mut parser = JsonParser::new(input);
        parser.skip_ws();
        let layout = parser.parse_layout()?;
        parser.skip_ws();
        if !parser.is_eof() {
            return Err(parser.err("unexpected trailing characters"));
        }
        Ok(layout)
    }

    fn alloc_pane_id(&mut self) -> String {
        let existing = self.pane_ids();
        loop {
            let candidate = format!("pane_{}", self.next_pane_seq);
            self.next_pane_seq = self.next_pane_seq.saturating_add(1);
            if !existing.iter().any(|id| id == &candidate) {
                return candidate;
            }
        }
    }

    fn reconcile_focus(&mut self) {
        let ids = self.pane_ids();
        if ids.is_empty() {
            self.focused_pane = None;
            return;
        }
        let still_present = self
            .focused_pane
            .as_deref()
            .is_some_and(|cur| ids.iter().any(|id| id == cur));
        if !still_present {
            self.focused_pane = ids.into_iter().next();
        }
    }
}

fn clamp_ratio(ratio: f32) -> f32 {
    if ratio.is_finite() {
        ratio.clamp(DOCK_MIN_RATIO, DOCK_MAX_RATIO)
    } else {
        DOCK_DEFAULT_RATIO
    }
}

fn sanitize_non_negative(value: f32) -> f32 {
    if value.is_finite() && value > 0.0 {
        value
    } else {
        0.0
    }
}

fn sanitize_rect(rect: Rect) -> Rect {
    Rect::new(
        if rect.x.is_finite() { rect.x } else { 0.0 },
        if rect.y.is_finite() { rect.y } else { 0.0 },
        sanitize_non_negative(rect.width),
        sanitize_non_negative(rect.height),
    )
}

fn next_seq_after_id(id: &str) -> u64 {
    id.strip_prefix("pane_")
        .and_then(|s| s.parse::<u64>().ok())
        .map_or(1, |n| n.saturating_add(1))
}

fn sanitize_node(node: &mut DockNode) {
    match node {
        DockNode::Split {
            ratio,
            first,
            second,
            ..
        } => {
            *ratio = clamp_ratio(*ratio);
            sanitize_node(first);
            sanitize_node(second);
        }
        DockNode::Pane {
            tabs, active_tab, ..
        } => {
            if tabs.is_empty() {
                *active_tab = 0;
            } else if *active_tab >= tabs.len() {
                *active_tab = tabs.len() - 1;
            }
        }
    }
}

fn collect_pane_ids(node: &DockNode, out: &mut Vec<String>) {
    match node {
        DockNode::Split { first, second, .. } => {
            collect_pane_ids(first, out);
            collect_pane_ids(second, out);
        }
        DockNode::Pane { id, .. } => out.push(id.clone()),
    }
}

fn count_panes(node: &DockNode) -> usize {
    match node {
        DockNode::Split { first, second, .. } => count_panes(first) + count_panes(second),
        DockNode::Pane { .. } => 1,
    }
}

fn find_pane<'a>(node: &'a DockNode, target: &str) -> Option<&'a DockNode> {
    match node {
        DockNode::Pane { id, .. } if id == target => Some(node),
        DockNode::Pane { .. } => None,
        DockNode::Split { first, second, .. } => {
            find_pane(first, target).or_else(|| find_pane(second, target))
        }
    }
}

fn find_tab_owner(node: &DockNode, tab_id: &str) -> Option<(String, usize)> {
    match node {
        DockNode::Pane { id, tabs, .. } => {
            if tabs.iter().any(|t| t.id == tab_id) {
                Some((id.clone(), tabs.len()))
            } else {
                None
            }
        }
        DockNode::Split { first, second, .. } => {
            find_tab_owner(first, tab_id).or_else(|| find_tab_owner(second, tab_id))
        }
    }
}

fn select_tab_in_node(node: &mut DockNode, pane_id: &str, tab_index: usize) -> bool {
    match node {
        DockNode::Pane {
            id,
            tabs,
            active_tab,
        } => {
            if id == pane_id && tab_index < tabs.len() {
                *active_tab = tab_index;
                true
            } else {
                false
            }
        }
        DockNode::Split { first, second, .. } => {
            select_tab_in_node(first, pane_id, tab_index)
                || select_tab_in_node(second, pane_id, tab_index)
        }
    }
}

fn activate_tab_by_id(node: &mut DockNode, pane_id: &str, tab_id: &str) -> bool {
    match node {
        DockNode::Pane {
            id,
            tabs,
            active_tab,
        } => {
            if id == pane_id
                && let Some(pos) = tabs.iter().position(|t| t.id == tab_id)
            {
                *active_tab = pos;
                return true;
            }
            false
        }
        DockNode::Split { first, second, .. } => {
            activate_tab_by_id(first, pane_id, tab_id)
                || activate_tab_by_id(second, pane_id, tab_id)
        }
    }
}

fn append_tab_to_pane(node: &mut DockNode, pane_id: &str, tab: DockTab) -> bool {
    match node {
        DockNode::Pane {
            id,
            tabs,
            active_tab,
        } => {
            if id == pane_id {
                tabs.push(tab);
                *active_tab = tabs.len() - 1;
                true
            } else {
                false
            }
        }
        DockNode::Split { first, second, .. } => {
            if find_pane(first, pane_id).is_some() {
                append_tab_to_pane(first, pane_id, tab)
            } else {
                append_tab_to_pane(second, pane_id, tab)
            }
        }
    }
}

fn split_pane_in_node(
    node: DockNode,
    target_pane: &str,
    axis: DockAxis,
    new_id: &str,
    new_tab: DockTab,
    new_first: bool,
) -> (DockNode, bool) {
    match node {
        DockNode::Pane {
            id,
            tabs,
            active_tab,
        } => {
            if id == target_pane {
                let existing = DockNode::Pane {
                    id,
                    tabs,
                    active_tab,
                };
                let created = DockNode::Pane {
                    id: new_id.to_owned(),
                    tabs: vec![new_tab],
                    active_tab: 0,
                };
                let (first, second) = if new_first {
                    (Box::new(created), Box::new(existing))
                } else {
                    (Box::new(existing), Box::new(created))
                };
                (
                    DockNode::Split {
                        axis,
                        ratio: DOCK_DEFAULT_RATIO,
                        first,
                        second,
                    },
                    true,
                )
            } else {
                (
                    DockNode::Pane {
                        id,
                        tabs,
                        active_tab,
                    },
                    false,
                )
            }
        }
        DockNode::Split {
            axis: cur_axis,
            ratio,
            first,
            second,
        } => {
            if find_pane(&first, target_pane).is_some() {
                let (updated_first, ok) =
                    split_pane_in_node(*first, target_pane, axis, new_id, new_tab, new_first);
                (
                    DockNode::Split {
                        axis: cur_axis,
                        ratio,
                        first: Box::new(updated_first),
                        second,
                    },
                    ok,
                )
            } else {
                let (updated_second, ok) =
                    split_pane_in_node(*second, target_pane, axis, new_id, new_tab, new_first);
                (
                    DockNode::Split {
                        axis: cur_axis,
                        ratio,
                        first,
                        second: Box::new(updated_second),
                    },
                    ok,
                )
            }
        }
    }
}

fn extract_tab_and_collapse(
    node: DockNode,
    pane_id: &str,
    tab_id: &str,
) -> (Option<DockNode>, Option<DockTab>) {
    match node {
        DockNode::Pane {
            id,
            mut tabs,
            mut active_tab,
        } => {
            if id == pane_id
                && let Some(pos) = tabs.iter().position(|t| t.id == tab_id)
            {
                let removed = tabs.remove(pos);
                if tabs.is_empty() {
                    return (None, Some(removed));
                }
                if active_tab >= tabs.len() {
                    active_tab = tabs.len() - 1;
                }
                return (
                    Some(DockNode::Pane {
                        id,
                        tabs,
                        active_tab,
                    }),
                    Some(removed),
                );
            }
            (
                Some(DockNode::Pane {
                    id,
                    tabs,
                    active_tab,
                }),
                None,
            )
        }
        DockNode::Split {
            axis,
            ratio,
            first,
            second,
        } => {
            if find_pane(&first, pane_id).is_some() {
                let (next_first, extracted) = extract_tab_and_collapse(*first, pane_id, tab_id);
                let merged = match next_first {
                    Some(f) => Some(DockNode::Split {
                        axis,
                        ratio,
                        first: Box::new(f),
                        second,
                    }),
                    None => Some(*second),
                };
                (merged, extracted)
            } else {
                let (next_second, extracted) = extract_tab_and_collapse(*second, pane_id, tab_id);
                let merged = match next_second {
                    Some(s) => Some(DockNode::Split {
                        axis,
                        ratio,
                        first,
                        second: Box::new(s),
                    }),
                    None => Some(*first),
                };
                (merged, extracted)
            }
        }
    }
}

fn close_tab_and_collapse(node: DockNode, pane_id: &str, tab_id: &str) -> (Option<DockNode>, bool) {
    match node {
        DockNode::Pane {
            id,
            mut tabs,
            mut active_tab,
        } => {
            if id == pane_id
                && let Some(pos) = tabs.iter().position(|t| t.id == tab_id && t.closable)
            {
                let _ = tabs.remove(pos);
                if tabs.is_empty() {
                    return (None, true);
                }
                if active_tab >= tabs.len() {
                    active_tab = tabs.len() - 1;
                }
                return (
                    Some(DockNode::Pane {
                        id,
                        tabs,
                        active_tab,
                    }),
                    true,
                );
            }
            (
                Some(DockNode::Pane {
                    id,
                    tabs,
                    active_tab,
                }),
                false,
            )
        }
        DockNode::Split {
            axis,
            ratio,
            first,
            second,
        } => {
            if find_pane(&first, pane_id).is_some() {
                let (next_first, closed) = close_tab_and_collapse(*first, pane_id, tab_id);
                let merged = match next_first {
                    Some(f) => Some(DockNode::Split {
                        axis,
                        ratio,
                        first: Box::new(f),
                        second,
                    }),
                    None => Some(*second),
                };
                (merged, closed)
            } else {
                let (next_second, closed) = close_tab_and_collapse(*second, pane_id, tab_id);
                let merged = match next_second {
                    Some(s) => Some(DockNode::Split {
                        axis,
                        ratio,
                        first,
                        second: Box::new(s),
                    }),
                    None => Some(*first),
                };
                (merged, closed)
            }
        }
    }
}

fn set_split_ratio_in_node(node: &mut DockNode, path: &[SplitBranch], ratio: f32) -> bool {
    match (node, path.split_first()) {
        (DockNode::Split { ratio: r, .. }, None) => {
            *r = clamp_ratio(ratio);
            true
        }
        (DockNode::Split { first, second, .. }, Some((step, rest))) => match step {
            SplitBranch::First => set_split_ratio_in_node(first, rest, ratio),
            SplitBranch::Second => set_split_ratio_in_node(second, rest, ratio),
        },
        (DockNode::Pane { .. }, _) => false,
    }
}

fn solve_node(
    node: &DockNode,
    bounds: Rect,
    min_pane_px: f32,
    divider_px: f32,
    path: &mut Vec<SplitBranch>,
    geom: &mut DockLayoutGeometry,
) {
    match node {
        DockNode::Pane {
            id,
            tabs,
            active_tab,
        } => {
            let header_h = DOCK_PANE_HEADER_HEIGHT_PX.min(bounds.height);
            let header_rect = Rect::new(bounds.x, bounds.y, bounds.width, header_h);
            let content_rect = Rect::new(
                bounds.x,
                bounds.y + header_h,
                bounds.width,
                (bounds.height - header_h).max(0.0),
            );
            geom.panes.push(DockPaneRect {
                pane_id: id.clone(),
                rect: bounds,
                header_rect,
                content_rect,
                active_tab: if tabs.is_empty() {
                    0
                } else {
                    (*active_tab).min(tabs.len() - 1)
                },
                tab_count: tabs.len(),
            });
        }
        DockNode::Split {
            axis,
            ratio,
            first,
            second,
        } => {
            let clamped_ratio = clamp_ratio(*ratio);
            let total_axis = match axis {
                DockAxis::Horizontal => bounds.width,
                DockAxis::Vertical => bounds.height,
            };
            let div_len = divider_px.min(total_axis);
            let avail = (total_axis - div_len).max(0.0);
            let desired = avail * clamped_ratio;
            let first_len = if avail <= 0.0 {
                0.0
            } else if min_pane_px * 2.0 <= avail {
                desired.clamp(min_pane_px, avail - min_pane_px)
            } else {
                desired.clamp(0.0, avail)
            };
            let second_len = (avail - first_len).max(0.0);

            let (first_rect, divider_rect, second_rect) = match axis {
                DockAxis::Horizontal => (
                    Rect::new(bounds.x, bounds.y, first_len, bounds.height),
                    Rect::new(bounds.x + first_len, bounds.y, div_len, bounds.height),
                    Rect::new(
                        bounds.x + first_len + div_len,
                        bounds.y,
                        second_len,
                        bounds.height,
                    ),
                ),
                DockAxis::Vertical => (
                    Rect::new(bounds.x, bounds.y, bounds.width, first_len),
                    Rect::new(bounds.x, bounds.y + first_len, bounds.width, div_len),
                    Rect::new(
                        bounds.x,
                        bounds.y + first_len + div_len,
                        bounds.width,
                        second_len,
                    ),
                ),
            };

            geom.dividers.push(DockDividerRect {
                split_path: path.clone(),
                axis: *axis,
                ratio: clamped_ratio,
                rect: divider_rect,
            });

            path.push(SplitBranch::First);
            solve_node(first, first_rect, min_pane_px, divider_px, path, geom);
            let _ = path.pop();

            path.push(SplitBranch::Second);
            solve_node(second, second_rect, min_pane_px, divider_px, path, geom);
            let _ = path.pop();
        }
    }
}

// ---------------------------------------------------------------------------
// Deterministic zero-dependency JSON serializer & parser
// ---------------------------------------------------------------------------

fn write_json_string(out: &mut String, value: &str) {
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let code = c as u32;
                let _ = fmt::Write::write_fmt(out, format_args!("\\u{code:04x}"));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn write_dock_node_json(out: &mut String, node: &DockNode) {
    match node {
        DockNode::Split {
            axis,
            ratio,
            first,
            second,
        } => {
            out.push_str("{\"axis\":");
            write_json_string(out, axis.as_str());
            out.push_str(",\"first\":");
            write_dock_node_json(out, first);
            out.push_str(",\"ratio\":");
            let r = clamp_ratio(*ratio);
            let _ = fmt::Write::write_fmt(out, format_args!("{r:.6}"));
            out.push_str(",\"second\":");
            write_dock_node_json(out, second);
            out.push_str(",\"type\":\"split\"}");
        }
        DockNode::Pane {
            id,
            tabs,
            active_tab,
        } => {
            out.push_str("{\"active_tab\":");
            out.push_str(&active_tab.to_string());
            out.push_str(",\"id\":");
            write_json_string(out, id);
            out.push_str(",\"tabs\":[");
            for (idx, tab) in tabs.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                out.push_str("{\"closable\":");
                out.push_str(if tab.closable { "true" } else { "false" });
                out.push_str(",\"id\":");
                write_json_string(out, &tab.id);
                out.push_str(",\"modified\":");
                out.push_str(if tab.modified { "true" } else { "false" });
                out.push_str(",\"title\":");
                write_json_string(out, &tab.title);
                out.push('}');
            }
            out.push_str("],\"type\":\"pane\"}");
        }
    }
}

struct JsonParser<'a> {
    src: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    const fn new(input: &'a str) -> Self {
        Self {
            src: input.as_bytes(),
            pos: 0,
        }
    }

    const fn is_eof(&self) -> bool {
        self.pos >= self.src.len()
    }

    fn peek(&self) -> Option<u8> {
        self.src.get(self.pos).copied()
    }

    fn err(&self, msg: impl Into<String>) -> DockLayoutJsonError {
        DockLayoutJsonError::new(msg, self.pos)
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\n' | b'\r' | b'\t') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn expect_byte(&mut self, expected: u8) -> Result<(), DockLayoutJsonError> {
        self.skip_ws();
        match self.peek() {
            Some(b) if b == expected => {
                self.pos += 1;
                Ok(())
            }
            _ => Err(self.err(format!("expected '{}'", char::from(expected)))),
        }
    }

    fn consume_literal(&mut self, lit: &[u8]) -> bool {
        self.skip_ws();
        if self.src.get(self.pos..self.pos + lit.len()) == Some(lit) {
            self.pos += lit.len();
            true
        } else {
            false
        }
    }

    fn parse_string(&mut self) -> Result<String, DockLayoutJsonError> {
        self.expect_byte(b'"')?;
        let mut out = String::new();
        while !self.is_eof() {
            let b = self.src[self.pos];
            self.pos += 1;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    if self.is_eof() {
                        return Err(self.err("unterminated string escape"));
                    }
                    let esc = self.src[self.pos];
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000c}'),
                        b'u' => {
                            let hex = self
                                .src
                                .get(self.pos..self.pos + 4)
                                .ok_or_else(|| self.err("truncated \\uXXXX escape"))?;
                            let hex_str = core::str::from_utf8(hex)
                                .map_err(|_| self.err("invalid UTF-8 in \\u escape"))?;
                            let code = u32::from_str_radix(hex_str, 16)
                                .map_err(|_| self.err("invalid hex in \\u escape"))?;
                            self.pos += 4;
                            let ch = char::from_u32(code)
                                .ok_or_else(|| self.err("invalid unicode scalar"))?;
                            out.push(ch);
                        }
                        _ => return Err(self.err("unknown escape sequence")),
                    }
                }
                _ => {
                    // Copy UTF-8 scalar directly from the underlying valid UTF-8 source slice.
                    let start = self.pos - 1;
                    let mut end = self.pos;
                    while end < self.src.len() && (self.src[end] & 0xC0) == 0x80 {
                        end += 1;
                    }
                    let chunk = core::str::from_utf8(&self.src[start..end])
                        .map_err(|_| self.err("invalid UTF-8 byte in string"))?;
                    out.push_str(chunk);
                    self.pos = end;
                }
            }
        }
        Err(self.err("unterminated string literal"))
    }

    fn parse_bool(&mut self) -> Result<bool, DockLayoutJsonError> {
        if self.consume_literal(b"true") {
            Ok(true)
        } else if self.consume_literal(b"false") {
            Ok(false)
        } else {
            Err(self.err("expected boolean"))
        }
    }

    fn parse_u64(&mut self) -> Result<u64, DockLayoutJsonError> {
        self.skip_ws();
        let start = self.pos;
        while let Some(b) = self.peek() {
            if b.is_ascii_digit() {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err(self.err("expected unsigned integer"));
        }
        let s = core::str::from_utf8(&self.src[start..self.pos])
            .map_err(|_| self.err("invalid integer"))?;
        s.parse::<u64>()
            .map_err(|_| self.err("integer out of range"))
    }

    fn parse_f32(&mut self) -> Result<f32, DockLayoutJsonError> {
        self.skip_ws();
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        while let Some(b) = self.peek() {
            if b.is_ascii_digit() || matches!(b, b'.' | b'e' | b'E' | b'+' | b'-') {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err(self.err("expected floating-point number"));
        }
        let s = core::str::from_utf8(&self.src[start..self.pos])
            .map_err(|_| self.err("invalid number"))?;
        let val = s
            .parse::<f32>()
            .map_err(|_| self.err("malformed floating-point number"))?;
        if !val.is_finite() {
            return Err(self.err("non-finite floating-point number"));
        }
        Ok(val)
    }

    fn parse_layout(&mut self) -> Result<DockLayout, DockLayoutJsonError> {
        self.expect_byte(b'{')?;
        let mut focused_pane: Option<String> = None;
        let mut next_pane_seq: Option<u64> = None;
        let mut root: Option<Option<DockNode>> = None;

        self.skip_ws();
        if self.peek() != Some(b'}') {
            loop {
                let key = self.parse_string()?;
                self.expect_byte(b':')?;
                match key.as_str() {
                    "focused_pane" => {
                        if self.consume_literal(b"null") {
                            focused_pane = None;
                        } else {
                            focused_pane = Some(self.parse_string()?);
                        }
                    }
                    "next_pane_seq" => {
                        next_pane_seq = Some(self.parse_u64()?);
                    }
                    "root" => {
                        if self.consume_literal(b"null") {
                            root = Some(None);
                        } else {
                            root = Some(Some(self.parse_node()?));
                        }
                    }
                    _ => return Err(self.err(format!("unexpected dock layout field '{key}'"))),
                }
                self.skip_ws();
                if self.peek() == Some(b',') {
                    self.pos += 1;
                } else {
                    break;
                }
            }
        }
        self.expect_byte(b'}')?;

        let mut parsed_root = root.ok_or_else(|| self.err("missing 'root' field"))?;
        if let Some(ref mut node) = parsed_root {
            sanitize_node(node);
        }

        let mut ids = Vec::new();
        if let Some(ref node) = parsed_root {
            collect_pane_ids(node, &mut ids);
        }
        let derived_seq = ids
            .iter()
            .map(|id| next_seq_after_id(id))
            .max()
            .unwrap_or(1)
            .max(1);
        let seq = next_pane_seq.unwrap_or(derived_seq).max(derived_seq);

        let mut layout = DockLayout {
            root: parsed_root,
            focused_pane,
            next_pane_seq: seq,
        };
        layout.reconcile_focus();
        Ok(layout)
    }

    fn parse_node(&mut self) -> Result<DockNode, DockLayoutJsonError> {
        self.expect_byte(b'{')?;
        let mut node_type: Option<String> = None;
        let mut axis: Option<DockAxis> = None;
        let mut ratio: Option<f32> = None;
        let mut first: Option<DockNode> = None;
        let mut second: Option<DockNode> = None;
        let mut id: Option<String> = None;
        let mut tabs: Option<Vec<DockTab>> = None;
        let mut active_tab: Option<usize> = None;

        self.skip_ws();
        if self.peek() != Some(b'}') {
            loop {
                let key = self.parse_string()?;
                self.expect_byte(b':')?;
                match key.as_str() {
                    "type" => node_type = Some(self.parse_string()?),
                    "axis" => {
                        let raw = self.parse_string()?;
                        axis = Some(
                            DockAxis::parse(&raw)
                                .ok_or_else(|| self.err(format!("invalid axis '{raw}'")))?,
                        );
                    }
                    "ratio" => ratio = Some(clamp_ratio(self.parse_f32()?)),
                    "first" => first = Some(self.parse_node()?),
                    "second" => second = Some(self.parse_node()?),
                    "id" => id = Some(self.parse_string()?),
                    "tabs" => tabs = Some(self.parse_tabs()?),
                    "active_tab" => {
                        let v = self.parse_u64()?;
                        active_tab = Some(
                            usize::try_from(v)
                                .map_err(|_| self.err("active_tab exceeds platform usize"))?,
                        );
                    }
                    _ => return Err(self.err(format!("unexpected dock node field '{key}'"))),
                }
                self.skip_ws();
                if self.peek() == Some(b',') {
                    self.pos += 1;
                } else {
                    break;
                }
            }
        }
        self.expect_byte(b'}')?;

        match node_type.as_deref() {
            Some("split") => Ok(DockNode::Split {
                axis: axis.ok_or_else(|| self.err("split node missing 'axis'"))?,
                ratio: clamp_ratio(ratio.ok_or_else(|| self.err("split node missing 'ratio'"))?),
                first: Box::new(first.ok_or_else(|| self.err("split node missing 'first'"))?),
                second: Box::new(second.ok_or_else(|| self.err("split node missing 'second'"))?),
            }),
            Some("pane") => {
                let parsed_tabs = tabs.ok_or_else(|| self.err("pane node missing 'tabs'"))?;
                let raw_active = active_tab.unwrap_or(0);
                let clamped_active = if parsed_tabs.is_empty() {
                    0
                } else {
                    raw_active.min(parsed_tabs.len() - 1)
                };
                Ok(DockNode::Pane {
                    id: id.ok_or_else(|| self.err("pane node missing 'id'"))?,
                    tabs: parsed_tabs,
                    active_tab: clamped_active,
                })
            }
            Some(other) => Err(self.err(format!("unknown dock node type '{other}'"))),
            None => Err(self.err("dock node missing 'type'")),
        }
    }

    fn parse_tabs(&mut self) -> Result<Vec<DockTab>, DockLayoutJsonError> {
        self.expect_byte(b'[')?;
        let mut out = Vec::new();
        self.skip_ws();
        if self.peek() != Some(b']') {
            loop {
                out.push(self.parse_tab()?);
                self.skip_ws();
                if self.peek() == Some(b',') {
                    self.pos += 1;
                } else {
                    break;
                }
            }
        }
        self.expect_byte(b']')?;
        Ok(out)
    }

    fn parse_tab(&mut self) -> Result<DockTab, DockLayoutJsonError> {
        self.expect_byte(b'{')?;
        let mut id: Option<String> = None;
        let mut title: Option<String> = None;
        let mut closable = true;
        let mut modified = false;

        self.skip_ws();
        if self.peek() != Some(b'}') {
            loop {
                let key = self.parse_string()?;
                self.expect_byte(b':')?;
                match key.as_str() {
                    "id" => id = Some(self.parse_string()?),
                    "title" => title = Some(self.parse_string()?),
                    "closable" => closable = self.parse_bool()?,
                    "modified" => modified = self.parse_bool()?,
                    _ => return Err(self.err(format!("unexpected dock tab field '{key}'"))),
                }
                self.skip_ws();
                if self.peek() == Some(b',') {
                    self.pos += 1;
                } else {
                    break;
                }
            }
        }
        self.expect_byte(b'}')?;

        Ok(DockTab {
            id: id.ok_or_else(|| self.err("dock tab missing 'id'"))?,
            title: title.ok_or_else(|| self.err("dock tab missing 'title'"))?,
            closable,
            modified,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_dock_collapse_ratio_focus_and_json_round_trip()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut dock = DockLayout::new(
            "pane_1",
            vec![
                DockTab::new("main", "main.rs").closable(false),
                DockTab::new("lib", "lib.rs").modified(true),
            ],
        );

        let right = dock
            .split_pane(
                "pane_1",
                DockAxis::Horizontal,
                DockTab::new("diff", "diff.rs"),
            )
            .ok_or("split horizontal")?;
        let bottom = dock
            .split_pane(&right, DockAxis::Vertical, DockTab::new("term", "Terminal"))
            .ok_or("split vertical")?;
        assert_eq!(dock.pane_count(), 3);

        // Ratio clamping & NaN rejection.
        assert!(!dock.set_split_ratio(&[], f32::NAN));
        assert!(dock.set_split_ratio(&[], 0.99));
        assert!(dock.set_split_ratio(&[SplitBranch::Second], 0.02));
        let geom = dock.compute_layout(Rect::new(0.0, 0.0, 900.0, 600.0), 80.0, 6.0);
        assert_eq!(geom.panes.len(), 3);
        assert_eq!(geom.dividers.len(), 2);
        assert!((geom.dividers[0].ratio - DOCK_MAX_RATIO).abs() < 1e-5);
        assert!((geom.dividers[1].ratio - DOCK_MIN_RATIO).abs() < 1e-5);

        // Zero-size & NaN bounds protection.
        assert_eq!(
            dock.compute_pane_rects(Rect::new(f32::NAN, 0.0, 0.0, -10.0), 100.0, 6.0)
                .len(),
            0
        );

        // Focus cycling across all 3 panes.
        let p0 = dock.focused_pane().map(str::to_owned);
        let p1 = dock.focus_next_pane().map(str::to_owned);
        let p2 = dock.focus_next_pane().map(str::to_owned);
        let p3 = dock.focus_next_pane().map(str::to_owned);
        assert_ne!(p0, p1);
        assert_ne!(p1, p2);
        assert_eq!(p0, p3);

        // JSON persistence round-trip.
        let json = dock.to_json();
        let restored = DockLayout::from_json(&json)?;
        assert_eq!(restored, dock);
        assert_eq!(restored.to_json(), json);

        // Dock tab to center & close collapses empty branches.
        assert!(dock.dock_tab("term", "pane_1", DockZone::Center));
        assert_eq!(dock.pane_count(), 2);
        assert!(dock.find_pane(&bottom).is_none());

        // Non-closable tab is protected; closing last tab in right pane collapses back to 1 pane.
        assert!(!dock.close_tab("pane_1", "main"));
        assert!(dock.close_tab(&right, "diff"));
        assert_eq!(dock.pane_count(), 1);
        Ok(())
    }
}
