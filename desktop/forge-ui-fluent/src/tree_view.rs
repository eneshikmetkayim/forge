//! Fluent 2 `TreeView` hierarchical collapsible tree control with `O(visible)` flattened
//! row projection, cycle-free hierarchy invariants, and `Up`/`Down`/`Left`/`Right`/
//! `Home`/`End` keyboard traversal.

use core::fmt;
use std::collections::{BTreeMap, HashSet};

use forge_ui_core::{KeyEvent, VirtualListViewport, VisibleRange};
use serde::{Deserialize, Serialize};

/// Errors returned by [`TreeViewState`] structural mutation or cycle validation operations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TreeViewError {
    /// Referenced parent or target node identifier does not exist in the tree.
    MissingNode(TreeNodeId),
    /// Operation would introduce a self-parenting or ancestor/descendant cycle.
    CycleDetected {
        /// Node being reparented.
        node: TreeNodeId,
        /// Target parent that is equal to or descends from `node`.
        target_parent: TreeNodeId,
    },
    /// Structural tree integrity invariant violation.
    IntegrityViolation(String),
}

impl fmt::Display for TreeViewError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingNode(id) => write!(f, "tree node {id} does not exist"),
            Self::CycleDetected {
                node,
                target_parent,
            } => write!(
                f,
                "cycle rejected: cannot reparent {node} under {target_parent}"
            ),
            Self::IntegrityViolation(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for TreeViewError {}

/// Default row height of a Fluent 2 `TreeView` item in DIPs.
pub const TREE_ROW_HEIGHT: f32 = 28.0;

/// Horizontal indentation per tree depth level in DIPs.
pub const TREE_INDENT_STEP: f32 = 18.0;

/// Stable identifier for a node in a [`TreeViewState`].
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize,
)]
pub struct TreeNodeId(pub u32);

impl TreeNodeId {
    /// Creates a [`TreeNodeId`] from its raw numeric identifier.
    pub const fn new(raw: u32) -> Self {
        Self(raw)
    }

    /// Returns the raw numeric identifier.
    pub const fn raw(self) -> u32 {
        self.0
    }
}

impl fmt::Display for TreeNodeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "tree#{}", self.0)
    }
}

/// Single node in a hierarchical [`TreeViewState`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TreeNode {
    /// Stable node identifier.
    pub id: TreeNodeId,
    /// Display label and accessible `TreeItem` name.
    pub label: String,
    /// Optional leading icon glyph.
    pub icon: Option<String>,
    /// Parent node identifier (`None` for top-level root nodes).
    pub parent: Option<TreeNodeId>,
    /// Ordered child node identifiers.
    pub children: Vec<TreeNodeId>,
    /// Whether this node's children are currently expanded.
    pub expanded: bool,
    /// Marks a node as having lazily loaded children even when `children` is currently empty.
    pub has_lazy_children: bool,
    /// Whether this node accepts selection/interaction.
    pub enabled: bool,
    /// Optional tooltip / UIA `HelpText` description.
    pub tooltip: Option<String>,
}

impl TreeNode {
    /// Returns `true` if this node has either materialized children or lazy children.
    pub fn is_expandable(&self) -> bool {
        !self.children.is_empty() || self.has_lazy_children
    }
}

/// Flattened visible row entry produced in `O(visible)` time by
/// [`TreeViewState::visible_rows`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct VisibleTreeRow {
    /// Node identifier.
    pub id: TreeNodeId,
    /// Zero-based indentation depth (`0` for root nodes; UIA `tree_level` is `depth + 1`).
    pub depth: usize,
    /// Whether this row displays an expand/collapse chevron.
    pub has_children: bool,
    /// Current expand/collapse state.
    pub expanded: bool,
    /// Zero-based index within the flattened visible row list.
    pub index_in_visible: usize,
}

/// Deterministic controller state for a hierarchical Fluent 2 `TreeView`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TreeViewState {
    nodes: BTreeMap<TreeNodeId, TreeNode>,
    roots: Vec<TreeNodeId>,
    next_id: u32,
    /// Currently selected node identifier, if any.
    pub selected: Option<TreeNodeId>,
    /// Currently hovered node identifier, if any.
    pub hovered: Option<TreeNodeId>,
    /// Fixed height of each row in DIPs.
    pub row_height: f32,
    /// Visible viewport height in DIPs.
    pub viewport_height: f32,
    /// Current vertical scroll offset in DIPs.
    pub scroll_offset_y: f32,
    /// Overscan buffer rows materialized above and below the visible viewport.
    pub overscan: usize,
}

impl Default for TreeViewState {
    fn default() -> Self {
        Self::new(240.0)
    }
}

impl TreeViewState {
    /// Creates an empty [`TreeViewState`] with the given `viewport_height` in DIPs.
    pub fn new(viewport_height: f32) -> Self {
        Self {
            nodes: BTreeMap::new(),
            roots: Vec::new(),
            next_id: 1,
            selected: None,
            hovered: None,
            row_height: TREE_ROW_HEIGHT,
            viewport_height: viewport_height.max(TREE_ROW_HEIGHT),
            scroll_offset_y: 0.0,
            overscan: 2,
        }
    }

    /// Returns the total number of nodes stored in the tree (expanded + collapsed).
    pub fn total_node_count(&self) -> usize {
        self.nodes.len()
    }

    /// Returns the ordered root node identifiers.
    pub fn roots(&self) -> &[TreeNodeId] {
        &self.roots
    }

    /// Looks up a [`TreeNode`] by its [`TreeNodeId`].
    pub fn node(&self, id: TreeNodeId) -> Option<&TreeNode> {
        self.nodes.get(&id)
    }

    /// Looks up a mutable [`TreeNode`] by its [`TreeNodeId`].
    pub fn node_mut(&mut self, id: TreeNodeId) -> Option<&mut TreeNode> {
        self.nodes.get_mut(&id)
    }

    /// Adds a new top-level root node and returns its [`TreeNodeId`].
    pub fn add_root(&mut self, label: impl Into<String>) -> TreeNodeId {
        let id = TreeNodeId::new(self.next_id);
        self.next_id = self.next_id.saturating_add(1);
        self.nodes.insert(
            id,
            TreeNode {
                id,
                label: label.into(),
                icon: None,
                parent: None,
                children: Vec::new(),
                expanded: false,
                has_lazy_children: false,
                enabled: true,
                tooltip: None,
            },
        );
        self.roots.push(id);
        if self.selected.is_none() {
            self.selected = Some(id);
        }
        id
    }

    /// Adds a new child node under `parent` and returns its [`TreeNodeId`].
    ///
    /// # Errors
    ///
    /// Returns [`TreeViewError::MissingNode`] if `parent` does not exist.
    pub fn add_child(
        &mut self,
        parent: TreeNodeId,
        label: impl Into<String>,
    ) -> Result<TreeNodeId, TreeViewError> {
        if !self.nodes.contains_key(&parent) {
            return Err(TreeViewError::MissingNode(parent));
        }
        let id = TreeNodeId::new(self.next_id);
        self.next_id = self.next_id.saturating_add(1);
        self.nodes.insert(
            id,
            TreeNode {
                id,
                label: label.into(),
                icon: None,
                parent: Some(parent),
                children: Vec::new(),
                expanded: false,
                has_lazy_children: false,
                enabled: true,
                tooltip: None,
            },
        );
        if let Some(parent_node) = self.nodes.get_mut(&parent) {
            parent_node.children.push(id);
        }
        Ok(id)
    }

    /// Reparents `node_id` under `new_parent` (or makes it a root when `None`), strictly
    /// rejecting self-parenting and ancestor/descendant cycles.
    ///
    /// # Errors
    ///
    /// Returns [`TreeViewError::MissingNode`] if `node_id` or `new_parent` does not exist,
    /// or [`TreeViewError::CycleDetected`] if reparenting would introduce a cycle.
    pub fn reparent(
        &mut self,
        node_id: TreeNodeId,
        new_parent: Option<TreeNodeId>,
    ) -> Result<(), TreeViewError> {
        if !self.nodes.contains_key(&node_id) {
            return Err(TreeViewError::MissingNode(node_id));
        }
        if let Some(target_parent) = new_parent {
            if target_parent == node_id {
                return Err(TreeViewError::CycleDetected {
                    node: node_id,
                    target_parent,
                });
            }
            if !self.nodes.contains_key(&target_parent) {
                return Err(TreeViewError::MissingNode(target_parent));
            }
            // Walk up from target_parent to verify node_id is not an ancestor.
            let mut cursor = Some(target_parent);
            let mut hops = 0usize;
            while let Some(cur) = cursor {
                if cur == node_id {
                    return Err(TreeViewError::CycleDetected {
                        node: node_id,
                        target_parent,
                    });
                }
                hops += 1;
                if hops > self.nodes.len() {
                    return Err(TreeViewError::IntegrityViolation(String::from(
                        "detected cycle while traversing tree ancestors",
                    )));
                }
                cursor = self.nodes.get(&cur).and_then(|n| n.parent);
            }
        }

        // Detach from old parent or roots.
        let old_parent = self.nodes.get(&node_id).and_then(|n| n.parent);
        match old_parent {
            Some(old_p) => {
                if let Some(p_node) = self.nodes.get_mut(&old_p) {
                    p_node.children.retain(|&c| c != node_id);
                }
            }
            None => {
                self.roots.retain(|&r| r != node_id);
            }
        }

        // Attach to new parent or roots.
        if let Some(node) = self.nodes.get_mut(&node_id) {
            node.parent = new_parent;
        }
        match new_parent {
            Some(new_p) => {
                if let Some(p_node) = self.nodes.get_mut(&new_p) {
                    p_node.children.push(node_id);
                }
            }
            None => {
                self.roots.push(node_id);
            }
        }
        Ok(())
    }

    /// Verifies complete structural acyclicity, parent<->child symmetry, and reachability
    /// from [`Self::roots`].
    ///
    /// # Errors
    ///
    /// Returns [`TreeViewError::IntegrityViolation`] if any structural invariant is violated.
    pub fn verify_acyclic(&self) -> Result<(), TreeViewError> {
        let mut visited = HashSet::with_capacity(self.nodes.len());
        let mut stack: Vec<(TreeNodeId, Option<TreeNodeId>)> =
            self.roots.iter().rev().map(|&r| (r, None)).collect();

        while let Some((id, expected_parent)) = stack.pop() {
            if !visited.insert(id) {
                return Err(TreeViewError::IntegrityViolation(format!(
                    "cycle or shared child detected at tree node {id}"
                )));
            }
            let Some(node) = self.nodes.get(&id) else {
                return Err(TreeViewError::IntegrityViolation(format!(
                    "tree references missing node {id}"
                )));
            };
            if node.parent != expected_parent {
                return Err(TreeViewError::IntegrityViolation(format!(
                    "tree node {id} parent mismatch: expected {expected_parent:?}, found {:?}",
                    node.parent
                )));
            }
            for &child in node.children.iter().rev() {
                stack.push((child, Some(id)));
            }
        }

        if visited.len() != self.nodes.len() {
            return Err(TreeViewError::IntegrityViolation(format!(
                "unreachable or cyclic tree nodes: visited {} of {}",
                visited.len(),
                self.nodes.len()
            )));
        }
        Ok(())
    }

    /// Sets the expanded state of `id`, returning `true` when state changed.
    pub fn set_expanded(&mut self, id: TreeNodeId, expanded: bool) -> bool {
        let Some(node) = self.nodes.get_mut(&id) else {
            return false;
        };
        if !node.is_expandable() || node.expanded == expanded {
            return false;
        }
        node.expanded = expanded;
        true
    }

    /// Toggles the expanded state of `id`, returning `true` when state changed.
    pub fn toggle_expanded(&mut self, id: TreeNodeId) -> bool {
        let Some(node) = self.nodes.get(&id) else {
            return false;
        };
        let next = !node.expanded;
        self.set_expanded(id, next)
    }

    /// Selects `id` if it exists and is enabled. Returns `true` if selection changed.
    pub fn select(&mut self, id: Option<TreeNodeId>) -> bool {
        let target = id.filter(|nid| self.nodes.get(nid).is_some_and(|n| n.enabled));
        if self.selected == target {
            return false;
        }
        self.selected = target;
        self.ensure_selected_visible();
        true
    }

    /// Computes the flattened list of currently visible rows strictly in `O(visible)` time
    /// by skipping collapsed subtrees without descending into their descendants.
    pub fn visible_rows(&self) -> Vec<VisibleTreeRow> {
        let (rows, _) = self.visible_rows_with_visit_count();
        rows
    }

    /// Computes the flattened visible rows along with the exact count of nodes visited
    /// during projection (proving `visited == rows.len()`, strictly `O(visible)`!).
    pub fn visible_rows_with_visit_count(&self) -> (Vec<VisibleTreeRow>, usize) {
        let mut out = Vec::new();
        let mut visited_count = 0usize;
        let mut stack: Vec<(TreeNodeId, usize)> = self
            .roots
            .iter()
            .rev()
            .map(|&root_id| (root_id, 0))
            .collect();

        while let Some((id, depth)) = stack.pop() {
            let Some(node) = self.nodes.get(&id) else {
                continue;
            };
            visited_count += 1;
            let has_children = node.is_expandable();
            let expanded = has_children && node.expanded;
            let index_in_visible = out.len();
            out.push(VisibleTreeRow {
                id,
                depth,
                has_children,
                expanded,
                index_in_visible,
            });
            if expanded {
                for &child_id in node.children.iter().rev() {
                    stack.push((child_id, depth + 1));
                }
            }
        }
        (out, visited_count)
    }

    /// Returns a [`VirtualListViewport`] covering the current flattened `visible_rows` count.
    pub fn viewport_for(&self, visible_count: usize) -> VirtualListViewport {
        VirtualListViewport::new(
            visible_count,
            self.row_height,
            self.viewport_height,
            self.scroll_offset_y,
            self.overscan,
        )
    }

    /// Computes the materialized [`VisibleRange`] for the flattened visible rows.
    pub fn visible_range(&self) -> VisibleRange {
        let count = self.visible_rows().len();
        self.viewport_for(count).visible_range()
    }

    /// Scrolls vertically by `delta_y` DIPs (positive scrolls down) and returns the clamped
    /// offset.
    pub fn scroll_by(&mut self, delta_y: f32) -> f32 {
        let count = self.visible_rows().len();
        let mut state = self.viewport_for(count).scroll_state();
        let next = state.scroll_by(delta_y);
        self.scroll_offset_y = next;
        next
    }

    /// Adjusts `scroll_offset_y` minimally so the selected row is visible in the viewport.
    pub fn ensure_selected_visible(&mut self) {
        let Some(sel_id) = self.selected else {
            return;
        };
        let rows = self.visible_rows();
        let Some(pos) = rows.iter().position(|r| r.id == sel_id) else {
            return;
        };
        #[allow(clippy::cast_precision_loss)]
        let row_top = (pos as f64) * f64::from(self.row_height);
        let row_bottom = row_top + f64::from(self.row_height);
        let vp = self.viewport_for(rows.len());
        let view_top = f64::from(vp.clamped_scroll_offset());
        let view_bottom = view_top + f64::from(self.viewport_height);

        #[allow(clippy::cast_possible_truncation)]
        if row_top < view_top {
            self.scroll_offset_y = row_top as f32;
        } else if row_bottom > view_bottom {
            self.scroll_offset_y = (row_bottom - f64::from(self.viewport_height)).max(0.0) as f32;
        }
        self.scroll_offset_y = self.viewport_for(rows.len()).clamped_scroll_offset();
    }

    /// Handles keyboard traversal (`Up`, `Down`, `Right`, `Left`, `Home`, `End`, `Enter`,
    /// `Space`), returning `true` when selection, expansion, or scroll state changed.
    pub fn handle_key(&mut self, key: KeyEvent) -> bool {
        let rows = self.visible_rows();
        if rows.is_empty() {
            return false;
        }
        let current_idx = self
            .selected
            .and_then(|sel| rows.iter().position(|r| r.id == sel));

        match key {
            KeyEvent::Down(_) => {
                let next_idx = match current_idx {
                    None => 0,
                    Some(i) => (i + 1).min(rows.len() - 1),
                };
                self.select(Some(rows[next_idx].id))
            }
            KeyEvent::Up(_) => {
                let prev_idx = match current_idx {
                    None => 0,
                    Some(i) => i.saturating_sub(1),
                };
                self.select(Some(rows[prev_idx].id))
            }
            KeyEvent::Home(_) => self.select(Some(rows[0].id)),
            KeyEvent::End(_) => self.select(Some(rows[rows.len() - 1].id)),
            KeyEvent::Right(_) => self.handle_right_key(),
            KeyEvent::Left(_) => self.handle_left_key(),
            KeyEvent::Enter | KeyEvent::Space => {
                self.selected.is_some_and(|sel| self.toggle_expanded(sel))
            }
            _ => false,
        }
    }

    fn handle_right_key(&mut self) -> bool {
        let Some(sel) = self.selected else {
            return false;
        };
        let Some(node) = self.nodes.get(&sel) else {
            return false;
        };
        if !node.is_expandable() {
            return false;
        }
        if !node.expanded {
            return self.set_expanded(sel, true);
        }
        if let Some(&first_child) = node.children.first() {
            return self.select(Some(first_child));
        }
        false
    }

    fn handle_left_key(&mut self) -> bool {
        let Some(sel) = self.selected else {
            return false;
        };
        let Some(node) = self.nodes.get(&sel) else {
            return false;
        };
        if node.is_expandable() && node.expanded {
            return self.set_expanded(sel, false);
        }
        if let Some(parent) = node.parent {
            return self.select(Some(parent));
        }
        false
    }

    /// Handles emitted scene action keys (`"{tree_key}::toggle::{raw_id}"` or
    /// `"{tree_key}::row::{raw_id}"`), returning `true` when state changed.
    pub fn handle_action(&mut self, tree_key: &str, action: &str) -> bool {
        let Some(rest) = action
            .strip_prefix(tree_key)
            .and_then(|s| s.strip_prefix("::"))
        else {
            return false;
        };
        if let Some(id_str) = rest.strip_prefix("toggle::")
            && let Ok(raw) = id_str.parse::<u32>()
        {
            return self.toggle_expanded(TreeNodeId::new(raw));
        }
        if let Some(id_str) = rest.strip_prefix("row::")
            && let Ok(raw) = id_str.parse::<u32>()
        {
            return self.select(Some(TreeNodeId::new(raw)));
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use forge_ui_core::Modifiers;

    use super::*;

    #[test]
    fn tree_keyboard_traversal_and_cycle_prevention() -> Result<(), TreeViewError> {
        let mut tree = TreeViewState::new(240.0);
        let root = tree.add_root("workspace");
        let src = tree.add_child(root, "src")?;
        let main_rs = tree.add_child(src, "main.rs")?;

        // Cycle attempt: reparent root under its own descendant main_rs -> rejected!
        assert!(tree.reparent(root, Some(main_rs)).is_err());
        assert!(tree.reparent(src, Some(src)).is_err());
        tree.verify_acyclic()?;

        // Right expands root, Right descends to src, Right expands src, Right descends to main_rs.
        assert_eq!(tree.selected, Some(root));
        assert!(tree.handle_key(KeyEvent::Right(Modifiers::NONE)));
        assert!(tree.node(root).is_some_and(|n| n.expanded));
        assert!(tree.handle_key(KeyEvent::Right(Modifiers::NONE)));
        assert_eq!(tree.selected, Some(src));
        assert!(tree.handle_key(KeyEvent::Right(Modifiers::NONE)));
        assert!(tree.node(src).is_some_and(|n| n.expanded));
        assert!(tree.handle_key(KeyEvent::Right(Modifiers::NONE)));
        assert_eq!(tree.selected, Some(main_rs));

        // Left ascends to src, Left collapses src, Left ascends to root, Left collapses root.
        assert!(tree.handle_key(KeyEvent::Left(Modifiers::NONE)));
        assert_eq!(tree.selected, Some(src));
        assert!(tree.handle_key(KeyEvent::Left(Modifiers::NONE)));
        assert!(tree.node(src).is_some_and(|n| !n.expanded));
        assert!(tree.handle_key(KeyEvent::Left(Modifiers::NONE)));
        assert_eq!(tree.selected, Some(root));
        assert!(tree.handle_key(KeyEvent::Left(Modifiers::NONE)));
        assert!(tree.node(root).is_some_and(|n| !n.expanded));
        Ok(())
    }
}
