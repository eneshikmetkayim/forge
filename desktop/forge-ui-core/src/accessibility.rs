//! OS-independent accessibility tree model consumed by platform bridges such as
//! `forge-ui-accessibility` (Windows UI Automation).

use std::collections::{HashMap, HashSet};

use forge_foundation::{ErrorCode, ForgeError, Result};
use serde::{Deserialize, Serialize};

use crate::geometry::{Point, Rect};
use crate::layout::NodeId;

/// Politeness level for assistive-technology live-region announcements (UIA `LiveSetting`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LiveRegion {
    /// No live-region announcements (`LiveSetting::Off`).
    #[default]
    Off,
    /// Announce updates politely when the assistive technology is idle (`LiveSetting::Polite`).
    Polite,
    /// Interrupt current speech immediately for critical alerts (`LiveSetting::Assertive`).
    Assertive,
}

/// Semantic accessibility control role exposed to assistive technologies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccessibleRole {
    /// Top-level application window container.
    Window,
    /// Structural container or card grouping related controls.
    Group,
    /// Interactive push button.
    Button,
    /// Read-only text label or heading.
    Text,
    /// Single-line editable text box.
    TextInput,
    /// Two-state check box control.
    CheckBox,
    /// Two-state toggle switch control.
    ToggleSwitch,
    /// Determinate progress indicator.
    ProgressBar,
    /// Scrollable viewport region.
    ScrollArea,
    /// Modal dialog surface.
    Dialog,
    /// List or virtualized list container exposing child `ListItem` fragments.
    List,
    /// Individual list item fragment within a [`Self::List`].
    ListItem,
    /// Navigation pane container (e.g., Fluent 2 `NavigationView` pane).
    Navigation,
    /// Selectable destination item within a [`Self::Navigation`] container.
    NavigationItem,
    /// Multi-column table or virtualized `DataGrid` container.
    Table,
    /// Sortable column header within a [`Self::Table`].
    ColumnHeader,
    /// Materialized data row within a [`Self::Table`].
    TableRow,
    /// Individual data cell within a [`Self::TableRow`].
    TableCell,
    /// Expandable single-selection dropdown (`ComboBox`).
    ComboBox,
    /// Live-region status banner or toast alert (`InfoBar` / `ToastHost`).
    Alert,
    /// Tab strip container (`TabView`).
    Tab,
    /// Individual selectable tab within a [`Self::Tab`] strip (`TabView`).
    TabItem,
    /// Hierarchical collapsible tree container (`TreeView`).
    Tree,
    /// Individual hierarchical node within a [`Self::Tree`] (`TreeView`).
    TreeItem,
    /// Top toolbar or menu bar container (`CommandBar`).
    MenuBar,
    /// Popup or overflow menu container (`MenuFlyout`).
    Menu,
    /// Actionable menu item within a [`Self::MenuBar`] or [`Self::Menu`].
    MenuItem,
    /// Floating tooltip surface (`Tooltip`).
    Tooltip,
    /// Interactive continuous or quantized range slider (`Slider`).
    Slider,
    /// Formatted numeric spin input (`NumberBox`).
    SpinButton,
    /// Draggable resizable split-pane divider thumb (`SplitPane`).
    Splitter,
    /// Collapsible disclosure container (`Expander` / `SettingsExpander`).
    Expander,
    /// Non-critical live-region status or counter badge (`InfoBadge`).
    Status,
    /// Interactive search input box (`CommandPalette` query box).
    SearchBox,
    /// Dedicated live-region notification container (`ToastHost`).
    LiveRegion,
    /// Virtualized multi-line syntax-highlighted code editor document (`CodeEditor`).
    CodeEditor,
}

/// A single node in an OS-independent [`AccessibilityTree`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AccessibleNode {
    /// Stable layout or synthetic fragment node identifier.
    pub id: NodeId,
    /// Parent node identifier (`None` for the tree root).
    pub parent: Option<NodeId>,
    /// Semantic control role.
    pub role: AccessibleRole,
    /// Human-readable accessible name (label, title, or placeholder).
    pub name: String,
    /// Optional textual value (e.g. current text box content, progress percentage, scroll state).
    pub value: Option<String>,
    /// Computed bounding rectangle in viewport DIP coordinates.
    pub bounds: Rect,
    /// Whether the control is enabled for interaction.
    pub enabled: bool,
    /// Whether the control currently holds keyboard focus.
    pub focused: bool,
    /// Optional binary toggle/check state (`CheckBox`, `ToggleSwitch`).
    pub checked: Option<bool>,
    /// Optional selection state (`ListItem`, `NavigationItem`, `TableRow`).
    pub selected: Option<bool>,
    /// Optional expand/collapse state (`ComboBox`, `Navigation` pane).
    #[serde(default)]
    pub expanded: Option<bool>,
    /// Live-region announcement politeness (`InfoBar`, `ToastHost`, `Alert`).
    #[serde(default)]
    pub live_region: LiveRegion,
    /// Optional 1-based position within a logical collection (`UIA PositionInSet`).
    pub position_in_set: Option<usize>,
    /// Optional total logical size of the enclosing collection (`UIA SizeOfSet`).
    pub size_of_set: Option<usize>,
    /// Optional 1-based logical row index for [`AccessibleRole::TableRow`] / [`AccessibleRole::TableCell`].
    #[serde(default)]
    pub row_index: Option<usize>,
    /// Optional 1-based logical column index for [`AccessibleRole::ColumnHeader`] / [`AccessibleRole::TableCell`].
    #[serde(default)]
    pub col_index: Option<usize>,
    /// Optional total logical row count for [`AccessibleRole::Table`].
    #[serde(default)]
    pub row_count: Option<usize>,
    /// Optional total logical column count for [`AccessibleRole::Table`].
    #[serde(default)]
    pub col_count: Option<usize>,
    /// Optional 1-based hierarchical depth/level for [`AccessibleRole::TreeItem`] (`UIA Level`).
    #[serde(default)]
    pub tree_level: Option<usize>,
    /// Optional minimum range value for [`AccessibleRole::ProgressBar`],
    /// [`AccessibleRole::Slider`], [`AccessibleRole::SpinButton`], or
    /// [`AccessibleRole::Splitter`] (`UIA RangeValue::Minimum`).
    #[serde(default)]
    pub range_min: Option<f64>,
    /// Optional maximum range value (`UIA RangeValue::Maximum`).
    #[serde(default)]
    pub range_max: Option<f64>,
    /// Optional current range value (`UIA RangeValue::Value`).
    #[serde(default)]
    pub range_value: Option<f64>,
    /// Optional small range step increment (`UIA RangeValue::SmallChange`).
    #[serde(default)]
    pub range_step: Option<f64>,
    /// Optional assistive help text / tooltip description (`UIA HelpText`).
    #[serde(default)]
    pub help_text: Option<String>,
    /// Ordered child [`NodeId`]s in visual/semantic hierarchy order.
    pub children: Vec<NodeId>,
}

impl AccessibleNode {
    /// Creates an enabled [`AccessibleNode`] with default optional metadata fields.
    pub fn new(id: NodeId, role: AccessibleRole, name: impl Into<String>, bounds: Rect) -> Self {
        Self {
            id,
            parent: None,
            role,
            name: name.into(),
            value: None,
            bounds,
            enabled: true,
            focused: false,
            checked: None,
            selected: None,
            expanded: None,
            live_region: LiveRegion::Off,
            position_in_set: None,
            size_of_set: None,
            row_index: None,
            col_index: None,
            row_count: None,
            col_count: None,
            tree_level: None,
            range_min: None,
            range_max: None,
            range_value: None,
            range_step: None,
            help_text: None,
            children: Vec::new(),
        }
    }
}

/// Complete retained accessibility snapshot synchronized with a rendered UI frame.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AccessibilityTree {
    /// Root node identifier (typically [`AccessibleRole::Window`]).
    pub root: NodeId,
    /// Flat list of all accessible nodes in the tree.
    pub nodes: Vec<AccessibleNode>,
}

impl AccessibilityTree {
    /// Creates an [`AccessibilityTree`] from a `root` identifier and list of `nodes`.
    pub const fn new(root: NodeId, nodes: Vec<AccessibleNode>) -> Self {
        Self { root, nodes }
    }

    /// Populates `parent` links on every node from each parent's `children` list, leaving
    /// the root's `parent` as `None`.
    pub fn link_parents(&mut self) {
        let mut parent_map: HashMap<NodeId, NodeId> = HashMap::with_capacity(self.nodes.len());
        for node in &self.nodes {
            for &child_id in &node.children {
                parent_map.insert(child_id, node.id);
            }
        }
        for node in &mut self.nodes {
            if node.id == self.root {
                node.parent = None;
            } else if let Some(&parent_id) = parent_map.get(&node.id) {
                node.parent = Some(parent_id);
            }
        }
    }

    /// Returns the total number of nodes in the accessibility tree.
    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    /// Returns `true` when the accessibility tree contains no nodes.
    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    /// Looks up a node by its [`NodeId`].
    pub fn node(&self, id: NodeId) -> Option<&AccessibleNode> {
        self.nodes.iter().find(|node| node.id == id)
    }

    /// Returns the root [`AccessibleNode`], if present.
    pub fn root_node(&self) -> Option<&AccessibleNode> {
        self.node(self.root)
    }

    /// Returns all nodes matching the requested [`AccessibleRole`].
    pub fn nodes_by_role(&self, role: AccessibleRole) -> Vec<&AccessibleNode> {
        self.nodes.iter().filter(|node| node.role == role).collect()
    }

    /// Returns all child-fragment nodes matching the requested [`AccessibleRole`].
    pub fn fragments_by_role(&self, role: AccessibleRole) -> Vec<&AccessibleNode> {
        self.nodes_by_role(role)
    }

    /// Returns `true` when at least one node has the requested [`AccessibleRole`].
    pub fn has_role(&self, role: AccessibleRole) -> bool {
        self.nodes.iter().any(|node| node.role == role)
    }

    /// Returns the currently focused [`AccessibleNode`], if any.
    pub fn focused_node(&self) -> Option<&AccessibleNode> {
        self.nodes.iter().find(|node| node.focused)
    }

    /// Returns the parent [`NodeId`] of `id`, using its explicit `parent` link or falling
    /// back to scanning parent `children` lists.
    pub fn parent_of(&self, id: NodeId) -> Option<NodeId> {
        if let Some(explicit) = self.node(id).and_then(|node| node.parent) {
            return Some(explicit);
        }
        self.nodes
            .iter()
            .find(|node| node.children.contains(&id))
            .map(|node| node.id)
    }

    /// Returns the first child [`NodeId`] of `id`, if it has at least one child.
    pub fn first_child(&self, id: NodeId) -> Option<NodeId> {
        self.node(id)?.children.first().copied()
    }

    /// Returns the last child [`NodeId`] of `id`, if it has at least one child.
    pub fn last_child(&self, id: NodeId) -> Option<NodeId> {
        self.node(id)?.children.last().copied()
    }

    /// Returns the next sibling [`NodeId`] immediately following `id` under its parent.
    pub fn next_sibling(&self, id: NodeId) -> Option<NodeId> {
        let parent_id = self.parent_of(id)?;
        let parent = self.node(parent_id)?;
        let pos = parent.children.iter().position(|&child| child == id)?;
        parent.children.get(pos + 1).copied()
    }

    /// Returns the previous sibling [`NodeId`] immediately preceding `id` under its parent.
    pub fn prev_sibling(&self, id: NodeId) -> Option<NodeId> {
        let parent_id = self.parent_of(id)?;
        let parent = self.node(parent_id)?;
        let pos = parent.children.iter().position(|&child| child == id)?;
        pos.checked_sub(1)
            .and_then(|prev| parent.children.get(prev).copied())
    }

    /// Finds the deepest accessible node containing `point`, preferring later siblings
    /// (such as modal dialogs rendered on top of underlying content).
    pub fn hit_test(&self, point: Point) -> Option<&AccessibleNode> {
        self.hit_test_subtree(self.root, point)
    }

    fn hit_test_subtree(&self, id: NodeId, point: Point) -> Option<&AccessibleNode> {
        let node = self.node(id)?;
        if !node.bounds.contains(point) {
            return None;
        }
        // Traverse children in reverse paint order so overlays/modals win hit tests.
        for &child_id in node.children.iter().rev() {
            if let Some(hit) = self.hit_test_subtree(child_id, point) {
                return Some(hit);
            }
        }
        Some(node)
    }

    /// Verifies complete structural integrity of the accessibility tree:
    /// - Unique `NodeId`s and a valid root node with `parent == None`.
    /// - Non-negative node bounds.
    /// - Strict parent <-> child link symmetry (`child.parent == Some(parent.id)` and
    ///   `parent.children.contains(&child.id)`).
    /// - Zero cycles and full reachability from `self.root`.
    /// - Valid 1-based `position_in_set <= size_of_set` metadata when present.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] with [`ErrorCode::INTERNAL_INVARIANT`] describing the first
    /// structural invariant violation discovered.
    pub fn verify_tree_integrity(&self) -> Result<()> {
        let by_id = self.index_and_validate_nodes()?;
        let root = by_id.get(&self.root).copied().ok_or_else(|| {
            ForgeError::new(
                ErrorCode::INTERNAL_INVARIANT,
                format!("accessibility root {} is missing", self.root),
            )
        })?;
        if root.parent.is_some() {
            return Err(ForgeError::new(
                ErrorCode::INTERNAL_INVARIANT,
                format!("accessibility root {} must not have a parent", self.root),
            ));
        }

        self.verify_parent_child_symmetry(&by_id)?;
        self.verify_acyclic_reachability(&by_id)
    }

    fn index_and_validate_nodes(&self) -> Result<HashMap<NodeId, &AccessibleNode>> {
        let mut by_id: HashMap<NodeId, &AccessibleNode> = HashMap::with_capacity(self.nodes.len());
        for node in &self.nodes {
            if by_id.insert(node.id, node).is_some() {
                return Err(ForgeError::new(
                    ErrorCode::INTERNAL_INVARIANT,
                    format!("duplicate accessibility node id {}", node.id),
                ));
            }
            if !node.bounds.x.is_finite()
                || !node.bounds.y.is_finite()
                || !node.bounds.width.is_finite()
                || !node.bounds.height.is_finite()
                || node.bounds.width < 0.0
                || node.bounds.height < 0.0
            {
                return Err(ForgeError::new(
                    ErrorCode::INTERNAL_INVARIANT,
                    format!("accessibility node {} has invalid bounds", node.id),
                ));
            }
            if let (Some(min), Some(max)) = (node.range_min, node.range_max)
                && (!min.is_finite() || !max.is_finite() || min > max)
            {
                return Err(ForgeError::new(
                    ErrorCode::INTERNAL_INVARIANT,
                    format!(
                        "accessibility node {} has invalid range [{min}, {max}]",
                        node.id
                    ),
                ));
            }
            if let (Some(pos), Some(size)) = (node.position_in_set, node.size_of_set)
                && (pos == 0 || pos > size)
            {
                return Err(ForgeError::new(
                    ErrorCode::INTERNAL_INVARIANT,
                    format!(
                        "accessibility node {} has invalid set position {pos} of {size}",
                        node.id
                    ),
                ));
            }
        }
        Ok(by_id)
    }

    fn verify_parent_child_symmetry(&self, by_id: &HashMap<NodeId, &AccessibleNode>) -> Result<()> {
        for node in &self.nodes {
            if node.id != self.root {
                let Some(parent_id) = node.parent else {
                    return Err(ForgeError::new(
                        ErrorCode::INTERNAL_INVARIANT,
                        format!("non-root accessibility node {} is missing parent", node.id),
                    ));
                };
                let Some(parent) = by_id.get(&parent_id) else {
                    return Err(ForgeError::new(
                        ErrorCode::INTERNAL_INVARIANT,
                        format!(
                            "accessibility node {} references missing parent {parent_id}",
                            node.id
                        ),
                    ));
                };
                if !parent.children.contains(&node.id) {
                    return Err(ForgeError::new(
                        ErrorCode::INTERNAL_INVARIANT,
                        format!(
                            "parent {parent_id} does not list child {} in children",
                            node.id
                        ),
                    ));
                }
            }

            let mut seen_children = HashSet::with_capacity(node.children.len());
            for &child_id in &node.children {
                if child_id == node.id {
                    return Err(ForgeError::new(
                        ErrorCode::INTERNAL_INVARIANT,
                        format!("accessibility node {} lists itself as a child", node.id),
                    ));
                }
                if !seen_children.insert(child_id) {
                    return Err(ForgeError::new(
                        ErrorCode::INTERNAL_INVARIANT,
                        format!(
                            "accessibility node {} lists duplicate child {child_id}",
                            node.id
                        ),
                    ));
                }
                let Some(child) = by_id.get(&child_id) else {
                    return Err(ForgeError::new(
                        ErrorCode::INTERNAL_INVARIANT,
                        format!(
                            "accessibility node {} references missing child {child_id}",
                            node.id
                        ),
                    ));
                };
                if child.parent != Some(node.id) {
                    return Err(ForgeError::new(
                        ErrorCode::INTERNAL_INVARIANT,
                        format!(
                            "asymmetric parent link: node {} has child {child_id} whose parent is {:?}",
                            node.id, child.parent
                        ),
                    ));
                }
            }
        }
        Ok(())
    }

    fn verify_acyclic_reachability(&self, by_id: &HashMap<NodeId, &AccessibleNode>) -> Result<()> {
        let mut visited = HashSet::with_capacity(self.nodes.len());
        let mut stack = vec![self.root];
        while let Some(current) = stack.pop() {
            if !visited.insert(current) {
                return Err(ForgeError::new(
                    ErrorCode::INTERNAL_INVARIANT,
                    format!("cycle or shared child detected at node {current}"),
                ));
            }
            if let Some(node) = by_id.get(&current) {
                for &child_id in &node.children {
                    stack.push(child_id);
                }
            }
        }

        if visited.len() != self.nodes.len() {
            return Err(ForgeError::new(
                ErrorCode::INTERNAL_INVARIANT,
                format!(
                    "disconnected cycle or unreachable nodes: visited {} of {} nodes",
                    visited.len(),
                    self.nodes.len()
                ),
            ));
        }
        Ok(())
    }

    /// Returns `true` when [`Self::verify_tree_integrity`] succeeds.
    pub fn validate(&self) -> bool {
        self.verify_tree_integrity().is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_node(
        id: NodeId,
        parent: Option<NodeId>,
        role: AccessibleRole,
        name: &str,
        bounds: Rect,
        children: Vec<NodeId>,
    ) -> AccessibleNode {
        let mut node = AccessibleNode::new(id, role, name, bounds);
        node.parent = parent;
        node.children = children;
        node
    }

    #[test]
    fn accessibility_tree_navigation_integrity_and_hit_test() -> Result<()> {
        let root_id = NodeId::new(0);
        let btn_id = NodeId::new(1);
        let list_id = NodeId::new(2);
        let item_a = NodeId::new(3);
        let item_b = NodeId::new(4);
        let dialog_id = NodeId::new(5);

        let mut btn = make_node(
            btn_id,
            Some(root_id),
            AccessibleRole::Button,
            "Increment",
            Rect::new(20.0, 20.0, 120.0, 36.0),
            Vec::new(),
        );
        btn.focused = true;

        let mut row_a = make_node(
            item_a,
            Some(list_id),
            AccessibleRole::ListItem,
            "Row #12,500",
            Rect::new(20.0, 70.0, 300.0, 32.0),
            Vec::new(),
        );
        row_a.selected = Some(false);
        row_a.position_in_set = Some(12_500);
        row_a.size_of_set = Some(25_000);

        let mut row_b = make_node(
            item_b,
            Some(list_id),
            AccessibleRole::ListItem,
            "Row #12,501",
            Rect::new(20.0, 102.0, 300.0, 32.0),
            Vec::new(),
        );
        row_b.selected = Some(true);
        row_b.position_in_set = Some(12_501);
        row_b.size_of_set = Some(25_000);

        let tree = AccessibilityTree::new(
            root_id,
            vec![
                make_node(
                    root_id,
                    None,
                    AccessibleRole::Window,
                    "FORGE Gallery",
                    Rect::new(0.0, 0.0, 800.0, 600.0),
                    vec![btn_id, list_id, dialog_id],
                ),
                btn,
                make_node(
                    list_id,
                    Some(root_id),
                    AccessibleRole::List,
                    "Virtual List",
                    Rect::new(20.0, 70.0, 300.0, 120.0),
                    vec![item_a, item_b],
                ),
                row_a,
                row_b,
                make_node(
                    dialog_id,
                    Some(root_id),
                    AccessibleRole::Dialog,
                    "Confirm",
                    Rect::new(100.0, 100.0, 300.0, 200.0),
                    Vec::new(),
                ),
            ],
        );

        tree.verify_tree_integrity()?;
        assert!(tree.validate());
        assert_eq!(tree.len(), 6);
        assert!(tree.has_role(AccessibleRole::List));
        assert_eq!(tree.fragments_by_role(AccessibleRole::ListItem).len(), 2);

        // Tree navigation helpers.
        assert_eq!(tree.parent_of(root_id), None);
        assert_eq!(tree.parent_of(item_b), Some(list_id));
        assert_eq!(tree.first_child(list_id), Some(item_a));
        assert_eq!(tree.last_child(list_id), Some(item_b));
        assert_eq!(tree.next_sibling(item_a), Some(item_b));
        assert_eq!(tree.next_sibling(item_b), None);
        assert_eq!(tree.prev_sibling(item_b), Some(item_a));
        assert_eq!(tree.prev_sibling(item_a), None);

        assert_eq!(tree.focused_node().map(|n| n.id), Some(btn_id));
        assert_eq!(
            tree.hit_test(Point::new(40.0, 30.0)).map(|n| n.id),
            Some(btn_id)
        );
        assert_eq!(
            tree.hit_test(Point::new(150.0, 150.0)).map(|n| n.id),
            Some(dialog_id)
        );
        assert!(tree.hit_test(Point::new(900.0, 700.0)).is_none());
        Ok(())
    }

    #[test]
    fn verify_tree_integrity_rejects_asymmetry_and_cycles() {
        let root_id = NodeId::new(0);
        let a_id = NodeId::new(1);
        let b_id = NodeId::new(2);

        // Broken parent symmetry.
        let asymmetric = AccessibilityTree::new(
            root_id,
            vec![
                make_node(
                    root_id,
                    None,
                    AccessibleRole::Window,
                    "Root",
                    Rect::new(0.0, 0.0, 100.0, 100.0),
                    vec![a_id],
                ),
                make_node(
                    a_id,
                    None,
                    AccessibleRole::Button,
                    "Orphan",
                    Rect::new(0.0, 0.0, 50.0, 20.0),
                    Vec::new(),
                ),
            ],
        );
        assert!(asymmetric.verify_tree_integrity().is_err());

        // Cycle between disconnected pair a <-> b.
        let cyclic = AccessibilityTree::new(
            root_id,
            vec![
                make_node(
                    root_id,
                    None,
                    AccessibleRole::Window,
                    "Root",
                    Rect::new(0.0, 0.0, 100.0, 100.0),
                    Vec::new(),
                ),
                make_node(
                    a_id,
                    Some(b_id),
                    AccessibleRole::Group,
                    "A",
                    Rect::new(0.0, 0.0, 10.0, 10.0),
                    vec![b_id],
                ),
                make_node(
                    b_id,
                    Some(a_id),
                    AccessibleRole::Group,
                    "B",
                    Rect::new(0.0, 0.0, 10.0, 10.0),
                    vec![a_id],
                ),
            ],
        );
        assert!(cyclic.verify_tree_integrity().is_err());
    }
}
