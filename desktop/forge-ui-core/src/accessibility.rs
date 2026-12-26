//! OS-independent accessibility tree model consumed by platform bridges such as
//! `forge-ui-accessibility` (Windows UI Automation).

use serde::{Deserialize, Serialize};

use crate::geometry::{Point, Rect};
use crate::layout::NodeId;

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
}

/// A single node in an OS-independent [`AccessibilityTree`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AccessibleNode {
    /// Stable layout node identifier.
    pub id: NodeId,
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
    /// Ordered child [`NodeId`]s in visual/semantic hierarchy order.
    pub children: Vec<NodeId>,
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

    /// Returns `true` when at least one node has the requested [`AccessibleRole`].
    pub fn has_role(&self, role: AccessibleRole) -> bool {
        self.nodes.iter().any(|node| node.role == role)
    }

    /// Returns the currently focused [`AccessibleNode`], if any.
    pub fn focused_node(&self) -> Option<&AccessibleNode> {
        self.nodes.iter().find(|node| node.focused)
    }

    /// Finds the parent [`NodeId`] of `child_id`, if any.
    pub fn parent_of(&self, child_id: NodeId) -> Option<NodeId> {
        self.nodes
            .iter()
            .find(|node| node.children.contains(&child_id))
            .map(|node| node.id)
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

    /// Verifies basic tree structural integrity: the root exists, every referenced child
    /// exists, and no node has negative dimensions.
    pub fn validate(&self) -> bool {
        if self.root_node().is_none() {
            return false;
        }
        for node in &self.nodes {
            if node.bounds.width < 0.0 || node.bounds.height < 0.0 {
                return false;
            }
            for &child_id in &node.children {
                if self.node(child_id).is_none() {
                    return false;
                }
            }
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accessibility_tree_lookup_validation_and_hit_test() {
        let root_id = NodeId::new(0);
        let btn_id = NodeId::new(1);
        let dialog_id = NodeId::new(2);

        let tree = AccessibilityTree::new(
            root_id,
            vec![
                AccessibleNode {
                    id: root_id,
                    role: AccessibleRole::Window,
                    name: String::from("FORGE Gallery"),
                    value: None,
                    bounds: Rect::new(0.0, 0.0, 800.0, 600.0),
                    enabled: true,
                    focused: false,
                    checked: None,
                    children: vec![btn_id, dialog_id],
                },
                AccessibleNode {
                    id: btn_id,
                    role: AccessibleRole::Button,
                    name: String::from("Increment"),
                    value: None,
                    bounds: Rect::new(20.0, 20.0, 120.0, 36.0),
                    enabled: true,
                    focused: true,
                    checked: None,
                    children: Vec::new(),
                },
                AccessibleNode {
                    id: dialog_id,
                    role: AccessibleRole::Dialog,
                    name: String::from("Confirm"),
                    value: None,
                    bounds: Rect::new(100.0, 100.0, 300.0, 200.0),
                    enabled: true,
                    focused: false,
                    checked: None,
                    children: Vec::new(),
                },
            ],
        );

        assert!(tree.validate());
        assert_eq!(tree.len(), 3);
        assert!(tree.has_role(AccessibleRole::Dialog));
        assert_eq!(tree.parent_of(btn_id), Some(root_id));
        assert_eq!(tree.focused_node().map(|n| n.id), Some(btn_id));
        assert_eq!(
            tree.hit_test(Point::new(40.0, 30.0)).map(|n| n.id),
            Some(btn_id)
        );
        assert_eq!(
            tree.hit_test(Point::new(150.0, 150.0)).map(|n| n.id),
            Some(dialog_id)
        );
        assert_eq!(
            tree.hit_test(Point::new(700.0, 500.0)).map(|n| n.id),
            Some(root_id)
        );
        assert!(tree.hit_test(Point::new(900.0, 700.0)).is_none());
    }
}
