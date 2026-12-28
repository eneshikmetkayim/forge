//! Live accessibility session tracking focus, value, toggle, and modal dialog changes
//! and producing Windows UI Automation snapshots.

use forge_foundation::{ErrorCode, ForgeError, Result};
use forge_ui_core::{AccessibilityTree, AccessibleNode, AccessibleRole, LiveRegion, NodeId};
use forge_windows::{
    UiaControlKind, UiaFragmentRecord, UiaSnapshot, uia_clients_are_listening, uia_control_type_id,
};
use serde::{Deserialize, Serialize};

/// Maps an OS-independent [`AccessibleRole`] to its Windows UI Automation [`UiaControlKind`].
pub const fn role_to_uia_control_kind(role: AccessibleRole) -> UiaControlKind {
    match role {
        AccessibleRole::Window => UiaControlKind::Window,
        AccessibleRole::Group
        | AccessibleRole::Navigation
        | AccessibleRole::Alert
        | AccessibleRole::MenuBar
        | AccessibleRole::Expander
        | AccessibleRole::LiveRegion => UiaControlKind::Group,
        AccessibleRole::Button
        | AccessibleRole::ColumnHeader
        | AccessibleRole::ComboBox
        | AccessibleRole::Splitter => UiaControlKind::Button,
        AccessibleRole::Text
        | AccessibleRole::TableCell
        | AccessibleRole::Tooltip
        | AccessibleRole::Status => UiaControlKind::Text,
        AccessibleRole::TextInput
        | AccessibleRole::SpinButton
        | AccessibleRole::SearchBox
        | AccessibleRole::CodeEditor => UiaControlKind::Edit,
        AccessibleRole::CheckBox => UiaControlKind::CheckBox,
        AccessibleRole::ToggleSwitch => UiaControlKind::ToggleSwitch,
        AccessibleRole::ProgressBar | AccessibleRole::Slider => UiaControlKind::ProgressBar,
        AccessibleRole::ScrollArea => UiaControlKind::ScrollArea,
        AccessibleRole::Dialog => UiaControlKind::Dialog,
        AccessibleRole::List
        | AccessibleRole::Table
        | AccessibleRole::Tab
        | AccessibleRole::Tree
        | AccessibleRole::Menu => UiaControlKind::List,
        AccessibleRole::ListItem
        | AccessibleRole::NavigationItem
        | AccessibleRole::TableRow
        | AccessibleRole::TabItem
        | AccessibleRole::TreeItem
        | AccessibleRole::MenuItem => UiaControlKind::ListItem,
    }
}

/// Maps an OS-independent [`AccessibleRole`] to its native Windows `UIA_*ControlTypeId` value.
pub const fn role_to_uia_control_type_id(role: AccessibleRole) -> i32 {
    match role {
        AccessibleRole::ComboBox => 50003,     // UIA_ComboBoxControlTypeId
        AccessibleRole::Menu => 50009,         // UIA_MenuControlTypeId
        AccessibleRole::MenuBar => 50010,      // UIA_MenuBarControlTypeId
        AccessibleRole::MenuItem => 50011,     // UIA_MenuItemControlTypeId
        AccessibleRole::Tab => 50018,          // UIA_TabControlTypeId
        AccessibleRole::TabItem => 50019,      // UIA_TabItemControlTypeId
        AccessibleRole::Tooltip => 50022,      // UIA_ToolTipControlTypeId
        AccessibleRole::Tree => 50023,         // UIA_TreeControlTypeId
        AccessibleRole::TreeItem => 50024,     // UIA_TreeItemControlTypeId
        AccessibleRole::Table => 50028,        // UIA_DataGridControlTypeId
        AccessibleRole::TableRow => 50029,     // UIA_DataItemControlTypeId
        AccessibleRole::ColumnHeader => 50035, // UIA_HeaderItemControlTypeId
        AccessibleRole::TableCell | AccessibleRole::Status => 50020, // UIA_TextControlTypeId
        AccessibleRole::Navigation => 50033,   // UIA_PaneControlTypeId
        AccessibleRole::NavigationItem => 50007, // UIA_ListItemControlTypeId
        AccessibleRole::Alert | AccessibleRole::Expander | AccessibleRole::LiveRegion => 50026, // UIA_GroupControlTypeId
        AccessibleRole::SearchBox => 50004, // UIA_EditControlTypeId
        AccessibleRole::CodeEditor => 50030, // UIA_DocumentControlTypeId
        AccessibleRole::Slider => 50015,    // UIA_SliderControlTypeId
        AccessibleRole::SpinButton => 50016, // UIA_SpinnerControlTypeId
        AccessibleRole::Splitter => 50027,  // UIA_ThumbControlTypeId
        _ => uia_control_type_id(role_to_uia_control_kind(role)),
    }
}

/// Live accessibility change announcement emitted by [`AccessibilitySession::update_tree`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AccessibilityEvent {
    /// Keyboard focus moved to another node or was cleared.
    FocusChanged {
        /// Newly focused node identifier, if any.
        node_id: Option<NodeId>,
        /// Role of the newly focused node, if any.
        role: Option<AccessibleRole>,
        /// Accessible name of the newly focused node, if any.
        name: Option<String>,
    },
    /// A control's textual value changed (e.g., `TextInput`, `ProgressBar`, `ScrollArea`).
    ValueChanged {
        /// Node identifier whose value changed.
        node_id: NodeId,
        /// Accessible name of the node.
        name: String,
        /// Updated textual value.
        value: Option<String>,
    },
    /// A binary toggle or checkbox control changed its checked state.
    CheckedChanged {
        /// Node identifier whose checked state changed.
        node_id: NodeId,
        /// Role (`CheckBox` or `ToggleSwitch`).
        role: AccessibleRole,
        /// Accessible name of the control.
        name: String,
        /// New checked state.
        checked: bool,
    },
    /// A modal [`AccessibleRole::Dialog`] became active.
    DialogOpened {
        /// Dialog node identifier.
        node_id: NodeId,
        /// Dialog title/name.
        name: String,
    },
    /// A previously active [`AccessibleRole::Dialog`] was dismissed.
    DialogClosed {
        /// Previously active dialog title/name.
        name: String,
    },
    /// Selection changed on a [`AccessibleRole::ListItem`], [`AccessibleRole::NavigationItem`],
    /// or [`AccessibleRole::TableRow`] fragment.
    SelectionChanged {
        /// Selected item node identifier.
        node_id: NodeId,
        /// Accessible name of the selected item.
        name: String,
        /// 1-based position within the logical list, if known.
        position_in_set: Option<usize>,
        /// Total logical size of the list, if known.
        size_of_set: Option<usize>,
    },
    /// Expand/collapse state changed on a [`AccessibleRole::ComboBox`] or
    /// [`AccessibleRole::Navigation`] control.
    ExpandedChanged {
        /// Node identifier whose expand/collapse state changed.
        node_id: NodeId,
        /// Semantic role (`ComboBox` or `Navigation`).
        role: AccessibleRole,
        /// Accessible name of the control.
        name: String,
        /// New expanded state (`true` = Expanded, `false` = Collapsed).
        expanded: bool,
    },
    /// A live-region [`AccessibleRole::Alert`] (`InfoBar` or `ToastHost` entry) appeared or updated.
    LiveRegionAnnouncement {
        /// Alert node identifier.
        node_id: NodeId,
        /// Alert heading/name.
        name: String,
        /// Optional alert message payload.
        message: Option<String>,
        /// Live-region politeness (`Polite` or `Assertive`).
        live_region: LiveRegion,
    },
}

/// Deterministic inspection and validation summary of the active [`AccessibilityTree`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessibilityReport {
    /// Total number of nodes in the accessibility tree.
    pub node_count: usize,
    /// `true` when the tree passes structural validation and has no invalid interactive nodes.
    pub valid: bool,
    /// Distinct [`AccessibleRole`]s present in the tree.
    pub roles_present: Vec<AccessibleRole>,
    /// Currently focused node identifier, if any.
    pub focused_node: Option<NodeId>,
    /// Interactive nodes whose computed bounding rectangle is empty (`width <= 0 || height <= 0`).
    pub empty_bounds_nodes: Vec<NodeId>,
    /// Interactive nodes missing a non-empty accessible `name`.
    pub unnamed_interactive_nodes: Vec<NodeId>,
}

impl AccessibilityReport {
    /// Returns `true` if `role` is present in the inspected tree.
    pub fn has_role(&self, role: AccessibleRole) -> bool {
        self.roles_present.contains(&role)
    }
}

/// Stateful accessibility bridge managing the latest [`AccessibilityTree`], live change
/// announcements, and Windows UI Automation [`UiaSnapshot`] generation.
#[derive(Debug, Clone)]
pub struct AccessibilitySession {
    window_title: String,
    tree: Option<AccessibilityTree>,
    announcements: Vec<AccessibilityEvent>,
    update_count: u64,
}

impl AccessibilitySession {
    /// Creates a new [`AccessibilitySession`] for a window titled `window_title`.
    pub fn new(window_title: impl Into<String>) -> Self {
        Self {
            window_title: window_title.into(),
            tree: None,
            announcements: Vec::new(),
            update_count: 0,
        }
    }

    /// Returns the window title associated with this accessibility session.
    pub fn window_title(&self) -> &str {
        &self.window_title
    }

    /// Returns the latest synchronized [`AccessibilityTree`], if any frame has been published.
    pub const fn tree(&self) -> Option<&AccessibilityTree> {
        self.tree.as_ref()
    }

    /// Returns the number of nodes in the latest [`AccessibilityTree`] (`0` if none yet).
    pub fn node_count(&self) -> usize {
        self.tree.as_ref().map_or(0, AccessibilityTree::len)
    }

    /// Returns the total number of tree updates applied to this session.
    pub const fn update_count(&self) -> u64 {
        self.update_count
    }

    /// Returns the parent [`NodeId`] of `id` in the active tree, if any.
    pub fn parent_of(&self, id: NodeId) -> Option<NodeId> {
        self.tree.as_ref()?.parent_of(id)
    }

    /// Returns the first child [`NodeId`] of `id` in the active tree, if any.
    pub fn first_child(&self, id: NodeId) -> Option<NodeId> {
        self.tree.as_ref()?.first_child(id)
    }

    /// Returns the last child [`NodeId`] of `id` in the active tree, if any.
    pub fn last_child(&self, id: NodeId) -> Option<NodeId> {
        self.tree.as_ref()?.last_child(id)
    }

    /// Returns the next sibling [`NodeId`] of `id` in the active tree, if any.
    pub fn next_sibling(&self, id: NodeId) -> Option<NodeId> {
        self.tree.as_ref()?.next_sibling(id)
    }

    /// Returns the previous sibling [`NodeId`] of `id` in the active tree, if any.
    pub fn prev_sibling(&self, id: NodeId) -> Option<NodeId> {
        self.tree.as_ref()?.prev_sibling(id)
    }

    /// Returns all materialized child fragments matching `role` in the active tree.
    pub fn fragments_by_role(&self, role: AccessibleRole) -> Vec<&AccessibleNode> {
        self.tree
            .as_ref()
            .map_or_default(|tree| tree.fragments_by_role(role))
    }

    /// Verifies parent<->child symmetry, acyclicity, and set-position invariants on the
    /// active [`AccessibilityTree`].
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] with [`ErrorCode::INTERNAL_INVARIANT`] if no tree has been
    /// published yet or if structural validation fails.
    pub fn verify_tree_integrity(&self) -> Result<()> {
        let tree = self.tree.as_ref().ok_or_else(|| {
            ForgeError::new(
                ErrorCode::INTERNAL_INVARIANT,
                "accessibility session has no published tree",
            )
        })?;
        tree.verify_tree_integrity()
    }

    /// Returns all accumulated [`AccessibilityEvent`] announcements.
    pub fn announcements(&self) -> &[AccessibilityEvent] {
        &self.announcements
    }

    /// Drains and returns all accumulated [`AccessibilityEvent`] announcements.
    pub fn take_announcements(&mut self) -> Vec<AccessibilityEvent> {
        core::mem::take(&mut self.announcements)
    }

    /// Queries Windows UI Automation (`UiaClientsAreListening`) to check whether any
    /// assistive-technology client is currently attached.
    pub fn uia_clients_listening() -> bool {
        uia_clients_are_listening()
    }

    /// Replaces the active [`AccessibilityTree`], diffs it against the prior snapshot to
    /// emit live [`AccessibilityEvent`] announcements, and returns the newly emitted events.
    pub fn update_tree(&mut self, next_tree: AccessibilityTree) -> Vec<AccessibilityEvent> {
        let mut emitted = Vec::new();
        if let Some(prev) = &self.tree {
            diff_trees(prev, &next_tree, &mut emitted);
        } else if let Some(focused) = next_tree.focused_node() {
            emitted.push(AccessibilityEvent::FocusChanged {
                node_id: Some(focused.id),
                role: Some(focused.role),
                name: Some(focused.name.clone()),
            });
        }

        self.announcements.extend(emitted.iter().cloned());
        self.tree = Some(next_tree);
        self.update_count = self.update_count.saturating_add(1);
        emitted
    }

    /// Produces a [`UiaSnapshot`] suitable for publishing to `forge-windows` / `forge-win32`'s
    /// `WM_GETOBJECT` UIA COM provider, including materialized child-fragment hierarchy
    /// records, parent links, and set-position metadata.
    pub fn to_uia_snapshot(&self) -> UiaSnapshot {
        let Some(tree) = &self.tree else {
            return UiaSnapshot::new(&self.window_title);
        };
        let focused = tree.focused_node();
        let fragments: Vec<UiaFragmentRecord> = tree
            .nodes
            .iter()
            .map(|node| UiaFragmentRecord {
                node_id: node.id.raw(),
                parent_id: node.parent.map(NodeId::raw),
                kind: role_to_uia_control_kind(node.role),
                name: node.name.clone(),
                selected: node.selected,
                position_in_set: node.position_in_set,
                size_of_set: node.size_of_set,
                child_count: node.children.len(),
            })
            .collect();
        let child_fragment_count = tree
            .nodes
            .iter()
            .filter(|node| node.id != tree.root)
            .count();

        UiaSnapshot {
            window_name: self.window_title.clone(),
            focused_name: focused.map(|node| node.name.clone()),
            focused_kind: focused.map(|node| role_to_uia_control_kind(node.role)),
            focused_value: focused.and_then(|node| node.value.clone()),
            focused_position_in_set: focused.and_then(|node| node.position_in_set),
            focused_size_of_set: focused.and_then(|node| node.size_of_set),
            node_count: tree.len(),
            child_fragment_count,
            fragments,
            enabled: tree.root_node().is_none_or(|root| root.enabled),
        }
    }

    /// Runs deterministic accessibility validation against the latest [`AccessibilityTree`].
    pub fn inspect(&self) -> AccessibilityReport {
        let Some(tree) = &self.tree else {
            return AccessibilityReport {
                node_count: 0,
                valid: false,
                roles_present: Vec::new(),
                focused_node: None,
                empty_bounds_nodes: Vec::new(),
                unnamed_interactive_nodes: Vec::new(),
            };
        };

        let mut roles_present = Vec::new();
        let mut empty_bounds_nodes = Vec::new();
        let mut unnamed_interactive_nodes = Vec::new();

        for node in &tree.nodes {
            if !roles_present.contains(&node.role) {
                roles_present.push(node.role);
            }
            if is_interactive_role(node.role) {
                if node.bounds.is_empty() {
                    empty_bounds_nodes.push(node.id);
                }
                if node.name.trim().is_empty() {
                    unnamed_interactive_nodes.push(node.id);
                }
            }
        }

        let valid = tree.validate()
            && empty_bounds_nodes.is_empty()
            && unnamed_interactive_nodes.is_empty();

        AccessibilityReport {
            node_count: tree.len(),
            valid,
            roles_present,
            focused_node: tree.focused_node().map(|node| node.id),
            empty_bounds_nodes,
            unnamed_interactive_nodes,
        }
    }
}

const fn is_interactive_role(role: AccessibleRole) -> bool {
    matches!(
        role,
        AccessibleRole::Button
            | AccessibleRole::TextInput
            | AccessibleRole::CheckBox
            | AccessibleRole::ToggleSwitch
            | AccessibleRole::Dialog
            | AccessibleRole::List
            | AccessibleRole::ListItem
            | AccessibleRole::NavigationItem
            | AccessibleRole::Table
            | AccessibleRole::ColumnHeader
            | AccessibleRole::TableRow
            | AccessibleRole::ComboBox
            | AccessibleRole::Alert
            | AccessibleRole::Tab
            | AccessibleRole::TabItem
            | AccessibleRole::Tree
            | AccessibleRole::TreeItem
            | AccessibleRole::MenuBar
            | AccessibleRole::Menu
            | AccessibleRole::MenuItem
            | AccessibleRole::Slider
            | AccessibleRole::SpinButton
            | AccessibleRole::Splitter
            | AccessibleRole::Expander
            | AccessibleRole::SearchBox
            | AccessibleRole::CodeEditor
    )
}

fn diff_trees(
    prev: &AccessibilityTree,
    next: &AccessibilityTree,
    out: &mut Vec<AccessibilityEvent>,
) {
    diff_focus(prev, next, out);
    for next_node in &next.nodes {
        if let Some(prev_node) = find_matching_node(prev, next_node) {
            diff_matched_node(prev_node, next_node, out);
        } else {
            diff_added_node(next_node, out);
        }
    }
    diff_dialogs(prev, next, out);
}

fn diff_focus(
    prev: &AccessibilityTree,
    next: &AccessibilityTree,
    out: &mut Vec<AccessibilityEvent>,
) {
    let prev_focus = prev.focused_node();
    let next_focus = next.focused_node();
    let focus_changed = match (prev_focus, next_focus) {
        (None, None) => false,
        (Some(a), Some(b)) => a.id != b.id || a.name != b.name || a.role != b.role,
        _ => true,
    };
    if focus_changed {
        out.push(AccessibilityEvent::FocusChanged {
            node_id: next_focus.map(|n| n.id),
            role: next_focus.map(|n| n.role),
            name: next_focus.map(|n| n.name.clone()),
        });
    }
}

fn diff_matched_node(
    prev_node: &AccessibleNode,
    next_node: &AccessibleNode,
    out: &mut Vec<AccessibilityEvent>,
) {
    if prev_node.checked != next_node.checked
        && let Some(checked) = next_node.checked
    {
        out.push(AccessibilityEvent::CheckedChanged {
            node_id: next_node.id,
            role: next_node.role,
            name: next_node.name.clone(),
            checked,
        });
    }
    let value_changed = prev_node.value != next_node.value
        || (matches!(
            next_node.role,
            AccessibleRole::Slider | AccessibleRole::SpinButton | AccessibleRole::Splitter
        ) && prev_node.range_value != next_node.range_value);
    if value_changed
        && matches!(
            next_node.role,
            AccessibleRole::TextInput
                | AccessibleRole::SearchBox
                | AccessibleRole::CodeEditor
                | AccessibleRole::ProgressBar
                | AccessibleRole::ComboBox
                | AccessibleRole::Slider
                | AccessibleRole::SpinButton
                | AccessibleRole::Splitter
        )
    {
        out.push(AccessibilityEvent::ValueChanged {
            node_id: next_node.id,
            name: next_node.name.clone(),
            value: next_node
                .value
                .clone()
                .or_else(|| next_node.range_value.map(|v| format!("{v}"))),
        });
    }
    if prev_node.expanded != next_node.expanded
        && let Some(expanded) = next_node.expanded
    {
        out.push(AccessibilityEvent::ExpandedChanged {
            node_id: next_node.id,
            role: next_node.role,
            name: next_node.name.clone(),
            expanded,
        });
    }
    if prev_node.selected != next_node.selected && next_node.selected == Some(true) {
        out.push(AccessibilityEvent::SelectionChanged {
            node_id: next_node.id,
            name: next_node.name.clone(),
            position_in_set: next_node.position_in_set,
            size_of_set: next_node.size_of_set,
        });
    }
    if matches!(
        next_node.role,
        AccessibleRole::Alert | AccessibleRole::Status | AccessibleRole::LiveRegion
    ) && next_node.live_region != LiveRegion::Off
        && (prev_node.value != next_node.value || prev_node.name != next_node.name)
    {
        out.push(AccessibilityEvent::LiveRegionAnnouncement {
            node_id: next_node.id,
            name: next_node.name.clone(),
            message: next_node.value.clone(),
            live_region: next_node.live_region,
        });
    }
}

fn diff_added_node(next_node: &AccessibleNode, out: &mut Vec<AccessibilityEvent>) {
    if matches!(
        next_node.role,
        AccessibleRole::ListItem
            | AccessibleRole::NavigationItem
            | AccessibleRole::TableRow
            | AccessibleRole::TabItem
            | AccessibleRole::TreeItem
            | AccessibleRole::MenuItem
    ) && next_node.selected == Some(true)
    {
        out.push(AccessibilityEvent::SelectionChanged {
            node_id: next_node.id,
            name: next_node.name.clone(),
            position_in_set: next_node.position_in_set,
            size_of_set: next_node.size_of_set,
        });
    }
    if matches!(
        next_node.role,
        AccessibleRole::Alert | AccessibleRole::Status | AccessibleRole::LiveRegion
    ) && next_node.live_region != LiveRegion::Off
    {
        out.push(AccessibilityEvent::LiveRegionAnnouncement {
            node_id: next_node.id,
            name: next_node.name.clone(),
            message: next_node.value.clone(),
            live_region: next_node.live_region,
        });
    }
}

fn diff_dialogs(
    prev: &AccessibilityTree,
    next: &AccessibilityTree,
    out: &mut Vec<AccessibilityEvent>,
) {
    let prev_dialogs = prev.nodes_by_role(AccessibleRole::Dialog);
    let next_dialogs = next.nodes_by_role(AccessibleRole::Dialog);
    for dialog in &next_dialogs {
        if !prev_dialogs.iter().any(|old| old.name == dialog.name) {
            out.push(AccessibilityEvent::DialogOpened {
                node_id: dialog.id,
                name: dialog.name.clone(),
            });
        }
    }
    for old_dialog in &prev_dialogs {
        if !next_dialogs.iter().any(|cur| cur.name == old_dialog.name) {
            out.push(AccessibilityEvent::DialogClosed {
                name: old_dialog.name.clone(),
            });
        }
    }
}

fn find_matching_node<'a>(
    tree: &'a AccessibilityTree,
    target: &AccessibleNode,
) -> Option<&'a AccessibleNode> {
    if let Some(by_id) = tree.node(target.id)
        && by_id.role == target.role
        && by_id.name == target.name
    {
        return Some(by_id);
    }
    tree.nodes
        .iter()
        .find(|candidate| candidate.role == target.role && candidate.name == target.name)
}

#[cfg(test)]
mod tests {
    use forge_ui_core::Rect;

    use super::*;

    fn sample_tree(
        focused_input: bool,
        text_value: &str,
        checked: bool,
        with_dialog: bool,
    ) -> AccessibilityTree {
        let root_id = NodeId::new(0);
        let input_id = NodeId::new(1);
        let check_id = NodeId::new(2);
        let dialog_id = NodeId::new(3);

        let mut children = vec![input_id, check_id];
        if with_dialog {
            children.push(dialog_id);
        }

        let mut root_node = AccessibleNode::new(
            root_id,
            AccessibleRole::Window,
            "FORGE Gallery",
            Rect::new(0.0, 0.0, 960.0, 700.0),
        );
        root_node.children = children;

        let mut input_node = AccessibleNode::new(
            input_id,
            AccessibleRole::TextInput,
            "Message",
            Rect::new(24.0, 80.0, 320.0, 36.0),
        );
        input_node.parent = Some(root_id);
        input_node.value = Some(text_value.to_owned());
        input_node.focused = focused_input;

        let mut check_node = AccessibleNode::new(
            check_id,
            AccessibleRole::CheckBox,
            "Show Banner",
            Rect::new(24.0, 130.0, 160.0, 30.0),
        );
        check_node.parent = Some(root_id);
        check_node.checked = Some(checked);

        let mut nodes = vec![root_node, input_node, check_node];

        if with_dialog {
            let mut dlg = AccessibleNode::new(
                dialog_id,
                AccessibleRole::Dialog,
                "Confirm",
                Rect::new(240.0, 200.0, 420.0, 200.0),
            );
            dlg.parent = Some(root_id);
            dlg.value = Some(String::from("Save changes?"));
            nodes.push(dlg);
        }

        AccessibilityTree::new(root_id, nodes)
    }

    #[test]
    fn session_tracks_focus_value_toggle_and_dialog_announcements() {
        let mut session = AccessibilitySession::new("FORGE Gallery");

        // Initial snapshot.
        let init_events = session.update_tree(sample_tree(false, "", false, false));
        assert_eq!(init_events, Vec::new());
        let report = session.inspect();
        assert!(report.valid);
        assert_eq!(report.node_count, 3);
        assert!(report.has_role(AccessibleRole::TextInput));
        assert!(report.has_role(AccessibleRole::CheckBox));

        // Focus text input, enter text, toggle checkbox, and open modal dialog.
        let events = session.update_tree(sample_tree(true, "FORGE 9B", true, true));
        assert!(events.iter().any(|ev| matches!(
            ev,
            AccessibilityEvent::FocusChanged {
                role: Some(AccessibleRole::TextInput),
                ..
            }
        )));
        assert!(events.iter().any(|ev| matches!(
            ev,
            AccessibilityEvent::ValueChanged { value: Some(v), .. } if v == "FORGE 9B"
        )));
        assert!(events.iter().any(|ev| matches!(
            ev,
            AccessibilityEvent::CheckedChanged {
                role: AccessibleRole::CheckBox,
                checked: true,
                ..
            }
        )));
        assert!(events.iter().any(|ev| matches!(
            ev,
            AccessibilityEvent::DialogOpened { name, .. } if name == "Confirm"
        )));

        // UIA snapshot reflects live focus and node count.
        let snap = session.to_uia_snapshot();
        assert_eq!(snap.window_name, "FORGE Gallery");
        assert_eq!(snap.focused_name.as_deref(), Some("Message"));
        assert_eq!(snap.focused_kind, Some(UiaControlKind::Edit));
        assert_eq!(snap.focused_value.as_deref(), Some("FORGE 9B"));
        assert_eq!(snap.node_count, 4);
        assert_eq!(snap.child_fragment_count, 3);
        assert_eq!(snap.fragments.len(), 4);
        assert!(session.verify_tree_integrity().is_ok());
        assert_eq!(session.parent_of(NodeId::new(1)), Some(NodeId::new(0)));
        assert_eq!(session.first_child(NodeId::new(0)), Some(NodeId::new(1)));
        assert_eq!(session.last_child(NodeId::new(0)), Some(NodeId::new(3)));
        assert_eq!(session.next_sibling(NodeId::new(1)), Some(NodeId::new(2)));
        assert_eq!(session.prev_sibling(NodeId::new(2)), Some(NodeId::new(1)));

        // Close dialog -> DialogClosed emitted.
        let close_events = session.update_tree(sample_tree(true, "FORGE 9B", true, false));
        assert!(close_events.iter().any(|ev| matches!(
            ev,
            AccessibilityEvent::DialogClosed { name } if name == "Confirm"
        )));
    }

    #[test]
    fn role_to_uia_control_type_id_mapping_is_valid() {
        assert_eq!(role_to_uia_control_type_id(AccessibleRole::Button), 50000);
        assert_eq!(role_to_uia_control_type_id(AccessibleRole::CheckBox), 50002);
        assert_eq!(
            role_to_uia_control_type_id(AccessibleRole::TextInput),
            50004
        );
        assert_eq!(role_to_uia_control_type_id(AccessibleRole::ListItem), 50007);
        assert_eq!(role_to_uia_control_type_id(AccessibleRole::List), 50008);
        assert_eq!(
            role_to_uia_control_type_id(AccessibleRole::ProgressBar),
            50012
        );
        assert_eq!(role_to_uia_control_type_id(AccessibleRole::Text), 50020);
        assert_eq!(role_to_uia_control_type_id(AccessibleRole::Group), 50026);
        assert_eq!(role_to_uia_control_type_id(AccessibleRole::Window), 50032);
        assert_eq!(
            role_to_uia_control_type_id(AccessibleRole::ScrollArea),
            50033
        );
        assert_eq!(role_to_uia_control_type_id(AccessibleRole::ComboBox), 50003);
        assert_eq!(role_to_uia_control_type_id(AccessibleRole::Table), 50028);
        assert_eq!(role_to_uia_control_type_id(AccessibleRole::TableRow), 50029);
        assert_eq!(
            role_to_uia_control_type_id(AccessibleRole::ColumnHeader),
            50035
        );
        assert_eq!(
            role_to_uia_control_type_id(AccessibleRole::Navigation),
            50033
        );
        assert_eq!(
            role_to_uia_control_type_id(AccessibleRole::NavigationItem),
            50007
        );
        assert_eq!(role_to_uia_control_type_id(AccessibleRole::Alert), 50026);
        assert_eq!(role_to_uia_control_type_id(AccessibleRole::Tab), 50018);
        assert_eq!(role_to_uia_control_type_id(AccessibleRole::TabItem), 50019);
        assert_eq!(role_to_uia_control_type_id(AccessibleRole::Tree), 50023);
        assert_eq!(role_to_uia_control_type_id(AccessibleRole::TreeItem), 50024);
        assert_eq!(role_to_uia_control_type_id(AccessibleRole::Menu), 50009);
        assert_eq!(role_to_uia_control_type_id(AccessibleRole::MenuBar), 50010);
        assert_eq!(role_to_uia_control_type_id(AccessibleRole::MenuItem), 50011);
        assert_eq!(role_to_uia_control_type_id(AccessibleRole::Tooltip), 50022);
        assert_eq!(role_to_uia_control_type_id(AccessibleRole::Slider), 50015);
        assert_eq!(
            role_to_uia_control_type_id(AccessibleRole::SpinButton),
            50016
        );
        assert_eq!(role_to_uia_control_type_id(AccessibleRole::Splitter), 50027);
        assert_eq!(role_to_uia_control_type_id(AccessibleRole::Expander), 50026);
        assert_eq!(role_to_uia_control_type_id(AccessibleRole::Status), 50020);
        assert_eq!(
            role_to_uia_control_type_id(AccessibleRole::SearchBox),
            50004
        );
        assert_eq!(
            role_to_uia_control_type_id(AccessibleRole::LiveRegion),
            50026
        );
        assert_eq!(
            role_to_uia_control_type_id(AccessibleRole::CodeEditor),
            50030
        );
        let _listening = AccessibilitySession::uia_clients_listening();
    }

    #[test]
    fn session_emits_expanded_and_live_region_alert_events() {
        let mut session = AccessibilitySession::new("FORGE Phase 14B");
        let root_id = NodeId::new(0);
        let combo_id = NodeId::new(1);
        let alert_id = NodeId::new(2);

        let mut root1 = AccessibleNode::new(
            root_id,
            AccessibleRole::Window,
            "FORGE Phase 14B",
            Rect::new(0.0, 0.0, 800.0, 600.0),
        );
        root1.children = vec![combo_id];
        let mut combo1 = AccessibleNode::new(
            combo_id,
            AccessibleRole::ComboBox,
            "Theme Preset",
            Rect::new(20.0, 20.0, 200.0, 36.0),
        );
        combo1.parent = Some(root_id);
        combo1.expanded = Some(false);
        combo1.value = Some(String::from("Mica"));
        let _ = session.update_tree(AccessibilityTree::new(root_id, vec![root1, combo1]));

        let mut root2 = AccessibleNode::new(
            root_id,
            AccessibleRole::Window,
            "FORGE Phase 14B",
            Rect::new(0.0, 0.0, 800.0, 600.0),
        );
        root2.children = vec![combo_id, alert_id];
        let mut combo2 = AccessibleNode::new(
            combo_id,
            AccessibleRole::ComboBox,
            "Theme Preset",
            Rect::new(20.0, 20.0, 200.0, 36.0),
        );
        combo2.parent = Some(root_id);
        combo2.expanded = Some(true);
        combo2.value = Some(String::from("Acrylic"));
        let mut alert = AccessibleNode::new(
            alert_id,
            AccessibleRole::Alert,
            "Saved",
            Rect::new(20.0, 70.0, 320.0, 48.0),
        );
        alert.parent = Some(root_id);
        alert.value = Some(String::from("Configuration applied"));
        alert.live_region = LiveRegion::Polite;

        let events =
            session.update_tree(AccessibilityTree::new(root_id, vec![root2, combo2, alert]));
        assert!(events.iter().any(|ev| matches!(
            ev,
            AccessibilityEvent::ExpandedChanged {
                role: AccessibleRole::ComboBox,
                expanded: true,
                ..
            }
        )));
        assert!(events.iter().any(|ev| matches!(
            ev,
            AccessibilityEvent::ValueChanged { value: Some(v), .. } if v == "Acrylic"
        )));
        assert!(events.iter().any(|ev| matches!(
            ev,
            AccessibilityEvent::LiveRegionAnnouncement {
                live_region: LiveRegion::Polite,
                ..
            }
        )));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn session_handles_phase_16c_tab_tree_menu_progress_and_tooltip_roles() {
        let mut session = AccessibilitySession::new("FORGE Phase 16C");
        let root_id = NodeId::new(0);
        let tab_id = NodeId::new(1);
        let tab_item_id = NodeId::new(2);
        let tree_id = NodeId::new(3);
        let tree_item_id = NodeId::new(4);
        let menu_bar_id = NodeId::new(5);
        let menu_item_id = NodeId::new(6);
        let prog_id = NodeId::new(7);
        let tip_id = NodeId::new(8);

        let mut root = AccessibleNode::new(
            root_id,
            AccessibleRole::Window,
            "FORGE Phase 16C",
            Rect::new(0.0, 0.0, 960.0, 640.0),
        );
        root.children = vec![tab_id, tree_id, menu_bar_id, prog_id, tip_id];

        let mut tab = AccessibleNode::new(
            tab_id,
            AccessibleRole::Tab,
            "Editor Tabs",
            Rect::new(0.0, 40.0, 600.0, 38.0),
        );
        tab.parent = Some(root_id);
        tab.children = vec![tab_item_id];

        let mut tab_item = AccessibleNode::new(
            tab_item_id,
            AccessibleRole::TabItem,
            "main.rs",
            Rect::new(4.0, 44.0, 140.0, 34.0),
        );
        tab_item.parent = Some(tab_id);
        tab_item.selected = Some(true);
        tab_item.position_in_set = Some(1);
        tab_item.size_of_set = Some(1);

        let mut tree = AccessibleNode::new(
            tree_id,
            AccessibleRole::Tree,
            "Explorer",
            Rect::new(0.0, 80.0, 240.0, 300.0),
        );
        tree.parent = Some(root_id);
        tree.children = vec![tree_item_id];

        let mut tree_item = AccessibleNode::new(
            tree_item_id,
            AccessibleRole::TreeItem,
            "desktop",
            Rect::new(4.0, 84.0, 220.0, 28.0),
        );
        tree_item.parent = Some(tree_id);
        tree_item.expanded = Some(true);
        tree_item.tree_level = Some(1);
        tree_item.selected = Some(true);

        let mut menu_bar = AccessibleNode::new(
            menu_bar_id,
            AccessibleRole::MenuBar,
            "CommandBar",
            Rect::new(0.0, 0.0, 960.0, 40.0),
        );
        menu_bar.parent = Some(root_id);
        menu_bar.children = vec![menu_item_id];

        let mut menu_item = AccessibleNode::new(
            menu_item_id,
            AccessibleRole::MenuItem,
            "Save",
            Rect::new(8.0, 4.0, 80.0, 32.0),
        );
        menu_item.parent = Some(menu_bar_id);
        menu_item.value = Some(String::from("Ctrl+S"));
        menu_item.help_text = Some(String::from("Save workspace (Ctrl+S)"));

        let mut prog = AccessibleNode::new(
            prog_id,
            AccessibleRole::ProgressBar,
            "Build Progress",
            Rect::new(16.0, 400.0, 240.0, 6.0),
        );
        prog.parent = Some(root_id);
        prog.range_min = Some(0.0);
        prog.range_max = Some(100.0);
        prog.range_value = Some(65.0);
        prog.value = Some(String::from("65%"));

        let mut tip = AccessibleNode::new(
            tip_id,
            AccessibleRole::Tooltip,
            "Save workspace (Ctrl+S)",
            Rect::new(12.0, 42.0, 180.0, 28.0),
        );
        tip.parent = Some(root_id);

        let _ = session.update_tree(AccessibilityTree::new(
            root_id,
            vec![
                root, tab, tab_item, tree, tree_item, menu_bar, menu_item, prog, tip,
            ],
        ));
        assert!(session.verify_tree_integrity().is_ok());
        let report = session.inspect();
        assert!(report.valid);
        assert!(report.has_role(AccessibleRole::Tab));
        assert!(report.has_role(AccessibleRole::TabItem));
        assert!(report.has_role(AccessibleRole::Tree));
        assert!(report.has_role(AccessibleRole::TreeItem));
        assert!(report.has_role(AccessibleRole::MenuBar));
        assert!(report.has_role(AccessibleRole::MenuItem));
        assert!(report.has_role(AccessibleRole::ProgressBar));
        assert!(report.has_role(AccessibleRole::Tooltip));
    }
}
