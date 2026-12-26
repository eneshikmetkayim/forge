//! Hit-testing, pointer/keyboard event handling, and interactive UI state machine.

use serde::{Deserialize, Serialize};

use crate::geometry::{Point, Rect};
use crate::layout::NodeId;

/// Pointer input events expressed in viewport DIP coordinates.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub enum PointerEvent {
    /// Pointer moved to `Point`.
    Move(Point),
    /// Primary pointer button pressed at `Point`.
    Down(Point),
    /// Primary pointer button released at `Point`.
    Up(Point),
    /// Pointer left the window client area.
    Leave,
}

/// High-level keyboard navigation and activation events.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyEvent {
    /// Move keyboard focus to the next focusable node.
    Tab,
    /// Activate the currently focused node.
    Enter,
    /// Activate the currently focused node.
    Space,
    /// Clear active press and keyboard focus.
    Escape,
}

/// Typed interaction events emitted by [`InputState`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum UiEvent {
    /// Hovered node changed.
    HoverChanged(Option<NodeId>),
    /// Keyboard-focused node changed.
    FocusChanged(Option<NodeId>),
    /// An enabled interactive node was clicked or keyboard-activated.
    Activated(NodeId),
}

/// Hit-testable layout descriptor for an interactive node.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct InteractiveNode {
    /// Node identifier.
    pub id: NodeId,
    /// Interactive bounding rectangle in DIPs.
    pub rect: Rect,
    /// Active ancestor clip rectangle, if clipped.
    pub clip: Option<Rect>,
    /// Whether the node can currently be hovered, focused, and activated.
    pub enabled: bool,
    /// Whether the node accepts keyboard focus via `Tab` or pointer down.
    pub focusable: bool,
    /// Explicit z-order layer (higher values sit on top).
    pub z_index: i32,
    /// Paint-order index (higher values sit on top within the same z-index).
    pub order: usize,
}

impl InteractiveNode {
    /// Returns `true` if `point` hits this node's bounds within its active clip rect.
    pub fn contains_point(self, point: Point) -> bool {
        self.rect.contains(point) && self.clip.is_none_or(|clip_rect| clip_rect.contains(point))
    }
}

/// Tracks hover, press, and keyboard focus state across frames and emits [`UiEvent`]s.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct InputState {
    hovered: Option<NodeId>,
    pressed: Option<NodeId>,
    focused: Option<NodeId>,
}

impl InputState {
    /// Creates an idle [`InputState`] with no hovered, pressed, or focused node.
    pub const fn new() -> Self {
        Self {
            hovered: None,
            pressed: None,
            focused: None,
        }
    }

    /// Returns the currently hovered node, if any.
    pub const fn hovered(&self) -> Option<NodeId> {
        self.hovered
    }

    /// Returns the currently pressed node, if any.
    pub const fn pressed(&self) -> Option<NodeId> {
        self.pressed
    }

    /// Returns the currently focused node, if any.
    pub const fn focused(&self) -> Option<NodeId> {
        self.focused
    }

    /// Returns `true` if `id` is currently hovered.
    pub fn is_hovered(&self, id: NodeId) -> bool {
        self.hovered == Some(id)
    }

    /// Returns `true` if `id` is currently pressed.
    pub fn is_pressed(&self, id: NodeId) -> bool {
        self.pressed == Some(id)
    }

    /// Returns `true` if `id` is currently focused.
    pub fn is_focused(&self, id: NodeId) -> bool {
        self.focused == Some(id)
    }

    /// Finds the topmost [`InteractiveNode`] at `point`, respecting `z_index`, paint
    /// order, and ancestor clip rects.
    pub fn hit_test(nodes: &[InteractiveNode], point: Point) -> Option<InteractiveNode> {
        nodes
            .iter()
            .copied()
            .filter(|node| node.contains_point(point))
            .max_by(|a, b| {
                a.z_index
                    .cmp(&b.z_index)
                    .then_with(|| a.order.cmp(&b.order))
            })
    }

    /// Reconciles tracked `hovered`, `pressed`, and `focused` IDs against the latest
    /// frame's interactive node list, clearing any IDs that disappeared or became disabled.
    pub fn reconcile(&mut self, nodes: &[InteractiveNode]) {
        let is_live_enabled =
            |target: NodeId| nodes.iter().any(|node| node.id == target && node.enabled);
        if let Some(id) = self.hovered
            && !is_live_enabled(id)
        {
            self.hovered = None;
        }
        if let Some(id) = self.pressed
            && !is_live_enabled(id)
        {
            self.pressed = None;
        }
        if let Some(id) = self.focused
            && !nodes
                .iter()
                .any(|node| node.id == id && node.enabled && node.focusable)
        {
            self.focused = None;
        }
    }

    /// Processes a [`PointerEvent`] against `nodes` and returns any emitted [`UiEvent`]s.
    ///
    /// [`UiEvent::Activated`] is emitted **only** when [`PointerEvent::Down`] and
    /// [`PointerEvent::Up`] occur on the same enabled interactive node.
    pub fn handle_pointer(
        &mut self,
        event: PointerEvent,
        nodes: &[InteractiveNode],
    ) -> Vec<UiEvent> {
        let mut events = Vec::new();
        match event {
            PointerEvent::Move(point) => {
                let next_hover = Self::hit_test(nodes, point)
                    .filter(|node| node.enabled)
                    .map(|node| node.id);
                if next_hover != self.hovered {
                    self.hovered = next_hover;
                    events.push(UiEvent::HoverChanged(self.hovered));
                }
            }
            PointerEvent::Down(point) => {
                let hit = Self::hit_test(nodes, point).filter(|node| node.enabled);
                let next_hover = hit.map(|node| node.id);
                if next_hover != self.hovered {
                    self.hovered = next_hover;
                    events.push(UiEvent::HoverChanged(self.hovered));
                }
                self.pressed = next_hover;

                let next_focus = hit.filter(|node| node.focusable).map(|node| node.id);
                if next_focus != self.focused {
                    self.focused = next_focus;
                    events.push(UiEvent::FocusChanged(self.focused));
                }
            }
            PointerEvent::Up(point) => {
                let pressed_before = self.pressed.take();
                let hit = Self::hit_test(nodes, point).filter(|node| node.enabled);
                let next_hover = hit.map(|node| node.id);
                if next_hover != self.hovered {
                    self.hovered = next_hover;
                    events.push(UiEvent::HoverChanged(self.hovered));
                }
                if let (Some(pressed_id), Some(hit_node)) = (pressed_before, hit)
                    && pressed_id == hit_node.id
                {
                    events.push(UiEvent::Activated(hit_node.id));
                }
            }
            PointerEvent::Leave => {
                self.pressed = None;
                if self.hovered.take().is_some() {
                    events.push(UiEvent::HoverChanged(None));
                }
            }
        }
        events
    }

    /// Processes a [`KeyEvent`] against `nodes` and returns any emitted [`UiEvent`]s.
    pub fn handle_key(&mut self, event: KeyEvent, nodes: &[InteractiveNode]) -> Vec<UiEvent> {
        let mut events = Vec::new();
        match event {
            KeyEvent::Tab => {
                let mut focusable: Vec<InteractiveNode> = nodes
                    .iter()
                    .copied()
                    .filter(|node| node.enabled && node.focusable)
                    .collect();
                focusable.sort_by_key(|node| node.order);

                let next_focus = if focusable.is_empty() {
                    None
                } else {
                    match self.focused {
                        Some(current) => {
                            let pos = focusable.iter().position(|node| node.id == current);
                            let next_idx = pos.map_or(0, |idx| (idx + 1) % focusable.len());
                            Some(focusable[next_idx].id)
                        }
                        None => Some(focusable[0].id),
                    }
                };

                if next_focus != self.focused {
                    self.focused = next_focus;
                    events.push(UiEvent::FocusChanged(self.focused));
                }
            }
            KeyEvent::Enter | KeyEvent::Space => {
                if let Some(focused_id) = self.focused
                    && nodes
                        .iter()
                        .any(|node| node.id == focused_id && node.enabled)
                {
                    events.push(UiEvent::Activated(focused_id));
                }
            }
            KeyEvent::Escape => {
                self.pressed = None;
                if self.focused.take().is_some() {
                    events.push(UiEvent::FocusChanged(None));
                }
            }
        }
        events
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_nodes() -> Vec<InteractiveNode> {
        vec![
            InteractiveNode {
                id: NodeId::new(1),
                rect: Rect::new(10.0, 10.0, 100.0, 40.0),
                clip: None,
                enabled: true,
                focusable: true,
                z_index: 0,
                order: 1,
            },
            InteractiveNode {
                id: NodeId::new(2),
                rect: Rect::new(120.0, 10.0, 100.0, 40.0),
                clip: None,
                enabled: false,
                focusable: true,
                z_index: 0,
                order: 2,
            },
            InteractiveNode {
                id: NodeId::new(3),
                rect: Rect::new(230.0, 10.0, 100.0, 40.0),
                clip: None,
                enabled: true,
                focusable: true,
                z_index: 0,
                order: 3,
            },
        ]
    }

    #[test]
    fn pointer_click_activates_only_on_same_enabled_node() {
        let nodes = sample_nodes();
        let mut input = InputState::new();

        // Hover node 1.
        let ev = input.handle_pointer(PointerEvent::Move(Point::new(30.0, 25.0)), &nodes);
        assert_eq!(ev, vec![UiEvent::HoverChanged(Some(NodeId::new(1)))]);
        assert!(input.is_hovered(NodeId::new(1)));

        // Press and release on node 1 -> activates node 1.
        let down_ev = input.handle_pointer(PointerEvent::Down(Point::new(30.0, 25.0)), &nodes);
        assert_eq!(down_ev, vec![UiEvent::FocusChanged(Some(NodeId::new(1)))]);
        assert!(input.is_pressed(NodeId::new(1)));

        let up_ev = input.handle_pointer(PointerEvent::Up(Point::new(35.0, 25.0)), &nodes);
        assert_eq!(up_ev, vec![UiEvent::Activated(NodeId::new(1))]);
        assert!(!input.is_pressed(NodeId::new(1)));

        // Press on node 1, drag off and release on node 3 -> NO activation.
        let _ = input.handle_pointer(PointerEvent::Down(Point::new(30.0, 25.0)), &nodes);
        let cancel_ev = input.handle_pointer(PointerEvent::Up(Point::new(250.0, 25.0)), &nodes);
        assert_eq!(cancel_ev, vec![UiEvent::HoverChanged(Some(NodeId::new(3)))]);

        // Clicking disabled node 2 -> never hovers, presses, or activates.
        let _ = input.handle_pointer(PointerEvent::Down(Point::new(150.0, 25.0)), &nodes);
        let disabled_up = input.handle_pointer(PointerEvent::Up(Point::new(150.0, 25.0)), &nodes);
        assert_eq!(disabled_up, Vec::new());
        assert_eq!(input.hovered(), None);
        assert_eq!(input.pressed(), None);

        // Leave clears hover.
        let _ = input.handle_pointer(PointerEvent::Move(Point::new(30.0, 25.0)), &nodes);
        let leave_ev = input.handle_pointer(PointerEvent::Leave, &nodes);
        assert_eq!(leave_ev, vec![UiEvent::HoverChanged(None)]);
    }

    #[test]
    fn keyboard_tab_cycles_focus_and_enter_space_activate() {
        let nodes = sample_nodes();
        let mut input = InputState::new();

        // Tab focuses first enabled focusable node (node 1).
        assert_eq!(
            input.handle_key(KeyEvent::Tab, &nodes),
            vec![UiEvent::FocusChanged(Some(NodeId::new(1)))]
        );
        // Enter activates node 1.
        assert_eq!(
            input.handle_key(KeyEvent::Enter, &nodes),
            vec![UiEvent::Activated(NodeId::new(1))]
        );
        // Tab skips disabled node 2 and focuses node 3.
        assert_eq!(
            input.handle_key(KeyEvent::Tab, &nodes),
            vec![UiEvent::FocusChanged(Some(NodeId::new(3)))]
        );
        // Space activates node 3.
        assert_eq!(
            input.handle_key(KeyEvent::Space, &nodes),
            vec![UiEvent::Activated(NodeId::new(3))]
        );
        // Tab wraps back to node 1.
        assert_eq!(
            input.handle_key(KeyEvent::Tab, &nodes),
            vec![UiEvent::FocusChanged(Some(NodeId::new(1)))]
        );
        // Escape clears focus.
        assert_eq!(
            input.handle_key(KeyEvent::Escape, &nodes),
            vec![UiEvent::FocusChanged(None)]
        );
        assert_eq!(input.focused(), None);
        // Enter with no focus emits nothing.
        assert_eq!(input.handle_key(KeyEvent::Enter, &nodes), Vec::new());
    }
}
