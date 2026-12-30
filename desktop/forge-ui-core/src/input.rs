//! Hit-testing, pointer/keyboard event handling, and interactive UI state machine.

use serde::{Deserialize, Serialize};

use crate::geometry::{Point, Rect};
use crate::layout::NodeId;
use crate::shortcut::KeyChord;

/// Keyboard modifier flags active during a key event.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Modifiers {
    /// Whether either Shift key is held.
    pub shift: bool,
    /// Whether either Control key is held.
    pub ctrl: bool,
    /// Whether either Alt (Menu) key is held.
    pub alt: bool,
}

impl Modifiers {
    /// No modifier keys pressed.
    pub const NONE: Self = Self {
        shift: false,
        ctrl: false,
        alt: false,
    };
    /// Shift modifier pressed.
    pub const SHIFT: Self = Self {
        shift: true,
        ctrl: false,
        alt: false,
    };
    /// Control modifier pressed.
    pub const CTRL: Self = Self {
        shift: false,
        ctrl: true,
        alt: false,
    };
    /// Alt modifier pressed.
    pub const ALT: Self = Self {
        shift: false,
        ctrl: false,
        alt: true,
    };
    /// Control + Shift modifiers pressed.
    pub const CTRL_SHIFT: Self = Self {
        shift: true,
        ctrl: true,
        alt: false,
    };
    /// Control + Alt modifiers pressed.
    pub const CTRL_ALT: Self = Self {
        shift: false,
        ctrl: true,
        alt: true,
    };

    /// Creates a [`Modifiers`] mask with explicit `shift`, `ctrl`, and `alt` flags.
    pub const fn new(shift: bool, ctrl: bool, alt: bool) -> Self {
        Self { shift, ctrl, alt }
    }

    /// Returns `true` when no modifier keys are held.
    pub const fn is_none(self) -> bool {
        !self.shift && !self.ctrl && !self.alt
    }

    /// Returns `true` when at least one modifier key is held.
    pub const fn any(self) -> bool {
        self.shift || self.ctrl || self.alt
    }
}

/// Pointer input events expressed in viewport DIP coordinates.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub enum PointerEvent {
    /// Pointer moved to `Point`.
    Move(Point),
    /// Primary pointer button pressed at `Point`.
    Down(Point),
    /// Primary pointer button released at `Point`.
    Up(Point),
    /// Secondary (right-click) pointer button pressed at `Point`.
    SecondaryDown(Point),
    /// Pointer left the window client area.
    Leave,
    /// Vertical scroll wheel input at `point` with scroll delta `delta_y` in DIPs
    /// (positive scrolls content downward / increases `offset_y`).
    Wheel {
        /// Pointer coordinates in viewport DIPs.
        point: Point,
        /// Vertical scroll offset delta in DIPs (positive scrolls down, negative scrolls up).
        delta_y: f32,
    },
}

/// High-level keyboard navigation, text editing, clipboard shortcut, and activation events.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyEvent {
    /// Printable character input (typically from `WM_CHAR`).
    Char(char),
    /// Delete character before caret (`VK_BACK`).
    Backspace,
    /// Delete character after caret (`VK_DELETE`).
    Delete,
    /// Left arrow navigation (`VK_LEFT`) with active [`Modifiers`].
    Left(Modifiers),
    /// Right arrow navigation (`VK_RIGHT`) with active [`Modifiers`].
    Right(Modifiers),
    /// Up arrow navigation (`VK_UP`) with active [`Modifiers`].
    Up(Modifiers),
    /// Down arrow navigation (`VK_DOWN`) with active [`Modifiers`].
    Down(Modifiers),
    /// Page-up navigation (`VK_PRIOR`) with active [`Modifiers`].
    PageUp(Modifiers),
    /// Page-down navigation (`VK_NEXT`) with active [`Modifiers`].
    PageDown(Modifiers),
    /// Home navigation (`VK_HOME`) with active [`Modifiers`].
    Home(Modifiers),
    /// End navigation (`VK_END`) with active [`Modifiers`].
    End(Modifiers),
    /// Move keyboard focus to the next focusable node (`Tab`).
    Tab,
    /// Move keyboard focus to the previous focusable node (`Shift+Tab`).
    BackTab,
    /// Activate or submit the currently focused node (`Enter`).
    Enter,
    /// Activate the currently focused non-text control (`Space`).
    Space,
    /// Clear active press/focus or dismiss an active modal (`Escape`).
    Escape,
    /// Select all text shortcut (`Ctrl+A`).
    SelectAll,
    /// Copy selection to clipboard shortcut (`Ctrl+C`).
    Copy,
    /// Paste from clipboard shortcut (`Ctrl+V`).
    Paste,
    /// Cut selection to clipboard shortcut (`Ctrl+X`).
    Cut,
    /// Generic keyboard accelerator chord (e.g., `Ctrl+S`, `Ctrl+W`, `Ctrl+Tab`, `F5`).
    Shortcut(KeyChord),
}

impl KeyEvent {
    /// Translates an ASCII letter with [`Modifiers`] into a clipboard/selection shortcut
    /// (`Ctrl+A`, `Ctrl+C`, `Ctrl+V`, `Ctrl+X`) when `ctrl` is held without `alt`.
    pub const fn from_ctrl_shortcut(letter: char, modifiers: Modifiers) -> Option<Self> {
        if !modifiers.ctrl || modifiers.alt {
            return None;
        }
        match letter {
            'a' | 'A' => Some(Self::SelectAll),
            'c' | 'C' => Some(Self::Copy),
            'v' | 'V' => Some(Self::Paste),
            'x' | 'X' => Some(Self::Cut),
            _ => None,
        }
    }

    /// Returns `true` if this event is a directional or paging navigation key.
    pub const fn is_navigation(self) -> bool {
        matches!(
            self,
            Self::Left(_)
                | Self::Right(_)
                | Self::Up(_)
                | Self::Down(_)
                | Self::PageUp(_)
                | Self::PageDown(_)
                | Self::Home(_)
                | Self::End(_)
        )
    }

    /// Returns `true` if this event is a text editing or caret navigation key.
    pub const fn is_text_editing(self) -> bool {
        matches!(
            self,
            Self::Char(_)
                | Self::Backspace
                | Self::Delete
                | Self::Left(_)
                | Self::Right(_)
                | Self::Up(_)
                | Self::Down(_)
                | Self::PageUp(_)
                | Self::PageDown(_)
                | Self::Home(_)
                | Self::End(_)
                | Self::SelectAll
                | Self::Copy
                | Self::Paste
                | Self::Cut
        )
    }
}

/// Typed interaction events emitted by [`InputState`].
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub enum UiEvent {
    /// Hovered node changed.
    HoverChanged(Option<NodeId>),
    /// Keyboard-focused node changed.
    FocusChanged(Option<NodeId>),
    /// An enabled interactive node was clicked or keyboard-activated.
    Activated(NodeId),
    /// A text-editing key event targeted at the currently focused text-input node.
    TextKey {
        /// Focused text-input node identifier.
        node: NodeId,
        /// Key event to apply to the node's text state.
        key: KeyEvent,
    },
    /// A directional/list navigation key event (`Up`, `Down`, `Home`, `End`) targeted at
    /// a focused non-text interactive control such as a virtualized `ListView`.
    NavigationKey {
        /// Focused interactive control identifier.
        node: NodeId,
        /// Navigation key event (`Up`, `Down`, `Home`, or `End`).
        key: KeyEvent,
    },
    /// A pointer scroll wheel event occurred at `point` with vertical delta `delta_y` DIPs.
    Scrolled {
        /// Pointer location in viewport DIPs.
        point: Point,
        /// Vertical scroll offset delta in DIPs (positive scrolls down).
        delta_y: f32,
    },
}

/// Hit-testable layout descriptor for an interactive node.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[allow(clippy::struct_excessive_bools)]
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
    /// Whether the node accepts character/text-editing keyboard input when focused.
    pub accepts_text: bool,
    /// Whether the node accepts type-ahead character navigation (e.g. `ComboBox`) when focused.
    #[serde(default)]
    pub accepts_type_ahead: bool,
    /// Whether this node belongs to an active modal keyboard focus trap (e.g. `ContentDialog`).
    #[serde(default)]
    pub focus_trap: bool,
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

    /// Programmatically sets keyboard focus to `node`.
    pub const fn set_focused(&mut self, node: Option<NodeId>) {
        self.focused = node;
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

    /// Returns the focusable candidates eligible for `Tab` / `Shift+Tab` traversal.
    ///
    /// When one or more enabled focusable nodes are marked with `focus_trap == true`
    /// (such as buttons inside an open modal `ContentDialog`), traversal is strictly
    /// restricted to the highest `z_index` focus-trap group so focus can never escape
    /// to background controls.
    pub fn focusable_candidates(nodes: &[InteractiveNode]) -> Vec<InteractiveNode> {
        let trap_z = nodes
            .iter()
            .filter(|node| node.enabled && node.focusable && node.focus_trap)
            .map(|node| node.z_index)
            .max();

        let mut focusable: Vec<InteractiveNode> = nodes
            .iter()
            .copied()
            .filter(|node| {
                node.enabled
                    && node.focusable
                    && trap_z.is_none_or(|tz| node.focus_trap && node.z_index == tz)
            })
            .collect();
        focusable.sort_by_key(|node| node.order);
        focusable
    }

    /// Returns `true` when an active modal focus trap is present in `nodes`.
    pub fn has_active_focus_trap(nodes: &[InteractiveNode]) -> bool {
        nodes
            .iter()
            .any(|node| node.enabled && node.focusable && node.focus_trap)
    }

    /// Reconciles tracked `hovered`, `pressed`, and `focused` IDs against the latest
    /// frame's interactive node list, clearing any IDs that disappeared or became disabled
    /// and enforcing any active modal keyboard focus trap.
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
        let candidates = Self::focusable_candidates(nodes);
        if Self::has_active_focus_trap(nodes) {
            let focused_in_trap = self
                .focused
                .is_some_and(|id| candidates.iter().any(|node| node.id == id));
            if !focused_in_trap {
                self.focused = candidates.first().map(|node| node.id);
            }
        } else if let Some(id) = self.focused
            && !candidates.iter().any(|node| node.id == id)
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

                let next_focus = match hit.filter(|node| node.focusable).map(|node| node.id) {
                    Some(id) => Some(id),
                    None if Self::has_active_focus_trap(nodes) => self.focused,
                    None => None,
                };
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
            PointerEvent::SecondaryDown(point) => {
                let next_hover = Self::hit_test(nodes, point)
                    .filter(|node| node.enabled)
                    .map(|node| node.id);
                if next_hover != self.hovered {
                    self.hovered = next_hover;
                    events.push(UiEvent::HoverChanged(self.hovered));
                }
            }
            PointerEvent::Leave => {
                self.pressed = None;
                if self.hovered.take().is_some() {
                    events.push(UiEvent::HoverChanged(None));
                }
            }
            PointerEvent::Wheel { point, delta_y } => {
                if delta_y.abs() > f32::EPSILON {
                    events.push(UiEvent::Scrolled { point, delta_y });
                }
            }
        }
        events
    }

    /// Processes a [`KeyEvent`] against `nodes` and returns any emitted [`UiEvent`]s.
    pub fn handle_key(&mut self, event: KeyEvent, nodes: &[InteractiveNode]) -> Vec<UiEvent> {
        let mut events = Vec::new();
        match event {
            KeyEvent::Tab | KeyEvent::BackTab => {
                let focusable = Self::focusable_candidates(nodes);

                let reverse = matches!(event, KeyEvent::BackTab);
                let next_focus = if focusable.is_empty() {
                    None
                } else {
                    match self.focused {
                        Some(current) => {
                            let pos = focusable.iter().position(|node| node.id == current);
                            let next_idx = match pos {
                                Some(idx) if reverse => {
                                    (idx + focusable.len() - 1) % focusable.len()
                                }
                                Some(idx) => (idx + 1) % focusable.len(),
                                None if reverse => focusable.len() - 1,
                                None => 0,
                            };
                            Some(focusable[next_idx].id)
                        }
                        None if reverse => Some(focusable[focusable.len() - 1].id),
                        None => Some(focusable[0].id),
                    }
                };

                if next_focus != self.focused {
                    self.focused = next_focus;
                    events.push(UiEvent::FocusChanged(self.focused));
                }
            }
            KeyEvent::Enter => {
                if let Some(focused_id) = self.focused
                    && let Some(node) = nodes
                        .iter()
                        .find(|node| node.id == focused_id && node.enabled)
                {
                    if node.accepts_type_ahead {
                        events.push(UiEvent::NavigationKey {
                            node: focused_id,
                            key: KeyEvent::Enter,
                        });
                    } else {
                        events.push(UiEvent::Activated(focused_id));
                    }
                }
            }
            KeyEvent::Space => {
                if let Some(focused_id) = self.focused
                    && let Some(node) = nodes
                        .iter()
                        .find(|node| node.id == focused_id && node.enabled)
                    && !node.accepts_text
                {
                    if node.accepts_type_ahead {
                        events.push(UiEvent::NavigationKey {
                            node: focused_id,
                            key: KeyEvent::Space,
                        });
                    } else {
                        events.push(UiEvent::Activated(focused_id));
                    }
                }
            }
            KeyEvent::Escape => {
                self.pressed = None;
                if !Self::has_active_focus_trap(nodes) && self.focused.take().is_some() {
                    events.push(UiEvent::FocusChanged(None));
                }
            }
            other if other.is_text_editing() => {
                if let Some(focused_id) = self.focused
                    && let Some(node) = nodes
                        .iter()
                        .find(|node| node.id == focused_id && node.enabled)
                {
                    if node.accepts_text {
                        events.push(UiEvent::TextKey {
                            node: focused_id,
                            key: other,
                        });
                    } else if other.is_navigation()
                        || (node.accepts_type_ahead && matches!(other, KeyEvent::Char(_)))
                    {
                        events.push(UiEvent::NavigationKey {
                            node: focused_id,
                            key: other,
                        });
                    }
                }
            }
            _ => {}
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
                accepts_text: false,
                accepts_type_ahead: false,
                focus_trap: false,
                z_index: 0,
                order: 1,
            },
            InteractiveNode {
                id: NodeId::new(2),
                rect: Rect::new(120.0, 10.0, 100.0, 40.0),
                clip: None,
                enabled: false,
                focusable: true,
                accepts_text: false,
                accepts_type_ahead: false,
                focus_trap: false,
                z_index: 0,
                order: 2,
            },
            InteractiveNode {
                id: NodeId::new(3),
                rect: Rect::new(230.0, 10.0, 100.0, 40.0),
                clip: None,
                enabled: true,
                focusable: true,
                accepts_text: false,
                accepts_type_ahead: false,
                focus_trap: false,
                z_index: 0,
                order: 3,
            },
            InteractiveNode {
                id: NodeId::new(4),
                rect: Rect::new(340.0, 10.0, 180.0, 36.0),
                clip: None,
                enabled: true,
                focusable: true,
                accepts_text: true,
                accepts_type_ahead: false,
                focus_trap: false,
                z_index: 0,
                order: 4,
            },
        ]
    }

    #[test]
    fn pointer_click_and_wheel_events() {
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

        // Wheel event emits Scrolled.
        let wheel_ev = input.handle_pointer(
            PointerEvent::Wheel {
                point: Point::new(50.0, 50.0),
                delta_y: 48.0,
            },
            &nodes,
        );
        assert_eq!(
            wheel_ev,
            vec![UiEvent::Scrolled {
                point: Point::new(50.0, 50.0),
                delta_y: 48.0,
            }]
        );

        // Clicking disabled node 2 -> never hovers, presses, or activates.
        let _ = input.handle_pointer(PointerEvent::Down(Point::new(150.0, 25.0)), &nodes);
        let disabled_up = input.handle_pointer(PointerEvent::Up(Point::new(150.0, 25.0)), &nodes);
        assert_eq!(disabled_up, Vec::new());
        assert_eq!(input.hovered(), None);
        assert_eq!(input.pressed(), None);
    }

    #[test]
    fn keyboard_navigation_and_text_input_routing() {
        let nodes = sample_nodes();
        let mut input = InputState::new();

        // Tab cycles enabled focusable nodes (1 -> 3 -> 4 -> 1).
        assert_eq!(
            input.handle_key(KeyEvent::Tab, &nodes),
            vec![UiEvent::FocusChanged(Some(NodeId::new(1)))]
        );
        assert_eq!(
            input.handle_key(KeyEvent::Enter, &nodes),
            vec![UiEvent::Activated(NodeId::new(1))]
        );
        // Typing on non-text button emits nothing.
        assert_eq!(input.handle_key(KeyEvent::Char('a'), &nodes), Vec::new());

        // Shift+Tab cycles backward to node 4 (TextInput).
        assert_eq!(
            input.handle_key(KeyEvent::BackTab, &nodes),
            vec![UiEvent::FocusChanged(Some(NodeId::new(4)))]
        );
        // Space on a TextInput does NOT emit Activated (WM_CHAR delivers ' ').
        assert_eq!(input.handle_key(KeyEvent::Space, &nodes), Vec::new());
        // Char and Copy emit TextKey for node 4.
        assert_eq!(
            input.handle_key(KeyEvent::Char('F'), &nodes),
            vec![UiEvent::TextKey {
                node: NodeId::new(4),
                key: KeyEvent::Char('F'),
            }]
        );
        assert_eq!(
            input.handle_key(KeyEvent::Copy, &nodes),
            vec![UiEvent::TextKey {
                node: NodeId::new(4),
                key: KeyEvent::Copy,
            }]
        );
        assert_eq!(
            KeyEvent::from_ctrl_shortcut('v', Modifiers::CTRL),
            Some(KeyEvent::Paste)
        );

        // Escape clears focus.
        assert_eq!(
            input.handle_key(KeyEvent::Escape, &nodes),
            vec![UiEvent::FocusChanged(None)]
        );
    }

    #[test]
    fn focus_trap_strictly_cycles_modal_nodes_and_type_ahead_routes_chars() {
        let mut nodes = sample_nodes();
        nodes.push(InteractiveNode {
            id: NodeId::new(10),
            rect: Rect::new(0.0, 0.0, 600.0, 400.0),
            clip: None,
            enabled: false,
            focusable: false,
            accepts_text: false,
            accepts_type_ahead: false,
            focus_trap: false,
            z_index: 100,
            order: 10,
        });
        nodes.push(InteractiveNode {
            id: NodeId::new(11),
            rect: Rect::new(200.0, 200.0, 90.0, 34.0),
            clip: None,
            enabled: true,
            focusable: true,
            accepts_text: false,
            accepts_type_ahead: false,
            focus_trap: true,
            z_index: 102,
            order: 11,
        });
        nodes.push(InteractiveNode {
            id: NodeId::new(12),
            rect: Rect::new(300.0, 200.0, 90.0, 34.0),
            clip: None,
            enabled: true,
            focusable: true,
            accepts_text: false,
            accepts_type_ahead: true,
            focus_trap: true,
            z_index: 102,
            order: 12,
        });

        let mut input = InputState::new();
        input.set_focused(Some(NodeId::new(1)));
        // Reconcile pulls focus from background node 1 strictly into the modal trap.
        input.reconcile(&nodes);
        assert_eq!(input.focused(), Some(NodeId::new(11)));

        // Tab & BackTab cycle strictly between 11 and 12 (never touching 1, 3, or 4).
        let _ = input.handle_key(KeyEvent::Tab, &nodes);
        assert_eq!(input.focused(), Some(NodeId::new(12)));
        let _ = input.handle_key(KeyEvent::Tab, &nodes);
        assert_eq!(input.focused(), Some(NodeId::new(11)));
        let _ = input.handle_key(KeyEvent::BackTab, &nodes);
        assert_eq!(input.focused(), Some(NodeId::new(12)));

        // Type-ahead character routes to NavigationKey on node 12.
        assert_eq!(
            input.handle_key(KeyEvent::Char('w'), &nodes),
            vec![UiEvent::NavigationKey {
                node: NodeId::new(12),
                key: KeyEvent::Char('w'),
            }]
        );

        // Clicking scrim does not drop focus out of the focus trap.
        let _ = input.handle_pointer(PointerEvent::Down(Point::new(20.0, 20.0)), &nodes);
        assert_eq!(input.focused(), Some(NodeId::new(12)));
    }
}
