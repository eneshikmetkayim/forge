//! Retained UI node tree (`UiTree`) and deterministic flex layout engine
//! (`LayoutEngine`).

use core::fmt;
use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use crate::draw::TextStyleId;
use crate::geometry::{Edges, Point, Rect, Size};
use crate::input::InteractiveNode;

/// Stable identifier referencing a node within a [`UiTree`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct NodeId(u32);

impl NodeId {
    /// Creates a [`NodeId`] from its raw numeric identifier.
    pub const fn new(raw: u32) -> Self {
        Self(raw)
    }

    /// Returns the raw numeric identifier.
    pub const fn raw(self) -> u32 {
        self.0
    }
}

impl fmt::Display for NodeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "node#{}", self.0)
    }
}

/// Sizing behavior along a layout axis.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub enum Length {
    /// Size to the node's measured intrinsic content dimensions.
    #[default]
    Auto,
    /// Size to an exact dimension in DIPs.
    Fixed(f32),
    /// Expand to consume available remaining space along the axis.
    Fill,
}

/// Cross-axis alignment inside a stack or padding container.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CrossAlign {
    /// Align to the leading cross-axis edge.
    #[default]
    Start,
    /// Center along the cross axis.
    Center,
    /// Align to the trailing cross-axis edge.
    End,
    /// Stretch to match the container's available cross-axis extent.
    Stretch,
}

/// Structural layout behavior of a [`UiNode`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum LayoutKind {
    /// Vertical flex stack (`VStack`).
    VStack,
    /// Horizontal flex stack (`HStack`).
    HStack,
    /// Padding wrapper around one or more children.
    Padding,
    /// Vertical scrollable viewport that clips children and shifts them by `-scroll_offset_y`.
    ScrollView,
    /// Layered overlay stack where each child occupies the full content area (used for modals).
    Overlay,
    /// Flexible empty spacer that expands along its parent's main axis.
    Spacer,
    /// Leaf box sized by explicit dimensions or constraints.
    Leaf,
    /// Text leaf measured via [`TextMeasurer`].
    Text {
        /// UTF-8 text string to measure.
        text: String,
        /// Style identifier passed to [`TextMeasurer`].
        style_id: TextStyleId,
    },
    /// Two-pane resizable split layout expecting `[primary, divider, secondary]` children.
    Split {
        /// `true` for left/right horizontal split; `false` for top/bottom vertical split.
        horizontal: bool,
        /// Normalized split ratio in `[0.0, 1.0]`.
        ratio: f32,
        /// Minimum primary pane extent along the split axis in DIPs.
        min_primary: f32,
        /// Minimum secondary pane extent along the split axis in DIPs.
        min_secondary: f32,
        /// Divider thickness along the split axis in DIPs.
        divider_thickness: f32,
    },
}

/// Hit-testing and keyboard interaction capability of a [`UiNode`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum InteractionMode {
    /// Node does not participate in hit-testing or focus traversal.
    #[default]
    None,
    /// Node participates in hit-testing and activates on click or keyboard trigger.
    Enabled {
        /// Whether this node can receive keyboard focus via `Tab` or pointer down.
        focusable: bool,
    },
    /// Node participates in hit-testing, focus traversal, and receives character/text-editing keys.
    TextInput,
    /// Node participates in hit-testing, focus traversal, and receives type-ahead character keys
    /// (such as a Fluent 2 `ComboBox`).
    TypeAhead,
    /// Node blocks pointer hits beneath it without hovering, focusing, or activating.
    Disabled,
}

/// Layout and interaction configuration attached to a [`UiNode`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LayoutStyle {
    /// Structural layout role.
    pub kind: LayoutKind,
    /// Width sizing rule.
    pub width: Length,
    /// Height sizing rule.
    pub height: Length,
    /// Inner padding between border box and content box.
    pub padding: Edges,
    /// Outer margin separating this node from siblings or parent edges.
    pub margin: Edges,
    /// Spacing inserted between consecutive children in stack containers.
    pub gap: f32,
    /// Cross-axis alignment for children.
    pub cross_align: CrossAlign,
    /// Minimum width constraint in DIPs.
    pub min_width: f32,
    /// Optional maximum width constraint in DIPs.
    pub max_width: Option<f32>,
    /// Minimum height constraint in DIPs.
    pub min_height: f32,
    /// Optional maximum height constraint in DIPs.
    pub max_height: Option<f32>,
    /// Whether child rendering and hit-testing are clipped to this node's bounds.
    pub clip_children: bool,
    /// Vertical scroll translation offset in DIPs for [`LayoutKind::ScrollView`].
    pub scroll_offset_y: f32,
    /// Hit-testing and focus participation mode.
    pub interaction: InteractionMode,
    /// Whether this node participates in an active modal keyboard focus trap.
    pub focus_trap: bool,
    /// Explicit z-order layer for hit-testing (higher values sit on top).
    pub z_index: i32,
}

impl LayoutStyle {
    /// Creates a [`LayoutStyle`] for the given [`LayoutKind`] with sensible defaults.
    pub fn new(kind: LayoutKind) -> Self {
        let (width, height, clip_children) = match &kind {
            LayoutKind::Spacer | LayoutKind::Overlay => (Length::Fill, Length::Fill, false),
            LayoutKind::ScrollView | LayoutKind::Split { .. } => (Length::Fill, Length::Fill, true),
            _ => (Length::Auto, Length::Auto, false),
        };
        Self {
            kind,
            width,
            height,
            padding: Edges::ZERO,
            margin: Edges::ZERO,
            gap: 0.0,
            cross_align: CrossAlign::Start,
            min_width: 0.0,
            max_width: None,
            min_height: 0.0,
            max_height: None,
            clip_children,
            scroll_offset_y: 0.0,
            interaction: InteractionMode::None,
            focus_trap: false,
            z_index: 0,
        }
    }

    /// Creates a vertical stack (`VStack`) layout style.
    pub fn vstack() -> Self {
        Self::new(LayoutKind::VStack)
    }

    /// Creates a horizontal stack (`HStack`) layout style.
    pub fn hstack() -> Self {
        Self::new(LayoutKind::HStack)
    }

    /// Creates a padding wrapper layout style.
    pub fn padding_box(padding: Edges) -> Self {
        Self::new(LayoutKind::Padding).with_padding(padding)
    }

    /// Creates a vertical [`LayoutKind::ScrollView`] layout style with `scroll_offset_y`.
    pub fn scroll_view(scroll_offset_y: f32) -> Self {
        Self::new(LayoutKind::ScrollView)
            .with_scroll_offset_y(scroll_offset_y)
            .with_cross_align(CrossAlign::Stretch)
    }

    /// Creates a layered [`LayoutKind::Overlay`] layout style.
    pub fn overlay() -> Self {
        Self::new(LayoutKind::Overlay).with_cross_align(CrossAlign::Center)
    }

    /// Creates a flexible spacer layout style.
    pub fn spacer() -> Self {
        Self::new(LayoutKind::Spacer)
    }

    /// Creates a leaf box layout style.
    pub fn leaf() -> Self {
        Self::new(LayoutKind::Leaf)
    }

    /// Creates a text layout style measured with [`TextMeasurer`].
    pub fn text(text: impl Into<String>, style_id: TextStyleId) -> Self {
        Self::new(LayoutKind::Text {
            text: text.into(),
            style_id,
        })
    }

    /// Creates a two-pane [`LayoutKind::Split`] layout style expecting `[primary, divider, secondary]`.
    pub fn split(
        horizontal: bool,
        ratio: f32,
        min_primary: f32,
        min_secondary: f32,
        divider_thickness: f32,
    ) -> Self {
        let safe_ratio = if ratio.is_finite() {
            ratio.clamp(0.0, 1.0)
        } else {
            0.5
        };
        let safe_min_p = if min_primary.is_finite() && min_primary > 0.0 {
            min_primary
        } else {
            0.0
        };
        let safe_min_s = if min_secondary.is_finite() && min_secondary > 0.0 {
            min_secondary
        } else {
            0.0
        };
        let safe_div = if divider_thickness.is_finite() && divider_thickness > 0.0 {
            divider_thickness
        } else {
            0.0
        };
        Self::new(LayoutKind::Split {
            horizontal,
            ratio: safe_ratio,
            min_primary: safe_min_p,
            min_secondary: safe_min_s,
            divider_thickness: safe_div,
        })
        .with_cross_align(CrossAlign::Stretch)
    }

    /// Sets the width [`Length`].
    #[must_use]
    pub const fn with_width(mut self, width: Length) -> Self {
        self.width = width;
        self
    }

    /// Sets the height [`Length`].
    #[must_use]
    pub const fn with_height(mut self, height: Length) -> Self {
        self.height = height;
        self
    }

    /// Sets inner padding [`Edges`].
    #[must_use]
    pub const fn with_padding(mut self, padding: Edges) -> Self {
        self.padding = padding;
        self
    }

    /// Sets outer margin [`Edges`].
    #[must_use]
    pub const fn with_margin(mut self, margin: Edges) -> Self {
        self.margin = margin;
        self
    }

    /// Sets inter-child spacing in DIPs.
    #[must_use]
    pub const fn with_gap(mut self, gap: f32) -> Self {
        self.gap = gap;
        self
    }

    /// Sets child [`CrossAlign`].
    #[must_use]
    pub const fn with_cross_align(mut self, cross_align: CrossAlign) -> Self {
        self.cross_align = cross_align;
        self
    }

    /// Sets minimum width and height constraints.
    #[must_use]
    pub const fn with_min_size(mut self, min_width: f32, min_height: f32) -> Self {
        self.min_width = min_width;
        self.min_height = min_height;
        self
    }

    /// Sets maximum width and height constraints.
    #[must_use]
    pub const fn with_max_size(mut self, max_width: Option<f32>, max_height: Option<f32>) -> Self {
        self.max_width = max_width;
        self.max_height = max_height;
        self
    }

    /// Enables or disables clipping of descendant nodes to this node's bounds.
    #[must_use]
    pub const fn with_clip(mut self, clip_children: bool) -> Self {
        self.clip_children = clip_children;
        self
    }

    /// Sets the vertical scroll offset in DIPs for [`LayoutKind::ScrollView`].
    #[must_use]
    pub const fn with_scroll_offset_y(mut self, offset_y: f32) -> Self {
        self.scroll_offset_y = offset_y;
        self
    }

    /// Sets the [`InteractionMode`] for hit-testing and keyboard focus.
    #[must_use]
    pub const fn with_interaction(mut self, interaction: InteractionMode) -> Self {
        self.interaction = interaction;
        self
    }

    /// Marks whether this node belongs to an active modal keyboard focus trap.
    #[must_use]
    pub const fn with_focus_trap(mut self, focus_trap: bool) -> Self {
        self.focus_trap = focus_trap;
        self
    }

    /// Sets the explicit hit-test z-order layer.
    #[must_use]
    pub const fn with_z_index(mut self, z_index: i32) -> Self {
        self.z_index = z_index;
        self
    }

    fn clamp_width(&self, width: f32) -> f32 {
        let mut clamped = width.max(self.min_width).max(0.0);
        if let Some(max_w) = self.max_width {
            clamped = clamped.min(max_w);
        }
        clamped
    }

    fn clamp_height(&self, height: f32) -> f32 {
        let mut clamped = height.max(self.min_height).max(0.0);
        if let Some(max_h) = self.max_height {
            clamped = clamped.min(max_h);
        }
        clamped
    }
}

/// Callback trait used by [`LayoutEngine`] to measure text dimensions deterministically.
pub trait TextMeasurer {
    /// Measures `text` rendered with `style_id` constrained to `max_width` DIPs.
    fn measure_text(&self, text: &str, style_id: TextStyleId, max_width: f32) -> Size;
}

/// Deterministic headless [`TextMeasurer`] suitable for unit tests and offscreen layout.
///
/// Estimates glyph width and line height from the style identifier using fixed proportions.
#[derive(Debug, Clone, Copy, Default)]
pub struct EstimatedTextMeasurer;

impl EstimatedTextMeasurer {
    /// Returns the estimated `(char_width, line_height)` pair for a given `style_id`.
    pub const fn metrics_for_style(style_id: TextStyleId) -> (f32, f32) {
        match style_id.raw() {
            0 => (6.5, 16.0),  // Caption (12px)
            2 => (7.8, 20.0),  // BodyStrong (14px semibold)
            3 => (10.5, 28.0), // Subtitle (20px)
            4 => (14.5, 36.0), // Title (28px)
            5 => (20.0, 52.0), // Display (40px)
            _ => (7.5, 20.0),  // Body (14px) and default
        }
    }
}

impl TextMeasurer for EstimatedTextMeasurer {
    fn measure_text(&self, text: &str, style_id: TextStyleId, max_width: f32) -> Size {
        let (char_w, line_h) = Self::metrics_for_style(style_id);
        if text.is_empty() {
            return Size::new(0.0, line_h);
        }

        let effective_max = if max_width.is_finite() && max_width > 0.0 {
            max_width
        } else {
            f32::INFINITY
        };

        let mut total_lines = 0_u32;
        let mut widest = 0.0_f32;

        for raw_line in text.split('\n') {
            let char_count = u32::try_from(raw_line.chars().count()).unwrap_or(u32::MAX);
            let line_w = u32_to_f32(char_count) * char_w;
            if effective_max.is_finite() && line_w > effective_max && char_w > 0.0 {
                let chars_per_line = (effective_max / char_w).floor().max(1.0);
                let wrapped = (u32_to_f32(char_count) / chars_per_line).ceil();
                total_lines = total_lines.saturating_add(f32_to_u32_ceil(wrapped).max(1));
                widest = widest.max(effective_max);
            } else {
                total_lines = total_lines.saturating_add(1);
                widest = widest.max(line_w);
            }
        }

        Size::new(widest, u32_to_f32(total_lines.max(1)) * line_h)
    }
}

/// Retained node stored inside a [`UiTree`].
#[derive(Debug, Clone, PartialEq)]
pub struct UiNode {
    id: NodeId,
    style: LayoutStyle,
    parent: Option<NodeId>,
    children: Vec<NodeId>,
}

impl UiNode {
    /// Returns this node's [`NodeId`].
    pub const fn id(&self) -> NodeId {
        self.id
    }

    /// Returns this node's [`LayoutStyle`].
    pub const fn style(&self) -> &LayoutStyle {
        &self.style
    }

    /// Returns a mutable reference to this node's [`LayoutStyle`].
    pub const fn style_mut(&mut self) -> &mut LayoutStyle {
        &mut self.style
    }

    /// Returns the parent [`NodeId`], if attached to a parent.
    pub const fn parent(&self) -> Option<NodeId> {
        self.parent
    }

    /// Returns the ordered slice of child [`NodeId`]s.
    pub fn children(&self) -> &[NodeId] {
        &self.children
    }
}

/// Retained tree of [`UiNode`]s laid out by [`LayoutEngine`].
#[derive(Debug, Clone, Default)]
pub struct UiTree {
    nodes: Vec<UiNode>,
    root: Option<NodeId>,
}

impl UiTree {
    /// Creates an empty [`UiTree`].
    pub const fn new() -> Self {
        Self {
            nodes: Vec::new(),
            root: None,
        }
    }

    /// Inserts a new node with `style` and returns its [`NodeId`].
    pub fn add_node(&mut self, style: LayoutStyle) -> NodeId {
        let raw = u32::try_from(self.nodes.len()).unwrap_or(u32::MAX);
        let id = NodeId::new(raw);
        self.nodes.push(UiNode {
            id,
            style,
            parent: None,
            children: Vec::new(),
        });
        if self.root.is_none() {
            self.root = Some(id);
        }
        id
    }

    /// Appends `child` to `parent`'s child list.
    ///
    /// Returns `true` if both nodes exist in the tree and `parent != child`.
    pub fn add_child(&mut self, parent: NodeId, child: NodeId) -> bool {
        if parent == child {
            return false;
        }
        let parent_idx = usize::try_from(parent.raw()).ok();
        let child_idx = usize::try_from(child.raw()).ok();
        let (Some(p_idx), Some(c_idx)) = (parent_idx, child_idx) else {
            return false;
        };
        if p_idx >= self.nodes.len() || c_idx >= self.nodes.len() {
            return false;
        }
        self.nodes[p_idx].children.push(child);
        self.nodes[c_idx].parent = Some(parent);
        true
    }

    /// Sets the root node of the tree.
    pub const fn set_root(&mut self, root: NodeId) {
        self.root = Some(root);
    }

    /// Returns the root [`NodeId`], if set.
    pub const fn root(&self) -> Option<NodeId> {
        self.root
    }

    /// Looks up a [`UiNode`] by [`NodeId`].
    pub fn node(&self, id: NodeId) -> Option<&UiNode> {
        let idx = usize::try_from(id.raw()).ok()?;
        self.nodes.get(idx)
    }

    /// Looks up a mutable [`UiNode`] by [`NodeId`].
    pub fn node_mut(&mut self, id: NodeId) -> Option<&mut UiNode> {
        let idx = usize::try_from(id.raw()).ok()?;
        self.nodes.get_mut(idx)
    }

    /// Returns the total number of nodes in the tree.
    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    /// Returns `true` if the tree contains no nodes.
    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }
}

/// Computed layout placement for a single [`UiNode`].
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct LayoutEntry {
    /// Node identifier.
    pub id: NodeId,
    /// Border-box rectangle in viewport DIP coordinates.
    pub rect: Rect,
    /// Active ancestor clip rectangle, if any.
    pub clip: Option<Rect>,
    /// Paint-order index (higher indices paint later / on top).
    pub order: usize,
    /// Explicit z-order layer.
    pub z_index: i32,
}

/// Output of [`LayoutEngine::compute`], storing per-node rects, clip bounds, and
/// interactive hit-test descriptors.
#[derive(Debug, Clone, Default)]
pub struct ComputedLayout {
    entries: Vec<LayoutEntry>,
    index_by_id: HashMap<NodeId, usize>,
    interactive_nodes: Vec<InteractiveNode>,
    content_heights: HashMap<NodeId, f32>,
}

impl ComputedLayout {
    /// Looks up the computed border-box [`Rect`] for `id`.
    pub fn rect(&self, id: NodeId) -> Option<Rect> {
        self.index_by_id
            .get(&id)
            .and_then(|&idx| self.entries.get(idx))
            .map(|entry| entry.rect)
    }

    /// Looks up the active clip [`Rect`] for `id`, if clipped by an ancestor.
    pub fn clip_rect(&self, id: NodeId) -> Option<Rect> {
        self.index_by_id
            .get(&id)
            .and_then(|&idx| self.entries.get(idx))
            .and_then(|entry| entry.clip)
    }

    /// Looks up the measured scrollable content height (including vertical padding) for a
    /// [`LayoutKind::ScrollView`] node, if applicable.
    pub fn content_height(&self, id: NodeId) -> Option<f32> {
        self.content_heights.get(&id).copied()
    }

    /// Returns all computed layout entries in paint traversal order.
    pub fn entries(&self) -> &[LayoutEntry] {
        &self.entries
    }

    /// Returns all interactive nodes extracted during layout for hit-testing and
    /// keyboard focus traversal.
    pub fn interactive_nodes(&self) -> &[InteractiveNode] {
        &self.interactive_nodes
    }

    /// Performs z-order-aware hit-testing against all interactive nodes at `point`.
    pub fn hit_test(&self, point: Point) -> Option<NodeId> {
        crate::input::InputState::hit_test(&self.interactive_nodes, point).map(|node| node.id)
    }

    /// Returns all nodes (interactive or non-interactive) containing `point`, ordered
    /// front-to-back by `(z_index, paint_order)`.
    pub fn hit_test_all(&self, point: Point) -> Vec<NodeId> {
        let mut hits: Vec<&LayoutEntry> = self
            .entries
            .iter()
            .filter(|entry| {
                entry.rect.contains(point)
                    && entry.clip.is_none_or(|clip_rect| clip_rect.contains(point))
            })
            .collect();
        hits.sort_by(|a, b| {
            b.z_index
                .cmp(&a.z_index)
                .then_with(|| b.order.cmp(&a.order))
        });
        hits.into_iter().map(|entry| entry.id).collect()
    }
}

/// Deterministic two-pass flex layout solver for [`UiTree`].
#[derive(Debug, Clone, Copy, Default)]
pub struct LayoutEngine;

impl LayoutEngine {
    /// Computes layout geometry for every reachable node in `tree` within `viewport`.
    pub fn compute(tree: &UiTree, viewport: Size, measurer: &dyn TextMeasurer) -> ComputedLayout {
        let mut output = ComputedLayout::default();
        let Some(root_id) = tree.root() else {
            return output;
        };
        let Some(root_node) = tree.node(root_id) else {
            return output;
        };

        let root_style = root_node.style();
        let avail_w = (viewport.width - root_style.margin.horizontal()).max(0.0);
        let avail_h = (viewport.height - root_style.margin.vertical()).max(0.0);
        let root_size = measure_node(tree, root_id, avail_w, avail_h, measurer);

        let root_w =
            resolve_dimension(root_style.width, root_size.width, avail_w, root_style, true);
        let root_h = resolve_dimension(
            root_style.height,
            root_size.height,
            avail_h,
            root_style,
            false,
        );

        let root_rect = Rect::new(
            root_style.margin.left,
            root_style.margin.top,
            root_w,
            root_h,
        );

        arrange_node(tree, root_id, root_rect, None, measurer, &mut output);
        output
    }
}

fn resolve_dimension(
    length: Length,
    measured: f32,
    available: f32,
    style: &LayoutStyle,
    is_width: bool,
) -> f32 {
    let raw = match length {
        Length::Auto => measured,
        Length::Fixed(px) => px,
        Length::Fill => available,
    };
    if is_width {
        style.clamp_width(raw)
    } else {
        style.clamp_height(raw)
    }
}

fn measure_node(
    tree: &UiTree,
    node_id: NodeId,
    avail_w: f32,
    avail_h: f32,
    measurer: &dyn TextMeasurer,
) -> Size {
    let Some(node) = tree.node(node_id) else {
        return Size::ZERO;
    };
    let style = node.style();

    let inner_avail_w = match style.width {
        Length::Fixed(px) => (style.clamp_width(px) - style.padding.horizontal()).max(0.0),
        Length::Auto | Length::Fill => {
            let cap = style.max_width.map_or(avail_w, |max_w| avail_w.min(max_w));
            (cap - style.padding.horizontal()).max(0.0)
        }
    };
    let inner_avail_h = match style.height {
        Length::Fixed(px) => (style.clamp_height(px) - style.padding.vertical()).max(0.0),
        Length::Auto | Length::Fill => {
            let cap = style.max_height.map_or(avail_h, |max_h| avail_h.min(max_h));
            (cap - style.padding.vertical()).max(0.0)
        }
    };

    let content_size = match &style.kind {
        LayoutKind::VStack => measure_vstack(tree, node, inner_avail_w, inner_avail_h, measurer),
        LayoutKind::HStack => measure_hstack(tree, node, inner_avail_w, inner_avail_h, measurer),
        LayoutKind::Padding | LayoutKind::Overlay => {
            measure_padding(tree, node, inner_avail_w, inner_avail_h, measurer)
        }
        LayoutKind::ScrollView => {
            measure_vstack(tree, node, inner_avail_w, f32::INFINITY, measurer)
        }
        LayoutKind::Spacer | LayoutKind::Leaf => Size::ZERO,
        LayoutKind::Text { text, style_id } => {
            measurer.measure_text(text, *style_id, inner_avail_w)
        }
        LayoutKind::Split {
            horizontal,
            min_primary,
            min_secondary,
            divider_thickness,
            ..
        } => {
            if *horizontal {
                Size::new(
                    (min_primary + min_secondary + divider_thickness).max(
                        if inner_avail_w.is_finite() {
                            inner_avail_w
                        } else {
                            0.0
                        },
                    ),
                    if inner_avail_h.is_finite() {
                        inner_avail_h
                    } else {
                        0.0
                    },
                )
            } else {
                Size::new(
                    if inner_avail_w.is_finite() {
                        inner_avail_w
                    } else {
                        0.0
                    },
                    (min_primary + min_secondary + divider_thickness).max(
                        if inner_avail_h.is_finite() {
                            inner_avail_h
                        } else {
                            0.0
                        },
                    ),
                )
            }
        }
    };

    let border_w = match style.width {
        Length::Fixed(px) => style.clamp_width(px),
        Length::Auto | Length::Fill => {
            style.clamp_width(content_size.width + style.padding.horizontal())
        }
    };
    let border_h = match style.height {
        Length::Fixed(px) => style.clamp_height(px),
        Length::Auto | Length::Fill => {
            style.clamp_height(content_size.height + style.padding.vertical())
        }
    };

    Size::new(border_w, border_h)
}

fn measure_vstack(
    tree: &UiTree,
    node: &UiNode,
    avail_w: f32,
    avail_h: f32,
    measurer: &dyn TextMeasurer,
) -> Size {
    let style = node.style();
    let children = node.children();
    if children.is_empty() {
        return Size::ZERO;
    }

    let mut max_w = 0.0_f32;
    let mut total_h = 0.0_f32;

    for (idx, &child_id) in children.iter().enumerate() {
        if idx > 0 {
            total_h += style.gap;
        }
        let Some(child) = tree.node(child_id) else {
            continue;
        };
        let cs = child.style();
        let child_avail_w = (avail_w - cs.margin.horizontal()).max(0.0);
        let child_avail_h = (avail_h - cs.margin.vertical()).max(0.0);
        let child_size = measure_node(tree, child_id, child_avail_w, child_avail_h, measurer);
        max_w = max_w.max(child_size.width + cs.margin.horizontal());
        total_h += child_size.height + cs.margin.vertical();
    }

    Size::new(max_w, total_h)
}

fn measure_hstack(
    tree: &UiTree,
    node: &UiNode,
    avail_w: f32,
    avail_h: f32,
    measurer: &dyn TextMeasurer,
) -> Size {
    let style = node.style();
    let children = node.children();
    if children.is_empty() {
        return Size::ZERO;
    }

    let mut total_w = 0.0_f32;
    let mut max_h = 0.0_f32;

    for (idx, &child_id) in children.iter().enumerate() {
        if idx > 0 {
            total_w += style.gap;
        }
        let Some(child) = tree.node(child_id) else {
            continue;
        };
        let cs = child.style();
        let child_avail_w = (avail_w - cs.margin.horizontal()).max(0.0);
        let child_avail_h = (avail_h - cs.margin.vertical()).max(0.0);
        let child_size = measure_node(tree, child_id, child_avail_w, child_avail_h, measurer);
        total_w += child_size.width + cs.margin.horizontal();
        max_h = max_h.max(child_size.height + cs.margin.vertical());
    }

    Size::new(total_w, max_h)
}

fn measure_padding(
    tree: &UiTree,
    node: &UiNode,
    avail_w: f32,
    avail_h: f32,
    measurer: &dyn TextMeasurer,
) -> Size {
    let mut max_w = 0.0_f32;
    let mut max_h = 0.0_f32;

    for &child_id in node.children() {
        let Some(child) = tree.node(child_id) else {
            continue;
        };
        let cs = child.style();
        let child_avail_w = (avail_w - cs.margin.horizontal()).max(0.0);
        let child_avail_h = (avail_h - cs.margin.vertical()).max(0.0);
        let child_size = measure_node(tree, child_id, child_avail_w, child_avail_h, measurer);
        max_w = max_w.max(child_size.width + cs.margin.horizontal());
        max_h = max_h.max(child_size.height + cs.margin.vertical());
    }

    Size::new(max_w, max_h)
}

fn arrange_node(
    tree: &UiTree,
    node_id: NodeId,
    border_rect: Rect,
    inherited_clip: Option<Rect>,
    measurer: &dyn TextMeasurer,
    output: &mut ComputedLayout,
) {
    let Some(node) = tree.node(node_id) else {
        return;
    };
    let style = node.style();
    let order = output.entries.len();

    output.index_by_id.insert(node_id, order);
    output.entries.push(LayoutEntry {
        id: node_id,
        rect: border_rect,
        clip: inherited_clip,
        order,
        z_index: style.z_index,
    });

    push_interactive_node(node_id, style, border_rect, inherited_clip, order, output);

    let child_clip = if style.clip_children {
        match inherited_clip {
            Some(existing) => existing.intersect(border_rect).or(Some(Rect::ZERO)),
            None => Some(border_rect),
        }
    } else {
        inherited_clip
    };

    let content_rect = border_rect.inset(style.padding);

    match &style.kind {
        LayoutKind::VStack => {
            arrange_vstack(tree, node, content_rect, child_clip, measurer, output);
        }
        LayoutKind::HStack => {
            arrange_hstack(tree, node, content_rect, child_clip, measurer, output);
        }
        LayoutKind::Padding => {
            arrange_padding(tree, node, content_rect, child_clip, measurer, output);
        }
        LayoutKind::ScrollView => {
            let total_content = arrange_scroll_view(
                tree,
                node,
                border_rect,
                content_rect,
                child_clip,
                measurer,
                output,
            );
            output.content_heights.insert(node_id, total_content);
        }
        LayoutKind::Overlay => {
            arrange_overlay(tree, node, content_rect, child_clip, measurer, output);
        }
        LayoutKind::Split {
            horizontal,
            ratio,
            min_primary,
            min_secondary,
            divider_thickness,
        } => {
            arrange_split(
                tree,
                node,
                content_rect,
                child_clip,
                *horizontal,
                *ratio,
                *min_primary,
                *min_secondary,
                *divider_thickness,
                measurer,
                output,
            );
        }
        LayoutKind::Spacer | LayoutKind::Leaf | LayoutKind::Text { .. } => {}
    }
}

fn push_interactive_node(
    node_id: NodeId,
    style: &LayoutStyle,
    border_rect: Rect,
    inherited_clip: Option<Rect>,
    order: usize,
    output: &mut ComputedLayout,
) {
    let flags = match style.interaction {
        InteractionMode::None => return,
        InteractionMode::Enabled { focusable } => (true, focusable, false, false, style.focus_trap),
        InteractionMode::TextInput => (true, true, true, false, style.focus_trap),
        InteractionMode::TypeAhead => (true, true, false, true, style.focus_trap),
        InteractionMode::Disabled => (false, false, false, false, false),
    };
    let (enabled, focusable, accepts_text, accepts_type_ahead, focus_trap) = flags;
    output.interactive_nodes.push(InteractiveNode {
        id: node_id,
        rect: border_rect,
        clip: inherited_clip,
        enabled,
        focusable,
        accepts_text,
        accepts_type_ahead,
        focus_trap,
        z_index: style.z_index,
        order,
    });
}

fn arrange_vstack(
    tree: &UiTree,
    node: &UiNode,
    content_rect: Rect,
    child_clip: Option<Rect>,
    measurer: &dyn TextMeasurer,
    output: &mut ComputedLayout,
) {
    let style = node.style();
    let children = node.children();
    if children.is_empty() {
        return;
    }

    let gap_total = if children.len() > 1 {
        style.gap * usize_to_f32(children.len() - 1)
    } else {
        0.0
    };

    let mut fixed_height = 0.0_f32;
    let mut fill_count = 0_u32;
    let mut child_measures = Vec::with_capacity(children.len());

    for &child_id in children {
        let Some(child) = tree.node(child_id) else {
            continue;
        };
        let cs = child.style();
        let avail_w = (content_rect.width - cs.margin.horizontal()).max(0.0);
        let child_size = measure_node(tree, child_id, avail_w, content_rect.height, measurer);
        let is_fill = matches!(cs.height, Length::Fill) || matches!(cs.kind, LayoutKind::Spacer);
        if is_fill {
            fill_count = fill_count.saturating_add(1);
            fixed_height += cs.margin.vertical();
        } else {
            fixed_height += child_size.height + cs.margin.vertical();
        }
        child_measures.push((child_id, child_size, is_fill));
    }

    let remaining = (content_rect.height - fixed_height - gap_total).max(0.0);
    let fill_share = if fill_count > 0 {
        remaining / u32_to_f32(fill_count)
    } else {
        0.0
    };

    let mut cursor_y = content_rect.y;
    for (idx, (child_id, measured, is_fill)) in child_measures.into_iter().enumerate() {
        if idx > 0 {
            cursor_y += style.gap;
        }
        let Some(child) = tree.node(child_id) else {
            continue;
        };
        let cs = child.style();
        let avail_w = (content_rect.width - cs.margin.horizontal()).max(0.0);

        let child_h = if is_fill {
            cs.clamp_height(fill_share)
        } else {
            measured.height
        };

        let stretch_w = matches!(cs.width, Length::Fill)
            || (matches!(cs.width, Length::Auto) && style.cross_align == CrossAlign::Stretch);
        let child_w = if stretch_w {
            cs.clamp_width(avail_w)
        } else {
            measured.width.min(avail_w.max(cs.min_width))
        };

        let child_x = match style.cross_align {
            CrossAlign::Start | CrossAlign::Stretch => content_rect.x + cs.margin.left,
            CrossAlign::Center => {
                content_rect.x + cs.margin.left + ((avail_w - child_w).max(0.0) * 0.5)
            }
            CrossAlign::End => content_rect.x + cs.margin.left + (avail_w - child_w).max(0.0),
        };
        let child_y = cursor_y + cs.margin.top;

        arrange_node(
            tree,
            child_id,
            Rect::new(child_x, child_y, child_w, child_h),
            child_clip,
            measurer,
            output,
        );
        cursor_y += child_h + cs.margin.vertical();
    }
}

fn arrange_hstack(
    tree: &UiTree,
    node: &UiNode,
    content_rect: Rect,
    child_clip: Option<Rect>,
    measurer: &dyn TextMeasurer,
    output: &mut ComputedLayout,
) {
    let style = node.style();
    let children = node.children();
    if children.is_empty() {
        return;
    }

    let gap_total = if children.len() > 1 {
        style.gap * usize_to_f32(children.len() - 1)
    } else {
        0.0
    };

    let mut fixed_width = 0.0_f32;
    let mut fill_count = 0_u32;
    let mut child_measures = Vec::with_capacity(children.len());

    for &child_id in children {
        let Some(child) = tree.node(child_id) else {
            continue;
        };
        let cs = child.style();
        let avail_h = (content_rect.height - cs.margin.vertical()).max(0.0);
        let child_size = measure_node(tree, child_id, content_rect.width, avail_h, measurer);
        let is_fill = matches!(cs.width, Length::Fill) || matches!(cs.kind, LayoutKind::Spacer);
        if is_fill {
            fill_count = fill_count.saturating_add(1);
            fixed_width += cs.margin.horizontal();
        } else {
            fixed_width += child_size.width + cs.margin.horizontal();
        }
        child_measures.push((child_id, child_size, is_fill));
    }

    let remaining = (content_rect.width - fixed_width - gap_total).max(0.0);
    let fill_share = if fill_count > 0 {
        remaining / u32_to_f32(fill_count)
    } else {
        0.0
    };

    let mut cursor_x = content_rect.x;
    for (idx, (child_id, measured, is_fill)) in child_measures.into_iter().enumerate() {
        if idx > 0 {
            cursor_x += style.gap;
        }
        let Some(child) = tree.node(child_id) else {
            continue;
        };
        let cs = child.style();
        let avail_h = (content_rect.height - cs.margin.vertical()).max(0.0);

        let child_w = if is_fill {
            cs.clamp_width(fill_share)
        } else {
            measured.width
        };

        let stretch_h = matches!(cs.height, Length::Fill)
            || (matches!(cs.height, Length::Auto) && style.cross_align == CrossAlign::Stretch);
        let child_h = if stretch_h {
            cs.clamp_height(avail_h)
        } else {
            measured.height.min(avail_h.max(cs.min_height))
        };

        let child_x = cursor_x + cs.margin.left;
        let child_y = match style.cross_align {
            CrossAlign::Start | CrossAlign::Stretch => content_rect.y + cs.margin.top,
            CrossAlign::Center => {
                content_rect.y + cs.margin.top + ((avail_h - child_h).max(0.0) * 0.5)
            }
            CrossAlign::End => content_rect.y + cs.margin.top + (avail_h - child_h).max(0.0),
        };

        arrange_node(
            tree,
            child_id,
            Rect::new(child_x, child_y, child_w, child_h),
            child_clip,
            measurer,
            output,
        );
        cursor_x += child_w + cs.margin.horizontal();
    }
}

#[allow(clippy::too_many_arguments)]
fn arrange_split(
    tree: &UiTree,
    node: &UiNode,
    content_rect: Rect,
    child_clip: Option<Rect>,
    horizontal: bool,
    ratio: f32,
    min_primary: f32,
    min_secondary: f32,
    divider_thickness: f32,
    measurer: &dyn TextMeasurer,
    output: &mut ComputedLayout,
) {
    let total_w = if content_rect.width.is_finite() {
        content_rect.width.max(0.0)
    } else {
        0.0
    };
    let total_h = if content_rect.height.is_finite() {
        content_rect.height.max(0.0)
    } else {
        0.0
    };
    let total_axis = if horizontal { total_w } else { total_h };
    let div_len = if divider_thickness.is_finite() {
        divider_thickness.max(0.0).min(total_axis)
    } else {
        0.0
    };
    let avail = (total_axis - div_len).max(0.0);
    let safe_ratio = if ratio.is_finite() {
        ratio.clamp(0.0, 1.0)
    } else {
        0.5
    };
    let min_p = if min_primary.is_finite() {
        min_primary.max(0.0)
    } else {
        0.0
    };
    let min_s = if min_secondary.is_finite() {
        min_secondary.max(0.0)
    } else {
        0.0
    };
    let primary_len = if avail <= 0.0 {
        0.0
    } else if min_p + min_s <= avail {
        (safe_ratio * avail).clamp(min_p, avail - min_s)
    } else {
        let sum = min_p + min_s;
        if sum > 0.0 {
            (avail * (min_p / sum)).clamp(0.0, avail)
        } else {
            0.0
        }
    };
    let secondary_len = (avail - primary_len).max(0.0);

    let (primary_rect, divider_rect, secondary_rect) = if horizontal {
        (
            Rect::new(content_rect.x, content_rect.y, primary_len, total_h),
            Rect::new(
                content_rect.x + primary_len,
                content_rect.y,
                div_len,
                total_h,
            ),
            Rect::new(
                content_rect.x + primary_len + div_len,
                content_rect.y,
                secondary_len,
                total_h,
            ),
        )
    } else {
        (
            Rect::new(content_rect.x, content_rect.y, total_w, primary_len),
            Rect::new(
                content_rect.x,
                content_rect.y + primary_len,
                total_w,
                div_len,
            ),
            Rect::new(
                content_rect.x,
                content_rect.y + primary_len + div_len,
                total_w,
                secondary_len,
            ),
        )
    };

    let rects = [primary_rect, divider_rect, secondary_rect];
    for (idx, &child_id) in node.children().iter().enumerate() {
        if let Some(&slot_rect) = rects.get(idx) {
            arrange_node(tree, child_id, slot_rect, child_clip, measurer, output);
        }
    }
}

fn arrange_padding(
    tree: &UiTree,
    node: &UiNode,
    content_rect: Rect,
    child_clip: Option<Rect>,
    measurer: &dyn TextMeasurer,
    output: &mut ComputedLayout,
) {
    let style = node.style();
    for &child_id in node.children() {
        let Some(child) = tree.node(child_id) else {
            continue;
        };
        let cs = child.style();
        let avail_w = (content_rect.width - cs.margin.horizontal()).max(0.0);
        let avail_h = (content_rect.height - cs.margin.vertical()).max(0.0);
        let child_size = measure_node(tree, child_id, avail_w, avail_h, measurer);

        let child_w = if matches!(cs.width, Length::Fill)
            || (matches!(cs.width, Length::Auto) && style.cross_align == CrossAlign::Stretch)
        {
            cs.clamp_width(avail_w)
        } else {
            child_size.width.min(avail_w.max(cs.min_width))
        };

        let child_h = if matches!(cs.height, Length::Fill)
            || (matches!(cs.height, Length::Auto) && style.cross_align == CrossAlign::Stretch)
        {
            cs.clamp_height(avail_h)
        } else {
            child_size.height.min(avail_h.max(cs.min_height))
        };

        let child_x = match style.cross_align {
            CrossAlign::Start | CrossAlign::Stretch => content_rect.x + cs.margin.left,
            CrossAlign::Center => {
                content_rect.x + cs.margin.left + ((avail_w - child_w).max(0.0) * 0.5)
            }
            CrossAlign::End => content_rect.x + cs.margin.left + (avail_w - child_w).max(0.0),
        };
        let child_y = content_rect.y + cs.margin.top;

        arrange_node(
            tree,
            child_id,
            Rect::new(child_x, child_y, child_w, child_h),
            child_clip,
            measurer,
            output,
        );
    }
}

fn arrange_scroll_view(
    tree: &UiTree,
    node: &UiNode,
    border_rect: Rect,
    content_rect: Rect,
    child_clip: Option<Rect>,
    measurer: &dyn TextMeasurer,
    output: &mut ComputedLayout,
) -> f32 {
    let style = node.style();
    let children = node.children();
    if children.is_empty() {
        return style.padding.vertical();
    }

    let mut measured_children = Vec::with_capacity(children.len());
    let mut inner_height = 0.0_f32;
    for (idx, &child_id) in children.iter().enumerate() {
        if idx > 0 {
            inner_height += style.gap;
        }
        let Some(child) = tree.node(child_id) else {
            continue;
        };
        let cs = child.style();
        let avail_w = (content_rect.width - cs.margin.horizontal()).max(0.0);
        let child_size = measure_node(tree, child_id, avail_w, f32::INFINITY, measurer);
        inner_height += child_size.height + cs.margin.vertical();
        measured_children.push((child_id, child_size));
    }

    let total_content_height = inner_height + style.padding.vertical();
    let max_offset = (total_content_height - border_rect.height).max(0.0);
    let clamped_offset = style.scroll_offset_y.clamp(0.0, max_offset);

    let mut cursor_y = content_rect.y - clamped_offset;
    for (idx, (child_id, measured)) in measured_children.into_iter().enumerate() {
        if idx > 0 {
            cursor_y += style.gap;
        }
        let Some(child) = tree.node(child_id) else {
            continue;
        };
        let cs = child.style();
        let avail_w = (content_rect.width - cs.margin.horizontal()).max(0.0);
        let stretch_w = matches!(cs.width, Length::Fill)
            || (matches!(cs.width, Length::Auto) && style.cross_align == CrossAlign::Stretch);
        let child_w = if stretch_w {
            cs.clamp_width(avail_w)
        } else {
            measured.width.min(avail_w.max(cs.min_width))
        };
        let child_h = measured.height;
        let child_x = match style.cross_align {
            CrossAlign::Start | CrossAlign::Stretch => content_rect.x + cs.margin.left,
            CrossAlign::Center => {
                content_rect.x + cs.margin.left + ((avail_w - child_w).max(0.0) * 0.5)
            }
            CrossAlign::End => content_rect.x + cs.margin.left + (avail_w - child_w).max(0.0),
        };
        let child_y = cursor_y + cs.margin.top;

        arrange_node(
            tree,
            child_id,
            Rect::new(child_x, child_y, child_w, child_h),
            child_clip,
            measurer,
            output,
        );
        cursor_y += child_h + cs.margin.vertical();
    }

    total_content_height
}

fn arrange_overlay(
    tree: &UiTree,
    node: &UiNode,
    content_rect: Rect,
    child_clip: Option<Rect>,
    measurer: &dyn TextMeasurer,
    output: &mut ComputedLayout,
) {
    let style = node.style();
    for &child_id in node.children() {
        let Some(child) = tree.node(child_id) else {
            continue;
        };
        let cs = child.style();
        let avail_w = (content_rect.width - cs.margin.horizontal()).max(0.0);
        let avail_h = (content_rect.height - cs.margin.vertical()).max(0.0);
        let child_size = measure_node(tree, child_id, avail_w, avail_h, measurer);

        let child_w = match cs.width {
            Length::Fill => cs.clamp_width(avail_w),
            Length::Fixed(px) => cs.clamp_width(px),
            Length::Auto => child_size.width.min(avail_w.max(cs.min_width)),
        };
        let child_h = match cs.height {
            Length::Fill => cs.clamp_height(avail_h),
            Length::Fixed(px) => cs.clamp_height(px),
            Length::Auto => child_size.height.min(avail_h.max(cs.min_height)),
        };

        let child_x = match style.cross_align {
            CrossAlign::Start | CrossAlign::Stretch => content_rect.x + cs.margin.left,
            CrossAlign::Center => {
                content_rect.x + cs.margin.left + ((avail_w - child_w).max(0.0) * 0.5)
            }
            CrossAlign::End => content_rect.x + cs.margin.left + (avail_w - child_w).max(0.0),
        };
        let child_y = match style.cross_align {
            CrossAlign::Start | CrossAlign::Stretch => content_rect.y + cs.margin.top,
            CrossAlign::Center => {
                content_rect.y + cs.margin.top + ((avail_h - child_h).max(0.0) * 0.5)
            }
            CrossAlign::End => content_rect.y + cs.margin.top + (avail_h - child_h).max(0.0),
        };

        arrange_node(
            tree,
            child_id,
            Rect::new(child_x, child_y, child_w, child_h),
            child_clip,
            measurer,
            output,
        );
    }
}

fn u32_to_f32(value: u32) -> f32 {
    f32::from(u16::try_from(value).unwrap_or(u16::MAX))
}

fn usize_to_f32(value: usize) -> f32 {
    f32::from(u16::try_from(value).unwrap_or(u16::MAX))
}

fn f32_to_u32_ceil(value: f32) -> u32 {
    let clamped = value.clamp(0.0, f32::from(u16::MAX));
    // Iteratively exact integer ceiling without lossy casts.
    let mut result = 0_u32;
    let mut acc = 0.0_f32;
    while acc < clamped && result < u32::from(u16::MAX) {
        result += 1;
        acc += 1.0;
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn approx_eq(a: f32, b: f32) -> bool {
        (a - b).abs() < 0.01
    }

    #[test]
    fn vstack_padding_gap_fill_and_alignment() {
        let mut tree = UiTree::new();
        let root = tree.add_node(
            LayoutStyle::vstack()
                .with_width(Length::Fill)
                .with_height(Length::Fill)
                .with_padding(Edges::all(16.0))
                .with_gap(8.0)
                .with_cross_align(CrossAlign::Center),
        );
        let header = tree.add_node(
            LayoutStyle::leaf()
                .with_width(Length::Fixed(200.0))
                .with_height(Length::Fixed(40.0)),
        );
        let body = tree.add_node(
            LayoutStyle::leaf()
                .with_width(Length::Fill)
                .with_height(Length::Fill),
        );
        let footer = tree.add_node(
            LayoutStyle::leaf()
                .with_width(Length::Fixed(100.0))
                .with_height(Length::Fixed(24.0)),
        );
        tree.add_child(root, header);
        tree.add_child(root, body);
        tree.add_child(root, footer);

        let computed =
            LayoutEngine::compute(&tree, Size::new(400.0, 300.0), &EstimatedTextMeasurer);

        let header_rect = computed.rect(header);
        assert!(header_rect.is_some());
        if let Some(r) = header_rect {
            // Content width = 400 - 32 = 368. Centered 200px => x = 16 + (368 - 200)/2 = 100
            assert!(approx_eq(r.x, 100.0));
            assert!(approx_eq(r.y, 16.0));
            assert!(approx_eq(r.width, 200.0));
            assert!(approx_eq(r.height, 40.0));
        }

        let body_rect = computed.rect(body);
        assert!(body_rect.is_some());
        if let Some(r) = body_rect {
            // Content height = 300 - 32 = 268. Fixed = 40 + 24 = 64. Gaps = 16. Fill = 188.
            assert!(approx_eq(r.x, 16.0));
            assert!(approx_eq(r.y, 64.0));
            assert!(approx_eq(r.width, 368.0));
            assert!(approx_eq(r.height, 188.0));
        }

        let footer_rect = computed.rect(footer);
        assert!(footer_rect.is_some());
        if let Some(r) = footer_rect {
            // x = 16 + (368 - 100)/2 = 150, y = 64 + 188 + 8 = 260
            assert!(approx_eq(r.x, 150.0));
            assert!(approx_eq(r.y, 260.0));
            assert!(approx_eq(r.width, 100.0));
            assert!(approx_eq(r.height, 24.0));
        }
    }

    #[test]
    fn hstack_with_spacer_pushes_trailing_child_to_right() {
        let mut tree = UiTree::new();
        let row = tree.add_node(
            LayoutStyle::hstack()
                .with_width(Length::Fill)
                .with_height(Length::Fixed(50.0))
                .with_padding(Edges::symmetric(10.0, 5.0))
                .with_gap(10.0)
                .with_cross_align(CrossAlign::Center),
        );
        let left = tree.add_node(
            LayoutStyle::leaf()
                .with_width(Length::Fixed(80.0))
                .with_height(Length::Fixed(20.0)),
        );
        let spacer = tree.add_node(LayoutStyle::spacer());
        let right = tree.add_node(
            LayoutStyle::leaf()
                .with_width(Length::Fixed(60.0))
                .with_height(Length::Fixed(30.0)),
        );
        tree.add_child(row, left);
        tree.add_child(row, spacer);
        tree.add_child(row, right);

        let computed =
            LayoutEngine::compute(&tree, Size::new(300.0, 100.0), &EstimatedTextMeasurer);

        let left_r = computed.rect(left);
        let right_r = computed.rect(right);
        assert!(left_r.is_some());
        assert!(right_r.is_some());
        if let (Some(l), Some(r)) = (left_r, right_r) {
            assert!(approx_eq(l.x, 10.0));
            assert!(approx_eq(l.y, 15.0)); // 5 + (40 - 20)/2
            assert!(approx_eq(r.x, 230.0)); // 300 - 10 - 60
            assert!(approx_eq(r.y, 10.0)); // 5 + (40 - 30)/2
        }
    }

    #[test]
    fn text_auto_measurement_and_clipping_propagation() {
        let mut tree = UiTree::new();
        let clipper = tree.add_node(
            LayoutStyle::padding_box(Edges::all(8.0))
                .with_width(Length::Fixed(100.0))
                .with_height(Length::Fixed(60.0))
                .with_clip(true),
        );
        let label = tree.add_node(
            LayoutStyle::text("Hello FORGE UI", TextStyleId::new(1))
                .with_interaction(InteractionMode::Enabled { focusable: false }),
        );
        tree.add_child(clipper, label);

        let computed =
            LayoutEngine::compute(&tree, Size::new(300.0, 200.0), &EstimatedTextMeasurer);

        let label_rect = computed.rect(label);
        let label_clip = computed.clip_rect(label);
        assert!(label_rect.is_some());
        assert_eq!(label_clip, Some(Rect::new(0.0, 0.0, 100.0, 60.0)));
        if let Some(r) = label_rect {
            assert!(r.width > 0.0);
            assert!(r.height >= 20.0);
        }

        // Point inside clipper hits label; point outside clipper does not.
        assert_eq!(computed.hit_test(Point::new(20.0, 16.0)), Some(label));
        assert_eq!(computed.hit_test(Point::new(120.0, 16.0)), None);
    }

    #[test]
    fn z_order_hit_testing_prefers_higher_z_index() {
        let mut tree = UiTree::new();
        let root = tree.add_node(
            LayoutStyle::padding_box(Edges::ZERO)
                .with_width(Length::Fixed(200.0))
                .with_height(Length::Fixed(200.0)),
        );
        let back = tree.add_node(
            LayoutStyle::leaf()
                .with_width(Length::Fixed(100.0))
                .with_height(Length::Fixed(100.0))
                .with_interaction(InteractionMode::Enabled { focusable: true })
                .with_z_index(10),
        );
        let front = tree.add_node(
            LayoutStyle::leaf()
                .with_width(Length::Fixed(100.0))
                .with_height(Length::Fixed(100.0))
                .with_interaction(InteractionMode::Enabled { focusable: true })
                .with_z_index(5),
        );
        tree.add_child(root, back);
        tree.add_child(root, front);

        let computed =
            LayoutEngine::compute(&tree, Size::new(200.0, 200.0), &EstimatedTextMeasurer);
        // `back` has higher z_index (10 > 5) so it wins over paint order.
        assert_eq!(computed.hit_test(Point::new(50.0, 50.0)), Some(back));
    }

    #[test]
    fn scroll_view_translates_children_clips_hits_and_reports_content_height() {
        let mut tree = UiTree::new();
        let scroller = tree.add_node(
            LayoutStyle::scroll_view(100.0)
                .with_width(Length::Fixed(300.0))
                .with_height(Length::Fixed(200.0))
                .with_gap(10.0),
        );
        let top = tree.add_node(
            LayoutStyle::leaf()
                .with_width(Length::Fill)
                .with_height(Length::Fixed(150.0))
                .with_interaction(InteractionMode::Enabled { focusable: true }),
        );
        let bottom = tree.add_node(
            LayoutStyle::leaf()
                .with_width(Length::Fill)
                .with_height(Length::Fixed(200.0))
                .with_interaction(InteractionMode::Enabled { focusable: true }),
        );
        tree.add_child(scroller, top);
        tree.add_child(scroller, bottom);

        let computed =
            LayoutEngine::compute(&tree, Size::new(300.0, 200.0), &EstimatedTextMeasurer);
        // Content height = 150 + 10 + 200 = 360.
        assert_eq!(computed.content_height(scroller), Some(360.0));
        let top_rect = computed.rect(top).unwrap_or_default();
        let bottom_rect = computed.rect(bottom).unwrap_or_default();
        assert!(approx_eq(top_rect.y, -100.0));
        assert!(approx_eq(bottom_rect.y, 60.0));

        // Hit inside viewport hits bottom; hit outside clip (y=250) misses.
        assert_eq!(computed.hit_test(Point::new(100.0, 120.0)), Some(bottom));
        assert_eq!(computed.hit_test(Point::new(100.0, 250.0)), None);
    }
}
