//! Lowering and emission implementations for Phase 16C Windows 11 Fluent 2 productivity
//! shell controls: `TabView`, `TreeView`, `CommandBar`, `MenuFlyout`, enhanced
//! `ProgressBar` / `ProgressRing`, and `TooltipOverlay`.

use forge_ui_core::{
    AccessibleNode, AccessibleRole, CornerRadius, Edges, InteractionMode, InteractiveNode,
    LayoutStyle, Length, NodeId, Point, Rect, TextAlign, VirtualListViewport,
};

use crate::command_bar::{
    COMMAND_BAR_HEIGHT, COMMAND_BAR_OVERFLOW_BUTTON_WIDTH, CommandBarItem, CommandBarState,
    MENU_FLYOUT_ITEM_HEIGHT, MENU_FLYOUT_SEPARATOR_HEIGHT, MenuFlyoutItem,
};
use crate::progress::{ProgressMode, ProgressState, ProgressStatus};
use crate::scene::{
    EmitContext, LowerContext, SCROLLBAR_RESERVE_WIDTH, ScrollViewMetrics, enabled_focusable,
};
use crate::tab_view::{TAB_STRIP_HEIGHT, TabItem};
use crate::theme::{FluentCornerRadius, TextStyle};
use crate::tooltip::{TOOLTIP_VIEWPORT_MARGIN, TooltipState};
use crate::tree_view::{TREE_INDENT_STEP, TreeNodeId, TreeViewState};

pub(crate) const MENU_Z_POPUP: i32 = 60;
pub(crate) const TOOLTIP_Z_OVERLAY: i32 = 95;

/// Layout and hit-testing metrics captured for a compiled [`Widget::TabView`](crate::Widget::TabView).
#[derive(Debug, Clone, PartialEq)]
pub struct TabViewMetrics {
    /// Layout node identifier of the tab strip.
    pub node_id: NodeId,
    /// Registered stable key.
    pub key: String,
    /// Outer tab strip rectangle in DIPs.
    pub rect: Rect,
    /// Bounding rectangles of each tab button in order.
    pub tab_rects: Vec<Rect>,
    /// Optional close button rectangles matching `tab_rects`.
    pub close_rects: Vec<Option<Rect>>,
    /// Optional trailing add-tab (`+`) button rectangle.
    pub add_rect: Option<Rect>,
    /// Index of the active tab, if any.
    pub active_index: Option<usize>,
}

/// Layout and virtualization metrics captured for a compiled [`Widget::TreeView`](crate::Widget::TreeView).
#[derive(Debug, Clone, PartialEq)]
pub struct TreeViewMetrics {
    /// Layout node identifier of the tree view.
    pub node_id: NodeId,
    /// Registered stable key.
    pub key: String,
    /// Outer tree view bounding rectangle in DIPs.
    pub rect: Rect,
    /// Total flattened visible rows after collapsing closed branches (`O(visible)`).
    pub visible_row_count: usize,
    /// Exact number of rows materialized inside the scrolled viewport this frame.
    pub materialized_count: usize,
    /// Materialized `(TreeNodeId, row_rect)` entries for pointer hit-testing.
    pub row_rects: Vec<(TreeNodeId, Rect)>,
    /// Materialized `(TreeNodeId, chevron_rect)` entries for expandable nodes.
    pub chevron_rects: Vec<(TreeNodeId, Rect)>,
}

/// Layout and overflow metrics captured for a compiled [`Widget::CommandBar`](crate::Widget::CommandBar).
#[derive(Debug, Clone, PartialEq)]
pub struct CommandBarMetrics {
    /// Layout node identifier of the command bar.
    pub node_id: NodeId,
    /// Registered stable key.
    pub key: String,
    /// Outer toolbar bounding rectangle in DIPs.
    pub rect: Rect,
    /// Indices into `primary_items` rendered inline on the toolbar.
    pub visible_primary_indices: Vec<usize>,
    /// Number of items spilled or placed inside the overflow (`...`) menu.
    pub overflow_count: usize,
    /// Bounding rectangle of the overflow (`...`) button, if present.
    pub overflow_button_rect: Option<Rect>,
    /// Bounding rectangle of the open overflow popup menu, if expanded.
    pub overflow_popup_rect: Option<Rect>,
}

/// Layout metrics captured for a compiled [`Widget::MenuFlyout`](crate::Widget::MenuFlyout).
#[derive(Debug, Clone, PartialEq)]
pub struct MenuFlyoutMetrics {
    /// Layout node identifier of the menu flyout host.
    pub node_id: NodeId,
    /// Registered stable key.
    pub key: String,
    /// Clamped popup rectangle when open, or `None` when closed.
    pub popup_rect: Option<Rect>,
    /// Bounding rectangles of menu items matching `items` (`None` for separators).
    pub item_rects: Vec<Option<Rect>>,
    /// Whether the flyout is currently open.
    pub open: bool,
}

/// Layout metrics captured for a compiled [`Widget::TooltipOverlay`](crate::Widget::TooltipOverlay).
#[derive(Debug, Clone, PartialEq)]
pub struct TooltipMetrics {
    /// Whether the tooltip is visibly rendered in this frame.
    pub visible: bool,
    /// Viewport-clamped bounding rectangle of the tooltip when visible.
    pub rect: Option<Rect>,
    /// Rendered tooltip text.
    pub text: String,
    /// Optional target widget key receiving UIA `help_text` binding.
    pub target_key: Option<String>,
}

impl LowerContext<'_> {
    pub(crate) fn tab_view_layout_style(width: Length) -> LayoutStyle {
        LayoutStyle::leaf()
            .with_width(width)
            .with_height(Length::Fixed(TAB_STRIP_HEIGHT))
            .with_min_size(120.0, TAB_STRIP_HEIGHT)
            .with_interaction(InteractionMode::None)
    }

    pub(crate) fn tree_view_layout_style(
        viewport_height: f32,
        enabled: bool,
        width: Length,
        height: Length,
    ) -> LayoutStyle {
        LayoutStyle::leaf()
            .with_width(width)
            .with_height(height)
            .with_min_size(160.0, viewport_height.max(56.0))
            .with_interaction(enabled_focusable(enabled))
    }

    pub(crate) fn command_bar_layout_style(width: Length) -> LayoutStyle {
        LayoutStyle::leaf()
            .with_width(width)
            .with_height(Length::Fixed(COMMAND_BAR_HEIGHT))
            .with_min_size(120.0, COMMAND_BAR_HEIGHT)
            .with_interaction(InteractionMode::None)
    }

    pub(crate) fn menu_flyout_layout_style() -> LayoutStyle {
        LayoutStyle::leaf()
            .with_width(Length::Fill)
            .with_height(Length::Fill)
            .with_interaction(InteractionMode::None)
            .with_z_index(MENU_Z_POPUP)
    }

    pub(crate) fn progress_ring_layout_style(diameter: f32) -> LayoutStyle {
        let size = diameter.clamp(16.0, 96.0);
        LayoutStyle::leaf()
            .with_width(Length::Fixed(size))
            .with_height(Length::Fixed(size))
    }

    pub(crate) fn tooltip_overlay_layout_style() -> LayoutStyle {
        LayoutStyle::leaf()
            .with_width(Length::Fill)
            .with_height(Length::Fill)
            .with_interaction(InteractionMode::None)
            .with_z_index(TOOLTIP_Z_OVERLAY)
    }
}

impl EmitContext<'_> {
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    pub(crate) fn emit_tab_view(
        &mut self,
        node_id: NodeId,
        rect: Rect,
        tabs: &[TabItem],
        active_index: Option<usize>,
        hovered_index: Option<usize>,
        show_add_button: bool,
        key: Option<&str>,
    ) -> Vec<NodeId> {
        let tab_key = key.unwrap_or("tab_view").to_owned();
        let radius = FluentCornerRadius::control();

        // Subtle tab strip backing bar and bottom hairline.
        self.display_list
            .fill_rounded_rect(rect, radius, self.theme.control_fill.with_alpha(0.55));
        self.display_list.draw_line(
            Point::new(rect.left(), rect.bottom()),
            Point::new(rect.right(), rect.bottom()),
            self.theme.card_stroke,
            1.0,
        );

        let add_btn_w = if show_add_button { 34.0 } else { 0.0 };
        let avail_w = (rect.width - add_btn_w - 8.0).max(0.0);
        #[allow(clippy::cast_precision_loss)]
        let per_tab_w = if tabs.is_empty() {
            0.0
        } else {
            (avail_w / tabs.len() as f32).clamp(92.0, 210.0)
        };

        let mut cursor_x = rect.x + 4.0;
        let mut tab_rects = Vec::with_capacity(tabs.len());
        let mut close_rects = Vec::with_capacity(tabs.len());
        let mut child_a11y = Vec::with_capacity(tabs.len() + 1);

        self.display_list.push_clip(rect);
        for (idx, tab) in tabs.iter().enumerate() {
            let is_active = active_index == Some(idx);
            let is_hovered = hovered_index == Some(idx);
            let tab_rect = Rect::new(
                cursor_x,
                rect.y + 4.0,
                (per_tab_w - 3.0).max(44.0),
                (rect.height - 4.0).max(24.0),
            );
            cursor_x += per_tab_w;
            tab_rects.push(tab_rect);

            let tab_node_id = self.alloc_synthetic_node_id();
            let order = self.next_extra_order();
            self.push_extra_interactive(
                InteractiveNode {
                    id: tab_node_id,
                    rect: tab_rect,
                    clip: Some(rect),
                    enabled: true,
                    focusable: true,
                    accepts_text: false,
                    accepts_type_ahead: false,
                    focus_trap: false,
                    z_index: 1,
                    order,
                },
                Some(format!("{tab_key}::tab::{idx}")),
            );

            let bg = if is_active {
                self.theme.card_bg
            } else if is_hovered || self.input_state.is_hovered(tab_node_id) {
                self.theme.control_fill_hover
            } else {
                self.theme.control_fill.with_alpha(0.0)
            };
            if bg.a > 0.0 {
                self.display_list.fill_rounded_rect(tab_rect, radius, bg);
            }
            if is_active {
                self.display_list.stroke_rounded_rect(
                    tab_rect,
                    radius,
                    self.theme.card_stroke,
                    1.0,
                );
                // Active Fluent 2 bottom accent indicator bar.
                self.display_list.fill_rounded_rect(
                    Rect::new(
                        tab_rect.x + 8.0,
                        tab_rect.bottom() - 3.0,
                        (tab_rect.width - 16.0).max(8.0),
                        3.0,
                    ),
                    CornerRadius::uniform(1.5),
                    self.theme.accent_fill,
                );
            }
            if self.input_state.is_focused(tab_node_id) {
                self.display_list.stroke_rounded_rect(
                    tab_rect.inset(Edges::all(1.0)),
                    radius,
                    self.theme.focus_ring,
                    2.0,
                );
            }

            let mut text_left = tab_rect.x + 10.0;
            if let Some(icon) = &tab.icon {
                self.display_list.draw_text(
                    Rect::new(text_left, tab_rect.y, 18.0, tab_rect.height),
                    icon,
                    TextStyle::Caption.style_id(),
                    if is_active {
                        self.theme.accent_fill
                    } else {
                        self.theme.text_secondary
                    },
                    TextAlign::Center,
                );
                text_left += 20.0;
            }

            let mut right_edge = tab_rect.right() - 6.0;
            let mut close_a11y_children = Vec::new();
            if tab.closable {
                let c_rect = Rect::new(
                    right_edge - 20.0,
                    tab_rect.y + (tab_rect.height - 20.0) * 0.5,
                    20.0,
                    20.0,
                );
                right_edge = c_rect.x - 4.0;
                close_rects.push(Some(c_rect));

                let close_id = self.alloc_synthetic_node_id();
                let close_order = self.next_extra_order();
                self.push_extra_interactive(
                    InteractiveNode {
                        id: close_id,
                        rect: c_rect,
                        clip: Some(rect),
                        enabled: true,
                        focusable: false,
                        accepts_text: false,
                        accepts_type_ahead: false,
                        focus_trap: false,
                        z_index: 2,
                        order: close_order,
                    },
                    Some(format!("{tab_key}::close::{idx}")),
                );
                self.display_list.draw_text(
                    c_rect,
                    "✕",
                    TextStyle::Caption.style_id(),
                    self.theme.text_secondary,
                    TextAlign::Center,
                );
                let mut close_a11y = AccessibleNode::new(
                    close_id,
                    AccessibleRole::Button,
                    format!("Close {}", tab.title),
                    c_rect,
                );
                close_a11y.parent = Some(tab_node_id);
                self.a11y_nodes.push(close_a11y);
                close_a11y_children.push(close_id);
            } else {
                close_rects.push(None);
            }

            if tab.modified {
                let dot_rect = Rect::new(
                    right_edge - 8.0,
                    tab_rect.y + (tab_rect.height - 7.0) * 0.5,
                    7.0,
                    7.0,
                );
                right_edge = dot_rect.x - 6.0;
                self.display_list.fill_rounded_rect(
                    dot_rect,
                    CornerRadius::uniform(3.5),
                    self.theme.accent_fill,
                );
            }

            self.display_list.draw_text(
                Rect::new(
                    text_left,
                    tab_rect.y,
                    (right_edge - text_left).max(0.0),
                    tab_rect.height,
                ),
                &tab.title,
                if is_active {
                    TextStyle::BodyStrong.style_id()
                } else {
                    TextStyle::Body.style_id()
                },
                if is_active {
                    self.theme.text_primary
                } else {
                    self.theme.text_secondary
                },
                TextAlign::Start,
            );

            let mut item_a11y =
                AccessibleNode::new(tab_node_id, AccessibleRole::TabItem, &tab.title, tab_rect);
            item_a11y.parent = Some(node_id);
            item_a11y.selected = Some(is_active);
            item_a11y.focused = self.input_state.is_focused(tab_node_id);
            item_a11y.value = tab.modified.then(|| String::from("Modified"));
            item_a11y.help_text.clone_from(&tab.tooltip);
            item_a11y.position_in_set = Some(idx + 1);
            item_a11y.size_of_set = Some(tabs.len());
            item_a11y.children = close_a11y_children;
            self.a11y_nodes.push(item_a11y);
            child_a11y.push(tab_node_id);
        }

        let add_rect = if show_add_button {
            let a_rect = Rect::new(
                (cursor_x + 2.0).min(rect.right() - 32.0),
                rect.y + 5.0,
                28.0,
                28.0,
            );
            let add_id = self.alloc_synthetic_node_id();
            let order = self.next_extra_order();
            self.push_extra_interactive(
                InteractiveNode {
                    id: add_id,
                    rect: a_rect,
                    clip: Some(rect),
                    enabled: true,
                    focusable: true,
                    accepts_text: false,
                    accepts_type_ahead: false,
                    focus_trap: false,
                    z_index: 1,
                    order,
                },
                Some(format!("{tab_key}::add")),
            );
            self.display_list.draw_text(
                a_rect,
                "+",
                TextStyle::BodyStrong.style_id(),
                self.theme.text_primary,
                TextAlign::Center,
            );
            let mut add_a11y =
                AccessibleNode::new(add_id, AccessibleRole::Button, "Add new tab", a_rect);
            add_a11y.parent = Some(node_id);
            self.a11y_nodes.push(add_a11y);
            child_a11y.push(add_id);
            Some(a_rect)
        } else {
            None
        };
        self.display_list.pop_clip();

        self.tab_views.push(TabViewMetrics {
            node_id,
            key: tab_key.clone(),
            rect,
            tab_rects,
            close_rects,
            add_rect,
            active_index,
        });

        let mut tab_strip_a11y = AccessibleNode::new(node_id, AccessibleRole::Tab, tab_key, rect);
        tab_strip_a11y.size_of_set = Some(tabs.len());
        tab_strip_a11y.children = child_a11y;
        self.a11y_nodes.push(tab_strip_a11y);
        vec![node_id]
    }

    #[allow(clippy::too_many_lines)]
    pub(crate) fn emit_tree_view(
        &mut self,
        node_id: NodeId,
        rect: Rect,
        state: &TreeViewState,
        enabled: bool,
        key: Option<&str>,
    ) -> Vec<NodeId> {
        let tree_key = key.unwrap_or("tree_view").to_owned();
        let focused = enabled && self.input_state.is_focused(node_id);
        let visible_rows = state.visible_rows();
        let vp = VirtualListViewport::new(
            visible_rows.len(),
            state.row_height,
            rect.height,
            state.scroll_offset_y,
            state.overscan,
        );
        let visible_range = vp.visible_range();
        let scroll_state = vp.scroll_state();

        let radius = FluentCornerRadius::card();
        self.display_list
            .fill_rounded_rect(rect, radius, self.theme.card_bg);
        self.display_list.stroke_rounded_rect(
            rect,
            radius,
            if focused {
                self.theme.focus_ring
            } else {
                self.theme.card_stroke
            },
            if focused { 1.5 } else { 1.0 },
        );

        let inner_clip = rect.inset(Edges::all(2.0));
        self.display_list.push_clip(inner_clip);
        let row_w = (rect.width - SCROLLBAR_RESERVE_WIDTH - 8.0).max(0.0);

        let mut row_rects = Vec::with_capacity(visible_range.len());
        let mut chevron_rects = Vec::new();
        let mut tree_a11y_children = Vec::with_capacity(visible_range.len());

        for vis_idx in visible_range.indices() {
            let Some(row) = visible_rows.get(vis_idx) else {
                continue;
            };
            let Some(tree_node) = state.node(row.id) else {
                continue;
            };

            #[allow(clippy::cast_precision_loss)]
            let row_y = rect.y
                + visible_range.first_item_y
                + ((vis_idx - visible_range.start) as f32) * state.row_height;
            let row_rect = Rect::new(
                rect.x + 4.0,
                row_y + 1.0,
                row_w,
                (state.row_height - 2.0).max(0.0),
            );
            row_rects.push((row.id, row_rect));

            let is_selected = state.selected == Some(row.id);
            let is_hovered = state.hovered == Some(row.id);
            if is_selected {
                self.display_list.fill_rounded_rect(
                    row_rect,
                    FluentCornerRadius::control(),
                    self.theme.accent_fill.with_alpha(0.18),
                );
                let pill_h = (row_rect.height * 0.56).clamp(10.0, 18.0);
                self.display_list.fill_rounded_rect(
                    Rect::new(
                        row_rect.x + 2.0,
                        row_rect.y + (row_rect.height - pill_h) * 0.5,
                        3.0,
                        pill_h,
                    ),
                    CornerRadius::uniform(1.5),
                    self.theme.accent_fill,
                );
            } else if is_hovered {
                self.display_list.fill_rounded_rect(
                    row_rect,
                    FluentCornerRadius::control(),
                    self.theme.control_fill_hover,
                );
            }

            #[allow(clippy::cast_precision_loss)]
            let indent_x = row_rect.x + 8.0 + (row.depth as f32) * TREE_INDENT_STEP;
            let chev_rect = Rect::new(indent_x, row_rect.y, 18.0, row_rect.height);

            let row_a11y_id = self.alloc_synthetic_node_id();
            let row_order = self.next_extra_order();
            self.push_extra_interactive(
                InteractiveNode {
                    id: row_a11y_id,
                    rect: row_rect,
                    clip: Some(inner_clip),
                    enabled: enabled && tree_node.enabled,
                    focusable: false,
                    accepts_text: false,
                    accepts_type_ahead: false,
                    focus_trap: false,
                    z_index: 1,
                    order: row_order,
                },
                Some(format!("{tree_key}::row::{}", row.id.raw())),
            );

            if row.has_children {
                chevron_rects.push((row.id, chev_rect));
                let chev_id = self.alloc_synthetic_node_id();
                let chev_order = self.next_extra_order();
                self.push_extra_interactive(
                    InteractiveNode {
                        id: chev_id,
                        rect: chev_rect,
                        clip: Some(inner_clip),
                        enabled: enabled && tree_node.enabled,
                        focusable: false,
                        accepts_text: false,
                        accepts_type_ahead: false,
                        focus_trap: false,
                        z_index: 2,
                        order: chev_order,
                    },
                    Some(format!("{tree_key}::toggle::{}", row.id.raw())),
                );
                self.display_list.draw_text(
                    chev_rect,
                    if row.expanded { "▾" } else { "▸" },
                    TextStyle::Caption.style_id(),
                    self.theme.text_secondary,
                    TextAlign::Center,
                );
            }

            let mut text_x = chev_rect.right() + 4.0;
            if let Some(icon) = &tree_node.icon {
                self.display_list.draw_text(
                    Rect::new(text_x, row_rect.y, 18.0, row_rect.height),
                    icon,
                    TextStyle::Caption.style_id(),
                    if is_selected {
                        self.theme.accent_fill
                    } else {
                        self.theme.text_secondary
                    },
                    TextAlign::Center,
                );
                text_x += 20.0;
            }
            self.display_list.draw_text(
                Rect::new(
                    text_x,
                    row_rect.y,
                    (row_rect.right() - text_x - 6.0).max(0.0),
                    row_rect.height,
                ),
                &tree_node.label,
                if is_selected {
                    TextStyle::BodyStrong.style_id()
                } else {
                    TextStyle::Body.style_id()
                },
                if enabled && tree_node.enabled {
                    self.theme.text_primary
                } else {
                    self.theme.text_disabled
                },
                TextAlign::Start,
            );

            let mut item_a11y = AccessibleNode::new(
                row_a11y_id,
                AccessibleRole::TreeItem,
                &tree_node.label,
                row_rect,
            );
            item_a11y.parent = Some(node_id);
            item_a11y.enabled = enabled && tree_node.enabled;
            item_a11y.focused = focused && is_selected;
            item_a11y.selected = Some(is_selected);
            item_a11y.expanded = row.has_children.then_some(row.expanded);
            item_a11y.tree_level = Some(row.depth + 1);
            item_a11y.position_in_set = Some(vis_idx + 1);
            item_a11y.size_of_set = Some(visible_rows.len());
            item_a11y.help_text.clone_from(&tree_node.tooltip);
            self.a11y_nodes.push(item_a11y);
            tree_a11y_children.push(row_a11y_id);
        }

        self.display_list.pop_clip();
        self.emit_overlay_scrollbar(rect, scroll_state);

        let materialized_count = row_rects.len();
        self.scroll_views.push(ScrollViewMetrics {
            node_id,
            key: tree_key.clone(),
            rect,
            state: scroll_state,
        });
        self.tree_views.push(TreeViewMetrics {
            node_id,
            key: tree_key.clone(),
            rect,
            visible_row_count: visible_rows.len(),
            materialized_count,
            row_rects,
            chevron_rects,
        });

        let mut tree_a11y = AccessibleNode::new(node_id, AccessibleRole::Tree, tree_key, rect);
        tree_a11y.enabled = enabled;
        tree_a11y.focused = focused;
        tree_a11y.size_of_set = Some(visible_rows.len());
        tree_a11y.children = tree_a11y_children;
        self.a11y_nodes.push(tree_a11y);
        vec![node_id]
    }

    #[allow(clippy::too_many_lines)]
    pub(crate) fn emit_command_bar(
        &mut self,
        node_id: NodeId,
        rect: Rect,
        state: &CommandBarState,
        key: Option<&str>,
    ) -> Vec<NodeId> {
        let bar_key = key.unwrap_or("command_bar").to_owned();
        let radius = FluentCornerRadius::card();
        self.display_list
            .fill_rounded_rect(rect, radius, self.theme.card_bg);
        self.display_list
            .stroke_rounded_rect(rect, radius, self.theme.card_stroke, 1.0);

        let partition = state.partition_for_width(rect.width);
        let mut cursor_x = rect.x + 8.0;
        let gap = 4.0_f32;
        let mut bar_a11y_children = Vec::new();

        for &idx in &partition.visible_primary_indices {
            let Some(item) = state.primary_items.get(idx) else {
                continue;
            };
            let item_w = item.estimated_width();
            match item {
                CommandBarItem::Separator => {
                    let mid_x = cursor_x + item_w * 0.5;
                    self.display_list.draw_line(
                        Point::new(mid_x, rect.y + 9.0),
                        Point::new(mid_x, rect.bottom() - 9.0),
                        self.theme.card_stroke,
                        1.0,
                    );
                }
                CommandBarItem::Action {
                    id,
                    label,
                    icon,
                    shortcut_hint,
                    tooltip,
                    enabled,
                    checked,
                } => {
                    let btn_rect = Rect::new(cursor_x, rect.y + 4.0, item_w, rect.height - 8.0);
                    let item_node_id = self.alloc_synthetic_node_id();
                    let order = self.next_extra_order();
                    self.push_extra_interactive(
                        InteractiveNode {
                            id: item_node_id,
                            rect: btn_rect,
                            clip: Some(rect),
                            enabled: *enabled,
                            focusable: *enabled,
                            accepts_text: false,
                            accepts_type_ahead: false,
                            focus_trap: false,
                            z_index: 1,
                            order,
                        },
                        Some(format!("{bar_key}::cmd::{id}")),
                    );

                    let hovered = *enabled && self.input_state.is_hovered(item_node_id);
                    let pressed = *enabled && self.input_state.is_pressed(item_node_id);
                    let bg = if *checked {
                        Some(self.theme.accent_fill.with_alpha(0.18))
                    } else if pressed {
                        Some(self.theme.control_fill_pressed)
                    } else if hovered {
                        Some(self.theme.control_fill_hover)
                    } else {
                        None
                    };
                    if let Some(fill) = bg {
                        self.display_list.fill_rounded_rect(
                            btn_rect,
                            FluentCornerRadius::control(),
                            fill,
                        );
                    }
                    let fg = if *enabled {
                        if *checked {
                            self.theme.accent_fill
                        } else {
                            self.theme.text_primary
                        }
                    } else {
                        self.theme.text_disabled
                    };
                    self.display_list.draw_text(
                        Rect::new(btn_rect.x + 6.0, btn_rect.y, 18.0, btn_rect.height),
                        icon,
                        TextStyle::BodyStrong.style_id(),
                        fg,
                        TextAlign::Center,
                    );
                    self.display_list.draw_text(
                        Rect::new(
                            btn_rect.x + 26.0,
                            btn_rect.y,
                            (btn_rect.width - 32.0).max(0.0),
                            btn_rect.height,
                        ),
                        label,
                        TextStyle::Body.style_id(),
                        fg,
                        TextAlign::Start,
                    );

                    let mut item_a11y = AccessibleNode::new(
                        item_node_id,
                        AccessibleRole::MenuItem,
                        label,
                        btn_rect,
                    );
                    item_a11y.parent = Some(node_id);
                    item_a11y.enabled = *enabled;
                    item_a11y.focused = *enabled && self.input_state.is_focused(item_node_id);
                    item_a11y.checked = (*checked).then_some(true);
                    item_a11y.value.clone_from(shortcut_hint);
                    item_a11y.help_text = tooltip.clone().or_else(|| {
                        shortcut_hint
                            .as_ref()
                            .map(|hint| format!("{label} ({hint})"))
                    });
                    self.a11y_nodes.push(item_a11y);
                    bar_a11y_children.push(item_node_id);
                }
            }
            cursor_x += item_w + gap;
        }

        let mut overflow_button_rect = None;
        let mut overflow_popup_rect = None;
        if partition.has_overflow() {
            let ov_rect = Rect::new(
                (rect.right() - COMMAND_BAR_OVERFLOW_BUTTON_WIDTH - 6.0).max(rect.x + 4.0),
                rect.y + 4.0,
                COMMAND_BAR_OVERFLOW_BUTTON_WIDTH,
                rect.height - 8.0,
            );
            overflow_button_rect = Some(ov_rect);
            let ov_btn_id = self.alloc_synthetic_node_id();
            let order = self.next_extra_order();
            self.push_extra_interactive(
                InteractiveNode {
                    id: ov_btn_id,
                    rect: ov_rect,
                    clip: Some(rect),
                    enabled: true,
                    focusable: true,
                    accepts_text: false,
                    accepts_type_ahead: false,
                    focus_trap: false,
                    z_index: 1,
                    order,
                },
                Some(format!("{bar_key}::overflow")),
            );
            if state.overflow_open || self.input_state.is_hovered(ov_btn_id) {
                self.display_list.fill_rounded_rect(
                    ov_rect,
                    FluentCornerRadius::control(),
                    self.theme.control_fill_hover,
                );
            }
            self.display_list.draw_text(
                ov_rect,
                "•••",
                TextStyle::BodyStrong.style_id(),
                self.theme.text_primary,
                TextAlign::Center,
            );

            let mut ov_a11y = AccessibleNode::new(
                ov_btn_id,
                AccessibleRole::MenuItem,
                "More commands",
                ov_rect,
            );
            ov_a11y.parent = Some(node_id);
            ov_a11y.expanded = Some(state.overflow_open);
            self.a11y_nodes.push(ov_a11y);
            bar_a11y_children.push(ov_btn_id);

            if state.overflow_open {
                let anchor = Point::new(ov_rect.right() - 220.0, ov_rect.bottom() + 4.0);
                let (popup_rect, _, menu_a11y_id) = self.emit_menu_popup_surface(
                    node_id,
                    &bar_key,
                    "cmd",
                    "Overflow menu",
                    anchor,
                    &partition.overflow_items,
                    state.overflow_highlighted,
                );
                overflow_popup_rect = Some(popup_rect);
                bar_a11y_children.push(menu_a11y_id);
            }
        }

        self.command_bars.push(CommandBarMetrics {
            node_id,
            key: bar_key.clone(),
            rect,
            visible_primary_indices: partition.visible_primary_indices,
            overflow_count: partition.overflow_items.len(),
            overflow_button_rect,
            overflow_popup_rect,
        });

        let mut bar_a11y = AccessibleNode::new(node_id, AccessibleRole::MenuBar, bar_key, rect);
        bar_a11y.children = bar_a11y_children;
        self.a11y_nodes.push(bar_a11y);
        vec![node_id]
    }

    pub(crate) fn emit_menu_flyout(
        &mut self,
        node_id: NodeId,
        open: bool,
        anchor: Point,
        items: &[MenuFlyoutItem],
        highlighted_index: Option<usize>,
        key: Option<&str>,
    ) -> Vec<NodeId> {
        let menu_key = key.unwrap_or("menu_flyout").to_owned();
        if !open || items.is_empty() {
            self.menu_flyouts.push(MenuFlyoutMetrics {
                node_id,
                key: menu_key,
                popup_rect: None,
                item_rects: Vec::new(),
                open: false,
            });
            return Vec::new();
        }

        let (popup_rect, item_rects, menu_a11y_id) = self.emit_menu_popup_surface(
            node_id,
            &menu_key,
            "item",
            &menu_key,
            anchor,
            items,
            highlighted_index,
        );
        self.menu_flyouts.push(MenuFlyoutMetrics {
            node_id,
            key: menu_key,
            popup_rect: Some(popup_rect),
            item_rects,
            open: true,
        });
        vec![menu_a11y_id]
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn emit_menu_popup_surface(
        &mut self,
        _host_id: NodeId,
        key_prefix: &str,
        action_segment: &str,
        menu_name: &str,
        anchor: Point,
        items: &[MenuFlyoutItem],
        highlighted_index: Option<usize>,
    ) -> (Rect, Vec<Option<Rect>>, NodeId) {
        let menu_w = 236.0_f32.min((self.viewport.width - 16.0).max(120.0));
        let content_h: f32 = items
            .iter()
            .map(|item| match item {
                MenuFlyoutItem::Action { .. } => MENU_FLYOUT_ITEM_HEIGHT,
                MenuFlyoutItem::Separator => MENU_FLYOUT_SEPARATOR_HEIGHT,
            })
            .sum();
        let menu_h = (content_h + 8.0).min((self.viewport.height - 16.0).max(40.0));

        let x = anchor
            .x
            .clamp(4.0, (self.viewport.width - menu_w - 4.0).max(4.0));
        let y = anchor
            .y
            .clamp(4.0, (self.viewport.height - menu_h - 4.0).max(4.0));
        let popup_rect = Rect::new(x, y, menu_w, menu_h);

        let radius = FluentCornerRadius::card();
        self.popup_commands
            .fill_rounded_rect(popup_rect, radius, self.theme.card_bg);
        self.popup_commands
            .stroke_rounded_rect(popup_rect, radius, self.theme.card_stroke, 1.0);
        self.popup_commands
            .push_clip(popup_rect.inset(Edges::all(2.0)));

        let menu_a11y_id = self.alloc_synthetic_node_id();
        let mut cursor_y = popup_rect.y + 4.0;
        let mut item_rects = Vec::with_capacity(items.len());
        let mut a11y_children = Vec::new();

        let action_count = items
            .iter()
            .filter(|i| matches!(i, MenuFlyoutItem::Action { .. }))
            .count();
        let mut action_pos = 0usize;

        for (idx, item) in items.iter().enumerate() {
            match item {
                MenuFlyoutItem::Separator => {
                    let mid_y = cursor_y + MENU_FLYOUT_SEPARATOR_HEIGHT * 0.5;
                    self.popup_commands.draw_line(
                        Point::new(popup_rect.left() + 8.0, mid_y),
                        Point::new(popup_rect.right() - 8.0, mid_y),
                        self.theme.card_stroke,
                        1.0,
                    );
                    cursor_y += MENU_FLYOUT_SEPARATOR_HEIGHT;
                    item_rects.push(None);
                }
                MenuFlyoutItem::Action {
                    id,
                    label,
                    icon,
                    shortcut_hint,
                    enabled,
                    checked,
                } => {
                    action_pos += 1;
                    let row_rect = Rect::new(
                        popup_rect.x + 4.0,
                        cursor_y,
                        (popup_rect.width - 8.0).max(0.0),
                        MENU_FLYOUT_ITEM_HEIGHT,
                    );
                    cursor_y += MENU_FLYOUT_ITEM_HEIGHT;
                    item_rects.push(Some(row_rect));

                    let item_node_id = self.alloc_synthetic_node_id();
                    let order = self.next_extra_order();
                    self.push_extra_interactive(
                        InteractiveNode {
                            id: item_node_id,
                            rect: row_rect,
                            clip: Some(popup_rect),
                            enabled: *enabled,
                            focusable: false,
                            accepts_text: false,
                            accepts_type_ahead: false,
                            focus_trap: false,
                            z_index: MENU_Z_POPUP,
                            order,
                        },
                        Some(format!("{key_prefix}::{action_segment}::{id}")),
                    );

                    let highlighted = *enabled && highlighted_index == Some(idx);
                    if highlighted {
                        self.popup_commands.fill_rounded_rect(
                            row_rect,
                            FluentCornerRadius::control(),
                            self.theme.accent_fill.with_alpha(0.18),
                        );
                    }

                    let fg = if *enabled {
                        self.theme.text_primary
                    } else {
                        self.theme.text_disabled
                    };
                    let glyph = if *checked {
                        Some("✓")
                    } else {
                        icon.as_deref()
                    };
                    if let Some(g) = glyph {
                        self.popup_commands.draw_text(
                            Rect::new(row_rect.x + 6.0, row_rect.y, 20.0, row_rect.height),
                            g,
                            TextStyle::Caption.style_id(),
                            if *checked { self.theme.accent_fill } else { fg },
                            TextAlign::Center,
                        );
                    }

                    let hint_reserve = if shortcut_hint.is_some() { 76.0 } else { 8.0 };
                    self.popup_commands.draw_text(
                        Rect::new(
                            row_rect.x + 28.0,
                            row_rect.y,
                            (row_rect.width - 32.0 - hint_reserve).max(0.0),
                            row_rect.height,
                        ),
                        label,
                        TextStyle::Body.style_id(),
                        fg,
                        TextAlign::Start,
                    );
                    if let Some(hint) = shortcut_hint {
                        self.popup_commands.draw_text(
                            Rect::new(
                                row_rect.right() - hint_reserve - 6.0,
                                row_rect.y,
                                hint_reserve,
                                row_rect.height,
                            ),
                            hint,
                            TextStyle::Caption.style_id(),
                            if *enabled {
                                self.theme.text_secondary
                            } else {
                                self.theme.text_disabled
                            },
                            TextAlign::End,
                        );
                    }

                    let mut item_a11y = AccessibleNode::new(
                        item_node_id,
                        AccessibleRole::MenuItem,
                        label,
                        row_rect,
                    );
                    item_a11y.parent = Some(menu_a11y_id);
                    item_a11y.enabled = *enabled;
                    item_a11y.selected = Some(highlighted);
                    item_a11y.checked = (*checked).then_some(true);
                    item_a11y.value.clone_from(shortcut_hint);
                    item_a11y.position_in_set = Some(action_pos);
                    item_a11y.size_of_set = Some(action_count);
                    self.a11y_nodes.push(item_a11y);
                    a11y_children.push(item_node_id);
                }
            }
        }
        self.popup_commands.pop_clip();

        let mut menu_a11y =
            AccessibleNode::new(menu_a11y_id, AccessibleRole::Menu, menu_name, popup_rect);
        menu_a11y.size_of_set = Some(action_count);
        menu_a11y.children = a11y_children;
        self.a11y_nodes.push(menu_a11y);

        (popup_rect, item_rects, menu_a11y_id)
    }

    pub(crate) fn emit_progress_bar_rich(
        &mut self,
        node_id: NodeId,
        rect: Rect,
        mode: ProgressMode,
        status: ProgressStatus,
        phase: f32,
        label: &str,
    ) -> Vec<NodeId> {
        let mut state = match mode {
            ProgressMode::Determinate(v) => ProgressState::determinate(v),
            ProgressMode::Indeterminate => ProgressState::indeterminate(),
        };
        state.status = status;
        state.phase = phase;
        label.clone_into(&mut state.label);

        let radius = CornerRadius::uniform(rect.height * 0.5);
        self.display_list
            .fill_rounded_rect(rect, radius, self.theme.progress_track);

        let fill_color = status.fill_color(self.theme);
        if let Some(ratio) = state.ratio() {
            if ratio > 0.0 {
                let fill_rect = Rect::new(rect.x, rect.y, rect.width * ratio, rect.height);
                self.display_list
                    .fill_rounded_rect(fill_rect, radius, fill_color);
            }
        } else {
            let (start, end) = state.indeterminate_bar_span();
            if end > start {
                let seg_rect = Rect::new(
                    rect.x + rect.width * start,
                    rect.y,
                    rect.width * (end - start),
                    rect.height,
                );
                self.display_list
                    .fill_rounded_rect(seg_rect, radius, fill_color);
            }
        }

        let name = if label.is_empty() { "Progress" } else { label };
        let mut node = AccessibleNode::new(node_id, AccessibleRole::ProgressBar, name, rect);
        node.value = Some(state.uia_value_text());
        node.range_min = Some(0.0);
        node.range_max = Some(100.0);
        node.range_value = state.uia_percentage();
        self.a11y_nodes.push(node);
        vec![node_id]
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn emit_progress_ring(
        &mut self,
        node_id: NodeId,
        rect: Rect,
        mode: ProgressMode,
        status: ProgressStatus,
        phase: f32,
        stroke_width: f32,
        label: &str,
    ) -> Vec<NodeId> {
        let mut state = match mode {
            ProgressMode::Determinate(v) => ProgressState::determinate(v),
            ProgressMode::Indeterminate => ProgressState::indeterminate(),
        };
        state.status = status;
        state.phase = phase;
        label.clone_into(&mut state.label);

        let center = rect.center();
        let stroke = stroke_width.clamp(2.0, 8.0);
        let r = ((rect.width.min(rect.height) - stroke) * 0.5).max(4.0);

        // Background track ring using 24 smooth polyline segments.
        let track_segments = 24usize;
        let tau = core::f32::consts::TAU;
        for i in 0..track_segments {
            #[allow(clippy::cast_precision_loss)]
            let a0 = (i as f32 / track_segments as f32) * tau;
            #[allow(clippy::cast_precision_loss)]
            let a1 = ((i + 1) as f32 / track_segments as f32) * tau;
            let p0 = Point::new(center.x + r * a0.cos(), center.y + r * a0.sin());
            let p1 = Point::new(center.x + r * a1.cos(), center.y + r * a1.sin());
            self.display_list
                .draw_line(p0, p1, self.theme.progress_track, stroke);
        }

        // Active arc segments.
        let (start_rad, sweep_rad) = state.ring_arc_radians();
        if sweep_rad > 0.001 {
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            let arc_segments = ((sweep_rad / tau * 24.0).ceil() as usize).clamp(1, 24);
            let fill_color = status.fill_color(self.theme);
            for i in 0..arc_segments {
                #[allow(clippy::cast_precision_loss)]
                let a0 = start_rad + (i as f32 / arc_segments as f32) * sweep_rad;
                #[allow(clippy::cast_precision_loss)]
                let a1 = start_rad + ((i + 1) as f32 / arc_segments as f32) * sweep_rad;
                let p0 = Point::new(center.x + r * a0.cos(), center.y + r * a0.sin());
                let p1 = Point::new(center.x + r * a1.cos(), center.y + r * a1.sin());
                self.display_list.draw_line(p0, p1, fill_color, stroke);
            }
        }

        let name = if label.is_empty() {
            "Progress Ring"
        } else {
            label
        };
        let mut node = AccessibleNode::new(node_id, AccessibleRole::ProgressBar, name, rect);
        node.value = Some(state.uia_value_text());
        node.range_min = Some(0.0);
        node.range_max = Some(100.0);
        node.range_value = state.uia_percentage();
        self.a11y_nodes.push(node);
        vec![node_id]
    }

    pub(crate) fn emit_tooltip_overlay(&mut self, state: &TooltipState) -> Vec<NodeId> {
        if let Some(target_key) = &state.target_key
            && !state.text.trim().is_empty()
        {
            self.pending_help_text
                .push((target_key.clone(), state.text.clone()));
        }

        if !state.is_visible() || state.text.trim().is_empty() {
            self.tooltips.push(TooltipMetrics {
                visible: false,
                rect: None,
                text: state.text.clone(),
                target_key: state.target_key.clone(),
            });
            return Vec::new();
        }

        let max_text_w = (self.viewport.width - TOOLTIP_VIEWPORT_MARGIN * 2.0 - 20.0).max(40.0);
        let text_size =
            self.text_measurer
                .measure_text(&state.text, TextStyle::Caption.style_id(), max_text_w);
        let clamped_rect = state.compute_clamped_rect(text_size, self.viewport);
        let radius = FluentCornerRadius::control();

        self.tooltip_commands
            .fill_rounded_rect(clamped_rect, radius, self.theme.card_bg);
        self.tooltip_commands.stroke_rounded_rect(
            clamped_rect,
            radius,
            self.theme.control_stroke,
            1.0,
        );
        self.tooltip_commands.draw_text(
            clamped_rect.inset(Edges::symmetric(8.0, 4.0)),
            &state.text,
            TextStyle::Caption.style_id(),
            self.theme.text_primary,
            TextAlign::Start,
        );

        let tip_a11y_id = self.alloc_synthetic_node_id();
        let tip_node = AccessibleNode::new(
            tip_a11y_id,
            AccessibleRole::Tooltip,
            &state.text,
            clamped_rect,
        );
        self.a11y_nodes.push(tip_node);

        self.tooltips.push(TooltipMetrics {
            visible: true,
            rect: Some(clamped_rect),
            text: state.text.clone(),
            target_key: state.target_key.clone(),
        });
        vec![tip_a11y_id]
    }
}
