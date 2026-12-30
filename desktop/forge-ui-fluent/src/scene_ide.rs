//! NaN-safe Fluent 2 scene lowering, display-list emission, hit-testing metrics, and UI
//! Automation accessibility snapshots for Phase 34A IDE/App Shell controls:
//! [`DockLayout`], [`DiffViewerState`], [`StatusBarState`], and [`ContextMenuState`].

use core::ops::Range;

use forge_ui_core::{
    AccessibleNode, AccessibleRole, Color, CornerRadius, InteractionMode, InteractiveNode,
    LayoutStyle, Length, LiveRegion, NodeId, Point, Rect, ScrollState, TextAlign,
};

use crate::diff_viewer::{DiffRowKind, DiffViewMode, DiffViewerState};
use crate::dock_layout::{
    DOCK_DEFAULT_DIVIDER_PX, DOCK_DEFAULT_MIN_PANE_PX, DockAxis, DockLayout, DockLayoutGeometry,
    DockNode,
};
use crate::scene::{COMBO_Z_POPUP, EmitContext, LowerContext, SCROLLBAR_RESERVE_WIDTH};
use crate::status_bar::{
    CONTEXT_MENU_ITEM_HEIGHT_PX, CONTEXT_MENU_PADDING_PX, CONTEXT_MENU_SEPARATOR_HEIGHT_PX,
    ContextMenuItem, ContextMenuState, STATUS_BAR_HEIGHT_PX, StatusBarAlignment, StatusBarItem,
    StatusBarState,
};
use crate::theme::{FluentCornerRadius, TextStyle};

const DIFF_HEADER_HEIGHT_PX: f32 = 28.0;
const DIFF_GUTTER_WIDTH_PX: f32 = 46.0;
const CONTEXT_MENU_Z_BASE: i32 = COMBO_Z_POPUP + 20;

const fn sanitize_coord(v: f32) -> f32 {
    if v.is_finite() { v } else { 0.0 }
}

const fn sanitize_dim(v: f32) -> f32 {
    if v.is_finite() && v > 0.0 { v } else { 0.0 }
}

const fn safe_rect(x: f32, y: f32, width: f32, height: f32) -> Rect {
    Rect::new(
        sanitize_coord(x),
        sanitize_coord(y),
        sanitize_dim(width),
        sanitize_dim(height),
    )
}

/// Layout and hit-testing metrics captured for a compiled
/// [`Widget::DockLayout`](crate::Widget::DockLayout).
#[derive(Debug, Clone, PartialEq)]
pub struct DockLayoutMetrics {
    /// Layout node identifier of the dock workspace surface.
    pub node_id: NodeId,
    /// Registered stable key.
    pub key: String,
    /// Outer bounding rectangle of the dock workspace in DIPs.
    pub rect: Rect,
    /// Solved leaf pane and split divider geometry.
    pub geometry: DockLayoutGeometry,
    /// Materialized `(pane_id, tab_index, Rect)` hit regions for pane header tabs.
    pub tab_rects: Vec<(String, usize, Rect)>,
    /// Materialized `(pane_id, tab_id, Rect)` hit regions for tab close buttons.
    pub close_rects: Vec<(String, String, Rect)>,
    /// Currently focused pane identifier, if any.
    pub focused_pane: Option<String>,
}

/// Layout, gutter, and virtualization metrics captured for a compiled
/// [`Widget::DiffViewer`](crate::Widget::DiffViewer).
#[derive(Debug, Clone, PartialEq)]
pub struct DiffViewerMetrics {
    /// Layout node identifier of the diff viewer surface.
    pub node_id: NodeId,
    /// Registered stable key.
    pub key: String,
    /// Outer diff viewer bounding rectangle in DIPs.
    pub rect: Rect,
    /// Header bar rectangle displaying diff summary and mode.
    pub header_rect: Rect,
    /// Scrollable diff body clipping rectangle in DIPs.
    pub content_rect: Rect,
    /// Computed strictly `O(visible)` rendered row range (`start..end`).
    pub visible_range: Range<usize>,
    /// Effective row height in DIPs.
    pub row_height_px: f32,
    /// Clamped vertical scroll offset in DIPs.
    pub scroll_top_px: f32,
    /// Total logical aligned diff row count.
    pub total_rows: usize,
    /// Exact number of diff rows materialized in this frame (`== visible_range.len()`).
    pub rendered_rows: usize,
    /// Active view mode (`SideBySide` or `Unified`).
    pub mode: DiffViewMode,
}

/// Layout and segment hit-testing metrics captured for a compiled
/// [`Widget::StatusBar`](crate::Widget::StatusBar).
#[derive(Debug, Clone, PartialEq)]
pub struct StatusBarMetrics {
    /// Layout node identifier of the status bar strip.
    pub node_id: NodeId,
    /// Registered stable key.
    pub key: String,
    /// Outer status bar rectangle in DIPs.
    pub rect: Rect,
    /// Materialized `(item_id, Rect)` bounding rectangles for rendered status segments.
    pub item_rects: Vec<(String, Rect)>,
    /// Concatenated UIA `Status` summary string.
    pub summary: String,
}

/// Layout and popup hit-testing metrics captured for a compiled
/// [`Widget::ContextMenu`](crate::Widget::ContextMenu).
#[derive(Debug, Clone, PartialEq)]
pub struct ContextMenuMetrics {
    /// Layout node identifier of the context menu overlay host.
    pub node_id: NodeId,
    /// Registered stable key.
    pub key: String,
    /// Whether the context menu is currently open.
    pub open: bool,
    /// Clamped outer rectangles for the root popup and any open nested submenus.
    pub panel_rects: Vec<Rect>,
    /// Materialized `(index_path, Rect)` hit regions for rendered menu items.
    pub item_rects: Vec<(Vec<usize>, Rect)>,
}

impl LowerContext<'_> {
    pub(crate) fn dock_layout_layout_style(width: Length, height: Length) -> LayoutStyle {
        let resolved_height = match height {
            Length::Auto => Length::Fixed(240.0),
            other => other,
        };
        LayoutStyle::leaf()
            .with_width(width)
            .with_height(resolved_height)
            .with_min_size(220.0, 120.0)
            .with_interaction(InteractionMode::None)
    }

    pub(crate) fn diff_viewer_layout_style(
        state: &DiffViewerState,
        width: Length,
        height: Length,
    ) -> LayoutStyle {
        let default_h = sanitize_dim(state.viewport_height_px).max(160.0);
        let resolved_height = match height {
            Length::Auto => Length::Fixed(default_h),
            other => other,
        };
        LayoutStyle::leaf()
            .with_width(width)
            .with_height(resolved_height)
            .with_min_size(240.0, 120.0)
            .with_interaction(if state.enabled {
                InteractionMode::Enabled { focusable: true }
            } else {
                InteractionMode::Disabled
            })
    }

    pub(crate) fn status_bar_layout_style(width: Length) -> LayoutStyle {
        LayoutStyle::leaf()
            .with_width(width)
            .with_height(Length::Fixed(STATUS_BAR_HEIGHT_PX))
            .with_min_size(120.0, STATUS_BAR_HEIGHT_PX)
            .with_interaction(InteractionMode::None)
    }

    pub(crate) fn context_menu_layout_style() -> LayoutStyle {
        LayoutStyle::leaf()
            .with_width(Length::Fill)
            .with_height(Length::Fill)
            .with_interaction(InteractionMode::None)
            .with_z_index(CONTEXT_MENU_Z_BASE)
    }
}

impl EmitContext<'_> {
    #[allow(clippy::too_many_lines)]
    pub(crate) fn emit_dock_layout(
        &mut self,
        node_id: NodeId,
        rect: Rect,
        state: &DockLayout,
        min_pane_px: f32,
        divider_px: f32,
        key: Option<&str>,
    ) -> Vec<NodeId> {
        let dock_key = key.unwrap_or("dock_layout").to_owned();
        let outer = safe_rect(rect.x, rect.y, rect.width, rect.height);
        let radius = FluentCornerRadius::card();

        self.display_list
            .fill_rounded_rect(outer, radius, self.theme.canvas_bg);
        self.display_list
            .stroke_rounded_rect(outer, radius, self.theme.card_stroke, 1.0);

        let inner = safe_rect(
            outer.x + 2.0,
            outer.y + 2.0,
            (outer.width - 4.0).max(0.0),
            (outer.height - 4.0).max(0.0),
        );
        let eff_min = if min_pane_px.is_finite() && min_pane_px > 0.0 {
            min_pane_px
        } else {
            DOCK_DEFAULT_MIN_PANE_PX
        };
        let eff_div = if divider_px.is_finite() && divider_px > 0.0 {
            divider_px
        } else {
            DOCK_DEFAULT_DIVIDER_PX
        };
        let geom = state.compute_layout(inner, eff_min, eff_div);

        let mut tab_rects = Vec::new();
        let mut close_rects = Vec::new();
        let mut root_children = Vec::new();

        // Emit split dividers with Fluent 2 center grip pills and UIA Splitter roles.
        for (div_idx, div) in geom.dividers.iter().enumerate() {
            let drect = safe_rect(div.rect.x, div.rect.y, div.rect.width, div.rect.height);
            if drect.is_empty() {
                continue;
            }
            self.display_list
                .fill_rounded_rect(drect, CornerRadius::ZERO, self.theme.card_stroke);

            // Subtle centered grip pill along the divider axis.
            let grip_rect = match div.axis {
                DockAxis::Horizontal => {
                    let gw = (drect.width - 2.0).clamp(2.0, 4.0);
                    let gh = (drect.height * 0.25).clamp(16.0, 40.0).min(drect.height);
                    safe_rect(
                        drect.x + (drect.width - gw) * 0.5,
                        drect.y + (drect.height - gh) * 0.5,
                        gw,
                        gh,
                    )
                }
                DockAxis::Vertical => {
                    let gw = (drect.width * 0.25).clamp(16.0, 40.0).min(drect.width);
                    let gh = (drect.height - 2.0).clamp(2.0, 4.0);
                    safe_rect(
                        drect.x + (drect.width - gw) * 0.5,
                        drect.y + (drect.height - gh) * 0.5,
                        gw,
                        gh,
                    )
                }
            };
            self.display_list.fill_rounded_rect(
                grip_rect,
                CornerRadius::uniform(2.0),
                self.theme.text_secondary.with_alpha(0.55),
            );

            let split_id = self.alloc_synthetic_node_id();
            let mut split_node = AccessibleNode::new(
                split_id,
                AccessibleRole::Splitter,
                format!("Dock Divider {}", div_idx + 1),
                drect,
            );
            split_node.parent = Some(node_id);
            split_node.range_min = Some(0.1);
            split_node.range_max = Some(0.9);
            split_node.range_value = Some(f64::from(div.ratio));
            split_node.range_step = Some(0.05);
            self.a11y_nodes.push(split_node);
            root_children.push(split_id);
        }

        // Emit each leaf pane: border, header tab strip, close buttons, and body caption.
        for pane_rect in &geom.panes {
            let prect = safe_rect(
                pane_rect.rect.x,
                pane_rect.rect.y,
                pane_rect.rect.width,
                pane_rect.rect.height,
            );
            if prect.is_empty() {
                continue;
            }
            let is_focused = state.focused_pane() == Some(pane_rect.pane_id.as_str());
            let pane_radius = FluentCornerRadius::control();
            self.display_list
                .fill_rounded_rect(prect, pane_radius, self.theme.card_bg);
            self.display_list.stroke_rounded_rect(
                prect,
                pane_radius,
                if is_focused {
                    if self.theme.is_high_contrast() {
                        self.theme.focus_ring
                    } else {
                        self.theme.accent_fill
                    }
                } else {
                    self.theme.card_stroke
                },
                if is_focused { 1.5 } else { 1.0 },
            );

            let hrect = safe_rect(
                pane_rect.header_rect.x + 1.0,
                pane_rect.header_rect.y + 1.0,
                (pane_rect.header_rect.width - 2.0).max(0.0),
                (pane_rect.header_rect.height - 1.0).max(0.0),
            );
            let crect = safe_rect(
                pane_rect.content_rect.x + 1.0,
                pane_rect.content_rect.y,
                (pane_rect.content_rect.width - 2.0).max(0.0),
                (pane_rect.content_rect.height - 1.0).max(0.0),
            );

            // Header background & bottom separator.
            if !hrect.is_empty() {
                self.display_list.fill_rounded_rect(
                    hrect,
                    CornerRadius::ZERO,
                    self.theme.control_fill,
                );
                self.display_list.draw_line(
                    Point::new(hrect.left(), hrect.bottom()),
                    Point::new(hrect.right(), hrect.bottom()),
                    self.theme.card_stroke,
                    1.0,
                );
            }

            let pane_a11y_id = self.alloc_synthetic_node_id();
            let tab_strip_id = self.alloc_synthetic_node_id();
            let mut tab_strip_children = Vec::new();
            let mut active_title = String::from("(empty)");

            if let Some(DockNode::Pane {
                tabs, active_tab, ..
            }) = state.find_pane(&pane_rect.pane_id)
            {
                if let Some(active) = tabs.get(*active_tab) {
                    active_title.clone_from(&active.title);
                }

                let tab_count = tabs.len().max(1);
                #[allow(clippy::cast_precision_loss)]
                let slot_w = (hrect.width / (tab_count as f32)).clamp(48.0, 170.0);
                let mut cursor_x = hrect.x + 2.0;

                self.display_list.push_clip(hrect);
                for (tab_idx, tab) in tabs.iter().enumerate() {
                    let avail_w = (hrect.right() - cursor_x - 2.0).max(0.0);
                    let tw = slot_w.min(avail_w);
                    if tw < 16.0 || hrect.height < 10.0 {
                        break;
                    }
                    let trect =
                        safe_rect(cursor_x, hrect.y + 2.0, tw, (hrect.height - 4.0).max(8.0));
                    cursor_x = trect.right() + 3.0;
                    let is_active = tab_idx == *active_tab;

                    if is_active {
                        self.display_list.fill_rounded_rect(
                            trect,
                            FluentCornerRadius::control(),
                            self.theme.card_bg,
                        );
                        self.display_list.fill_rounded_rect(
                            safe_rect(
                                trect.x + 4.0,
                                trect.bottom() - 2.5,
                                (trect.width - 8.0).max(4.0),
                                2.5,
                            ),
                            CornerRadius::uniform(1.0),
                            self.theme.accent_fill,
                        );
                    }

                    let close_reserve = if tab.closable && trect.width >= 44.0 {
                        20.0
                    } else {
                        4.0
                    };
                    let display_title = if tab.modified {
                        format!("● {}", tab.title)
                    } else {
                        tab.title.clone()
                    };
                    self.display_list.draw_text(
                        safe_rect(
                            trect.x + 6.0,
                            trect.y + 2.0,
                            (trect.width - 8.0 - close_reserve).max(0.0),
                            (trect.height - 4.0).max(0.0),
                        ),
                        &display_title,
                        if is_active {
                            TextStyle::BodyStrong.style_id()
                        } else {
                            TextStyle::Caption.style_id()
                        },
                        if is_active {
                            self.theme.text_primary
                        } else {
                            self.theme.text_secondary
                        },
                        TextAlign::Start,
                    );

                    let tab_btn_id = self.alloc_synthetic_node_id();
                    let tab_order = self.next_extra_order();
                    let tab_hit_rect = safe_rect(
                        trect.x,
                        trect.y,
                        (trect.width - close_reserve).max(12.0),
                        trect.height,
                    );
                    tab_rects.push((pane_rect.pane_id.clone(), tab_idx, tab_hit_rect));
                    self.push_extra_interactive(
                        InteractiveNode {
                            id: tab_btn_id,
                            rect: tab_hit_rect,
                            clip: Some(hrect),
                            enabled: true,
                            focusable: true,
                            accepts_text: false,
                            accepts_type_ahead: false,
                            focus_trap: false,
                            z_index: 1,
                            order: tab_order,
                        },
                        Some(format!("{dock_key}::tab::{}::{tab_idx}", pane_rect.pane_id)),
                    );

                    let mut tab_item_children = Vec::new();
                    if tab.closable && trect.width >= 44.0 {
                        let cl_rect = safe_rect(
                            trect.right() - 18.0,
                            trect.y + ((trect.height - 16.0) * 0.5).max(0.0),
                            16.0,
                            16.0_f32.min(trect.height),
                        );
                        self.display_list.draw_text(
                            cl_rect,
                            "✕",
                            TextStyle::Caption.style_id(),
                            self.theme.text_secondary,
                            TextAlign::Center,
                        );
                        let close_id = self.alloc_synthetic_node_id();
                        let close_order = self.next_extra_order();
                        close_rects.push((pane_rect.pane_id.clone(), tab.id.clone(), cl_rect));
                        self.push_extra_interactive(
                            InteractiveNode {
                                id: close_id,
                                rect: cl_rect,
                                clip: Some(hrect),
                                enabled: true,
                                focusable: true,
                                accepts_text: false,
                                accepts_type_ahead: false,
                                focus_trap: false,
                                z_index: 2,
                                order: close_order,
                            },
                            Some(format!(
                                "{dock_key}::close::{}::{}",
                                pane_rect.pane_id, tab.id
                            )),
                        );
                        let mut close_a11y = AccessibleNode::new(
                            close_id,
                            AccessibleRole::Button,
                            format!("Close {}", tab.title),
                            cl_rect,
                        );
                        close_a11y.parent = Some(tab_btn_id);
                        self.a11y_nodes.push(close_a11y);
                        tab_item_children.push(close_id);
                    }

                    let mut tab_a11y =
                        AccessibleNode::new(tab_btn_id, AccessibleRole::TabItem, &tab.title, trect);
                    tab_a11y.parent = Some(tab_strip_id);
                    tab_a11y.selected = Some(is_active);
                    tab_a11y.focused = is_focused && is_active;
                    tab_a11y.position_in_set = Some(tab_idx + 1);
                    tab_a11y.size_of_set = Some(tabs.len());
                    tab_a11y.children = tab_item_children;
                    self.a11y_nodes.push(tab_a11y);
                    tab_strip_children.push(tab_btn_id);
                }
                self.display_list.pop_clip();
            }

            // Pane content summary text & focus hit area.
            if !crect.is_empty() {
                self.display_list.push_clip(crect);
                let body_caption = format!(
                    "{active_title} · {} ({} tab{})",
                    pane_rect.pane_id,
                    pane_rect.tab_count,
                    if pane_rect.tab_count == 1 { "" } else { "s" }
                );
                self.display_list.draw_text(
                    safe_rect(
                        crect.x + 10.0,
                        crect.y + 8.0,
                        (crect.width - 20.0).max(0.0),
                        22.0,
                    ),
                    &body_caption,
                    TextStyle::Body.style_id(),
                    if is_focused {
                        self.theme.text_primary
                    } else {
                        self.theme.text_secondary
                    },
                    TextAlign::Start,
                );
                self.display_list.pop_clip();

                let focus_id = self.alloc_synthetic_node_id();
                let focus_order = self.next_extra_order();
                self.push_extra_interactive(
                    InteractiveNode {
                        id: focus_id,
                        rect: crect,
                        clip: Some(prect),
                        enabled: true,
                        focusable: false,
                        accepts_text: false,
                        accepts_type_ahead: false,
                        focus_trap: false,
                        z_index: 0,
                        order: focus_order,
                    },
                    Some(format!("{dock_key}::focus::{}", pane_rect.pane_id)),
                );
            }

            let mut pane_children = Vec::new();
            if !tab_strip_children.is_empty() && !hrect.is_empty() {
                let mut tab_strip_a11y = AccessibleNode::new(
                    tab_strip_id,
                    AccessibleRole::Tab,
                    format!("{} Tabs", pane_rect.pane_id),
                    hrect,
                );
                tab_strip_a11y.parent = Some(pane_a11y_id);
                tab_strip_a11y.size_of_set = Some(pane_rect.tab_count);
                tab_strip_a11y.children = tab_strip_children;
                self.a11y_nodes.push(tab_strip_a11y);
                pane_children.push(tab_strip_id);
            }

            let mut pane_a11y = AccessibleNode::new(
                pane_a11y_id,
                AccessibleRole::Group,
                format!("Dock Pane {}", pane_rect.pane_id),
                prect,
            );
            pane_a11y.parent = Some(node_id);
            pane_a11y.value = Some(active_title);
            pane_a11y.children = pane_children;
            self.a11y_nodes.push(pane_a11y);
            root_children.push(pane_a11y_id);
        }

        let mut root_a11y =
            AccessibleNode::new(node_id, AccessibleRole::Group, "Dock Layout", outer);
        root_a11y.value = Some(format!(
            "{} pane(s), focused: {}",
            geom.panes.len(),
            state.focused_pane().unwrap_or("none")
        ));
        root_a11y.children = root_children;
        self.a11y_nodes.push(root_a11y);

        self.dock_layouts.push(DockLayoutMetrics {
            node_id,
            key: dock_key,
            rect: outer,
            geometry: geom,
            tab_rects,
            close_rects,
            focused_pane: state.focused_pane.clone(),
        });

        vec![node_id]
    }

    #[allow(clippy::too_many_lines)]
    pub(crate) fn emit_diff_viewer(
        &mut self,
        node_id: NodeId,
        rect: Rect,
        state: &DiffViewerState,
        key: Option<&str>,
    ) -> Vec<NodeId> {
        let diff_key = key.unwrap_or("diff_viewer").to_owned();
        let outer = safe_rect(rect.x, rect.y, rect.width, rect.height);
        let radius = FluentCornerRadius::card();
        let focused = state.enabled && self.input_state.is_focused(node_id);

        let surface_bg = if self.theme.is_high_contrast() {
            self.theme.canvas_bg
        } else if self.theme.is_dark() {
            Color::from_rgb_u8(28, 28, 32)
        } else {
            self.theme.card_bg
        };
        let gutter_bg = if self.theme.is_high_contrast() {
            self.theme.canvas_bg
        } else if self.theme.is_dark() {
            Color::from_rgb_u8(36, 36, 42)
        } else {
            self.theme.canvas_bg
        };

        self.display_list
            .fill_rounded_rect(outer, radius, surface_bg);
        self.display_list.stroke_rounded_rect(
            outer,
            radius,
            if focused {
                self.theme.focus_ring
            } else {
                self.theme.card_stroke
            },
            if focused { 1.5 } else { 1.0 },
        );

        let header_h = DIFF_HEADER_HEIGHT_PX.min((outer.height - 2.0).max(0.0));
        let header_rect = safe_rect(
            outer.x + 1.0,
            outer.y + 1.0,
            (outer.width - 2.0).max(0.0),
            header_h,
        );
        let content_w = (outer.width - SCROLLBAR_RESERVE_WIDTH - 2.0).max(0.0);
        let content_h = (outer.height - header_h - 2.0).max(0.0);
        let content_rect = safe_rect(outer.x + 1.0, header_rect.bottom(), content_w, content_h);

        let uia = state.uia_metadata();
        if !header_rect.is_empty() {
            self.display_list.fill_rounded_rect(
                header_rect,
                CornerRadius::ZERO,
                self.theme.control_fill,
            );
            self.display_list.draw_line(
                Point::new(header_rect.left(), header_rect.bottom()),
                Point::new(header_rect.right(), header_rect.bottom()),
                self.theme.card_stroke,
                1.0,
            );
            self.display_list.draw_text(
                safe_rect(
                    header_rect.x + 10.0,
                    header_rect.y + 5.0,
                    (header_rect.width * 0.5 - 12.0).max(0.0),
                    (header_rect.height - 8.0).max(0.0),
                ),
                format!(
                    "{} ({} -> {})",
                    state.title, state.left_label, state.right_label
                ),
                TextStyle::BodyStrong.style_id(),
                self.theme.text_primary,
                TextAlign::Start,
            );
            self.display_list.draw_text(
                safe_rect(
                    header_rect.x + header_rect.width * 0.5,
                    header_rect.y + 5.0,
                    (header_rect.width * 0.5 - 10.0).max(0.0),
                    (header_rect.height - 8.0).max(0.0),
                ),
                &uia.summary,
                TextStyle::Caption.style_id(),
                self.theme.text_secondary,
                TextAlign::End,
            );
        }

        let row_h = sanitize_dim(state.row_height_px).max(14.0);
        let total_rows = state.document.rows.len();
        #[allow(clippy::cast_precision_loss)]
        let total_content_h = (total_rows as f32) * row_h;
        let max_scroll = (total_content_h - content_rect.height).max(0.0);
        let scroll_top = sanitize_coord(state.scroll_top_px).clamp(0.0, max_scroll);
        let visible_range = state.visible_range(scroll_top, content_rect.height, row_h);
        let visible_slice = &state.document.rows[visible_range.clone()];

        let added_bg = if self.theme.is_high_contrast() {
            Color::from_rgb_u8(0, 48, 0)
        } else {
            self.theme.success.with_alpha(0.16)
        };
        let removed_bg = if self.theme.is_high_contrast() {
            Color::from_rgb_u8(64, 0, 0)
        } else {
            self.theme.danger.with_alpha(0.16)
        };
        let modified_unified_bg = if self.theme.is_high_contrast() {
            Color::from_rgb_u8(48, 40, 0)
        } else {
            self.theme.warning.with_alpha(0.16)
        };

        let active_hunk_range = state
            .active_hunk
            .and_then(|idx| state.document.hunks.get(idx))
            .map(|h| h.start_row..h.end_row);

        let list_id = self.alloc_synthetic_node_id();
        let mut list_children = Vec::with_capacity(visible_slice.len());

        if !content_rect.is_empty() {
            self.display_list.push_clip(content_rect);
            let half_w = (content_rect.width * 0.5).max(1.0);
            if state.mode == DiffViewMode::SideBySide {
                self.display_list.draw_line(
                    Point::new(content_rect.x + half_w, content_rect.top()),
                    Point::new(content_rect.x + half_w, content_rect.bottom()),
                    self.theme.card_stroke,
                    1.0,
                );
            }

            for (offset, row) in visible_slice.iter().enumerate() {
                let row_idx = visible_range.start + offset;
                #[allow(clippy::cast_precision_loss)]
                let row_y = content_rect.y + ((row_idx as f32) * row_h - scroll_top);
                let row_rect = safe_rect(content_rect.x, row_y, content_rect.width, row_h);
                let in_active_hunk = active_hunk_range
                    .as_ref()
                    .is_some_and(|rng| rng.contains(&row_idx));

                match state.mode {
                    DiffViewMode::SideBySide => {
                        let left_pane = safe_rect(content_rect.x, row_y, half_w, row_h);
                        let right_pane = safe_rect(
                            content_rect.x + half_w + 1.0,
                            row_y,
                            (half_w - 1.0).max(0.0),
                            row_h,
                        );
                        let gutter_w = DIFF_GUTTER_WIDTH_PX.min(half_w * 0.35);

                        // Gutters.
                        self.display_list.fill_rounded_rect(
                            safe_rect(left_pane.x, row_y, gutter_w, row_h),
                            CornerRadius::ZERO,
                            gutter_bg,
                        );
                        self.display_list.fill_rounded_rect(
                            safe_rect(right_pane.x, row_y, gutter_w, row_h),
                            CornerRadius::ZERO,
                            gutter_bg,
                        );

                        // Tint bands by row kind.
                        match row.kind {
                            DiffRowKind::Added => {
                                self.display_list.fill_rounded_rect(
                                    safe_rect(
                                        right_pane.x + gutter_w,
                                        row_y,
                                        (right_pane.width - gutter_w).max(0.0),
                                        row_h,
                                    ),
                                    CornerRadius::ZERO,
                                    added_bg,
                                );
                            }
                            DiffRowKind::Removed => {
                                self.display_list.fill_rounded_rect(
                                    safe_rect(
                                        left_pane.x + gutter_w,
                                        row_y,
                                        (left_pane.width - gutter_w).max(0.0),
                                        row_h,
                                    ),
                                    CornerRadius::ZERO,
                                    removed_bg,
                                );
                            }
                            DiffRowKind::Modified => {
                                self.display_list.fill_rounded_rect(
                                    safe_rect(
                                        left_pane.x + gutter_w,
                                        row_y,
                                        (left_pane.width - gutter_w).max(0.0),
                                        row_h,
                                    ),
                                    CornerRadius::ZERO,
                                    removed_bg,
                                );
                                self.display_list.fill_rounded_rect(
                                    safe_rect(
                                        right_pane.x + gutter_w,
                                        row_y,
                                        (right_pane.width - gutter_w).max(0.0),
                                        row_h,
                                    ),
                                    CornerRadius::ZERO,
                                    added_bg,
                                );
                            }
                            DiffRowKind::Unchanged => {}
                        }

                        if let Some(ln) = row.left_line {
                            self.display_list.draw_text(
                                safe_rect(
                                    left_pane.x + 2.0,
                                    row_y + 2.0,
                                    (gutter_w - 6.0).max(0.0),
                                    row_h - 2.0,
                                ),
                                format!("{ln}"),
                                TextStyle::Caption.style_id(),
                                self.theme.text_secondary,
                                TextAlign::End,
                            );
                        }
                        if let Some(rn) = row.right_line {
                            self.display_list.draw_text(
                                safe_rect(
                                    right_pane.x + 2.0,
                                    row_y + 2.0,
                                    (gutter_w - 6.0).max(0.0),
                                    row_h - 2.0,
                                ),
                                format!("{rn}"),
                                TextStyle::Caption.style_id(),
                                self.theme.text_secondary,
                                TextAlign::End,
                            );
                        }
                        if !row.left_text.is_empty() {
                            self.display_list.draw_text(
                                safe_rect(
                                    left_pane.x + gutter_w + 6.0,
                                    row_y + 2.0,
                                    (left_pane.width - gutter_w - 10.0).max(0.0),
                                    row_h - 2.0,
                                ),
                                &row.left_text,
                                TextStyle::Caption.style_id(),
                                self.theme.text_primary,
                                TextAlign::Start,
                            );
                        }
                        if !row.right_text.is_empty() {
                            self.display_list.draw_text(
                                safe_rect(
                                    right_pane.x + gutter_w + 6.0,
                                    row_y + 2.0,
                                    (right_pane.width - gutter_w - 10.0).max(0.0),
                                    row_h - 2.0,
                                ),
                                &row.right_text,
                                TextStyle::Caption.style_id(),
                                self.theme.text_primary,
                                TextAlign::Start,
                            );
                        }
                    }
                    DiffViewMode::Unified => {
                        let gutter_w = (DIFF_GUTTER_WIDTH_PX * 1.5).min(content_rect.width * 0.3);
                        self.display_list.fill_rounded_rect(
                            safe_rect(row_rect.x, row_y, gutter_w, row_h),
                            CornerRadius::ZERO,
                            gutter_bg,
                        );
                        let (tint, marker, display_text) = match row.kind {
                            DiffRowKind::Added => (Some(added_bg), "+", row.right_text.clone()),
                            DiffRowKind::Removed => (Some(removed_bg), "-", row.left_text.clone()),
                            DiffRowKind::Modified => (
                                Some(modified_unified_bg),
                                "~",
                                format!("{} -> {}", row.left_text, row.right_text),
                            ),
                            DiffRowKind::Unchanged => (None, " ", row.left_text.clone()),
                        };
                        if let Some(bg) = tint {
                            self.display_list.fill_rounded_rect(
                                safe_rect(
                                    row_rect.x + gutter_w,
                                    row_y,
                                    (row_rect.width - gutter_w).max(0.0),
                                    row_h,
                                ),
                                CornerRadius::ZERO,
                                bg,
                            );
                        }
                        let l_str = row.left_line.map_or_else(String::new, |n| n.to_string());
                        let r_str = row.right_line.map_or_else(String::new, |n| n.to_string());
                        self.display_list.draw_text(
                            safe_rect(
                                row_rect.x + 2.0,
                                row_y + 2.0,
                                (gutter_w - 6.0).max(0.0),
                                row_h - 2.0,
                            ),
                            format!("{l_str:>3} {r_str:>3}"),
                            TextStyle::Caption.style_id(),
                            self.theme.text_secondary,
                            TextAlign::End,
                        );
                        self.display_list.draw_text(
                            safe_rect(
                                row_rect.x + gutter_w + 6.0,
                                row_y + 2.0,
                                (row_rect.width - gutter_w - 10.0).max(0.0),
                                row_h - 2.0,
                            ),
                            format!("{marker} {display_text}"),
                            TextStyle::Caption.style_id(),
                            self.theme.text_primary,
                            TextAlign::Start,
                        );
                    }
                }

                if in_active_hunk {
                    self.display_list.fill_rounded_rect(
                        safe_rect(content_rect.x, row_y, 3.0, row_h),
                        CornerRadius::ZERO,
                        self.theme.accent_fill,
                    );
                }

                let item_id = self.alloc_synthetic_node_id();
                let item_name = match row.kind {
                    DiffRowKind::Added => {
                        format!("Added line {}", row.right_line.unwrap_or(row_idx + 1))
                    }
                    DiffRowKind::Removed => {
                        format!("Removed line {}", row.left_line.unwrap_or(row_idx + 1))
                    }
                    DiffRowKind::Modified => format!(
                        "Modified line {} -> {}",
                        row.left_line.unwrap_or(row_idx + 1),
                        row.right_line.unwrap_or(row_idx + 1)
                    ),
                    DiffRowKind::Unchanged => {
                        format!("Unchanged line {}", row.left_line.unwrap_or(row_idx + 1))
                    }
                };
                let clamped_item_rect = row_rect.intersect(content_rect).unwrap_or_else(|| {
                    safe_rect(
                        content_rect.x,
                        content_rect.y,
                        content_rect.width.max(1.0),
                        1.0,
                    )
                });
                let mut item_node = AccessibleNode::new(
                    item_id,
                    AccessibleRole::ListItem,
                    item_name,
                    clamped_item_rect,
                );
                item_node.parent = Some(list_id);
                item_node.selected = Some(in_active_hunk);
                item_node.position_in_set = Some(row_idx + 1);
                item_node.size_of_set = Some(total_rows);
                self.a11y_nodes.push(item_node);
                list_children.push(item_id);
            }
            self.display_list.pop_clip();
        }

        // Scrollbar & scroll target registration.
        let mut scroll_state = ScrollState::new(total_content_h, content_rect.height);
        scroll_state.set_offset(scroll_top);
        self.emit_overlay_scrollbar(outer, scroll_state);
        self.scroll_views.push(crate::scene::ScrollViewMetrics {
            node_id,
            key: diff_key.clone(),
            rect: outer,
            state: scroll_state,
        });

        let status_id = self.alloc_synthetic_node_id();
        let mut status_node = AccessibleNode::new(
            status_id,
            AccessibleRole::Status,
            format!("{} Summary", state.title),
            if header_rect.is_empty() {
                outer
            } else {
                header_rect
            },
        );
        status_node.parent = Some(node_id);
        status_node.value = Some(uia.summary.clone());
        status_node.live_region = LiveRegion::Polite;
        self.a11y_nodes.push(status_node);

        let mut root_children = vec![status_id];
        if !content_rect.is_empty() {
            let mut list_node = AccessibleNode::new(
                list_id,
                AccessibleRole::List,
                format!("{} Diff Rows", state.title),
                content_rect,
            );
            list_node.parent = Some(node_id);
            list_node.size_of_set = Some(total_rows);
            list_node.children = list_children;
            self.a11y_nodes.push(list_node);
            root_children.push(list_id);
        }

        let mut root_node = AccessibleNode::new(node_id, AccessibleRole::Group, uia.name, outer);
        root_node.value = Some(uia.summary);
        root_node.enabled = state.enabled;
        root_node.focused = focused;
        root_node.children = root_children;
        self.a11y_nodes.push(root_node);

        let rendered_rows = visible_range.len();
        self.diff_viewers.push(DiffViewerMetrics {
            node_id,
            key: diff_key,
            rect: outer,
            header_rect,
            content_rect,
            visible_range,
            row_height_px: row_h,
            scroll_top_px: scroll_top,
            total_rows,
            rendered_rows,
            mode: state.mode,
        });

        vec![node_id]
    }

    #[allow(clippy::too_many_lines)]
    pub(crate) fn emit_status_bar(
        &mut self,
        node_id: NodeId,
        rect: Rect,
        state: &StatusBarState,
        key: Option<&str>,
    ) -> Vec<NodeId> {
        let bar_key = key.unwrap_or("status_bar").to_owned();
        let outer = safe_rect(rect.x, rect.y, rect.width, rect.height);

        self.display_list
            .fill_rounded_rect(outer, CornerRadius::ZERO, self.theme.control_fill);
        self.display_list.draw_line(
            Point::new(outer.left(), outer.top()),
            Point::new(outer.right(), outer.top()),
            self.theme.card_stroke,
            1.0,
        );

        let left_items = state.items_in_slot(StatusBarAlignment::Left);
        let center_items = state.items_in_slot(StatusBarAlignment::Center);
        let right_items = state.items_in_slot(StatusBarAlignment::Right);

        let mut item_rects = Vec::with_capacity(state.items.len());
        let mut child_a11y_ids = Vec::with_capacity(state.items.len());
        let seg_h = (outer.height - 4.0).max(16.0);
        let seg_y = outer.y + ((outer.height - seg_h) * 0.5).max(0.0);
        let gap = 6.0;

        self.display_list.push_clip(outer);

        // 1. Left slot.
        let mut left_cursor = outer.x + 8.0;
        for item in left_items {
            let w = self.measure_status_item_width(item);
            let srect = safe_rect(left_cursor, seg_y, w, seg_h);
            left_cursor = srect.right() + gap;
            if srect.x < outer.right() {
                let id =
                    self.emit_status_bar_item(node_id, &bar_key, item, srect, state.enabled, outer);
                item_rects.push((item.id.clone(), srect));
                child_a11y_ids.push(id);
            }
        }

        // 2. Right slot (laid out right-to-left so rightmost items anchor cleanly).
        let mut right_cursor = outer.right() - 8.0;
        for item in right_items.into_iter().rev() {
            let w = self.measure_status_item_width(item);
            let sx = (right_cursor - w).max(left_cursor);
            let eff_w = (right_cursor - sx).max(0.0);
            if eff_w >= 12.0 {
                let srect = safe_rect(sx, seg_y, eff_w, seg_h);
                right_cursor = srect.x - gap;
                let id =
                    self.emit_status_bar_item(node_id, &bar_key, item, srect, state.enabled, outer);
                item_rects.push((item.id.clone(), srect));
                child_a11y_ids.push(id);
            }
        }

        // 3. Center slot (centered inside remaining middle gap).
        if !center_items.is_empty() {
            let widths: Vec<f32> = center_items
                .iter()
                .map(|i| self.measure_status_item_width(i))
                .collect();
            #[allow(clippy::cast_precision_loss)]
            let total_center_w: f32 =
                widths.iter().sum::<f32>() + ((center_items.len().saturating_sub(1)) as f32) * gap;
            let avail_start = left_cursor;
            let avail_end = right_cursor.max(avail_start);
            let avail_w = avail_end - avail_start;
            let mut cx = avail_start + ((avail_w - total_center_w) * 0.5).max(0.0);
            for (item, w) in center_items.into_iter().zip(widths) {
                let eff_w = w.min((avail_end - cx).max(0.0));
                if eff_w >= 12.0 {
                    let srect = safe_rect(cx, seg_y, eff_w, seg_h);
                    cx = srect.right() + gap;
                    let id = self.emit_status_bar_item(
                        node_id,
                        &bar_key,
                        item,
                        srect,
                        state.enabled,
                        outer,
                    );
                    item_rects.push((item.id.clone(), srect));
                    child_a11y_ids.push(id);
                }
            }
        }

        self.display_list.pop_clip();

        let summary = state.uia_summary();
        let mut bar_node =
            AccessibleNode::new(node_id, AccessibleRole::Status, "Status Bar", outer);
        bar_node.value = Some(summary.clone());
        bar_node.enabled = state.enabled;
        bar_node.live_region = LiveRegion::Polite;
        bar_node.children = child_a11y_ids;
        self.a11y_nodes.push(bar_node);

        self.status_bars.push(StatusBarMetrics {
            node_id,
            key: bar_key,
            rect: outer,
            item_rects,
            summary,
        });

        vec![node_id]
    }

    fn measure_status_item_width(&self, item: &StatusBarItem) -> f32 {
        let measured = self.text_measurer.measure_text(
            &item.label,
            TextStyle::Caption.style_id(),
            f32::INFINITY,
        );
        (measured.width + 16.0).clamp(36.0, 260.0)
    }

    fn emit_status_bar_item(
        &mut self,
        parent_id: NodeId,
        bar_key: &str,
        item: &StatusBarItem,
        srect: Rect,
        bar_enabled: bool,
        clip_rect: Rect,
    ) -> NodeId {
        let item_id = self.alloc_synthetic_node_id();
        let enabled = bar_enabled && item.enabled;

        let bg = item.severity.background_color(self.theme);
        if bg.a > 0.0 {
            self.display_list
                .fill_rounded_rect(srect, FluentCornerRadius::control(), bg);
        }
        if self.theme.is_high_contrast() && item.clickable {
            self.display_list.stroke_rounded_rect(
                srect,
                FluentCornerRadius::control(),
                self.theme.control_stroke,
                1.0,
            );
        }
        let fg = if enabled {
            item.severity.foreground_color(self.theme)
        } else {
            self.theme.text_disabled
        };
        self.display_list.draw_text(
            srect,
            &item.label,
            TextStyle::Caption.style_id(),
            fg,
            TextAlign::Center,
        );

        let role = if item.clickable {
            let order = self.next_extra_order();
            self.push_extra_interactive(
                InteractiveNode {
                    id: item_id,
                    rect: srect,
                    clip: Some(clip_rect),
                    enabled,
                    focusable: enabled,
                    accepts_text: false,
                    accepts_type_ahead: false,
                    focus_trap: false,
                    z_index: 1,
                    order,
                },
                Some(format!("{bar_key}::item::{}", item.id)),
            );
            AccessibleRole::Button
        } else {
            AccessibleRole::Status
        };

        let mut node = AccessibleNode::new(item_id, role, &item.label, srect);
        node.parent = Some(parent_id);
        node.enabled = enabled;
        node.help_text.clone_from(&item.tooltip);
        if let Some(prefix) = item.severity.accessible_prefix() {
            node.value = Some(format!("{prefix}: {}", item.label));
        }
        self.a11y_nodes.push(node);
        item_id
    }

    #[allow(clippy::too_many_lines)]
    pub(crate) fn emit_context_menu(
        &mut self,
        node_id: NodeId,
        state: &ContextMenuState,
        key: Option<&str>,
    ) -> Vec<NodeId> {
        let menu_key = key.unwrap_or("context_menu").to_owned();
        if !state.is_open() {
            self.context_menus.push(ContextMenuMetrics {
                node_id,
                key: menu_key,
                open: false,
                panel_rects: Vec::new(),
                item_rects: Vec::new(),
            });
            return Vec::new();
        }

        let panels = state.open_panels();
        let mut panel_rects = Vec::with_capacity(panels.len());
        let mut item_rects = Vec::new();
        let mut panel_menu_ids = Vec::with_capacity(panels.len());
        let mut root_menu_children = Vec::new();

        for (panel_idx, panel) in panels.iter().enumerate() {
            let Some(items) = state.items_at_prefix(&panel.path_prefix) else {
                continue;
            };
            let prect = safe_rect(
                panel.rect.x,
                panel.rect.y,
                panel.rect.width,
                panel.rect.height,
            );
            if prect.is_empty() {
                continue;
            }
            panel_rects.push(prect);

            let panel_id = if panel_idx == 0 {
                node_id
            } else {
                self.alloc_synthetic_node_id()
            };
            panel_menu_ids.push((panel_id, prect, panel.depth));

            let card_radius = FluentCornerRadius::card();
            self.popup_commands
                .fill_rounded_rect(prect, card_radius, self.theme.card_bg);
            self.popup_commands.stroke_rounded_rect(
                prect,
                card_radius,
                if self.theme.is_high_contrast() {
                    self.theme.focus_ring
                } else {
                    self.theme.card_stroke
                },
                if self.theme.is_high_contrast() {
                    2.0
                } else {
                    1.0
                },
            );
            self.popup_commands.push_clip(prect);

            let mut cursor_y = prect.y + CONTEXT_MENU_PADDING_PX;
            let z_index =
                CONTEXT_MENU_Z_BASE + i32::try_from(panel.depth).unwrap_or(0).saturating_mul(2);
            let mut item_a11y_ids = Vec::new();

            for (idx, item) in items.iter().enumerate() {
                match item {
                    ContextMenuItem::Separator => {
                        let mid_y = cursor_y + CONTEXT_MENU_SEPARATOR_HEIGHT_PX * 0.5;
                        self.popup_commands.draw_line(
                            Point::new(prect.x + 8.0, mid_y),
                            Point::new(prect.right() - 8.0, mid_y),
                            self.theme.card_stroke,
                            1.0,
                        );
                        cursor_y += CONTEXT_MENU_SEPARATOR_HEIGHT_PX;
                    }
                    ContextMenuItem::Action {
                        label,
                        icon,
                        shortcut_hint,
                        enabled,
                        checked,
                        ..
                    } => {
                        let rrect = safe_rect(
                            prect.x + 4.0,
                            cursor_y,
                            (prect.width - 8.0).max(0.0),
                            CONTEXT_MENU_ITEM_HEIGHT_PX,
                        );
                        cursor_y += CONTEXT_MENU_ITEM_HEIGHT_PX;

                        let is_highlighted = panel.highlighted_index == Some(idx);
                        if is_highlighted && *enabled {
                            self.popup_commands.fill_rounded_rect(
                                rrect,
                                FluentCornerRadius::control(),
                                self.theme.accent_fill.with_alpha(0.18),
                            );
                            self.popup_commands.fill_rounded_rect(
                                safe_rect(
                                    rrect.x + 2.0,
                                    rrect.y + 6.0,
                                    3.0,
                                    (rrect.height - 12.0).max(4.0),
                                ),
                                CornerRadius::uniform(1.5),
                                self.theme.accent_fill,
                            );
                        }

                        let fg = if *enabled {
                            self.theme.text_primary
                        } else {
                            self.theme.text_disabled
                        };
                        let prefix_glyph = if *checked {
                            "✓"
                        } else {
                            icon.as_deref().unwrap_or("")
                        };
                        if !prefix_glyph.is_empty() {
                            self.popup_commands.draw_text(
                                safe_rect(
                                    rrect.x + 6.0,
                                    rrect.y + 4.0,
                                    18.0,
                                    (rrect.height - 8.0).max(0.0),
                                ),
                                prefix_glyph,
                                TextStyle::Caption.style_id(),
                                fg,
                                TextAlign::Center,
                            );
                        }
                        let shortcut_w = if shortcut_hint.is_some() { 72.0 } else { 8.0 };
                        self.popup_commands.draw_text(
                            safe_rect(
                                rrect.x + 26.0,
                                rrect.y + 4.0,
                                (rrect.width - 30.0 - shortcut_w).max(0.0),
                                (rrect.height - 8.0).max(0.0),
                            ),
                            label,
                            TextStyle::Body.style_id(),
                            fg,
                            TextAlign::Start,
                        );
                        if let Some(hint) = shortcut_hint {
                            self.popup_commands.draw_text(
                                safe_rect(
                                    (rrect.right() - 74.0).max(rrect.x + 24.0),
                                    rrect.y + 5.0,
                                    68.0_f32.min(rrect.width),
                                    (rrect.height - 10.0).max(0.0),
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

                        let mut full_path = panel.path_prefix.clone();
                        full_path.push(idx);
                        item_rects.push((full_path.clone(), rrect));
                        let path_str = format_path(&full_path);

                        let item_id = self.alloc_synthetic_node_id();
                        let order = self.next_extra_order();
                        self.push_extra_interactive(
                            InteractiveNode {
                                id: item_id,
                                rect: rrect,
                                clip: Some(prect),
                                enabled: *enabled,
                                focusable: *enabled,
                                accepts_text: false,
                                accepts_type_ahead: false,
                                focus_trap: false,
                                z_index: z_index + 1,
                                order,
                            },
                            Some(format!("{menu_key}::item::{path_str}")),
                        );

                        let mut a11y =
                            AccessibleNode::new(item_id, AccessibleRole::MenuItem, label, rrect);
                        a11y.parent = Some(panel_id);
                        a11y.enabled = *enabled;
                        a11y.selected = Some(is_highlighted);
                        a11y.checked = if *checked { Some(true) } else { None };
                        a11y.help_text.clone_from(shortcut_hint);
                        self.a11y_nodes.push(a11y);
                        item_a11y_ids.push(item_id);
                    }
                    ContextMenuItem::Submenu {
                        label,
                        icon,
                        enabled,
                        ..
                    } => {
                        let rrect = safe_rect(
                            prect.x + 4.0,
                            cursor_y,
                            (prect.width - 8.0).max(0.0),
                            CONTEXT_MENU_ITEM_HEIGHT_PX,
                        );
                        cursor_y += CONTEXT_MENU_ITEM_HEIGHT_PX;

                        let is_highlighted = panel.highlighted_index == Some(idx);
                        let is_expanded = panel.open_submenu_index == Some(idx);
                        if (is_highlighted || is_expanded) && *enabled {
                            self.popup_commands.fill_rounded_rect(
                                rrect,
                                FluentCornerRadius::control(),
                                self.theme.accent_fill.with_alpha(0.18),
                            );
                        }

                        let fg = if *enabled {
                            self.theme.text_primary
                        } else {
                            self.theme.text_disabled
                        };
                        if let Some(glyph) = icon {
                            self.popup_commands.draw_text(
                                safe_rect(
                                    rrect.x + 6.0,
                                    rrect.y + 4.0,
                                    18.0,
                                    (rrect.height - 8.0).max(0.0),
                                ),
                                glyph,
                                TextStyle::Caption.style_id(),
                                fg,
                                TextAlign::Center,
                            );
                        }
                        self.popup_commands.draw_text(
                            safe_rect(
                                rrect.x + 26.0,
                                rrect.y + 4.0,
                                (rrect.width - 48.0).max(0.0),
                                (rrect.height - 8.0).max(0.0),
                            ),
                            label,
                            TextStyle::Body.style_id(),
                            fg,
                            TextAlign::Start,
                        );
                        self.popup_commands.draw_text(
                            safe_rect(
                                (rrect.right() - 20.0).max(rrect.x),
                                rrect.y + 4.0,
                                16.0_f32.min(rrect.width),
                                (rrect.height - 8.0).max(0.0),
                            ),
                            "›",
                            TextStyle::BodyStrong.style_id(),
                            fg,
                            TextAlign::Center,
                        );

                        let mut full_path = panel.path_prefix.clone();
                        full_path.push(idx);
                        item_rects.push((full_path.clone(), rrect));
                        let path_str = format_path(&full_path);

                        let item_id = self.alloc_synthetic_node_id();
                        let order = self.next_extra_order();
                        self.push_extra_interactive(
                            InteractiveNode {
                                id: item_id,
                                rect: rrect,
                                clip: Some(prect),
                                enabled: *enabled,
                                focusable: *enabled,
                                accepts_text: false,
                                accepts_type_ahead: false,
                                focus_trap: false,
                                z_index: z_index + 1,
                                order,
                            },
                            Some(format!("{menu_key}::item::{path_str}")),
                        );

                        let mut a11y =
                            AccessibleNode::new(item_id, AccessibleRole::MenuItem, label, rrect);
                        a11y.parent = Some(panel_id);
                        a11y.enabled = *enabled;
                        a11y.selected = Some(is_highlighted);
                        a11y.expanded = Some(is_expanded);
                        self.a11y_nodes.push(a11y);
                        item_a11y_ids.push(item_id);
                    }
                }
            }

            self.popup_commands.pop_clip();

            if panel_idx == 0 {
                root_menu_children = item_a11y_ids;
            } else {
                let mut sub_menu_node = AccessibleNode::new(
                    panel_id,
                    AccessibleRole::Menu,
                    format!("Context Submenu {}", panel.depth),
                    prect,
                );
                sub_menu_node.parent = Some(node_id);
                sub_menu_node.children = item_a11y_ids;
                self.a11y_nodes.push(sub_menu_node);
                root_menu_children.push(panel_id);
            }
        }

        let root_rect = panel_menu_ids
            .first()
            .map_or(state.popup_rect, |(_, r, _)| *r);
        let safe_root_rect = safe_rect(
            root_rect.x,
            root_rect.y,
            root_rect.width.max(1.0),
            root_rect.height.max(1.0),
        );
        let mut root_menu = AccessibleNode::new(
            node_id,
            AccessibleRole::Menu,
            "Context Menu",
            safe_root_rect,
        );
        root_menu.children = root_menu_children;
        self.a11y_nodes.push(root_menu);

        self.context_menus.push(ContextMenuMetrics {
            node_id,
            key: menu_key,
            open: true,
            panel_rects,
            item_rects,
        });

        vec![node_id]
    }
}

fn format_path(path: &[usize]) -> String {
    let mut out = String::new();
    for (i, idx) in path.iter().enumerate() {
        if i > 0 {
            out.push('.');
        }
        out.push_str(&idx.to_string());
    }
    out
}
