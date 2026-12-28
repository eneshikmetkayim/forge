//! NaN-safe Fluent 2 scene lowering, display-list emission, hit-testing metrics, and UI
//! Automation accessibility snapshots for Phase 32A workspace controls: [`CommandPaletteState`],
//! [`ToastHostState`] corner stack, and virtualized syntax-highlighted [`CodeEditorState`].

use core::ops::Range;

use forge_ui_core::{
    AccessibleNode, AccessibleRole, Color, CornerRadius, InteractionMode, InteractiveNode,
    LayoutStyle, Length, LiveRegion, NodeId, Point, Rect, ScrollState, TextAlign,
};

use crate::code_editor::{CodeEditorState, tokenize_line};
use crate::command_palette::CommandPaletteState;
use crate::scene::{
    EmitContext, LowerContext, MODAL_Z_ACTION, MODAL_Z_SCRIM, SCROLLBAR_RESERVE_WIDTH,
    TOAST_Z_ACTION, TOAST_Z_SURFACE,
};
use crate::theme::{FluentCornerRadius, TextStyle};
use crate::toast_host::{ToastHostState, ToastItem};

const PALETTE_MAX_WIDTH: f32 = 560.0;
const PALETTE_SEARCH_HEIGHT: f32 = 38.0;
const PALETTE_ROW_HEIGHT: f32 = 40.0;
const PALETTE_TOP_MARGIN: f32 = 44.0;
const TOAST_STACK_WIDTH: f32 = 360.0;
const TOAST_STACK_HEIGHT: f32 = 72.0;
const TOAST_STACK_GAP: f32 = 8.0;
const TOAST_STACK_MARGIN: f32 = 16.0;
const TOAST_OVERFLOW_BADGE_HEIGHT: f32 = 28.0;
const CODE_CHAR_ADVANCE_PX: f32 = 7.6;
const CODE_GUTTER_MIN_WIDTH: f32 = 44.0;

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
/// [`Widget::CommandPalette`](crate::Widget::CommandPalette).
#[derive(Debug, Clone, PartialEq)]
pub struct CommandPaletteMetrics {
    /// Layout node identifier of the command palette overlay host.
    pub node_id: NodeId,
    /// Registered stable key.
    pub key: String,
    /// Floating palette dialog panel rectangle when open, or `None` when closed.
    pub panel_rect: Option<Rect>,
    /// Query search input box rectangle when open, or `None` when closed.
    pub search_rect: Option<Rect>,
    /// Materialized `(filtered_index, Rect)` pairs for visible command rows.
    pub item_rects: Vec<(usize, Rect)>,
    /// Whether the palette is currently open.
    pub open: bool,
    /// Number of visible rows rendered.
    pub visible_count: usize,
    /// Total number of commands matching the current query.
    pub total_matches: usize,
}

impl CommandPaletteMetrics {
    /// Hit-tests `point` against rendered command rows, returning the filtered command index.
    pub fn hit_test_item(&self, point: Point) -> Option<usize> {
        let panel = self.panel_rect?;
        if !panel.contains(point) {
            return None;
        }
        self.item_rects
            .iter()
            .find(|(_, rect)| rect.contains(point))
            .map(|(idx, _)| *idx)
    }
}

/// Layout and hit-testing metrics captured for a compiled
/// [`Widget::ToastStack`](crate::Widget::ToastStack).
#[derive(Debug, Clone, PartialEq)]
pub struct ToastStackMetrics {
    /// Layout node identifier of the toast stack overlay host.
    pub node_id: NodeId,
    /// Registered stable key.
    pub key: String,
    /// Aggregate bounding rectangle enclosing all visible toasts (and overflow badge if any).
    pub stack_rect: Rect,
    /// Materialized `(toast_id, Rect)` pairs for visible notifications.
    pub toast_rects: Vec<(u64, Rect)>,
    /// Bounding rectangle of the `"+N more"` overflow badge when `overflow_count > 0`.
    pub overflow_badge_rect: Option<Rect>,
    /// Number of visible notifications rendered.
    pub visible_count: usize,
    /// Number of additional queued notifications beyond `max_visible`.
    pub overflow_count: usize,
}

/// Layout, gutter, and virtualization metrics captured for a compiled
/// [`Widget::CodeEditor`](crate::Widget::CodeEditor).
#[derive(Debug, Clone, PartialEq)]
pub struct CodeEditorMetrics {
    /// Layout node identifier of the code editor surface.
    pub node_id: NodeId,
    /// Registered stable key.
    pub key: String,
    /// Outer code editor bounding rectangle in DIPs.
    pub rect: Rect,
    /// Line-number gutter bounding rectangle in DIPs.
    pub gutter_rect: Rect,
    /// Clipped code viewport bounding rectangle in DIPs.
    pub content_rect: Rect,
    /// Computed `O(visible)` rendered line range (`start..end`).
    pub visible_range: Range<usize>,
    /// Effective line height in DIPs.
    pub line_height_px: f32,
    /// Clamped vertical scroll offset in DIPs.
    pub scroll_top_px: f32,
    /// Total number of logical lines in the buffer.
    pub total_lines: usize,
    /// Exact number of lines syntax-tokenized during this frame (strictly `== visible_range.len()`).
    pub tokenized_lines: usize,
}

impl LowerContext<'_> {
    pub(crate) fn command_palette_layout_style() -> LayoutStyle {
        LayoutStyle::leaf()
            .with_width(Length::Fill)
            .with_height(Length::Fill)
            .with_interaction(InteractionMode::None)
            .with_z_index(MODAL_Z_SCRIM)
    }

    pub(crate) fn toast_stack_layout_style() -> LayoutStyle {
        LayoutStyle::leaf()
            .with_width(Length::Fill)
            .with_height(Length::Fill)
            .with_interaction(InteractionMode::None)
            .with_z_index(TOAST_Z_SURFACE)
    }

    pub(crate) fn code_editor_layout_style(
        state: &CodeEditorState,
        width: Length,
        height: Length,
    ) -> LayoutStyle {
        let default_h = sanitize_dim(state.viewport_height_px).max(140.0);
        let resolved_height = match height {
            Length::Auto => Length::Fixed(default_h),
            other => other,
        };
        LayoutStyle::leaf()
            .with_width(width)
            .with_height(resolved_height)
            .with_min_size(240.0, 120.0)
            .with_interaction(if state.enabled {
                InteractionMode::TextInput
            } else {
                InteractionMode::Disabled
            })
    }
}

impl EmitContext<'_> {
    #[allow(clippy::too_many_lines)]
    pub(crate) fn emit_command_palette(
        &mut self,
        node_id: NodeId,
        viewport_rect: Rect,
        state: &CommandPaletteState,
        key: Option<&str>,
    ) -> Vec<NodeId> {
        let palette_key = key.unwrap_or("command_palette").to_owned();
        let uia = state.uia_metadata();

        if !state.is_open() {
            self.command_palettes.push(CommandPaletteMetrics {
                node_id,
                key: palette_key,
                panel_rect: None,
                search_rect: None,
                item_rects: Vec::new(),
                open: false,
                visible_count: 0,
                total_matches: uia.item_count,
            });
            return Vec::new();
        }

        let vp = safe_rect(
            viewport_rect.x,
            viewport_rect.y,
            viewport_rect.width,
            viewport_rect.height,
        );

        // Backdrop scrim blocks pointer interaction with underlying controls.
        let scrim_color = if self.theme.is_dark() || self.theme.is_high_contrast() {
            Color::new(0.0, 0.0, 0.0, 0.52)
        } else {
            Color::new(0.0, 0.0, 0.0, 0.32)
        };
        self.modal_commands
            .fill_rounded_rect(vp, CornerRadius::ZERO, scrim_color);

        let scrim_blocker_id = self.alloc_synthetic_node_id();
        let scrim_order = self.next_extra_order();
        self.push_extra_interactive(
            InteractiveNode {
                id: scrim_blocker_id,
                rect: vp,
                clip: None,
                enabled: false,
                focusable: false,
                accepts_text: false,
                accepts_type_ahead: false,
                focus_trap: false,
                z_index: MODAL_Z_SCRIM,
                order: scrim_order,
            },
            None,
        );

        let (win_start, visible_cmds) = state.visible_window();
        let row_slots = visible_cmds.len().max(1);
        let panel_w = PALETTE_MAX_WIDTH
            .min(sanitize_dim(vp.width - 32.0))
            .max(240.0_f32.min(vp.width));
        #[allow(clippy::cast_precision_loss)]
        let list_h = (row_slots as f32) * PALETTE_ROW_HEIGHT;
        let header_h = 24.0;
        let panel_h = (12.0 + header_h + PALETTE_SEARCH_HEIGHT + 10.0 + list_h + 12.0)
            .min(sanitize_dim(vp.height - 24.0).max(110.0));
        let panel_x = vp.x + ((vp.width - panel_w) * 0.5).max(0.0);
        let panel_y = vp.y + PALETTE_TOP_MARGIN.min((vp.height - panel_h).max(8.0) * 0.5);
        let panel_rect = safe_rect(panel_x, panel_y, panel_w, panel_h);

        let card_radius = FluentCornerRadius::card();
        self.modal_commands
            .fill_rounded_rect(panel_rect, card_radius, self.theme.card_bg);
        self.modal_commands.stroke_rounded_rect(
            panel_rect,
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
        self.modal_commands.push_clip(panel_rect);

        // Header title & match count caption.
        let header_rect = safe_rect(
            panel_rect.x + 14.0,
            panel_rect.y + 8.0,
            (panel_rect.width - 28.0).max(0.0),
            header_h,
        );
        self.modal_commands.draw_text(
            header_rect,
            &state.title,
            TextStyle::Caption.style_id(),
            self.theme.text_secondary,
            TextAlign::Start,
        );
        self.modal_commands.draw_text(
            header_rect,
            &uia.announcement,
            TextStyle::Caption.style_id(),
            self.theme.text_secondary,
            TextAlign::End,
        );

        // Search box with modal focus trap and SearchBox UIA role.
        let search_rect = safe_rect(
            panel_rect.x + 12.0,
            header_rect.bottom() + 4.0,
            (panel_rect.width - 24.0).max(0.0),
            PALETTE_SEARCH_HEIGHT,
        );
        let search_id = self.alloc_synthetic_node_id();
        let search_order = self.next_extra_order();
        self.push_extra_interactive(
            InteractiveNode {
                id: search_id,
                rect: search_rect,
                clip: Some(panel_rect),
                enabled: true,
                focusable: true,
                accepts_text: true,
                accepts_type_ahead: false,
                focus_trap: true,
                z_index: MODAL_Z_ACTION,
                order: search_order,
            },
            Some(format!("{palette_key}::search")),
        );

        let ctrl_radius = FluentCornerRadius::control();
        self.modal_commands
            .fill_rounded_rect(search_rect, ctrl_radius, self.theme.control_fill);
        self.modal_commands.stroke_rounded_rect(
            search_rect,
            ctrl_radius,
            self.theme.accent_fill,
            1.5,
        );
        let search_display = if state.query.is_empty() {
            state.placeholder.as_str()
        } else {
            state.query.as_str()
        };
        self.modal_commands.draw_text(
            safe_rect(
                search_rect.x + 12.0,
                search_rect.y + 8.0,
                (search_rect.width - 24.0).max(0.0),
                (search_rect.height - 16.0).max(0.0),
            ),
            search_display,
            TextStyle::Body.style_id(),
            if state.query.is_empty() {
                self.theme.text_secondary
            } else {
                self.theme.text_primary
            },
            TextAlign::Start,
        );

        let mut search_node = AccessibleNode::new(
            search_id,
            AccessibleRole::SearchBox,
            format!("{} Search", state.title),
            search_rect,
        );
        search_node.parent = Some(node_id);
        search_node.value = Some(state.query.clone());
        search_node.focused = self.input_state.is_focused(search_id) || state.is_open();
        search_node.help_text = Some(state.placeholder.clone());
        self.a11y_nodes.push(search_node);

        // Divider between search box and filtered command list.
        let list_top = search_rect.bottom() + 8.0;
        self.modal_commands.draw_line(
            Point::new(panel_rect.x + 12.0, list_top - 4.0),
            Point::new(panel_rect.right() - 12.0, list_top - 4.0),
            self.theme.card_stroke,
            1.0,
        );

        let list_id = self.alloc_synthetic_node_id();
        let list_rect = safe_rect(
            panel_rect.x + 8.0,
            list_top,
            (panel_rect.width - 16.0).max(0.0),
            (panel_rect.bottom() - list_top - 8.0).max(0.0),
        );
        let mut list_children = Vec::with_capacity(visible_cmds.len());
        let mut item_rects = Vec::with_capacity(visible_cmds.len());

        if visible_cmds.is_empty() {
            self.modal_commands.draw_text(
                safe_rect(
                    list_rect.x + 12.0,
                    list_rect.y + 8.0,
                    (list_rect.width - 24.0).max(0.0),
                    24.0,
                ),
                "No matching commands",
                TextStyle::Body.style_id(),
                self.theme.text_secondary,
                TextAlign::Start,
            );
        } else {
            for (slot, ranked) in visible_cmds.iter().enumerate() {
                let filtered_idx = win_start + slot;
                let Some(item) = state.items.get(ranked.source_index) else {
                    continue;
                };
                #[allow(clippy::cast_precision_loss)]
                let row_y = list_rect.y + (slot as f32) * PALETTE_ROW_HEIGHT;
                let row_rect = safe_rect(
                    list_rect.x,
                    row_y,
                    list_rect.width,
                    (PALETTE_ROW_HEIGHT - 2.0).max(4.0),
                );
                item_rects.push((filtered_idx, row_rect));

                let is_selected = state.selected_index == Some(filtered_idx);
                if is_selected {
                    self.modal_commands.fill_rounded_rect(
                        row_rect,
                        ctrl_radius,
                        self.theme.accent_fill.with_alpha(0.18),
                    );
                    self.modal_commands.fill_rounded_rect(
                        safe_rect(
                            row_rect.x + 2.0,
                            row_rect.y + 6.0,
                            3.0,
                            (row_rect.height - 12.0).max(4.0),
                        ),
                        CornerRadius::uniform(1.5),
                        self.theme.accent_fill,
                    );
                }

                let shortcut_reserve = if item.shortcut_hint.is_some() {
                    92.0
                } else {
                    12.0
                };
                let label_text = match &item.category {
                    Some(cat) => format!("{cat}: {}", item.title),
                    None => item.title.clone(),
                };
                let title_color = if !item.enabled {
                    self.theme.text_disabled
                } else if !ranked.title_match_indices.is_empty() && is_selected {
                    self.theme.accent_fill
                } else {
                    self.theme.text_primary
                };

                self.modal_commands.draw_text(
                    safe_rect(
                        row_rect.x + 12.0,
                        row_rect.y + 4.0,
                        (row_rect.width - 16.0 - shortcut_reserve).max(0.0),
                        20.0,
                    ),
                    &label_text,
                    if is_selected {
                        TextStyle::BodyStrong.style_id()
                    } else {
                        TextStyle::Body.style_id()
                    },
                    title_color,
                    TextAlign::Start,
                );

                if let Some(desc) = &item.description {
                    self.modal_commands.draw_text(
                        safe_rect(
                            row_rect.x + 12.0,
                            row_rect.y + 22.0,
                            (row_rect.width - 16.0 - shortcut_reserve).max(0.0),
                            16.0,
                        ),
                        desc,
                        TextStyle::Caption.style_id(),
                        if item.enabled {
                            self.theme.text_secondary
                        } else {
                            self.theme.text_disabled
                        },
                        TextAlign::Start,
                    );
                }

                if let Some(hint) = &item.shortcut_hint {
                    let badge_rect = safe_rect(
                        (row_rect.right() - 84.0).max(row_rect.x + 4.0),
                        row_rect.y + 8.0,
                        76.0_f32.min(row_rect.width),
                        22.0,
                    );
                    self.modal_commands.fill_rounded_rect(
                        badge_rect,
                        FluentCornerRadius::pill(),
                        self.theme.badge_neutral_bg,
                    );
                    self.modal_commands.draw_text(
                        badge_rect,
                        hint,
                        TextStyle::Caption.style_id(),
                        if item.enabled {
                            self.theme.text_secondary
                        } else {
                            self.theme.text_disabled
                        },
                        TextAlign::Center,
                    );
                }

                let item_id = self.alloc_synthetic_node_id();
                let item_order = self.next_extra_order();
                self.push_extra_interactive(
                    InteractiveNode {
                        id: item_id,
                        rect: row_rect,
                        clip: Some(panel_rect),
                        enabled: item.enabled,
                        focusable: false,
                        accepts_text: false,
                        accepts_type_ahead: false,
                        focus_trap: item.enabled,
                        z_index: MODAL_Z_ACTION,
                        order: item_order,
                    },
                    Some(format!("{palette_key}::item::{filtered_idx}")),
                );

                let mut item_node =
                    AccessibleNode::new(item_id, AccessibleRole::ListItem, &label_text, row_rect);
                item_node.parent = Some(list_id);
                item_node.enabled = item.enabled;
                item_node.selected = Some(is_selected);
                item_node.position_in_set = Some(filtered_idx + 1);
                item_node.size_of_set = Some(uia.item_count);
                item_node.help_text.clone_from(&item.shortcut_hint);
                self.a11y_nodes.push(item_node);
                list_children.push(item_id);
            }
        }

        self.modal_commands.pop_clip();

        let mut list_node = AccessibleNode::new(
            list_id,
            AccessibleRole::List,
            format!("{} Commands", state.title),
            if list_rect.is_empty() {
                panel_rect
            } else {
                list_rect
            },
        );
        list_node.parent = Some(node_id);
        list_node.size_of_set = Some(uia.item_count);
        list_node.children = list_children;
        self.a11y_nodes.push(list_node);

        let status_id = self.alloc_synthetic_node_id();
        let mut status_node = AccessibleNode::new(
            status_id,
            AccessibleRole::Status,
            format!("{} Results", state.title),
            header_rect,
        );
        status_node.parent = Some(node_id);
        status_node.value = Some(uia.announcement.clone());
        status_node.live_region = LiveRegion::Polite;
        self.a11y_nodes.push(status_node);

        let mut dialog_node =
            AccessibleNode::new(node_id, AccessibleRole::Dialog, &state.title, panel_rect);
        dialog_node.value = Some(state.query.clone());
        dialog_node.size_of_set = Some(uia.item_count);
        dialog_node.children = vec![search_id, list_id, status_id];
        self.a11y_nodes.push(dialog_node);

        self.command_palettes.push(CommandPaletteMetrics {
            node_id,
            key: palette_key,
            panel_rect: Some(panel_rect),
            search_rect: Some(search_rect),
            item_rects,
            open: true,
            visible_count: visible_cmds.len(),
            total_matches: uia.item_count,
        });

        vec![node_id]
    }

    #[allow(clippy::too_many_lines)]
    pub(crate) fn emit_toast_stack(
        &mut self,
        node_id: NodeId,
        host_rect: Rect,
        state: &ToastHostState,
        key: Option<&str>,
    ) -> Vec<NodeId> {
        let host_key = key.unwrap_or("toast_stack").to_owned();
        let visible = state.visible_items();
        let overflow = state.overflow_count();

        if visible.is_empty() {
            self.toast_stacks.push(ToastStackMetrics {
                node_id,
                key: host_key,
                stack_rect: Rect::ZERO,
                toast_rects: Vec::new(),
                overflow_badge_rect: None,
                visible_count: 0,
                overflow_count: 0,
            });
            return Vec::new();
        }

        let vp = safe_rect(host_rect.x, host_rect.y, host_rect.width, host_rect.height);
        let toast_w = TOAST_STACK_WIDTH
            .min(sanitize_dim(vp.width - TOAST_STACK_MARGIN * 2.0))
            .max(200.0_f32.min(vp.width));
        let toast_x = (vp.right() - toast_w - TOAST_STACK_MARGIN).max(vp.x + 8.0);
        let mut cursor_bottom = vp.bottom() - TOAST_STACK_MARGIN;

        let mut toast_rects = Vec::with_capacity(visible.len());
        let mut alert_ids = Vec::with_capacity(visible.len() + usize::from(overflow > 0));
        let mut min_y = cursor_bottom;

        for item in visible.iter().rev() {
            let toast_y = (cursor_bottom - TOAST_STACK_HEIGHT).max(vp.top() + 8.0);
            let toast_rect = safe_rect(toast_x, toast_y, toast_w, TOAST_STACK_HEIGHT);
            min_y = min_y.min(toast_y);
            cursor_bottom = toast_y - TOAST_STACK_GAP;
            toast_rects.push((item.id, toast_rect));
            alert_ids.push(self.emit_workspace_toast(
                node_id,
                toast_rect,
                item,
                state.now_ms(),
                &host_key,
            ));
        }

        let mut overflow_badge_rect = None;
        if overflow > 0 {
            let badge_y = (cursor_bottom - TOAST_OVERFLOW_BADGE_HEIGHT).max(vp.top() + 8.0);
            let badge_rect = safe_rect(toast_x, badge_y, toast_w, TOAST_OVERFLOW_BADGE_HEIGHT);
            min_y = min_y.min(badge_y);
            overflow_badge_rect = Some(badge_rect);

            self.toast_commands.fill_rounded_rect(
                badge_rect,
                FluentCornerRadius::pill(),
                self.theme.card_bg,
            );
            self.toast_commands.stroke_rounded_rect(
                badge_rect,
                FluentCornerRadius::pill(),
                self.theme.card_stroke,
                1.0,
            );
            self.toast_commands.draw_text(
                safe_rect(
                    badge_rect.x + 12.0,
                    badge_rect.y + 4.0,
                    (badge_rect.width - 108.0).max(0.0),
                    20.0,
                ),
                format!("+{overflow} more notifications"),
                TextStyle::Caption.style_id(),
                self.theme.text_secondary,
                TextAlign::Start,
            );

            let dismiss_all_rect = safe_rect(
                (badge_rect.right() - 88.0).max(badge_rect.x + 4.0),
                badge_rect.y + 3.0,
                80.0_f32.min(badge_rect.width),
                22.0,
            );
            self.toast_commands.fill_rounded_rect(
                dismiss_all_rect,
                FluentCornerRadius::control(),
                self.theme.control_fill,
            );
            self.toast_commands.draw_text(
                dismiss_all_rect,
                "Dismiss all",
                TextStyle::Caption.style_id(),
                self.theme.text_primary,
                TextAlign::Center,
            );

            let clear_id = self.alloc_synthetic_node_id();
            let order = self.next_extra_order();
            self.push_extra_interactive(
                InteractiveNode {
                    id: clear_id,
                    rect: dismiss_all_rect,
                    clip: None,
                    enabled: true,
                    focusable: true,
                    accepts_text: false,
                    accepts_type_ahead: false,
                    focus_trap: false,
                    z_index: TOAST_Z_ACTION,
                    order,
                },
                Some(format!("{host_key}::dismiss_all")),
            );
            let mut clear_node = AccessibleNode::new(
                clear_id,
                AccessibleRole::Button,
                "Dismiss all notifications",
                dismiss_all_rect,
            );
            clear_node.parent = Some(node_id);
            self.a11y_nodes.push(clear_node);
            alert_ids.push(clear_id);
        }

        let stack_rect = safe_rect(
            toast_x,
            min_y,
            toast_w,
            (vp.bottom() - TOAST_STACK_MARGIN - min_y).max(TOAST_STACK_HEIGHT),
        );

        let mut region_node = AccessibleNode::new(
            node_id,
            AccessibleRole::LiveRegion,
            "Notifications",
            stack_rect,
        );
        region_node.live_region = state.live_region_politeness();
        region_node.value = state.live_region_announcement();
        region_node.size_of_set = Some(state.len());
        region_node.children = alert_ids;
        self.a11y_nodes.push(region_node);

        self.toast_stacks.push(ToastStackMetrics {
            node_id,
            key: host_key,
            stack_rect,
            toast_rects,
            overflow_badge_rect,
            visible_count: visible.len(),
            overflow_count: overflow,
        });

        vec![node_id]
    }

    #[allow(clippy::too_many_lines)]
    fn emit_workspace_toast(
        &mut self,
        parent_id: NodeId,
        toast_rect: Rect,
        item: &ToastItem,
        now_ms: u64,
        host_key: &str,
    ) -> NodeId {
        let accent = item.severity.accent_color(self.theme);
        let radius = FluentCornerRadius::card();
        self.toast_commands.fill_rounded_rect(
            toast_rect,
            radius,
            item.severity.surface_color(self.theme),
        );
        self.toast_commands.stroke_rounded_rect(
            toast_rect,
            radius,
            item.severity.border_color(self.theme),
            1.0,
        );
        // Severity accent bar along the leading edge.
        self.toast_commands.fill_rounded_rect(
            safe_rect(
                toast_rect.x + 2.0,
                toast_rect.y + 8.0,
                4.0,
                (toast_rect.height - 16.0).max(8.0),
            ),
            CornerRadius::uniform(2.0),
            accent,
        );

        let icon_rect = safe_rect(toast_rect.x + 12.0, toast_rect.y + 12.0, 20.0, 20.0);
        self.toast_commands
            .fill_rounded_rect(icon_rect, CornerRadius::uniform(10.0), accent);
        self.toast_commands.draw_text(
            icon_rect,
            item.severity.icon_glyph(),
            TextStyle::Caption.style_id(),
            self.theme.text_on_accent,
            TextAlign::Center,
        );

        let alert_id = self.alloc_synthetic_node_id();
        let mut right_edge = toast_rect.right() - 8.0;
        let mut alert_children = Vec::new();

        // Dismiss button.
        let dismiss_rect = safe_rect(right_edge - 26.0, toast_rect.y + 8.0, 26.0, 26.0);
        right_edge = dismiss_rect.x - 6.0;
        let dismiss_id = self.alloc_synthetic_node_id();
        self.toast_commands.draw_text(
            dismiss_rect,
            "✕",
            TextStyle::BodyStrong.style_id(),
            self.theme.text_secondary,
            TextAlign::Center,
        );
        let order = self.next_extra_order();
        self.push_extra_interactive(
            InteractiveNode {
                id: dismiss_id,
                rect: dismiss_rect,
                clip: None,
                enabled: true,
                focusable: true,
                accepts_text: false,
                accepts_type_ahead: false,
                focus_trap: false,
                z_index: TOAST_Z_ACTION,
                order,
            },
            Some(format!("{host_key}::dismiss::{}", item.id)),
        );
        let mut dismiss_node = AccessibleNode::new(
            dismiss_id,
            AccessibleRole::Button,
            format!("Dismiss {}", item.title),
            dismiss_rect,
        );
        dismiss_node.parent = Some(alert_id);
        self.a11y_nodes.push(dismiss_node);
        alert_children.push(dismiss_id);

        // Optional inline action button.
        if let Some(action_label) = &item.action_label {
            let act_rect = safe_rect(right_edge - 76.0, toast_rect.y + 10.0, 76.0, 26.0);
            right_edge = act_rect.x - 6.0;
            let act_id = self.alloc_synthetic_node_id();
            self.toast_commands.fill_rounded_rect(
                act_rect,
                FluentCornerRadius::control(),
                self.theme.control_fill,
            );
            self.toast_commands.stroke_rounded_rect(
                act_rect,
                FluentCornerRadius::control(),
                self.theme.control_stroke,
                1.0,
            );
            self.toast_commands.draw_text(
                act_rect,
                action_label,
                TextStyle::Caption.style_id(),
                self.theme.text_primary,
                TextAlign::Center,
            );
            let act_order = self.next_extra_order();
            self.push_extra_interactive(
                InteractiveNode {
                    id: act_id,
                    rect: act_rect,
                    clip: None,
                    enabled: true,
                    focusable: true,
                    accepts_text: false,
                    accepts_type_ahead: false,
                    focus_trap: false,
                    z_index: TOAST_Z_ACTION,
                    order: act_order,
                },
                Some(format!("{host_key}::action::{}", item.id)),
            );
            let mut act_node =
                AccessibleNode::new(act_id, AccessibleRole::Button, action_label, act_rect);
            act_node.parent = Some(alert_id);
            self.a11y_nodes.push(act_node);
            alert_children.push(act_id);
        }

        let text_x = icon_rect.right() + 10.0;
        let text_w = (right_edge - text_x).max(0.0);
        let heading = if item.pinned {
            format!("📌 {}", item.title)
        } else {
            item.title.clone()
        };
        self.toast_commands.draw_text(
            safe_rect(text_x, toast_rect.y + 8.0, text_w, 20.0),
            &heading,
            TextStyle::BodyStrong.style_id(),
            self.theme.text_primary,
            TextAlign::Start,
        );
        self.toast_commands.draw_text(
            safe_rect(text_x, toast_rect.y + 28.0, text_w, 22.0),
            &item.message,
            TextStyle::Caption.style_id(),
            self.theme.text_secondary,
            TextAlign::Start,
        );

        if let Some(remaining) = item.remaining_fraction(now_ms) {
            let bar_w = sanitize_dim((toast_rect.width - 16.0) * remaining);
            self.toast_commands.fill_rounded_rect(
                safe_rect(toast_rect.x + 8.0, toast_rect.bottom() - 5.0, bar_w, 3.0),
                CornerRadius::uniform(1.5),
                accent,
            );
        }

        let mut alert =
            AccessibleNode::new(alert_id, AccessibleRole::Alert, &item.title, toast_rect);
        alert.parent = Some(parent_id);
        alert.value = Some(item.announcement_text());
        alert.live_region = item.severity.live_region();
        alert.children = alert_children;
        self.a11y_nodes.push(alert);
        alert_id
    }

    #[allow(clippy::too_many_lines)]
    pub(crate) fn emit_code_editor(
        &mut self,
        node_id: NodeId,
        rect: Rect,
        state: &CodeEditorState,
        key: Option<&str>,
    ) -> Vec<NodeId> {
        let editor_key = key.unwrap_or("code_editor").to_owned();
        let outer = safe_rect(rect.x, rect.y, rect.width, rect.height);
        let focused = state.enabled && self.input_state.is_focused(node_id);
        let radius = FluentCornerRadius::card();

        let editor_bg = if self.theme.is_high_contrast() {
            self.theme.canvas_bg
        } else if self.theme.is_dark() {
            Color::from_rgb_u8(30, 30, 34)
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
            .fill_rounded_rect(outer, radius, editor_bg);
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

        let total_lines = state.line_count();
        let digits = total_lines.max(1).to_string().len();
        #[allow(clippy::cast_precision_loss)]
        let gutter_w = ((digits as f32) * 8.5 + 18.0)
            .max(CODE_GUTTER_MIN_WIDTH)
            .min(outer.width * 0.35);

        let inner_h = (outer.height - 2.0).max(1.0);
        let gutter_rect = safe_rect(outer.x + 1.0, outer.y + 1.0, gutter_w, inner_h);
        let content_w = (outer.width - gutter_w - SCROLLBAR_RESERVE_WIDTH - 4.0).max(1.0);
        let content_rect = safe_rect(gutter_rect.right() + 1.0, outer.y + 1.0, content_w, inner_h);

        // Gutter background & divider hairline.
        self.display_list
            .fill_rounded_rect(gutter_rect, CornerRadius::ZERO, gutter_bg);
        self.display_list.draw_line(
            Point::new(gutter_rect.right(), outer.y + 1.0),
            Point::new(gutter_rect.right(), outer.bottom() - 1.0),
            self.theme.card_stroke,
            1.0,
        );

        let line_h = sanitize_dim(state.line_height_px).max(14.0);
        #[allow(clippy::cast_precision_loss)]
        let total_content_h = (total_lines as f32) * line_h;
        let max_scroll = (total_content_h - content_rect.height).max(0.0);
        let scroll_top = sanitize_coord(state.scroll_top_px).clamp(0.0, max_scroll);
        let visible = state.visible_lines(scroll_top, content_rect.height, line_h);

        let cursor = state.cursor();
        let selection = state.selection();
        let bracket_match = state.matching_bracket();
        let find_matches = if state.find_query.is_empty() {
            Vec::new()
        } else {
            state.find_all(&state.find_query, state.find_options)
        };

        let active_line_bg = if self.theme.is_high_contrast() {
            Color::from_rgb_u8(28, 28, 28)
        } else {
            self.theme.accent_fill.with_alpha(0.08)
        };
        let sel_bg = self.theme.accent_fill.with_alpha(0.28);
        let bracket_bg = self.theme.warning.with_alpha(0.28);
        let match_bg = self.theme.warning.with_alpha(0.22);

        self.display_list.push_clip(safe_rect(
            outer.x + 1.0,
            outer.y + 1.0,
            (outer.width - SCROLLBAR_RESERVE_WIDTH - 2.0).max(1.0),
            inner_h,
        ));

        let mut tokenized_lines = 0_usize;
        for line_idx in visible.clone() {
            let Some(line_text) = state.line(line_idx) else {
                continue;
            };
            #[allow(clippy::cast_precision_loss)]
            let row_y = content_rect.y + ((line_idx as f32) * line_h - scroll_top);
            let is_cursor_line = line_idx == cursor.line;

            // Active line highlight.
            if is_cursor_line {
                self.display_list.fill_rounded_rect(
                    safe_rect(content_rect.x, row_y, content_rect.width, line_h),
                    CornerRadius::ZERO,
                    active_line_bg,
                );
            }

            // Gutter 1-based line number.
            self.display_list.draw_text(
                safe_rect(
                    gutter_rect.x + 4.0,
                    row_y + 2.0,
                    (gutter_rect.width - 10.0).max(0.0),
                    (line_h - 2.0).max(0.0),
                ),
                format!("{}", line_idx + 1),
                TextStyle::Caption.style_id(),
                if is_cursor_line {
                    self.theme.text_primary
                } else {
                    self.theme.text_secondary
                },
                TextAlign::End,
            );

            let line_chars: Vec<char> = line_text.chars().collect();
            let text_origin_x = content_rect.x + 8.0;

            // Selection highlight (stream or rectangular).
            if let Some(sel) = selection
                && let Some((sc, ec)) = sel.line_col_range(line_idx, line_chars.len())
            {
                #[allow(clippy::cast_precision_loss)]
                let sx = text_origin_x + (sc as f32) * CODE_CHAR_ADVANCE_PX;
                #[allow(clippy::cast_precision_loss)]
                let sw = ((ec.saturating_sub(sc)) as f32 * CODE_CHAR_ADVANCE_PX).max(6.0);
                self.display_list.fill_rounded_rect(
                    safe_rect(sx, row_y + 1.0, sw, (line_h - 2.0).max(2.0)),
                    CornerRadius::uniform(2.0),
                    sel_bg,
                );
            }

            // Find match highlights on this visible line.
            for m in find_matches.iter().filter(|m| m.line == line_idx) {
                #[allow(clippy::cast_precision_loss)]
                let mx = text_origin_x + (m.start_col as f32) * CODE_CHAR_ADVANCE_PX;
                #[allow(clippy::cast_precision_loss)]
                let mw = ((m.end_col.saturating_sub(m.start_col)) as f32 * CODE_CHAR_ADVANCE_PX)
                    .max(6.0);
                self.display_list.fill_rounded_rect(
                    safe_rect(mx, row_y + 1.0, mw, (line_h - 2.0).max(2.0)),
                    CornerRadius::uniform(2.0),
                    match_bg,
                );
            }

            // Bracket match highlights on this visible line.
            if let Some(bm) = bracket_match {
                for pos in [bm.open, bm.close] {
                    if pos.line == line_idx {
                        #[allow(clippy::cast_precision_loss)]
                        let bx = text_origin_x + (pos.col as f32) * CODE_CHAR_ADVANCE_PX;
                        self.display_list.fill_rounded_rect(
                            safe_rect(
                                bx,
                                row_y + 1.0,
                                CODE_CHAR_ADVANCE_PX + 2.0,
                                (line_h - 2.0).max(2.0),
                            ),
                            CornerRadius::uniform(2.0),
                            bracket_bg,
                        );
                    }
                }
            }

            // Syntax-colored token spans — strictly tokenized for visible lines only!
            let spans = tokenize_line(state.language, line_text);
            tokenized_lines += 1;
            for span in spans {
                let end = span.end_col.min(line_chars.len());
                let start = span.start_col.min(end);
                if start >= end {
                    continue;
                }
                let slice_text: String = line_chars[start..end].iter().collect();
                if slice_text.trim().is_empty() {
                    continue;
                }
                #[allow(clippy::cast_precision_loss)]
                let span_x = text_origin_x + (start as f32) * CODE_CHAR_ADVANCE_PX;
                #[allow(clippy::cast_precision_loss)]
                let span_w = ((end - start) as f32) * CODE_CHAR_ADVANCE_PX + 8.0;
                self.display_list.draw_text(
                    safe_rect(span_x, row_y + 1.0, span_w, (line_h - 1.0).max(0.0)),
                    slice_text,
                    TextStyle::Caption.style_id(),
                    span.kind.color(self.theme),
                    TextAlign::Start,
                );
            }

            // Cursor caret vertical bar.
            if is_cursor_line && state.enabled {
                #[allow(clippy::cast_precision_loss)]
                let caret_x = text_origin_x + (cursor.col as f32) * CODE_CHAR_ADVANCE_PX;
                self.display_list.fill_rounded_rect(
                    safe_rect(caret_x, row_y + 2.0, 2.0, (line_h - 4.0).max(4.0)),
                    CornerRadius::uniform(1.0),
                    if focused {
                        self.theme.accent_fill
                    } else {
                        self.theme.text_secondary
                    },
                );
            }
        }

        self.display_list.pop_clip();

        // Vertical overlay scrollbar + scroll target registration.
        let mut scroll_state = ScrollState::new(total_content_h, content_rect.height);
        scroll_state.set_offset(scroll_top);
        self.emit_overlay_scrollbar(outer, scroll_state);
        self.scroll_views.push(crate::scene::ScrollViewMetrics {
            node_id,
            key: editor_key.clone(),
            rect: outer,
            state: scroll_state,
        });

        let uia = state.uia_metadata();
        let name = if uia.name.trim().is_empty() {
            String::from("Code Editor")
        } else {
            uia.name
        };
        let mut editor_node = AccessibleNode::new(node_id, AccessibleRole::CodeEditor, name, outer);
        editor_node.value = Some(uia.value_summary);
        editor_node.enabled = state.enabled;
        editor_node.focused = focused;
        editor_node.row_count = Some(total_lines);
        editor_node.row_index = Some(uia.cursor_line_1based);
        editor_node.col_index = Some(uia.cursor_col_1based);
        editor_node.help_text = Some(format!("Language: {}", uia.language));
        self.a11y_nodes.push(editor_node);

        self.code_editors.push(CodeEditorMetrics {
            node_id,
            key: editor_key,
            rect: outer,
            gutter_rect,
            content_rect,
            visible_range: visible,
            line_height_px: line_h,
            scroll_top_px: scroll_top,
            total_lines,
            tokenized_lines,
        });

        vec![node_id]
    }
}
