//! Lowering and emission implementations for Phase 14B advanced Fluent 2 controls:
//! `NavigationView`, virtualized `DataGrid`, `ComboBox`, `ContentDialog`, `InfoBar`, and
//! `ToastHost`.

use forge_ui_core::{
    AccessibleNode, AccessibleRole, Color, CornerRadius, CrossAlign, Edges, InteractionMode,
    InteractiveNode, LayoutStyle, Length, NodeId, Point, Rect, ScrollState, TextAlign,
    VirtualListViewport,
};

use crate::content_dialog::{CONTENT_DIALOG_MIN_SCALE, ContentDialogDefaultButton};
use crate::data_grid::{DataGridColumn, DataGridRowProvider, DataGridSort, SortDirection};
use crate::info_bar::{InfoBarAction, InfoBarSeverity, ToastEntry};
use crate::nav_view::{
    NAV_HEADER_HEIGHT_MINIMAL, NAV_PANE_WIDTH_COMPACT, NAV_PANE_WIDTH_EXPANDED, NavigationItem,
    NavigationPaneMode,
};
use crate::scene::{
    COMBO_Z_POPUP, ComboBoxMetrics, ContentDialogNodes, DataGridMetrics, EmitContext, InfoBarNodes,
    LowerContext, MODAL_Z_ACTION, MODAL_Z_SCRIM, MODAL_Z_SURFACE, NavViewNodes,
    NavigationViewMetrics, SCROLLBAR_MIN_THUMB_HEIGHT, SCROLLBAR_RESERVE_WIDTH,
    SCROLLBAR_TRACK_WIDTH, ScrollViewMetrics, TOAST_Z_ACTION, TOAST_Z_SURFACE, enabled_focusable,
    resolve_button_state,
};
use crate::theme::{FluentCornerRadius, FluentSpacing, TextStyle};
use crate::widget::{ButtonVariant, ButtonVisualState, Widget};

const COMBO_ITEM_HEIGHT: f32 = 32.0;
const COMBO_MAX_VISIBLE_ITEMS: usize = 6;
const TOAST_WIDTH: f32 = 340.0;
const TOAST_MIN_HEIGHT: f32 = 64.0;
const TOAST_GAP: f32 = 8.0;
const TOAST_MARGIN: f32 = 16.0;

fn resolve_nav_mode(viewport_width: f32, pane_open_override: Option<bool>) -> NavigationPaneMode {
    let responsive = NavigationPaneMode::for_viewport_width(viewport_width);
    match pane_open_override {
        Some(true) => NavigationPaneMode::Expanded,
        Some(false) => match responsive {
            NavigationPaneMode::Minimal => NavigationPaneMode::Minimal,
            NavigationPaneMode::Expanded | NavigationPaneMode::Compact => {
                NavigationPaneMode::Compact
            }
        },
        None => responsive,
    }
}

impl LowerContext<'_> {
    pub(crate) fn lower_navigation_view(
        &mut self,
        items: &[NavigationItem],
        pane_open_override: Option<bool>,
        can_go_back: bool,
        content: &Widget,
        key: Option<&str>,
    ) -> NodeId {
        let nav_key = key.unwrap_or("navigation_view");
        let mode = resolve_nav_mode(self.viewport.width, pane_open_override);

        let root_style = match mode {
            NavigationPaneMode::Expanded | NavigationPaneMode::Compact => LayoutStyle::hstack()
                .with_width(Length::Fill)
                .with_height(Length::Fill)
                .with_cross_align(CrossAlign::Stretch),
            NavigationPaneMode::Minimal => LayoutStyle::vstack()
                .with_width(Length::Fill)
                .with_height(Length::Fill)
                .with_cross_align(CrossAlign::Stretch),
        };
        let root_id = self.tree.add_node(root_style);
        self.widget_node_ids.push(root_id);
        self.register_key(Some(nav_key), root_id);

        let (pane_id, back_id, toggle_id, item_ids) = match mode {
            NavigationPaneMode::Expanded | NavigationPaneMode::Compact => {
                self.lower_nav_side_pane(root_id, nav_key, mode, items, can_go_back)
            }
            NavigationPaneMode::Minimal => {
                self.lower_nav_minimal_bar(root_id, nav_key, can_go_back)
            }
        };

        let content_host_id = self.tree.add_node(
            LayoutStyle::vstack()
                .with_width(Length::Fill)
                .with_height(Length::Fill)
                .with_cross_align(CrossAlign::Stretch)
                .with_clip(true),
        );
        self.tree.add_child(root_id, content_host_id);
        let content_id = self.lower(content);
        self.tree.add_child(content_host_id, content_id);

        self.nav_slots.insert(
            root_id,
            NavViewNodes {
                pane: pane_id,
                back: back_id,
                toggle: toggle_id,
                items: item_ids,
                content_host: content_host_id,
                mode,
            },
        );
        root_id
    }

    fn lower_nav_side_pane(
        &mut self,
        root_id: NodeId,
        nav_key: &str,
        mode: NavigationPaneMode,
        items: &[NavigationItem],
        can_go_back: bool,
    ) -> (NodeId, Option<NodeId>, NodeId, Vec<NodeId>) {
        let pane_w = if mode == NavigationPaneMode::Expanded {
            NAV_PANE_WIDTH_EXPANDED
        } else {
            NAV_PANE_WIDTH_COMPACT
        };
        let pane_id = self.tree.add_node(
            LayoutStyle::vstack()
                .with_width(Length::Fixed(pane_w))
                .with_height(Length::Fill)
                .with_padding(Edges::symmetric(6.0, 10.0))
                .with_gap(4.0)
                .with_cross_align(CrossAlign::Stretch)
                .with_clip(true),
        );
        self.tree.add_child(root_id, pane_id);

        let header_row = self.tree.add_node(
            LayoutStyle::hstack()
                .with_width(Length::Fill)
                .with_height(Length::Fixed(34.0))
                .with_gap(4.0)
                .with_cross_align(CrossAlign::Center),
        );
        self.tree.add_child(pane_id, header_row);

        let toggle_id = self.tree.add_node(
            LayoutStyle::leaf()
                .with_width(Length::Fixed(36.0))
                .with_height(Length::Fixed(32.0))
                .with_interaction(InteractionMode::Enabled { focusable: true }),
        );
        self.tree.add_child(header_row, toggle_id);
        self.register_key(Some(&format!("{nav_key}::toggle")), toggle_id);

        let back_id = if mode == NavigationPaneMode::Expanded {
            let id = self.tree.add_node(
                LayoutStyle::leaf()
                    .with_width(Length::Fixed(36.0))
                    .with_height(Length::Fixed(32.0))
                    .with_interaction(enabled_focusable(can_go_back)),
            );
            self.tree.add_child(header_row, id);
            self.register_key(Some(&format!("{nav_key}::back")), id);
            Some(id)
        } else {
            None
        };

        let mut item_ids = Vec::with_capacity(items.len());
        for (idx, item) in items.iter().enumerate() {
            let item_id = self.tree.add_node(
                LayoutStyle::leaf()
                    .with_width(Length::Fill)
                    .with_height(Length::Fixed(38.0))
                    .with_interaction(enabled_focusable(item.enabled)),
            );
            self.tree.add_child(pane_id, item_id);
            self.register_key(Some(&format!("{nav_key}::item::{idx}")), item_id);
            item_ids.push(item_id);
        }

        (pane_id, back_id, toggle_id, item_ids)
    }

    fn lower_nav_minimal_bar(
        &mut self,
        root_id: NodeId,
        nav_key: &str,
        can_go_back: bool,
    ) -> (NodeId, Option<NodeId>, NodeId, Vec<NodeId>) {
        let bar_id = self.tree.add_node(
            LayoutStyle::hstack()
                .with_width(Length::Fill)
                .with_height(Length::Fixed(NAV_HEADER_HEIGHT_MINIMAL))
                .with_padding(Edges::symmetric(8.0, 6.0))
                .with_gap(6.0)
                .with_cross_align(CrossAlign::Center),
        );
        self.tree.add_child(root_id, bar_id);

        let toggle_id = self.tree.add_node(
            LayoutStyle::leaf()
                .with_width(Length::Fixed(36.0))
                .with_height(Length::Fixed(32.0))
                .with_interaction(InteractionMode::Enabled { focusable: true }),
        );
        self.tree.add_child(bar_id, toggle_id);
        self.register_key(Some(&format!("{nav_key}::toggle")), toggle_id);

        let back_id = self.tree.add_node(
            LayoutStyle::leaf()
                .with_width(Length::Fixed(36.0))
                .with_height(Length::Fixed(32.0))
                .with_interaction(enabled_focusable(can_go_back)),
        );
        self.tree.add_child(bar_id, back_id);
        self.register_key(Some(&format!("{nav_key}::back")), back_id);

        (bar_id, Some(back_id), toggle_id, Vec::new())
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn lower_content_dialog(
        &mut self,
        title: &str,
        body: &str,
        primary_label: Option<&str>,
        primary_key: Option<&str>,
        secondary_label: Option<&str>,
        secondary_key: Option<&str>,
        close_label: Option<&str>,
        close_key: Option<&str>,
        key: Option<&str>,
    ) -> NodeId {
        let scrim_id = self.tree.add_node(
            LayoutStyle::overlay()
                .with_width(Length::Fill)
                .with_height(Length::Fill)
                .with_cross_align(CrossAlign::Center)
                .with_interaction(InteractionMode::Disabled)
                .with_z_index(MODAL_Z_SCRIM),
        );
        self.widget_node_ids.push(scrim_id);
        self.register_key(key, scrim_id);

        let card_id = self.tree.add_node(
            LayoutStyle::vstack()
                .with_width(Length::Fixed(440.0))
                .with_height(Length::Auto)
                .with_min_size(320.0, 172.0)
                .with_max_size(Some(480.0), None)
                .with_padding(Edges::all(FluentSpacing::XL))
                .with_gap(FluentSpacing::MD)
                .with_cross_align(CrossAlign::Stretch)
                .with_z_index(MODAL_Z_SURFACE),
        );
        self.tree.add_child(scrim_id, card_id);

        let title_id = self
            .tree
            .add_node(LayoutStyle::text(title, TextStyle::Subtitle.style_id()));
        self.tree.add_child(card_id, title_id);

        let body_id = self
            .tree
            .add_node(LayoutStyle::text(body, TextStyle::Body.style_id()));
        self.tree.add_child(card_id, body_id);

        let divider_id = self.tree.add_node(
            LayoutStyle::leaf()
                .with_width(Length::Fill)
                .with_height(Length::Fixed(1.0)),
        );
        self.tree.add_child(card_id, divider_id);

        let action_row_id = self.tree.add_node(
            LayoutStyle::hstack()
                .with_width(Length::Fill)
                .with_height(Length::Auto)
                .with_gap(FluentSpacing::SM)
                .with_cross_align(CrossAlign::Center)
                .with_z_index(MODAL_Z_ACTION),
        );
        self.tree.add_child(card_id, action_row_id);

        let spacer_id = self.tree.add_node(LayoutStyle::spacer());
        self.tree.add_child(action_row_id, spacer_id);

        let primary_id = primary_label.map(|label| {
            self.lower_dialog_button(action_row_id, label, primary_key.or(Some("dialog_primary")))
        });
        let secondary_id = secondary_label.map(|label| {
            self.lower_dialog_button(
                action_row_id,
                label,
                secondary_key.or(Some("dialog_secondary")),
            )
        });
        let close_id = close_label.map(|label| {
            self.lower_dialog_button(action_row_id, label, close_key.or(Some("dialog_close")))
        });

        self.content_dialog_slots.insert(
            scrim_id,
            ContentDialogNodes {
                card: card_id,
                title: title_id,
                body: body_id,
                divider: divider_id,
                primary: primary_id,
                secondary: secondary_id,
                close: close_id,
            },
        );
        scrim_id
    }

    fn lower_dialog_button(&mut self, row_id: NodeId, label: &str, key: Option<&str>) -> NodeId {
        let text =
            self.text_measurer
                .measure_text(label, TextStyle::BodyStrong.style_id(), f32::INFINITY);
        let min_w = (text.width + 28.0).max(88.0);
        let min_h = (text.height + 12.0).max(34.0);
        let id = self.tree.add_node(
            LayoutStyle::leaf()
                .with_width(Length::Auto)
                .with_height(Length::Fixed(min_h))
                .with_min_size(min_w, min_h)
                .with_interaction(InteractionMode::Enabled { focusable: true })
                .with_focus_trap(true)
                .with_z_index(MODAL_Z_ACTION),
        );
        self.tree.add_child(row_id, id);
        self.register_key(key, id);
        id
    }

    pub(crate) fn lower_info_bar(
        &mut self,
        closable: bool,
        dismiss_key: Option<&str>,
        action: Option<&InfoBarAction>,
        open: bool,
        key: Option<&str>,
    ) -> NodeId {
        if !open {
            let hidden_id = self.tree.add_node(
                LayoutStyle::leaf()
                    .with_width(Length::Fixed(0.0))
                    .with_height(Length::Fixed(0.0)),
            );
            self.widget_node_ids.push(hidden_id);
            self.register_key(key, hidden_id);
            return hidden_id;
        }

        let bar_id = self.tree.add_node(
            LayoutStyle::hstack()
                .with_width(Length::Fill)
                .with_height(Length::Fixed(52.0))
                .with_padding(Edges::new(14.0, 8.0, 10.0, 8.0))
                .with_gap(FluentSpacing::SM)
                .with_cross_align(CrossAlign::Center),
        );
        self.widget_node_ids.push(bar_id);
        self.register_key(key, bar_id);

        let text_area_id = self.tree.add_node(
            LayoutStyle::leaf()
                .with_width(Length::Fill)
                .with_height(Length::Fill),
        );
        self.tree.add_child(bar_id, text_area_id);

        let action_id = action.map(|act| {
            let sz = self.text_measurer.measure_text(
                &act.label,
                TextStyle::BodyStrong.style_id(),
                f32::INFINITY,
            );
            let w = (sz.width + 20.0).max(72.0);
            let id = self.tree.add_node(
                LayoutStyle::leaf()
                    .with_width(Length::Fixed(w))
                    .with_height(Length::Fixed(30.0))
                    .with_interaction(InteractionMode::Enabled { focusable: true }),
            );
            self.tree.add_child(bar_id, id);
            self.register_key(Some(&act.action_key), id);
            id
        });

        let dismiss_id = if closable {
            let id = self.tree.add_node(
                LayoutStyle::leaf()
                    .with_width(Length::Fixed(28.0))
                    .with_height(Length::Fixed(28.0))
                    .with_interaction(InteractionMode::Enabled { focusable: true }),
            );
            self.tree.add_child(bar_id, id);
            let fallback_key = key.map(|k| format!("{k}::dismiss"));
            self.register_key(dismiss_key.or(fallback_key.as_deref()), id);
            Some(id)
        } else {
            None
        };

        self.info_bar_slots.insert(
            bar_id,
            InfoBarNodes {
                text_area: text_area_id,
                action: action_id,
                dismiss: dismiss_id,
            },
        );
        bar_id
    }

    pub(crate) fn lower_toast_host(&mut self, key: Option<&str>) -> NodeId {
        let host_id = self.tree.add_node(
            LayoutStyle::leaf()
                .with_width(Length::Fill)
                .with_height(Length::Fill)
                .with_interaction(InteractionMode::None)
                .with_z_index(TOAST_Z_SURFACE),
        );
        self.widget_node_ids.push(host_id);
        self.register_key(key.or(Some("toast_host")), host_id);
        host_id
    }

    pub(crate) fn data_grid_layout_style(
        header_height: f32,
        viewport_height: f32,
        enabled: bool,
        width: Length,
        height: Length,
    ) -> LayoutStyle {
        LayoutStyle::leaf()
            .with_width(width)
            .with_height(height)
            .with_min_size(240.0, viewport_height.max(header_height + 64.0))
            .with_interaction(enabled_focusable(enabled))
    }

    pub(crate) fn combo_box_layout_style(enabled: bool, width: Length) -> LayoutStyle {
        let interaction = if enabled {
            InteractionMode::TypeAhead
        } else {
            InteractionMode::Disabled
        };
        LayoutStyle::leaf()
            .with_width(width)
            .with_height(Length::Fixed(36.0))
            .with_min_size(140.0, 36.0)
            .with_interaction(interaction)
    }
}

impl EmitContext<'_> {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn emit_navigation_view(
        &mut self,
        root_id: NodeId,
        title: &str,
        items: &[NavigationItem],
        selected_index: usize,
        focused_index: usize,
        can_go_back: bool,
        content: &Widget,
        key: Option<&str>,
    ) -> Vec<NodeId> {
        let Some(slots) = self.nav_slots.get(&root_id).cloned() else {
            return self.emit(content);
        };
        let nav_key = key.unwrap_or("navigation_view").to_owned();
        let pane_rect = self.layouts.rect(slots.pane).unwrap_or_default();
        let content_rect = self.layouts.rect(slots.content_host).unwrap_or_default();

        let mut pane_a11y_children =
            self.emit_nav_pane_chrome(&slots, pane_rect, title, items, selected_index, can_go_back);

        let mut item_rects = Vec::with_capacity(slots.items.len());
        for (idx, (&item_node_id, item)) in slots.items.iter().zip(items.iter()).enumerate() {
            if let Some(item_rect) = self.layouts.rect(item_node_id) {
                item_rects.push(item_rect);
                self.emit_nav_item(
                    item_node_id,
                    item_rect,
                    item,
                    idx,
                    items.len(),
                    idx == selected_index,
                    idx == focused_index,
                    slots.mode,
                );
                pane_a11y_children.push(item_node_id);
            }
        }

        let mut pane_node =
            AccessibleNode::new(slots.pane, AccessibleRole::Navigation, title, pane_rect);
        pane_node.expanded = Some(slots.mode.is_expanded());
        pane_node.size_of_set = Some(items.len());
        pane_node.children = pane_a11y_children;
        self.a11y_nodes.push(pane_node);

        self.navigation_views.push(NavigationViewMetrics {
            node_id: root_id,
            key: nav_key,
            pane_rect,
            content_rect,
            mode: slots.mode,
            selected_index,
            item_rects,
        });

        let content_children = self.emit(content);
        let mut out = Vec::with_capacity(1 + content_children.len());
        out.push(slots.pane);
        out.extend(content_children);
        out
    }

    fn emit_nav_pane_chrome(
        &mut self,
        slots: &NavViewNodes,
        pane_rect: Rect,
        title: &str,
        items: &[NavigationItem],
        selected_index: usize,
        can_go_back: bool,
    ) -> Vec<NodeId> {
        self.display_list
            .fill_rounded_rect(pane_rect, CornerRadius::ZERO, self.theme.card_bg);
        match slots.mode {
            NavigationPaneMode::Expanded | NavigationPaneMode::Compact => {
                self.display_list.draw_line(
                    Point::new(pane_rect.right(), pane_rect.top()),
                    Point::new(pane_rect.right(), pane_rect.bottom()),
                    self.theme.card_stroke,
                    1.0,
                );
            }
            NavigationPaneMode::Minimal => {
                self.display_list.draw_line(
                    Point::new(pane_rect.left(), pane_rect.bottom()),
                    Point::new(pane_rect.right(), pane_rect.bottom()),
                    self.theme.card_stroke,
                    1.0,
                );
            }
        }

        let mut children = Vec::new();
        if let Some(toggle_rect) = self.layouts.rect(slots.toggle) {
            self.emit_button(slots.toggle, toggle_rect, "☰", ButtonVariant::Subtle, true);
            let mut btn = AccessibleNode::new(
                slots.toggle,
                AccessibleRole::Button,
                "Toggle navigation pane",
                toggle_rect,
            );
            btn.focused = self.input_state.is_focused(slots.toggle);
            btn.expanded = Some(slots.mode.is_expanded());
            self.a11y_nodes.push(btn);
            children.push(slots.toggle);
        }

        if let Some(back_id) = slots.back
            && let Some(back_rect) = self.layouts.rect(back_id)
        {
            self.emit_button(back_id, back_rect, "←", ButtonVariant::Subtle, can_go_back);
            let mut back_node =
                AccessibleNode::new(back_id, AccessibleRole::Button, "Navigate Back", back_rect);
            back_node.enabled = can_go_back;
            back_node.focused = can_go_back && self.input_state.is_focused(back_id);
            self.a11y_nodes.push(back_node);
            children.push(back_id);
        }

        if slots.mode == NavigationPaneMode::Expanded {
            let title_x = pane_rect.x + 86.0;
            self.display_list.draw_text(
                Rect::new(
                    title_x,
                    pane_rect.y + 10.0,
                    (pane_rect.right() - title_x - 8.0).max(0.0),
                    32.0,
                ),
                title,
                TextStyle::BodyStrong.style_id(),
                self.theme.text_primary,
                TextAlign::Start,
            );
        } else if slots.mode == NavigationPaneMode::Minimal {
            let active_title = items
                .get(selected_index)
                .map_or(title, |item| item.label.as_str());
            let title_x = pane_rect.x + 92.0;
            self.display_list.draw_text(
                Rect::new(
                    title_x,
                    pane_rect.y + 6.0,
                    (pane_rect.right() - title_x - 12.0).max(0.0),
                    32.0,
                ),
                format!("{title} · {active_title}"),
                TextStyle::BodyStrong.style_id(),
                self.theme.text_primary,
                TextAlign::Start,
            );
        }

        children
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn emit_nav_item(
        &mut self,
        item_node_id: NodeId,
        item_rect: Rect,
        item: &NavigationItem,
        idx: usize,
        total_items: usize,
        is_selected: bool,
        is_kbd_highlight: bool,
        mode: NavigationPaneMode,
    ) {
        let is_focused = item.enabled && self.input_state.is_focused(item_node_id);
        let visual = resolve_button_state(item.enabled, item_node_id, self.input_state);
        let radius = FluentCornerRadius::control();

        let fill = if is_selected {
            Some(self.theme.accent_fill.with_alpha(0.14))
        } else if matches!(visual, ButtonVisualState::Pressed) {
            Some(self.theme.control_fill_pressed)
        } else if matches!(visual, ButtonVisualState::Hovered) || is_kbd_highlight {
            Some(self.theme.control_fill_hover)
        } else {
            None
        };
        if let Some(bg) = fill {
            self.display_list.fill_rounded_rect(item_rect, radius, bg);
        }

        if is_selected {
            let pill_h = 16.0_f32.min(item_rect.height - 6.0).max(8.0);
            self.display_list.fill_rounded_rect(
                Rect::new(
                    item_rect.x + 2.0,
                    item_rect.y + (item_rect.height - pill_h) * 0.5,
                    3.0,
                    pill_h,
                ),
                CornerRadius::uniform(1.5),
                self.theme.accent_fill,
            );
        }

        if is_focused {
            self.display_list.stroke_rounded_rect(
                item_rect.inset(Edges::all(1.0)),
                radius,
                self.theme.focus_ring,
                2.0,
            );
        }

        let fg = if !item.enabled {
            self.theme.text_disabled
        } else if is_selected {
            self.theme.accent_fill
        } else {
            self.theme.text_primary
        };
        self.display_list.draw_text(
            Rect::new(item_rect.x + 10.0, item_rect.y, 24.0, item_rect.height),
            &item.icon,
            TextStyle::BodyStrong.style_id(),
            fg,
            TextAlign::Center,
        );

        if mode == NavigationPaneMode::Expanded {
            let badge_reserve = if item.badge.is_some() { 48.0 } else { 0.0 };
            self.display_list.draw_text(
                Rect::new(
                    item_rect.x + 40.0,
                    item_rect.y,
                    (item_rect.width - 48.0 - badge_reserve).max(0.0),
                    item_rect.height,
                ),
                &item.label,
                if is_selected {
                    TextStyle::BodyStrong.style_id()
                } else {
                    TextStyle::Body.style_id()
                },
                if item.enabled {
                    self.theme.text_primary
                } else {
                    self.theme.text_disabled
                },
                TextAlign::Start,
            );
            if let Some(badge_text) = &item.badge {
                let badge_rect = Rect::new(
                    item_rect.right() - 44.0,
                    item_rect.y + (item_rect.height - 20.0) * 0.5,
                    38.0,
                    20.0,
                );
                self.display_list.fill_rounded_rect(
                    badge_rect,
                    FluentCornerRadius::pill(),
                    self.theme.badge_accent_bg,
                );
                self.display_list.draw_text(
                    badge_rect,
                    badge_text,
                    TextStyle::Caption.style_id(),
                    self.theme.accent_fill,
                    TextAlign::Center,
                );
            }
        }

        let mut item_a11y = AccessibleNode::new(
            item_node_id,
            AccessibleRole::NavigationItem,
            &item.label,
            item_rect,
        );
        item_a11y.value.clone_from(&item.badge);
        item_a11y.enabled = item.enabled;
        item_a11y.focused = is_focused;
        item_a11y.selected = Some(is_selected);
        item_a11y.position_in_set = Some(idx + 1);
        item_a11y.size_of_set = Some(total_items);
        self.a11y_nodes.push(item_a11y);
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    pub(crate) fn emit_data_grid(
        &mut self,
        node_id: NodeId,
        rect: Rect,
        columns: &[DataGridColumn],
        total_rows: usize,
        row_height: f32,
        header_height: f32,
        overscan: usize,
        scroll_offset_y: f32,
        scroll_offset_x: f32,
        selected_row: Option<usize>,
        hovered_row: Option<usize>,
        sort: Option<DataGridSort>,
        row_order: Option<&[usize]>,
        row_provider: &DataGridRowProvider,
        enabled: bool,
        key: Option<&str>,
    ) -> Vec<NodeId> {
        let focused = enabled && self.input_state.is_focused(node_id);
        let total_cols_w: f32 = columns.iter().map(|c| c.width).sum();
        let inner_w = (rect.width - SCROLLBAR_RESERVE_WIDTH - 2.0).max(1.0);
        let has_h_scroll = total_cols_w > inner_w + 0.5;
        let h_bar_reserve = if has_h_scroll {
            SCROLLBAR_RESERVE_WIDTH
        } else {
            0.0
        };
        let clamped_scroll_x = if scroll_offset_x.is_finite() {
            scroll_offset_x.clamp(0.0, (total_cols_w - inner_w).max(0.0))
        } else {
            0.0
        };

        let body_y = rect.y + header_height;
        let body_h = (rect.height - header_height - h_bar_reserve).max(1.0);
        let body_rect = Rect::new(rect.x + 1.0, body_y, inner_w, body_h);
        let header_rect = Rect::new(rect.x + 1.0, rect.y + 1.0, inner_w, header_height - 1.0);

        let vp =
            VirtualListViewport::new(total_rows, row_height, body_h, scroll_offset_y, overscan);
        let visible = vp.visible_range();
        let v_scroll_state = vp.scroll_state();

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

        let (header_rects, mut table_a11y_children) = self.emit_data_grid_headers(
            node_id,
            header_rect,
            columns,
            clamped_scroll_x,
            sort,
            enabled,
        );

        self.display_list.draw_line(
            Point::new(rect.left() + 1.0, body_y),
            Point::new(rect.right() - 1.0, body_y),
            self.theme.card_stroke,
            1.0,
        );

        self.display_list.push_clip(body_rect);
        for visual_row in visible.indices() {
            #[allow(clippy::cast_precision_loss)]
            let row_y = body_rect.y
                + visible.first_item_y
                + ((visual_row - visible.start) as f32) * row_height;
            let row_rect = Rect::new(body_rect.x, row_y, body_rect.width, row_height);
            let logical_row = row_order
                .and_then(|order| order.get(visual_row).copied())
                .unwrap_or(visual_row);
            let row_id = self.emit_data_grid_row(
                node_id,
                row_rect,
                columns,
                clamped_scroll_x,
                visual_row,
                logical_row,
                total_rows,
                selected_row == Some(visual_row),
                hovered_row == Some(visual_row),
                focused,
                enabled,
                row_provider,
            );
            table_a11y_children.push(row_id);
        }
        self.display_list.pop_clip();

        self.emit_overlay_scrollbar(
            Rect::new(rect.x, body_rect.y, rect.width, body_rect.height),
            v_scroll_state,
        );
        if has_h_scroll {
            self.emit_horizontal_scrollbar(rect, inner_w, total_cols_w, clamped_scroll_x);
        }

        let grid_key = key.unwrap_or("data_grid").to_owned();
        self.scroll_views.push(ScrollViewMetrics {
            node_id,
            key: grid_key.clone(),
            rect,
            state: v_scroll_state,
        });
        self.data_grids.push(DataGridMetrics {
            node_id,
            key: grid_key.clone(),
            rect,
            header_rect,
            body_rect,
            header_rects,
            total_rows,
            row_height,
            scroll_offset_y: v_scroll_state.offset_y,
            scroll_offset_x: clamped_scroll_x,
            overscan,
            visible,
            selected_row,
            sort,
        });

        let summary = selected_row.map_or_else(
            || format!("{total_rows} rows, {} columns", columns.len()),
            |sel| format!("Row {} of {total_rows}, {} columns", sel + 1, columns.len()),
        );
        let mut table_node = AccessibleNode::new(node_id, AccessibleRole::Table, grid_key, rect);
        table_node.value = Some(summary);
        table_node.enabled = enabled;
        table_node.focused = focused;
        table_node.size_of_set = Some(total_rows);
        table_node.row_count = Some(total_rows);
        table_node.col_count = Some(columns.len());
        table_node.children = table_a11y_children;
        self.a11y_nodes.push(table_node);
        vec![node_id]
    }

    fn emit_data_grid_headers(
        &mut self,
        table_id: NodeId,
        header_rect: Rect,
        columns: &[DataGridColumn],
        scroll_offset_x: f32,
        sort: Option<DataGridSort>,
        enabled: bool,
    ) -> (Vec<Rect>, Vec<NodeId>) {
        self.display_list.push_clip(header_rect);
        self.display_list.fill_rounded_rect(
            header_rect,
            CornerRadius::ZERO,
            self.theme.control_fill,
        );
        let mut col_x = header_rect.x - scroll_offset_x;
        let mut header_rects = Vec::with_capacity(columns.len());
        let mut header_a11y_ids = Vec::with_capacity(columns.len());

        for (col_idx, col) in columns.iter().enumerate() {
            let cell_rect = Rect::new(col_x, header_rect.y, col.width, header_rect.height);
            header_rects.push(cell_rect);
            let dir = match sort {
                Some(active) if active.column_index == col_idx => active.direction,
                _ => SortDirection::None,
            };
            self.display_list.draw_text(
                cell_rect.inset(Edges::symmetric(10.0, 4.0)),
                format!("{}{}", col.title, dir.indicator()),
                TextStyle::BodyStrong.style_id(),
                if dir == SortDirection::None {
                    self.theme.text_primary
                } else {
                    self.theme.accent_fill
                },
                col.align,
            );
            self.display_list.draw_line(
                Point::new(cell_rect.right(), header_rect.top() + 6.0),
                Point::new(cell_rect.right(), header_rect.bottom() - 6.0),
                self.theme.card_stroke,
                1.0,
            );

            let hdr_a11y_id = self.alloc_synthetic_node_id();
            let mut hdr_node = AccessibleNode::new(
                hdr_a11y_id,
                AccessibleRole::ColumnHeader,
                &col.title,
                cell_rect,
            );
            hdr_node.parent = Some(table_id);
            hdr_node.value = Some(dir.as_str().to_owned());
            hdr_node.enabled = enabled && col.sortable;
            hdr_node.col_index = Some(col_idx + 1);
            self.a11y_nodes.push(hdr_node);
            header_a11y_ids.push(hdr_a11y_id);

            col_x += col.width;
        }
        self.display_list.pop_clip();
        (header_rects, header_a11y_ids)
    }

    #[allow(clippy::too_many_arguments, clippy::fn_params_excessive_bools)]
    fn emit_data_grid_row(
        &mut self,
        table_id: NodeId,
        row_rect: Rect,
        columns: &[DataGridColumn],
        scroll_offset_x: f32,
        visual_row: usize,
        logical_row: usize,
        total_rows: usize,
        is_selected: bool,
        is_hovered: bool,
        grid_focused: bool,
        enabled: bool,
        row_provider: &DataGridRowProvider,
    ) -> NodeId {
        if is_selected {
            self.display_list.fill_rounded_rect(
                row_rect,
                CornerRadius::ZERO,
                self.theme.accent_fill.with_alpha(0.18),
            );
            let pill_h = (row_rect.height * 0.55).clamp(10.0, 20.0);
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
                CornerRadius::ZERO,
                self.theme.control_fill_hover,
            );
        } else if visual_row % 2 == 1 {
            self.display_list.fill_rounded_rect(
                row_rect,
                CornerRadius::ZERO,
                self.theme.card_bg_hover.with_alpha(0.65),
            );
        }

        let row_data = row_provider.row(logical_row);
        let row_a11y_id = self.alloc_synthetic_node_id();
        let mut cell_a11y_ids = Vec::with_capacity(columns.len());
        let mut cell_x = row_rect.x - scroll_offset_x;

        for (col_idx, col) in columns.iter().enumerate() {
            let cell_rect = Rect::new(cell_x, row_rect.y, col.width, row_rect.height);
            let cell_text = row_data.cells.get(col_idx).map_or("", String::as_str);
            let fg = if !enabled {
                self.theme.text_disabled
            } else if col_idx == 0 || is_selected {
                self.theme.text_primary
            } else {
                self.theme.text_secondary
            };
            self.display_list.draw_text(
                cell_rect.inset(Edges::symmetric(10.0, 4.0)),
                cell_text,
                if is_selected && col_idx == 0 {
                    TextStyle::BodyStrong.style_id()
                } else {
                    TextStyle::Body.style_id()
                },
                fg,
                col.align,
            );

            let cell_a11y_id = self.alloc_synthetic_node_id();
            let mut cell_node = AccessibleNode::new(
                cell_a11y_id,
                AccessibleRole::TableCell,
                &col.title,
                cell_rect,
            );
            cell_node.parent = Some(row_a11y_id);
            cell_node.value = Some(cell_text.to_owned());
            cell_node.enabled = enabled;
            cell_node.row_index = Some(visual_row + 1);
            cell_node.col_index = Some(col_idx + 1);
            self.a11y_nodes.push(cell_node);
            cell_a11y_ids.push(cell_a11y_id);

            cell_x += col.width;
        }

        self.display_list.draw_line(
            Point::new(row_rect.left(), row_rect.bottom()),
            Point::new(row_rect.right(), row_rect.bottom()),
            self.theme.card_stroke.with_alpha(0.45),
            1.0,
        );

        let row_name = row_data
            .cells
            .first()
            .filter(|s| !s.is_empty())
            .cloned()
            .unwrap_or_else(|| format!("Row {}", visual_row + 1));
        let mut row_node =
            AccessibleNode::new(row_a11y_id, AccessibleRole::TableRow, row_name, row_rect);
        row_node.parent = Some(table_id);
        row_node.enabled = enabled;
        row_node.focused = grid_focused && is_selected;
        row_node.selected = Some(is_selected);
        row_node.position_in_set = Some(visual_row + 1);
        row_node.size_of_set = Some(total_rows);
        row_node.row_index = Some(visual_row + 1);
        row_node.children = cell_a11y_ids;
        self.a11y_nodes.push(row_node);
        row_a11y_id
    }

    fn emit_horizontal_scrollbar(
        &mut self,
        rect: Rect,
        inner_w: f32,
        total_cols_w: f32,
        scroll_offset_x: f32,
    ) {
        let mut h_state = ScrollState::new(total_cols_w, inner_w);
        h_state.set_offset(scroll_offset_x);
        let track_y = rect.bottom() - SCROLLBAR_TRACK_WIDTH - 3.0;
        let track_rect = Rect::new(
            rect.left() + 4.0,
            track_y,
            (inner_w - 8.0).max(0.0),
            SCROLLBAR_TRACK_WIDTH,
        );
        let track_radius = CornerRadius::uniform(SCROLLBAR_TRACK_WIDTH * 0.5);
        self.display_list.fill_rounded_rect(
            track_rect,
            track_radius,
            self.theme.progress_track.with_alpha(0.45),
        );
        if let Some(thumb) = h_state.thumb_metrics(track_rect.width, SCROLLBAR_MIN_THUMB_HEIGHT) {
            self.display_list.fill_rounded_rect(
                Rect::new(
                    track_rect.x + thumb.thumb_offset,
                    track_rect.y,
                    thumb.thumb_height,
                    track_rect.height,
                ),
                track_radius,
                self.theme.text_secondary.with_alpha(0.75),
            );
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn emit_combo_box(
        &mut self,
        node_id: NodeId,
        rect: Rect,
        label: &str,
        placeholder: &str,
        items: &[String],
        selected_index: Option<usize>,
        highlighted_index: Option<usize>,
        expanded: bool,
        enabled: bool,
        key: Option<&str>,
    ) -> Vec<NodeId> {
        let state = resolve_button_state(enabled, node_id, self.input_state);
        let focused = enabled && self.input_state.is_focused(node_id);
        let radius = FluentCornerRadius::control();

        let fill = match state {
            ButtonVisualState::Disabled => self.theme.control_fill_disabled,
            ButtonVisualState::Pressed => self.theme.control_fill_pressed,
            ButtonVisualState::Hovered => self.theme.control_fill_hover,
            ButtonVisualState::Normal => self.theme.control_fill,
        };
        self.display_list.fill_rounded_rect(rect, radius, fill);
        self.display_list.stroke_rounded_rect(
            rect,
            radius,
            if focused || expanded {
                self.theme.accent_fill
            } else {
                self.theme.control_stroke
            },
            if focused || expanded { 1.5 } else { 1.0 },
        );

        let selected_text = selected_index
            .and_then(|idx| items.get(idx))
            .map(String::as_str);
        let text_color = if !enabled {
            self.theme.text_disabled
        } else if selected_text.is_some() {
            self.theme.text_primary
        } else {
            self.theme.text_secondary
        };

        self.display_list.draw_text(
            Rect::new(
                rect.x + 10.0,
                rect.y,
                (rect.width - 36.0).max(0.0),
                rect.height,
            ),
            selected_text.unwrap_or(placeholder),
            TextStyle::Body.style_id(),
            text_color,
            TextAlign::Start,
        );
        self.display_list.draw_text(
            Rect::new(rect.right() - 26.0, rect.y, 20.0, rect.height),
            if expanded { "▴" } else { "▾" },
            TextStyle::Body.style_id(),
            if enabled {
                self.theme.text_secondary
            } else {
                self.theme.text_disabled
            },
            TextAlign::Center,
        );

        let combo_key = key.unwrap_or("combo_box").to_owned();
        let (popup_rect, option_rects, option_a11y_children) =
            if expanded && enabled && !items.is_empty() {
                self.emit_combo_popup(
                    node_id,
                    rect,
                    &combo_key,
                    items,
                    selected_index,
                    highlighted_index,
                    focused,
                )
            } else {
                (None, Vec::new(), Vec::new())
            };

        self.combo_boxes.push(ComboBoxMetrics {
            node_id,
            key: combo_key,
            trigger_rect: rect,
            popup_rect,
            option_rects,
            expanded,
            selected_index,
        });

        let a11y_name = if label.is_empty() { placeholder } else { label };
        let mut combo_node =
            AccessibleNode::new(node_id, AccessibleRole::ComboBox, a11y_name, rect);
        combo_node.value = selected_text.map(str::to_owned);
        combo_node.enabled = enabled;
        combo_node.focused = focused;
        combo_node.expanded = Some(expanded);
        combo_node.size_of_set = Some(items.len());
        combo_node.children = option_a11y_children;
        self.a11y_nodes.push(combo_node);
        vec![node_id]
    }

    #[allow(clippy::too_many_arguments)]
    fn emit_combo_popup(
        &mut self,
        combo_node_id: NodeId,
        trigger_rect: Rect,
        combo_key: &str,
        items: &[String],
        selected_index: Option<usize>,
        highlighted_index: Option<usize>,
        focused: bool,
    ) -> (Option<Rect>, Vec<Rect>, Vec<NodeId>) {
        let visible_count = items.len().min(COMBO_MAX_VISIBLE_ITEMS);
        #[allow(clippy::cast_precision_loss)]
        let popup_h = (visible_count as f32) * COMBO_ITEM_HEIGHT + 8.0;
        let below_y = trigger_rect.bottom() + 4.0;
        let popup_y =
            if below_y + popup_h <= self.viewport.height || trigger_rect.top() < popup_h + 4.0 {
                below_y
            } else {
                (trigger_rect.top() - popup_h - 4.0).max(4.0)
            };
        let p_rect = Rect::new(trigger_rect.x, popup_y, trigger_rect.width, popup_h);

        let popup_radius = FluentCornerRadius::card();
        self.popup_commands
            .fill_rounded_rect(p_rect, popup_radius, self.theme.card_bg);
        self.popup_commands
            .stroke_rounded_rect(p_rect, popup_radius, self.theme.card_stroke, 1.0);
        self.popup_commands.push_clip(p_rect.inset(Edges::all(2.0)));

        let mut option_rects = Vec::with_capacity(visible_count);
        let mut option_a11y = Vec::with_capacity(visible_count);

        for (idx, item_label) in items.iter().take(visible_count).enumerate() {
            #[allow(clippy::cast_precision_loss)]
            let item_y = p_rect.y + 4.0 + (idx as f32) * COMBO_ITEM_HEIGHT;
            let item_rect = Rect::new(
                p_rect.x + 4.0,
                item_y,
                (p_rect.width - 8.0).max(0.0),
                COMBO_ITEM_HEIGHT,
            );
            option_rects.push(item_rect);

            let is_selected = selected_index == Some(idx);
            let is_highlighted = highlighted_index == Some(idx);

            if is_selected {
                self.popup_commands.fill_rounded_rect(
                    item_rect,
                    FluentCornerRadius::control(),
                    self.theme.accent_fill.with_alpha(0.18),
                );
                self.popup_commands.fill_rounded_rect(
                    Rect::new(
                        item_rect.x + 2.0,
                        item_rect.y + (item_rect.height - 16.0) * 0.5,
                        3.0,
                        16.0,
                    ),
                    CornerRadius::uniform(1.5),
                    self.theme.accent_fill,
                );
            } else if is_highlighted {
                self.popup_commands.fill_rounded_rect(
                    item_rect,
                    FluentCornerRadius::control(),
                    self.theme.control_fill_hover,
                );
            }

            self.popup_commands.draw_text(
                item_rect.inset(Edges::symmetric(12.0, 4.0)),
                item_label,
                if is_selected {
                    TextStyle::BodyStrong.style_id()
                } else {
                    TextStyle::Body.style_id()
                },
                self.theme.text_primary,
                TextAlign::Start,
            );

            let opt_node_id = self.alloc_synthetic_node_id();
            let order = self.next_extra_order();
            self.push_extra_interactive(
                InteractiveNode {
                    id: opt_node_id,
                    rect: item_rect,
                    clip: Some(p_rect),
                    enabled: true,
                    focusable: false,
                    accepts_text: false,
                    accepts_type_ahead: false,
                    focus_trap: false,
                    z_index: COMBO_Z_POPUP,
                    order,
                },
                Some(format!("{combo_key}::option::{idx}")),
            );

            let mut opt_a11y =
                AccessibleNode::new(opt_node_id, AccessibleRole::ListItem, item_label, item_rect);
            opt_a11y.parent = Some(combo_node_id);
            opt_a11y.selected = Some(is_selected);
            opt_a11y.focused = focused && is_highlighted;
            opt_a11y.position_in_set = Some(idx + 1);
            opt_a11y.size_of_set = Some(items.len());
            self.a11y_nodes.push(opt_a11y);
            option_a11y.push(opt_node_id);
        }

        self.popup_commands.pop_clip();
        (Some(p_rect), option_rects, option_a11y)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn emit_content_dialog(
        &mut self,
        scrim_id: NodeId,
        scrim_rect: Rect,
        title: &str,
        body: &str,
        primary_label: Option<&str>,
        secondary_label: Option<&str>,
        close_label: Option<&str>,
        default_button: ContentDialogDefaultButton,
        animation_progress: f32,
    ) -> Vec<NodeId> {
        let opacity = animation_progress.clamp(0.0, 1.0);
        let scale = CONTENT_DIALOG_MIN_SCALE + (1.0 - CONTENT_DIALOG_MIN_SCALE) * opacity;

        self.modal_commands.fill_rounded_rect(
            scrim_rect,
            CornerRadius::ZERO,
            Color::new(0.0, 0.0, 0.0, 0.48 * opacity),
        );

        let Some(&slots) = self.content_dialog_slots.get(&scrim_id) else {
            return Vec::new();
        };
        let Some(base_card_rect) = self.layouts.rect(slots.card) else {
            return Vec::new();
        };

        let scaled_card = scale_rect_around_center(base_card_rect, scale);
        let radius = FluentCornerRadius::card();
        self.modal_commands.fill_rounded_rect(
            scaled_card,
            radius,
            self.theme.card_bg.with_alpha(opacity),
        );
        self.modal_commands.stroke_rounded_rect(
            scaled_card,
            radius,
            self.theme.card_stroke.with_alpha(opacity),
            1.0,
        );

        if let Some(title_rect) = self.layouts.rect(slots.title) {
            self.modal_commands.draw_text(
                scale_child_rect(title_rect, base_card_rect, scale),
                title,
                TextStyle::Subtitle.style_id(),
                self.theme.text_primary.with_alpha(opacity),
                TextAlign::Start,
            );
        }
        if let Some(body_rect) = self.layouts.rect(slots.body) {
            self.modal_commands.draw_text(
                scale_child_rect(body_rect, base_card_rect, scale),
                body,
                TextStyle::Body.style_id(),
                self.theme.text_secondary.with_alpha(opacity),
                TextAlign::Start,
            );
        }
        if let Some(div_rect) = self.layouts.rect(slots.divider) {
            let sd = scale_child_rect(div_rect, base_card_rect, scale);
            let mid_y = sd.y + sd.height * 0.5;
            self.modal_commands.draw_line(
                Point::new(sd.left(), mid_y),
                Point::new(sd.right(), mid_y),
                self.theme.card_stroke.with_alpha(opacity),
                1.0,
            );
        }

        let (dialog_children, any_focused) = self.emit_content_dialog_buttons(
            slots,
            base_card_rect,
            primary_label,
            secondary_label,
            close_label,
            default_button,
            scale,
            opacity,
        );

        let mut dlg_node =
            AccessibleNode::new(slots.card, AccessibleRole::Dialog, title, scaled_card);
        dlg_node.value = Some(body.to_owned());
        dlg_node.focused = any_focused;
        dlg_node.children = dialog_children;
        self.a11y_nodes.push(dlg_node);
        vec![slots.card]
    }

    #[allow(clippy::too_many_arguments)]
    fn emit_content_dialog_buttons(
        &mut self,
        slots: ContentDialogNodes,
        base_card_rect: Rect,
        primary_label: Option<&str>,
        secondary_label: Option<&str>,
        close_label: Option<&str>,
        default_button: ContentDialogDefaultButton,
        scale: f32,
        opacity: f32,
    ) -> (Vec<NodeId>, bool) {
        let mut dialog_children = Vec::new();
        let mut any_focused = false;
        let buttons = [
            (
                slots.primary,
                primary_label,
                default_button == ContentDialogDefaultButton::Primary,
            ),
            (
                slots.secondary,
                secondary_label,
                default_button == ContentDialogDefaultButton::Secondary,
            ),
            (
                slots.close,
                close_label,
                default_button == ContentDialogDefaultButton::Close,
            ),
        ];

        for (btn_slot, label_opt, is_default) in buttons {
            if let (Some(btn_id), Some(label)) = (btn_slot, label_opt)
                && let Some(btn_rect) = self.layouts.rect(btn_id)
            {
                let variant = if is_default {
                    ButtonVariant::Accent
                } else {
                    ButtonVariant::Standard
                };
                let visual_rect = scale_child_rect(btn_rect, base_card_rect, scale);
                self.emit_button_into_modal(btn_id, visual_rect, label, variant, opacity);
                let focused = self.input_state.is_focused(btn_id);
                any_focused |= focused;
                let mut btn_node =
                    AccessibleNode::new(btn_id, AccessibleRole::Button, label, btn_rect);
                btn_node.parent = Some(slots.card);
                btn_node.focused = focused;
                self.a11y_nodes.push(btn_node);
                dialog_children.push(btn_id);
            }
        }
        (dialog_children, any_focused)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn emit_info_bar(
        &mut self,
        bar_id: NodeId,
        rect: Rect,
        title: &str,
        message: &str,
        severity: InfoBarSeverity,
        action: Option<&InfoBarAction>,
        open: bool,
    ) -> Vec<NodeId> {
        if !open || rect.is_empty() {
            return Vec::new();
        }
        let Some(&slots) = self.info_bar_slots.get(&bar_id) else {
            return Vec::new();
        };

        let radius = FluentCornerRadius::card();
        let accent = severity.accent_color(self.theme);
        self.display_list
            .fill_rounded_rect(rect, radius, severity.surface_color(self.theme));
        self.display_list
            .stroke_rounded_rect(rect, radius, severity.border_color(self.theme), 1.0);
        self.display_list.fill_rounded_rect(
            Rect::new(
                rect.x + 2.0,
                rect.y + 8.0,
                3.0,
                (rect.height - 16.0).max(8.0),
            ),
            CornerRadius::uniform(1.5),
            accent,
        );

        let icon_rect = Rect::new(
            rect.x + 12.0,
            rect.y + (rect.height - 20.0) * 0.5,
            20.0,
            20.0,
        );
        self.display_list
            .fill_rounded_rect(icon_rect, CornerRadius::uniform(10.0), accent);
        self.display_list.draw_text(
            icon_rect,
            severity.icon_glyph(),
            TextStyle::Caption.style_id(),
            self.theme.text_on_accent,
            TextAlign::Center,
        );

        let text_area = self.layouts.rect(slots.text_area).unwrap_or(rect);
        let text_x = (icon_rect.right() + 10.0).max(text_area.x);
        let text_w = (text_area.right() - text_x).max(0.0);
        let half_h = (rect.height * 0.45).max(16.0);
        self.display_list.draw_text(
            Rect::new(text_x, rect.y + 6.0, text_w, half_h),
            title,
            TextStyle::BodyStrong.style_id(),
            self.theme.text_primary,
            TextAlign::Start,
        );
        self.display_list.draw_text(
            Rect::new(text_x, rect.y + 6.0 + half_h - 2.0, text_w, half_h),
            message,
            TextStyle::Caption.style_id(),
            self.theme.text_secondary,
            TextAlign::Start,
        );

        let mut children = Vec::new();
        if let (Some(act_id), Some(act)) = (slots.action, action)
            && let Some(act_rect) = self.layouts.rect(act_id)
        {
            self.emit_button(act_id, act_rect, &act.label, ButtonVariant::Standard, true);
            let mut act_node =
                AccessibleNode::new(act_id, AccessibleRole::Button, &act.label, act_rect);
            act_node.parent = Some(bar_id);
            act_node.focused = self.input_state.is_focused(act_id);
            self.a11y_nodes.push(act_node);
            children.push(act_id);
        }

        if let Some(dismiss_id) = slots.dismiss
            && let Some(dismiss_rect) = self.layouts.rect(dismiss_id)
        {
            self.emit_button(dismiss_id, dismiss_rect, "✕", ButtonVariant::Subtle, true);
            let mut dismiss_node = AccessibleNode::new(
                dismiss_id,
                AccessibleRole::Button,
                format!("Dismiss {title}"),
                dismiss_rect,
            );
            dismiss_node.parent = Some(bar_id);
            dismiss_node.focused = self.input_state.is_focused(dismiss_id);
            self.a11y_nodes.push(dismiss_node);
            children.push(dismiss_id);
        }

        let mut alert_node = AccessibleNode::new(bar_id, AccessibleRole::Alert, title, rect);
        alert_node.value = Some(format!("{}: {message}", severity.as_str()));
        alert_node.live_region = severity.live_region();
        alert_node.children = children;
        self.a11y_nodes.push(alert_node);
        vec![bar_id]
    }

    pub(crate) fn emit_toast_host(
        &mut self,
        host_rect: Rect,
        entries: &[ToastEntry],
        key: Option<&str>,
    ) -> Vec<NodeId> {
        if entries.is_empty() {
            return Vec::new();
        }
        let host_key = key.unwrap_or("toast_host");
        let toast_w = TOAST_WIDTH.min((host_rect.width - TOAST_MARGIN * 2.0).max(200.0));
        let toast_x = (host_rect.right() - toast_w - TOAST_MARGIN).max(host_rect.x + 8.0);
        let mut cursor_bottom = host_rect.bottom() - TOAST_MARGIN;
        let mut alert_ids = Vec::with_capacity(entries.len());

        for entry in entries.iter().rev() {
            let toast_y = (cursor_bottom - TOAST_MIN_HEIGHT).max(host_rect.top() + 8.0);
            let toast_rect = Rect::new(toast_x, toast_y, toast_w, TOAST_MIN_HEIGHT);
            cursor_bottom = toast_y - TOAST_GAP;
            alert_ids.push(self.emit_single_toast(toast_rect, entry, host_key));
        }

        alert_ids
    }

    fn emit_single_toast(
        &mut self,
        toast_rect: Rect,
        entry: &ToastEntry,
        host_key: &str,
    ) -> NodeId {
        let accent = entry.severity.accent_color(self.theme);
        let radius = FluentCornerRadius::card();
        self.toast_commands.fill_rounded_rect(
            toast_rect,
            radius,
            entry.severity.surface_color(self.theme),
        );
        self.toast_commands.stroke_rounded_rect(
            toast_rect,
            radius,
            entry.severity.border_color(self.theme),
            1.0,
        );
        self.toast_commands.fill_rounded_rect(
            Rect::new(
                toast_rect.x + 2.0,
                toast_rect.y + 8.0,
                3.0,
                toast_rect.height - 16.0,
            ),
            CornerRadius::uniform(1.5),
            accent,
        );

        let icon_rect = Rect::new(toast_rect.x + 12.0, toast_rect.y + 12.0, 20.0, 20.0);
        self.toast_commands
            .fill_rounded_rect(icon_rect, CornerRadius::uniform(10.0), accent);
        self.toast_commands.draw_text(
            icon_rect,
            entry.severity.icon_glyph(),
            TextStyle::Caption.style_id(),
            self.theme.text_on_accent,
            TextAlign::Center,
        );

        let alert_id = self.alloc_synthetic_node_id();
        let (right_edge, alert_children) =
            self.emit_toast_buttons(alert_id, toast_rect, entry, host_key);

        let text_x = icon_rect.right() + 10.0;
        let text_w = (right_edge - text_x).max(0.0);
        self.toast_commands.draw_text(
            Rect::new(text_x, toast_rect.y + 8.0, text_w, 20.0),
            &entry.title,
            TextStyle::BodyStrong.style_id(),
            self.theme.text_primary,
            TextAlign::Start,
        );
        self.toast_commands.draw_text(
            Rect::new(text_x, toast_rect.y + 28.0, text_w, 22.0),
            &entry.message,
            TextStyle::Caption.style_id(),
            self.theme.text_secondary,
            TextAlign::Start,
        );

        if let Some(remaining) = entry.remaining_fraction() {
            let bar_w = (toast_rect.width - 16.0).max(0.0) * remaining;
            self.toast_commands.fill_rounded_rect(
                Rect::new(toast_rect.x + 8.0, toast_rect.bottom() - 5.0, bar_w, 3.0),
                CornerRadius::uniform(1.5),
                accent,
            );
        }

        let mut alert =
            AccessibleNode::new(alert_id, AccessibleRole::Alert, &entry.title, toast_rect);
        alert.value = Some(format!("{}: {}", entry.severity.as_str(), entry.message));
        alert.live_region = entry.severity.live_region();
        alert.children = alert_children;
        self.a11y_nodes.push(alert);
        alert_id
    }

    fn emit_toast_buttons(
        &mut self,
        alert_id: NodeId,
        toast_rect: Rect,
        entry: &ToastEntry,
        host_key: &str,
    ) -> (f32, Vec<NodeId>) {
        let mut right_edge = toast_rect.right() - 8.0;
        let mut alert_children = Vec::new();

        if entry.closable {
            let dismiss_rect = Rect::new(right_edge - 26.0, toast_rect.y + 8.0, 26.0, 26.0);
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
                Some(format!("{host_key}::dismiss::{}", entry.id)),
            );
            let mut btn = AccessibleNode::new(
                dismiss_id,
                AccessibleRole::Button,
                format!("Dismiss {}", entry.title),
                dismiss_rect,
            );
            btn.parent = Some(alert_id);
            self.a11y_nodes.push(btn);
            alert_children.push(dismiss_id);
        }

        if let Some(act) = &entry.action {
            let act_rect = Rect::new(right_edge - 72.0, toast_rect.y + 10.0, 72.0, 26.0);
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
                &act.label,
                TextStyle::Caption.style_id(),
                self.theme.text_primary,
                TextAlign::Center,
            );
            let order = self.next_extra_order();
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
                    order,
                },
                Some(act.action_key.clone()),
            );
            let mut btn = AccessibleNode::new(act_id, AccessibleRole::Button, &act.label, act_rect);
            btn.parent = Some(alert_id);
            self.a11y_nodes.push(btn);
            alert_children.push(act_id);
        }

        (right_edge, alert_children)
    }
}

fn scale_rect_around_center(rect: Rect, scale: f32) -> Rect {
    let center = rect.center();
    let w = rect.width * scale;
    let h = rect.height * scale;
    Rect::new(center.x - w * 0.5, center.y - h * 0.5, w, h)
}

fn scale_child_rect(child: Rect, parent: Rect, scale: f32) -> Rect {
    let center = parent.center();
    let x = center.x + (child.x - center.x) * scale;
    let y = center.y + (child.y - center.y) * scale;
    Rect::new(x, y, child.width * scale, child.height * scale)
}
