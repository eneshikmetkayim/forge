//! Compiles declarative Fluent 2 [`Widget`] trees into `forge-ui-core` layouts,
//! [`DrawCommand`] display lists, and synchronized [`AccessibilityTree`] snapshots.

use std::collections::HashMap;

use forge_ui_core::{
    AccessibilityTree, AccessibleNode, AccessibleRole, Color, ComputedLayout, CornerRadius,
    CrossAlign, DisplayList, DrawCommand, Edges, InputState, InteractionMode, InteractiveNode,
    LayoutEngine, LayoutStyle, Length, NodeId, Point, Rect, ScrollState, Size, TextAlign,
    TextMeasurer, UiTree,
};

use crate::theme::{FluentCornerRadius, FluentSpacing, FluentTheme, TextStyle};
use crate::widget::{BadgeTone, ButtonVariant, ButtonVisualState, Widget};

const SCROLLBAR_RESERVE_WIDTH: f32 = 12.0;
const SCROLLBAR_TRACK_WIDTH: f32 = 6.0;
const SCROLLBAR_MIN_THUMB_HEIGHT: f32 = 24.0;
const MODAL_Z_SCRIM: i32 = 100;
const MODAL_Z_SURFACE: i32 = 101;
const MODAL_Z_ACTION: i32 = 102;

/// Layout and scroll metrics captured for a compiled [`Widget::ScrollView`].
#[derive(Debug, Clone, PartialEq)]
pub struct ScrollViewMetrics {
    /// Layout node identifier of the scroll view.
    pub node_id: NodeId,
    /// Registered stable key (or `"scroll_view"` if unkeyed).
    pub key: String,
    /// Viewport bounding rectangle in DIPs.
    pub rect: Rect,
    /// Resolved scroll state with measured `content_height` and `viewport_height`.
    pub state: ScrollState,
}

/// Complete compiled frame output produced by [`build_scene`].
#[derive(Debug, Clone)]
pub struct BuiltScene {
    /// Computed geometry and hit-test data for every layout node.
    pub layouts: ComputedLayout,
    /// Ordered `Direct2D`-ready retained drawing commands.
    pub commands: Vec<DrawCommand>,
    /// Interactive nodes extracted for pointer and keyboard input handling.
    pub interactive_nodes: Vec<InteractiveNode>,
    /// Synchronized OS-independent accessibility tree for the rendered scene.
    pub accessibility: AccessibilityTree,
    /// Scrollable regions compiled in this frame (paint order).
    pub scroll_views: Vec<ScrollViewMetrics>,
    key_to_node: HashMap<String, NodeId>,
    node_to_key: HashMap<NodeId, String>,
}

impl BuiltScene {
    /// Looks up the [`NodeId`] registered under `key`.
    pub fn node_by_key(&self, key: &str) -> Option<NodeId> {
        self.key_to_node.get(key).copied()
    }

    /// Looks up the stable key associated with `node_id`, if any.
    pub fn key_for_node(&self, node_id: NodeId) -> Option<&str> {
        self.node_to_key.get(&node_id).map(String::as_str)
    }

    /// Looks up the computed bounding [`Rect`] for the widget registered under `key`.
    pub fn rect_by_key(&self, key: &str) -> Option<Rect> {
        let node_id = self.node_by_key(key)?;
        self.layouts.rect(node_id)
    }

    /// Looks up resolved [`ScrollState`] metrics for a [`Widget::ScrollView`] by `key`.
    pub fn scroll_metrics_by_key(&self, key: &str) -> Option<ScrollState> {
        self.scroll_views
            .iter()
            .find(|view| view.key == key)
            .map(|view| view.state)
    }

    /// Finds the topmost [`ScrollViewMetrics`] containing `point`, if any.
    pub fn scroll_target_at(&self, point: Point) -> Option<&ScrollViewMetrics> {
        self.scroll_views
            .iter()
            .rev()
            .find(|view| view.rect.contains(point))
    }
}

/// Compiles `root_widget` into a [`BuiltScene`] for the given `viewport`, `theme`,
/// `input_state`, and `text_measurer`.
pub fn build_scene(
    root_widget: &Widget,
    viewport: Size,
    theme: &FluentTheme,
    input_state: &InputState,
    text_measurer: &dyn TextMeasurer,
) -> BuiltScene {
    let mut lower = LowerContext::new(text_measurer);
    let root_id = lower.lower(root_widget);
    lower.tree.set_root(root_id);

    let layouts = LayoutEngine::compute(&lower.tree, viewport, text_measurer);
    let interactive_nodes = layouts.interactive_nodes().to_vec();

    let window_a11y_id = NodeId::new(u32::try_from(lower.tree.len()).unwrap_or(u32::MAX));
    let mut emitter = EmitContext {
        widget_node_ids: &lower.widget_node_ids,
        modal_slots: &lower.modal_slots,
        cursor: 0,
        layouts: &layouts,
        theme,
        input_state,
        text_measurer,
        display_list: DisplayList::new(),
        scroll_views: Vec::new(),
        a11y_nodes: Vec::new(),
    };
    emitter.display_list.clear_color(theme.canvas_bg);
    let top_a11y_children = emitter.emit(root_widget);

    let mut all_a11y_nodes = Vec::with_capacity(emitter.a11y_nodes.len() + 1);
    all_a11y_nodes.push(AccessibleNode {
        id: window_a11y_id,
        role: AccessibleRole::Window,
        name: String::from("FORGE Application Window"),
        value: None,
        bounds: Rect::new(0.0, 0.0, viewport.width, viewport.height),
        enabled: true,
        focused: false,
        checked: None,
        children: top_a11y_children,
    });
    all_a11y_nodes.extend(emitter.a11y_nodes);

    let accessibility = AccessibilityTree::new(window_a11y_id, all_a11y_nodes);
    let commands = emitter.display_list.into_vec();
    let scroll_views = emitter.scroll_views;

    BuiltScene {
        layouts,
        commands,
        interactive_nodes,
        accessibility,
        scroll_views,
        key_to_node: lower.key_to_node,
        node_to_key: lower.node_to_key,
    }
}

#[derive(Debug, Clone, Copy)]
struct ModalDialogNodes {
    card: NodeId,
    title: NodeId,
    body: NodeId,
    divider: NodeId,
    primary: NodeId,
    secondary: Option<NodeId>,
}

struct LowerContext<'a> {
    tree: UiTree,
    key_to_node: HashMap<String, NodeId>,
    node_to_key: HashMap<NodeId, String>,
    widget_node_ids: Vec<NodeId>,
    modal_slots: HashMap<NodeId, ModalDialogNodes>,
    text_measurer: &'a dyn TextMeasurer,
}

impl<'a> LowerContext<'a> {
    fn new(text_measurer: &'a dyn TextMeasurer) -> Self {
        Self {
            tree: UiTree::new(),
            key_to_node: HashMap::new(),
            node_to_key: HashMap::new(),
            widget_node_ids: Vec::new(),
            modal_slots: HashMap::new(),
            text_measurer,
        }
    }

    fn lower(&mut self, widget: &Widget) -> NodeId {
        match widget {
            Widget::Column {
                children,
                gap,
                padding,
                cross_align,
                width,
                height,
                clip,
            } => {
                let style = LayoutStyle::vstack()
                    .with_width(*width)
                    .with_height(*height)
                    .with_padding(*padding)
                    .with_gap(*gap)
                    .with_cross_align(*cross_align)
                    .with_clip(*clip);
                self.lower_container(style, None, children)
            }
            Widget::Row {
                children,
                gap,
                padding,
                cross_align,
                width,
                height,
                clip,
            } => {
                let style = LayoutStyle::hstack()
                    .with_width(*width)
                    .with_height(*height)
                    .with_padding(*padding)
                    .with_gap(*gap)
                    .with_cross_align(*cross_align)
                    .with_clip(*clip);
                self.lower_container(style, None, children)
            }
            Widget::Overlay { children } => {
                let style = LayoutStyle::overlay()
                    .with_width(Length::Fill)
                    .with_height(Length::Fill)
                    .with_cross_align(CrossAlign::Stretch);
                self.lower_container(style, None, children)
            }
            Widget::ScrollView {
                children,
                scroll,
                gap,
                padding,
                width,
                height,
                key,
            } => {
                let padded = Edges::new(
                    padding.left,
                    padding.top,
                    padding.right + SCROLLBAR_RESERVE_WIDTH,
                    padding.bottom,
                );
                let style = LayoutStyle::scroll_view(scroll.offset_y)
                    .with_width(*width)
                    .with_height(*height)
                    .with_padding(padded)
                    .with_gap(*gap)
                    .with_cross_align(CrossAlign::Stretch);
                self.lower_container(style, key.as_deref(), children)
            }
            Widget::Card {
                children,
                gap,
                padding,
                width,
                height,
                key,
            } => {
                let style = LayoutStyle::vstack()
                    .with_width(*width)
                    .with_height(*height)
                    .with_padding(*padding)
                    .with_gap(*gap)
                    .with_cross_align(CrossAlign::Stretch);
                self.lower_container(style, key.as_deref(), children)
            }
            Widget::ModalDialog { .. } => self.lower_modal_widget(widget),
            _ => self.lower_leaf(widget),
        }
    }

    fn lower_modal_widget(&mut self, widget: &Widget) -> NodeId {
        if let Widget::ModalDialog {
            title,
            body,
            primary_label,
            primary_key,
            secondary_label,
            secondary_key,
            key,
        } = widget
        {
            self.lower_modal_dialog(
                title,
                body,
                primary_label,
                primary_key,
                secondary_label.as_deref(),
                secondary_key.as_deref(),
                key.as_deref(),
            )
        } else {
            self.lower_leaf(widget)
        }
    }

    fn lower_container(
        &mut self,
        style: LayoutStyle,
        key: Option<&str>,
        children: &[Widget],
    ) -> NodeId {
        let id = self.tree.add_node(style);
        self.widget_node_ids.push(id);
        self.register_key(key, id);
        for child in children {
            let child_id = self.lower(child);
            self.tree.add_child(id, child_id);
        }
        id
    }

    #[allow(clippy::too_many_arguments)]
    fn lower_modal_dialog(
        &mut self,
        title: &str,
        body: &str,
        primary_label: &str,
        primary_key: &str,
        secondary_label: Option<&str>,
        secondary_key: Option<&str>,
        key: Option<&str>,
    ) -> NodeId {
        // Backdrop scrim occupies full overlay area and blocks clicks beneath it.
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
                .with_width(Length::Fixed(420.0))
                .with_height(Length::Auto)
                .with_min_size(320.0, 160.0)
                .with_max_size(Some(460.0), None)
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

        let secondary_id = if let Some(sec_label) = secondary_label {
            let sec_text = self.text_measurer.measure_text(
                sec_label,
                TextStyle::BodyStrong.style_id(),
                f32::INFINITY,
            );
            let min_w = (sec_text.width + 28.0).max(88.0);
            let min_h = (sec_text.height + 12.0).max(34.0);
            let id = self.tree.add_node(
                LayoutStyle::leaf()
                    .with_width(Length::Auto)
                    .with_height(Length::Fixed(min_h))
                    .with_min_size(min_w, min_h)
                    .with_interaction(InteractionMode::Enabled { focusable: true })
                    .with_z_index(MODAL_Z_ACTION),
            );
            self.tree.add_child(action_row_id, id);
            self.register_key(secondary_key, id);
            Some(id)
        } else {
            None
        };

        let pri_text = self.text_measurer.measure_text(
            primary_label,
            TextStyle::BodyStrong.style_id(),
            f32::INFINITY,
        );
        let pri_w = (pri_text.width + 28.0).max(88.0);
        let pri_h = (pri_text.height + 12.0).max(34.0);
        let primary_id = self.tree.add_node(
            LayoutStyle::leaf()
                .with_width(Length::Auto)
                .with_height(Length::Fixed(pri_h))
                .with_min_size(pri_w, pri_h)
                .with_interaction(InteractionMode::Enabled { focusable: true })
                .with_z_index(MODAL_Z_ACTION),
        );
        self.tree.add_child(action_row_id, primary_id);
        self.register_key(Some(primary_key), primary_id);

        self.modal_slots.insert(
            scrim_id,
            ModalDialogNodes {
                card: card_id,
                title: title_id,
                body: body_id,
                divider: divider_id,
                primary: primary_id,
                secondary: secondary_id,
            },
        );
        scrim_id
    }

    fn lower_leaf(&mut self, widget: &Widget) -> NodeId {
        let (style, key) = self.leaf_layout_style(widget);
        let id = self.tree.add_node(style);
        self.widget_node_ids.push(id);
        self.register_key(key, id);
        id
    }

    fn leaf_layout_style<'w>(&self, widget: &'w Widget) -> (LayoutStyle, Option<&'w str>) {
        match widget {
            Widget::Text {
                content,
                style,
                width,
                ..
            } => (
                LayoutStyle::text(content.clone(), style.style_id()).with_width(*width),
                None,
            ),
            Widget::Button {
                label,
                enabled,
                key,
                width,
                ..
            } => (
                self.button_layout_style(label, *enabled, *width),
                key.as_deref(),
            ),
            Widget::TextBox {
                enabled,
                key,
                width,
                ..
            } => {
                let interaction = if *enabled {
                    InteractionMode::TextInput
                } else {
                    InteractionMode::Disabled
                };
                (
                    LayoutStyle::leaf()
                        .with_width(*width)
                        .with_height(Length::Fixed(36.0))
                        .with_min_size(160.0, 36.0)
                        .with_interaction(interaction),
                    key.as_deref(),
                )
            }
            Widget::ToggleSwitch {
                label,
                on,
                on_label,
                off_label,
                enabled,
                key,
            } => (
                self.toggle_layout_style(
                    label,
                    *on,
                    on_label.as_deref(),
                    off_label.as_deref(),
                    *enabled,
                ),
                key.as_deref(),
            ),
            Widget::CheckBox {
                label,
                enabled,
                key,
                ..
            } => (self.checkbox_layout_style(label, *enabled), key.as_deref()),
            Widget::Badge { label, .. } => (self.badge_layout_style(label), None),
            Widget::Divider { thickness } => (
                LayoutStyle::leaf()
                    .with_width(Length::Fill)
                    .with_height(Length::Fixed(thickness.max(1.0))),
                None,
            ),
            Widget::ProgressBar { height, width, .. } => (
                LayoutStyle::leaf()
                    .with_width(*width)
                    .with_height(Length::Fixed(height.max(4.0))),
                None,
            ),
            Widget::Spacer { width, height } => (
                LayoutStyle::spacer()
                    .with_width(*width)
                    .with_height(*height),
                None,
            ),
            Widget::Column { .. }
            | Widget::Row { .. }
            | Widget::Overlay { .. }
            | Widget::ScrollView { .. }
            | Widget::Card { .. }
            | Widget::ModalDialog { .. } => (LayoutStyle::leaf(), None),
        }
    }

    fn badge_layout_style(&self, label: &str) -> LayoutStyle {
        let text_size =
            self.text_measurer
                .measure_text(label, TextStyle::Caption.style_id(), f32::INFINITY);
        let badge_w = (text_size.width + 20.0).max(48.0);
        let badge_h = (text_size.height + 8.0).max(24.0);
        LayoutStyle::leaf()
            .with_width(Length::Fixed(badge_w))
            .with_height(Length::Fixed(badge_h))
    }

    fn button_layout_style(&self, label: &str, enabled: bool, width: Length) -> LayoutStyle {
        let text_size =
            self.text_measurer
                .measure_text(label, TextStyle::BodyStrong.style_id(), f32::INFINITY);
        let min_w = (text_size.width + 28.0).max(88.0);
        let min_h = (text_size.height + 12.0).max(34.0);
        LayoutStyle::leaf()
            .with_width(width)
            .with_height(Length::Fixed(min_h))
            .with_min_size(min_w, min_h)
            .with_interaction(enabled_focusable(enabled))
    }

    fn toggle_layout_style(
        &self,
        label: &str,
        on: bool,
        on_label: Option<&str>,
        off_label: Option<&str>,
        enabled: bool,
    ) -> LayoutStyle {
        let display_text = format_toggle_label(label, on, on_label, off_label);
        let text_size = self.text_measurer.measure_text(
            &display_text,
            TextStyle::Body.style_id(),
            f32::INFINITY,
        );
        let min_w = (40.0 + 10.0 + text_size.width + 12.0).max(96.0);
        let min_h = text_size.height.max(24.0) + 8.0;
        LayoutStyle::leaf()
            .with_width(Length::Auto)
            .with_height(Length::Fixed(min_h))
            .with_min_size(min_w, min_h)
            .with_interaction(enabled_focusable(enabled))
    }

    fn checkbox_layout_style(&self, label: &str, enabled: bool) -> LayoutStyle {
        let text_size =
            self.text_measurer
                .measure_text(label, TextStyle::Body.style_id(), f32::INFINITY);
        let min_w = (20.0 + 10.0 + text_size.width + 12.0).max(80.0);
        let min_h = text_size.height.max(20.0) + 10.0;
        LayoutStyle::leaf()
            .with_width(Length::Auto)
            .with_height(Length::Fixed(min_h))
            .with_min_size(min_w, min_h)
            .with_interaction(enabled_focusable(enabled))
    }

    fn register_key(&mut self, key: Option<&str>, node_id: NodeId) {
        if let Some(name) = key {
            self.key_to_node.insert(name.to_owned(), node_id);
            self.node_to_key.insert(node_id, name.to_owned());
        }
    }
}

struct EmitContext<'a> {
    widget_node_ids: &'a [NodeId],
    modal_slots: &'a HashMap<NodeId, ModalDialogNodes>,
    cursor: usize,
    layouts: &'a ComputedLayout,
    theme: &'a FluentTheme,
    input_state: &'a InputState,
    text_measurer: &'a dyn TextMeasurer,
    display_list: DisplayList,
    scroll_views: Vec<ScrollViewMetrics>,
    a11y_nodes: Vec<AccessibleNode>,
}

impl EmitContext<'_> {
    /// Emits draw commands and accessibility nodes for `widget`, returning the
    /// [`NodeId`]s of accessible nodes contributed to the enclosing accessible parent.
    fn emit(&mut self, widget: &Widget) -> Vec<NodeId> {
        let Some(&node_id) = self.widget_node_ids.get(self.cursor) else {
            return Vec::new();
        };
        self.cursor += 1;

        let Some(rect) = self.layouts.rect(node_id) else {
            return Vec::new();
        };

        match widget {
            Widget::Column { children, clip, .. } | Widget::Row { children, clip, .. } => {
                if *clip {
                    self.display_list.push_clip(rect);
                }
                let child_ids = self.emit_children(children);
                if *clip {
                    self.display_list.pop_clip();
                }
                child_ids
            }
            Widget::Overlay { children } => self.emit_children(children),
            Widget::ScrollView {
                children,
                scroll,
                key,
                ..
            } => self.emit_scroll_view(node_id, rect, *scroll, key.as_deref(), children),
            Widget::Card { children, key, .. } => {
                self.emit_card(node_id, rect, key.as_deref(), children)
            }
            Widget::Text {
                content,
                style,
                tone,
                align,
                ..
            } => self.emit_text_widget(node_id, rect, content, *style, *tone, *align),
            Widget::Button {
                label,
                variant,
                enabled,
                ..
            } => self.emit_button_widget(node_id, rect, label, *variant, *enabled),
            Widget::TextBox { .. }
            | Widget::ToggleSwitch { .. }
            | Widget::CheckBox { .. }
            | Widget::ModalDialog { .. } => self.emit_phase9b_control(node_id, rect, widget),
            Widget::Badge { label, tone } => self.emit_badge(node_id, rect, label, *tone),
            Widget::Divider { thickness } => {
                let mid_y = rect.y + rect.height * 0.5;
                self.display_list.draw_line(
                    Point::new(rect.left(), mid_y),
                    Point::new(rect.right(), mid_y),
                    self.theme.card_stroke,
                    thickness.max(1.0),
                );
                Vec::new()
            }
            Widget::ProgressBar { value, .. } => self.emit_progress_bar(node_id, rect, *value),
            Widget::Spacer { .. } => Vec::new(),
        }
    }

    fn emit_children(&mut self, children: &[Widget]) -> Vec<NodeId> {
        let mut child_ids = Vec::new();
        for child in children {
            child_ids.extend(self.emit(child));
        }
        child_ids
    }

    fn emit_phase9b_control(
        &mut self,
        node_id: NodeId,
        rect: Rect,
        widget: &Widget,
    ) -> Vec<NodeId> {
        match widget {
            Widget::TextBox {
                text,
                placeholder,
                caret,
                selection,
                enabled,
                key,
                ..
            } => self.emit_text_box(
                node_id,
                rect,
                text,
                placeholder,
                *caret,
                *selection,
                *enabled,
                key.as_deref(),
            ),
            Widget::ToggleSwitch {
                label,
                on,
                on_label,
                off_label,
                enabled,
                ..
            } => self.emit_toggle_switch(
                node_id,
                rect,
                label,
                *on,
                on_label.as_deref(),
                off_label.as_deref(),
                *enabled,
            ),
            Widget::CheckBox {
                label,
                checked,
                enabled,
                ..
            } => self.emit_check_box(node_id, rect, label, *checked, *enabled),
            Widget::ModalDialog {
                title,
                body,
                primary_label,
                secondary_label,
                ..
            } => self.emit_modal_dialog(
                node_id,
                rect,
                title,
                body,
                primary_label,
                secondary_label.as_deref(),
            ),
            _ => Vec::new(),
        }
    }

    fn emit_card(
        &mut self,
        node_id: NodeId,
        rect: Rect,
        key: Option<&str>,
        children: &[Widget],
    ) -> Vec<NodeId> {
        let radius = FluentCornerRadius::card();
        self.display_list
            .fill_rounded_rect(rect, radius, self.theme.card_bg);
        self.display_list
            .stroke_rounded_rect(rect, radius, self.theme.card_stroke, 1.0);
        let child_ids = self.emit_children(children);
        self.a11y_nodes.push(AccessibleNode {
            id: node_id,
            role: AccessibleRole::Group,
            name: key.unwrap_or("Card").to_owned(),
            value: None,
            bounds: rect,
            enabled: true,
            focused: false,
            checked: None,
            children: child_ids,
        });
        vec![node_id]
    }

    fn emit_text_widget(
        &mut self,
        node_id: NodeId,
        rect: Rect,
        content: &str,
        style: TextStyle,
        tone: crate::widget::TextTone,
        align: TextAlign,
    ) -> Vec<NodeId> {
        self.display_list.draw_text(
            rect,
            content,
            style.style_id(),
            tone.resolve(self.theme),
            align,
        );
        self.a11y_nodes.push(AccessibleNode {
            id: node_id,
            role: AccessibleRole::Text,
            name: content.to_owned(),
            value: None,
            bounds: rect,
            enabled: true,
            focused: false,
            checked: None,
            children: Vec::new(),
        });
        vec![node_id]
    }

    fn emit_button_widget(
        &mut self,
        node_id: NodeId,
        rect: Rect,
        label: &str,
        variant: ButtonVariant,
        enabled: bool,
    ) -> Vec<NodeId> {
        self.emit_button(node_id, rect, label, variant, enabled);
        self.a11y_nodes.push(AccessibleNode {
            id: node_id,
            role: AccessibleRole::Button,
            name: label.to_owned(),
            value: None,
            bounds: rect,
            enabled,
            focused: self.input_state.is_focused(node_id) && enabled,
            checked: None,
            children: Vec::new(),
        });
        vec![node_id]
    }

    fn emit_badge(
        &mut self,
        node_id: NodeId,
        rect: Rect,
        label: &str,
        tone: BadgeTone,
    ) -> Vec<NodeId> {
        let (bg, fg) = badge_colors(tone, self.theme);
        let radius = CornerRadius::uniform((rect.height * 0.5).min(FluentCornerRadius::PILL));
        self.display_list.fill_rounded_rect(rect, radius, bg);
        self.display_list.draw_text(
            rect,
            label,
            TextStyle::Caption.style_id(),
            fg,
            TextAlign::Center,
        );
        self.a11y_nodes.push(AccessibleNode {
            id: node_id,
            role: AccessibleRole::Text,
            name: label.to_owned(),
            value: None,
            bounds: rect,
            enabled: true,
            focused: false,
            checked: None,
            children: Vec::new(),
        });
        vec![node_id]
    }

    fn emit_progress_bar(&mut self, node_id: NodeId, rect: Rect, value: f32) -> Vec<NodeId> {
        let progress = value.clamp(0.0, 1.0);
        let radius = CornerRadius::uniform(rect.height * 0.5);
        self.display_list
            .fill_rounded_rect(rect, radius, self.theme.progress_track);
        if progress > 0.0 {
            let fill_rect = Rect::new(rect.x, rect.y, rect.width * progress, rect.height);
            self.display_list
                .fill_rounded_rect(fill_rect, radius, self.theme.accent_fill);
        }
        self.a11y_nodes.push(AccessibleNode {
            id: node_id,
            role: AccessibleRole::ProgressBar,
            name: String::from("Progress"),
            value: Some(format!("{:.0}%", (progress * 100.0).round())),
            bounds: rect,
            enabled: true,
            focused: false,
            checked: None,
            children: Vec::new(),
        });
        vec![node_id]
    }

    fn emit_scroll_view(
        &mut self,
        node_id: NodeId,
        rect: Rect,
        scroll: ScrollState,
        key: Option<&str>,
        children: &[Widget],
    ) -> Vec<NodeId> {
        self.display_list.push_clip(rect);
        let mut child_ids = Vec::new();
        for child in children {
            child_ids.extend(self.emit(child));
        }
        self.display_list.pop_clip();

        let content_height = self
            .layouts
            .content_height(node_id)
            .unwrap_or(scroll.content_height);
        let mut resolved = ScrollState {
            offset_y: scroll.offset_y,
            content_height,
            viewport_height: rect.height,
        };
        resolved.clamp();

        if resolved.can_scroll() {
            let track_x = rect.right() - SCROLLBAR_TRACK_WIDTH - 3.0;
            let track_rect = Rect::new(
                track_x,
                rect.top() + 4.0,
                SCROLLBAR_TRACK_WIDTH,
                (rect.height - 8.0).max(0.0),
            );
            let track_radius = CornerRadius::uniform(SCROLLBAR_TRACK_WIDTH * 0.5);
            self.display_list.fill_rounded_rect(
                track_rect,
                track_radius,
                self.theme.progress_track.with_alpha(0.45),
            );
            if let Some(thumb) =
                resolved.thumb_metrics(track_rect.height, SCROLLBAR_MIN_THUMB_HEIGHT)
            {
                let thumb_rect = Rect::new(
                    track_rect.x,
                    track_rect.y + thumb.thumb_offset,
                    track_rect.width,
                    thumb.thumb_height,
                );
                self.display_list.fill_rounded_rect(
                    thumb_rect,
                    track_radius,
                    self.theme.text_secondary.with_alpha(0.75),
                );
            }
        }

        let scroll_key = key.unwrap_or("scroll_view").to_owned();
        self.scroll_views.push(ScrollViewMetrics {
            node_id,
            key: scroll_key.clone(),
            rect,
            state: resolved,
        });

        self.a11y_nodes.push(AccessibleNode {
            id: node_id,
            role: AccessibleRole::ScrollArea,
            name: scroll_key,
            value: Some(format!(
                "{:.0}%",
                (resolved.scroll_fraction() * 100.0).round()
            )),
            bounds: rect,
            enabled: true,
            focused: false,
            checked: None,
            children: child_ids,
        });
        vec![node_id]
    }

    #[allow(clippy::too_many_arguments)]
    fn emit_text_box(
        &mut self,
        node_id: NodeId,
        rect: Rect,
        text: &str,
        placeholder: &str,
        caret: usize,
        selection: Option<(usize, usize)>,
        enabled: bool,
        key: Option<&str>,
    ) -> Vec<NodeId> {
        let focused = enabled && self.input_state.is_focused(node_id);
        let hovered = enabled && self.input_state.is_hovered(node_id);
        let radius = FluentCornerRadius::control();

        let bg = if !enabled {
            self.theme.control_fill_disabled
        } else if focused {
            self.theme.card_bg
        } else if hovered {
            self.theme.control_fill_hover
        } else {
            self.theme.control_fill
        };
        self.display_list.fill_rounded_rect(rect, radius, bg);
        self.display_list
            .stroke_rounded_rect(rect, radius, self.theme.control_stroke, 1.0);

        // Fluent 2 bottom border: subtle hairline normally, 2px accent underline when focused.
        let (underline_color, underline_width) = if focused {
            (self.theme.accent_fill, 2.0)
        } else if enabled {
            (self.theme.text_secondary.with_alpha(0.55), 1.0)
        } else {
            (self.theme.card_stroke, 1.0)
        };
        let underline_y = rect.bottom() - (underline_width * 0.5);
        self.display_list.draw_line(
            Point::new(rect.left() + 2.0, underline_y),
            Point::new(rect.right() - 2.0, underline_y),
            underline_color,
            underline_width,
        );

        let text_rect = rect.inset(Edges::symmetric(10.0, 6.0));
        self.display_list.push_clip(text_rect);

        let style_id = TextStyle::Body.style_id();
        if text.is_empty() {
            let ph_color = if enabled {
                self.theme.text_secondary
            } else {
                self.theme.text_disabled
            };
            self.display_list.draw_text(
                text_rect,
                placeholder,
                style_id,
                ph_color,
                TextAlign::Start,
            );
        } else {
            if focused && let Some(sel) = selection {
                self.emit_text_selection(text_rect, text, sel, style_id);
            }
            let fg = if enabled {
                self.theme.text_primary
            } else {
                self.theme.text_disabled
            };
            self.display_list
                .draw_text(text_rect, text, style_id, fg, TextAlign::Start);
        }

        if focused {
            let safe_caret = clamp_char_boundary(text, caret);
            let caret_offset = self.measure_prefix_width(text, safe_caret, style_id);
            let caret_x = (text_rect.x + caret_offset).min(text_rect.right() - 1.0);
            self.display_list.draw_line(
                Point::new(caret_x, text_rect.y + 2.0),
                Point::new(caret_x, text_rect.bottom() - 2.0),
                self.theme.text_primary,
                1.5,
            );
        }

        self.display_list.pop_clip();

        let accessible_name = if placeholder.is_empty() {
            key.unwrap_or("Text input").to_owned()
        } else {
            placeholder.to_owned()
        };
        self.a11y_nodes.push(AccessibleNode {
            id: node_id,
            role: AccessibleRole::TextInput,
            name: accessible_name,
            value: Some(text.to_owned()),
            bounds: rect,
            enabled,
            focused,
            checked: None,
            children: Vec::new(),
        });
        vec![node_id]
    }

    #[allow(clippy::too_many_arguments)]
    fn emit_toggle_switch(
        &mut self,
        node_id: NodeId,
        rect: Rect,
        label: &str,
        on: bool,
        on_label: Option<&str>,
        off_label: Option<&str>,
        enabled: bool,
    ) -> Vec<NodeId> {
        let state = resolve_button_state(enabled, node_id, self.input_state);
        let focused = enabled && self.input_state.is_focused(node_id);

        let track_w = 40.0;
        let track_h = 20.0;
        let track_y = rect.y + ((rect.height - track_h) * 0.5).max(0.0);
        let track_rect = Rect::new(rect.x + 2.0, track_y, track_w, track_h);
        let track_radius = CornerRadius::uniform(track_h * 0.5);

        let (track_fill, track_stroke, thumb_color) = toggle_colors(on, enabled, state, self.theme);

        self.display_list
            .fill_rounded_rect(track_rect, track_radius, track_fill);
        if let Some(stroke) = track_stroke {
            self.display_list
                .stroke_rounded_rect(track_rect, track_radius, stroke, 1.0);
        }

        let thumb_size = 12.0;
        let thumb_x = if on {
            track_rect.right() - thumb_size - 4.0
        } else {
            track_rect.left() + 4.0
        };
        let thumb_rect = Rect::new(
            thumb_x,
            track_rect.top() + (track_h - thumb_size) * 0.5,
            thumb_size,
            thumb_size,
        );
        self.display_list.fill_rounded_rect(
            thumb_rect,
            CornerRadius::uniform(thumb_size * 0.5),
            thumb_color,
        );

        if focused {
            let ring = rect.inset(Edges::all(1.0));
            self.display_list.stroke_rounded_rect(
                ring,
                FluentCornerRadius::control(),
                self.theme.focus_ring,
                2.0,
            );
        }

        let display_label = format_toggle_label(label, on, on_label, off_label);
        let label_rect = Rect::new(
            track_rect.right() + 10.0,
            rect.y,
            (rect.right() - (track_rect.right() + 10.0)).max(0.0),
            rect.height,
        );
        let fg = if enabled {
            self.theme.text_primary
        } else {
            self.theme.text_disabled
        };
        self.display_list.draw_text(
            label_rect,
            display_label,
            TextStyle::Body.style_id(),
            fg,
            TextAlign::Start,
        );

        let state_text = if on {
            on_label.unwrap_or("On")
        } else {
            off_label.unwrap_or("Off")
        };
        self.a11y_nodes.push(AccessibleNode {
            id: node_id,
            role: AccessibleRole::ToggleSwitch,
            name: label.to_owned(),
            value: Some(state_text.to_owned()),
            bounds: rect,
            enabled,
            focused,
            checked: Some(on),
            children: Vec::new(),
        });
        vec![node_id]
    }

    fn emit_check_box(
        &mut self,
        node_id: NodeId,
        rect: Rect,
        label: &str,
        checked: bool,
        enabled: bool,
    ) -> Vec<NodeId> {
        let state = resolve_button_state(enabled, node_id, self.input_state);
        let focused = enabled && self.input_state.is_focused(node_id);

        let box_size = 20.0;
        let box_y = rect.y + ((rect.height - box_size) * 0.5).max(0.0);
        let box_rect = Rect::new(rect.x + 2.0, box_y, box_size, box_size);
        let radius = FluentCornerRadius::control();

        if checked {
            let fill = match state {
                ButtonVisualState::Normal => self.theme.accent_fill,
                ButtonVisualState::Hovered => self.theme.accent_fill_hover,
                ButtonVisualState::Pressed => self.theme.accent_fill_pressed,
                ButtonVisualState::Disabled => self.theme.control_fill_disabled,
            };
            self.display_list.fill_rounded_rect(box_rect, radius, fill);
            let check_color = if enabled {
                self.theme.text_on_accent
            } else {
                self.theme.text_disabled
            };
            // Crisp two-segment checkmark inside the 20×20 box.
            let p1 = Point::new(box_rect.x + 4.5, box_rect.y + 10.5);
            let p2 = Point::new(box_rect.x + 8.5, box_rect.y + 14.5);
            let p3 = Point::new(box_rect.x + 15.5, box_rect.y + 6.0);
            self.display_list.draw_line(p1, p2, check_color, 2.0);
            self.display_list.draw_line(p2, p3, check_color, 2.0);
        } else {
            let fill = match state {
                ButtonVisualState::Normal => self.theme.control_fill,
                ButtonVisualState::Hovered => self.theme.control_fill_hover,
                ButtonVisualState::Pressed => self.theme.control_fill_pressed,
                ButtonVisualState::Disabled => self.theme.control_fill_disabled,
            };
            let stroke = if enabled {
                self.theme.text_secondary
            } else {
                self.theme.card_stroke
            };
            self.display_list.fill_rounded_rect(box_rect, radius, fill);
            self.display_list
                .stroke_rounded_rect(box_rect, radius, stroke, 1.0);
        }

        if focused {
            let ring = rect.inset(Edges::all(1.0));
            self.display_list
                .stroke_rounded_rect(ring, radius, self.theme.focus_ring, 2.0);
        }

        let label_rect = Rect::new(
            box_rect.right() + 10.0,
            rect.y,
            (rect.right() - (box_rect.right() + 10.0)).max(0.0),
            rect.height,
        );
        let fg = if enabled {
            self.theme.text_primary
        } else {
            self.theme.text_disabled
        };
        self.display_list.draw_text(
            label_rect,
            label,
            TextStyle::Body.style_id(),
            fg,
            TextAlign::Start,
        );

        self.a11y_nodes.push(AccessibleNode {
            id: node_id,
            role: AccessibleRole::CheckBox,
            name: label.to_owned(),
            value: None,
            bounds: rect,
            enabled,
            focused,
            checked: Some(checked),
            children: Vec::new(),
        });
        vec![node_id]
    }

    fn emit_modal_dialog(
        &mut self,
        scrim_id: NodeId,
        scrim_rect: Rect,
        title: &str,
        body: &str,
        primary_label: &str,
        secondary_label: Option<&str>,
    ) -> Vec<NodeId> {
        // Translucent backdrop scrim.
        self.display_list.fill_rounded_rect(
            scrim_rect,
            CornerRadius::ZERO,
            Color::new(0.0, 0.0, 0.0, 0.48),
        );

        let Some(&slots) = self.modal_slots.get(&scrim_id) else {
            return Vec::new();
        };
        let Some(card_rect) = self.layouts.rect(slots.card) else {
            return Vec::new();
        };

        let radius = FluentCornerRadius::card();
        self.display_list
            .fill_rounded_rect(card_rect, radius, self.theme.card_bg);
        self.display_list
            .stroke_rounded_rect(card_rect, radius, self.theme.card_stroke, 1.0);

        if let Some(title_rect) = self.layouts.rect(slots.title) {
            self.display_list.draw_text(
                title_rect,
                title,
                TextStyle::Subtitle.style_id(),
                self.theme.text_primary,
                TextAlign::Start,
            );
        }
        if let Some(body_rect) = self.layouts.rect(slots.body) {
            self.display_list.draw_text(
                body_rect,
                body,
                TextStyle::Body.style_id(),
                self.theme.text_secondary,
                TextAlign::Start,
            );
        }
        if let Some(div_rect) = self.layouts.rect(slots.divider) {
            let mid_y = div_rect.y + div_rect.height * 0.5;
            self.display_list.draw_line(
                Point::new(div_rect.left(), mid_y),
                Point::new(div_rect.right(), mid_y),
                self.theme.card_stroke,
                1.0,
            );
        }

        let mut dialog_children = Vec::new();
        let mut any_focused = false;

        if let (Some(sec_id), Some(sec_label)) = (slots.secondary, secondary_label)
            && let Some(sec_rect) = self.layouts.rect(sec_id)
        {
            self.emit_button(sec_id, sec_rect, sec_label, ButtonVariant::Standard, true);
            let sec_focused = self.input_state.is_focused(sec_id);
            any_focused |= sec_focused;
            self.a11y_nodes.push(AccessibleNode {
                id: sec_id,
                role: AccessibleRole::Button,
                name: sec_label.to_owned(),
                value: None,
                bounds: sec_rect,
                enabled: true,
                focused: sec_focused,
                checked: None,
                children: Vec::new(),
            });
            dialog_children.push(sec_id);
        }

        if let Some(pri_rect) = self.layouts.rect(slots.primary) {
            self.emit_button(
                slots.primary,
                pri_rect,
                primary_label,
                ButtonVariant::Accent,
                true,
            );
            let pri_focused = self.input_state.is_focused(slots.primary);
            any_focused |= pri_focused;
            self.a11y_nodes.push(AccessibleNode {
                id: slots.primary,
                role: AccessibleRole::Button,
                name: primary_label.to_owned(),
                value: None,
                bounds: pri_rect,
                enabled: true,
                focused: pri_focused,
                checked: None,
                children: Vec::new(),
            });
            dialog_children.push(slots.primary);
        }

        self.a11y_nodes.push(AccessibleNode {
            id: slots.card,
            role: AccessibleRole::Dialog,
            name: title.to_owned(),
            value: Some(body.to_owned()),
            bounds: card_rect,
            enabled: true,
            focused: any_focused,
            checked: None,
            children: dialog_children,
        });
        vec![slots.card]
    }

    fn emit_button(
        &mut self,
        node_id: NodeId,
        rect: Rect,
        label: &str,
        variant: ButtonVariant,
        enabled: bool,
    ) {
        let visual_state = resolve_button_state(enabled, node_id, self.input_state);
        let colors = button_colors(variant, visual_state, self.theme);
        let radius = FluentCornerRadius::control();

        if colors.fill.a > 0.0 {
            self.display_list
                .fill_rounded_rect(rect, radius, colors.fill);
        }
        if let Some(stroke) = colors.stroke {
            self.display_list
                .stroke_rounded_rect(rect, radius, stroke, 1.0);
        }
        if self.input_state.is_focused(node_id) && enabled {
            let ring_rect = rect.inset(Edges::all(1.5));
            self.display_list
                .stroke_rounded_rect(ring_rect, radius, self.theme.focus_ring, 2.0);
        }
        self.display_list.draw_text(
            rect,
            label,
            TextStyle::BodyStrong.style_id(),
            colors.text,
            TextAlign::Center,
        );
    }

    fn emit_text_selection(
        &mut self,
        text_rect: Rect,
        text: &str,
        (raw_start, raw_end): (usize, usize),
        style_id: forge_ui_core::TextStyleId,
    ) {
        if raw_start >= raw_end {
            return;
        }
        let start = clamp_char_boundary(text, raw_start);
        let end = clamp_char_boundary(text, raw_end);
        if start >= end {
            return;
        }
        let start_x = text_rect.x + self.measure_prefix_width(text, start, style_id);
        let end_x = text_rect.x + self.measure_prefix_width(text, end, style_id);
        let sel_rect = Rect::new(
            start_x,
            text_rect.y + 1.0,
            (end_x - start_x).max(2.0),
            (text_rect.height - 2.0).max(4.0),
        );
        self.display_list.fill_rounded_rect(
            sel_rect,
            CornerRadius::uniform(2.0),
            self.theme.accent_fill.with_alpha(0.32),
        );
    }

    fn measure_prefix_width(
        &self,
        text: &str,
        byte_end: usize,
        style_id: forge_ui_core::TextStyleId,
    ) -> f32 {
        if byte_end == 0 {
            return 0.0;
        }
        let prefix = &text[..byte_end];
        self.text_measurer
            .measure_text(prefix, style_id, f32::INFINITY)
            .width
    }
}

fn enabled_focusable(enabled: bool) -> InteractionMode {
    if enabled {
        InteractionMode::Enabled { focusable: true }
    } else {
        InteractionMode::Disabled
    }
}

fn toggle_colors(
    on: bool,
    enabled: bool,
    state: ButtonVisualState,
    theme: &FluentTheme,
) -> (Color, Option<Color>, Color) {
    if on {
        let fill = match state {
            ButtonVisualState::Normal => theme.accent_fill,
            ButtonVisualState::Hovered => theme.accent_fill_hover,
            ButtonVisualState::Pressed => theme.accent_fill_pressed,
            ButtonVisualState::Disabled => theme.control_fill_disabled,
        };
        let thumb = if enabled {
            theme.text_on_accent
        } else {
            theme.text_disabled
        };
        (fill, None, thumb)
    } else {
        let fill = match state {
            ButtonVisualState::Normal => theme.control_fill,
            ButtonVisualState::Hovered => theme.control_fill_hover,
            ButtonVisualState::Pressed => theme.control_fill_pressed,
            ButtonVisualState::Disabled => theme.control_fill_disabled,
        };
        let stroke = if enabled {
            theme.text_secondary
        } else {
            theme.card_stroke
        };
        let thumb = if enabled {
            theme.text_secondary
        } else {
            theme.text_disabled
        };
        (fill, Some(stroke), thumb)
    }
}

fn clamp_char_boundary(text: &str, index: usize) -> usize {
    let mut pos = index.min(text.len());
    while pos > 0 && !text.is_char_boundary(pos) {
        pos -= 1;
    }
    pos
}

fn format_toggle_label(
    label: &str,
    on: bool,
    on_label: Option<&str>,
    off_label: Option<&str>,
) -> String {
    let suffix = if on { on_label } else { off_label };
    match suffix {
        Some(state_text) if !state_text.is_empty() => format!("{label} ({state_text})"),
        _ => label.to_owned(),
    }
}

/// Resolves the [`ButtonVisualState`] for an interactive control from its enabled flag and
/// [`InputState`].
pub fn resolve_button_state(
    enabled: bool,
    node_id: NodeId,
    input_state: &InputState,
) -> ButtonVisualState {
    if !enabled {
        ButtonVisualState::Disabled
    } else if input_state.is_pressed(node_id) {
        ButtonVisualState::Pressed
    } else if input_state.is_hovered(node_id) {
        ButtonVisualState::Hovered
    } else {
        ButtonVisualState::Normal
    }
}

struct ButtonStyleColors {
    fill: Color,
    stroke: Option<Color>,
    text: Color,
}

fn button_colors(
    variant: ButtonVariant,
    state: ButtonVisualState,
    theme: &FluentTheme,
) -> ButtonStyleColors {
    match (variant, state) {
        (ButtonVariant::Accent, ButtonVisualState::Normal) => ButtonStyleColors {
            fill: theme.accent_fill,
            stroke: None,
            text: theme.text_on_accent,
        },
        (ButtonVariant::Accent, ButtonVisualState::Hovered) => ButtonStyleColors {
            fill: theme.accent_fill_hover,
            stroke: None,
            text: theme.text_on_accent,
        },
        (ButtonVariant::Accent, ButtonVisualState::Pressed) => ButtonStyleColors {
            fill: theme.accent_fill_pressed,
            stroke: None,
            text: theme.text_on_accent,
        },
        (ButtonVariant::Accent | ButtonVariant::Standard, ButtonVisualState::Disabled) => {
            ButtonStyleColors {
                fill: theme.control_fill_disabled,
                stroke: Some(theme.card_stroke),
                text: theme.text_disabled,
            }
        }
        (ButtonVariant::Standard, ButtonVisualState::Normal) => ButtonStyleColors {
            fill: theme.control_fill,
            stroke: Some(theme.control_stroke),
            text: theme.text_primary,
        },
        (ButtonVariant::Standard, ButtonVisualState::Hovered) => ButtonStyleColors {
            fill: theme.control_fill_hover,
            stroke: Some(theme.control_stroke),
            text: theme.text_primary,
        },
        (ButtonVariant::Standard, ButtonVisualState::Pressed) => ButtonStyleColors {
            fill: theme.control_fill_pressed,
            stroke: Some(theme.control_stroke),
            text: theme.text_secondary,
        },
        (ButtonVariant::Subtle, ButtonVisualState::Normal) => ButtonStyleColors {
            fill: Color::TRANSPARENT,
            stroke: None,
            text: theme.text_primary,
        },
        (ButtonVariant::Subtle, ButtonVisualState::Hovered) => ButtonStyleColors {
            fill: theme.control_fill_hover,
            stroke: None,
            text: theme.text_primary,
        },
        (ButtonVariant::Subtle, ButtonVisualState::Pressed) => ButtonStyleColors {
            fill: theme.control_fill_pressed,
            stroke: None,
            text: theme.text_secondary,
        },
        (ButtonVariant::Subtle, ButtonVisualState::Disabled) => ButtonStyleColors {
            fill: Color::TRANSPARENT,
            stroke: None,
            text: theme.text_disabled,
        },
    }
}

fn badge_colors(tone: BadgeTone, theme: &FluentTheme) -> (Color, Color) {
    match tone {
        BadgeTone::Accent => (theme.badge_accent_bg, theme.accent_fill),
        BadgeTone::Neutral => (theme.badge_neutral_bg, theme.text_secondary),
        BadgeTone::Success => (theme.success.with_alpha(0.18), theme.success),
        BadgeTone::Warning => (theme.warning.with_alpha(0.18), theme.warning),
        BadgeTone::Danger => (theme.danger.with_alpha(0.18), theme.danger),
    }
}

#[cfg(test)]
mod tests {
    use forge_ui_core::{EstimatedTextMeasurer, PointerEvent, TextEditState, UiEvent};

    use super::*;
    use crate::widget::ComponentTree;

    fn sample_tree() -> ComponentTree {
        ComponentTree::new(
            Widget::column(vec![
                Widget::row(vec![
                    Widget::text("FORGE Fluent 2", TextStyle::Title),
                    Widget::spacer(),
                    Widget::badge("READY", BadgeTone::Success),
                ]),
                Widget::divider(),
                Widget::card(vec![
                    Widget::progress_bar(0.5),
                    Widget::row(vec![
                        Widget::button("Increment", ButtonVariant::Accent).key("inc"),
                        Widget::button("Reset", ButtonVariant::Standard).key("reset"),
                        Widget::button("Subtle", ButtonVariant::Subtle).key("subtle"),
                        Widget::button("Disabled", ButtonVariant::Standard)
                            .enabled(false)
                            .key("disabled"),
                    ]),
                ])
                .key("counter_card"),
            ])
            .padding(Edges::all(24.0))
            .height(Length::Fill),
        )
    }

    #[test]
    fn generates_expected_draw_commands_and_accessibility_tree() {
        let tree = sample_tree();
        let theme = FluentTheme::dark();
        let input = InputState::new();
        let scene = tree.build_scene(
            Size::new(800.0, 600.0),
            &theme,
            &input,
            &EstimatedTextMeasurer,
        );

        assert!(scene.accessibility.validate());
        assert!(scene.accessibility.has_role(AccessibleRole::Window));
        assert!(scene.accessibility.has_role(AccessibleRole::Button));
        assert!(scene.accessibility.has_role(AccessibleRole::ProgressBar));
        assert!(matches!(
            scene.commands.first(),
            Some(DrawCommand::Clear(c)) if *c == theme.canvas_bg
        ));
    }

    #[test]
    fn phase_9b_controls_emit_draw_commands_and_accessibility_roles() {
        let mut edit = TextEditState::with_text("Hello FORGE");
        edit.select_all();
        let scroll = ScrollState::new(900.0, 300.0);

        let root = Widget::overlay(vec![
            Widget::scroll_view(
                scroll,
                vec![
                    Widget::card(vec![
                        Widget::text_box(&edit, "Enter message").key("msg_input"),
                        Widget::toggle_switch("Dark mode", true).key("theme_toggle"),
                        Widget::check_box("Show banner", true).key("banner_check"),
                        Widget::progress_bar(0.4),
                        Widget::button("Apply", ButtonVariant::Accent).key("apply"),
                    ]),
                    Widget::card(vec![
                        Widget::text("Extra tall block 1", TextStyle::Display),
                        Widget::text("Extra tall block 2", TextStyle::Display),
                        Widget::text("Extra tall block 3", TextStyle::Display),
                        Widget::text("Extra tall block 4", TextStyle::Display),
                    ]),
                ],
            )
            .key("main_scroll"),
            Widget::modal_dialog(
                "Confirm Action",
                "Proceed with Fluent 2 modal dialog?",
                "Confirm",
                "modal_confirm",
            )
            .secondary_action("Cancel", "modal_cancel")
            .key("confirm_modal"),
        ]);

        let theme = FluentTheme::dark();
        let mut input = InputState::new();
        let viewport = Size::new(640.0, 260.0);
        let initial = build_scene(&root, viewport, &theme, &input, &EstimatedTextMeasurer);

        // Focus text box and rebuild to confirm accent focus underline + selection + caret.
        if let Some(input_id) = initial.node_by_key("msg_input") {
            input.set_focused(Some(input_id));
        }
        let scene = build_scene(&root, viewport, &theme, &input, &EstimatedTextMeasurer);

        assert!(scene.accessibility.validate());
        assert!(scene.accessibility.has_role(AccessibleRole::ScrollArea));
        assert!(scene.accessibility.has_role(AccessibleRole::TextInput));
        assert!(scene.accessibility.has_role(AccessibleRole::ToggleSwitch));
        assert!(scene.accessibility.has_role(AccessibleRole::CheckBox));
        assert!(scene.accessibility.has_role(AccessibleRole::ProgressBar));
        assert!(scene.accessibility.has_role(AccessibleRole::Dialog));
        assert!(scene.accessibility.has_role(AccessibleRole::Button));

        // ScrollView should report overflowing content_height > viewport_height.
        let scroll_metrics = scene.scroll_metrics_by_key("main_scroll");
        assert!(scroll_metrics.is_some());
        if let Some(metrics) = scroll_metrics {
            assert!(metrics.can_scroll());
        }

        // Modal dialog buttons should be hit-testable above the scrim.
        assert!(scene.rect_by_key("modal_confirm").is_some());
        assert!(scene.rect_by_key("modal_cancel").is_some());

        // CheckBox and ToggleSwitch accessible nodes carry checked = Some(true).
        let toggles = scene
            .accessibility
            .nodes_by_role(AccessibleRole::ToggleSwitch);
        assert_eq!(toggles.first().and_then(|n| n.checked), Some(true));
        let checks = scene.accessibility.nodes_by_role(AccessibleRole::CheckBox);
        assert_eq!(checks.first().and_then(|n| n.checked), Some(true));
    }

    #[test]
    fn button_states_and_click_routing_via_scene_keys() {
        let tree = sample_tree();
        let theme = FluentTheme::light();
        let mut input = InputState::new();
        let viewport = Size::new(800.0, 600.0);

        let initial = tree.build_scene(viewport, &theme, &input, &EstimatedTextMeasurer);
        let inc_rect = initial.rect_by_key("inc");
        let disabled_rect = initial.rect_by_key("disabled");
        assert!(inc_rect.is_some());
        assert!(disabled_rect.is_some());

        if let Some(rect) = inc_rect {
            let _ = input.handle_pointer(
                PointerEvent::Move(rect.center()),
                &initial.interactive_nodes,
            );
            let hovered_scene = tree.build_scene(viewport, &theme, &input, &EstimatedTextMeasurer);
            assert!(hovered_scene.commands.iter().any(|cmd| matches!(
                cmd,
                DrawCommand::FillRoundedRect { color, .. } if *color == theme.accent_fill_hover
            )));

            let _ = input.handle_pointer(
                PointerEvent::Down(rect.center()),
                &initial.interactive_nodes,
            );
            let events =
                input.handle_pointer(PointerEvent::Up(rect.center()), &initial.interactive_nodes);
            let activated_key = events.iter().find_map(|ev| match ev {
                UiEvent::Activated(id) => initial.key_for_node(*id),
                _ => None,
            });
            assert_eq!(activated_key, Some("inc"));
        }

        if let Some(rect) = disabled_rect {
            let _ = input.handle_pointer(
                PointerEvent::Down(rect.center()),
                &initial.interactive_nodes,
            );
            let events =
                input.handle_pointer(PointerEvent::Up(rect.center()), &initial.interactive_nodes);
            assert!(!events.iter().any(|ev| matches!(ev, UiEvent::Activated(_))));
        }
    }
}
