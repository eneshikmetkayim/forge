//! Compiles declarative Fluent 2 [`Widget`] trees into `forge-ui-core` layouts and
//! [`DrawCommand`] display lists.

use std::collections::HashMap;

use forge_ui_core::{
    Color, ComputedLayout, CornerRadius, CrossAlign, DisplayList, DrawCommand, Edges, InputState,
    InteractionMode, InteractiveNode, LayoutEngine, LayoutStyle, Length, NodeId, Point, Rect, Size,
    TextAlign, TextMeasurer, UiTree,
};

use crate::theme::{FluentCornerRadius, FluentTheme, TextStyle};
use crate::widget::{BadgeTone, ButtonVariant, ButtonVisualState, Widget};

/// Complete compiled frame output produced by [`build_scene`].
#[derive(Debug, Clone)]
pub struct BuiltScene {
    /// Computed geometry and hit-test data for every layout node.
    pub layouts: ComputedLayout,
    /// Ordered `Direct2D`-ready retained drawing commands.
    pub commands: Vec<DrawCommand>,
    /// Interactive nodes extracted for pointer and keyboard input handling.
    pub interactive_nodes: Vec<InteractiveNode>,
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

    let mut emitter = EmitContext {
        widget_node_ids: &lower.widget_node_ids,
        cursor: 0,
        layouts: &layouts,
        theme,
        input_state,
        display_list: DisplayList::new(),
    };
    emitter.display_list.clear_color(theme.canvas_bg);
    emitter.emit(root_widget);
    let commands = emitter.display_list.into_vec();

    BuiltScene {
        layouts,
        commands,
        interactive_nodes,
        key_to_node: lower.key_to_node,
        node_to_key: lower.node_to_key,
    }
}

struct LowerContext<'a> {
    tree: UiTree,
    key_to_node: HashMap<String, NodeId>,
    node_to_key: HashMap<NodeId, String>,
    widget_node_ids: Vec<NodeId>,
    text_measurer: &'a dyn TextMeasurer,
}

impl<'a> LowerContext<'a> {
    fn new(text_measurer: &'a dyn TextMeasurer) -> Self {
        Self {
            tree: UiTree::new(),
            key_to_node: HashMap::new(),
            node_to_key: HashMap::new(),
            widget_node_ids: Vec::new(),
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
            _ => self.lower_leaf(widget),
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

    fn lower_leaf(&mut self, widget: &Widget) -> NodeId {
        let (style, key) = match widget {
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
            } => {
                let text_size = self.text_measurer.measure_text(
                    label,
                    TextStyle::BodyStrong.style_id(),
                    f32::INFINITY,
                );
                let min_w = (text_size.width + 28.0).max(88.0);
                let min_h = (text_size.height + 12.0).max(34.0);
                let interaction = if *enabled {
                    InteractionMode::Enabled { focusable: true }
                } else {
                    InteractionMode::Disabled
                };
                let layout = LayoutStyle::leaf()
                    .with_width(*width)
                    .with_height(Length::Fixed(min_h))
                    .with_min_size(min_w, min_h)
                    .with_interaction(interaction);
                (layout, key.as_deref())
            }
            Widget::Badge { label, .. } => {
                let text_size = self.text_measurer.measure_text(
                    label,
                    TextStyle::Caption.style_id(),
                    f32::INFINITY,
                );
                let badge_w = (text_size.width + 20.0).max(48.0);
                let badge_h = (text_size.height + 8.0).max(24.0);
                (
                    LayoutStyle::leaf()
                        .with_width(Length::Fixed(badge_w))
                        .with_height(Length::Fixed(badge_h)),
                    None,
                )
            }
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
            Widget::Column { .. } | Widget::Row { .. } | Widget::Card { .. } => {
                (LayoutStyle::leaf(), None)
            }
        };
        let id = self.tree.add_node(style);
        self.widget_node_ids.push(id);
        self.register_key(key, id);
        id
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
    cursor: usize,
    layouts: &'a ComputedLayout,
    theme: &'a FluentTheme,
    input_state: &'a InputState,
    display_list: DisplayList,
}

impl EmitContext<'_> {
    fn emit(&mut self, widget: &Widget) {
        let Some(&node_id) = self.widget_node_ids.get(self.cursor) else {
            return;
        };
        self.cursor += 1;

        let Some(rect) = self.layouts.rect(node_id) else {
            return;
        };

        match widget {
            Widget::Column { children, clip, .. } | Widget::Row { children, clip, .. } => {
                if *clip {
                    self.display_list.push_clip(rect);
                }
                for child in children {
                    self.emit(child);
                }
                if *clip {
                    self.display_list.pop_clip();
                }
            }
            Widget::Card { children, .. } => {
                let radius = FluentCornerRadius::card();
                self.display_list
                    .fill_rounded_rect(rect, radius, self.theme.card_bg);
                self.display_list
                    .stroke_rounded_rect(rect, radius, self.theme.card_stroke, 1.0);
                for child in children {
                    self.emit(child);
                }
            }
            Widget::Text {
                content,
                style,
                tone,
                align,
                ..
            } => {
                self.display_list.draw_text(
                    rect,
                    content.clone(),
                    style.style_id(),
                    tone.resolve(self.theme),
                    *align,
                );
            }
            Widget::Button {
                label,
                variant,
                enabled,
                ..
            } => self.emit_button(node_id, rect, label, *variant, *enabled),
            Widget::Badge { label, tone } => {
                let (bg, fg) = badge_colors(*tone, self.theme);
                let radius =
                    CornerRadius::uniform((rect.height * 0.5).min(FluentCornerRadius::PILL));
                self.display_list.fill_rounded_rect(rect, radius, bg);
                self.display_list.draw_text(
                    rect,
                    label.clone(),
                    TextStyle::Caption.style_id(),
                    fg,
                    TextAlign::Center,
                );
            }
            Widget::Divider { thickness } => {
                let mid_y = rect.y + rect.height * 0.5;
                self.display_list.draw_line(
                    Point::new(rect.left(), mid_y),
                    Point::new(rect.right(), mid_y),
                    self.theme.card_stroke,
                    thickness.max(1.0),
                );
            }
            Widget::ProgressBar { value, .. } => {
                let progress = value.clamp(0.0, 1.0);
                let radius = CornerRadius::uniform(rect.height * 0.5);
                self.display_list
                    .fill_rounded_rect(rect, radius, self.theme.progress_track);
                if progress > 0.0 {
                    let fill_rect = Rect::new(rect.x, rect.y, rect.width * progress, rect.height);
                    self.display_list
                        .fill_rounded_rect(fill_rect, radius, self.theme.accent_fill);
                }
            }
            Widget::Spacer { .. } => {}
        }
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
}

/// Resolves the [`ButtonVisualState`] for a button node from its enabled flag and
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
    use forge_ui_core::{EstimatedTextMeasurer, PointerEvent, UiEvent};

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
    fn generates_expected_draw_commands_for_all_components() {
        let tree = sample_tree();
        let theme = FluentTheme::dark();
        let input = InputState::new();
        let scene = tree.build_scene(
            Size::new(800.0, 600.0),
            &theme,
            &input,
            &EstimatedTextMeasurer,
        );

        assert!(matches!(
            scene.commands.first(),
            Some(DrawCommand::Clear(c)) if *c == theme.canvas_bg
        ));
        assert!(
            scene
                .commands
                .iter()
                .any(|cmd| matches!(cmd, DrawCommand::DrawLine { .. }))
        );
        assert!(
            scene
                .commands
                .iter()
                .any(|cmd| matches!(cmd, DrawCommand::StrokeRoundedRect { .. }))
        );
        assert!(
            scene.commands.iter().any(
                |cmd| matches!(cmd, DrawCommand::DrawText { text, .. } if text == "Increment")
            )
        );

        // Progress bar at 0.5 should emit both track fill and half-width accent fill.
        let accent_fills: Vec<&Rect> = scene
            .commands
            .iter()
            .filter_map(|cmd| match cmd {
                DrawCommand::FillRoundedRect { rect, color, .. } if *color == theme.accent_fill => {
                    Some(rect)
                }
                _ => None,
            })
            .collect();
        // One accent fill for the ProgressBar + one for the Accent Button.
        assert_eq!(accent_fills.len(), 2);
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
            // Hover state updates button fill to accent_fill_hover.
            let _ = input.handle_pointer(
                PointerEvent::Move(rect.center()),
                &initial.interactive_nodes,
            );
            let hovered_scene = tree.build_scene(viewport, &theme, &input, &EstimatedTextMeasurer);
            assert!(hovered_scene.commands.iter().any(|cmd| matches!(
                cmd,
                DrawCommand::FillRoundedRect { color, .. } if *color == theme.accent_fill_hover
            )));

            // Press state updates button fill to accent_fill_pressed and adds focus ring.
            let _ = input.handle_pointer(
                PointerEvent::Down(rect.center()),
                &initial.interactive_nodes,
            );
            let pressed_scene = tree.build_scene(viewport, &theme, &input, &EstimatedTextMeasurer);
            assert!(pressed_scene.commands.iter().any(|cmd| matches!(
                cmd,
                DrawCommand::FillRoundedRect { color, .. } if *color == theme.accent_fill_pressed
            )));
            assert!(pressed_scene.commands.iter().any(|cmd| matches!(
                cmd,
                DrawCommand::StrokeRoundedRect { color, stroke_width, .. }
                    if *color == theme.focus_ring && (*stroke_width - 2.0).abs() < 0.01
            )));

            // Release activates "inc".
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
