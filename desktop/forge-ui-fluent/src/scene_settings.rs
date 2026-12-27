//! Lowering, rendering, accessibility emission, and integrated interactive controller for
//! Phase 22A Fluent 2 Settings & Inspector controls: [`BreadcrumbBar`], [`SplitPane`],
//! [`SettingsCard`], [`SettingsExpander`], [`Slider`], [`NumberBox`], and [`InfoBadge`],
//! wired with [`UndoStack`] and [`DragDropSession`].

use forge_ui_core::{
    AccessibleNode, AccessibleRole, CornerRadius, CrossAlign, DragDropSession, DragEffect,
    DragPayload, DragPhase, Edges, FnUndoAction, InteractionMode, InteractiveNode, KeyChord,
    KeyCode, KeyEvent, LayoutStyle, Length, Modifiers, NodeId, Point, PointerEvent, Rect,
    TextAlign, UndoStack,
};
use serde::{Deserialize, Serialize};

use crate::badge::{InfoBadge, InfoBadgeSeverity};
use crate::breadcrumb::{BreadcrumbBar, BreadcrumbEntry, BreadcrumbItem};
use crate::numeric::{NumberBox, Slider, SliderOrientation};
use crate::scene::{BuiltScene, EmitContext, LowerContext, enabled_focusable};
use crate::settings::{SettingsActionSlot, SettingsCard, SettingsExpander};
use crate::split_pane::{SplitOrientation, SplitPane};
use crate::theme::{FluentCornerRadius, FluentSpacing, TextStyle};
use crate::widget::{ButtonVariant, TextTone, Widget};

/// Stable widget key for the integrated Settings & Inspector [`BreadcrumbBar`].
pub const KEY_SETTINGS_BREADCRUMB: &str = "settings_breadcrumb";
/// Stable widget key for the integrated Settings & Inspector [`SplitPane`].
pub const KEY_SETTINGS_SPLIT: &str = "settings_split_pane";
/// Stable widget key for the Display [`SettingsExpander`].
pub const KEY_SETTINGS_DISPLAY_EXPANDER: &str = "settings_display_expander";
/// Stable widget key for the Live Inspector [`SettingsExpander`].
pub const KEY_SETTINGS_INSPECTOR_EXPANDER: &str = "settings_inspector_expander";
/// Stable widget key for the Display Profile [`SettingsCard`].
pub const KEY_SETTINGS_PROFILE_CARD: &str = "settings_profile_card";
/// Stable widget key for the synchronized UI Scale [`Slider`].
pub const KEY_SETTINGS_SCALE_SLIDER: &str = "settings_scale_slider";
/// Stable widget key for the synchronized UI Scale [`NumberBox`].
pub const KEY_SETTINGS_SCALE_NUMBER_BOX: &str = "settings_scale_number_box";
/// Stable widget key for the synchronized Font Size [`Slider`].
pub const KEY_SETTINGS_FONT_SLIDER: &str = "settings_font_slider";
/// Stable widget key for the synchronized Font Size [`NumberBox`].
pub const KEY_SETTINGS_FONT_NUMBER_BOX: &str = "settings_font_number_box";
/// Stable widget key for the Undo toolbar button.
pub const KEY_SETTINGS_UNDO_BTN: &str = "settings_undo_btn";
/// Stable widget key for the Redo toolbar button.
pub const KEY_SETTINGS_REDO_BTN: &str = "settings_redo_btn";
/// Stable widget key for the live Undo depth [`InfoBadge`].
pub const KEY_SETTINGS_UNDO_BADGE: &str = "settings_undo_badge";
/// Stable widget key for the live Status [`InfoBadge`].
pub const KEY_SETTINGS_STATUS_BADGE: &str = "settings_status_badge";
/// Key prefix for reorderable pinned setting cards (`"{prefix}{index}"`).
pub const KEY_SETTINGS_PINNED_PREFIX: &str = "settings_pinned_";
/// Stable widget key for the read-only locked policy zone that rejects drag-and-drop.
pub const KEY_SETTINGS_LOCKED_TARGET: &str = "settings_locked_policy_zone";

const BREADCRUMB_HEIGHT: f32 = 34.0;
const SETTINGS_CARD_MIN_HEIGHT: f32 = 58.0;
const SETTINGS_EXPANDER_HEADER_HEIGHT: f32 = 58.0;
const SETTINGS_EXPANDER_ROW_HEIGHT: f32 = 52.0;
const SLIDER_WIDGET_HEIGHT: f32 = 46.0;
const NUMBER_BOX_HEIGHT: f32 = 54.0;
const PINNED_DRAG_MIME: &str = "application/x-forge-pinned-setting";

/// Layout slot node identifiers created when lowering [`Widget::SplitPane`].
#[derive(Debug, Clone, Copy)]
pub(crate) struct SplitPaneNodes {
    pub(crate) primary_host: NodeId,
    pub(crate) divider: NodeId,
    pub(crate) secondary_host: NodeId,
}

/// Layout and hit-testing metrics captured for a compiled [`Widget::BreadcrumbBar`].
#[derive(Debug, Clone, PartialEq)]
pub struct BreadcrumbBarMetrics {
    /// Layout node identifier of the breadcrumb bar.
    pub node_id: NodeId,
    /// Registered stable key.
    pub key: String,
    /// Outer breadcrumb bar bounding rectangle in DIPs.
    pub rect: Rect,
    /// Bounding rectangles of visible breadcrumb entries in order.
    pub entry_rects: Vec<Rect>,
    /// Bounding rectangle of the overflow popup menu when open, if any.
    pub overflow_popup_rect: Option<Rect>,
    /// Whether intermediate segments are currently collapsed behind an ellipsis.
    pub is_overflowed: bool,
}

/// Layout and pane-partition metrics captured for a compiled [`Widget::SplitPane`].
#[derive(Debug, Clone, PartialEq)]
pub struct SplitPaneMetrics {
    /// Layout node identifier of the split pane container.
    pub node_id: NodeId,
    /// Focusable divider node identifier.
    pub divider_node_id: NodeId,
    /// Registered stable key.
    pub key: String,
    /// Outer split pane bounding rectangle in DIPs.
    pub bounds: Rect,
    /// Computed primary pane bounding rectangle in DIPs.
    pub primary_rect: Rect,
    /// Computed draggable divider rectangle in DIPs.
    pub divider_rect: Rect,
    /// Computed secondary pane bounding rectangle in DIPs.
    pub secondary_rect: Rect,
    /// Split axis orientation.
    pub orientation: SplitOrientation,
    /// Active split ratio in `[0.0, 1.0]`.
    pub ratio: f32,
}

/// Layout and disclosure metrics captured for a compiled [`Widget::SettingsExpander`].
#[derive(Debug, Clone, PartialEq)]
pub struct SettingsExpanderMetrics {
    /// Layout node identifier of the settings expander container.
    pub node_id: NodeId,
    /// Interactive header button node identifier.
    pub header_node_id: NodeId,
    /// Registered stable key.
    pub key: String,
    /// Outer expander bounding rectangle in DIPs.
    pub rect: Rect,
    /// Header toggle bar bounding rectangle in DIPs.
    pub header_rect: Rect,
    /// Whether the expander is logically expanded.
    pub expanded: bool,
    /// Bounding rectangles of currently visible nested child cards (`(card_id, rect)`).
    pub visible_item_rects: Vec<(String, Rect)>,
}

/// Layout and scrubbing metrics captured for a compiled [`Widget::Slider`].
#[derive(Debug, Clone, PartialEq)]
pub struct SliderMetrics {
    /// Layout node identifier of the slider.
    pub node_id: NodeId,
    /// Registered stable key.
    pub key: String,
    /// Outer slider bounding rectangle in DIPs.
    pub rect: Rect,
    /// Interactive track bounding rectangle used for pointer scrubbing.
    pub track_rect: Rect,
    /// Center point of the rendered thumb in viewport DIPs.
    pub thumb_center: Point,
    /// Minimum range value.
    pub min: f64,
    /// Maximum range value.
    pub max: f64,
    /// Current slider value.
    pub value: f64,
    /// Track orientation.
    pub orientation: SliderOrientation,
}

/// Layout and spin-button metrics captured for a compiled [`Widget::NumberBox`].
#[derive(Debug, Clone, PartialEq)]
pub struct NumberBoxMetrics {
    /// Layout node identifier of the number box.
    pub node_id: NodeId,
    /// Registered stable key.
    pub key: String,
    /// Outer number box bounding rectangle in DIPs.
    pub rect: Rect,
    /// Decrement (`-`) spin button bounding rectangle.
    pub dec_rect: Rect,
    /// Increment (`+`) spin button bounding rectangle.
    pub inc_rect: Rect,
    /// Current committed numeric value.
    pub value: f64,
    /// Displayed formatted text value.
    pub text: String,
}

impl LowerContext<'_> {
    pub(crate) fn lower_split_pane(
        &mut self,
        state: &SplitPane,
        primary: &Widget,
        secondary: &Widget,
        width: Length,
        height: Length,
        key: Option<&str>,
    ) -> NodeId {
        let split_key = key.unwrap_or("split_pane");
        let horizontal = state.orientation == SplitOrientation::Horizontal;
        let root_id = self.tree.add_node(
            LayoutStyle::split(
                horizontal,
                state.ratio(),
                state.min_primary,
                state.min_secondary,
                state.divider_thickness,
            )
            .with_width(width)
            .with_height(height)
            .with_min_size(
                (state.min_primary + state.min_secondary + state.divider_thickness).max(160.0),
                120.0,
            ),
        );
        self.widget_node_ids.push(root_id);
        self.register_key(Some(split_key), root_id);

        let primary_host = self.tree.add_node(
            LayoutStyle::vstack()
                .with_width(Length::Fill)
                .with_height(Length::Fill)
                .with_padding(Edges::all(FluentSpacing::SM))
                .with_gap(FluentSpacing::SM)
                .with_cross_align(CrossAlign::Stretch)
                .with_clip(true),
        );
        self.tree.add_child(root_id, primary_host);
        let primary_child = self.lower(primary);
        self.tree.add_child(primary_host, primary_child);

        let divider = self.tree.add_node(
            LayoutStyle::leaf()
                .with_width(Length::Fill)
                .with_height(Length::Fill)
                .with_interaction(InteractionMode::Enabled { focusable: true }),
        );
        self.tree.add_child(root_id, divider);
        self.register_key(Some(&format!("{split_key}::divider")), divider);

        let secondary_host = self.tree.add_node(
            LayoutStyle::vstack()
                .with_width(Length::Fill)
                .with_height(Length::Fill)
                .with_padding(Edges::all(FluentSpacing::SM))
                .with_gap(FluentSpacing::SM)
                .with_cross_align(CrossAlign::Stretch)
                .with_clip(true),
        );
        self.tree.add_child(root_id, secondary_host);
        let secondary_child = self.lower(secondary);
        self.tree.add_child(secondary_host, secondary_child);

        self.split_pane_slots.insert(
            root_id,
            SplitPaneNodes {
                primary_host,
                divider,
                secondary_host,
            },
        );
        root_id
    }

    pub(crate) fn breadcrumb_bar_layout_style(width: Length) -> LayoutStyle {
        LayoutStyle::leaf()
            .with_width(width)
            .with_height(Length::Fixed(BREADCRUMB_HEIGHT))
            .with_min_size(140.0, BREADCRUMB_HEIGHT)
            .with_interaction(InteractionMode::None)
    }

    pub(crate) fn settings_card_layout_style(card: &SettingsCard, width: Length) -> LayoutStyle {
        let height = if card.description.is_some() {
            SETTINGS_CARD_MIN_HEIGHT
        } else {
            46.0
        };
        let interaction = if card.clickable {
            enabled_focusable(card.enabled)
        } else {
            InteractionMode::None
        };
        LayoutStyle::leaf()
            .with_width(width)
            .with_height(Length::Fixed(height))
            .with_min_size(160.0, height)
            .with_interaction(interaction)
    }

    pub(crate) fn settings_expander_layout_style(
        expander: &SettingsExpander,
        width: Length,
    ) -> LayoutStyle {
        let visible_count = expander.visible_items().len();
        #[allow(clippy::cast_precision_loss)]
        let raw_body_h = (visible_count as f32) * SETTINGS_EXPANDER_ROW_HEIGHT;
        let progress = if expander.is_expanded() {
            expander.animation_progress().max(0.25)
        } else {
            expander.animation_progress()
        };
        let total_h = SETTINGS_EXPANDER_HEADER_HEIGHT + raw_body_h * progress;
        LayoutStyle::leaf()
            .with_width(width)
            .with_height(Length::Fixed(total_h.max(SETTINGS_EXPANDER_HEADER_HEIGHT)))
            .with_min_size(180.0, SETTINGS_EXPANDER_HEADER_HEIGHT)
            .with_interaction(InteractionMode::None)
    }

    pub(crate) fn slider_layout_style(state: &Slider, width: Length) -> LayoutStyle {
        let min_h = match state.orientation {
            SliderOrientation::Horizontal => SLIDER_WIDGET_HEIGHT,
            SliderOrientation::Vertical => 140.0,
        };
        LayoutStyle::leaf()
            .with_width(width)
            .with_height(Length::Fixed(min_h))
            .with_min_size(140.0, min_h)
            .with_interaction(enabled_focusable(state.enabled))
    }

    pub(crate) fn number_box_layout_style(state: &NumberBox, width: Length) -> LayoutStyle {
        LayoutStyle::leaf()
            .with_width(width)
            .with_height(Length::Fixed(NUMBER_BOX_HEIGHT))
            .with_min_size(140.0, NUMBER_BOX_HEIGHT)
            .with_interaction(enabled_focusable(state.enabled))
    }

    pub(crate) fn info_badge_layout_style(&self, badge: &InfoBadge) -> LayoutStyle {
        match badge.display_text() {
            None => LayoutStyle::leaf()
                .with_width(Length::Fixed(12.0))
                .with_height(Length::Fixed(12.0)),
            Some(text) => {
                let text_size = self.text_measurer.measure_text(
                    &text,
                    TextStyle::Caption.style_id(),
                    f32::INFINITY,
                );
                let w = (text_size.width + 14.0).max(22.0);
                let h = (text_size.height + 6.0).max(20.0);
                LayoutStyle::leaf()
                    .with_width(Length::Fixed(w))
                    .with_height(Length::Fixed(h))
            }
        }
    }
}

impl EmitContext<'_> {
    #[allow(clippy::too_many_lines)]
    pub(crate) fn emit_breadcrumb_bar(
        &mut self,
        node_id: NodeId,
        rect: Rect,
        state: &BreadcrumbBar,
        key: Option<&str>,
    ) -> Vec<NodeId> {
        let bar_key = key.unwrap_or(KEY_SETTINGS_BREADCRUMB).to_owned();
        let radius = FluentCornerRadius::control();
        self.display_list
            .fill_rounded_rect(rect, radius, self.theme.control_fill.with_alpha(0.45));
        self.display_list
            .stroke_rounded_rect(rect, radius, self.theme.card_stroke, 1.0);

        let entries = state.visible_entries();
        let total_segments = state.items().len();
        let mut cursor_x = rect.x + 8.0;
        let chevron_w = 16.0_f32;
        let mut entry_rects = Vec::with_capacity(entries.len());
        let mut child_a11y = Vec::with_capacity(entries.len());
        let mut overflow_popup_rect = None;

        self.display_list.push_clip(rect);
        for (vis_idx, entry) in entries.iter().enumerate() {
            if vis_idx > 0 {
                let sep_rect = Rect::new(cursor_x, rect.y, chevron_w, rect.height);
                self.display_list.draw_text(
                    sep_rect,
                    "›",
                    TextStyle::Body.style_id(),
                    self.theme.text_secondary,
                    TextAlign::Center,
                );
                cursor_x += chevron_w;
            }

            let label = match entry {
                BreadcrumbEntry::Item { item, .. } => item.label.as_str(),
                BreadcrumbEntry::Ellipsis { .. } => "...",
            };
            let style = match entry {
                BreadcrumbEntry::Item {
                    is_current: true, ..
                } => TextStyle::BodyStrong,
                _ => TextStyle::Body,
            };
            let measured = self
                .text_measurer
                .measure_text(label, style.style_id(), f32::INFINITY);
            let seg_w =
                (measured.width + 16.0).clamp(32.0, (rect.right() - cursor_x - 4.0).max(32.0));
            let seg_rect = Rect::new(cursor_x, rect.y + 3.0, seg_w, (rect.height - 6.0).max(20.0));
            cursor_x += seg_w;
            entry_rects.push(seg_rect);

            let seg_id = self.alloc_synthetic_node_id();
            let order = self.next_extra_order();
            let seg_key = match entry {
                BreadcrumbEntry::Item { .. } => format!("{bar_key}::item::{vis_idx}"),
                BreadcrumbEntry::Ellipsis { .. } => format!("{bar_key}::ellipsis"),
            };
            self.push_extra_interactive(
                InteractiveNode {
                    id: seg_id,
                    rect: seg_rect,
                    clip: Some(rect),
                    enabled: state.enabled,
                    focusable: state.enabled,
                    accepts_text: false,
                    accepts_type_ahead: false,
                    focus_trap: false,
                    z_index: 1,
                    order,
                },
                Some(seg_key),
            );

            let hovered = state.enabled && self.input_state.is_hovered(seg_id);
            let focused = state.enabled && self.input_state.is_focused(seg_id);
            if hovered {
                self.display_list.fill_rounded_rect(
                    seg_rect,
                    FluentCornerRadius::control(),
                    self.theme.control_fill_hover,
                );
            }
            if focused {
                self.display_list.stroke_rounded_rect(
                    seg_rect,
                    FluentCornerRadius::control(),
                    self.theme.focus_ring,
                    1.5,
                );
            }

            let fg = if !state.enabled {
                self.theme.text_disabled
            } else if matches!(
                entry,
                BreadcrumbEntry::Item {
                    is_current: true,
                    ..
                }
            ) {
                self.theme.text_primary
            } else {
                self.theme.text_secondary
            };
            self.display_list
                .draw_text(seg_rect, label, style.style_id(), fg, TextAlign::Center);

            let mut a11y = match entry {
                BreadcrumbEntry::Item {
                    index,
                    item,
                    is_current,
                } => {
                    let mut link = AccessibleNode::new(
                        seg_id,
                        AccessibleRole::NavigationItem,
                        &item.label,
                        seg_rect,
                    );
                    link.value = Some(item.id.clone());
                    link.selected = Some(*is_current);
                    link.position_in_set = Some(index + 1);
                    link.size_of_set = Some(total_segments);
                    link.help_text = Some(if *is_current {
                        String::from("Current breadcrumb segment")
                    } else {
                        String::from("Breadcrumb link")
                    });
                    link
                }
                BreadcrumbEntry::Ellipsis { hidden_items } => {
                    let mut btn = AccessibleNode::new(
                        seg_id,
                        AccessibleRole::Button,
                        "More path segments",
                        seg_rect,
                    );
                    btn.expanded = Some(state.is_overflow_open());
                    btn.help_text = Some(format!("{} hidden path segments", hidden_items.len()));
                    btn
                }
            };
            a11y.parent = Some(node_id);
            a11y.enabled = state.enabled;
            a11y.focused = focused;
            self.a11y_nodes.push(a11y);
            child_a11y.push(seg_id);

            if let BreadcrumbEntry::Ellipsis { hidden_items } = entry
                && state.is_overflow_open()
                && !hidden_items.is_empty()
            {
                let item_h = 30.0_f32;
                #[allow(clippy::cast_precision_loss)]
                let popup_h = (hidden_items.len() as f32) * item_h + 8.0;
                let popup_w = 190.0_f32;
                let popup_x = seg_rect
                    .x
                    .min((self.viewport.width - popup_w - 8.0).max(0.0));
                let popup_y =
                    (seg_rect.bottom() + 4.0).min((self.viewport.height - popup_h - 8.0).max(0.0));
                let popup_rect = Rect::new(popup_x, popup_y, popup_w, popup_h);
                overflow_popup_rect = Some(popup_rect);

                self.popup_commands.fill_rounded_rect(
                    popup_rect,
                    FluentCornerRadius::card(),
                    self.theme.card_bg,
                );
                self.popup_commands.stroke_rounded_rect(
                    popup_rect,
                    FluentCornerRadius::card(),
                    self.theme.card_stroke,
                    1.0,
                );
                for (h_idx, hidden) in hidden_items.iter().enumerate() {
                    #[allow(clippy::cast_precision_loss)]
                    let row_rect = Rect::new(
                        popup_rect.x + 4.0,
                        popup_rect.y + 4.0 + (h_idx as f32) * item_h,
                        popup_rect.width - 8.0,
                        item_h,
                    );
                    let hid_node = self.alloc_synthetic_node_id();
                    let h_order = self.next_extra_order();
                    self.push_extra_interactive(
                        InteractiveNode {
                            id: hid_node,
                            rect: row_rect,
                            clip: Some(popup_rect),
                            enabled: state.enabled,
                            focusable: state.enabled,
                            accepts_text: false,
                            accepts_type_ahead: false,
                            focus_trap: false,
                            z_index: 55,
                            order: h_order,
                        },
                        Some(format!("{bar_key}::hidden::{}", hidden.id)),
                    );
                    self.popup_commands.draw_text(
                        row_rect.inset(Edges::symmetric(8.0, 0.0)),
                        &hidden.label,
                        TextStyle::Body.style_id(),
                        self.theme.text_primary,
                        TextAlign::Start,
                    );
                }
            }
        }
        self.display_list.pop_clip();

        self.breadcrumb_bars.push(BreadcrumbBarMetrics {
            node_id,
            key: bar_key,
            rect,
            entry_rects,
            overflow_popup_rect,
            is_overflowed: state.is_overflowed(),
        });

        let mut root_a11y =
            AccessibleNode::new(node_id, AccessibleRole::Navigation, &state.label, rect);
        root_a11y.enabled = state.enabled;
        root_a11y.value = Some(state.path_string(" > "));
        root_a11y.children = child_a11y;
        self.a11y_nodes.push(root_a11y);
        vec![node_id]
    }

    #[allow(clippy::too_many_lines)]
    pub(crate) fn emit_split_pane(
        &mut self,
        node_id: NodeId,
        rect: Rect,
        state: &SplitPane,
        primary: &Widget,
        secondary: &Widget,
        key: Option<&str>,
    ) -> Vec<NodeId> {
        let split_key = key.unwrap_or(KEY_SETTINGS_SPLIT).to_owned();
        let Some(&slots) = self.split_pane_slots.get(&node_id) else {
            return Vec::new();
        };
        let primary_rect = self.layouts.rect(slots.primary_host).unwrap_or(Rect::ZERO);
        let divider_rect = self.layouts.rect(slots.divider).unwrap_or(Rect::ZERO);
        let secondary_rect = self
            .layouts
            .rect(slots.secondary_host)
            .unwrap_or(Rect::ZERO);

        let card_radius = FluentCornerRadius::card();
        self.display_list
            .fill_rounded_rect(primary_rect, card_radius, self.theme.card_bg);
        self.display_list.stroke_rounded_rect(
            primary_rect,
            card_radius,
            self.theme.card_stroke,
            1.0,
        );
        self.display_list
            .fill_rounded_rect(secondary_rect, card_radius, self.theme.card_bg);
        self.display_list.stroke_rounded_rect(
            secondary_rect,
            card_radius,
            self.theme.card_stroke,
            1.0,
        );

        // Emit primary subtree clipped to primary pane.
        self.display_list.push_clip(primary_rect);
        let primary_a11y = self.emit(primary);
        self.display_list.pop_clip();

        // Emit draggable divider with grip indicator & hover/focus highlight.
        let div_hovered = self.input_state.is_hovered(slots.divider);
        let div_focused = self.input_state.is_focused(slots.divider);
        let div_active = state.is_dragging() || self.input_state.is_pressed(slots.divider);
        let div_bg = if div_active {
            self.theme.accent_fill.with_alpha(0.35)
        } else if div_hovered {
            self.theme.control_fill_hover
        } else {
            self.theme.control_fill.with_alpha(0.35)
        };
        self.display_list
            .fill_rounded_rect(divider_rect, CornerRadius::uniform(3.0), div_bg);

        let grip_rect = match state.orientation {
            SplitOrientation::Horizontal => {
                let h = (divider_rect.height * 0.16).clamp(24.0, 56.0);
                Rect::new(
                    divider_rect.x + (divider_rect.width - 2.0).max(0.0) * 0.5,
                    divider_rect.y + (divider_rect.height - h).max(0.0) * 0.5,
                    2.0_f32.min(divider_rect.width),
                    h,
                )
            }
            SplitOrientation::Vertical => {
                let w = (divider_rect.width * 0.16).clamp(24.0, 56.0);
                Rect::new(
                    divider_rect.x + (divider_rect.width - w).max(0.0) * 0.5,
                    divider_rect.y + (divider_rect.height - 2.0).max(0.0) * 0.5,
                    w,
                    2.0_f32.min(divider_rect.height),
                )
            }
        };
        self.display_list.fill_rounded_rect(
            grip_rect,
            CornerRadius::uniform(1.0),
            if div_active || div_focused {
                self.theme.accent_fill
            } else {
                self.theme.text_secondary
            },
        );
        if div_focused {
            self.display_list.stroke_rounded_rect(
                divider_rect,
                CornerRadius::uniform(3.0),
                self.theme.focus_ring,
                1.5,
            );
        }

        // Emit secondary subtree clipped to secondary pane.
        self.display_list.push_clip(secondary_rect);
        let secondary_a11y = self.emit(secondary);
        self.display_list.pop_clip();

        self.split_panes.push(SplitPaneMetrics {
            node_id,
            divider_node_id: slots.divider,
            key: split_key.clone(),
            bounds: rect,
            primary_rect,
            divider_rect,
            secondary_rect,
            orientation: state.orientation,
            ratio: state.ratio(),
        });

        let pct = f64::from(state.ratio()) * 100.0;
        let mut divider_a11y = AccessibleNode::new(
            slots.divider,
            AccessibleRole::Splitter,
            format!("{split_key} divider"),
            divider_rect,
        );
        divider_a11y.parent = Some(node_id);
        divider_a11y.focused = div_focused;
        divider_a11y.value = Some(format!("{pct:.0}%"));
        divider_a11y.range_min = Some(0.0);
        divider_a11y.range_max = Some(100.0);
        divider_a11y.range_value = Some(pct);
        divider_a11y.range_step = Some(f64::from(state.keyboard_step) * 100.0);
        self.a11y_nodes.push(divider_a11y);

        let mut all_children = Vec::with_capacity(primary_a11y.len() + 1 + secondary_a11y.len());
        all_children.extend(primary_a11y);
        all_children.push(slots.divider);
        all_children.extend(secondary_a11y);

        let mut root_a11y = AccessibleNode::new(node_id, AccessibleRole::Group, split_key, rect);
        root_a11y.children = all_children;
        self.a11y_nodes.push(root_a11y);
        vec![node_id]
    }

    pub(crate) fn emit_settings_card(
        &mut self,
        node_id: NodeId,
        rect: Rect,
        card: &SettingsCard,
        key: Option<&str>,
    ) -> Vec<NodeId> {
        let hovered = card.clickable && card.enabled && self.input_state.is_hovered(node_id);
        let pressed = card.clickable && card.enabled && self.input_state.is_pressed(node_id);
        let focused = card.clickable && card.enabled && self.input_state.is_focused(node_id);

        let fill = if pressed {
            self.theme.control_fill_pressed
        } else if hovered {
            self.theme.control_fill_hover
        } else {
            self.theme.card_bg
        };
        let radius = FluentCornerRadius::card();
        self.display_list.fill_rounded_rect(rect, radius, fill);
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

        let child_a11y = self.emit_settings_card_contents(
            node_id,
            rect,
            card.icon_glyph.as_deref(),
            &card.title,
            card.description.as_deref(),
            &card.action,
            card.badge.as_ref(),
            card.enabled,
            card.clickable,
            key,
        );

        let mut a11y = card.to_accessible_node(node_id, rect);
        a11y.focused = focused;
        a11y.children = child_a11y;
        self.a11y_nodes.push(a11y);
        vec![node_id]
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn emit_settings_card_contents(
        &mut self,
        parent_a11y: NodeId,
        rect: Rect,
        icon_glyph: Option<&str>,
        title: &str,
        description: Option<&str>,
        action: &SettingsActionSlot,
        badge: Option<&InfoBadge>,
        enabled: bool,
        show_chevron: bool,
        key: Option<&str>,
    ) -> Vec<NodeId> {
        let mut child_a11y = Vec::new();
        let mut left_x = rect.x + 14.0;
        let mut right_x = rect.right() - 14.0;

        if let Some(glyph) = icon_glyph {
            self.display_list.draw_text(
                Rect::new(left_x, rect.y, 24.0, rect.height),
                glyph,
                TextStyle::Subtitle.style_id(),
                if enabled {
                    self.theme.accent_fill
                } else {
                    self.theme.text_disabled
                },
                TextAlign::Center,
            );
            left_x += 32.0;
        }

        if show_chevron {
            let chev_rect = Rect::new(right_x - 16.0, rect.y, 16.0, rect.height);
            self.display_list.draw_text(
                chev_rect,
                "›",
                TextStyle::BodyStrong.style_id(),
                self.theme.text_secondary,
                TextAlign::Center,
            );
            right_x -= 22.0;
        }

        if let Some(summary) = action.summary_text() {
            let measured = self.text_measurer.measure_text(
                &summary,
                TextStyle::Caption.style_id(),
                f32::INFINITY,
            );
            let slot_w = (measured.width + 16.0).clamp(44.0, 140.0);
            let slot_rect = Rect::new(
                (right_x - slot_w).max(left_x),
                rect.y + (rect.height - 24.0).max(0.0) * 0.5,
                slot_w,
                24.0,
            );
            right_x = slot_rect.x - 8.0;

            match action {
                SettingsActionSlot::Summary(_) => {
                    self.display_list.draw_text(
                        slot_rect,
                        &summary,
                        TextStyle::Caption.style_id(),
                        self.theme.text_secondary,
                        TextAlign::End,
                    );
                }
                SettingsActionSlot::Toggle { is_on, .. } => {
                    let pill_fill = if *is_on {
                        self.theme.accent_fill
                    } else {
                        self.theme.control_fill
                    };
                    self.display_list.fill_rounded_rect(
                        slot_rect,
                        CornerRadius::uniform(12.0),
                        pill_fill,
                    );
                    self.display_list.draw_text(
                        slot_rect,
                        if *is_on { "On" } else { "Off" },
                        TextStyle::Caption.style_id(),
                        if *is_on {
                            self.theme.text_on_accent
                        } else {
                            self.theme.text_primary
                        },
                        TextAlign::Center,
                    );
                }
                SettingsActionSlot::Button { label, action_key } => {
                    let btn_id = self.alloc_synthetic_node_id();
                    let order = self.next_extra_order();
                    let full_key = key.map_or_else(
                        || action_key.clone(),
                        |k| format!("{k}::action::{action_key}"),
                    );
                    self.push_extra_interactive(
                        InteractiveNode {
                            id: btn_id,
                            rect: slot_rect,
                            clip: Some(rect),
                            enabled,
                            focusable: enabled,
                            accepts_text: false,
                            accepts_type_ahead: false,
                            focus_trap: false,
                            z_index: 2,
                            order,
                        },
                        Some(full_key),
                    );
                    self.display_list.fill_rounded_rect(
                        slot_rect,
                        FluentCornerRadius::control(),
                        self.theme.control_fill,
                    );
                    self.display_list.stroke_rounded_rect(
                        slot_rect,
                        FluentCornerRadius::control(),
                        self.theme.card_stroke,
                        1.0,
                    );
                    self.display_list.draw_text(
                        slot_rect,
                        label,
                        TextStyle::Caption.style_id(),
                        self.theme.text_primary,
                        TextAlign::Center,
                    );
                    let mut btn_a11y =
                        AccessibleNode::new(btn_id, AccessibleRole::Button, label, slot_rect);
                    btn_a11y.parent = Some(parent_a11y);
                    btn_a11y.enabled = enabled;
                    self.a11y_nodes.push(btn_a11y);
                    child_a11y.push(btn_id);
                }
                SettingsActionSlot::None => {}
            }
        }

        if let Some(info_badge) = badge {
            let badge_w = match info_badge.display_text() {
                None => 10.0,
                Some(ref txt) => {
                    let sz = self.text_measurer.measure_text(
                        txt,
                        TextStyle::Caption.style_id(),
                        f32::INFINITY,
                    );
                    (sz.width + 12.0).max(20.0)
                }
            };
            let badge_h = if info_badge.display_text().is_none() {
                10.0
            } else {
                20.0
            };
            let badge_rect = Rect::new(
                (right_x - badge_w).max(left_x),
                rect.y + (rect.height - badge_h).max(0.0) * 0.5,
                badge_w,
                badge_h,
            );
            right_x = badge_rect.x - 8.0;
            let badge_id = self.alloc_synthetic_node_id();
            self.paint_info_badge(badge_rect, info_badge);
            let mut badge_a11y = info_badge.to_accessible_node(badge_id, badge_rect);
            badge_a11y.parent = Some(parent_a11y);
            self.a11y_nodes.push(badge_a11y);
            child_a11y.push(badge_id);
        }

        let text_w = (right_x - left_x).max(0.0);
        let title_fg = if enabled {
            self.theme.text_primary
        } else {
            self.theme.text_disabled
        };
        if let Some(desc) = description {
            self.display_list.draw_text(
                Rect::new(left_x, rect.y + 8.0, text_w, 20.0),
                title,
                TextStyle::BodyStrong.style_id(),
                title_fg,
                TextAlign::Start,
            );
            self.display_list.draw_text(
                Rect::new(left_x, rect.y + 28.0, text_w, 18.0),
                desc,
                TextStyle::Caption.style_id(),
                self.theme.text_secondary,
                TextAlign::Start,
            );
        } else {
            self.display_list.draw_text(
                Rect::new(left_x, rect.y, text_w, rect.height),
                title,
                TextStyle::BodyStrong.style_id(),
                title_fg,
                TextAlign::Start,
            );
        }

        child_a11y
    }

    #[allow(clippy::too_many_lines)]
    pub(crate) fn emit_settings_expander(
        &mut self,
        node_id: NodeId,
        rect: Rect,
        expander: &SettingsExpander,
        key: Option<&str>,
    ) -> Vec<NodeId> {
        let exp_key = key.unwrap_or("settings_expander").to_owned();
        let radius = FluentCornerRadius::card();
        self.display_list
            .fill_rounded_rect(rect, radius, self.theme.card_bg);
        self.display_list
            .stroke_rounded_rect(rect, radius, self.theme.card_stroke, 1.0);

        let header_h = SETTINGS_EXPANDER_HEADER_HEIGHT.min(rect.height);
        let header_rect = Rect::new(rect.x, rect.y, rect.width, header_h);
        let header_node_id = self.alloc_synthetic_node_id();
        let header_order = self.next_extra_order();
        self.push_extra_interactive(
            InteractiveNode {
                id: header_node_id,
                rect: header_rect,
                clip: Some(rect),
                enabled: expander.is_enabled(),
                focusable: expander.is_enabled(),
                accepts_text: false,
                accepts_type_ahead: false,
                focus_trap: false,
                z_index: 1,
                order: header_order,
            },
            Some(format!("{exp_key}::header")),
        );

        let header_hovered = expander.is_enabled() && self.input_state.is_hovered(header_node_id);
        let header_focused = expander.is_enabled() && self.input_state.is_focused(header_node_id);
        if header_hovered {
            self.display_list
                .fill_rounded_rect(header_rect, radius, self.theme.control_fill_hover);
        }
        if header_focused {
            self.display_list.stroke_rounded_rect(
                header_rect.inset(Edges::all(1.0)),
                radius,
                self.theme.focus_ring,
                1.5,
            );
        }

        let content_rect = Rect::new(
            header_rect.x,
            header_rect.y,
            (header_rect.width - 28.0).max(0.0),
            header_rect.height,
        );
        let mut child_a11y = self.emit_settings_card_contents(
            node_id,
            content_rect,
            expander.icon_glyph.as_deref(),
            &expander.title,
            expander.description.as_deref(),
            &expander.header_action,
            expander.header_badge.as_ref(),
            expander.is_enabled(),
            false,
            Some(&exp_key),
        );

        // Expand/collapse chevron on trailing edge.
        let chev_rect = Rect::new(
            (header_rect.right() - 28.0).max(header_rect.x),
            header_rect.y,
            24.0,
            header_rect.height,
        );
        self.display_list.draw_text(
            chev_rect,
            if expander.is_expanded() { "▾" } else { "▸" },
            TextStyle::BodyStrong.style_id(),
            self.theme.text_secondary,
            TextAlign::Center,
        );

        let mut visible_item_rects = Vec::new();
        let visible = expander.visible_items();
        if !visible.is_empty() && rect.height > header_h + 4.0 {
            let body_clip = Rect::new(
                rect.x + 1.0,
                rect.y + header_h,
                (rect.width - 2.0).max(0.0),
                (rect.height - header_h - 1.0).max(0.0),
            );
            self.display_list.push_clip(body_clip);
            for (idx, card) in visible.iter().enumerate() {
                #[allow(clippy::cast_precision_loss)]
                let row_y = rect.y + header_h + (idx as f32) * SETTINGS_EXPANDER_ROW_HEIGHT;
                let row_rect = Rect::new(
                    rect.x + 12.0,
                    row_y,
                    (rect.width - 24.0).max(0.0),
                    SETTINGS_EXPANDER_ROW_HEIGHT,
                );
                self.display_list.draw_line(
                    Point::new(rect.x + 12.0, row_y),
                    Point::new(rect.right() - 12.0, row_y),
                    self.theme.card_stroke,
                    1.0,
                );

                let item_id = self.alloc_synthetic_node_id();
                let item_enabled = expander.is_enabled() && card.enabled;
                if card.clickable {
                    let item_order = self.next_extra_order();
                    self.push_extra_interactive(
                        InteractiveNode {
                            id: item_id,
                            rect: row_rect,
                            clip: Some(body_clip),
                            enabled: item_enabled,
                            focusable: item_enabled,
                            accepts_text: false,
                            accepts_type_ahead: false,
                            focus_trap: false,
                            z_index: 1,
                            order: item_order,
                        },
                        Some(format!("{exp_key}::item::{}", card.id)),
                    );
                    if item_enabled && self.input_state.is_hovered(item_id) {
                        self.display_list.fill_rounded_rect(
                            row_rect.inset(Edges::all(2.0)),
                            FluentCornerRadius::control(),
                            self.theme.control_fill_hover,
                        );
                    }
                }
                visible_item_rects.push((card.id.clone(), row_rect));

                let nested_children = self.emit_settings_card_contents(
                    item_id,
                    row_rect,
                    card.icon_glyph.as_deref(),
                    &card.title,
                    card.description.as_deref(),
                    &card.action,
                    card.badge.as_ref(),
                    item_enabled,
                    card.clickable,
                    None,
                );

                let mut item_a11y = card.to_accessible_node(item_id, row_rect);
                item_a11y.parent = Some(node_id);
                item_a11y.enabled = item_enabled;
                item_a11y.focused = item_enabled && self.input_state.is_focused(item_id);
                item_a11y.position_in_set = Some(idx + 1);
                item_a11y.size_of_set = Some(visible.len());
                item_a11y.children = nested_children;
                self.a11y_nodes.push(item_a11y);
                child_a11y.push(item_id);
            }
            self.display_list.pop_clip();
        }

        self.settings_expanders.push(SettingsExpanderMetrics {
            node_id,
            header_node_id,
            key: exp_key,
            rect,
            header_rect,
            expanded: expander.is_expanded(),
            visible_item_rects,
        });

        let mut root_a11y =
            AccessibleNode::new(node_id, AccessibleRole::Expander, &expander.title, rect);
        expander.uia_expand_collapse().apply_to_node(&mut root_a11y);
        root_a11y.focused = header_focused;
        root_a11y.value = expander.header_action.summary_text();
        root_a11y.children = child_a11y;
        self.a11y_nodes.push(root_a11y);
        vec![node_id]
    }

    #[allow(clippy::too_many_lines)]
    pub(crate) fn emit_slider(
        &mut self,
        node_id: NodeId,
        rect: Rect,
        state: &Slider,
        key: Option<&str>,
    ) -> Vec<NodeId> {
        let slider_key = key.unwrap_or("slider").to_owned();
        let hovered = state.enabled && self.input_state.is_hovered(node_id);
        let focused = state.enabled && self.input_state.is_focused(node_id);
        let value_text = format_range_value(state.value());

        // Header label & value readout.
        self.display_list.draw_text(
            Rect::new(rect.x, rect.y, (rect.width - 54.0).max(0.0), 18.0),
            &state.label,
            TextStyle::Caption.style_id(),
            if state.enabled {
                self.theme.text_primary
            } else {
                self.theme.text_disabled
            },
            TextAlign::Start,
        );
        self.display_list.draw_text(
            Rect::new((rect.right() - 52.0).max(rect.x), rect.y, 52.0, 18.0),
            &value_text,
            TextStyle::Caption.style_id(),
            self.theme.text_secondary,
            TextAlign::End,
        );

        let track_rect = match state.orientation {
            SliderOrientation::Horizontal => Rect::new(
                rect.x + 8.0,
                rect.y + 28.0,
                (rect.width - 16.0).max(8.0),
                6.0,
            ),
            SliderOrientation::Vertical => Rect::new(
                rect.x + (rect.width - 6.0).max(0.0) * 0.5,
                rect.y + 24.0,
                6.0,
                (rect.height - 32.0).max(8.0),
            ),
        };
        let track_radius = CornerRadius::uniform(3.0);
        self.display_list
            .fill_rounded_rect(track_rect, track_radius, self.theme.control_fill);

        let thumb_center = state.thumb_center(track_rect);
        let active_rect = match state.orientation {
            SliderOrientation::Horizontal => Rect::new(
                track_rect.x,
                track_rect.y,
                (thumb_center.x - track_rect.x).clamp(0.0, track_rect.width),
                track_rect.height,
            ),
            SliderOrientation::Vertical => Rect::new(
                track_rect.x,
                thumb_center.y,
                track_rect.width,
                (track_rect.bottom() - thumb_center.y).clamp(0.0, track_rect.height),
            ),
        };
        if active_rect.width > 0.0 && active_rect.height > 0.0 {
            self.display_list.fill_rounded_rect(
                active_rect,
                track_radius,
                if state.enabled {
                    self.theme.accent_fill
                } else {
                    self.theme.text_disabled
                },
            );
        }

        let outer_d = if hovered || state.is_dragging() {
            18.0
        } else {
            16.0
        };
        let outer_rect = Rect::new(
            thumb_center.x - outer_d * 0.5,
            thumb_center.y - outer_d * 0.5,
            outer_d,
            outer_d,
        );
        self.display_list.fill_rounded_rect(
            outer_rect,
            CornerRadius::uniform(outer_d * 0.5),
            self.theme.card_bg,
        );
        self.display_list.stroke_rounded_rect(
            outer_rect,
            CornerRadius::uniform(outer_d * 0.5),
            if focused {
                self.theme.focus_ring
            } else {
                self.theme.card_stroke
            },
            if focused { 2.0 } else { 1.0 },
        );
        let inner_d = if state.is_dragging() { 8.0 } else { 10.0 };
        let inner_rect = Rect::new(
            thumb_center.x - inner_d * 0.5,
            thumb_center.y - inner_d * 0.5,
            inner_d,
            inner_d,
        );
        self.display_list.fill_rounded_rect(
            inner_rect,
            CornerRadius::uniform(inner_d * 0.5),
            if state.enabled {
                self.theme.accent_fill
            } else {
                self.theme.text_disabled
            },
        );

        self.sliders.push(SliderMetrics {
            node_id,
            key: slider_key,
            rect,
            track_rect,
            thumb_center,
            min: state.min(),
            max: state.max(),
            value: state.value(),
            orientation: state.orientation,
        });

        let mut a11y = AccessibleNode::new(node_id, AccessibleRole::Slider, &state.label, rect);
        a11y.enabled = state.enabled;
        a11y.focused = focused;
        a11y.value = Some(value_text);
        state.uia_range().apply_to_node(&mut a11y);
        self.a11y_nodes.push(a11y);
        vec![node_id]
    }

    #[allow(clippy::too_many_lines)]
    pub(crate) fn emit_number_box(
        &mut self,
        node_id: NodeId,
        rect: Rect,
        state: &NumberBox,
        key: Option<&str>,
    ) -> Vec<NodeId> {
        let nb_key = key.unwrap_or("number_box").to_owned();
        let focused = state.enabled && self.input_state.is_focused(node_id);

        // Label row above input box.
        self.display_list.draw_text(
            Rect::new(rect.x, rect.y, rect.width, 18.0),
            &state.label,
            TextStyle::Caption.style_id(),
            if state.enabled {
                self.theme.text_primary
            } else {
                self.theme.text_disabled
            },
            TextAlign::Start,
        );

        let box_rect = Rect::new(
            rect.x,
            rect.y + 20.0,
            rect.width,
            (rect.height - 20.0).max(28.0),
        );
        let radius = FluentCornerRadius::control();
        self.display_list
            .fill_rounded_rect(box_rect, radius, self.theme.control_fill);
        self.display_list.stroke_rounded_rect(
            box_rect,
            radius,
            if focused {
                self.theme.focus_ring
            } else {
                self.theme.card_stroke
            },
            if focused { 1.5 } else { 1.0 },
        );

        let spin_w = 28.0_f32;
        let inc_rect = Rect::new(
            (box_rect.right() - spin_w).max(box_rect.x),
            box_rect.y + 2.0,
            spin_w - 2.0,
            (box_rect.height - 4.0).max(20.0),
        );
        let dec_rect = Rect::new(
            (inc_rect.x - spin_w).max(box_rect.x),
            box_rect.y + 2.0,
            spin_w - 2.0,
            (box_rect.height - 4.0).max(20.0),
        );

        let text_rect = Rect::new(
            box_rect.x + 10.0,
            box_rect.y,
            (dec_rect.x - box_rect.x - 14.0).max(0.0),
            box_rect.height,
        );
        self.display_list.draw_text(
            text_rect,
            state.text(),
            TextStyle::Body.style_id(),
            if state.enabled {
                self.theme.text_primary
            } else {
                self.theme.text_disabled
            },
            TextAlign::Start,
        );

        let dec_id = self.alloc_synthetic_node_id();
        let dec_order = self.next_extra_order();
        self.push_extra_interactive(
            InteractiveNode {
                id: dec_id,
                rect: dec_rect,
                clip: Some(box_rect),
                enabled: state.enabled,
                focusable: false,
                accepts_text: false,
                accepts_type_ahead: false,
                focus_trap: false,
                z_index: 2,
                order: dec_order,
            },
            Some(format!("{nb_key}::dec")),
        );
        let inc_id = self.alloc_synthetic_node_id();
        let inc_order = self.next_extra_order();
        self.push_extra_interactive(
            InteractiveNode {
                id: inc_id,
                rect: inc_rect,
                clip: Some(box_rect),
                enabled: state.enabled,
                focusable: false,
                accepts_text: false,
                accepts_type_ahead: false,
                focus_trap: false,
                z_index: 2,
                order: inc_order,
            },
            Some(format!("{nb_key}::inc")),
        );

        for (btn_id, btn_rect, glyph) in [(dec_id, dec_rect, "−"), (inc_id, inc_rect, "+")] {
            if state.enabled && self.input_state.is_hovered(btn_id) {
                self.display_list.fill_rounded_rect(
                    btn_rect,
                    FluentCornerRadius::control(),
                    self.theme.control_fill_hover,
                );
            }
            self.display_list.draw_text(
                btn_rect,
                glyph,
                TextStyle::BodyStrong.style_id(),
                if state.enabled {
                    self.theme.text_primary
                } else {
                    self.theme.text_disabled
                },
                TextAlign::Center,
            );
        }

        if focused {
            self.display_list.fill_rounded_rect(
                Rect::new(
                    box_rect.x + 2.0,
                    box_rect.bottom() - 2.0,
                    (box_rect.width - 4.0).max(0.0),
                    2.0,
                ),
                CornerRadius::uniform(1.0),
                self.theme.accent_fill,
            );
        }

        self.number_boxes.push(NumberBoxMetrics {
            node_id,
            key: nb_key,
            rect,
            dec_rect,
            inc_rect,
            value: state.value(),
            text: state.text().to_owned(),
        });

        let mut dec_a11y = AccessibleNode::new(
            dec_id,
            AccessibleRole::Button,
            format!("Decrease {}", state.label),
            dec_rect,
        );
        dec_a11y.parent = Some(node_id);
        dec_a11y.enabled = state.enabled;
        let mut inc_a11y = AccessibleNode::new(
            inc_id,
            AccessibleRole::Button,
            format!("Increase {}", state.label),
            inc_rect,
        );
        inc_a11y.parent = Some(node_id);
        inc_a11y.enabled = state.enabled;
        self.a11y_nodes.push(dec_a11y);
        self.a11y_nodes.push(inc_a11y);

        let mut root_a11y =
            AccessibleNode::new(node_id, AccessibleRole::SpinButton, &state.label, rect);
        root_a11y.enabled = state.enabled;
        root_a11y.focused = focused;
        root_a11y.value = Some(state.text().to_owned());
        state.uia_range().apply_to_node(&mut root_a11y);
        root_a11y.children = vec![dec_id, inc_id];
        self.a11y_nodes.push(root_a11y);
        vec![node_id]
    }

    pub(crate) fn emit_info_badge(
        &mut self,
        node_id: NodeId,
        rect: Rect,
        badge: &InfoBadge,
    ) -> Vec<NodeId> {
        self.paint_info_badge(rect, badge);
        self.a11y_nodes
            .push(badge.to_accessible_node(node_id, rect));
        vec![node_id]
    }

    fn paint_info_badge(&mut self, rect: Rect, badge: &InfoBadge) {
        let bg = badge.background_color(self.theme);
        let fg = badge.foreground_color(self.theme);
        let radius = CornerRadius::uniform((rect.height * 0.5).min(FluentCornerRadius::PILL));
        self.display_list.fill_rounded_rect(rect, radius, bg);
        if let Some(text) = badge.display_text() {
            self.display_list.draw_text(
                rect,
                &text,
                TextStyle::Caption.style_id(),
                fg,
                TextAlign::Center,
            );
        }
    }
}

fn format_range_value(value: f64) -> String {
    let rounded = (value * 1_000.0).round() / 1_000.0;
    let normalized = if rounded == 0.0 { 0.0 } else { rounded };
    format!("{normalized}")
}

/// A reorderable pinned setting entry displayed inside the Inspector pane.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PinnedSettingItem {
    /// Stable setting identifier.
    pub id: String,
    /// Human-readable setting title.
    pub title: String,
    /// Short live summary label.
    pub summary: String,
}

impl PinnedSettingItem {
    /// Creates a new [`PinnedSettingItem`].
    pub fn new(
        id: impl Into<String>,
        title: impl Into<String>,
        summary: impl Into<String>,
    ) -> Self {
        Self {
            id: id.into(),
            title: title.into(),
            summary: summary.into(),
        }
    }
}

/// Complete undoable snapshot captured by [`SettingsInspectorState`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SettingsSnapshot {
    /// Breadcrumb trail segments.
    pub breadcrumb_items: Vec<BreadcrumbItem>,
    /// Display expander open/closed state.
    pub display_expanded: bool,
    /// Inspector expander open/closed state.
    pub inspector_expanded: bool,
    /// Synchronized UI Scale percentage (`75.0..=200.0`).
    pub ui_scale: f64,
    /// Synchronized Base Font Size in points (`10.0..=24.0`).
    pub font_size: f64,
    /// Master/detail split pane ratio (`0.0..=1.0`).
    pub split_ratio: f32,
    /// Ordered list of pinned settings in the Inspector pane.
    pub pinned_items: Vec<PinnedSettingItem>,
}

/// Integrated interactive controller for the Fluent 2 **Settings & Inspector** shell page.
///
/// Unites [`BreadcrumbBar`], [`SplitPane`], [`SettingsCard`], [`SettingsExpander`],
/// synchronized [`Slider`] + [`NumberBox`] controls, live [`InfoBadge`] counters,
/// `Ctrl+Z`/`Ctrl+Y` [`UndoStack`] snapshots, and [`DragDropSession`] pinned-item
/// reordering into a single deterministic, `#![forbid(unsafe_code)]` controller.
#[derive(Debug)]
pub struct SettingsInspectorState {
    /// Interactive Windows 11 Explorer-style breadcrumb trail.
    pub breadcrumb: BreadcrumbBar,
    /// Master/detail resizable horizontal split pane.
    pub split_pane: SplitPane,
    /// Collapsible Display & Visuals settings group.
    pub display_expander: SettingsExpander,
    /// Collapsible Live Inspector telemetry group.
    pub inspector_expander: SettingsExpander,
    /// Synchronized UI Scale range slider (`75..=200`, step `5`).
    pub ui_scale_slider: Slider,
    /// Synchronized UI Scale spin number box (`75..=200`, small step `5`).
    pub ui_scale_box: NumberBox,
    /// Synchronized Base Font Size range slider (`10..=24`, step `1`).
    pub font_size_slider: Slider,
    /// Synchronized Base Font Size spin number box (`10..=24`, small step `1`).
    pub font_size_box: NumberBox,
    /// Ordered list of reorderable pinned settings in the Inspector pane.
    pub pinned_items: Vec<PinnedSettingItem>,
    /// Deterministic drag-and-drop session governing pinned item reorder & target rejection.
    pub drag_drop: DragDropSession,
    /// Command-pattern undo/redo history stack wired to `Ctrl+Z` / `Ctrl+Y`.
    pub undo_stack: UndoStack<SettingsSnapshot>,
    /// Latest human-readable drag-and-drop status message.
    pub last_drop_status: String,
    /// Whether the most recent drag-and-drop attempt was rejected by an invalid target.
    pub last_drop_rejected: bool,
    /// Latest human-readable undo/redo status message.
    pub last_undo_status: String,
    drag_before_snapshot: Option<SettingsSnapshot>,
    active_slider_drag: Option<&'static str>,
}

impl Default for SettingsInspectorState {
    fn default() -> Self {
        Self::new()
    }
}

impl SettingsInspectorState {
    /// Creates a new [`SettingsInspectorState`] populated with Windows 11 Settings &
    /// Inspector defaults.
    pub fn new() -> Self {
        let breadcrumb = BreadcrumbBar::from_segments([
            ("system", "System"),
            ("display", "Display"),
            ("scaling", "Scaling & Layout"),
        ])
        .with_label("Settings breadcrumb")
        .with_max_visible(4);

        let split_pane = SplitPane::new(SplitOrientation::Horizontal)
            .with_ratio(0.56)
            .with_min_sizes(260.0, 220.0)
            .with_keyboard_step(0.05);

        let display_expander = SettingsExpander::new("display_group", "Display & Visuals")
            .with_icon_glyph("🖥")
            .with_description("HDR, Night Light, and Fluent motion curves")
            .with_header_action(SettingsActionSlot::Summary(String::from("3 options")))
            .with_header_badge(
                InfoBadge::numeric(3).with_severity(InfoBadgeSeverity::Informational),
            )
            .with_animation_duration_ms(160.0)
            .with_items([
                SettingsCard::new("hdr", "HDR & Wide Color")
                    .with_icon_glyph("☀")
                    .with_description("High dynamic range output for supported panels")
                    .with_action_summary("Auto")
                    .with_clickable(true),
                SettingsCard::new("night_light", "Night Light")
                    .with_icon_glyph("🌙")
                    .with_description("Warmer evening display color temperature")
                    .with_action_summary("Scheduled")
                    .with_clickable(true),
                SettingsCard::new("motion", "Motion Smoothness")
                    .with_icon_glyph("✦")
                    .with_description("Deterministic Fluent 2 ease-out cubic curves")
                    .with_action_summary("60 Hz")
                    .with_clickable(true),
            ]);

        let inspector_expander =
            SettingsExpander::new("inspector_group", "Live Inspector Telemetry")
                .with_icon_glyph("◈")
                .with_description("Synchronized scene state, split ratio, and undo history")
                .with_header_action(SettingsActionSlot::Summary(String::from("Active")))
                .with_expanded(true)
                .with_animation_duration_ms(160.0);

        let ui_scale_slider = Slider::new(75.0, 200.0, 100.0)
            .with_step(5.0)
            .with_large_change(25.0)
            .with_label("UI Scale (%)");
        let ui_scale_box = NumberBox::new(75.0, 200.0, 100.0)
            .with_small_change(5.0)
            .with_large_change(25.0)
            .with_precision(0)
            .with_label("UI Scale (%)");

        let font_size_slider = Slider::new(10.0, 24.0, 14.0)
            .with_step(1.0)
            .with_large_change(4.0)
            .with_label("Base Font Size (pt)");
        let font_size_box = NumberBox::new(10.0, 24.0, 14.0)
            .with_small_change(1.0)
            .with_large_change(4.0)
            .with_precision(0)
            .with_label("Base Font Size (pt)");

        let pinned_items = vec![
            PinnedSettingItem::new("scale", "UI Scale", "100%"),
            PinnedSettingItem::new("font", "Base Font Size", "14 pt"),
            PinnedSettingItem::new("hdr", "HDR & Wide Color", "Auto"),
        ];

        Self {
            breadcrumb,
            split_pane,
            display_expander,
            inspector_expander,
            ui_scale_slider,
            ui_scale_box,
            font_size_slider,
            font_size_box,
            pinned_items,
            drag_drop: DragDropSession::new(),
            undo_stack: UndoStack::new(),
            last_drop_status: String::from("Drag a pinned setting to reorder"),
            last_drop_rejected: false,
            last_undo_status: String::from("No edits yet"),
            drag_before_snapshot: None,
            active_slider_drag: None,
        }
    }

    /// Captures a complete undoable [`SettingsSnapshot`] of the current controller state.
    pub fn snapshot(&self) -> SettingsSnapshot {
        SettingsSnapshot {
            breadcrumb_items: self.breadcrumb.items().to_vec(),
            display_expanded: self.display_expander.is_expanded(),
            inspector_expanded: self.inspector_expander.is_expanded(),
            ui_scale: self.ui_scale_slider.value(),
            font_size: self.font_size_slider.value(),
            split_ratio: self.split_pane.ratio(),
            pinned_items: self.pinned_items.clone(),
        }
    }

    /// Restores the controller state from `snap`, snapping expander animations cleanly.
    pub fn restore_snapshot(&mut self, snap: &SettingsSnapshot) {
        let label = self.breadcrumb.label.clone();
        let max_vis = self.breadcrumb.max_visible();
        self.breadcrumb = BreadcrumbBar::new(snap.breadcrumb_items.clone()).with_label(label);
        self.breadcrumb.set_max_visible(max_vis);

        let _ = self.display_expander.set_expanded(snap.display_expanded);
        let _ = self.display_expander.advance(1_000.0);
        let _ = self
            .inspector_expander
            .set_expanded(snap.inspector_expanded);
        let _ = self.inspector_expander.advance(1_000.0);

        let _ = self.ui_scale_slider.set_value(snap.ui_scale);
        let _ = self.ui_scale_box.set_value(snap.ui_scale);
        let _ = self.font_size_slider.set_value(snap.font_size);
        let _ = self.font_size_box.set_value(snap.font_size);
        let _ = self.split_pane.set_ratio(snap.split_ratio);
        self.pinned_items.clone_from(&snap.pinned_items);
        self.refresh_pinned_summaries();
    }

    /// Builds the live [`InfoBadge`] reflecting current undo stack depth.
    pub fn undo_badge(&self) -> InfoBadge {
        let depth = u32::try_from(self.undo_stack.undo_len()).unwrap_or(u32::MAX);
        let severity = match depth {
            0 => InfoBadgeSeverity::Informational,
            1..=3 => InfoBadgeSeverity::Attention,
            _ => InfoBadgeSeverity::Caution,
        };
        InfoBadge::numeric(depth)
            .with_severity(severity)
            .with_accessible_nouns("unsaved change", "unsaved changes")
    }

    /// Builds the live status [`InfoBadge`] reflecting active drag-drop rejection or ready state.
    pub fn status_badge(&self) -> InfoBadge {
        if self.last_drop_rejected {
            InfoBadge::icon("!")
                .with_severity(InfoBadgeSeverity::Critical)
                .with_accessible_label("Drop rejected by locked policy zone")
        } else if self.undo_stack.can_redo() {
            let redo_n = u32::try_from(self.undo_stack.redo_len()).unwrap_or(u32::MAX);
            InfoBadge::numeric(redo_n)
                .with_severity(InfoBadgeSeverity::Attention)
                .with_accessible_nouns("redo step", "redo steps")
        } else {
            InfoBadge::icon("✓")
                .with_severity(InfoBadgeSeverity::Success)
                .with_accessible_label("Settings synchronized")
        }
    }

    /// Builds the complete declarative Fluent 2 [`Widget`] tree for the **Settings & Inspector**
    /// page.
    #[allow(clippy::too_many_lines)]
    pub fn build_widget(&self) -> Widget {
        let current_section = self
            .breadcrumb
            .current_item()
            .map_or("System", |item| item.label.as_str());

        let profile_card =
            SettingsCard::new("display_profile", format!("Section: {current_section}"))
                .with_icon_glyph("⚙")
                .with_description("Active Windows 11 Settings path synchronized with BreadcrumbBar")
                .with_action_summary(format!("{}%", self.ui_scale_box.text()))
                .with_badge(self.undo_badge())
                .with_clickable(true);

        let split_pct = (self.split_pane.ratio() * 100.0).round();
        let telemetry_expander = self.inspector_expander.clone().with_items([
            SettingsCard::new("insp_path", "Breadcrumb Path")
                .with_description(self.breadcrumb.path_string(" > "))
                .with_action_summary(format!("{} levels", self.breadcrumb.items().len())),
            SettingsCard::new("insp_split", "SplitPane Ratio")
                .with_description("Draggable or keyboard-nudged master/detail divider")
                .with_action_summary(format!("{split_pct:.0}%")),
            SettingsCard::new("insp_undo", "Undo / Redo Stack")
                .with_description(&self.last_undo_status)
                .with_action_summary(format!(
                    "{} undo / {} redo",
                    self.undo_stack.undo_len(),
                    self.undo_stack.redo_len()
                )),
        ]);

        let mut pinned_widgets = vec![
            Widget::text("Pinned Settings (Drag to Reorder)", TextStyle::BodyStrong),
            Widget::text(&self.last_drop_status, TextStyle::Caption).tone(
                if self.last_drop_rejected {
                    TextTone::Danger
                } else {
                    TextTone::Secondary
                },
            ),
        ];
        for (idx, item) in self.pinned_items.iter().enumerate() {
            let slot_badge = InfoBadge::numeric(u32::try_from(idx + 1).unwrap_or(1))
                .with_severity(InfoBadgeSeverity::Informational)
                .with_accessible_label(format!("Slot {} {}", idx + 1, item.title));
            let card = SettingsCard::new(&item.id, &item.title)
                .with_icon_glyph("⋮⋮")
                .with_description("Drag onto another pinned slot to reorder")
                .with_action_summary(&item.summary)
                .with_badge(slot_badge)
                .with_clickable(true);
            pinned_widgets.push(
                Widget::settings_card(&card).key(format!("{KEY_SETTINGS_PINNED_PREFIX}{idx}")),
            );
        }

        let locked_card = SettingsCard::new("locked_policy", "Locked Policy Zone")
            .with_icon_glyph("🔒")
            .with_description("Enterprise-managed read-only zone (rejects drag-and-drop)")
            .with_action_summary("Read-only")
            .with_enabled(false);
        pinned_widgets.push(Widget::settings_card(&locked_card).key(KEY_SETTINGS_LOCKED_TARGET));

        let primary_pane = Widget::column(vec![
            Widget::settings_card(&profile_card).key(KEY_SETTINGS_PROFILE_CARD),
            Widget::settings_expander(&self.display_expander).key(KEY_SETTINGS_DISPLAY_EXPANDER),
            Widget::card(vec![
                Widget::text("Synchronized Numeric Controls", TextStyle::BodyStrong),
                Widget::row(vec![
                    Widget::slider(&self.ui_scale_slider)
                        .width(Length::Fill)
                        .key(KEY_SETTINGS_SCALE_SLIDER),
                    Widget::number_box(&self.ui_scale_box)
                        .width(Length::Fixed(164.0))
                        .key(KEY_SETTINGS_SCALE_NUMBER_BOX),
                ])
                .gap(FluentSpacing::MD)
                .cross_align(CrossAlign::Center),
                Widget::row(vec![
                    Widget::slider(&self.font_size_slider)
                        .width(Length::Fill)
                        .key(KEY_SETTINGS_FONT_SLIDER),
                    Widget::number_box(&self.font_size_box)
                        .width(Length::Fixed(164.0))
                        .key(KEY_SETTINGS_FONT_NUMBER_BOX),
                ])
                .gap(FluentSpacing::MD)
                .cross_align(CrossAlign::Center),
            ])
            .gap(FluentSpacing::SM),
        ])
        .gap(FluentSpacing::SM);

        let secondary_pane = Widget::column(vec![
            Widget::settings_expander(&telemetry_expander).key(KEY_SETTINGS_INSPECTOR_EXPANDER),
            Widget::card(pinned_widgets).gap(FluentSpacing::XS),
        ])
        .gap(FluentSpacing::SM);

        Widget::column(vec![
            Widget::card(vec![
                Widget::row(vec![
                    Widget::breadcrumb_bar(&self.breadcrumb)
                        .width(Length::Fill)
                        .key(KEY_SETTINGS_BREADCRUMB),
                    Widget::info_badge(&self.undo_badge()).key(KEY_SETTINGS_UNDO_BADGE),
                    Widget::info_badge(&self.status_badge()).key(KEY_SETTINGS_STATUS_BADGE),
                    Widget::button("Undo (Ctrl+Z)", ButtonVariant::Standard)
                        .enabled(self.undo_stack.can_undo())
                        .key(KEY_SETTINGS_UNDO_BTN),
                    Widget::button("Redo (Ctrl+Y)", ButtonVariant::Standard)
                        .enabled(self.undo_stack.can_redo())
                        .key(KEY_SETTINGS_REDO_BTN),
                ])
                .gap(FluentSpacing::SM)
                .cross_align(CrossAlign::Center),
            ])
            .padding(Edges::all(FluentSpacing::MD)),
            Widget::split_pane(&self.split_pane, primary_pane, secondary_pane)
                .height(Length::Fixed(560.0))
                .key(KEY_SETTINGS_SPLIT),
        ])
        .gap(FluentSpacing::MD)
    }

    /// Updates UI Scale (`Slider` + `NumberBox` in sync) and pushes an undoable snapshot.
    pub fn set_ui_scale(&mut self, value: f64) -> bool {
        self.commit_undoable("Adjust UI Scale", |this| {
            let _ = this.ui_scale_slider.set_value(value);
            let synced = this.ui_scale_slider.value();
            let _ = this.ui_scale_box.set_value(synced);
            this.refresh_pinned_summaries();
        })
    }

    /// Updates Base Font Size (`Slider` + `NumberBox` in sync) and pushes an undoable snapshot.
    pub fn set_font_size(&mut self, value: f64) -> bool {
        self.commit_undoable("Adjust Base Font Size", |this| {
            let _ = this.font_size_slider.set_value(value);
            let synced = this.font_size_slider.value();
            let _ = this.font_size_box.set_value(synced);
            this.refresh_pinned_summaries();
        })
    }

    /// Parses and commits text into the UI Scale [`NumberBox`], synchronizing the paired
    /// [`Slider`] and pushing an undoable snapshot when valid.
    pub fn commit_ui_scale_text(&mut self, input: &str) -> bool {
        let prev = self.ui_scale_box.value();
        if !self.ui_scale_box.parse_and_commit(input) {
            return false;
        }
        let next = self.ui_scale_box.value();
        // Restore temporarily so `set_ui_scale` captures the exact `before -> after` snapshot.
        let _ = self.ui_scale_box.set_value(prev);
        self.set_ui_scale(next)
    }

    /// Undoes the most recent settings mutation and restores the exact prior state.
    pub fn undo(&mut self) -> Option<String> {
        let mut snap = self.snapshot();
        let label = self.undo_stack.undo(&mut snap)?;
        self.restore_snapshot(&snap);
        self.last_undo_status = format!("Undid: {label}");
        Some(label)
    }

    /// Redoes the most recently undone settings mutation and restores its exact state.
    pub fn redo(&mut self) -> Option<String> {
        let mut snap = self.snapshot();
        let label = self.undo_stack.redo(&mut snap)?;
        self.restore_snapshot(&snap);
        self.last_undo_status = format!("Redid: {label}");
        Some(label)
    }

    /// Deterministically advances expander animations by `dt_ms` milliseconds.
    pub fn advance(&mut self, dt_ms: f32) -> bool {
        let before_d = self.display_expander.animation_progress();
        let after_d = self.display_expander.advance(dt_ms);
        let before_i = self.inspector_expander.animation_progress();
        let after_i = self.inspector_expander.advance(dt_ms);
        (after_d - before_d).abs() > f32::EPSILON || (after_i - before_i).abs() > f32::EPSILON
    }

    /// Handles widget activation actions emitted by [`BuiltScene`] clicks or `Enter`/`Space`.
    #[allow(clippy::too_many_lines)]
    pub fn handle_action(&mut self, action: &str) -> bool {
        if action == KEY_SETTINGS_UNDO_BTN {
            return self.undo().is_some();
        }
        if action == KEY_SETTINGS_REDO_BTN {
            return self.redo().is_some();
        }
        if action == format!("{KEY_SETTINGS_BREADCRUMB}::ellipsis") {
            let _ = self.breadcrumb.click_visible(1);
            return true;
        }
        if let Some(vis_str) = action.strip_prefix(&format!("{KEY_SETTINGS_BREADCRUMB}::item::"))
            && let Ok(vis_idx) = vis_str.parse::<usize>()
        {
            return self.commit_undoable("Navigate breadcrumb", |this| {
                let _ = this.breadcrumb.click_visible(vis_idx);
            });
        }
        if let Some(hid_id) = action.strip_prefix(&format!("{KEY_SETTINGS_BREADCRUMB}::hidden::")) {
            let target = hid_id.to_owned();
            return self.commit_undoable("Navigate hidden breadcrumb", |this| {
                let _ = this.breadcrumb.navigate_to_id(&target);
            });
        }
        if action == format!("{KEY_SETTINGS_DISPLAY_EXPANDER}::header") {
            return self.commit_undoable("Toggle Display & Visuals", |this| {
                let _ = this.display_expander.toggle();
                let _ = this.display_expander.advance(1_000.0);
            });
        }
        if action == format!("{KEY_SETTINGS_INSPECTOR_EXPANDER}::header") {
            return self.commit_undoable("Toggle Live Inspector", |this| {
                let _ = this.inspector_expander.toggle();
                let _ = this.inspector_expander.advance(1_000.0);
            });
        }
        if let Some(item_id) =
            action.strip_prefix(&format!("{KEY_SETTINGS_DISPLAY_EXPANDER}::item::"))
        {
            if let Some(card) = self
                .display_expander
                .items()
                .iter()
                .find(|c| c.id == item_id)
                .cloned()
                && self
                    .breadcrumb
                    .current_item()
                    .is_none_or(|cur| cur.id != card.id)
            {
                return self.commit_undoable(format!("Open {}", card.title), |this| {
                    this.breadcrumb
                        .push(BreadcrumbItem::new(card.id, card.title));
                });
            }
            return false;
        }
        if action == format!("{KEY_SETTINGS_SCALE_NUMBER_BOX}::inc") {
            return self.commit_undoable("Increase UI Scale", |this| {
                if this.ui_scale_box.increment() {
                    let _ = this.ui_scale_slider.set_value(this.ui_scale_box.value());
                    this.refresh_pinned_summaries();
                }
            });
        }
        if action == format!("{KEY_SETTINGS_SCALE_NUMBER_BOX}::dec") {
            return self.commit_undoable("Decrease UI Scale", |this| {
                if this.ui_scale_box.decrement() {
                    let _ = this.ui_scale_slider.set_value(this.ui_scale_box.value());
                    this.refresh_pinned_summaries();
                }
            });
        }
        if action == format!("{KEY_SETTINGS_FONT_NUMBER_BOX}::inc") {
            return self.commit_undoable("Increase Font Size", |this| {
                if this.font_size_box.increment() {
                    let _ = this.font_size_slider.set_value(this.font_size_box.value());
                    this.refresh_pinned_summaries();
                }
            });
        }
        if action == format!("{KEY_SETTINGS_FONT_NUMBER_BOX}::dec") {
            return self.commit_undoable("Decrease Font Size", |this| {
                if this.font_size_box.decrement() {
                    let _ = this.font_size_slider.set_value(this.font_size_box.value());
                    this.refresh_pinned_summaries();
                }
            });
        }
        false
    }

    /// Handles global keyboard shortcuts (`Ctrl+Z` undo, `Ctrl+Y` / `Ctrl+Shift+Z` redo,
    /// and `Escape` drag cancellation).
    pub fn handle_global_key(&mut self, event: KeyEvent) -> bool {
        match event {
            KeyEvent::Shortcut(KeyChord {
                modifiers: Modifiers::CTRL,
                key: KeyCode::Char('Z'),
            }) => self.undo().is_some(),
            KeyEvent::Shortcut(
                KeyChord {
                    modifiers: Modifiers::CTRL,
                    key: KeyCode::Char('Y'),
                }
                | KeyChord {
                    modifiers: Modifiers::CTRL_SHIFT,
                    key: KeyCode::Char('Z'),
                },
            ) => self.redo().is_some(),
            KeyEvent::Escape if self.drag_drop.handle_key(event) => {
                self.last_drop_status = String::from("Drag cancelled");
                self.last_drop_rejected = false;
                true
            }
            _ => false,
        }
    }

    /// Handles focused navigation key events (`Left`/`Right`/`Up`/`Down`/`PageUp`/`PageDown`/`Home`/`End`)
    /// for sliders, number boxes, the split pane divider, and breadcrumb bar.
    pub fn handle_navigation_key(
        &mut self,
        key: &str,
        event: KeyEvent,
        scene: Option<&BuiltScene>,
    ) -> bool {
        if key == KEY_SETTINGS_SCALE_SLIDER {
            return self.commit_undoable("Adjust UI Scale", |this| {
                if this.ui_scale_slider.handle_key(event) {
                    let _ = this.ui_scale_box.set_value(this.ui_scale_slider.value());
                    this.refresh_pinned_summaries();
                }
            });
        }
        if key == KEY_SETTINGS_SCALE_NUMBER_BOX {
            return self.commit_undoable("Adjust UI Scale", |this| {
                if this.ui_scale_box.handle_key(event) {
                    let _ = this.ui_scale_slider.set_value(this.ui_scale_box.value());
                    let synced = this.ui_scale_slider.value();
                    let _ = this.ui_scale_box.set_value(synced);
                    this.refresh_pinned_summaries();
                }
            });
        }
        if key == KEY_SETTINGS_FONT_SLIDER {
            return self.commit_undoable("Adjust Base Font Size", |this| {
                if this.font_size_slider.handle_key(event) {
                    let _ = this.font_size_box.set_value(this.font_size_slider.value());
                    this.refresh_pinned_summaries();
                }
            });
        }
        if key == KEY_SETTINGS_FONT_NUMBER_BOX {
            return self.commit_undoable("Adjust Base Font Size", |this| {
                if this.font_size_box.handle_key(event) {
                    let _ = this.font_size_slider.set_value(this.font_size_box.value());
                    let synced = this.font_size_slider.value();
                    let _ = this.font_size_box.set_value(synced);
                    this.refresh_pinned_summaries();
                }
            });
        }
        if key == format!("{KEY_SETTINGS_SPLIT}::divider") {
            let bounds = scene
                .and_then(|s| s.split_pane_by_key(KEY_SETTINGS_SPLIT))
                .map(|m| m.bounds);
            return self.commit_undoable("Resize SplitPane", |this| {
                if let Some(b) = bounds {
                    let _ = this.split_pane.handle_key_in_bounds(event, b);
                } else {
                    let _ = this.split_pane.handle_key(event);
                }
            });
        }
        if key.starts_with(KEY_SETTINGS_BREADCRUMB) {
            return self.commit_undoable("Navigate breadcrumb", |this| {
                let _ = this.breadcrumb.handle_key(event);
            });
        }
        false
    }

    /// Handles pointer events (`Down`, `Move`, `Up`, `Leave`) for interactive `SplitPane`
    /// divider dragging, `Slider` track scrubbing, and `DragDropSession` pinned-item reorder.
    #[allow(clippy::too_many_lines)]
    pub fn handle_pointer(&mut self, event: PointerEvent, scene: &BuiltScene) -> bool {
        // 1. SplitPane divider dragging.
        if let Some(split_m) = scene.split_pane_by_key(KEY_SETTINGS_SPLIT) {
            match event {
                PointerEvent::Down(pt) if split_m.divider_rect.contains(pt) => {
                    self.drag_before_snapshot = Some(self.snapshot());
                    if self.split_pane.handle_pointer(event, split_m.bounds) {
                        return true;
                    }
                }
                PointerEvent::Move(_) if self.split_pane.is_dragging() => {
                    return self.split_pane.handle_pointer(event, split_m.bounds);
                }
                PointerEvent::Up(_) | PointerEvent::Leave if self.split_pane.is_dragging() => {
                    let changed = self.split_pane.handle_pointer(event, split_m.bounds);
                    if let Some(before) = self.drag_before_snapshot.take() {
                        self.push_snapshot_diff("Resize SplitPane", before);
                    }
                    return changed;
                }
                _ => {}
            }
        }

        // 2. Slider pointer track scrubbing (UI Scale & Font Size).
        for (slider_key, is_scale) in [
            (KEY_SETTINGS_SCALE_SLIDER, true),
            (KEY_SETTINGS_FONT_SLIDER, false),
        ] {
            if let Some(sm) = scene.slider_by_key(slider_key) {
                let hit_band = Rect::new(
                    sm.track_rect.x - 8.0,
                    sm.track_rect.y - 10.0,
                    sm.track_rect.width + 16.0,
                    sm.track_rect.height + 20.0,
                );
                match event {
                    PointerEvent::Down(pt) if hit_band.contains(pt) => {
                        self.drag_before_snapshot = Some(self.snapshot());
                        self.active_slider_drag = Some(slider_key);
                        if is_scale {
                            let _ = self
                                .ui_scale_slider
                                .handle_pointer(PointerEvent::Down(pt), hit_band);
                            let _ = self.ui_scale_slider.scrub_to(pt, sm.track_rect);
                            let _ = self.ui_scale_box.set_value(self.ui_scale_slider.value());
                        } else {
                            let _ = self
                                .font_size_slider
                                .handle_pointer(PointerEvent::Down(pt), hit_band);
                            let _ = self.font_size_slider.scrub_to(pt, sm.track_rect);
                            let _ = self.font_size_box.set_value(self.font_size_slider.value());
                        }
                        self.refresh_pinned_summaries();
                        return true;
                    }
                    PointerEvent::Move(pt) if self.active_slider_drag == Some(slider_key) => {
                        if is_scale {
                            let _ = self.ui_scale_slider.scrub_to(pt, sm.track_rect);
                            let _ = self.ui_scale_box.set_value(self.ui_scale_slider.value());
                        } else {
                            let _ = self.font_size_slider.scrub_to(pt, sm.track_rect);
                            let _ = self.font_size_box.set_value(self.font_size_slider.value());
                        }
                        self.refresh_pinned_summaries();
                        return true;
                    }
                    PointerEvent::Up(pt) if self.active_slider_drag == Some(slider_key) => {
                        let label = if is_scale {
                            let _ = self.ui_scale_slider.scrub_to(pt, sm.track_rect);
                            let _ = self
                                .ui_scale_slider
                                .handle_pointer(PointerEvent::Up(pt), sm.track_rect);
                            let _ = self.ui_scale_box.set_value(self.ui_scale_slider.value());
                            "Scrub UI Scale"
                        } else {
                            let _ = self.font_size_slider.scrub_to(pt, sm.track_rect);
                            let _ = self
                                .font_size_slider
                                .handle_pointer(PointerEvent::Up(pt), sm.track_rect);
                            let _ = self.font_size_box.set_value(self.font_size_slider.value());
                            "Scrub Font Size"
                        };
                        self.active_slider_drag = None;
                        self.refresh_pinned_summaries();
                        if let Some(before) = self.drag_before_snapshot.take() {
                            self.push_snapshot_diff(label, before);
                        }
                        return true;
                    }
                    PointerEvent::Leave if self.active_slider_drag == Some(slider_key) => {
                        self.active_slider_drag = None;
                        self.drag_before_snapshot = None;
                        if is_scale {
                            let _ = self
                                .ui_scale_slider
                                .handle_pointer(PointerEvent::Leave, sm.track_rect);
                        } else {
                            let _ = self
                                .font_size_slider
                                .handle_pointer(PointerEvent::Leave, sm.track_rect);
                        }
                        return true;
                    }
                    _ => {}
                }
            }
        }

        // 3. DragDropSession for pinned settings reorder & invalid target rejection.
        self.handle_pinned_drag_drop(event, scene)
    }

    fn handle_pinned_drag_drop(&mut self, event: PointerEvent, scene: &BuiltScene) -> bool {
        match event {
            PointerEvent::Down(pt) => {
                for (idx, item) in self.pinned_items.iter().enumerate() {
                    let key = format!("{KEY_SETTINGS_PINNED_PREFIX}{idx}");
                    if let (Some(node_id), Some(rect)) =
                        (scene.node_by_key(&key), scene.rect_by_key(&key))
                        && rect.contains(pt)
                    {
                        self.drag_drop.begin_press(
                            Some(node_id),
                            pt,
                            DragPayload::Custom {
                                kind: String::from(PINNED_DRAG_MIME),
                                data: item.id.clone(),
                            },
                            &[DragEffect::Move],
                        );
                        return true;
                    }
                }
                false
            }
            PointerEvent::Move(pt)
                if matches!(
                    self.drag_drop.phase(),
                    DragPhase::PendingThreshold | DragPhase::Active
                ) =>
            {
                let phase = self.drag_drop.pointer_move(pt);
                if phase == DragPhase::Active {
                    let (target_node, is_valid_pinned) = self.hit_test_drop_target(pt, scene);
                    let _ = self.drag_drop.negotiate_target(target_node, |payload| {
                        if is_valid_pinned
                            && matches!(payload, DragPayload::Custom { kind, .. } if kind == PINNED_DRAG_MIME)
                        {
                            DragEffect::Move
                        } else {
                            DragEffect::None
                        }
                    });
                }
                true
            }
            PointerEvent::Up(pt)
                if matches!(
                    self.drag_drop.phase(),
                    DragPhase::PendingThreshold | DragPhase::Active
                ) =>
            {
                let was_active = self.drag_drop.is_active();
                let hovered_locked = scene
                    .rect_by_key(KEY_SETTINGS_LOCKED_TARGET)
                    .is_some_and(|r| r.contains(pt));
                if let Some(commit) = self.drag_drop.pointer_up(pt) {
                    if let DragPayload::Custom { data: src_id, .. } = &commit.payload
                        && let Some(target_key) = scene.key_for_node(commit.target)
                        && let Some(idx_str) = target_key.strip_prefix(KEY_SETTINGS_PINNED_PREFIX)
                        && let Ok(target_idx) = idx_str.parse::<usize>()
                    {
                        let src_id_owned = src_id.clone();
                        let moved = self.commit_undoable("Reorder pinned settings", |this| {
                            if let Some(src_idx) =
                                this.pinned_items.iter().position(|p| p.id == src_id_owned)
                                && target_idx < this.pinned_items.len()
                            {
                                let item = this.pinned_items.remove(src_idx);
                                this.pinned_items.insert(target_idx, item);
                            }
                        });
                        if moved {
                            let moved_title = self
                                .pinned_items
                                .get(target_idx)
                                .map_or("Item", |p| p.title.as_str());
                            self.last_drop_status =
                                format!("Moved '{moved_title}' to slot #{}", target_idx + 1);
                            self.last_drop_rejected = false;
                        }
                        return true;
                    }
                } else if was_active && hovered_locked {
                    self.last_drop_status = String::from("Drop rejected: Locked Policy Zone");
                    self.last_drop_rejected = true;
                    return true;
                }
                false
            }
            PointerEvent::Leave => self.drag_drop.cancel(),
            _ => false,
        }
    }

    fn hit_test_drop_target(&self, pt: Point, scene: &BuiltScene) -> (Option<NodeId>, bool) {
        for idx in 0..self.pinned_items.len() {
            let key = format!("{KEY_SETTINGS_PINNED_PREFIX}{idx}");
            if let (Some(node_id), Some(rect)) = (scene.node_by_key(&key), scene.rect_by_key(&key))
                && rect.contains(pt)
            {
                return (Some(node_id), true);
            }
        }
        if let (Some(node_id), Some(rect)) = (
            scene.node_by_key(KEY_SETTINGS_LOCKED_TARGET),
            scene.rect_by_key(KEY_SETTINGS_LOCKED_TARGET),
        ) && rect.contains(pt)
        {
            return (Some(node_id), false);
        }
        (None, false)
    }

    fn refresh_pinned_summaries(&mut self) {
        let scale_text = format!("{}%", self.ui_scale_box.text());
        let font_text = format!("{} pt", self.font_size_box.text());
        for item in &mut self.pinned_items {
            if item.id == "scale" {
                item.summary.clone_from(&scale_text);
            } else if item.id == "font" {
                item.summary.clone_from(&font_text);
            }
        }
    }

    fn commit_undoable(
        &mut self,
        label: impl Into<String>,
        mutate: impl FnOnce(&mut Self),
    ) -> bool {
        let before = self.snapshot();
        mutate(self);
        self.push_snapshot_diff(label, before)
    }

    fn push_snapshot_diff(&mut self, label: impl Into<String>, before: SettingsSnapshot) -> bool {
        let after = self.snapshot();
        if before == after {
            return false;
        }
        let label_str = label.into();
        let before_clone = before;
        let after_clone = after;
        self.undo_stack.push(FnUndoAction::new(
            label_str.clone(),
            move |snap: &mut SettingsSnapshot| *snap = after_clone.clone(),
            move |snap: &mut SettingsSnapshot| *snap = before_clone.clone(),
        ));
        self.last_undo_status = format!("Committed: {label_str}");
        true
    }
}
