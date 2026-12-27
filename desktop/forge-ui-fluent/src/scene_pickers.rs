//! Lowering, Fluent 2 display-list emission, hit-testing metrics, and UI Automation
//! snapshots for Phase 26B controls: [`CalendarDatePicker`], [`AutoSuggestBox`],
//! [`ColorPicker`], and vector [`DataChart`].

use forge_ui_core::{
    AccessibleNode, AccessibleRole, CornerRadius, Edges, InteractionMode, InteractiveNode,
    LayoutStyle, Length, LiveRegion, NodeId, Point, Rect, TextAlign,
};

use crate::auto_suggest::AutoSuggestBox;
use crate::chart::{ChartKind, ChartLayout, DataChart};
use crate::color_picker::{ColorPicker, HsvColor, RgbColor};
use crate::date_picker::{
    CALENDAR_GRID_COLS, CALENDAR_GRID_ROWS, CalendarDate, CalendarDatePicker,
};
use crate::scene::{
    COMBO_Z_POPUP, EmitContext, LowerContext, enabled_focusable, resolve_button_state,
};
use crate::theme::{FluentCornerRadius, TextStyle};
use crate::widget::ButtonVisualState;

const PICKER_TRIGGER_HEIGHT: f32 = 36.0;
const CALENDAR_POPUP_WIDTH: f32 = 266.0;
const CALENDAR_POPUP_HEADER_HEIGHT: f32 = 34.0;
const CALENDAR_POPUP_WEEKDAY_HEIGHT: f32 = 22.0;
const CALENDAR_CELL_SIZE: f32 = 34.0;
const SUGGEST_INPUT_HEIGHT: f32 = 36.0;
const SUGGEST_ITEM_HEIGHT: f32 = 32.0;
const COLOR_PICKER_BASE_HEIGHT: f32 = 252.0;
const COLOR_PICKER_ALPHA_EXTRA_HEIGHT: f32 = 28.0;
const CHART_DEFAULT_HEIGHT: f32 = 220.0;
const SPARKLINE_DEFAULT_HEIGHT: f32 = 42.0;

/// Layout and popup hit-testing metrics captured for a compiled
/// [`Widget::CalendarDatePicker`](crate::Widget::CalendarDatePicker).
#[derive(Debug, Clone, PartialEq)]
pub struct CalendarDatePickerMetrics {
    /// Layout node identifier of the picker trigger.
    pub node_id: NodeId,
    /// Registered stable key.
    pub key: String,
    /// Trigger button bounding rectangle in DIPs.
    pub trigger_rect: Rect,
    /// Popup calendar surface rectangle when open, or `None` when closed.
    pub popup_rect: Option<Rect>,
    /// Previous-month navigation button rectangle when open.
    pub prev_month_rect: Option<Rect>,
    /// Next-month navigation button rectangle when open.
    pub next_month_rect: Option<Rect>,
    /// Materialized `(CalendarDate, Rect)` pairs for all 42 calendar cells when open.
    pub day_cell_rects: Vec<(CalendarDate, Rect)>,
    /// Whether the popup calendar is currently open.
    pub open: bool,
    /// Selected date at frame build time, if any.
    pub selected_date: Option<CalendarDate>,
    /// Focused date at frame build time.
    pub focused_date: CalendarDate,
}

impl CalendarDatePickerMetrics {
    /// Hit-tests `point` against the open 6x7 day grid, returning the hit [`CalendarDate`].
    pub fn hit_test_day(&self, point: Point) -> Option<CalendarDate> {
        let popup = self.popup_rect?;
        if !popup.contains(point) {
            return None;
        }
        self.day_cell_rects
            .iter()
            .find(|(_, rect)| rect.contains(point))
            .map(|(date, _)| *date)
    }
}

/// Layout and dropdown hit-testing metrics captured for a compiled
/// [`Widget::AutoSuggestBox`](crate::Widget::AutoSuggestBox).
#[derive(Debug, Clone, PartialEq)]
pub struct AutoSuggestBoxMetrics {
    /// Layout node identifier of the search input box.
    pub node_id: NodeId,
    /// Registered stable key.
    pub key: String,
    /// Input box bounding rectangle in DIPs.
    pub input_rect: Rect,
    /// Clear (`X`) button bounding rectangle when the query is non-empty.
    pub clear_rect: Option<Rect>,
    /// Suggestion dropdown popup rectangle when open.
    pub popup_rect: Option<Rect>,
    /// Materialized `(visible_index, Rect)` pairs for ranked dropdown suggestions.
    pub suggestion_rects: Vec<(usize, Rect)>,
    /// Whether the suggestion popup is open.
    pub popup_open: bool,
    /// Number of visible suggestions rendered.
    pub visible_count: usize,
}

impl AutoSuggestBoxMetrics {
    /// Hit-tests `point` against the open suggestion popup, returning the visible suggestion index.
    pub fn hit_test_suggestion(&self, point: Point) -> Option<usize> {
        let popup = self.popup_rect?;
        if !popup.contains(point) {
            return None;
        }
        self.suggestion_rects
            .iter()
            .find(|(_, rect)| rect.contains(point))
            .map(|(idx, _)| *idx)
    }
}

/// Layout and interactive region metrics captured for a compiled
/// [`Widget::ColorPicker`](crate::Widget::ColorPicker).
#[derive(Debug, Clone, PartialEq)]
pub struct ColorPickerMetrics {
    /// Layout node identifier of the color picker container.
    pub node_id: NodeId,
    /// Registered stable key.
    pub key: String,
    /// Outer color picker card bounding rectangle in DIPs.
    pub rect: Rect,
    /// 2D Saturation/Value spectrum rectangle in DIPs.
    pub spectrum_rect: Rect,
    /// Horizontal Hue slider bar rectangle in DIPs.
    pub hue_rect: Rect,
    /// Optional horizontal Alpha slider bar rectangle when `show_alpha` is `true`.
    pub alpha_rect: Option<Rect>,
    /// Bounding rectangles of preset palette swatches in order.
    pub swatch_rects: Vec<Rect>,
    /// Active resolved [`RgbColor`].
    pub rgb: RgbColor,
    /// Live WCAG 2.1 contrast ratio against the picker's configured contrast background.
    pub contrast_ratio: f32,
}

/// Layout and vector plot metrics captured for a compiled
/// [`Widget::DataChart`](crate::Widget::DataChart).
#[derive(Debug, Clone, PartialEq)]
pub struct DataChartMetrics {
    /// Layout node identifier of the chart surface.
    pub node_id: NodeId,
    /// Registered stable key.
    pub key: String,
    /// Outer chart bounding rectangle in DIPs.
    pub rect: Rect,
    /// Computed deterministic [`ChartLayout`] (axes, ticks, plotted points/bars, hit testing).
    pub layout: ChartLayout,
    /// Rendered [`ChartKind`].
    pub kind: ChartKind,
    /// Number of data series in the chart.
    pub series_count: usize,
}

impl LowerContext<'_> {
    pub(crate) fn calendar_date_picker_layout_style(enabled: bool, width: Length) -> LayoutStyle {
        LayoutStyle::leaf()
            .with_width(width)
            .with_height(Length::Fixed(PICKER_TRIGGER_HEIGHT))
            .with_min_size(160.0, PICKER_TRIGGER_HEIGHT)
            .with_interaction(enabled_focusable(enabled))
    }

    pub(crate) fn auto_suggest_box_layout_style(enabled: bool, width: Length) -> LayoutStyle {
        LayoutStyle::leaf()
            .with_width(width)
            .with_height(Length::Fixed(SUGGEST_INPUT_HEIGHT))
            .with_min_size(160.0, SUGGEST_INPUT_HEIGHT)
            .with_interaction(if enabled {
                InteractionMode::TextInput
            } else {
                InteractionMode::Disabled
            })
    }

    pub(crate) fn color_picker_layout_style(state: &ColorPicker, width: Length) -> LayoutStyle {
        let height = COLOR_PICKER_BASE_HEIGHT
            + if state.show_alpha {
                COLOR_PICKER_ALPHA_EXTRA_HEIGHT
            } else {
                0.0
            };
        LayoutStyle::leaf()
            .with_width(width)
            .with_height(Length::Fixed(height))
            .with_min_size(240.0, height)
            .with_interaction(enabled_focusable(state.enabled))
    }

    pub(crate) fn data_chart_layout_style(
        chart: &DataChart,
        width: Length,
        height: Length,
    ) -> LayoutStyle {
        let default_h = if chart.kind == ChartKind::Sparkline {
            SPARKLINE_DEFAULT_HEIGHT
        } else {
            CHART_DEFAULT_HEIGHT
        };
        let resolved_height = match height {
            Length::Auto => Length::Fixed(default_h),
            other => other,
        };
        LayoutStyle::leaf()
            .with_width(width)
            .with_height(resolved_height)
            .with_min_size(
                if chart.kind == ChartKind::Sparkline {
                    80.0
                } else {
                    180.0
                },
                if chart.kind == ChartKind::Sparkline {
                    24.0
                } else {
                    120.0
                },
            )
            .with_interaction(InteractionMode::None)
    }
}

impl EmitContext<'_> {
    #[allow(clippy::too_many_lines)]
    pub(crate) fn emit_calendar_date_picker(
        &mut self,
        node_id: NodeId,
        rect: Rect,
        state: &CalendarDatePicker,
        key: Option<&str>,
    ) -> Vec<NodeId> {
        let picker_key = key.unwrap_or("calendar_date_picker").to_owned();
        let visual = resolve_button_state(state.enabled, node_id, self.input_state);
        let focused = state.enabled && self.input_state.is_focused(node_id);
        let radius = FluentCornerRadius::control();

        let fill = match visual {
            ButtonVisualState::Disabled => self.theme.control_fill_disabled,
            ButtonVisualState::Pressed => self.theme.control_fill_pressed,
            ButtonVisualState::Hovered => self.theme.control_fill_hover,
            ButtonVisualState::Normal => self.theme.control_fill,
        };
        self.display_list.fill_rounded_rect(rect, radius, fill);
        self.display_list.stroke_rounded_rect(
            rect,
            radius,
            if focused || state.open {
                self.theme.accent_fill
            } else {
                self.theme.control_stroke
            },
            if focused || state.open { 1.5 } else { 1.0 },
        );

        let display_text = state.display_value();
        let text_color = if !state.enabled {
            self.theme.text_disabled
        } else if state.selected_date.is_some() {
            self.theme.text_primary
        } else {
            self.theme.text_secondary
        };
        self.display_list.draw_text(
            Rect::new(
                rect.x + 12.0,
                rect.y + 6.0,
                (rect.width - 42.0).max(0.0),
                (rect.height - 12.0).max(0.0),
            ),
            &display_text,
            TextStyle::Body.style_id(),
            text_color,
            TextAlign::Start,
        );
        self.display_list.draw_text(
            Rect::new(
                (rect.right() - 28.0).max(rect.x),
                rect.y + 6.0,
                22.0_f32.min(rect.width),
                (rect.height - 12.0).max(0.0),
            ),
            if state.open { "^" } else { "v" },
            TextStyle::Caption.style_id(),
            if state.enabled {
                self.theme.text_secondary
            } else {
                self.theme.text_disabled
            },
            TextAlign::Center,
        );

        let uia = state.uia_metadata();
        let mut child_a11y = Vec::new();
        let mut popup_rect = None;
        let mut prev_month_rect = None;
        let mut next_month_rect = None;
        let mut day_cell_rects = Vec::new();

        if state.open {
            let popup_w = CALENDAR_POPUP_WIDTH.max(rect.width.min(308.0));
            #[allow(clippy::cast_precision_loss)]
            let grid_h = (CALENDAR_GRID_ROWS as f32) * CALENDAR_CELL_SIZE;
            let popup_h =
                12.0 + CALENDAR_POPUP_HEADER_HEIGHT + CALENDAR_POPUP_WEEKDAY_HEIGHT + grid_h + 8.0;

            let popup_x = rect
                .x
                .clamp(4.0, (self.viewport.width - popup_w - 4.0).max(4.0));
            let below_y = rect.bottom() + 4.0;
            let popup_y = if below_y + popup_h <= self.viewport.height - 4.0 {
                below_y
            } else {
                (rect.top() - popup_h - 4.0).max(4.0)
            };
            let p_rect = Rect::new(popup_x, popup_y, popup_w, popup_h);
            popup_rect = Some(p_rect);

            let card_radius = FluentCornerRadius::card();
            self.popup_commands
                .fill_rounded_rect(p_rect, card_radius, self.theme.card_bg);
            self.popup_commands.stroke_rounded_rect(
                p_rect,
                card_radius,
                self.theme.card_stroke,
                1.0,
            );
            self.popup_commands.push_clip(p_rect);

            // Month navigation header.
            let hdr_y = p_rect.y + 8.0;
            let prev_r = Rect::new(p_rect.x + 8.0, hdr_y, 28.0, 26.0);
            let next_r = Rect::new(p_rect.right() - 36.0, hdr_y, 28.0, 26.0);
            let title_r = Rect::new(
                prev_r.right() + 4.0,
                hdr_y,
                (next_r.left() - prev_r.right() - 8.0).max(0.0),
                26.0,
            );
            prev_month_rect = Some(prev_r);
            next_month_rect = Some(next_r);

            for (btn_rect, symbol, suffix, a11y_label) in [
                (prev_r, "<", "prev_month", "Previous Month"),
                (next_r, ">", "next_month", "Next Month"),
            ] {
                let btn_id = self.alloc_synthetic_node_id();
                let order = self.next_extra_order();
                self.push_extra_interactive(
                    InteractiveNode {
                        id: btn_id,
                        rect: btn_rect,
                        clip: Some(p_rect),
                        enabled: state.enabled,
                        focusable: true,
                        accepts_text: false,
                        accepts_type_ahead: false,
                        focus_trap: false,
                        z_index: COMBO_Z_POPUP + 1,
                        order,
                    },
                    Some(format!("{picker_key}::{suffix}")),
                );
                self.popup_commands
                    .fill_rounded_rect(btn_rect, radius, self.theme.control_fill);
                self.popup_commands.stroke_rounded_rect(
                    btn_rect,
                    radius,
                    self.theme.control_stroke,
                    1.0,
                );
                self.popup_commands.draw_text(
                    btn_rect,
                    symbol,
                    TextStyle::BodyStrong.style_id(),
                    self.theme.text_primary,
                    TextAlign::Center,
                );
                let mut btn_node =
                    AccessibleNode::new(btn_id, AccessibleRole::Button, a11y_label, btn_rect);
                btn_node.parent = Some(node_id);
                btn_node.enabled = state.enabled;
                self.a11y_nodes.push(btn_node);
                child_a11y.push(btn_id);
            }

            self.popup_commands.draw_text(
                title_r,
                &uia.visible_month_label,
                TextStyle::BodyStrong.style_id(),
                self.theme.text_primary,
                TextAlign::Center,
            );

            // Weekday header row.
            let grid_x = p_rect.x + 8.0;
            let grid_w = (p_rect.width - 16.0).max(7.0);
            #[allow(clippy::cast_precision_loss)]
            let cell_w = grid_w / (CALENDAR_GRID_COLS as f32);
            let wk_y = hdr_y + CALENDAR_POPUP_HEADER_HEIGHT;
            for (col, weekday) in state.first_day_of_week.header_order().iter().enumerate() {
                #[allow(clippy::cast_precision_loss)]
                let cx = grid_x + (col as f32) * cell_w;
                self.popup_commands.draw_text(
                    Rect::new(cx, wk_y, cell_w, CALENDAR_POPUP_WEEKDAY_HEIGHT),
                    weekday.short_name(),
                    TextStyle::Caption.style_id(),
                    self.theme.text_secondary,
                    TextAlign::Center,
                );
            }

            // 6x7 day cells.
            let grid_y = wk_y + CALENDAR_POPUP_WEEKDAY_HEIGHT;
            let cells = state.calendar_grid();
            day_cell_rects.reserve(cells.len());

            for cell in cells {
                #[allow(clippy::cast_precision_loss)]
                let cx = grid_x + (cell.col as f32) * cell_w + 1.0;
                #[allow(clippy::cast_precision_loss)]
                let cy = grid_y + (cell.row as f32) * CALENDAR_CELL_SIZE + 1.0;
                let cell_rect = Rect::new(
                    cx,
                    cy,
                    (cell_w - 2.0).max(4.0),
                    (CALENDAR_CELL_SIZE - 2.0).max(4.0),
                );
                day_cell_rects.push((cell.date, cell_rect));

                let cell_id = self.alloc_synthetic_node_id();
                let order = self.next_extra_order();
                self.push_extra_interactive(
                    InteractiveNode {
                        id: cell_id,
                        rect: cell_rect,
                        clip: Some(p_rect),
                        enabled: !cell.is_disabled,
                        focusable: !cell.is_disabled,
                        accepts_text: false,
                        accepts_type_ahead: false,
                        focus_trap: false,
                        z_index: COMBO_Z_POPUP + 1,
                        order,
                    },
                    Some(format!("{picker_key}::day::{}", cell.date.format_iso())),
                );

                let cell_radius = CornerRadius::uniform((cell_rect.height * 0.5).min(16.0));
                if cell.is_selected {
                    self.popup_commands.fill_rounded_rect(
                        cell_rect,
                        cell_radius,
                        self.theme.accent_fill,
                    );
                } else if cell.is_focused {
                    self.popup_commands.fill_rounded_rect(
                        cell_rect,
                        cell_radius,
                        self.theme.control_fill_hover,
                    );
                }
                if cell.is_focused {
                    self.popup_commands.stroke_rounded_rect(
                        cell_rect,
                        cell_radius,
                        self.theme.focus_ring,
                        1.5,
                    );
                }

                let fg = if cell.is_selected {
                    self.theme.text_on_accent
                } else if cell.is_disabled {
                    self.theme.text_disabled
                } else if cell.in_current_month {
                    self.theme.text_primary
                } else {
                    self.theme.text_secondary
                };
                self.popup_commands.draw_text(
                    cell_rect,
                    format!("{}", cell.date.day),
                    if cell.is_selected {
                        TextStyle::BodyStrong.style_id()
                    } else {
                        TextStyle::Caption.style_id()
                    },
                    fg,
                    TextAlign::Center,
                );

                let mut cell_node = AccessibleNode::new(
                    cell_id,
                    AccessibleRole::Button,
                    cell.date.format_iso(),
                    cell_rect,
                );
                cell_node.parent = Some(node_id);
                cell_node.enabled = !cell.is_disabled;
                cell_node.selected = Some(cell.is_selected);
                cell_node.focused = cell.is_focused;
                cell_node.row_index = Some(cell.row + 1);
                cell_node.col_index = Some(cell.col + 1);
                self.a11y_nodes.push(cell_node);
                child_a11y.push(cell_id);
            }

            self.popup_commands.pop_clip();
        }

        let name = if uia.name.trim().is_empty() {
            String::from("Calendar Date Picker")
        } else {
            uia.name
        };
        let mut picker_node = AccessibleNode::new(node_id, AccessibleRole::ComboBox, name, rect);
        picker_node.value = Some(uia.value);
        picker_node.expanded = Some(uia.expanded);
        picker_node.enabled = state.enabled;
        picker_node.focused = focused;
        picker_node.help_text = Some(uia.visible_month_label);
        picker_node.children = child_a11y;
        self.a11y_nodes.push(picker_node);

        self.date_pickers.push(CalendarDatePickerMetrics {
            node_id,
            key: picker_key,
            trigger_rect: rect,
            popup_rect,
            prev_month_rect,
            next_month_rect,
            day_cell_rects,
            open: state.open,
            selected_date: state.selected_date,
            focused_date: state.focused_date,
        });

        vec![node_id]
    }

    #[allow(clippy::too_many_lines)]
    pub(crate) fn emit_auto_suggest_box(
        &mut self,
        node_id: NodeId,
        rect: Rect,
        state: &AutoSuggestBox,
        key: Option<&str>,
    ) -> Vec<NodeId> {
        let box_key = key.unwrap_or("auto_suggest_box").to_owned();
        let focused = state.enabled && self.input_state.is_focused(node_id);
        let hovered = state.enabled && self.input_state.is_hovered(node_id);
        let radius = FluentCornerRadius::control();

        let fill = if !state.enabled {
            self.theme.control_fill_disabled
        } else if focused {
            self.theme.card_bg
        } else if hovered {
            self.theme.control_fill_hover
        } else {
            self.theme.control_fill
        };
        self.display_list.fill_rounded_rect(rect, radius, fill);
        self.display_list.stroke_rounded_rect(
            rect,
            radius,
            if focused || state.popup_open {
                self.theme.accent_fill
            } else {
                self.theme.control_stroke
            },
            if focused || state.popup_open {
                1.5
            } else {
                1.0
            },
        );

        let mut child_a11y = Vec::new();
        let mut clear_rect = None;

        // Optional clear button when query is non-empty.
        let right_reserve = if !state.query.is_empty() && state.enabled && rect.width >= 60.0 {
            let clr_r = Rect::new(
                rect.right() - 32.0,
                rect.y + 4.0,
                28.0,
                (rect.height - 8.0).max(16.0),
            );
            clear_rect = Some(clr_r);
            let clr_id = self.alloc_synthetic_node_id();
            let order = self.next_extra_order();
            self.push_extra_interactive(
                InteractiveNode {
                    id: clr_id,
                    rect: clr_r,
                    clip: Some(rect),
                    enabled: state.enabled,
                    focusable: true,
                    accepts_text: false,
                    accepts_type_ahead: false,
                    focus_trap: false,
                    z_index: 2,
                    order,
                },
                Some(format!("{box_key}::clear")),
            );
            self.display_list.draw_text(
                clr_r,
                "x",
                TextStyle::Caption.style_id(),
                self.theme.text_secondary,
                TextAlign::Center,
            );
            let mut clr_node =
                AccessibleNode::new(clr_id, AccessibleRole::Button, "Clear query", clr_r);
            clr_node.parent = Some(node_id);
            clr_node.enabled = state.enabled;
            self.a11y_nodes.push(clr_node);
            child_a11y.push(clr_id);
            36.0
        } else {
            12.0
        };

        let display_text = if state.query.is_empty() {
            state.placeholder.as_str()
        } else {
            state.query.as_str()
        };
        let fg = if !state.enabled {
            self.theme.text_disabled
        } else if state.query.is_empty() {
            self.theme.text_secondary
        } else {
            self.theme.text_primary
        };
        self.display_list.draw_text(
            Rect::new(
                rect.x + 12.0,
                rect.y + 6.0,
                (rect.width - 12.0 - right_reserve).max(0.0),
                (rect.height - 12.0).max(0.0),
            ),
            display_text,
            TextStyle::Body.style_id(),
            fg,
            TextAlign::Start,
        );

        let visible = state.visible_suggestions();
        let uia = state.uia_metadata();
        let mut popup_rect = None;
        let mut suggestion_rects = Vec::new();

        if state.popup_open {
            let row_count = visible.len().max(1);
            #[allow(clippy::cast_precision_loss)]
            let popup_h = (row_count as f32) * SUGGEST_ITEM_HEIGHT + 8.0;
            let below_y = rect.bottom() + 4.0;
            let popup_y = if below_y + popup_h <= self.viewport.height - 4.0 {
                below_y
            } else {
                (rect.top() - popup_h - 4.0).max(4.0)
            };
            let p_rect = Rect::new(rect.x, popup_y, rect.width, popup_h);
            popup_rect = Some(p_rect);

            let card_radius = FluentCornerRadius::card();
            self.popup_commands
                .fill_rounded_rect(p_rect, card_radius, self.theme.card_bg);
            self.popup_commands.stroke_rounded_rect(
                p_rect,
                card_radius,
                self.theme.card_stroke,
                1.0,
            );
            self.popup_commands.push_clip(p_rect);

            if visible.is_empty() {
                self.popup_commands.draw_text(
                    Rect::new(
                        p_rect.x + 12.0,
                        p_rect.y + 4.0,
                        (p_rect.width - 24.0).max(0.0),
                        SUGGEST_ITEM_HEIGHT,
                    ),
                    "No suggestions",
                    TextStyle::Caption.style_id(),
                    self.theme.text_secondary,
                    TextAlign::Start,
                );
            } else {
                for (idx, item) in visible.iter().enumerate() {
                    #[allow(clippy::cast_precision_loss)]
                    let item_y = p_rect.y + 4.0 + (idx as f32) * SUGGEST_ITEM_HEIGHT;
                    let item_rect = Rect::new(
                        p_rect.x + 4.0,
                        item_y,
                        (p_rect.width - 8.0).max(4.0),
                        SUGGEST_ITEM_HEIGHT,
                    );
                    suggestion_rects.push((idx, item_rect));

                    let is_active = state.highlighted_index == Some(idx);
                    if is_active {
                        self.popup_commands.fill_rounded_rect(
                            item_rect,
                            radius,
                            self.theme.accent_fill.with_alpha(0.18),
                        );
                        self.popup_commands.fill_rounded_rect(
                            Rect::new(
                                item_rect.x + 2.0,
                                item_rect.y + 6.0,
                                3.0,
                                (item_rect.height - 12.0).max(4.0),
                            ),
                            CornerRadius::uniform(1.5),
                            self.theme.accent_fill,
                        );
                    }
                    self.popup_commands.draw_text(
                        Rect::new(
                            item_rect.x + 12.0,
                            item_rect.y + 5.0,
                            (item_rect.width - 20.0).max(0.0),
                            (item_rect.height - 10.0).max(0.0),
                        ),
                        &item.text,
                        if is_active {
                            TextStyle::BodyStrong.style_id()
                        } else {
                            TextStyle::Body.style_id()
                        },
                        self.theme.text_primary,
                        TextAlign::Start,
                    );

                    let item_id = self.alloc_synthetic_node_id();
                    let order = self.next_extra_order();
                    self.push_extra_interactive(
                        InteractiveNode {
                            id: item_id,
                            rect: item_rect,
                            clip: Some(p_rect),
                            enabled: state.enabled,
                            focusable: false,
                            accepts_text: false,
                            accepts_type_ahead: false,
                            focus_trap: false,
                            z_index: COMBO_Z_POPUP + 1,
                            order,
                        },
                        Some(format!("{box_key}::suggestion::{idx}")),
                    );
                    let mut item_node = AccessibleNode::new(
                        item_id,
                        AccessibleRole::ListItem,
                        &item.text,
                        item_rect,
                    );
                    item_node.parent = Some(node_id);
                    item_node.enabled = state.enabled;
                    item_node.selected = Some(is_active);
                    item_node.position_in_set = Some(idx + 1);
                    item_node.size_of_set = Some(visible.len());
                    self.a11y_nodes.push(item_node);
                    child_a11y.push(item_id);
                }
            }
            self.popup_commands.pop_clip();
        }

        // Live-region Status child announcing suggestion count to assistive technologies.
        let status_id = self.alloc_synthetic_node_id();
        let mut status_node = AccessibleNode::new(
            status_id,
            AccessibleRole::Status,
            format!("{} suggestions", uia.name),
            rect,
        );
        status_node.parent = Some(node_id);
        status_node.value = Some(uia.announcement.clone());
        status_node.live_region = LiveRegion::Polite;
        self.a11y_nodes.push(status_node);
        child_a11y.push(status_id);

        let name = if uia.name.trim().is_empty() {
            String::from("Auto Suggest Box")
        } else {
            uia.name
        };
        let mut combo_node = AccessibleNode::new(node_id, AccessibleRole::ComboBox, name, rect);
        combo_node.value = Some(uia.value);
        combo_node.expanded = Some(uia.expanded);
        combo_node.enabled = state.enabled;
        combo_node.focused = focused;
        combo_node.help_text = Some(uia.announcement);
        combo_node.children = child_a11y;
        self.a11y_nodes.push(combo_node);

        self.auto_suggest_boxes.push(AutoSuggestBoxMetrics {
            node_id,
            key: box_key,
            input_rect: rect,
            clear_rect,
            popup_rect,
            suggestion_rects,
            popup_open: state.popup_open,
            visible_count: visible.len(),
        });

        vec![node_id]
    }

    #[allow(clippy::too_many_lines)]
    pub(crate) fn emit_color_picker(
        &mut self,
        node_id: NodeId,
        rect: Rect,
        state: &ColorPicker,
        key: Option<&str>,
    ) -> Vec<NodeId> {
        let picker_key = key.unwrap_or("color_picker").to_owned();
        let card_radius = FluentCornerRadius::card();
        let ctrl_radius = FluentCornerRadius::control();

        self.display_list
            .fill_rounded_rect(rect, card_radius, self.theme.card_bg);
        self.display_list.stroke_rounded_rect(
            rect,
            card_radius,
            if self.input_state.is_focused(node_id) {
                self.theme.accent_fill
            } else {
                self.theme.card_stroke
            },
            1.0,
        );

        let inner = rect.inset(Edges::all(12.0));
        let hsv = state.hsv();
        let rgb = state.rgb();
        let contrast = state.contrast_report();

        // 2D Saturation / Value spectrum grid (8x6 deterministic color tiles).
        let spectrum_h = 112.0_f32.min((inner.height * 0.45).max(32.0));
        let spectrum_rect = Rect::new(inner.x, inner.y, inner.width.max(16.0), spectrum_h);
        self.display_list.push_clip(spectrum_rect);
        let cols = 8_usize;
        let rows = 6_usize;
        #[allow(clippy::cast_precision_loss)]
        let tile_w = spectrum_rect.width / (cols as f32);
        #[allow(clippy::cast_precision_loss)]
        let tile_h = spectrum_rect.height / (rows as f32);
        for row in 0..rows {
            #[allow(clippy::cast_precision_loss)]
            let v = 1.0 - (row as f32) / ((rows - 1) as f32);
            for col in 0..cols {
                #[allow(clippy::cast_precision_loss)]
                let s = (col as f32) / ((cols - 1) as f32);
                let cell_color = HsvColor::new(hsv.h, s, v, 1.0).to_core_color();
                #[allow(clippy::cast_precision_loss)]
                let cell_r = Rect::new(
                    spectrum_rect.x + (col as f32) * tile_w,
                    spectrum_rect.y + (row as f32) * tile_h,
                    tile_w + 0.5,
                    tile_h + 0.5,
                );
                self.display_list
                    .fill_rounded_rect(cell_r, CornerRadius::ZERO, cell_color);
            }
        }
        // Crosshair marker at (s, 1 - v).
        let cross_x = spectrum_rect.x + hsv.s * spectrum_rect.width;
        let cross_y = spectrum_rect.y + (1.0 - hsv.v) * spectrum_rect.height;
        let marker_r = Rect::new(cross_x - 5.0, cross_y - 5.0, 10.0, 10.0);
        self.display_list.fill_rounded_rect(
            marker_r,
            CornerRadius::uniform(5.0),
            rgb.to_core_color(),
        );
        self.display_list.stroke_rounded_rect(
            marker_r,
            CornerRadius::uniform(5.0),
            self.theme.focus_ring,
            2.0,
        );
        self.display_list.pop_clip();
        self.display_list.stroke_rounded_rect(
            spectrum_rect,
            ctrl_radius,
            self.theme.control_stroke,
            1.0,
        );

        // Hue slider bar (12 spectral segments).
        let hue_y = spectrum_rect.bottom() + 10.0;
        let hue_rect = Rect::new(inner.x, hue_y, inner.width.max(16.0), 16.0);
        self.display_list.push_clip(hue_rect);
        let hue_stops = 12_usize;
        #[allow(clippy::cast_precision_loss)]
        let stop_w = hue_rect.width / (hue_stops as f32);
        for i in 0..hue_stops {
            #[allow(clippy::cast_precision_loss)]
            let stop_h = ((i as f32) / (hue_stops as f32)) * 360.0;
            #[allow(clippy::cast_precision_loss)]
            let seg = Rect::new(
                hue_rect.x + (i as f32) * stop_w,
                hue_rect.y,
                stop_w + 0.5,
                hue_rect.height,
            );
            self.display_list.fill_rounded_rect(
                seg,
                CornerRadius::ZERO,
                HsvColor::new(stop_h, 1.0, 1.0, 1.0).to_core_color(),
            );
        }
        let hue_thumb_x = (hue_rect.x + (hsv.h / 360.0) * hue_rect.width - 4.0).clamp(
            hue_rect.left(),
            (hue_rect.right() - 8.0).max(hue_rect.left()),
        );
        self.display_list.fill_rounded_rect(
            Rect::new(hue_thumb_x, hue_rect.y, 8.0, hue_rect.height),
            CornerRadius::uniform(3.0),
            self.theme.card_bg,
        );
        self.display_list.stroke_rounded_rect(
            Rect::new(hue_thumb_x, hue_rect.y, 8.0, hue_rect.height),
            CornerRadius::uniform(3.0),
            self.theme.focus_ring,
            1.5,
        );
        self.display_list.pop_clip();
        self.display_list.stroke_rounded_rect(
            hue_rect,
            CornerRadius::uniform(4.0),
            self.theme.control_stroke,
            1.0,
        );

        let mut cursor_y = hue_rect.bottom() + 10.0;
        let alpha_rect = if state.show_alpha {
            let a_rect = Rect::new(inner.x, cursor_y, inner.width.max(16.0), 16.0);
            self.display_list.fill_rounded_rect(
                a_rect,
                CornerRadius::uniform(4.0),
                self.theme.progress_track,
            );
            self.display_list.fill_rounded_rect(
                Rect::new(
                    a_rect.x,
                    a_rect.y,
                    (a_rect.width * hsv.a).max(1.0),
                    a_rect.height,
                ),
                CornerRadius::uniform(4.0),
                rgb.to_core_color(),
            );
            self.display_list.stroke_rounded_rect(
                a_rect,
                CornerRadius::uniform(4.0),
                self.theme.control_stroke,
                1.0,
            );
            cursor_y = a_rect.bottom() + 10.0;
            Some(a_rect)
        } else {
            None
        };

        // Preview swatch + Hex value + WCAG 2.1 contrast badge row.
        let info_h = 30.0;
        let preview_rect = Rect::new(inner.x, cursor_y, 34.0, info_h);
        self.display_list
            .fill_rounded_rect(preview_rect, ctrl_radius, rgb.to_core_color());
        self.display_list.stroke_rounded_rect(
            preview_rect,
            ctrl_radius,
            self.theme.control_stroke,
            1.0,
        );

        let hex_rect = Rect::new(
            preview_rect.right() + 8.0,
            cursor_y,
            96.0_f32.min((inner.width - 42.0).max(20.0)),
            info_h,
        );
        self.display_list
            .fill_rounded_rect(hex_rect, ctrl_radius, self.theme.control_fill);
        self.display_list.stroke_rounded_rect(
            hex_rect,
            ctrl_radius,
            self.theme.control_stroke,
            1.0,
        );
        self.display_list.draw_text(
            hex_rect,
            state.hex_input(),
            TextStyle::Caption.style_id(),
            self.theme.text_primary,
            TextAlign::Center,
        );

        let wcag_x = hex_rect.right() + 8.0;
        let wcag_w = (inner.right() - wcag_x).max(40.0);
        let wcag_rect = Rect::new(wcag_x, cursor_y, wcag_w, info_h);
        let wcag_text = format!("{:.1}:1 {}", contrast.ratio, contrast.level_label());
        self.display_list.fill_rounded_rect(
            wcag_rect,
            ctrl_radius,
            if contrast.aa_normal {
                self.theme.badge_accent_bg
            } else {
                self.theme.badge_neutral_bg
            },
        );
        self.display_list.draw_text(
            wcag_rect,
            &wcag_text,
            TextStyle::Caption.style_id(),
            if contrast.aa_normal {
                self.theme.text_primary
            } else {
                self.theme.warning
            },
            TextAlign::Center,
        );

        // Swatch palette row.
        let swatch_y = cursor_y + info_h + 10.0;
        let swatch_size = 22.0;
        let swatch_gap = 6.0;
        let mut swatch_rects = Vec::new();
        let mut child_a11y = Vec::new();

        for (idx, swatch) in state.swatches.iter().enumerate() {
            #[allow(clippy::cast_precision_loss)]
            let sx = inner.x + (idx as f32) * (swatch_size + swatch_gap);
            if sx + swatch_size > inner.right() + 0.5 {
                break;
            }
            let sr = Rect::new(sx, swatch_y, swatch_size, swatch_size);
            swatch_rects.push(sr);
            self.display_list.fill_rounded_rect(
                sr,
                CornerRadius::uniform(4.0),
                swatch.to_core_color(),
            );
            let selected = *swatch == rgb;
            self.display_list.stroke_rounded_rect(
                sr,
                CornerRadius::uniform(4.0),
                if selected {
                    self.theme.focus_ring
                } else {
                    self.theme.control_stroke
                },
                if selected { 2.0 } else { 1.0 },
            );

            let sw_id = self.alloc_synthetic_node_id();
            let order = self.next_extra_order();
            self.push_extra_interactive(
                InteractiveNode {
                    id: sw_id,
                    rect: sr,
                    clip: Some(rect),
                    enabled: state.enabled,
                    focusable: true,
                    accepts_text: false,
                    accepts_type_ahead: false,
                    focus_trap: false,
                    z_index: 1,
                    order,
                },
                Some(format!("{picker_key}::swatch::{idx}")),
            );
            let mut sw_node = AccessibleNode::new(
                sw_id,
                AccessibleRole::Button,
                format!("Swatch {}", swatch.to_hex_rgb()),
                sr,
            );
            sw_node.parent = Some(node_id);
            sw_node.enabled = state.enabled;
            sw_node.selected = Some(selected);
            self.a11y_nodes.push(sw_node);
            child_a11y.push(sw_id);
        }

        // UIA RangeValue sliders for Hue, Saturation, Value, and optional Alpha.
        for (slider_name, slider_rect, min, max, value, step) in [
            ("Hue", hue_rect, 0.0, 360.0, f64::from(hsv.h), 5.0),
            (
                "Saturation",
                spectrum_rect,
                0.0,
                100.0,
                f64::from(hsv.s) * 100.0,
                5.0,
            ),
            (
                "Value",
                spectrum_rect,
                0.0,
                100.0,
                f64::from(hsv.v) * 100.0,
                5.0,
            ),
        ] {
            let sid = self.alloc_synthetic_node_id();
            let mut snode =
                AccessibleNode::new(sid, AccessibleRole::Slider, slider_name, slider_rect);
            snode.parent = Some(node_id);
            snode.enabled = state.enabled;
            snode.range_min = Some(min);
            snode.range_max = Some(max);
            snode.range_value = Some(value);
            snode.range_step = Some(step);
            snode.value = Some(format!("{value:.0}"));
            self.a11y_nodes.push(snode);
            child_a11y.push(sid);
        }

        if let Some(a_rect) = alpha_rect {
            let aid = self.alloc_synthetic_node_id();
            let alpha_pct = f64::from(hsv.a) * 100.0;
            let mut anode = AccessibleNode::new(aid, AccessibleRole::Slider, "Alpha", a_rect);
            anode.parent = Some(node_id);
            anode.enabled = state.enabled;
            anode.range_min = Some(0.0);
            anode.range_max = Some(100.0);
            anode.range_value = Some(alpha_pct);
            anode.range_step = Some(5.0);
            anode.value = Some(format!("{alpha_pct:.0}%"));
            self.a11y_nodes.push(anode);
            child_a11y.push(aid);
        }

        // Hex TextInput + WCAG contrast Status nodes.
        let hex_id = self.alloc_synthetic_node_id();
        let mut hex_node =
            AccessibleNode::new(hex_id, AccessibleRole::TextInput, "Hex Color", hex_rect);
        hex_node.parent = Some(node_id);
        hex_node.enabled = state.enabled;
        hex_node.value = Some(state.hex_input().to_owned());
        self.a11y_nodes.push(hex_node);
        child_a11y.push(hex_id);

        let wcag_id = self.alloc_synthetic_node_id();
        let mut wcag_node = AccessibleNode::new(
            wcag_id,
            AccessibleRole::Status,
            "WCAG 2.1 Contrast",
            wcag_rect,
        );
        wcag_node.parent = Some(node_id);
        wcag_node.value = Some(wcag_text);
        wcag_node.live_region = LiveRegion::Polite;
        self.a11y_nodes.push(wcag_node);
        child_a11y.push(wcag_id);

        let name = if state.label.trim().is_empty() {
            String::from("Color Picker")
        } else {
            state.label.clone()
        };
        let mut root_node = AccessibleNode::new(node_id, AccessibleRole::Group, name, rect);
        root_node.value = Some(state.hex_input().to_owned());
        root_node.enabled = state.enabled;
        root_node.focused = self.input_state.is_focused(node_id);
        root_node.children = child_a11y;
        self.a11y_nodes.push(root_node);

        self.color_pickers.push(ColorPickerMetrics {
            node_id,
            key: picker_key,
            rect,
            spectrum_rect,
            hue_rect,
            alpha_rect,
            swatch_rects,
            rgb,
            contrast_ratio: contrast.ratio,
        });

        vec![node_id]
    }

    pub(crate) fn emit_data_chart(
        &mut self,
        node_id: NodeId,
        rect: Rect,
        chart: &DataChart,
        key: Option<&str>,
    ) -> Vec<NodeId> {
        let chart_key = key.unwrap_or("data_chart").to_owned();
        let layout = chart.emit_to_display_list(rect, self.theme, &mut self.display_list);

        let mut child_a11y = Vec::with_capacity(chart.series.len());
        for (idx, series) in chart.series.iter().enumerate() {
            let sid = self.alloc_synthetic_node_id();
            let sname = if series.name.trim().is_empty() {
                format!("Series {}", idx + 1)
            } else {
                series.name.clone()
            };
            let finite_count = series.points.iter().filter(|p| p.value.is_finite()).count();
            let mut snode = AccessibleNode::new(sid, AccessibleRole::Text, sname, rect);
            snode.parent = Some(node_id);
            snode.value = Some(format!("{finite_count} points"));
            self.a11y_nodes.push(snode);
            child_a11y.push(sid);
        }

        let name = if chart.title.trim().is_empty() {
            String::from("Data Chart")
        } else {
            chart.title.clone()
        };
        let mut chart_node = AccessibleNode::new(node_id, AccessibleRole::Group, name, rect);
        chart_node.value = Some(format!(
            "{:?} chart, {} series, {} plotted points",
            chart.kind,
            chart.series.len(),
            layout.plotted_points.len()
        ));
        chart_node.children = child_a11y;
        self.a11y_nodes.push(chart_node);

        self.data_charts.push(DataChartMetrics {
            node_id,
            key: chart_key,
            rect,
            layout,
            kind: chart.kind,
            series_count: chart.series.len(),
        });

        vec![node_id]
    }
}
