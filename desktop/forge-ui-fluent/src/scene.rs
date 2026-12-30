//! Compiles declarative Fluent 2 [`Widget`] trees into `forge-ui-core` layouts,
//! [`DrawCommand`] display lists, and synchronized [`AccessibilityTree`] snapshots.

use std::collections::HashMap;

use forge_ui_core::{
    AccessibilityTree, AccessibleNode, AccessibleRole, Color, ComputedLayout, CornerRadius,
    CrossAlign, DisplayList, DrawCommand, Edges, InputState, InteractionMode, InteractiveNode,
    LayoutEngine, LayoutStyle, Length, NodeId, Point, Rect, ScrollState, Size, TextAlign,
    TextMeasurer, UiTree, VirtualListViewport, VisibleRange,
};

use crate::data_grid::DataGridSort;
use crate::nav_view::NavigationPaneMode;
use crate::scene_ide::{
    ContextMenuMetrics, DiffViewerMetrics, DockLayoutMetrics, StatusBarMetrics,
};
use crate::scene_pickers::{
    AutoSuggestBoxMetrics, CalendarDatePickerMetrics, ColorPickerMetrics, DataChartMetrics,
};
use crate::scene_productivity::{
    CommandBarMetrics, MenuFlyoutMetrics, TabViewMetrics, TooltipMetrics, TreeViewMetrics,
};
use crate::scene_settings::{
    BreadcrumbBarMetrics, NumberBoxMetrics, SettingsExpanderMetrics, SliderMetrics,
    SplitPaneMetrics, SplitPaneNodes,
};
use crate::scene_workspace::{CodeEditorMetrics, CommandPaletteMetrics, ToastStackMetrics};
use crate::theme::{FluentCornerRadius, FluentSpacing, FluentTheme, TextStyle};
use crate::widget::{BadgeTone, ButtonVariant, ButtonVisualState, VirtualItemProvider, Widget};

pub(crate) const SCROLLBAR_RESERVE_WIDTH: f32 = 12.0;
pub(crate) const SCROLLBAR_TRACK_WIDTH: f32 = 6.0;
pub(crate) const SCROLLBAR_MIN_THUMB_HEIGHT: f32 = 24.0;
pub(crate) const COMBO_Z_POPUP: i32 = 50;
pub(crate) const TOAST_Z_SURFACE: i32 = 80;
pub(crate) const TOAST_Z_ACTION: i32 = 81;
pub(crate) const MODAL_Z_SCRIM: i32 = 100;
pub(crate) const MODAL_Z_SURFACE: i32 = 101;
pub(crate) const MODAL_Z_ACTION: i32 = 102;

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

/// Layout, viewport, and row hit-testing metrics captured for a compiled [`Widget::ListView`].
#[derive(Debug, Clone, PartialEq)]
pub struct ListViewMetrics {
    /// Layout node identifier of the virtualized list view.
    pub node_id: NodeId,
    /// Registered stable key (or `"list_view"` if unkeyed).
    pub key: String,
    /// Viewport bounding rectangle in DIPs.
    pub rect: Rect,
    /// Total logical item count.
    pub total_items: usize,
    /// Fixed height of each row in DIPs.
    pub item_height: f32,
    /// Clamped vertical scroll offset in DIPs.
    pub scroll_offset_y: f32,
    /// Overscan row buffer count.
    pub overscan: usize,
    /// Computed O(visible) materialized row range.
    pub visible: VisibleRange,
    /// Selected logical row index, if any.
    pub selected_index: Option<usize>,
}

impl ListViewMetrics {
    /// Hit-tests `point` (in viewport DIPs) against this list view, returning the logical
    /// row index under the pointer if `point` lies inside the list bounds.
    pub fn hit_test_point(&self, point: Point) -> Option<usize> {
        if !self.rect.contains(point) {
            return None;
        }
        let vp = VirtualListViewport::new(
            self.total_items,
            self.item_height,
            self.rect.height,
            self.scroll_offset_y,
            self.overscan,
        );
        vp.hit_test_row(point.y - self.rect.y)
    }

    /// Returns the bounding rectangle in viewport DIPs for logical row `index` when it is
    /// within the currently materialized `visible` range.
    pub fn row_rect(&self, index: usize) -> Option<Rect> {
        if index < self.visible.start || index >= self.visible.end {
            return None;
        }
        #[allow(clippy::cast_precision_loss)]
        let offset_rows = (index - self.visible.start) as f32;
        let row_y = self.rect.y + self.visible.first_item_y + offset_rows * self.item_height;
        Some(Rect::new(
            self.rect.x + 4.0,
            row_y + 1.0,
            (self.rect.width - SCROLLBAR_RESERVE_WIDTH - 8.0).max(0.0),
            (self.item_height - 2.0).max(0.0),
        ))
    }
}

/// Layout and responsive mode metrics captured for a compiled [`Widget::NavigationView`].
#[derive(Debug, Clone, PartialEq)]
pub struct NavigationViewMetrics {
    /// Layout node identifier of the navigation view root.
    pub node_id: NodeId,
    /// Registered stable key.
    pub key: String,
    /// Computed navigation pane (or minimal top bar) rectangle in DIPs.
    pub pane_rect: Rect,
    /// Computed content host rectangle in DIPs.
    pub content_rect: Rect,
    /// Effective resolved [`NavigationPaneMode`] for this frame's viewport width.
    pub mode: NavigationPaneMode,
    /// Currently selected navigation item index.
    pub selected_index: usize,
    /// Bounding rectangles of visible navigation items in pane order.
    pub item_rects: Vec<Rect>,
}

/// Layout, header, and row hit-testing metrics captured for a compiled [`Widget::DataGrid`].
#[derive(Debug, Clone, PartialEq)]
pub struct DataGridMetrics {
    /// Layout node identifier of the data grid.
    pub node_id: NodeId,
    /// Registered stable key.
    pub key: String,
    /// Outer bounding rectangle in DIPs.
    pub rect: Rect,
    /// Column header bar clipping rectangle in DIPs.
    pub header_rect: Rect,
    /// Scrollable row body clipping rectangle in DIPs.
    pub body_rect: Rect,
    /// Computed bounding rectangles of each column header (shifted by `-scroll_offset_x`).
    pub header_rects: Vec<Rect>,
    /// Total logical number of rows.
    pub total_rows: usize,
    /// Fixed height of each row in DIPs.
    pub row_height: f32,
    /// Clamped vertical scroll offset in DIPs.
    pub scroll_offset_y: f32,
    /// Clamped horizontal scroll offset in DIPs.
    pub scroll_offset_x: f32,
    /// Overscan row count.
    pub overscan: usize,
    /// Computed O(visible) materialized row range.
    pub visible: VisibleRange,
    /// Selected visual row index, if any.
    pub selected_row: Option<usize>,
    /// Active column sort specification, if any.
    pub sort: Option<DataGridSort>,
}

impl DataGridMetrics {
    /// Hit-tests `point` against column headers, returning the zero-based column index if hit.
    pub fn hit_test_header(&self, point: Point) -> Option<usize> {
        if !self.header_rect.contains(point) {
            return None;
        }
        self.header_rects
            .iter()
            .position(|rect| rect.contains(point))
    }

    /// Hit-tests `point` against the virtualized body viewport, returning the visual row index.
    pub fn hit_test_row(&self, point: Point) -> Option<usize> {
        if !self.body_rect.contains(point) {
            return None;
        }
        let vp = VirtualListViewport::new(
            self.total_rows,
            self.row_height,
            self.body_rect.height,
            self.scroll_offset_y,
            self.overscan,
        );
        vp.hit_test_row(point.y - self.body_rect.y)
    }

    /// Returns the visible header bounding rectangle for `column_index`, clipped to `header_rect`.
    pub fn header_cell_rect(&self, column_index: usize) -> Option<Rect> {
        self.header_rects
            .get(column_index)
            .and_then(|r| r.intersect(self.header_rect))
    }

    /// Returns the bounding rectangle for `visual_row` when within `self.visible`.
    pub fn row_rect(&self, visual_row: usize) -> Option<Rect> {
        if visual_row < self.visible.start || visual_row >= self.visible.end {
            return None;
        }
        #[allow(clippy::cast_precision_loss)]
        let offset_rows = (visual_row - self.visible.start) as f32;
        let row_y = self.body_rect.y + self.visible.first_item_y + offset_rows * self.row_height;
        Some(Rect::new(
            self.body_rect.x,
            row_y,
            self.body_rect.width,
            self.row_height,
        ))
    }
}

/// Layout and popup hit-testing metrics captured for a compiled [`Widget::ComboBox`].
#[derive(Debug, Clone, PartialEq)]
pub struct ComboBoxMetrics {
    /// Layout node identifier of the `ComboBox` trigger.
    pub node_id: NodeId,
    /// Registered stable key.
    pub key: String,
    /// Trigger button bounding rectangle in DIPs.
    pub trigger_rect: Rect,
    /// Dropdown popup rectangle when expanded, or `None` when collapsed.
    pub popup_rect: Option<Rect>,
    /// Bounding rectangles of materialized dropdown option items when expanded.
    pub option_rects: Vec<Rect>,
    /// Whether the dropdown overlay is expanded.
    pub expanded: bool,
    /// Selected option index, if any.
    pub selected_index: Option<usize>,
}

impl ComboBoxMetrics {
    /// Hit-tests `point` against expanded dropdown option rectangles, returning the option index.
    pub fn hit_test_option(&self, point: Point) -> Option<usize> {
        let popup = self.popup_rect?;
        if !popup.contains(point) {
            return None;
        }
        self.option_rects
            .iter()
            .position(|rect| rect.contains(point))
    }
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
    /// Virtualized list views compiled in this frame (paint order).
    pub list_views: Vec<ListViewMetrics>,
    /// Navigation views compiled in this frame (paint order).
    pub navigation_views: Vec<NavigationViewMetrics>,
    /// Virtualized data grids compiled in this frame (paint order).
    pub data_grids: Vec<DataGridMetrics>,
    /// Combo boxes compiled in this frame (paint order).
    pub combo_boxes: Vec<ComboBoxMetrics>,
    /// Tab views compiled in this frame (paint order).
    pub tab_views: Vec<TabViewMetrics>,
    /// Tree views compiled in this frame (paint order).
    pub tree_views: Vec<TreeViewMetrics>,
    /// Command bars compiled in this frame (paint order).
    pub command_bars: Vec<CommandBarMetrics>,
    /// Contextual menu flyouts compiled in this frame (paint order).
    pub menu_flyouts: Vec<MenuFlyoutMetrics>,
    /// Tooltips compiled in this frame (paint order).
    pub tooltips: Vec<TooltipMetrics>,
    /// Breadcrumb bars compiled in this frame (paint order).
    pub breadcrumb_bars: Vec<BreadcrumbBarMetrics>,
    /// Resizable split panes compiled in this frame (paint order).
    pub split_panes: Vec<SplitPaneMetrics>,
    /// Settings expanders compiled in this frame (paint order).
    pub settings_expanders: Vec<SettingsExpanderMetrics>,
    /// Numeric sliders compiled in this frame (paint order).
    pub sliders: Vec<SliderMetrics>,
    /// Numeric spin boxes compiled in this frame (paint order).
    pub number_boxes: Vec<NumberBoxMetrics>,
    /// Calendar date pickers compiled in this frame (paint order).
    pub date_pickers: Vec<CalendarDatePickerMetrics>,
    /// Auto-suggest search boxes compiled in this frame (paint order).
    pub auto_suggest_boxes: Vec<AutoSuggestBoxMetrics>,
    /// Color pickers compiled in this frame (paint order).
    pub color_pickers: Vec<ColorPickerMetrics>,
    /// Vector data charts compiled in this frame (paint order).
    pub data_charts: Vec<DataChartMetrics>,
    /// Command palettes compiled in this frame (paint order).
    pub command_palettes: Vec<CommandPaletteMetrics>,
    /// Phase 32A toast notification stacks compiled in this frame (paint order).
    pub toast_stacks: Vec<ToastStackMetrics>,
    /// Virtualized syntax-highlighted code editors compiled in this frame (paint order).
    pub code_editors: Vec<CodeEditorMetrics>,
    /// Multi-pane tiling dock layouts compiled in this frame (paint order).
    pub dock_layouts: Vec<DockLayoutMetrics>,
    /// Virtualized `O(visible)` diff viewers compiled in this frame (paint order).
    pub diff_viewers: Vec<DiffViewerMetrics>,
    /// Multi-segment status bars compiled in this frame (paint order).
    pub status_bars: Vec<StatusBarMetrics>,
    /// Viewport-clamped context menus compiled in this frame (paint order).
    pub context_menus: Vec<ContextMenuMetrics>,
    key_to_node: HashMap<String, NodeId>,
    node_to_key: HashMap<NodeId, String>,
    extra_rects: HashMap<NodeId, Rect>,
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
        self.layouts
            .rect(node_id)
            .or_else(|| self.extra_rects.get(&node_id).copied())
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

    /// Looks up compiled [`ListViewMetrics`] by `key`.
    pub fn list_view_by_key(&self, key: &str) -> Option<&ListViewMetrics> {
        self.list_views.iter().find(|view| view.key == key)
    }

    /// Finds the topmost [`ListViewMetrics`] containing `point`, if any.
    pub fn list_view_at(&self, point: Point) -> Option<&ListViewMetrics> {
        self.list_views
            .iter()
            .rev()
            .find(|view| view.rect.contains(point))
    }

    /// Looks up compiled [`NavigationViewMetrics`] by `key`.
    pub fn navigation_view_by_key(&self, key: &str) -> Option<&NavigationViewMetrics> {
        self.navigation_views.iter().find(|nav| nav.key == key)
    }

    /// Looks up compiled [`DataGridMetrics`] by `key`.
    pub fn data_grid_by_key(&self, key: &str) -> Option<&DataGridMetrics> {
        self.data_grids.iter().find(|grid| grid.key == key)
    }

    /// Finds the topmost [`DataGridMetrics`] containing `point`, if any.
    pub fn data_grid_at(&self, point: Point) -> Option<&DataGridMetrics> {
        self.data_grids
            .iter()
            .rev()
            .find(|grid| grid.rect.contains(point))
    }

    /// Looks up compiled [`ComboBoxMetrics`] by `key`.
    pub fn combo_box_by_key(&self, key: &str) -> Option<&ComboBoxMetrics> {
        self.combo_boxes.iter().find(|combo| combo.key == key)
    }

    /// Looks up compiled [`TabViewMetrics`] by `key`.
    pub fn tab_view_by_key(&self, key: &str) -> Option<&TabViewMetrics> {
        self.tab_views.iter().find(|tabs| tabs.key == key)
    }

    /// Looks up compiled [`TreeViewMetrics`] by `key`.
    pub fn tree_view_by_key(&self, key: &str) -> Option<&TreeViewMetrics> {
        self.tree_views.iter().find(|tree| tree.key == key)
    }

    /// Looks up compiled [`CommandBarMetrics`] by `key`.
    pub fn command_bar_by_key(&self, key: &str) -> Option<&CommandBarMetrics> {
        self.command_bars.iter().find(|bar| bar.key == key)
    }

    /// Looks up compiled [`MenuFlyoutMetrics`] by `key`.
    pub fn menu_flyout_by_key(&self, key: &str) -> Option<&MenuFlyoutMetrics> {
        self.menu_flyouts.iter().find(|menu| menu.key == key)
    }

    /// Looks up compiled [`BreadcrumbBarMetrics`] by `key`.
    pub fn breadcrumb_bar_by_key(&self, key: &str) -> Option<&BreadcrumbBarMetrics> {
        self.breadcrumb_bars.iter().find(|bar| bar.key == key)
    }

    /// Looks up compiled [`SplitPaneMetrics`] by `key`.
    pub fn split_pane_by_key(&self, key: &str) -> Option<&SplitPaneMetrics> {
        self.split_panes.iter().find(|pane| pane.key == key)
    }

    /// Finds the topmost [`SplitPaneMetrics`] containing `point`, if any.
    pub fn split_pane_at(&self, point: Point) -> Option<&SplitPaneMetrics> {
        self.split_panes
            .iter()
            .rev()
            .find(|pane| pane.bounds.contains(point))
    }

    /// Looks up compiled [`SettingsExpanderMetrics`] by `key`.
    pub fn settings_expander_by_key(&self, key: &str) -> Option<&SettingsExpanderMetrics> {
        self.settings_expanders.iter().find(|exp| exp.key == key)
    }

    /// Looks up compiled [`SliderMetrics`] by `key`.
    pub fn slider_by_key(&self, key: &str) -> Option<&SliderMetrics> {
        self.sliders.iter().find(|slider| slider.key == key)
    }

    /// Finds the topmost [`SliderMetrics`] containing `point`, if any.
    pub fn slider_at(&self, point: Point) -> Option<&SliderMetrics> {
        self.sliders
            .iter()
            .rev()
            .find(|slider| slider.rect.contains(point))
    }

    /// Looks up compiled [`NumberBoxMetrics`] by `key`.
    pub fn number_box_by_key(&self, key: &str) -> Option<&NumberBoxMetrics> {
        self.number_boxes.iter().find(|nb| nb.key == key)
    }

    /// Looks up compiled [`CalendarDatePickerMetrics`] by `key`.
    pub fn date_picker_by_key(&self, key: &str) -> Option<&CalendarDatePickerMetrics> {
        self.date_pickers.iter().find(|dp| dp.key == key)
    }

    /// Looks up compiled [`AutoSuggestBoxMetrics`] by `key`.
    pub fn auto_suggest_box_by_key(&self, key: &str) -> Option<&AutoSuggestBoxMetrics> {
        self.auto_suggest_boxes.iter().find(|ab| ab.key == key)
    }

    /// Looks up compiled [`ColorPickerMetrics`] by `key`.
    pub fn color_picker_by_key(&self, key: &str) -> Option<&ColorPickerMetrics> {
        self.color_pickers.iter().find(|cp| cp.key == key)
    }

    /// Looks up compiled [`DataChartMetrics`] by `key`.
    pub fn data_chart_by_key(&self, key: &str) -> Option<&DataChartMetrics> {
        self.data_charts.iter().find(|dc| dc.key == key)
    }

    /// Looks up compiled [`CommandPaletteMetrics`] by `key`.
    pub fn command_palette_by_key(&self, key: &str) -> Option<&CommandPaletteMetrics> {
        self.command_palettes.iter().find(|cp| cp.key == key)
    }

    /// Looks up compiled [`ToastStackMetrics`] by `key`.
    pub fn toast_stack_by_key(&self, key: &str) -> Option<&ToastStackMetrics> {
        self.toast_stacks.iter().find(|ts| ts.key == key)
    }

    /// Looks up compiled [`CodeEditorMetrics`] by `key`.
    pub fn code_editor_by_key(&self, key: &str) -> Option<&CodeEditorMetrics> {
        self.code_editors.iter().find(|ce| ce.key == key)
    }

    /// Finds the topmost [`CodeEditorMetrics`] containing `point`, if any.
    pub fn code_editor_at(&self, point: Point) -> Option<&CodeEditorMetrics> {
        self.code_editors
            .iter()
            .rev()
            .find(|ce| ce.rect.contains(point))
    }

    /// Looks up compiled [`DockLayoutMetrics`] by `key`.
    pub fn dock_layout_by_key(&self, key: &str) -> Option<&DockLayoutMetrics> {
        self.dock_layouts.iter().find(|dl| dl.key == key)
    }

    /// Looks up compiled [`DiffViewerMetrics`] by `key`.
    pub fn diff_viewer_by_key(&self, key: &str) -> Option<&DiffViewerMetrics> {
        self.diff_viewers.iter().find(|dv| dv.key == key)
    }

    /// Looks up compiled [`StatusBarMetrics`] by `key`.
    pub fn status_bar_by_key(&self, key: &str) -> Option<&StatusBarMetrics> {
        self.status_bars.iter().find(|sb| sb.key == key)
    }

    /// Looks up compiled [`ContextMenuMetrics`] by `key`.
    pub fn context_menu_by_key(&self, key: &str) -> Option<&ContextMenuMetrics> {
        self.context_menus.iter().find(|cm| cm.key == key)
    }
}

/// Compiles `root_widget` into a [`BuiltScene`] for the given `viewport`, `theme`,
/// `input_state`, and `text_measurer`.
#[allow(clippy::too_many_lines)]
pub fn build_scene(
    root_widget: &Widget,
    viewport: Size,
    theme: &FluentTheme,
    input_state: &InputState,
    text_measurer: &dyn TextMeasurer,
) -> BuiltScene {
    let mut lower = LowerContext::new(text_measurer, viewport);
    let root_id = lower.lower(root_widget);
    lower.tree.set_root(root_id);

    let layouts = LayoutEngine::compute(&lower.tree, viewport, text_measurer);
    let mut interactive_nodes = layouts.interactive_nodes().to_vec();
    let base_order = layouts.entries().len();

    let window_a11y_id = NodeId::new(u32::try_from(lower.tree.len()).unwrap_or(u32::MAX));
    let mut emitter = EmitContext {
        widget_node_ids: &lower.widget_node_ids,
        modal_slots: &lower.modal_slots,
        nav_slots: &lower.nav_slots,
        content_dialog_slots: &lower.content_dialog_slots,
        info_bar_slots: &lower.info_bar_slots,
        split_pane_slots: &lower.split_pane_slots,
        cursor: 0,
        next_synthetic_id: window_a11y_id.raw().saturating_add(1),
        next_extra_order: base_order,
        viewport,
        layouts: &layouts,
        theme,
        input_state,
        text_measurer,
        display_list: DisplayList::new(),
        popup_commands: DisplayList::new(),
        toast_commands: DisplayList::new(),
        tooltip_commands: DisplayList::new(),
        modal_commands: DisplayList::new(),
        extra_interactive_nodes: Vec::new(),
        extra_key_to_node: HashMap::new(),
        extra_node_to_key: HashMap::new(),
        extra_rects: HashMap::new(),
        scroll_views: Vec::new(),
        list_views: Vec::new(),
        navigation_views: Vec::new(),
        data_grids: Vec::new(),
        combo_boxes: Vec::new(),
        tab_views: Vec::new(),
        tree_views: Vec::new(),
        command_bars: Vec::new(),
        menu_flyouts: Vec::new(),
        tooltips: Vec::new(),
        breadcrumb_bars: Vec::new(),
        split_panes: Vec::new(),
        settings_expanders: Vec::new(),
        sliders: Vec::new(),
        number_boxes: Vec::new(),
        date_pickers: Vec::new(),
        auto_suggest_boxes: Vec::new(),
        color_pickers: Vec::new(),
        data_charts: Vec::new(),
        command_palettes: Vec::new(),
        toast_stacks: Vec::new(),
        code_editors: Vec::new(),
        dock_layouts: Vec::new(),
        diff_viewers: Vec::new(),
        status_bars: Vec::new(),
        context_menus: Vec::new(),
        pending_help_text: Vec::new(),
        a11y_nodes: Vec::new(),
    };
    emitter.display_list.clear_color(theme.canvas_bg);
    let top_a11y_children = emitter.emit(root_widget);

    let mut key_to_node = lower.key_to_node;
    let mut node_to_key = lower.node_to_key;
    key_to_node.extend(emitter.extra_key_to_node);
    node_to_key.extend(emitter.extra_node_to_key);

    // Apply deferred Tooltip UIA help-text bindings onto target accessible nodes.
    for (target_key, help_text) in emitter.pending_help_text {
        if let Some(&target_id) = key_to_node.get(&target_key)
            && let Some(target_node) = emitter.a11y_nodes.iter_mut().find(|n| n.id == target_id)
        {
            target_node.help_text = Some(help_text);
        }
    }

    let mut all_a11y_nodes = Vec::with_capacity(emitter.a11y_nodes.len() + 1);
    let mut win_node = AccessibleNode::new(
        window_a11y_id,
        AccessibleRole::Window,
        "FORGE Application Window",
        Rect::new(0.0, 0.0, viewport.width, viewport.height),
    );
    win_node.children = top_a11y_children;
    all_a11y_nodes.push(win_node);
    all_a11y_nodes.extend(emitter.a11y_nodes);

    let mut accessibility = AccessibilityTree::new(window_a11y_id, all_a11y_nodes);
    accessibility.link_parents();

    // Assemble draw commands in strict z-order: page -> popups -> toasts -> tooltips -> modals.
    let mut commands = emitter.display_list.into_vec();
    commands.extend(emitter.popup_commands.into_vec());
    commands.extend(emitter.toast_commands.into_vec());
    commands.extend(emitter.tooltip_commands.into_vec());
    commands.extend(emitter.modal_commands.into_vec());

    interactive_nodes.extend(emitter.extra_interactive_nodes);
    let scroll_views = emitter.scroll_views;
    let list_views = emitter.list_views;
    let navigation_views = emitter.navigation_views;
    let data_grids = emitter.data_grids;
    let combo_boxes = emitter.combo_boxes;
    let tab_views = emitter.tab_views;
    let tree_views = emitter.tree_views;
    let command_bars = emitter.command_bars;
    let menu_flyouts = emitter.menu_flyouts;
    let tooltips = emitter.tooltips;
    let breadcrumb_bars = emitter.breadcrumb_bars;
    let split_panes = emitter.split_panes;
    let settings_expanders = emitter.settings_expanders;
    let sliders = emitter.sliders;
    let number_boxes = emitter.number_boxes;
    let date_pickers = emitter.date_pickers;
    let auto_suggest_boxes = emitter.auto_suggest_boxes;
    let color_pickers = emitter.color_pickers;
    let data_charts = emitter.data_charts;
    let command_palettes = emitter.command_palettes;
    let toast_stacks = emitter.toast_stacks;
    let code_editors = emitter.code_editors;
    let dock_layouts = emitter.dock_layouts;
    let diff_viewers = emitter.diff_viewers;
    let status_bars = emitter.status_bars;
    let context_menus = emitter.context_menus;
    let extra_rects = emitter.extra_rects;

    BuiltScene {
        layouts,
        commands,
        interactive_nodes,
        accessibility,
        scroll_views,
        list_views,
        navigation_views,
        data_grids,
        combo_boxes,
        tab_views,
        tree_views,
        command_bars,
        menu_flyouts,
        tooltips,
        breadcrumb_bars,
        split_panes,
        settings_expanders,
        sliders,
        number_boxes,
        date_pickers,
        auto_suggest_boxes,
        color_pickers,
        data_charts,
        command_palettes,
        toast_stacks,
        code_editors,
        dock_layouts,
        diff_viewers,
        status_bars,
        context_menus,
        key_to_node,
        node_to_key,
        extra_rects,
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

#[derive(Debug, Clone)]
pub(crate) struct NavViewNodes {
    pub(crate) pane: NodeId,
    pub(crate) back: Option<NodeId>,
    pub(crate) toggle: NodeId,
    pub(crate) items: Vec<NodeId>,
    pub(crate) content_host: NodeId,
    pub(crate) mode: NavigationPaneMode,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct ContentDialogNodes {
    pub(crate) card: NodeId,
    pub(crate) title: NodeId,
    pub(crate) body: NodeId,
    pub(crate) divider: NodeId,
    pub(crate) primary: Option<NodeId>,
    pub(crate) secondary: Option<NodeId>,
    pub(crate) close: Option<NodeId>,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct InfoBarNodes {
    pub(crate) text_area: NodeId,
    pub(crate) action: Option<NodeId>,
    pub(crate) dismiss: Option<NodeId>,
}

pub(crate) struct LowerContext<'a> {
    pub(crate) tree: UiTree,
    key_to_node: HashMap<String, NodeId>,
    node_to_key: HashMap<NodeId, String>,
    pub(crate) widget_node_ids: Vec<NodeId>,
    modal_slots: HashMap<NodeId, ModalDialogNodes>,
    pub(crate) nav_slots: HashMap<NodeId, NavViewNodes>,
    pub(crate) content_dialog_slots: HashMap<NodeId, ContentDialogNodes>,
    pub(crate) info_bar_slots: HashMap<NodeId, InfoBarNodes>,
    pub(crate) split_pane_slots: HashMap<NodeId, SplitPaneNodes>,
    pub(crate) text_measurer: &'a dyn TextMeasurer,
    pub(crate) viewport: Size,
}

impl<'a> LowerContext<'a> {
    fn new(text_measurer: &'a dyn TextMeasurer, viewport: Size) -> Self {
        Self {
            tree: UiTree::new(),
            key_to_node: HashMap::new(),
            node_to_key: HashMap::new(),
            widget_node_ids: Vec::new(),
            modal_slots: HashMap::new(),
            nav_slots: HashMap::new(),
            content_dialog_slots: HashMap::new(),
            info_bar_slots: HashMap::new(),
            split_pane_slots: HashMap::new(),
            text_measurer,
            viewport,
        }
    }

    #[allow(clippy::too_many_lines)]
    pub(crate) fn lower(&mut self, widget: &Widget) -> NodeId {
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
            Widget::NavigationView {
                items,
                pane_open_override,
                can_go_back,
                content,
                key,
                ..
            } => self.lower_navigation_view(
                items,
                *pane_open_override,
                *can_go_back,
                content,
                key.as_deref(),
            ),
            Widget::ModalDialog { .. } => self.lower_modal_widget(widget),
            Widget::ContentDialog {
                title,
                body,
                primary_label,
                primary_key,
                secondary_label,
                secondary_key,
                close_label,
                close_key,
                key,
                ..
            } => self.lower_content_dialog(
                title,
                body,
                primary_label.as_deref(),
                primary_key.as_deref(),
                secondary_label.as_deref(),
                secondary_key.as_deref(),
                close_label.as_deref(),
                close_key.as_deref(),
                key.as_deref(),
            ),
            Widget::InfoBar {
                closable,
                dismiss_key,
                action,
                open,
                key,
                ..
            } => self.lower_info_bar(
                *closable,
                dismiss_key.as_deref(),
                action.as_ref(),
                *open,
                key.as_deref(),
            ),
            Widget::ToastHost { key, .. } => self.lower_toast_host(key.as_deref()),
            Widget::SplitPane {
                state,
                primary,
                secondary,
                width,
                height,
                key,
            } => self.lower_split_pane(state, primary, secondary, *width, *height, key.as_deref()),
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
                    .with_focus_trap(true)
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
                .with_focus_trap(true)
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

    #[allow(clippy::too_many_lines)]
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
            } => (textbox_layout_style(*enabled, *width), key.as_deref()),
            Widget::ToggleSwitch {
                label,
                on,
                on_label,
                off_label,
                enabled,
                key,
                ..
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
            Widget::ListView {
                viewport_height,
                enabled,
                width,
                height,
                key,
                ..
            } => (
                listview_layout_style(*viewport_height, *enabled, *width, *height),
                key.as_deref(),
            ),
            Widget::DataGrid {
                header_height,
                viewport_height,
                enabled,
                width,
                height,
                key,
                ..
            } => (
                Self::data_grid_layout_style(
                    *header_height,
                    *viewport_height,
                    *enabled,
                    *width,
                    *height,
                ),
                key.as_deref(),
            ),
            Widget::ComboBox {
                enabled,
                width,
                key,
                ..
            } => (
                Self::combo_box_layout_style(*enabled, *width),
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
            Widget::ProgressRing { diameter, .. } => {
                (Self::progress_ring_layout_style(*diameter), None)
            }
            Widget::TabView { width, key, .. } => {
                (Self::tab_view_layout_style(*width), key.as_deref())
            }
            Widget::TreeView {
                state,
                enabled,
                width,
                height,
                key,
            } => (
                Self::tree_view_layout_style(state.viewport_height, *enabled, *width, *height),
                key.as_deref(),
            ),
            Widget::CommandBar { width, key, .. } => {
                (Self::command_bar_layout_style(*width), key.as_deref())
            }
            Widget::MenuFlyout { key, .. } => (Self::menu_flyout_layout_style(), key.as_deref()),
            Widget::TooltipOverlay { .. } => (Self::tooltip_overlay_layout_style(), None),
            Widget::BreadcrumbBar { width, key, .. } => {
                (Self::breadcrumb_bar_layout_style(*width), key.as_deref())
            }
            Widget::SettingsCard { card, width, key } => (
                Self::settings_card_layout_style(card, *width),
                key.as_deref(),
            ),
            Widget::SettingsExpander {
                expander,
                width,
                key,
            } => (
                Self::settings_expander_layout_style(expander, *width),
                key.as_deref(),
            ),
            Widget::Slider { state, width, key } => {
                (Self::slider_layout_style(state, *width), key.as_deref())
            }
            Widget::NumberBox { state, width, key } => {
                (Self::number_box_layout_style(state, *width), key.as_deref())
            }
            Widget::InfoBadge { badge, key } => {
                (self.info_badge_layout_style(badge), key.as_deref())
            }
            Widget::CalendarDatePicker { state, width, key } => (
                Self::calendar_date_picker_layout_style(state.enabled, *width),
                key.as_deref(),
            ),
            Widget::AutoSuggestBox { state, width, key } => (
                Self::auto_suggest_box_layout_style(state.enabled, *width),
                key.as_deref(),
            ),
            Widget::ColorPicker { state, width, key } => (
                Self::color_picker_layout_style(state, *width),
                key.as_deref(),
            ),
            Widget::DataChart {
                chart,
                width,
                height,
                key,
            } => (
                Self::data_chart_layout_style(chart, *width, *height),
                key.as_deref(),
            ),
            Widget::CommandPalette { key, .. } => {
                (Self::command_palette_layout_style(), key.as_deref())
            }
            Widget::ToastStack { key, .. } => (Self::toast_stack_layout_style(), key.as_deref()),
            Widget::CodeEditor {
                state,
                width,
                height,
                key,
            } => (
                Self::code_editor_layout_style(state, *width, *height),
                key.as_deref(),
            ),
            Widget::DockLayout {
                width, height, key, ..
            } => (
                Self::dock_layout_layout_style(*width, *height),
                key.as_deref(),
            ),
            Widget::DiffViewer {
                state,
                width,
                height,
                key,
            } => (
                Self::diff_viewer_layout_style(state, *width, *height),
                key.as_deref(),
            ),
            Widget::StatusBar { width, key, .. } => {
                (Self::status_bar_layout_style(*width), key.as_deref())
            }
            Widget::ContextMenu { key, .. } => (Self::context_menu_layout_style(), key.as_deref()),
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
            | Widget::ModalDialog { .. }
            | Widget::NavigationView { .. }
            | Widget::ContentDialog { .. }
            | Widget::InfoBar { .. }
            | Widget::ToastHost { .. }
            | Widget::SplitPane { .. } => (LayoutStyle::leaf(), None),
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

    pub(crate) fn register_key(&mut self, key: Option<&str>, node_id: NodeId) {
        if let Some(name) = key {
            self.key_to_node.insert(name.to_owned(), node_id);
            self.node_to_key.insert(node_id, name.to_owned());
        }
    }
}

pub(crate) struct EmitContext<'a> {
    widget_node_ids: &'a [NodeId],
    modal_slots: &'a HashMap<NodeId, ModalDialogNodes>,
    pub(crate) nav_slots: &'a HashMap<NodeId, NavViewNodes>,
    pub(crate) content_dialog_slots: &'a HashMap<NodeId, ContentDialogNodes>,
    pub(crate) info_bar_slots: &'a HashMap<NodeId, InfoBarNodes>,
    pub(crate) split_pane_slots: &'a HashMap<NodeId, SplitPaneNodes>,
    cursor: usize,
    next_synthetic_id: u32,
    next_extra_order: usize,
    pub(crate) viewport: Size,
    pub(crate) layouts: &'a ComputedLayout,
    pub(crate) theme: &'a FluentTheme,
    pub(crate) input_state: &'a InputState,
    pub(crate) text_measurer: &'a dyn TextMeasurer,
    pub(crate) display_list: DisplayList,
    pub(crate) popup_commands: DisplayList,
    pub(crate) toast_commands: DisplayList,
    pub(crate) tooltip_commands: DisplayList,
    pub(crate) modal_commands: DisplayList,
    extra_interactive_nodes: Vec<InteractiveNode>,
    extra_key_to_node: HashMap<String, NodeId>,
    extra_node_to_key: HashMap<NodeId, String>,
    extra_rects: HashMap<NodeId, Rect>,
    pub(crate) scroll_views: Vec<ScrollViewMetrics>,
    pub(crate) list_views: Vec<ListViewMetrics>,
    pub(crate) navigation_views: Vec<NavigationViewMetrics>,
    pub(crate) data_grids: Vec<DataGridMetrics>,
    pub(crate) combo_boxes: Vec<ComboBoxMetrics>,
    pub(crate) tab_views: Vec<TabViewMetrics>,
    pub(crate) tree_views: Vec<TreeViewMetrics>,
    pub(crate) command_bars: Vec<CommandBarMetrics>,
    pub(crate) menu_flyouts: Vec<MenuFlyoutMetrics>,
    pub(crate) tooltips: Vec<TooltipMetrics>,
    pub(crate) breadcrumb_bars: Vec<BreadcrumbBarMetrics>,
    pub(crate) split_panes: Vec<SplitPaneMetrics>,
    pub(crate) settings_expanders: Vec<SettingsExpanderMetrics>,
    pub(crate) sliders: Vec<SliderMetrics>,
    pub(crate) number_boxes: Vec<NumberBoxMetrics>,
    pub(crate) date_pickers: Vec<CalendarDatePickerMetrics>,
    pub(crate) auto_suggest_boxes: Vec<AutoSuggestBoxMetrics>,
    pub(crate) color_pickers: Vec<ColorPickerMetrics>,
    pub(crate) data_charts: Vec<DataChartMetrics>,
    pub(crate) command_palettes: Vec<CommandPaletteMetrics>,
    pub(crate) toast_stacks: Vec<ToastStackMetrics>,
    pub(crate) code_editors: Vec<CodeEditorMetrics>,
    pub(crate) dock_layouts: Vec<DockLayoutMetrics>,
    pub(crate) diff_viewers: Vec<DiffViewerMetrics>,
    pub(crate) status_bars: Vec<StatusBarMetrics>,
    pub(crate) context_menus: Vec<ContextMenuMetrics>,
    pub(crate) pending_help_text: Vec<(String, String)>,
    pub(crate) a11y_nodes: Vec<AccessibleNode>,
}

impl EmitContext<'_> {
    pub(crate) fn alloc_synthetic_node_id(&mut self) -> NodeId {
        let id = NodeId::new(self.next_synthetic_id);
        self.next_synthetic_id = self.next_synthetic_id.saturating_add(1);
        id
    }

    pub(crate) fn next_extra_order(&mut self) -> usize {
        let ord = self.next_extra_order;
        self.next_extra_order = self.next_extra_order.saturating_add(1);
        ord
    }

    pub(crate) fn push_extra_interactive(&mut self, node: InteractiveNode, key: Option<String>) {
        self.extra_rects.insert(node.id, node.rect);
        if let Some(k) = key {
            self.extra_key_to_node.insert(k.clone(), node.id);
            self.extra_node_to_key.insert(node.id, k);
        }
        self.extra_interactive_nodes.push(node);
    }

    /// Emits draw commands and accessibility nodes for `widget`, returning the
    /// [`NodeId`]s of accessible nodes contributed to the enclosing accessible parent.
    #[allow(clippy::too_many_lines)]
    pub(crate) fn emit(&mut self, widget: &Widget) -> Vec<NodeId> {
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
            | Widget::ModalDialog { .. }
            | Widget::ListView { .. } => self.emit_phase9b_control(node_id, rect, widget),
            Widget::NavigationView {
                title,
                items,
                selected_index,
                focused_index,
                can_go_back,
                content,
                key,
                ..
            } => self.emit_navigation_view(
                node_id,
                title,
                items,
                *selected_index,
                *focused_index,
                *can_go_back,
                content,
                key.as_deref(),
            ),
            Widget::DataGrid {
                columns,
                total_rows,
                row_height,
                header_height,
                overscan,
                scroll_offset_y,
                scroll_offset_x,
                selected_row,
                hovered_row,
                sort,
                row_order,
                row_provider,
                enabled,
                key,
                ..
            } => self.emit_data_grid(
                node_id,
                rect,
                columns,
                *total_rows,
                *row_height,
                *header_height,
                *overscan,
                *scroll_offset_y,
                *scroll_offset_x,
                *selected_row,
                *hovered_row,
                *sort,
                row_order.as_deref(),
                row_provider,
                *enabled,
                key.as_deref(),
            ),
            Widget::ComboBox {
                label,
                placeholder,
                items,
                selected_index,
                highlighted_index,
                expanded,
                enabled,
                key,
                ..
            } => self.emit_combo_box(
                node_id,
                rect,
                label,
                placeholder,
                items,
                *selected_index,
                *highlighted_index,
                *expanded,
                *enabled,
                key.as_deref(),
            ),
            Widget::ContentDialog {
                title,
                body,
                primary_label,
                secondary_label,
                close_label,
                default_button,
                animation_progress,
                ..
            } => self.emit_content_dialog(
                node_id,
                rect,
                title,
                body,
                primary_label.as_deref(),
                secondary_label.as_deref(),
                close_label.as_deref(),
                *default_button,
                *animation_progress,
            ),
            Widget::InfoBar {
                title,
                message,
                severity,
                action,
                open,
                ..
            } => self.emit_info_bar(
                node_id,
                rect,
                title,
                message,
                *severity,
                action.as_ref(),
                *open,
            ),
            Widget::ToastHost { entries, key } => {
                self.emit_toast_host(rect, entries, key.as_deref())
            }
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
            Widget::ProgressBar {
                mode,
                status,
                phase,
                label,
                ..
            } => self.emit_progress_bar_rich(node_id, rect, *mode, *status, *phase, label),
            Widget::ProgressRing {
                mode,
                status,
                phase,
                label,
                stroke_width,
                ..
            } => {
                self.emit_progress_ring(node_id, rect, *mode, *status, *phase, *stroke_width, label)
            }
            Widget::TabView {
                tabs,
                active_index,
                hovered_index,
                show_add_button,
                key,
                ..
            } => self.emit_tab_view(
                node_id,
                rect,
                tabs,
                *active_index,
                *hovered_index,
                *show_add_button,
                key.as_deref(),
            ),
            Widget::TreeView {
                state,
                enabled,
                key,
                ..
            } => self.emit_tree_view(node_id, rect, state, *enabled, key.as_deref()),
            Widget::CommandBar { state, key, .. } => {
                self.emit_command_bar(node_id, rect, state, key.as_deref())
            }
            Widget::MenuFlyout {
                items,
                open,
                anchor,
                highlighted_index,
                key,
            } => self.emit_menu_flyout(
                node_id,
                *open,
                *anchor,
                items,
                *highlighted_index,
                key.as_deref(),
            ),
            Widget::TooltipOverlay { state } => self.emit_tooltip_overlay(state),
            Widget::BreadcrumbBar { state, key, .. } => {
                self.emit_breadcrumb_bar(node_id, rect, state, key.as_deref())
            }
            Widget::SplitPane {
                state,
                primary,
                secondary,
                key,
                ..
            } => self.emit_split_pane(node_id, rect, state, primary, secondary, key.as_deref()),
            Widget::SettingsCard { card, key, .. } => {
                self.emit_settings_card(node_id, rect, card, key.as_deref())
            }
            Widget::SettingsExpander { expander, key, .. } => {
                self.emit_settings_expander(node_id, rect, expander, key.as_deref())
            }
            Widget::Slider { state, key, .. } => {
                self.emit_slider(node_id, rect, state, key.as_deref())
            }
            Widget::NumberBox { state, key, .. } => {
                self.emit_number_box(node_id, rect, state, key.as_deref())
            }
            Widget::InfoBadge { badge, .. } => self.emit_info_badge(node_id, rect, badge),
            Widget::CalendarDatePicker { state, key, .. } => {
                self.emit_calendar_date_picker(node_id, rect, state, key.as_deref())
            }
            Widget::AutoSuggestBox { state, key, .. } => {
                self.emit_auto_suggest_box(node_id, rect, state, key.as_deref())
            }
            Widget::ColorPicker { state, key, .. } => {
                self.emit_color_picker(node_id, rect, state, key.as_deref())
            }
            Widget::DataChart { chart, key, .. } => {
                self.emit_data_chart(node_id, rect, chart, key.as_deref())
            }
            Widget::CommandPalette { state, key } => {
                self.emit_command_palette(node_id, rect, state, key.as_deref())
            }
            Widget::ToastStack { state, key } => {
                self.emit_toast_stack(node_id, rect, state, key.as_deref())
            }
            Widget::CodeEditor { state, key, .. } => {
                self.emit_code_editor(node_id, rect, state, key.as_deref())
            }
            Widget::DockLayout {
                state,
                min_pane_px,
                divider_px,
                key,
                ..
            } => self.emit_dock_layout(
                node_id,
                rect,
                state,
                *min_pane_px,
                *divider_px,
                key.as_deref(),
            ),
            Widget::DiffViewer { state, key, .. } => {
                self.emit_diff_viewer(node_id, rect, state, key.as_deref())
            }
            Widget::StatusBar { state, key, .. } => {
                self.emit_status_bar(node_id, rect, state, key.as_deref())
            }
            Widget::ContextMenu { state, key } => {
                self.emit_context_menu(node_id, state, key.as_deref())
            }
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
                thumb_progress,
                on_label,
                off_label,
                enabled,
                ..
            } => self.emit_toggle_switch(
                node_id,
                rect,
                label,
                *on,
                *thumb_progress,
                on_label.as_deref(),
                off_label.as_deref(),
                *enabled,
            ),
            Widget::ListView {
                total_items,
                item_height,
                overscan,
                scroll_offset_y,
                selected_index,
                hovered_index,
                item_provider,
                enabled,
                key,
                ..
            } => self.emit_list_view(
                node_id,
                rect,
                *total_items,
                *item_height,
                *overscan,
                *scroll_offset_y,
                *selected_index,
                *hovered_index,
                item_provider,
                *enabled,
                key.as_deref(),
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
        let mut node =
            AccessibleNode::new(node_id, AccessibleRole::Group, key.unwrap_or("Card"), rect);
        node.children = child_ids;
        self.a11y_nodes.push(node);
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
        self.a11y_nodes.push(AccessibleNode::new(
            node_id,
            AccessibleRole::Text,
            content,
            rect,
        ));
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
        let mut node = AccessibleNode::new(node_id, AccessibleRole::Button, label, rect);
        node.enabled = enabled;
        node.focused = self.input_state.is_focused(node_id) && enabled;
        self.a11y_nodes.push(node);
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
        self.a11y_nodes.push(AccessibleNode::new(
            node_id,
            AccessibleRole::Text,
            label,
            rect,
        ));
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

        let mut node = AccessibleNode::new(node_id, AccessibleRole::ScrollArea, scroll_key, rect);
        node.value = Some(format!(
            "{:.0}%",
            (resolved.scroll_fraction() * 100.0).round()
        ));
        node.children = child_ids;
        self.a11y_nodes.push(node);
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
        let mut node =
            AccessibleNode::new(node_id, AccessibleRole::TextInput, accessible_name, rect);
        node.value = Some(text.to_owned());
        node.enabled = enabled;
        node.focused = focused;
        self.a11y_nodes.push(node);
        vec![node_id]
    }

    #[allow(clippy::too_many_arguments)]
    fn emit_toggle_switch(
        &mut self,
        node_id: NodeId,
        rect: Rect,
        label: &str,
        on: bool,
        thumb_progress: Option<f32>,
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

        let progress = thumb_progress.map_or(if on { 1.0 } else { 0.0 }, |v| v.clamp(0.0, 1.0));
        let (off_fill, off_stroke, off_thumb) = toggle_colors(false, enabled, state, self.theme);
        let (on_fill, _, on_thumb) = toggle_colors(true, enabled, state, self.theme);
        let track_fill = off_fill.lerp(on_fill, progress);
        let thumb_color = off_thumb.lerp(on_thumb, progress);
        let track_stroke = if progress < 0.5 { off_stroke } else { None };

        self.display_list
            .fill_rounded_rect(track_rect, track_radius, track_fill);
        if let Some(stroke) = track_stroke {
            self.display_list
                .stroke_rounded_rect(track_rect, track_radius, stroke, 1.0);
        }

        let thumb_size = 12.0;
        let off_x = track_rect.left() + 4.0;
        let on_x = track_rect.right() - thumb_size - 4.0;
        let thumb_x = off_x + (on_x - off_x) * progress;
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
        let mut node = AccessibleNode::new(node_id, AccessibleRole::ToggleSwitch, label, rect);
        node.value = Some(state_text.to_owned());
        node.enabled = enabled;
        node.focused = focused;
        node.checked = Some(on);
        self.a11y_nodes.push(node);
        vec![node_id]
    }

    #[allow(clippy::too_many_arguments)]
    fn emit_list_view(
        &mut self,
        node_id: NodeId,
        rect: Rect,
        total_items: usize,
        item_height: f32,
        overscan: usize,
        scroll_offset_y: f32,
        selected_index: Option<usize>,
        hovered_index: Option<usize>,
        item_provider: &VirtualItemProvider,
        enabled: bool,
        key: Option<&str>,
    ) -> Vec<NodeId> {
        let focused = enabled && self.input_state.is_focused(node_id);
        let vp = VirtualListViewport::new(
            total_items,
            item_height,
            rect.height,
            scroll_offset_y,
            overscan,
        );
        let visible = vp.visible_range();
        let scroll_state = vp.scroll_state();

        let radius = FluentCornerRadius::card();
        self.display_list
            .fill_rounded_rect(rect, radius, self.theme.control_fill);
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

        let inner_clip = rect.inset(Edges::all(1.0));
        self.display_list.push_clip(inner_clip);

        let row_width = (rect.width - SCROLLBAR_RESERVE_WIDTH - 8.0).max(0.0);
        let mut child_a11y_ids = Vec::with_capacity(visible.len());

        for row_idx in visible.indices() {
            #[allow(clippy::cast_precision_loss)]
            let row_y =
                rect.y + visible.first_item_y + ((row_idx - visible.start) as f32) * item_height;
            let row_rect = Rect::new(
                rect.x + 4.0,
                row_y + 1.0,
                row_width,
                (item_height - 2.0).max(0.0),
            );
            let row_state = if selected_index == Some(row_idx) {
                ListRowVisualState::Selected
            } else if hovered_index == Some(row_idx) {
                ListRowVisualState::Hovered
            } else {
                ListRowVisualState::Normal
            };
            let item_a11y_id = self.emit_list_view_row(
                node_id,
                row_idx,
                total_items,
                row_rect,
                ListRowFlags {
                    state: row_state,
                    list_focused: focused,
                    enabled,
                },
                item_provider,
            );
            child_a11y_ids.push(item_a11y_id);
        }

        self.display_list.pop_clip();
        self.emit_overlay_scrollbar(rect, scroll_state);

        let list_key = key.unwrap_or("list_view").to_owned();
        self.scroll_views.push(ScrollViewMetrics {
            node_id,
            key: list_key.clone(),
            rect,
            state: scroll_state,
        });
        self.list_views.push(ListViewMetrics {
            node_id,
            key: list_key.clone(),
            rect,
            total_items,
            item_height,
            scroll_offset_y: scroll_state.offset_y,
            overscan,
            visible,
            selected_index,
        });

        let summary = selected_index.map_or_else(
            || format!("{total_items} items"),
            |sel| format!("Selected {} of {total_items}", sel + 1),
        );
        let mut node = AccessibleNode::new(node_id, AccessibleRole::List, list_key, rect);
        node.value = Some(summary);
        node.enabled = enabled;
        node.focused = focused;
        node.size_of_set = Some(total_items);
        node.children = child_a11y_ids;
        self.a11y_nodes.push(node);
        vec![node_id]
    }

    fn emit_list_view_row(
        &mut self,
        list_node_id: NodeId,
        row_idx: usize,
        total_items: usize,
        row_rect: Rect,
        flags: ListRowFlags,
        item_provider: &VirtualItemProvider,
    ) -> NodeId {
        let row_radius = FluentCornerRadius::control();
        match flags.state {
            ListRowVisualState::Selected => {
                self.display_list.fill_rounded_rect(
                    row_rect,
                    row_radius,
                    self.theme.accent_fill.with_alpha(0.18),
                );
                let pill_h = (row_rect.height * 0.56).clamp(10.0, 20.0);
                let pill_rect = Rect::new(
                    row_rect.x + 2.0,
                    row_rect.y + (row_rect.height - pill_h) * 0.5,
                    3.0,
                    pill_h,
                );
                self.display_list.fill_rounded_rect(
                    pill_rect,
                    CornerRadius::uniform(1.5),
                    self.theme.accent_fill,
                );
            }
            ListRowVisualState::Hovered => {
                self.display_list.fill_rounded_rect(
                    row_rect,
                    row_radius,
                    self.theme.control_fill_hover,
                );
            }
            ListRowVisualState::Normal => {}
        }

        let item = item_provider.item(row_idx);
        self.emit_list_row_text(row_rect, &item, flags);

        let is_selected = matches!(flags.state, ListRowVisualState::Selected);
        let item_a11y_id = self.alloc_synthetic_node_id();
        let mut item_node =
            AccessibleNode::new(item_a11y_id, AccessibleRole::ListItem, item.title, row_rect);
        item_node.parent = Some(list_node_id);
        item_node.value = item.subtitle;
        item_node.enabled = flags.enabled;
        item_node.focused = flags.list_focused && is_selected;
        item_node.selected = Some(is_selected);
        item_node.position_in_set = Some(row_idx + 1);
        item_node.size_of_set = Some(total_items);
        self.a11y_nodes.push(item_node);
        item_a11y_id
    }

    fn emit_list_row_text(
        &mut self,
        row_rect: Rect,
        item: &crate::widget::VirtualItem,
        flags: ListRowFlags,
    ) {
        let text_left = row_rect.x + 12.0;
        let badge_reserve = if item.badge.is_some() { 96.0 } else { 0.0 };
        let text_width = (row_rect.right() - text_left - badge_reserve - 8.0).max(0.0);
        let title_color = if flags.enabled {
            self.theme.text_primary
        } else {
            self.theme.text_disabled
        };
        let title_style = if matches!(flags.state, ListRowVisualState::Selected) {
            TextStyle::BodyStrong.style_id()
        } else {
            TextStyle::Body.style_id()
        };

        if let Some(subtitle) = &item.subtitle {
            let half_h = (row_rect.height * 0.5).max(12.0);
            self.display_list.draw_text(
                Rect::new(text_left, row_rect.y + 1.0, text_width, half_h),
                &item.title,
                title_style,
                title_color,
                TextAlign::Start,
            );
            self.display_list.draw_text(
                Rect::new(
                    text_left,
                    row_rect.y + half_h - 1.0,
                    text_width,
                    (row_rect.height - half_h).max(10.0),
                ),
                subtitle,
                TextStyle::Caption.style_id(),
                self.theme.text_secondary,
                TextAlign::Start,
            );
        } else {
            self.display_list.draw_text(
                Rect::new(text_left, row_rect.y, text_width, row_rect.height),
                &item.title,
                title_style,
                title_color,
                TextAlign::Start,
            );
        }

        if let Some(badge) = &item.badge {
            self.display_list.draw_text(
                Rect::new(
                    row_rect.right() - badge_reserve - 4.0,
                    row_rect.y,
                    badge_reserve,
                    row_rect.height,
                ),
                badge,
                TextStyle::Caption.style_id(),
                self.theme.accent_fill,
                TextAlign::End,
            );
        }
    }

    pub(crate) fn emit_overlay_scrollbar(&mut self, rect: Rect, scroll_state: ScrollState) {
        if !scroll_state.can_scroll() {
            return;
        }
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
            scroll_state.thumb_metrics(track_rect.height, SCROLLBAR_MIN_THUMB_HEIGHT)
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

        let mut node = AccessibleNode::new(node_id, AccessibleRole::CheckBox, label, rect);
        node.enabled = enabled;
        node.focused = focused;
        node.checked = Some(checked);
        self.a11y_nodes.push(node);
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
            any_focused |= self.emit_modal_action_button(
                slots.card,
                sec_id,
                sec_rect,
                sec_label,
                ButtonVariant::Standard,
            );
            dialog_children.push(sec_id);
        }

        if let Some(pri_rect) = self.layouts.rect(slots.primary) {
            any_focused |= self.emit_modal_action_button(
                slots.card,
                slots.primary,
                pri_rect,
                primary_label,
                ButtonVariant::Accent,
            );
            dialog_children.push(slots.primary);
        }

        let mut dlg_node =
            AccessibleNode::new(slots.card, AccessibleRole::Dialog, title, card_rect);
        dlg_node.value = Some(body.to_owned());
        dlg_node.focused = any_focused;
        dlg_node.children = dialog_children;
        self.a11y_nodes.push(dlg_node);
        vec![slots.card]
    }

    fn emit_modal_action_button(
        &mut self,
        dialog_id: NodeId,
        button_id: NodeId,
        rect: Rect,
        label: &str,
        variant: ButtonVariant,
    ) -> bool {
        self.emit_button(button_id, rect, label, variant, true);
        let focused = self.input_state.is_focused(button_id);
        let mut btn_node = AccessibleNode::new(button_id, AccessibleRole::Button, label, rect);
        btn_node.parent = Some(dialog_id);
        btn_node.focused = focused;
        self.a11y_nodes.push(btn_node);
        focused
    }

    pub(crate) fn emit_button(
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

    pub(crate) fn emit_button_into_modal(
        &mut self,
        node_id: NodeId,
        rect: Rect,
        label: &str,
        variant: ButtonVariant,
        opacity: f32,
    ) {
        let visual_state = resolve_button_state(true, node_id, self.input_state);
        let colors = button_colors(variant, visual_state, self.theme);
        let radius = FluentCornerRadius::control();

        if colors.fill.a > 0.0 {
            self.modal_commands.fill_rounded_rect(
                rect,
                radius,
                colors.fill.with_alpha(colors.fill.a * opacity),
            );
        }
        if let Some(stroke) = colors.stroke {
            self.modal_commands.stroke_rounded_rect(
                rect,
                radius,
                stroke.with_alpha(stroke.a * opacity),
                1.0,
            );
        }
        if self.input_state.is_focused(node_id) {
            let ring_rect = rect.inset(Edges::all(1.5));
            self.modal_commands.stroke_rounded_rect(
                ring_rect,
                radius,
                self.theme.focus_ring.with_alpha(opacity),
                2.0,
            );
        }
        self.modal_commands.draw_text(
            rect,
            label,
            TextStyle::BodyStrong.style_id(),
            colors.text.with_alpha(colors.text.a * opacity),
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ListRowVisualState {
    Normal,
    Hovered,
    Selected,
}

#[derive(Debug, Clone, Copy)]
struct ListRowFlags {
    state: ListRowVisualState,
    list_focused: bool,
    enabled: bool,
}

fn textbox_layout_style(enabled: bool, width: Length) -> LayoutStyle {
    let interaction = if enabled {
        InteractionMode::TextInput
    } else {
        InteractionMode::Disabled
    };
    LayoutStyle::leaf()
        .with_width(width)
        .with_height(Length::Fixed(36.0))
        .with_min_size(160.0, 36.0)
        .with_interaction(interaction)
}

fn listview_layout_style(
    viewport_height: f32,
    enabled: bool,
    width: Length,
    height: Length,
) -> LayoutStyle {
    LayoutStyle::leaf()
        .with_width(width)
        .with_height(height)
        .with_min_size(180.0, viewport_height.max(32.0))
        .with_interaction(enabled_focusable(enabled))
}

pub(crate) fn enabled_focusable(enabled: bool) -> InteractionMode {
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

    #[test]
    fn virtualized_list_view_25k_rows_proves_strict_o_visible_bounds() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        use crate::widget::ListViewState;

        let provider_calls = Arc::new(AtomicUsize::new(0));
        let calls_ref = Arc::clone(&provider_calls);

        let mut list_state = ListViewState::new(25_000, 32.0, 320.0);
        list_state.overscan = 2;
        list_state.set_scroll_offset(12_500.0 * 32.0);
        list_state.select(Some(12_500));

        let root = Widget::list_view_labels(
            list_state.total_items,
            list_state.item_height,
            list_state.viewport_height,
            list_state.scroll_offset_y,
            move |idx| {
                calls_ref.fetch_add(1, Ordering::Relaxed);
                format!("Row #{}", idx + 1)
            },
        )
        .overscan(list_state.overscan)
        .selected_index(list_state.selected_index)
        .key("huge_list");

        let theme = FluentTheme::dark();
        let input = InputState::new();
        let scene = build_scene(
            &root,
            Size::new(640.0, 320.0),
            &theme,
            &input,
            &EstimatedTextMeasurer,
        );

        let metrics = scene.list_view_by_key("huge_list");
        assert!(metrics.is_some());
        if let Some(m) = metrics {
            assert_eq!(m.visible.start, 12_498);
            assert_eq!(m.visible.end, 12_512);
            assert_eq!(m.visible.len(), 14);
        }

        // Strict O(visible) proof: provider calls, ListItem nodes, and DrawCommands are
        // bounded by visible rows + 2*overscan, NEVER proportional to 25,000.
        assert_eq!(provider_calls.load(Ordering::Relaxed), 14);

        let list_items = scene
            .accessibility
            .fragments_by_role(AccessibleRole::ListItem);
        assert!(
            list_items.len() <= 16,
            "expected <= 16 materialized ListItem nodes, got {}",
            list_items.len()
        );
        assert_eq!(list_items.len(), 14);

        assert!(
            scene.commands.len() < 120,
            "expected < 120 DrawCommands for 25,000-row ListView, got {}",
            scene.commands.len()
        );

        // Tree integrity & set-position metadata ("Row 12,501 of 25,000").
        assert!(scene.accessibility.verify_tree_integrity().is_ok());
        let selected_node = list_items.iter().find(|n| n.selected == Some(true));
        assert!(selected_node.is_some());
        if let Some(sel) = selected_node {
            assert_eq!(sel.name, "Row #12501");
            assert_eq!(sel.position_in_set, Some(12_501));
            assert_eq!(sel.size_of_set, Some(25_000));
            assert!(sel.parent.is_some());
        }
    }

    #[test]
    fn list_view_state_supports_click_and_keyboard_navigation() {
        use forge_ui_core::{KeyEvent, Modifiers};

        use crate::widget::ListViewState;

        let mut state = ListViewState::new(10_000, 32.0, 256.0);
        // Click row at local_y = 80.0 (row index 2).
        assert_eq!(state.handle_click(80.0), Some(2));
        assert_eq!(state.selected_index, Some(2));

        // Down -> 3, Up -> 2, End -> 9_999, Home -> 0.
        assert!(state.handle_key(KeyEvent::Down(Modifiers::NONE)));
        assert_eq!(state.selected_index, Some(3));
        assert!(state.handle_key(KeyEvent::Up(Modifiers::NONE)));
        assert_eq!(state.selected_index, Some(2));
        assert!(state.handle_key(KeyEvent::End(Modifiers::NONE)));
        assert_eq!(state.selected_index, Some(9_999));
        assert!(state.scroll_offset_y > 300_000.0);
        assert!(state.handle_key(KeyEvent::Home(Modifiers::NONE)));
        assert_eq!(state.selected_index, Some(0));
        assert!(state.scroll_offset_y.abs() < f32::EPSILON);
    }
}
