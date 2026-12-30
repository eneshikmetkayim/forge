//! Fluent 2 Design System tokens, typography ramp, and declarative UI components for
//! **FORGE** desktop applications (ADR-004).
//!
//! `forge-ui-fluent` compiles declarative [`Widget`] trees into `forge-ui-core` retained
//! layouts, [`DrawCommand`](forge_ui_core::DrawCommand) display lists, and synchronized
//! [`AccessibilityTree`](forge_ui_core::AccessibilityTree) snapshots without any OS
//! dependency or `unsafe` code.
//!
//! # Examples
//!
//! ```
//! use forge_ui_core::{AccessibleRole, EstimatedTextMeasurer, InputState, Size};
//! use forge_ui_fluent::{ButtonVariant, ComponentTree, FluentTheme, TextStyle, Widget};
//!
//! let tree = ComponentTree::new(Widget::card(vec![
//!     Widget::text("FORGE Fluent 2", TextStyle::Title),
//!     Widget::button("Run", ButtonVariant::Accent).key("run_btn"),
//! ]));
//! let scene = tree.build_scene(
//!     Size::new(480.0, 320.0),
//!     &FluentTheme::dark(),
//!     &InputState::new(),
//!     &EstimatedTextMeasurer,
//! );
//! assert!(scene.rect_by_key("run_btn").is_some());
//! assert!(scene.accessibility.has_role(AccessibleRole::Button));
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod auto_suggest;
pub mod badge;
pub mod breadcrumb;
pub mod chart;
pub mod code_editor;
pub mod color_picker;
pub mod combo_box;
pub mod command_bar;
pub mod command_palette;
pub mod content_dialog;
pub mod data_grid;
pub mod date_picker;
pub mod diff_viewer;
pub mod dock_layout;
pub mod info_bar;
pub mod nav_view;
pub mod numeric;
pub mod progress;
pub mod scene;
mod scene_controls;
pub mod scene_ide;
pub mod scene_pickers;
pub mod scene_productivity;
pub mod scene_settings;
pub mod scene_workspace;
pub mod settings;
pub mod split_pane;
pub mod status_bar;
pub mod tab_view;
pub mod theme;
pub mod toast_host;
pub mod tooltip;
pub mod tree_view;
pub mod widget;

pub use auto_suggest::{
    AutoSuggestBox, AutoSuggestOutcome, AutoSuggestUiaMetadata, DEFAULT_MAX_VISIBLE_SUGGESTIONS,
    RankedSuggestion,
};
pub use badge::{DEFAULT_INFO_BADGE_MAX_DISPLAY, InfoBadge, InfoBadgeSeverity, InfoBadgeVariant};
pub use breadcrumb::{
    BreadcrumbBar, BreadcrumbEntry, BreadcrumbItem, BreadcrumbNavigation, UiaBreadcrumbLink,
    UiaBreadcrumbMetadata,
};
pub use chart::{
    ChartAxisTick, ChartColorToken, ChartKind, ChartLayout, ChartPlottedPoint, ChartPoint,
    ChartSeries, ChartTooltipHit, DataChart,
};
pub use code_editor::{
    BracketMatch, CodeEditorState, CodeEditorUiaMetadata, DEFAULT_CODE_LINE_HEIGHT_PX,
    DEFAULT_CODE_VIEWPORT_HEIGHT_PX, FindMatch, FindOptions, SelectionMode, SyntaxLanguage,
    SyntaxSpan, TextPosition, TextSelection, TokenKind, tokenize_line,
};
pub use color_picker::{
    ColorChannel, ColorParseError, ColorPicker, HsvColor, RgbColor, WCAG_AA_LARGE_THRESHOLD,
    WCAG_AA_NORMAL_THRESHOLD, WCAG_AAA_LARGE_THRESHOLD, WCAG_AAA_NORMAL_THRESHOLD,
    WcagContrastReport, contrast_ratio, default_fluent_swatches, meets_wcag_aa, meets_wcag_aaa,
    relative_luminance,
};
pub use combo_box::{COMBO_TYPE_AHEAD_RESET_MS, ComboBoxState};
pub use command_bar::{
    COMMAND_BAR_HEIGHT, COMMAND_BAR_OVERFLOW_BUTTON_WIDTH, COMMAND_BAR_SEPARATOR_WIDTH,
    CommandBarItem, CommandBarPartition, CommandBarState, MENU_FLYOUT_ITEM_HEIGHT,
    MENU_FLYOUT_SEPARATOR_HEIGHT, MenuFlyoutItem, MenuFlyoutOutcome, MenuFlyoutState,
};
pub use command_palette::{
    CommandPaletteEvent, CommandPaletteItem, CommandPaletteState, CommandPaletteUiaMetadata,
    DEFAULT_PALETTE_MAX_VISIBLE, DEFAULT_PALETTE_PAGE_STEP, RankedCommand, fuzzy_score,
};
pub use content_dialog::{
    CONTENT_DIALOG_CLOSE_MS, CONTENT_DIALOG_MIN_SCALE, CONTENT_DIALOG_OPEN_MS,
    ContentDialogDefaultButton, ContentDialogResult, ContentDialogState,
};
pub use data_grid::{
    DATA_GRID_H_SCROLL_STEP, DATA_GRID_HEADER_HEIGHT, DataGridColumn, DataGridRow,
    DataGridRowProvider, DataGridSort, DataGridState, SortDirection,
};
pub use date_picker::{
    CALENDAR_GRID_CELLS, CALENDAR_GRID_COLS, CALENDAR_GRID_ROWS, CalendarDate, CalendarDateError,
    CalendarDatePicker, CalendarDatePickerUiaMetadata, CalendarGridCell, MAX_CALENDAR_YEAR,
    MIN_CALENDAR_YEAR, Weekday, days_in_month, is_leap_year, month_name,
};
pub use diff_viewer::{
    DEFAULT_DIFF_ROW_HEIGHT_PX, DEFAULT_DIFF_VIEWPORT_HEIGHT_PX, DEFAULT_MAX_DIFF_LINES,
    DiffDocument, DiffHunk, DiffRow, DiffRowKind, DiffStats, DiffViewMode, DiffViewerState,
    DiffViewerUiaMetadata, compute_line_diff, compute_line_diff_bounded,
};
pub use dock_layout::{
    DOCK_DEFAULT_DIVIDER_PX, DOCK_DEFAULT_MIN_PANE_PX, DOCK_DEFAULT_RATIO, DOCK_MAX_RATIO,
    DOCK_MIN_RATIO, DOCK_PANE_HEADER_HEIGHT_PX, DockAxis, DockDividerRect, DockLayout,
    DockLayoutGeometry, DockLayoutJsonError, DockNode, DockPaneRect, DockTab, DockZone,
    SplitBranch,
};
pub use info_bar::{InfoBarAction, InfoBarSeverity, ToastEntry};
pub use nav_view::{
    NAV_BREAKPOINT_COMPACT, NAV_BREAKPOINT_EXPANDED, NAV_HEADER_HEIGHT_MINIMAL,
    NAV_PANE_WIDTH_COMPACT, NAV_PANE_WIDTH_EXPANDED, NavigationItem, NavigationPaneMode,
    NavigationViewState,
};
pub use numeric::{NumberBox, Slider, SliderOrientation, UiaRangeMetadata};
pub use progress::{
    PROGRESS_DEFAULT_CYCLE_SECS, PROGRESS_RING_DEFAULT_DIAMETER, ProgressMode, ProgressState,
    ProgressStatus, sanitize_progress_ratio,
};
pub use scene::{
    BuiltScene, ComboBoxMetrics, DataGridMetrics, ListViewMetrics, NavigationViewMetrics,
    ScrollViewMetrics, build_scene,
};
pub use scene_ide::{ContextMenuMetrics, DiffViewerMetrics, DockLayoutMetrics, StatusBarMetrics};
pub use scene_pickers::{
    AutoSuggestBoxMetrics, CalendarDatePickerMetrics, ColorPickerMetrics, DataChartMetrics,
};
pub use scene_productivity::{
    CommandBarMetrics, MenuFlyoutMetrics, TabViewMetrics, TooltipMetrics, TreeViewMetrics,
};
pub use scene_settings::{
    BreadcrumbBarMetrics, KEY_SETTINGS_BREADCRUMB, KEY_SETTINGS_DISPLAY_EXPANDER,
    KEY_SETTINGS_FONT_NUMBER_BOX, KEY_SETTINGS_FONT_SLIDER, KEY_SETTINGS_INSPECTOR_EXPANDER,
    KEY_SETTINGS_LOCKED_TARGET, KEY_SETTINGS_PINNED_PREFIX, KEY_SETTINGS_PROFILE_CARD,
    KEY_SETTINGS_REDO_BTN, KEY_SETTINGS_SCALE_NUMBER_BOX, KEY_SETTINGS_SCALE_SLIDER,
    KEY_SETTINGS_SPLIT, KEY_SETTINGS_STATUS_BADGE, KEY_SETTINGS_UNDO_BADGE, KEY_SETTINGS_UNDO_BTN,
    NumberBoxMetrics, PinnedSettingItem, SettingsExpanderMetrics, SettingsInspectorState,
    SettingsSnapshot, SliderMetrics, SplitPaneMetrics,
};
pub use scene_workspace::{CodeEditorMetrics, CommandPaletteMetrics, ToastStackMetrics};
pub use settings::{
    EXPANDER_DEFAULT_ANIMATION_MS, ExpandDirection, Expander, SettingsActionSlot, SettingsCard,
    SettingsExpander, UiaExpandCollapseMetadata,
};
pub use split_pane::{
    SPLIT_PANE_DEFAULT_DIVIDER_THICKNESS, SPLIT_PANE_DEFAULT_KEYBOARD_STEP,
    SPLIT_PANE_DEFAULT_RATIO, SplitOrientation, SplitPane,
};
pub use status_bar::{
    CONTEXT_MENU_ITEM_HEIGHT_PX, CONTEXT_MENU_MAX_WIDTH_PX, CONTEXT_MENU_MIN_WIDTH_PX,
    CONTEXT_MENU_PADDING_PX, CONTEXT_MENU_SEPARATOR_HEIGHT_PX, CONTEXT_MENU_VIEWPORT_MARGIN_PX,
    ContextMenuItem, ContextMenuOutcome, ContextMenuPanel, ContextMenuState, STATUS_BAR_HEIGHT_PX,
    StatusBarAlignment, StatusBarItem, StatusBarSeverity, StatusBarState,
};
pub use tab_view::{TAB_STRIP_HEIGHT, TabItem, TabViewState};
pub use theme::{
    FluentAccentRamp, FluentCornerRadius, FluentSpacing, FluentTheme, FontWeight, TextStyle,
    TextStyleMetrics, ThemeMode,
};
pub use toast_host::{
    DEFAULT_TOAST_MAX_VISIBLE, ToastHostEvent, ToastHostState, ToastItem, ToastSeverity,
};
pub use tooltip::{
    TOOLTIP_DEFAULT_HIDE_DELAY_SECS, TOOLTIP_DEFAULT_SHOW_DELAY_SECS, TOOLTIP_TARGET_GAP,
    TOOLTIP_VIEWPORT_MARGIN, TooltipPhase, TooltipPlacement, TooltipState,
};
pub use tree_view::{
    TREE_INDENT_STEP, TREE_ROW_HEIGHT, TreeNode, TreeNodeId, TreeViewError, TreeViewState,
    VisibleTreeRow,
};
pub use widget::{
    BadgeTone, ButtonVariant, ButtonVisualState, ComponentTree, ListViewState, TextTone,
    VirtualItem, VirtualItemProvider, Widget,
};
