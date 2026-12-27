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

pub mod combo_box;
pub mod content_dialog;
pub mod data_grid;
pub mod info_bar;
pub mod nav_view;
pub mod scene;
mod scene_controls;
pub mod theme;
pub mod widget;

pub use combo_box::{COMBO_TYPE_AHEAD_RESET_MS, ComboBoxState};
pub use content_dialog::{
    CONTENT_DIALOG_CLOSE_MS, CONTENT_DIALOG_MIN_SCALE, CONTENT_DIALOG_OPEN_MS,
    ContentDialogDefaultButton, ContentDialogResult, ContentDialogState,
};
pub use data_grid::{
    DATA_GRID_H_SCROLL_STEP, DATA_GRID_HEADER_HEIGHT, DataGridColumn, DataGridRow,
    DataGridRowProvider, DataGridSort, DataGridState, SortDirection,
};
pub use info_bar::{InfoBarAction, InfoBarSeverity, ToastEntry, ToastHostState};
pub use nav_view::{
    NAV_BREAKPOINT_COMPACT, NAV_BREAKPOINT_EXPANDED, NAV_HEADER_HEIGHT_MINIMAL,
    NAV_PANE_WIDTH_COMPACT, NAV_PANE_WIDTH_EXPANDED, NavigationItem, NavigationPaneMode,
    NavigationViewState,
};
pub use scene::{
    BuiltScene, ComboBoxMetrics, DataGridMetrics, ListViewMetrics, NavigationViewMetrics,
    ScrollViewMetrics, build_scene,
};
pub use theme::{
    FluentAccentRamp, FluentCornerRadius, FluentSpacing, FluentTheme, FontWeight, TextStyle,
    TextStyleMetrics, ThemeMode,
};
pub use widget::{
    BadgeTone, ButtonVariant, ButtonVisualState, ComponentTree, ListViewState, TextTone,
    VirtualItem, VirtualItemProvider, Widget,
};
