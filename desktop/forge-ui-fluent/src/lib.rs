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

pub mod scene;
pub mod theme;
pub mod widget;

pub use scene::{BuiltScene, ListViewMetrics, ScrollViewMetrics, build_scene};
pub use theme::{
    FluentCornerRadius, FluentSpacing, FluentTheme, FontWeight, TextStyle, TextStyleMetrics,
    ThemeMode,
};
pub use widget::{
    BadgeTone, ButtonVariant, ButtonVisualState, ComponentTree, ListViewState, TextTone,
    VirtualItem, VirtualItemProvider, Widget,
};
