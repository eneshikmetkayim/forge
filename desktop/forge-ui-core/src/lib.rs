//! OS-independent UI geometry, layout engine, display list, and input state machine
//! for **FORGE** desktop applications (ADR-004).
//!
//! `forge-ui-core` sits in Layer 5 (`desktop/`) and is strictly `#![forbid(unsafe_code)]`
//! with zero OS or rendering-backend dependencies, making all layout, clipping,
//! hit-testing, and interaction logic deterministically unit-testable without a window.
//!
//! # Examples
//!
//! ```
//! use forge_ui_core::{
//!     Edges, EstimatedTextMeasurer, InteractionMode, LayoutEngine, LayoutStyle, Length, Size,
//!     UiTree,
//! };
//!
//! let mut tree = UiTree::new();
//! let root = tree.add_node(
//!     LayoutStyle::vstack()
//!         .with_width(Length::Fill)
//!         .with_height(Length::Fill)
//!         .with_padding(Edges::all(16.0)),
//! );
//! let button = tree.add_node(
//!     LayoutStyle::leaf()
//!         .with_width(Length::Fixed(120.0))
//!         .with_height(Length::Fixed(36.0))
//!         .with_interaction(InteractionMode::Enabled { focusable: true }),
//! );
//! tree.add_child(root, button);
//!
//! let layout = LayoutEngine::compute(&tree, Size::new(400.0, 200.0), &EstimatedTextMeasurer);
//! let rect = layout.rect(button).unwrap_or_default();
//! assert_eq!(layout.hit_test(rect.center()), Some(button));
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod draw;
pub mod geometry;
pub mod input;
pub mod layout;

pub use draw::{DisplayList, DrawCommand, TextAlign, TextStyleId};
pub use geometry::{Color, CornerRadius, Edges, Point, Rect, Size};
pub use input::{InputState, InteractiveNode, KeyEvent, PointerEvent, UiEvent};
pub use layout::{
    ComputedLayout, CrossAlign, EstimatedTextMeasurer, InteractionMode, LayoutEngine, LayoutEntry,
    LayoutKind, LayoutStyle, Length, NodeId, TextMeasurer, UiNode, UiTree,
};
