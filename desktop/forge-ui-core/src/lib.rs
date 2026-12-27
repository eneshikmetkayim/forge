//! OS-independent UI geometry, layout engine, display list, scroll/text-editing state,
//! input state machine, and accessibility tree model for **FORGE** desktop applications
//! (ADR-004).
//!
//! `forge-ui-core` sits in Layer 5 (`desktop/`) and is strictly `#![forbid(unsafe_code)]`
//! with zero OS or rendering-backend dependencies, making all layout, clipping, scrolling,
//! text editing, hit-testing, and accessibility logic deterministically unit-testable
//! without a window.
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

pub mod accessibility;
pub mod animation;
pub mod dpi;
pub mod drag_drop;
pub mod draw;
pub mod geometry;
pub mod input;
pub mod layout;
pub mod scroll;
pub mod shortcut;
pub mod text_edit;
pub mod undo;
pub mod window;

pub use accessibility::{AccessibilityTree, AccessibleNode, AccessibleRole, LiveRegion};
pub use animation::{AnimationClock, AnimationTimeline, Easing, ScalarTween};
pub use dpi::{DpiScale, MAX_VALID_DPI, MIN_CLAMPED_DPI, STANDARD_DPI};
pub use drag_drop::{
    DEFAULT_DRAG_THRESHOLD, DragDropSession, DragEffect, DragPayload, DragPhase, DropCommit,
};
pub use draw::{DisplayList, DrawCommand, TextAlign, TextStyleId};
pub use geometry::{Color, CornerRadius, Edges, Point, Rect, Size};
pub use input::{InputState, InteractiveNode, KeyEvent, Modifiers, PointerEvent, UiEvent};
pub use layout::{
    ComputedLayout, CrossAlign, EstimatedTextMeasurer, InteractionMode, LayoutEngine, LayoutEntry,
    LayoutKind, LayoutStyle, Length, NodeId, TextMeasurer, UiNode, UiTree,
};
pub use scroll::{ScrollState, ScrollThumbMetrics, VirtualListViewport, VisibleRange};
pub use shortcut::{
    KeyChord, KeyCode, ShortcutBinding, ShortcutId, ShortcutRegistry, ShortcutScope,
};
pub use text_edit::{Clipboard, MockClipboard, TextEditState};
pub use undo::{DEFAULT_MAX_HISTORY, FnUndoAction, UndoAction, UndoStack};
pub use window::{ManagedWindowSpec, ThemeMode, WindowHandleId, WindowManager, WindowRecord};
