//! Safe `#![forbid(unsafe_code)]` Windows UI Automation (UIA) accessibility bridge and
//! live announcement session for **FORGE** desktop applications (ADR-004).
//!
//! `forge-ui-accessibility` translates OS-independent
//! [`AccessibilityTree`](forge_ui_core::AccessibilityTree) snapshots into Windows UI
//! Automation [`UiaSnapshot`](forge_windows::UiaSnapshot) payloads served by
//! `platforms/forge-win32`'s `WM_GETOBJECT` COM provider, tracks live focus/value/toggle
//! change announcements, and provides deterministic inspection reports for automated tests.
//!
//! # Examples
//!
//! ```
//! use forge_ui_accessibility::{AccessibilitySession, role_to_uia_control_type_id};
//! use forge_ui_core::{AccessibilityTree, AccessibleNode, AccessibleRole, NodeId, Rect};
//!
//! let mut session = AccessibilitySession::new("FORGE Demo");
//! let tree = AccessibilityTree::new(
//!     NodeId::new(0),
//!     vec![AccessibleNode {
//!         id: NodeId::new(0),
//!         parent: None,
//!         role: AccessibleRole::Window,
//!         name: String::from("FORGE Demo"),
//!         value: None,
//!         bounds: Rect::new(0.0, 0.0, 800.0, 600.0),
//!         enabled: true,
//!         focused: false,
//!         checked: None,
//!         selected: None,
//!         position_in_set: None,
//!         size_of_set: None,
//!         children: Vec::new(),
//!     }],
//! );
//! let _events = session.update_tree(tree);
//! assert!(session.inspect().valid);
//! assert_eq!(role_to_uia_control_type_id(AccessibleRole::Button), 50000);
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod session;

pub use session::{
    AccessibilityEvent, AccessibilityReport, AccessibilitySession, role_to_uia_control_kind,
    role_to_uia_control_type_id,
};
