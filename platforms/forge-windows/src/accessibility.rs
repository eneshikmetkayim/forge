//! Safe `#![forbid(unsafe_code)]` Windows UI Automation query helpers backed by `forge-win32`.

pub use forge_win32::{UiaControlKind, UiaFragmentRecord, UiaSnapshot};

/// Returns `true` when one or more Windows UI Automation clients (such as Narrator) are
/// actively listening for UIA accessibility events.
pub fn uia_clients_are_listening() -> bool {
    forge_win32::uia_clients_are_listening()
}

/// Returns the native Windows `UIA_*ControlTypeId` numeric constant for `kind`.
pub const fn uia_control_type_id(kind: UiaControlKind) -> i32 {
    forge_win32::uia_control_type_id(kind)
}
