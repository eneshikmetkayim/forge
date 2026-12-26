//! Windows UI Automation (UIA) COM provider isolation (`WM_GETOBJECT`,
//! `IRawElementProviderSimple`, `UiaReturnRawElementProvider`, and `UiaClientsAreListening`).

use std::sync::{Arc, RwLock};

use serde::{Deserialize, Serialize};
use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};

/// Safe UI Automation control type classification mapped to native `UIA_*ControlTypeId`s.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UiaControlKind {
    /// `UIA_WindowControlTypeId` (`50032`).
    Window,
    /// `UIA_GroupControlTypeId` (`50026`).
    Group,
    /// `UIA_ButtonControlTypeId` (`50000`).
    Button,
    /// `UIA_TextControlTypeId` (`50020`).
    Text,
    /// `UIA_EditControlTypeId` (`50004`).
    Edit,
    /// `UIA_CheckBoxControlTypeId` (`50002`).
    CheckBox,
    /// Toggle switch (`UIA_ButtonControlTypeId` with Toggle pattern semantics).
    ToggleSwitch,
    /// `UIA_ProgressBarControlTypeId` (`50012`).
    ProgressBar,
    /// `UIA_PaneControlTypeId` (`50033`) for scrollable regions.
    ScrollArea,
    /// `UIA_WindowControlTypeId` / modal dialog surface.
    Dialog,
    /// `UIA_ListControlTypeId` (`50008`) for list and virtualized list containers.
    List,
    /// `UIA_ListItemControlTypeId` (`50007`) for individual materialized list items.
    ListItem,
}

/// Safe metadata snapshot of a single materialized UIA child fragment in the tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UiaFragmentRecord {
    /// Stable node identifier.
    pub node_id: u32,
    /// Parent node identifier (`None` for the top-level window root).
    pub parent_id: Option<u32>,
    /// Native UIA control kind.
    pub kind: UiaControlKind,
    /// Accessible name of this fragment.
    pub name: String,
    /// Optional selection state (`Some(true)` for selected `ListItem` rows).
    pub selected: Option<bool>,
    /// Optional 1-based position within a logical collection (`PositionInSet`).
    pub position_in_set: Option<usize>,
    /// Optional total logical collection size (`SizeOfSet`).
    pub size_of_set: Option<usize>,
    /// Number of direct materialized child fragments owned by this node.
    pub child_count: usize,
}

/// Thread-safe accessibility snapshot published to the Win32 `WM_GETOBJECT` UIA provider.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UiaSnapshot {
    /// Accessible name of the top-level window.
    pub window_name: String,
    /// Accessible name of the currently focused UI element, if any.
    pub focused_name: Option<String>,
    /// Control kind of the currently focused UI element, if any.
    pub focused_kind: Option<UiaControlKind>,
    /// Current textual value of the focused element, if any.
    pub focused_value: Option<String>,
    /// Optional 1-based `PositionInSet` of the focused element (e.g. virtualized `ListItem`).
    pub focused_position_in_set: Option<usize>,
    /// Optional `SizeOfSet` of the focused element's logical collection.
    pub focused_size_of_set: Option<usize>,
    /// Total number of nodes in the synchronized accessibility tree.
    pub node_count: usize,
    /// Number of materialized child fragments beneath the top-level window root.
    pub child_fragment_count: usize,
    /// Materialized fragment hierarchy records with parent links and set-position metadata.
    pub fragments: Vec<UiaFragmentRecord>,
    /// Whether the root window is enabled.
    pub enabled: bool,
}

impl UiaSnapshot {
    /// Creates an initial [`UiaSnapshot`] for a window titled `window_name`.
    pub fn new(window_name: impl Into<String>) -> Self {
        Self {
            window_name: window_name.into(),
            focused_name: None,
            focused_kind: None,
            focused_value: None,
            focused_position_in_set: None,
            focused_size_of_set: None,
            node_count: 1,
            child_fragment_count: 0,
            fragments: Vec::new(),
            enabled: true,
        }
    }

    /// Returns the number of materialized fragments matching `kind`.
    pub fn count_by_kind(&self, kind: UiaControlKind) -> usize {
        self.fragments
            .iter()
            .filter(|fragment| fragment.kind == kind)
            .count()
    }
}

/// Returns `true` when one or more Windows UI Automation clients (such as Narrator or
/// Accessibility Insights) are actively listening for UIA events.
pub fn uia_clients_are_listening() -> bool {
    ffi::clients_are_listening()
}

/// Returns the native Windows `UIA_*ControlTypeId` numeric identifier for `kind`.
pub const fn uia_control_type_id(kind: UiaControlKind) -> i32 {
    ffi::control_type_id(kind)
}

/// Handles `WM_GETOBJECT` for a native [`Win32Window`](crate::Win32Window), returning
/// `Some(LRESULT)` when Windows requests `UiaRootObjectId`.
pub(crate) fn handle_wm_getobject(
    hwnd: HWND,
    wparam: WPARAM,
    lparam: LPARAM,
    snapshot: &Arc<RwLock<UiaSnapshot>>,
) -> Option<LRESULT> {
    ffi::handle_wm_getobject(hwnd, wparam, lparam, snapshot)
}

#[allow(unsafe_code, clippy::inline_always)]
mod ffi {
    use core::mem::ManuallyDrop;
    use std::sync::{Arc, RwLock};

    use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, VARIANT_BOOL, WPARAM};
    use windows::Win32::System::Variant::{
        VARIANT, VARIANT_0, VARIANT_0_0, VARIANT_0_0_0, VT_BOOL, VT_BSTR, VT_I4,
    };
    use windows::Win32::UI::Accessibility::{
        IRawElementProviderSimple, IRawElementProviderSimple_Impl, ProviderOptions,
        ProviderOptions_ServerSideProvider, ProviderOptions_UseComThreading,
        UIA_ButtonControlTypeId, UIA_CheckBoxControlTypeId, UIA_ControlTypePropertyId,
        UIA_EditControlTypeId, UIA_FrameworkIdPropertyId, UIA_GroupControlTypeId,
        UIA_HelpTextPropertyId, UIA_IsEnabledPropertyId, UIA_IsKeyboardFocusablePropertyId,
        UIA_ListControlTypeId, UIA_ListItemControlTypeId, UIA_LocalizedControlTypePropertyId,
        UIA_NamePropertyId, UIA_PATTERN_ID, UIA_PROPERTY_ID, UIA_PaneControlTypeId,
        UIA_PositionInSetPropertyId, UIA_ProgressBarControlTypeId, UIA_SizeOfSetPropertyId,
        UIA_TextControlTypeId, UIA_WindowControlTypeId, UiaClientsAreListening,
        UiaHostProviderFromHwnd, UiaReturnRawElementProvider, UiaRootObjectId,
    };
    use windows_core::{BSTR, IUnknown, implement};

    use super::{UiaControlKind, UiaSnapshot};

    pub(super) const fn control_type_id(kind: UiaControlKind) -> i32 {
        match kind {
            UiaControlKind::Window | UiaControlKind::Dialog => UIA_WindowControlTypeId.0,
            UiaControlKind::Group => UIA_GroupControlTypeId.0,
            UiaControlKind::Button | UiaControlKind::ToggleSwitch => UIA_ButtonControlTypeId.0,
            UiaControlKind::Text => UIA_TextControlTypeId.0,
            UiaControlKind::Edit => UIA_EditControlTypeId.0,
            UiaControlKind::CheckBox => UIA_CheckBoxControlTypeId.0,
            UiaControlKind::ProgressBar => UIA_ProgressBarControlTypeId.0,
            UiaControlKind::ScrollArea => UIA_PaneControlTypeId.0,
            UiaControlKind::List => UIA_ListControlTypeId.0,
            UiaControlKind::ListItem => UIA_ListItemControlTypeId.0,
        }
    }

    pub(super) fn clients_are_listening() -> bool {
        // SAFETY: `UiaClientsAreListening` takes no pointers and returns a `BOOL` flag.
        unsafe { UiaClientsAreListening().as_bool() }
    }

    fn variant_i32(value: i32) -> VARIANT {
        VARIANT {
            Anonymous: VARIANT_0 {
                Anonymous: ManuallyDrop::new(VARIANT_0_0 {
                    vt: VT_I4,
                    wReserved1: 0,
                    wReserved2: 0,
                    wReserved3: 0,
                    Anonymous: VARIANT_0_0_0 { lVal: value },
                }),
            },
        }
    }

    fn variant_bool(value: bool) -> VARIANT {
        VARIANT {
            Anonymous: VARIANT_0 {
                Anonymous: ManuallyDrop::new(VARIANT_0_0 {
                    vt: VT_BOOL,
                    wReserved1: 0,
                    wReserved2: 0,
                    wReserved3: 0,
                    Anonymous: VARIANT_0_0_0 {
                        boolVal: VARIANT_BOOL::from(value),
                    },
                }),
            },
        }
    }

    fn variant_bstr(value: &str) -> VARIANT {
        VARIANT {
            Anonymous: VARIANT_0 {
                Anonymous: ManuallyDrop::new(VARIANT_0_0 {
                    vt: VT_BSTR,
                    wReserved1: 0,
                    wReserved2: 0,
                    wReserved3: 0,
                    Anonymous: VARIANT_0_0_0 {
                        bstrVal: ManuallyDrop::new(BSTR::from(value)),
                    },
                }),
            },
        }
    }

    /// Minimal server-side COM `IRawElementProviderSimple` implementation for a FORGE window.
    #[allow(clippy::inline_always)]
    #[implement(IRawElementProviderSimple)]
    struct ForgeUiaRootProvider {
        hwnd_raw: usize,
        snapshot: Arc<RwLock<UiaSnapshot>>,
    }

    impl IRawElementProviderSimple_Impl for ForgeUiaRootProvider_Impl {
        fn ProviderOptions(&self) -> windows_core::Result<ProviderOptions> {
            Ok(ProviderOptions_ServerSideProvider | ProviderOptions_UseComThreading)
        }

        fn GetPatternProvider(&self, _patternid: UIA_PATTERN_ID) -> windows_core::Result<IUnknown> {
            // Returning `Error::empty()` writes NULL to `*pRetVal` with `S_OK`, which is
            // the documented UIA convention for unsupported control patterns.
            Err(windows_core::Error::empty())
        }

        #[allow(non_upper_case_globals)]
        fn GetPropertyValue(&self, propertyid: UIA_PROPERTY_ID) -> windows_core::Result<VARIANT> {
            let snap = self
                .snapshot
                .read()
                .map_or_else(|_| UiaSnapshot::new("FORGE"), |guard| guard.clone());

            let variant = match propertyid {
                UIA_ControlTypePropertyId => variant_i32(UIA_WindowControlTypeId.0),
                UIA_NamePropertyId => variant_bstr(&snap.window_name),
                UIA_IsEnabledPropertyId => variant_bool(snap.enabled),
                UIA_IsKeyboardFocusablePropertyId => variant_bool(true),
                UIA_FrameworkIdPropertyId => variant_bstr("FORGE"),
                UIA_LocalizedControlTypePropertyId => variant_bstr("window"),
                UIA_HelpTextPropertyId => {
                    let summary = snap.focused_name.map_or_else(
                        || {
                            format!(
                                "{} accessible nodes ({} child fragments)",
                                snap.node_count, snap.child_fragment_count
                            )
                        },
                        |focus| {
                            if let (Some(pos), Some(size)) =
                                (snap.focused_position_in_set, snap.focused_size_of_set)
                            {
                                format!(
                                    "Focused: {focus} ({pos} of {size}, {} child fragments)",
                                    snap.child_fragment_count
                                )
                            } else {
                                format!(
                                    "Focused: {focus} ({} nodes, {} child fragments)",
                                    snap.node_count, snap.child_fragment_count
                                )
                            }
                        },
                    );
                    variant_bstr(&summary)
                }
                UIA_PositionInSetPropertyId => snap
                    .focused_position_in_set
                    .and_then(|pos| i32::try_from(pos).ok())
                    .map_or_else(VARIANT::default, variant_i32),
                UIA_SizeOfSetPropertyId => snap
                    .focused_size_of_set
                    .and_then(|size| i32::try_from(size).ok())
                    .map_or_else(VARIANT::default, variant_i32),
                _ => VARIANT::default(),
            };
            Ok(variant)
        }

        fn HostRawElementProvider(&self) -> windows_core::Result<IRawElementProviderSimple> {
            let hwnd = HWND(self.hwnd_raw as *mut core::ffi::c_void);
            // SAFETY: `hwnd` is the native Win32 window hosting this UIA root provider.
            unsafe { UiaHostProviderFromHwnd(hwnd) }
        }
    }

    pub(super) fn handle_wm_getobject(
        hwnd: HWND,
        wparam: WPARAM,
        lparam: LPARAM,
        snapshot: &Arc<RwLock<UiaSnapshot>>,
    ) -> Option<LRESULT> {
        // Win32 sends `UiaRootObjectId` (-25) in the low 32 bits of `lparam`.
        #[allow(clippy::cast_possible_truncation)]
        let obj_id = lparam.0 as i32;
        if obj_id != UiaRootObjectId {
            return None;
        }

        let provider: IRawElementProviderSimple = ForgeUiaRootProvider {
            hwnd_raw: hwnd.0 as usize,
            snapshot: Arc::clone(snapshot),
        }
        .into();

        // SAFETY: `hwnd`, `wparam`, `lparam` come directly from `WM_GETOBJECT` on the
        // window's UI thread, and `provider` is a valid COM `IRawElementProviderSimple`.
        Some(unsafe { UiaReturnRawElementProvider(hwnd, wparam, lparam, &provider) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uia_control_type_ids_match_windows_constants() {
        assert_eq!(uia_control_type_id(UiaControlKind::Button), 50000);
        assert_eq!(uia_control_type_id(UiaControlKind::CheckBox), 50002);
        assert_eq!(uia_control_type_id(UiaControlKind::Edit), 50004);
        assert_eq!(uia_control_type_id(UiaControlKind::ListItem), 50007);
        assert_eq!(uia_control_type_id(UiaControlKind::List), 50008);
        assert_eq!(uia_control_type_id(UiaControlKind::ProgressBar), 50012);
        assert_eq!(uia_control_type_id(UiaControlKind::Text), 50020);
        assert_eq!(uia_control_type_id(UiaControlKind::Group), 50026);
        assert_eq!(uia_control_type_id(UiaControlKind::Window), 50032);
        assert_eq!(uia_control_type_id(UiaControlKind::ScrollArea), 50033);
        let _listening = uia_clients_are_listening();
    }
}
