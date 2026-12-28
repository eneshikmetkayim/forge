//! Strongly-typed Windows 11 System Tray & Toast Notification contracts with deterministic
//! headless validation and tracking.

use std::collections::HashSet;

use forge_foundation::{ErrorCode, ErrorDomain, ForgeError, Result};
use forge_win32::{
    DEFAULT_TRAY_CALLBACK_MESSAGE, TRAY_TOOLTIP_BUF_LEN, Win32TrayIcon, decode_utf16_fixed,
    encode_utf16_fixed,
};
use serde::{Deserialize, Serialize};

use crate::window::AppWindow;

/// Platform error code for invalid system tray or toast notification specifications.
pub const PLATFORM_CODE_SHELL: u16 = 100;

/// Maximum number of interactive action buttons permitted by the Windows 11 Toast XML schema.
pub const MAX_TOAST_ACTIONS: usize = 5;

/// Maximum UTF-16 code-unit length for a Windows `NOTIFYICONDATAW::szTip` tray tooltip
/// (128 code units minus trailing NUL terminator).
pub const MAX_TRAY_TOOLTIP_UTF16: usize = 127;

/// Strongly-typed context menu entry for a Windows 11 system tray icon ([`TrayIconSpec`]).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrayMenuItem {
    /// Standard clickable command item.
    Action {
        /// Unique non-empty command identifier within the tray menu.
        id: String,
        /// Non-empty visible caption.
        label: String,
        /// Whether the command is currently enabled.
        enabled: bool,
    },
    /// Visual horizontal divider line between menu groups.
    Separator,
    /// Toggleable check-mark item.
    Checkable {
        /// Unique non-empty command identifier within the tray menu.
        id: String,
        /// Non-empty visible caption.
        label: String,
        /// Whether the check mark is currently active.
        checked: bool,
        /// Whether the item can be toggled.
        enabled: bool,
    },
}

impl TrayMenuItem {
    /// Creates an enabled [`TrayMenuItem::Action`].
    pub fn action(id: impl Into<String>, label: impl Into<String>) -> Self {
        Self::Action {
            id: id.into(),
            label: label.into(),
            enabled: true,
        }
    }

    /// Creates a disabled [`TrayMenuItem::Action`].
    pub fn disabled_action(id: impl Into<String>, label: impl Into<String>) -> Self {
        Self::Action {
            id: id.into(),
            label: label.into(),
            enabled: false,
        }
    }

    /// Creates a [`TrayMenuItem::Separator`].
    pub const fn separator() -> Self {
        Self::Separator
    }

    /// Creates an enabled [`TrayMenuItem::Checkable`] item with initial `checked` state.
    pub fn checkable(id: impl Into<String>, label: impl Into<String>, checked: bool) -> Self {
        Self::Checkable {
            id: id.into(),
            label: label.into(),
            checked,
            enabled: true,
        }
    }

    /// Returns the item's identifier, or `None` for [`Self::Separator`].
    pub fn id(&self) -> Option<&str> {
        match self {
            Self::Action { id, .. } | Self::Checkable { id, .. } => Some(id.as_str()),
            Self::Separator => None,
        }
    }

    /// Returns whether the item is interactive and enabled (`false` for separators).
    pub const fn is_enabled(&self) -> bool {
        match self {
            Self::Action { enabled, .. } | Self::Checkable { enabled, .. } => *enabled,
            Self::Separator => false,
        }
    }
}

/// Typed, validated specification for a Windows 11 notification-area (system tray) icon.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TrayIconSpec {
    /// Stable non-empty icon identifier.
    pub id: String,
    /// Non-empty hover tooltip text (at most [`MAX_TRAY_TOOLTIP_UTF16`] UTF-16 code units).
    pub tooltip: String,
    /// Resource or logical icon asset identifier.
    pub icon_id: String,
    /// Ordered context menu entries shown on right-click / keyboard menu key.
    pub menu_items: Vec<TrayMenuItem>,
}

impl TrayIconSpec {
    /// Creates a new [`TrayIconSpec`] with no menu items yet.
    pub fn new(
        id: impl Into<String>,
        tooltip: impl Into<String>,
        icon_id: impl Into<String>,
    ) -> Self {
        Self {
            id: id.into(),
            tooltip: tooltip.into(),
            icon_id: icon_id.into(),
            menu_items: Vec::new(),
        }
    }

    /// Appends a single [`TrayMenuItem`] to the tray context menu.
    #[must_use]
    pub fn with_menu_item(mut self, item: TrayMenuItem) -> Self {
        self.menu_items.push(item);
        self
    }

    /// Appends multiple [`TrayMenuItem`] entries to the tray context menu.
    #[must_use]
    pub fn with_menu_items<I>(mut self, items: I) -> Self
    where
        I: IntoIterator<Item = TrayMenuItem>,
    {
        self.menu_items.extend(items);
        self
    }

    /// Validates this tray icon specification, rejecting empty/blank identifiers, oversized
    /// tooltips, NUL/control characters, and duplicate menu item IDs.
    ///
    /// # Errors
    ///
    /// Returns a structured [`ForgeError`] in [`ErrorDomain::Platform`] with
    /// [`PLATFORM_CODE_SHELL`] on any violation.
    pub fn validate(&self) -> Result<()> {
        validate_identifier("TrayIconSpec::id", &self.id)?;
        validate_identifier("TrayIconSpec::icon_id", &self.icon_id)?;
        validate_non_empty_text("TrayIconSpec::tooltip", &self.tooltip)?;

        let utf16_len = self.tooltip.encode_utf16().count();
        if utf16_len > MAX_TRAY_TOOLTIP_UTF16 {
            return Err(shell_error(
                "TrayIconSpec::validate",
                format!(
                    "tray tooltip length of {utf16_len} UTF-16 code units exceeds Windows limit of {MAX_TRAY_TOOLTIP_UTF16}"
                ),
            ));
        }

        let mut seen_ids = HashSet::with_capacity(self.menu_items.len());
        for item in &self.menu_items {
            match item {
                TrayMenuItem::Action { id, label, .. }
                | TrayMenuItem::Checkable { id, label, .. } => {
                    validate_identifier("TrayMenuItem::id", id)?;
                    validate_non_empty_text("TrayMenuItem::label", label)?;
                    if !seen_ids.insert(id.as_str()) {
                        return Err(shell_error(
                            "TrayIconSpec::validate",
                            format!("duplicate tray menu item id `{id}`"),
                        ));
                    }
                }
                TrayMenuItem::Separator => {}
            }
        }
        Ok(())
    }

    /// Validates this [`TrayIconSpec`] and converts it into a deterministic Win32
    /// `NOTIFYICONDATAW`-compatible mapping ([`TrayWin32Mapping`]).
    ///
    /// # Errors
    ///
    /// Returns a structured [`ForgeError`] in [`ErrorDomain::Platform`] with
    /// [`PLATFORM_CODE_SHELL`] if this specification fails [`Self::validate`].
    pub fn to_win32_mapping(&self) -> Result<TrayWin32Mapping> {
        self.validate()?;
        Ok(TrayWin32Mapping {
            numeric_id: stable_tray_numeric_id(&self.id),
            callback_message: DEFAULT_TRAY_CALLBACK_MESSAGE,
            tooltip_utf16: encode_utf16_fixed::<TRAY_TOOLTIP_BUF_LEN>(&self.tooltip),
        })
    }
}

/// Validated, pure-safe Win32 `NOTIFYICONDATAW` payload derived from a [`TrayIconSpec`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrayWin32Mapping {
    /// Deterministic non-zero 32-bit tray icon identifier (`NOTIFYICONDATAW::uID`).
    pub numeric_id: u32,
    /// Custom Win32 callback message ID (`NOTIFYICONDATAW::uCallbackMessage`).
    pub callback_message: u32,
    /// NUL-terminated fixed-capacity UTF-16 hover tooltip buffer (`NOTIFYICONDATAW::szTip`).
    pub tooltip_utf16: [u16; TRAY_TOOLTIP_BUF_LEN],
}

impl TrayWin32Mapping {
    /// Decodes [`Self::tooltip_utf16`] back to a UTF-8 `String` for verification/logging.
    pub fn decoded_tooltip(&self) -> String {
        decode_utf16_fixed(&self.tooltip_utf16)
    }
}

/// Safe `#![forbid(unsafe_code)]` RAII handle driving a real Windows 11 system tray icon
/// (`Shell_NotifyIconW`) from a validated [`TrayIconSpec`] attached to an [`AppWindow`].
#[derive(Debug)]
pub struct Win32TrayIconHandle {
    spec: TrayIconSpec,
    inner: Win32TrayIcon,
}

impl Win32TrayIconHandle {
    /// Validates `spec` and registers a real Windows 11 notification-area tray icon bound
    /// to `window`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `spec` fails validation or `Shell_NotifyIconW(NIM_ADD, ...)`
    /// fails.
    pub fn attach(window: &AppWindow, spec: TrayIconSpec) -> Result<Self> {
        let mapping = spec.to_win32_mapping()?;
        let inner = Win32TrayIcon::add_for_window(
            window.raw_win32_window(),
            mapping.numeric_id,
            mapping.callback_message,
            &spec.tooltip,
        )?;
        Ok(Self { spec, inner })
    }

    /// Returns the most recently applied [`TrayIconSpec`].
    pub const fn spec(&self) -> &TrayIconSpec {
        &self.spec
    }

    /// Returns the Win32 numeric icon identifier (`uID`).
    pub const fn numeric_id(&self) -> u32 {
        self.inner.id()
    }

    /// Returns `true` while the tray icon remains registered with the Windows shell.
    pub const fn is_active(&self) -> bool {
        self.inner.is_active()
    }

    /// Validates `spec` and updates the live tray icon's hover tooltip via
    /// `Shell_NotifyIconW(NIM_MODIFY, ...)`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `spec` fails validation, the icon was removed, or
    /// `Shell_NotifyIconW` fails.
    pub fn update_spec(&mut self, spec: TrayIconSpec) -> Result<()> {
        spec.validate()?;
        self.inner.update_tooltip(&spec.tooltip)?;
        self.spec = spec;
        Ok(())
    }

    /// Validates `toast` and displays a Windows shell balloon notification via
    /// `Shell_NotifyIconW(NIM_MODIFY, NIF_INFO)`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `toast` fails validation, the icon was removed, or
    /// `Shell_NotifyIconW` fails.
    pub fn show_toast_balloon(&mut self, toast: &ToastNotificationSpec) -> Result<()> {
        toast.validate()?;
        self.inner.show_balloon(&toast.title, &toast.body)
    }

    /// Explicitly removes the tray icon from the Windows shell (`NIM_DELETE`).
    ///
    /// Dropping [`Win32TrayIconHandle`] also invokes `NIM_DELETE` automatically if still active.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `Shell_NotifyIconW(NIM_DELETE, ...)` reports a failure.
    pub fn remove(&mut self) -> Result<()> {
        self.inner.remove()
    }
}

fn stable_tray_numeric_id(id: &str) -> u32 {
    // Deterministic 32-bit FNV-1a hash; remap 0 to 1 so Win32 tray uID is always non-zero.
    let mut hash: u32 = 0x811C_9DC5;
    for byte in id.as_bytes() {
        hash ^= u32::from(*byte);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    if hash == 0 { 1 } else { hash }
}

/// Windows 11 Toast notification urgency and presentation scenario (`toast/@scenario`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToastScenario {
    /// Standard transient Windows 11 toast notification.
    #[default]
    Default,
    /// Persistent reminder toast requiring user action or dismissal.
    Reminder,
    /// High-priority alarm toast.
    Alarm,
    /// Incoming call notification with full-screen/urgent cueing.
    IncomingCall,
}

impl ToastScenario {
    /// Returns the canonical Windows 11 Toast XML `scenario` attribute value.
    pub const fn as_xml_value(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::Reminder => "reminder",
            Self::Alarm => "alarm",
            Self::IncomingCall => "incomingCall",
        }
    }
}

/// Interactive action button displayed inside a Windows 11 toast notification.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ToastAction {
    /// Unique non-empty action identifier within the parent toast.
    pub id: String,
    /// Non-empty button label presented to the user.
    pub label: String,
}

impl ToastAction {
    /// Creates a [`ToastAction`] with `id` and `label`.
    pub fn new(id: impl Into<String>, label: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            label: label.into(),
        }
    }
}

/// Typed, validated specification for a Windows 11 Toast notification.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ToastNotificationSpec {
    /// Non-empty stable notification identifier (used for replacement and dismissal).
    pub id: String,
    /// Non-empty primary notification title.
    pub title: String,
    /// Notification body text (may be empty for title-only notifications, but never NUL).
    pub body: String,
    /// Windows 11 toast presentation scenario.
    pub scenario: ToastScenario,
    /// Optional interactive action buttons (maximum [`MAX_TOAST_ACTIONS`] = `5`).
    pub actions: Vec<ToastAction>,
}

impl ToastNotificationSpec {
    /// Creates a new [`ToastNotificationSpec`] with [`ToastScenario::Default`] and no actions.
    pub fn new(id: impl Into<String>, title: impl Into<String>, body: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            title: title.into(),
            body: body.into(),
            scenario: ToastScenario::Default,
            actions: Vec::new(),
        }
    }

    /// Sets the [`ToastScenario`] for this toast notification.
    #[must_use]
    pub const fn with_scenario(mut self, scenario: ToastScenario) -> Self {
        self.scenario = scenario;
        self
    }

    /// Appends an interactive [`ToastAction`] button.
    #[must_use]
    pub fn with_action(mut self, action: ToastAction) -> Self {
        self.actions.push(action);
        self
    }

    /// Appends multiple [`ToastAction`] buttons.
    #[must_use]
    pub fn with_actions<I>(mut self, actions: I) -> Self
    where
        I: IntoIterator<Item = ToastAction>,
    {
        self.actions.extend(actions);
        self
    }

    /// Validates this toast specification against Windows 11 schema constraints:
    /// non-empty ID and title, no NUL characters, at most [`MAX_TOAST_ACTIONS`] (`5`)
    /// action buttons, and unique non-empty action IDs/labels.
    ///
    /// # Errors
    ///
    /// Returns a structured [`ForgeError`] in [`ErrorDomain::Platform`] with
    /// [`PLATFORM_CODE_SHELL`] on any violation.
    pub fn validate(&self) -> Result<()> {
        validate_identifier("ToastNotificationSpec::id", &self.id)?;
        validate_non_empty_text("ToastNotificationSpec::title", &self.title)?;
        if self.body.contains('\0') {
            return Err(shell_error(
                "ToastNotificationSpec::validate",
                "toast body must not contain NUL characters",
            ));
        }
        if self.actions.len() > MAX_TOAST_ACTIONS {
            return Err(shell_error(
                "ToastNotificationSpec::validate",
                format!(
                    "toast notification defines {} actions, exceeding Windows 11 limit of {MAX_TOAST_ACTIONS}",
                    self.actions.len()
                ),
            ));
        }

        let mut seen_action_ids = HashSet::with_capacity(self.actions.len());
        for action in &self.actions {
            validate_identifier("ToastAction::id", &action.id)?;
            validate_non_empty_text("ToastAction::label", &action.label)?;
            if !seen_action_ids.insert(action.id.as_str()) {
                return Err(shell_error(
                    "ToastNotificationSpec::validate",
                    format!("duplicate toast action id `{}`", action.id),
                ));
            }
        }
        Ok(())
    }
}

/// Reason a previously active toast notification transitioned to the dismissed state.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToastDismissReason {
    /// Dismissed programmatically by the application via [`ShellNotificationService::dismiss_toast`].
    ApplicationDismissed,
    /// Dismissed explicitly by the user.
    UserDismissed,
    /// Dismissed because the user invoked the named toast action button.
    ActionActivated(String),
    /// Superseded by a newer toast sharing the same identifier.
    Replaced,
}

/// Historical record of a dismissed toast notification tracked by [`InMemoryShellNotificationService`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DismissedToast {
    /// The toast specification that was active prior to dismissal.
    pub spec: ToastNotificationSpec,
    /// Why the toast was dismissed.
    pub reason: ToastDismissReason,
}

/// Testable service contract for managing Windows 11 system tray icons and toast notifications.
pub trait ShellNotificationService {
    /// Validates and registers (or updates in-place by `id`) a system tray icon.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] in [`ErrorDomain::Platform`] if `spec` fails validation or
    /// the shell backend rejects the registration.
    fn set_tray_icon(&mut self, spec: TrayIconSpec) -> Result<()>;

    /// Removes the system tray icon with `id`, returning `Ok(true)` if an icon was removed.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] in [`ErrorDomain::Platform`] if `id` is empty/invalid.
    fn remove_tray_icon(&mut self, id: &str) -> Result<bool>;

    /// Validates and displays a toast notification (replacing any active toast with the same `id`).
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] in [`ErrorDomain::Platform`] if `spec` fails validation.
    fn show_toast(&mut self, spec: ToastNotificationSpec) -> Result<()>;

    /// Dismisses the active toast notification with `id`, returning `Ok(true)` if found.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] in [`ErrorDomain::Platform`] if `id` is empty/invalid.
    fn dismiss_toast(&mut self, id: &str) -> Result<bool>;

    /// Returns a snapshot of all currently active toast notifications in display order.
    fn active_toasts(&self) -> Vec<ToastNotificationSpec>;
}

/// Deterministic in-memory [`ShellNotificationService`] for headless automated testing.
///
/// Validates every tray icon and toast specification, tracks active and dismissed toasts,
/// and supports simulating tray menu clicks and toast action activations headlessly.
#[derive(Debug, Default, Clone)]
pub struct InMemoryShellNotificationService {
    tray_icons: Vec<TrayIconSpec>,
    active_toasts: Vec<ToastNotificationSpec>,
    dismissed_toasts: Vec<DismissedToast>,
    invoked_tray_actions: Vec<(String, String)>,
}

impl InMemoryShellNotificationService {
    /// Creates an empty [`InMemoryShellNotificationService`].
    pub const fn new() -> Self {
        Self {
            tray_icons: Vec::new(),
            active_toasts: Vec::new(),
            dismissed_toasts: Vec::new(),
            invoked_tray_actions: Vec::new(),
        }
    }

    /// Looks up a registered tray icon by `id`.
    pub fn tray_icon(&self, id: &str) -> Option<&TrayIconSpec> {
        self.tray_icons.iter().find(|icon| icon.id == id)
    }

    /// Returns all currently registered tray icons in registration order.
    pub fn tray_icons(&self) -> &[TrayIconSpec] {
        &self.tray_icons
    }

    /// Looks up an active toast notification by `id`.
    pub fn active_toast(&self, id: &str) -> Option<&ToastNotificationSpec> {
        self.active_toasts.iter().find(|toast| toast.id == id)
    }

    /// Returns all dismissed toast records in chronological order.
    pub fn dismissed_toasts(&self) -> &[DismissedToast] {
        &self.dismissed_toasts
    }

    /// Returns all `(tray_id, menu_item_id)` invocations recorded via
    /// [`Self::trigger_tray_menu_item`].
    pub fn invoked_tray_actions(&self) -> &[(String, String)] {
        &self.invoked_tray_actions
    }

    /// Simulates activating a tray context menu item (`item_id`) on `tray_id`.
    ///
    /// Toggles `checked` state for [`TrayMenuItem::Checkable`] entries and records the
    /// `(tray_id, item_id)` invocation.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `tray_id` or `item_id` does not exist or if the target
    /// item is disabled.
    pub fn trigger_tray_menu_item(&mut self, tray_id: &str, item_id: &str) -> Result<()> {
        validate_identifier("tray_id", tray_id)?;
        validate_identifier("item_id", item_id)?;

        let tray = self
            .tray_icons
            .iter_mut()
            .find(|icon| icon.id == tray_id)
            .ok_or_else(|| {
                shell_error(
                    "InMemoryShellNotificationService::trigger_tray_menu_item",
                    format!("tray icon `{tray_id}` is not registered"),
                )
            })?;

        let item = tray
            .menu_items
            .iter_mut()
            .find(|entry| entry.id() == Some(item_id))
            .ok_or_else(|| {
                shell_error(
                    "InMemoryShellNotificationService::trigger_tray_menu_item",
                    format!("tray menu item `{item_id}` not found on tray `{tray_id}`"),
                )
            })?;

        if !item.is_enabled() {
            return Err(shell_error(
                "InMemoryShellNotificationService::trigger_tray_menu_item",
                format!("tray menu item `{item_id}` on tray `{tray_id}` is disabled"),
            ));
        }

        if let TrayMenuItem::Checkable { checked, .. } = item {
            *checked = !*checked;
        }
        self.invoked_tray_actions
            .push((tray_id.to_owned(), item_id.to_owned()));
        Ok(())
    }

    /// Simulates dismissing an active toast with an explicit [`ToastDismissReason`].
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `id` is empty/invalid.
    pub fn dismiss_toast_with_reason(
        &mut self,
        id: &str,
        reason: ToastDismissReason,
    ) -> Result<bool> {
        validate_identifier("toast_id", id)?;
        if let Some(pos) = self.active_toasts.iter().position(|toast| toast.id == id) {
            let spec = self.active_toasts.remove(pos);
            self.dismissed_toasts.push(DismissedToast { spec, reason });
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Simulates the user clicking `action_id` on active toast `toast_id`, transitioning the
    /// toast into [`Self::dismissed_toasts`] with [`ToastDismissReason::ActionActivated`].
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the toast is not active or does not declare `action_id`.
    pub fn activate_toast_action(&mut self, toast_id: &str, action_id: &str) -> Result<()> {
        validate_identifier("toast_id", toast_id)?;
        validate_identifier("action_id", action_id)?;

        let pos = self
            .active_toasts
            .iter()
            .position(|toast| toast.id == toast_id)
            .ok_or_else(|| {
                shell_error(
                    "InMemoryShellNotificationService::activate_toast_action",
                    format!("toast `{toast_id}` is not active"),
                )
            })?;

        let has_action = self.active_toasts[pos]
            .actions
            .iter()
            .any(|action| action.id == action_id);
        if !has_action {
            return Err(shell_error(
                "InMemoryShellNotificationService::activate_toast_action",
                format!("toast `{toast_id}` does not declare action `{action_id}`"),
            ));
        }

        let spec = self.active_toasts.remove(pos);
        self.dismissed_toasts.push(DismissedToast {
            spec,
            reason: ToastDismissReason::ActionActivated(action_id.to_owned()),
        });
        Ok(())
    }
}

impl ShellNotificationService for InMemoryShellNotificationService {
    fn set_tray_icon(&mut self, spec: TrayIconSpec) -> Result<()> {
        spec.validate()?;
        if let Some(existing) = self.tray_icons.iter_mut().find(|icon| icon.id == spec.id) {
            *existing = spec;
        } else {
            self.tray_icons.push(spec);
        }
        Ok(())
    }

    fn remove_tray_icon(&mut self, id: &str) -> Result<bool> {
        validate_identifier("tray_id", id)?;
        let before = self.tray_icons.len();
        self.tray_icons.retain(|icon| icon.id != id);
        Ok(self.tray_icons.len() != before)
    }

    fn show_toast(&mut self, spec: ToastNotificationSpec) -> Result<()> {
        spec.validate()?;
        if let Some(pos) = self
            .active_toasts
            .iter()
            .position(|toast| toast.id == spec.id)
        {
            let previous = self.active_toasts.remove(pos);
            self.dismissed_toasts.push(DismissedToast {
                spec: previous,
                reason: ToastDismissReason::Replaced,
            });
        }
        self.active_toasts.push(spec);
        Ok(())
    }

    fn dismiss_toast(&mut self, id: &str) -> Result<bool> {
        self.dismiss_toast_with_reason(id, ToastDismissReason::ApplicationDismissed)
    }

    fn active_toasts(&self) -> Vec<ToastNotificationSpec> {
        self.active_toasts.clone()
    }
}

fn validate_identifier(field: &str, value: &str) -> Result<()> {
    if value.trim().is_empty() {
        return Err(shell_error(field, format!("{field} must not be empty")));
    }
    if value.chars().any(|ch| ch == '\0' || ch.is_control()) {
        return Err(shell_error(
            field,
            format!("{field} must not contain NUL or control characters"),
        ));
    }
    Ok(())
}

fn validate_non_empty_text(field: &str, value: &str) -> Result<()> {
    if value.trim().is_empty() || value.contains('\0') {
        return Err(shell_error(
            field,
            format!("{field} must be non-empty and must not contain NUL characters"),
        ));
    }
    Ok(())
}

fn shell_error(context: &str, message: impl Into<String>) -> ForgeError {
    ForgeError::new(
        ErrorCode::new(ErrorDomain::Platform, PLATFORM_CODE_SHELL),
        message,
    )
    .with_context(context)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tray_icon_validation_and_menu_interaction() -> Result<()> {
        let mut shell = InMemoryShellNotificationService::new();
        let tray = TrayIconSpec::new("forge.main", "FORGE Studio — Running", "app_tray_icon")
            .with_menu_items([
                TrayMenuItem::action("open", "Open FORGE"),
                TrayMenuItem::checkable("autostart", "Start with Windows", false),
                TrayMenuItem::separator(),
                TrayMenuItem::disabled_action("busy", "Indexing..."),
                TrayMenuItem::action("quit", "Quit"),
            ]);
        shell.set_tray_icon(tray)?;
        assert_eq!(shell.tray_icons().len(), 1);

        // Toggle checkable item and invoke standard action.
        shell.trigger_tray_menu_item("forge.main", "autostart")?;
        shell.trigger_tray_menu_item("forge.main", "open")?;
        assert_eq!(
            shell.invoked_tray_actions(),
            &[
                (String::from("forge.main"), String::from("autostart")),
                (String::from("forge.main"), String::from("open")),
            ]
        );
        let updated = shell
            .tray_icon("forge.main")
            .unwrap_or_else(|| unreachable!("tray icon was just registered"));
        assert!(matches!(
            &updated.menu_items[1],
            TrayMenuItem::Checkable { checked: true, .. }
        ));

        // Disabled item cannot be invoked.
        assert!(shell.trigger_tray_menu_item("forge.main", "busy").is_err());

        // Duplicate menu item IDs and blank IDs/tooltips are rejected.
        let dup_tray = TrayIconSpec::new("dup", "Valid Tooltip", "icon")
            .with_menu_item(TrayMenuItem::action("same", "First"))
            .with_menu_item(TrayMenuItem::checkable("same", "Second", true));
        assert!(shell.set_tray_icon(dup_tray).is_err());
        assert!(
            shell
                .set_tray_icon(TrayIconSpec::new("  ", "Tooltip", "icon"))
                .is_err()
        );
        assert!(
            shell
                .set_tray_icon(TrayIconSpec::new("id", "   ", "icon"))
                .is_err()
        );
        assert!(
            shell
                .set_tray_icon(TrayIconSpec::new("id", "x".repeat(128), "icon"))
                .is_err()
        );

        assert!(shell.remove_tray_icon("forge.main")?);
        assert!(!shell.remove_tray_icon("forge.main")?);
        Ok(())
    }

    #[test]
    fn toast_validation_enforces_schema_limits_and_tracks_lifecycle() -> Result<()> {
        let mut shell = InMemoryShellNotificationService::new();

        // 5 actions is the Windows 11 maximum (accepted).
        let max_toast = ToastNotificationSpec::new(
            "build-done",
            "Build Succeeded",
            "All 44 crates compiled with zero warnings.",
        )
        .with_scenario(ToastScenario::Reminder)
        .with_actions([
            ToastAction::new("a1", "Open Logs"),
            ToastAction::new("a2", "Run"),
            ToastAction::new("a3", "Bench"),
            ToastAction::new("a4", "Copy SHA"),
            ToastAction::new("a5", "Dismiss"),
        ]);
        assert_eq!(max_toast.scenario.as_xml_value(), "reminder");
        shell.show_toast(max_toast)?;
        assert_eq!(shell.active_toasts().len(), 1);

        // 6 actions exceeds Windows 11 schema limit -> rejected cleanly.
        let six_actions = ToastNotificationSpec::new("too-many", "Title", "Body").with_actions([
            ToastAction::new("1", "One"),
            ToastAction::new("2", "Two"),
            ToastAction::new("3", "Three"),
            ToastAction::new("4", "Four"),
            ToastAction::new("5", "Five"),
            ToastAction::new("6", "Six"),
        ]);
        let err = shell
            .show_toast(six_actions)
            .err()
            .unwrap_or_else(|| unreachable!("6 toast actions must fail validation"));
        assert_eq!(err.domain(), ErrorDomain::Platform);
        assert_eq!(err.code().number(), PLATFORM_CODE_SHELL);

        // Empty ID, empty title, and duplicate action IDs are rejected.
        assert!(
            shell
                .show_toast(ToastNotificationSpec::new("", "Title", "Body"))
                .is_err()
        );
        assert!(
            shell
                .show_toast(ToastNotificationSpec::new("id", "   ", "Body"))
                .is_err()
        );
        assert!(
            shell
                .show_toast(
                    ToastNotificationSpec::new("dup-act", "Title", "Body")
                        .with_action(ToastAction::new("same", "A"))
                        .with_action(ToastAction::new("same", "B")),
                )
                .is_err()
        );

        // Replacing an active toast records the previous one as Replaced.
        shell.show_toast(
            ToastNotificationSpec::new("build-done", "Build Updated", "Re-run completed.")
                .with_scenario(ToastScenario::Alarm)
                .with_action(ToastAction::new("inspect", "Inspect")),
        )?;
        assert_eq!(shell.active_toasts().len(), 1);
        assert_eq!(shell.dismissed_toasts().len(), 1);
        assert_eq!(
            shell.dismissed_toasts()[0].reason,
            ToastDismissReason::Replaced
        );

        // Activating a toast action dismisses it with ActionActivated.
        shell.activate_toast_action("build-done", "inspect")?;
        assert_eq!(shell.active_toasts().len(), 0);
        assert_eq!(shell.dismissed_toasts().len(), 2);
        assert_eq!(
            shell.dismissed_toasts()[1].reason,
            ToastDismissReason::ActionActivated(String::from("inspect"))
        );

        // IncomingCall scenario + explicit dismiss.
        shell.show_toast(
            ToastNotificationSpec::new("call-1", "Incoming Call", "Enes is calling...")
                .with_scenario(ToastScenario::IncomingCall),
        )?;
        assert!(shell.dismiss_toast("call-1")?);
        assert!(!shell.dismiss_toast("call-1")?);
        assert_eq!(shell.dismissed_toasts().len(), 3);
        assert_eq!(
            shell.dismissed_toasts()[2].reason,
            ToastDismissReason::ApplicationDismissed
        );
        Ok(())
    }
}
