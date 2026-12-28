//! Pure-safe, deterministic Fluent 2 stacked notification center (`ToastHostState`) with
//! virtual-clock `tick(now_ms)` auto-dismissal, pinned toast persistence, configurable
//! `max_visible` overflow counting, action callback dispatch, and UIA live-region
//! announcement text generation.

use forge_ui_core::{AnimationClock, Color, LiveRegion};
use serde::{Deserialize, Serialize};

use crate::info_bar::{InfoBarAction, InfoBarSeverity, ToastEntry};
use crate::theme::FluentTheme;

/// Default maximum number of simultaneously visible toast notifications in a stack.
pub const DEFAULT_TOAST_MAX_VISIBLE: usize = 4;

/// Fluent 2 semantic severity level for [`ToastItem`] notifications.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToastSeverity {
    /// Neutral informational toast (`LiveRegion::Polite`).
    #[default]
    Info,
    /// Positive completion or confirmation toast (`LiveRegion::Polite`).
    Success,
    /// Non-blocking caution toast (`LiveRegion::Polite`).
    Warning,
    /// Critical error toast (`LiveRegion::Assertive`).
    Error,
}

impl ToastSeverity {
    /// Returns the UIA [`LiveRegion`] announcement politeness matching this severity.
    pub const fn live_region(self) -> LiveRegion {
        match self {
            Self::Info | Self::Success | Self::Warning => LiveRegion::Polite,
            Self::Error => LiveRegion::Assertive,
        }
    }

    /// Returns the short Fluent 2 icon badge glyph for this severity.
    pub const fn icon_glyph(self) -> &'static str {
        match self {
            Self::Info => "i",
            Self::Success => "✓",
            Self::Warning => "!",
            Self::Error => "✕",
        }
    }

    /// Returns the canonical lowercase label for this severity.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Success => "success",
            Self::Warning => "warning",
            Self::Error => "error",
        }
    }

    /// Returns a human-readable severity prefix for screen-reader announcements.
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::Info => "Info",
            Self::Success => "Success",
            Self::Warning => "Warning",
            Self::Error => "Error",
        }
    }

    /// Resolves the Fluent 2 semantic accent color from `theme`.
    pub const fn accent_color(self, theme: &FluentTheme) -> Color {
        match self {
            Self::Info => theme.accent_fill,
            Self::Success => theme.success,
            Self::Warning => theme.warning,
            Self::Error => theme.danger,
        }
    }

    /// Resolves the subtle Fluent 2 tinted surface color for this severity.
    pub fn surface_color(self, theme: &FluentTheme) -> Color {
        if theme.is_high_contrast() {
            return theme.card_bg;
        }
        let tint_strength = if theme.is_dark() { 0.16 } else { 0.10 };
        theme
            .card_bg
            .lerp(self.accent_color(theme), tint_strength)
            .with_alpha(1.0)
    }

    /// Resolves the border stroke color for this severity.
    pub fn border_color(self, theme: &FluentTheme) -> Color {
        if theme.is_high_contrast() {
            return self.accent_color(theme);
        }
        theme
            .card_stroke
            .lerp(self.accent_color(theme), 0.45)
            .with_alpha(1.0)
    }
}

impl From<InfoBarSeverity> for ToastSeverity {
    fn from(value: InfoBarSeverity) -> Self {
        match value {
            InfoBarSeverity::Informational => Self::Info,
            InfoBarSeverity::Success => Self::Success,
            InfoBarSeverity::Warning => Self::Warning,
            InfoBarSeverity::Error => Self::Error,
        }
    }
}

impl From<ToastSeverity> for InfoBarSeverity {
    fn from(value: ToastSeverity) -> Self {
        match value {
            ToastSeverity::Info => Self::Informational,
            ToastSeverity::Success => Self::Success,
            ToastSeverity::Warning => Self::Warning,
            ToastSeverity::Error => Self::Error,
        }
    }
}

/// A single notification item managed inside [`ToastHostState`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToastItem {
    /// Monotonically increasing notification identifier.
    pub id: u64,
    /// Concise notification heading and accessible name.
    pub title: String,
    /// Detailed notification message body.
    pub message: String,
    /// Semantic severity driving visual accent bar and UIA politeness.
    pub severity: ToastSeverity,
    /// Optional inline action button caption.
    pub action_label: Option<String>,
    /// Optional callback identifier returned when the inline action is invoked.
    #[serde(default)]
    pub action_id: Option<String>,
    /// Optional auto-dismiss lifetime in milliseconds (`None` = manual dismiss only).
    pub duration_ms: Option<u64>,
    /// When `true`, this toast is pinned and never auto-dismisses during [`ToastHostState::tick`].
    pub pinned: bool,
    /// Virtual-clock timestamp in milliseconds when this toast was created.
    pub created_at_ms: u64,
}

impl ToastItem {
    /// Creates a new [`ToastItem`] with default unpinned, non-action settings.
    pub fn new(
        id: u64,
        title: impl Into<String>,
        message: impl Into<String>,
        severity: ToastSeverity,
        created_at_ms: u64,
    ) -> Self {
        Self {
            id,
            title: title.into(),
            message: message.into(),
            severity,
            action_label: None,
            action_id: None,
            duration_ms: Some(4_000),
            pinned: false,
            created_at_ms,
        }
    }

    /// Attaches an inline action button caption and callback identifier.
    #[must_use]
    pub fn with_action(mut self, label: impl Into<String>, action_id: impl Into<String>) -> Self {
        self.action_label = Some(label.into());
        self.action_id = Some(action_id.into());
        self
    }

    /// Sets the auto-dismiss duration in milliseconds (`None` = persistent).
    #[must_use]
    pub const fn with_duration_ms(mut self, duration_ms: Option<u64>) -> Self {
        self.duration_ms = duration_ms;
        self
    }

    /// Marks this toast as pinned (`true` prevents automatic expiration).
    #[must_use]
    pub const fn with_pinned(mut self, pinned: bool) -> Self {
        self.pinned = pinned;
        self
    }

    /// Returns the resolved callback identifier for this toast's inline action, if present.
    pub fn resolved_action_id(&self) -> Option<&str> {
        self.action_id.as_deref().or(self.action_label.as_deref())
    }

    /// Returns remaining auto-dismiss lifetime in milliseconds at virtual clock `now_ms`,
    /// or `None` when pinned or configured with no duration.
    pub const fn remaining_ms(&self, now_ms: u64) -> Option<u64> {
        if self.pinned {
            return None;
        }
        let Some(ttl) = self.duration_ms else {
            return None;
        };
        let elapsed = now_ms.saturating_sub(self.created_at_ms);
        Some(ttl.saturating_sub(elapsed))
    }

    /// Returns normalized remaining progress in `[0.0, 1.0]` at virtual clock `now_ms`,
    /// or `None` when pinned or persistent.
    pub fn remaining_fraction(&self, now_ms: u64) -> Option<f32> {
        if self.pinned {
            return None;
        }
        let ttl = self.duration_ms?;
        if ttl == 0 {
            return Some(0.0);
        }
        let remaining = self.remaining_ms(now_ms)?;
        #[allow(clippy::cast_precision_loss)]
        let ratio = (remaining as f64) / (ttl as f64);
        #[allow(clippy::cast_possible_truncation)]
        Some((ratio as f32).clamp(0.0, 1.0))
    }

    /// Returns `true` when this toast has expired at virtual clock `now_ms`.
    ///
    /// Pinned toasts **never** expire automatically.
    pub const fn is_expired(&self, now_ms: u64) -> bool {
        if self.pinned {
            return false;
        }
        let Some(ttl) = self.duration_ms else {
            return false;
        };
        let elapsed = now_ms.saturating_sub(self.created_at_ms);
        ttl == 0 || elapsed >= ttl
    }

    /// Generates a concise UIA live-region announcement string for this toast.
    pub fn announcement_text(&self) -> String {
        if self.message.trim().is_empty() {
            format!("[{}] {}", self.severity.display_name(), self.title)
        } else {
            format!(
                "[{}] {}: {}",
                self.severity.display_name(),
                self.title,
                self.message
            )
        }
    }
}

/// High-level action event emitted by [`ToastHostState::handle_action`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToastHostEvent {
    /// A single toast was dismissed by ID.
    Dismissed(u64),
    /// All active toasts were dismissed.
    DismissedAll,
    /// A toast's inline action button was invoked.
    ActionInvoked {
        /// Identifier of the toast whose action button was clicked.
        toast_id: u64,
        /// Callback identifier attached to the toast action.
        action_id: String,
    },
}

/// Pure-safe, deterministic Fluent 2 stacked notification center (`ToastHostState`).
///
/// Advances strictly via caller-supplied virtual timestamps (`tick(now_ms)`) or relative
/// deltas (`advance(dt_ms)`) with zero wall-clock reads or sleeps.
///
/// # Examples
///
/// ```
/// use forge_ui_fluent::{ToastHostState, ToastSeverity};
///
/// let mut host = ToastHostState::new().with_max_visible(2);
/// let timed = host.push_toast("Saved", "Workspace saved", ToastSeverity::Success, Some(3_000), false, None, None);
/// let pinned = host.push_toast("Warning", "Pinned alert", ToastSeverity::Warning, Some(1_000), true, Some("Inspect".into()), Some("inspect_warn".into()));
/// assert_eq!(host.tick(3_500), vec![timed]);
/// assert_eq!(host.len(), 1);
/// assert_eq!(host.invoke_action(pinned).as_deref(), Some("inspect_warn"));
/// ```
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToastHostState {
    clock: AnimationClock,
    now_ms: u64,
    frac_ms: f32,
    next_id: u64,
    items: Vec<ToastItem>,
    entries: Vec<ToastEntry>,
    /// Maximum number of simultaneously visible toasts in the corner stack.
    pub max_visible: usize,
    /// Most recently invoked `(toast_id, action_id)` pair, if any.
    pub last_invoked_action: Option<(u64, String)>,
}

impl Default for ToastHostState {
    fn default() -> Self {
        Self::new()
    }
}

impl ToastHostState {
    /// Creates an empty [`ToastHostState`] with `max_visible = 4` and virtual clock `0`.
    pub const fn new() -> Self {
        Self {
            clock: AnimationClock::new(),
            now_ms: 0,
            frac_ms: 0.0,
            next_id: 1,
            items: Vec::new(),
            entries: Vec::new(),
            max_visible: DEFAULT_TOAST_MAX_VISIBLE,
            last_invoked_action: None,
        }
    }

    /// Configures `max_visible` (`>= 1`) for the visible toast stack.
    #[must_use]
    pub fn with_max_visible(mut self, max_visible: usize) -> Self {
        self.max_visible = max_visible.max(1);
        self
    }

    /// Returns the current virtual-clock timestamp in milliseconds.
    pub const fn now_ms(&self) -> u64 {
        self.now_ms
    }

    /// Returns a reference to the internal deterministic [`AnimationClock`].
    pub const fn clock(&self) -> &AnimationClock {
        &self.clock
    }

    /// Returns all active [`ToastItem`]s in insertion order.
    pub fn items(&self) -> &[ToastItem] {
        &self.items
    }

    /// Returns the currently visible slice of at most `max_visible` toasts (newest toasts
    /// prioritized cleanly while older queued toasts wait in overflow).
    pub fn visible_items(&self) -> &[ToastItem] {
        let limit = self.max_visible.max(1);
        let start = self.items.len().saturating_sub(limit);
        &self.items[start..]
    }

    /// Returns the number of queued active toasts hidden beyond `max_visible`.
    pub fn overflow_count(&self) -> usize {
        self.items.len().saturating_sub(self.max_visible.max(1))
    }

    /// Returns legacy [`ToastEntry`] projections of active toasts (Phase 14B compatibility).
    pub fn entries(&self) -> &[ToastEntry] {
        &self.entries
    }

    /// Returns the total number of active toasts (visible + overflow).
    pub fn len(&self) -> usize {
        self.items.len()
    }

    /// Returns `true` when no toasts are currently active.
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// Enqueues a [`ToastItem`] configured with Phase 32A fields at the current virtual clock
    /// timestamp (`now_ms`) and returns its assigned identifier.
    #[allow(clippy::too_many_arguments)]
    pub fn push_toast(
        &mut self,
        title: impl Into<String>,
        message: impl Into<String>,
        severity: ToastSeverity,
        duration_ms: Option<u64>,
        pinned: bool,
        action_label: Option<String>,
        action_id: Option<String>,
    ) -> u64 {
        let id = self.alloc_id();
        self.items.push(ToastItem {
            id,
            title: title.into(),
            message: message.into(),
            severity,
            action_label,
            action_id,
            duration_ms,
            pinned,
            created_at_ms: self.now_ms,
        });
        self.sync_entries();
        id
    }

    /// Enqueues a pre-built [`ToastItem`], assigning a fresh unique ID if `item.id == 0`
    /// (or advancing `next_id` past `item.id`), and returns the assigned ID.
    pub fn push_item(&mut self, mut item: ToastItem) -> u64 {
        if item.id == 0 {
            item.id = self.alloc_id();
        } else {
            self.next_id = self.next_id.max(item.id.saturating_add(1));
        }
        let id = item.id;
        self.items.push(item);
        self.sync_entries();
        id
    }

    /// Enqueues a notification using Phase 14B [`InfoBarSeverity`] parameters and returns
    /// its assigned identifier.
    pub fn push(
        &mut self,
        title: impl Into<String>,
        message: impl Into<String>,
        severity: InfoBarSeverity,
        auto_dismiss_ms: Option<f32>,
    ) -> u64 {
        self.push_with_action(title, message, severity, auto_dismiss_ms, None)
    }

    /// Enqueues a notification with an optional [`InfoBarAction`] (Phase 14B compatibility)
    /// and returns its assigned identifier.
    pub fn push_with_action(
        &mut self,
        title: impl Into<String>,
        message: impl Into<String>,
        severity: InfoBarSeverity,
        auto_dismiss_ms: Option<f32>,
        action: Option<InfoBarAction>,
    ) -> u64 {
        let duration_ms = auto_dismiss_ms.map(f32_ms_to_u64);
        let (action_label, action_id) = match action {
            Some(act) => (Some(act.label), Some(act.action_key)),
            None => (None, None),
        };
        self.push_toast(
            title,
            message,
            ToastSeverity::from(severity),
            duration_ms,
            false,
            action_label,
            action_id,
        )
    }

    /// Advances the deterministic virtual clock to `now_ms`, auto-dismisses all non-pinned
    /// expired toasts, and returns their IDs in insertion order.
    ///
    /// Monotonicity guard: if `now_ms < self.now_ms`, the clock does not move backward.
    pub fn tick(&mut self, now_ms: u64) -> Vec<u64> {
        if now_ms > self.now_ms {
            self.now_ms = now_ms;
        }
        let current = self.now_ms;
        let mut expired = Vec::new();
        self.items.retain(|item| {
            if item.is_expired(current) {
                expired.push(item.id);
                false
            } else {
                true
            }
        });
        self.sync_entries();
        expired
    }

    /// Deterministically advances all active toast timers by `dt_ms` milliseconds, removes
    /// expired non-pinned toasts, and returns the IDs of all auto-dismissed toasts.
    pub fn advance(&mut self, dt_ms: f32) -> Vec<u64> {
        let step = self.clock.advance(dt_ms);
        let total = self.frac_ms + step;
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let whole_ms = if total.is_finite() && total > 0.0 {
            total.floor() as u64
        } else {
            0
        };
        #[allow(clippy::cast_precision_loss)]
        {
            self.frac_ms = (total - (whole_ms as f32)).max(0.0);
        }
        let target = self.now_ms.saturating_add(whole_ms);
        self.tick(target)
    }

    /// Synchronizes this host with the most recent delta (`last_dt_ms()`) of an external
    /// [`AnimationClock`], returning the IDs of any expired toasts.
    pub fn sync_with_clock(&mut self, clock: &AnimationClock) -> Vec<u64> {
        self.advance(clock.last_dt_ms())
    }

    /// Manually dismisses the toast with `id`, returning `true` if found and removed.
    pub fn dismiss(&mut self, id: u64) -> bool {
        let before = self.items.len();
        self.items.retain(|item| item.id != id);
        let changed = self.items.len() != before;
        if changed {
            self.sync_entries();
        }
        changed
    }

    /// Dismisses all active toasts (including pinned toasts and overflow items).
    pub fn dismiss_all(&mut self) {
        self.items.clear();
        self.entries.clear();
    }

    /// Alias for [`Self::dismiss_all`] preserving Phase 14B compatibility.
    pub fn clear(&mut self) {
        self.dismiss_all();
    }

    /// Toggles or sets the `pinned` flag of toast `id`, returning `true` if found.
    pub fn set_pinned(&mut self, id: u64, pinned: bool) -> bool {
        if let Some(item) = self.items.iter_mut().find(|i| i.id == id) {
            item.pinned = pinned;
            self.sync_entries();
            true
        } else {
            false
        }
    }

    /// Invokes the inline action button on toast `id`, recording `last_invoked_action` and
    /// returning its callback identifier (`action_id` or fallback `action_label`).
    pub fn invoke_action(&mut self, id: u64) -> Option<String> {
        let callback_id = self
            .items
            .iter()
            .find(|item| item.id == id)
            .and_then(|item| item.resolved_action_id().map(ToOwned::to_owned))?;
        self.last_invoked_action = Some((id, callback_id.clone()));
        Some(callback_id)
    }

    /// Handles a dismiss button action key formatted by scene lowering
    /// (`"{host_key}::dismiss::{id}"`), returning `true` if a toast was dismissed.
    pub fn handle_dismiss_action(&mut self, host_key: &str, action: &str) -> bool {
        matches!(
            self.handle_action(host_key, action),
            Some(ToastHostEvent::Dismissed(_) | ToastHostEvent::DismissedAll)
        )
    }

    /// Handles any scene-lowered `ToastHost` / `ToastStack` action key:
    /// - `"{host_key}::dismiss::{id}"`
    /// - `"{host_key}::dismiss_all"`
    /// - `"{host_key}::action::{id}"`
    pub fn handle_action(&mut self, host_key: &str, action: &str) -> Option<ToastHostEvent> {
        let rest = action.strip_prefix(host_key)?.strip_prefix("::")?;
        if rest == "dismiss_all" {
            if self.is_empty() {
                return None;
            }
            self.dismiss_all();
            return Some(ToastHostEvent::DismissedAll);
        }
        if let Some(id_str) = rest.strip_prefix("dismiss::") {
            let id = id_str.parse::<u64>().ok()?;
            return self.dismiss(id).then_some(ToastHostEvent::Dismissed(id));
        }
        if let Some(id_str) = rest.strip_prefix("action::") {
            let id = id_str.parse::<u64>().ok()?;
            let action_id = self.invoke_action(id)?;
            return Some(ToastHostEvent::ActionInvoked {
                toast_id: id,
                action_id,
            });
        }
        None
    }

    /// Returns the aggregate UIA [`LiveRegion`] politeness for the active toast stack
    /// (`Assertive` when any active toast is `Error`, `Polite` when non-empty, `Off` when empty).
    pub fn live_region_politeness(&self) -> LiveRegion {
        if self.items.is_empty() {
            return LiveRegion::Off;
        }
        if self
            .items
            .iter()
            .any(|item| item.severity == ToastSeverity::Error)
        {
            LiveRegion::Assertive
        } else {
            LiveRegion::Polite
        }
    }

    /// Generates deterministic UIA live-region announcement text summarizing the newest
    /// active toast and any overflow count, or `None` when the stack is empty.
    pub fn live_region_announcement(&self) -> Option<String> {
        let latest = self.items.last()?;
        let base = latest.announcement_text();
        let overflow = self.overflow_count();
        if overflow > 0 {
            Some(format!("{base} (+{overflow} more notifications)"))
        } else {
            Some(base)
        }
    }

    fn alloc_id(&mut self) -> u64 {
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        id
    }

    fn sync_entries(&mut self) {
        let now = self.now_ms;
        self.entries = self
            .items
            .iter()
            .map(|item| {
                #[allow(clippy::cast_precision_loss)]
                let elapsed_ms = now.saturating_sub(item.created_at_ms) as f32;
                #[allow(clippy::cast_precision_loss)]
                let auto_dismiss_ms = if item.pinned {
                    None
                } else {
                    item.duration_ms.map(|ms| ms as f32)
                };
                let action = item.action_label.as_ref().map(|label| {
                    InfoBarAction::new(
                        label.clone(),
                        item.action_id.clone().unwrap_or_else(|| label.clone()),
                    )
                });
                ToastEntry {
                    id: item.id,
                    title: item.title.clone(),
                    message: item.message.clone(),
                    severity: InfoBarSeverity::from(item.severity),
                    closable: true,
                    action,
                    auto_dismiss_ms,
                    elapsed_ms,
                }
            })
            .collect();
    }
}

#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_precision_loss,
    clippy::cast_sign_loss
)]
fn f32_ms_to_u64(ms: f32) -> u64 {
    if !ms.is_finite() || ms <= 0.0 {
        0
    } else if ms >= (u64::MAX as f32) {
        u64::MAX
    } else {
        ms.round() as u64
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn virtual_clock_tick_auto_dismisses_and_preserves_pinned() {
        let mut host = ToastHostState::new().with_max_visible(2);
        let id_info = host.push_toast(
            "Build Started",
            "Compiling workspace",
            ToastSeverity::Info,
            Some(2_000),
            false,
            None,
            None,
        );
        let id_pinned = host.push_toast(
            "Critical Alert",
            "Disk quota exceeded",
            ToastSeverity::Error,
            Some(500),
            true,
            Some(String::from("Free Space")),
            Some(String::from("disk.cleanup")),
        );
        let id_warn = host.push_toast(
            "Slow Query",
            "Query took 250ms",
            ToastSeverity::Warning,
            Some(5_000),
            false,
            None,
            None,
        );

        assert_eq!(host.len(), 3);
        assert_eq!(host.visible_items().len(), 2);
        assert_eq!(host.overflow_count(), 1);
        assert_eq!(host.live_region_politeness(), LiveRegion::Assertive);
        assert!(
            host.live_region_announcement()
                .is_some_and(|s| s.contains("Slow Query") && s.contains("+1 more"))
        );

        // At t=2_500ms: info expires, pinned survives despite 500ms duration, warn survives.
        let expired = host.tick(2_500);
        assert_eq!(expired, vec![id_info]);
        assert_eq!(host.len(), 2);
        assert_eq!(host.overflow_count(), 0);
        assert!(host.items().iter().any(|t| t.id == id_pinned));
        assert!(host.items().iter().any(|t| t.id == id_warn));

        // Invoke action callback returns exact callback id.
        assert_eq!(
            host.invoke_action(id_pinned).as_deref(),
            Some("disk.cleanup")
        );
        assert_eq!(
            host.last_invoked_action,
            Some((id_pinned, String::from("disk.cleanup")))
        );

        // At t=10_000ms: warn expires, pinned STILL survives!
        assert_eq!(host.tick(10_000), vec![id_warn]);
        assert_eq!(host.len(), 1);
        assert_eq!(host.items()[0].id, id_pinned);

        // dismiss_all clears pinned too.
        host.dismiss_all();
        assert!(host.is_empty());
        assert_eq!(host.live_region_politeness(), LiveRegion::Off);
        assert_eq!(host.live_region_announcement(), None);
    }
}
