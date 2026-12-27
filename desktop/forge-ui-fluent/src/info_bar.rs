//! Fluent 2 `InfoBar` severity variants and `ToastHost` deterministic auto-dismiss queue
//! integrated with `forge-ui-core`'s [`AnimationClock`] and UIA [`LiveRegion`] metadata.

use forge_ui_core::{AnimationClock, Color, LiveRegion};
use serde::{Deserialize, Serialize};

use crate::theme::FluentTheme;

/// Fluent 2 semantic severity level for [`crate::Widget::InfoBar`] and [`ToastEntry`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InfoBarSeverity {
    /// Neutral informational banner (`LiveRegion::Polite`).
    #[default]
    Informational,
    /// Positive completion or confirmation banner (`LiveRegion::Polite`).
    Success,
    /// Non-blocking caution banner (`LiveRegion::Polite`).
    Warning,
    /// Critical error banner (`LiveRegion::Assertive`).
    Error,
}

impl InfoBarSeverity {
    /// Returns the UIA [`LiveRegion`] announcement politeness matching this severity.
    pub const fn live_region(self) -> LiveRegion {
        match self {
            Self::Informational | Self::Success | Self::Warning => LiveRegion::Polite,
            Self::Error => LiveRegion::Assertive,
        }
    }

    /// Returns the short Fluent 2 icon badge glyph for this severity.
    pub const fn icon_glyph(self) -> &'static str {
        match self {
            Self::Informational => "i",
            Self::Success => "✓",
            Self::Warning => "!",
            Self::Error => "✕",
        }
    }

    /// Returns the canonical lowercase label for this severity.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Informational => "informational",
            Self::Success => "success",
            Self::Warning => "warning",
            Self::Error => "error",
        }
    }

    /// Resolves the Fluent 2 semantic accent color from `theme`.
    pub const fn accent_color(self, theme: &FluentTheme) -> Color {
        match self {
            Self::Informational => theme.accent_fill,
            Self::Success => theme.success,
            Self::Warning => theme.warning,
            Self::Error => theme.danger,
        }
    }

    /// Resolves the subtle Fluent 2 tinted background surface color for this severity.
    pub fn surface_color(self, theme: &FluentTheme) -> Color {
        let tint_strength = if theme.is_dark() { 0.16 } else { 0.10 };
        theme
            .card_bg
            .lerp(self.accent_color(theme), tint_strength)
            .with_alpha(1.0)
    }

    /// Resolves the border stroke color for this severity.
    pub fn border_color(self, theme: &FluentTheme) -> Color {
        theme
            .card_stroke
            .lerp(self.accent_color(theme), 0.45)
            .with_alpha(1.0)
    }
}

/// Optional inline action button attached to a [`ToastEntry`] or `InfoBar`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InfoBarAction {
    /// Action button caption.
    pub label: String,
    /// Stable action key emitted when activated.
    pub action_key: String,
}

impl InfoBarAction {
    /// Creates an [`InfoBarAction`] with `label` and `action_key`.
    pub fn new(label: impl Into<String>, action_key: impl Into<String>) -> Self {
        Self {
            label: label.into(),
            action_key: action_key.into(),
        }
    }
}

/// A single managed notification entry hosted inside [`ToastHostState`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToastEntry {
    /// Monotonically increasing toast identifier.
    pub id: u64,
    /// Concise notification heading and accessible name.
    pub title: String,
    /// Detailed notification message body.
    pub message: String,
    /// Fluent 2 severity variant driving colors and UIA live-region politeness.
    pub severity: InfoBarSeverity,
    /// Whether the toast exposes a manual dismiss button.
    pub closable: bool,
    /// Optional inline action button.
    pub action: Option<InfoBarAction>,
    /// Optional deterministic auto-dismiss duration in milliseconds (`None` = persistent).
    pub auto_dismiss_ms: Option<f32>,
    /// Elapsed lifetime in milliseconds advanced strictly via deterministic `dt_ms` steps.
    pub elapsed_ms: f32,
}

impl ToastEntry {
    /// Returns remaining auto-dismiss time in milliseconds, or `None` if persistent.
    pub fn remaining_ms(&self) -> Option<f32> {
        let ttl = self.auto_dismiss_ms?;
        Some((ttl - self.elapsed_ms).max(0.0))
    }

    /// Returns normalized remaining progress in `[0.0, 1.0]` for rendering a subtle countdown
    /// bar, or `None` if persistent.
    pub fn remaining_fraction(&self) -> Option<f32> {
        let ttl = self.auto_dismiss_ms?;
        if ttl <= 0.0 {
            return Some(0.0);
        }
        Some(((ttl - self.elapsed_ms) / ttl).clamp(0.0, 1.0))
    }

    /// Returns `true` when this toast has reached or exceeded its `auto_dismiss_ms` duration.
    pub fn is_expired(&self) -> bool {
        self.auto_dismiss_ms
            .is_some_and(|ttl| ttl <= 0.0 || self.elapsed_ms >= ttl)
    }
}

/// Deterministic notification queue and auto-dismiss scheduler for a Fluent 2 `ToastHost`.
///
/// Advances strictly via caller-supplied `dt_ms` steps (or synchronized with an existing
/// [`AnimationClock`]) with zero wall-clock reads or thread sleeps.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToastHostState {
    clock: AnimationClock,
    next_id: u64,
    entries: Vec<ToastEntry>,
    /// Maximum number of simultaneously visible toasts (oldest evicted when exceeded).
    pub max_visible: usize,
}

impl Default for ToastHostState {
    fn default() -> Self {
        Self::new()
    }
}

impl ToastHostState {
    /// Creates an empty [`ToastHostState`] with `max_visible = 4`.
    pub const fn new() -> Self {
        Self {
            clock: AnimationClock::new(),
            next_id: 1,
            entries: Vec::new(),
            max_visible: 4,
        }
    }

    /// Returns a reference to the internal deterministic [`AnimationClock`].
    pub const fn clock(&self) -> &AnimationClock {
        &self.clock
    }

    /// Returns the currently active [`ToastEntry`] slice in insertion order.
    pub fn entries(&self) -> &[ToastEntry] {
        &self.entries
    }

    /// Returns the number of active toasts.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` when no toasts are currently active.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Enqueues a new toast notification and returns its assigned identifier.
    pub fn push(
        &mut self,
        title: impl Into<String>,
        message: impl Into<String>,
        severity: InfoBarSeverity,
        auto_dismiss_ms: Option<f32>,
    ) -> u64 {
        self.push_with_action(title, message, severity, auto_dismiss_ms, None)
    }

    /// Enqueues a new toast notification with an optional [`InfoBarAction`] button and
    /// returns its assigned identifier.
    pub fn push_with_action(
        &mut self,
        title: impl Into<String>,
        message: impl Into<String>,
        severity: InfoBarSeverity,
        auto_dismiss_ms: Option<f32>,
        action: Option<InfoBarAction>,
    ) -> u64 {
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        let safe_ttl = auto_dismiss_ms.map(|ms| if ms.is_finite() { ms.max(0.0) } else { 0.0 });
        self.entries.push(ToastEntry {
            id,
            title: title.into(),
            message: message.into(),
            severity,
            closable: true,
            action,
            auto_dismiss_ms: safe_ttl,
            elapsed_ms: 0.0,
        });
        while self.entries.len() > self.max_visible.max(1) {
            let _ = self.entries.remove(0);
        }
        id
    }

    /// Manually dismisses the toast with `id`, returning `true` if found and removed.
    pub fn dismiss(&mut self, id: u64) -> bool {
        let before = self.entries.len();
        self.entries.retain(|entry| entry.id != id);
        self.entries.len() != before
    }

    /// Handles a dismiss button action key formatted by `ToastHost` scene lowering
    /// (`"{host_key}::dismiss::{id}"`), returning `true` if a toast was dismissed.
    pub fn handle_dismiss_action(&mut self, host_key: &str, action: &str) -> bool {
        let Some(id_str) = action
            .strip_prefix(host_key)
            .and_then(|s| s.strip_prefix("::dismiss::"))
        else {
            return false;
        };
        id_str.parse::<u64>().is_ok_and(|id| self.dismiss(id))
    }

    /// Removes all active toasts.
    pub fn clear(&mut self) {
        self.entries.clear();
    }

    /// Deterministically advances all active toast timers by `dt_ms` milliseconds, removes
    /// expired toasts, and returns the IDs of all auto-dismissed toasts.
    pub fn advance(&mut self, dt_ms: f32) -> Vec<u64> {
        let step = self.clock.advance(dt_ms);
        for entry in &mut self.entries {
            entry.elapsed_ms += step;
        }
        let mut expired = Vec::new();
        self.entries.retain(|entry| {
            if entry.is_expired() {
                expired.push(entry.id);
                false
            } else {
                true
            }
        });
        expired
    }

    /// Synchronizes this host with the most recent delta (`last_dt_ms()`) of an external
    /// [`AnimationClock`], returning the IDs of any expired toasts.
    pub fn sync_with_clock(&mut self, clock: &AnimationClock) -> Vec<u64> {
        self.advance(clock.last_dt_ms())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn severity_tokens_and_live_region_politeness() {
        let dark = FluentTheme::dark();
        let light = FluentTheme::light();
        assert_eq!(
            InfoBarSeverity::Informational.live_region(),
            LiveRegion::Polite
        );
        assert_eq!(InfoBarSeverity::Success.live_region(), LiveRegion::Polite);
        assert_eq!(InfoBarSeverity::Warning.live_region(), LiveRegion::Polite);
        assert_eq!(InfoBarSeverity::Error.live_region(), LiveRegion::Assertive);

        // Distinct accent tokens across severities in both Light and Dark themes.
        assert_ne!(
            InfoBarSeverity::Success.accent_color(&dark),
            InfoBarSeverity::Error.accent_color(&dark)
        );
        assert_ne!(
            InfoBarSeverity::Warning.accent_color(&light),
            InfoBarSeverity::Informational.accent_color(&light)
        );
    }

    #[test]
    fn toast_host_deterministic_auto_dismiss_and_manual_dismiss() {
        let mut host = ToastHostState::new();
        let id1 = host.push(
            "Saved",
            "Profile updated",
            InfoBarSeverity::Success,
            Some(3000.0),
        );
        let id2 = host.push(
            "Error",
            "Disk full",
            InfoBarSeverity::Error,
            None, // Persistent
        );
        assert_eq!(host.len(), 2);

        // Advance 1500ms: toast 1 still alive with 50% remaining.
        assert_eq!(host.advance(1500.0), Vec::<u64>::new());
        assert_eq!(host.len(), 2);
        assert!((host.entries()[0].remaining_fraction().unwrap_or(0.0) - 0.5).abs() < 0.01);

        // Advance another 1600ms (total 3100ms): toast 1 auto-dismisses, persistent toast 2 stays.
        let expired = host.advance(1600.0);
        assert_eq!(expired, vec![id1]);
        assert_eq!(host.len(), 1);
        assert_eq!(host.entries()[0].id, id2);

        // Manual dismiss via scene action key removes toast 2.
        assert!(host.handle_dismiss_action("toasts", &format!("toasts::dismiss::{id2}")));
        assert!(host.is_empty());
    }
}
