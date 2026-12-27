//! Fluent 2 `ContentDialog` modal surface state machine with primary/secondary/close
//! actions, `Escape`/`Enter` semantics, and deterministic fade+scale animation.

use forge_ui_core::{Easing, ScalarTween};
use serde::{Deserialize, Serialize};

/// Duration in milliseconds for the Fluent 2 dialog open fade+scale entrance.
pub const CONTENT_DIALOG_OPEN_MS: f32 = 180.0;

/// Duration in milliseconds for the Fluent 2 dialog close fade+scale exit.
pub const CONTENT_DIALOG_CLOSE_MS: f32 = 140.0;

/// Minimum scale factor applied to the dialog surface at `progress == 0.0` (Fluent 2 subtle zoom).
pub const CONTENT_DIALOG_MIN_SCALE: f32 = 0.94;

/// Action outcome recorded when a [`ContentDialogState`] is resolved or dismissed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContentDialogResult {
    /// User activated the primary dialog button.
    Primary,
    /// User activated the secondary dialog button.
    Secondary,
    /// User activated the close button or dismissed via `Escape`.
    Close,
}

/// Which dialog button receives Fluent 2 default (`Enter`) accent treatment.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContentDialogDefaultButton {
    /// No default button (`Enter` does not auto-submit unless a button is focused).
    None,
    /// Primary button is the default action (Fluent 2 standard).
    #[default]
    Primary,
    /// Secondary button is the default action.
    Secondary,
    /// Close button is the default action.
    Close,
}

/// Deterministic modal controller state for a Fluent 2 `ContentDialog`.
///
/// Tracks logical open state, `closable` (`Escape`) policy, `Enter` default action,
/// last [`ContentDialogResult`], and a deterministic [`ScalarTween`] driving fade+scale
/// open/close transitions without any wall-clock dependency.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ContentDialogState {
    /// Whether the dialog is logically open and actively trapping keyboard focus.
    pub open: bool,
    /// Whether `Escape` (and close dismissal) is permitted while open.
    pub closable: bool,
    /// Default action triggered by `Enter` when no other button is explicitly activated.
    pub default_button: ContentDialogDefaultButton,
    /// Deterministic fade/scale interpolation tween (`0.0` = hidden, `1.0` = fully shown).
    pub transition: ScalarTween,
    /// Outcome of the most recent open/close cycle, if any.
    pub last_result: Option<ContentDialogResult>,
    /// Total number of times the dialog was closed via [`ContentDialogResult::Primary`].
    pub primary_count: u32,
}

impl Default for ContentDialogState {
    fn default() -> Self {
        Self::new()
    }
}

impl ContentDialogState {
    /// Creates a closed [`ContentDialogState`] that is `closable` with
    /// [`ContentDialogDefaultButton::Primary`].
    pub const fn new() -> Self {
        Self {
            open: false,
            closable: true,
            default_button: ContentDialogDefaultButton::Primary,
            transition: ScalarTween::completed(0.0),
            last_result: None,
            primary_count: 0,
        }
    }

    /// Configures whether `Escape` dismissal is permitted.
    #[must_use]
    pub const fn with_closable(mut self, closable: bool) -> Self {
        self.closable = closable;
        self
    }

    /// Configures the default button activated on `Enter`.
    #[must_use]
    pub const fn with_default_button(mut self, default_button: ContentDialogDefaultButton) -> Self {
        self.default_button = default_button;
        self
    }

    /// Opens the dialog and starts the deterministic fade+scale entrance animation.
    pub fn open(&mut self) {
        self.open = true;
        self.last_result = None;
        self.transition.retarget(1.0, CONTENT_DIALOG_OPEN_MS);
        self.transition.easing = Easing::FluentDecelerate;
    }

    /// Opens the dialog immediately at `opacity == 1.0` (useful for instant snapshots).
    pub fn open_immediate(&mut self) {
        self.open = true;
        self.last_result = None;
        self.transition = ScalarTween::completed(1.0);
    }

    /// Closes the dialog with `result` and starts the deterministic fade+scale exit animation.
    pub fn close(&mut self, result: ContentDialogResult) {
        if matches!(result, ContentDialogResult::Primary) {
            self.primary_count = self.primary_count.saturating_add(1);
        }
        self.open = false;
        self.last_result = Some(result);
        self.transition.retarget(0.0, CONTENT_DIALOG_CLOSE_MS);
        self.transition.easing = Easing::EaseOutCubic;
    }

    /// Returns `true` when the dialog is logically open.
    pub const fn is_open(&self) -> bool {
        self.open
    }

    /// Returns `true` when the dialog should be rendered (open or still fading out).
    pub fn is_visible(&self) -> bool {
        self.open || self.transition.value() > 0.001
    }

    /// Advances the deterministic fade+scale transition by `dt_ms` milliseconds and returns
    /// the updated normalized opacity in `[0.0, 1.0]`.
    pub fn advance(&mut self, dt_ms: f32) -> f32 {
        self.transition.advance(dt_ms).clamp(0.0, 1.0)
    }

    /// Returns the current normalized surface opacity (`0.0..=1.0`).
    pub fn opacity(&self) -> f32 {
        self.transition.value().clamp(0.0, 1.0)
    }

    /// Returns the current surface scale factor (`0.94..=1.00`).
    pub fn scale(&self) -> f32 {
        CONTENT_DIALOG_MIN_SCALE + (1.0 - CONTENT_DIALOG_MIN_SCALE) * self.opacity()
    }

    /// Handles an `Escape` key press, dismissing the dialog with [`ContentDialogResult::Close`]
    /// if and only if `self.open && self.closable`.
    pub fn handle_escape(&mut self) -> Option<ContentDialogResult> {
        if self.open && self.closable {
            self.close(ContentDialogResult::Close);
            Some(ContentDialogResult::Close)
        } else {
            None
        }
    }

    /// Handles a default `Enter` key press when the dialog is open, closing with the
    /// configured [`ContentDialogDefaultButton`] result if not [`ContentDialogDefaultButton::None`].
    pub fn handle_default_enter(&mut self) -> Option<ContentDialogResult> {
        if !self.open {
            return None;
        }
        let result = match self.default_button {
            ContentDialogDefaultButton::None => return None,
            ContentDialogDefaultButton::Primary => ContentDialogResult::Primary,
            ContentDialogDefaultButton::Secondary => ContentDialogResult::Secondary,
            ContentDialogDefaultButton::Close => ContentDialogResult::Close,
        };
        self.close(result);
        Some(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deterministic_fade_scale_and_escape_enter_policies() {
        let mut dlg = ContentDialogState::new();
        assert!(!dlg.is_open());
        assert!(!dlg.is_visible());
        assert!(dlg.opacity().abs() < 0.001);

        dlg.open();
        assert!(dlg.is_open());
        assert!(dlg.is_visible());
        assert!((dlg.scale() - CONTENT_DIALOG_MIN_SCALE).abs() < 0.001);

        let mid = dlg.advance(90.0);
        assert!(mid > 0.5 && mid < 1.0);
        assert!(dlg.scale() > CONTENT_DIALOG_MIN_SCALE && dlg.scale() < 1.0);

        let end = dlg.advance(120.0);
        assert!((end - 1.0).abs() < 0.001);
        assert!((dlg.scale() - 1.0).abs() < 0.001);

        // Escape closes when closable == true.
        assert_eq!(dlg.handle_escape(), Some(ContentDialogResult::Close));
        assert!(!dlg.is_open());
        assert!(dlg.is_visible()); // Still fading out until animation finishes!

        let _ = dlg.advance(200.0);
        assert!(!dlg.is_visible());
        assert!(dlg.opacity().abs() < 0.001);

        // Non-closable dialog ignores Escape, accepts Enter default action.
        let mut blocking = ContentDialogState::new().with_closable(false);
        blocking.open_immediate();
        assert_eq!(blocking.handle_escape(), None);
        assert!(blocking.is_open());
        assert_eq!(
            blocking.handle_default_enter(),
            Some(ContentDialogResult::Primary)
        );
        assert!(!blocking.is_open());
        assert_eq!(blocking.primary_count, 1);
    }
}
