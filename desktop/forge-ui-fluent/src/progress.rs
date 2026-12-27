//! Fluent 2 `ProgressBar` & `ProgressRing` determinate (`0.0..=1.0`, NaN-safe & clamped)
//! and deterministic clock-driven indeterminate progress indicators with `Active` /
//! `Paused` / `Error` states and UIA `ProgressBar` range metadata (`min=0, max=100`).

use forge_ui_core::Color;
use serde::{Deserialize, Serialize};

use crate::theme::FluentTheme;

/// Default cycle duration in seconds for indeterminate Fluent 2 progress motion.
pub const PROGRESS_DEFAULT_CYCLE_SECS: f32 = 1.6;

/// Default diameter in DIPs for a Fluent 2 `ProgressRing`.
pub const PROGRESS_RING_DEFAULT_DIAMETER: f32 = 32.0;

/// Operational state of a Fluent 2 progress indicator.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProgressStatus {
    /// Actively progressing (renders with theme accent fill).
    #[default]
    Active,
    /// Temporarily paused (renders with theme warning fill; freezes indeterminate phase).
    Paused,
    /// Faulted / errored (renders with theme danger fill; freezes indeterminate phase).
    Error,
}

impl ProgressStatus {
    /// Resolves the semantic fill [`Color`] for this status from `theme`.
    pub const fn fill_color(self, theme: &FluentTheme) -> Color {
        match self {
            Self::Active => theme.accent_fill,
            Self::Paused => theme.warning,
            Self::Error => theme.danger,
        }
    }

    /// Returns a human-readable status tag.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Paused => "paused",
            Self::Error => "error",
        }
    }
}

/// Progress reporting mode: bounded determinate ratio or continuous indeterminate motion.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProgressMode {
    /// Determinate progress clamped safely to `[0.0, 1.0]`.
    Determinate(f32),
    /// Indeterminate continuous loop driven by deterministic `dt_secs` clock steps.
    Indeterminate,
}

/// Sanitizes an arbitrary progress float into `[0.0, 1.0]`, treating `NaN` and `-inf` as
/// `0.0` and `+inf` as `1.0`.
pub fn sanitize_progress_ratio(value: f32) -> f32 {
    if value.is_nan() || value <= 0.0 {
        0.0
    } else if value >= 1.0 {
        1.0
    } else {
        value
    }
}

/// Deterministic controller state shared by Fluent 2 `ProgressBar` and `ProgressRing`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProgressState {
    /// Current mode (`Determinate(0.0..=1.0)` or `Indeterminate`).
    pub mode: ProgressMode,
    /// Operational status (`Active`, `Paused`, or `Error`).
    pub status: ProgressStatus,
    /// Normalized indeterminate animation phase in `[0.0, 1.0)`.
    pub phase: f32,
    /// Full animation cycle duration in seconds (`> 0.0`).
    pub cycle_duration_secs: f32,
    /// Accessible UIA control name.
    pub label: String,
}

impl ProgressState {
    /// Creates a determinate [`ProgressState`], safely clamping `value` into `[0.0, 1.0]`
    /// with `NaN` mapped to `0.0`.
    pub fn determinate(value: f32) -> Self {
        Self {
            mode: ProgressMode::Determinate(sanitize_progress_ratio(value)),
            status: ProgressStatus::Active,
            phase: 0.0,
            cycle_duration_secs: PROGRESS_DEFAULT_CYCLE_SECS,
            label: String::from("Progress"),
        }
    }

    /// Creates an indeterminate [`ProgressState`] starting at `phase = 0.0`.
    pub fn indeterminate() -> Self {
        Self {
            mode: ProgressMode::Indeterminate,
            status: ProgressStatus::Active,
            phase: 0.0,
            cycle_duration_secs: PROGRESS_DEFAULT_CYCLE_SECS,
            label: String::from("Progress"),
        }
    }

    /// Sets the accessible UIA name for this progress indicator.
    #[must_use]
    pub fn with_label(mut self, label: impl Into<String>) -> Self {
        self.label = label.into();
        self
    }

    /// Sets the initial [`ProgressStatus`].
    #[must_use]
    pub const fn with_status(mut self, status: ProgressStatus) -> Self {
        self.status = status;
        self
    }

    /// Switches to determinate mode with a NaN-safe, clamped `[0.0, 1.0]` ratio.
    pub fn set_value(&mut self, value: f32) {
        self.mode = ProgressMode::Determinate(sanitize_progress_ratio(value));
    }

    /// Switches to indeterminate mode.
    pub const fn set_indeterminate(&mut self) {
        self.mode = ProgressMode::Indeterminate;
    }

    /// Updates the operational [`ProgressStatus`].
    pub const fn set_status(&mut self, status: ProgressStatus) {
        self.status = status;
    }

    /// Returns the sanitized determinate ratio in `[0.0, 1.0]`, or `None` when indeterminate.
    pub fn ratio(&self) -> Option<f32> {
        match self.mode {
            ProgressMode::Determinate(v) => Some(sanitize_progress_ratio(v)),
            ProgressMode::Indeterminate => None,
        }
    }

    /// Returns the UIA `RangeValue` current percentage in `[0.0, 100.0]` when determinate,
    /// or `None` when indeterminate.
    pub fn uia_percentage(&self) -> Option<f64> {
        self.ratio()
            .map(|r| (f64::from(r) * 100.0).clamp(0.0, 100.0))
    }

    /// Returns the formatted UIA textual value summary.
    pub fn uia_value_text(&self) -> String {
        let base = match self.ratio() {
            Some(r) => format!("{:.0}%", (r * 100.0).round()),
            None => String::from("Indeterminate"),
        };
        match self.status {
            ProgressStatus::Active => base,
            ProgressStatus::Paused => format!("{base} (Paused)"),
            ProgressStatus::Error => format!("{base} (Error)"),
        }
    }

    /// Deterministically advances the indeterminate animation phase by `dt_secs` seconds
    /// with zero wall-clock sleeps, wrapping cleanly into `[0.0, 1.0)`.
    ///
    /// Non-finite or non-positive `dt_secs` values are ignored, and `Paused` / `Error`
    /// states freeze the animation phase.
    pub fn advance(&mut self, dt_secs: f32) -> f32 {
        if matches!(self.mode, ProgressMode::Indeterminate)
            && self.status == ProgressStatus::Active
            && dt_secs.is_finite()
            && dt_secs > 0.0
        {
            let period = if self.cycle_duration_secs.is_finite() && self.cycle_duration_secs > 0.0 {
                self.cycle_duration_secs
            } else {
                PROGRESS_DEFAULT_CYCLE_SECS
            };
            self.phase = (self.phase + dt_secs / period).rem_euclid(1.0);
        }
        self.phase
    }

    /// Computes the normalized `(start, end)` bar segment in `[0.0, 1.0]` for rendering an
    /// indeterminate Fluent 2 `ProgressBar` pulse.
    pub fn indeterminate_bar_span(&self) -> (f32, f32) {
        let p = self.phase.rem_euclid(1.0);
        let width = 0.28_f32;
        let head = p * (1.0 + width);
        let start = (head - width).clamp(0.0, 1.0);
        let end = head.clamp(0.0, 1.0);
        (start, end)
    }

    /// Computes `(start_radians, sweep_radians)` for rendering a Fluent 2 `ProgressRing`.
    pub fn ring_arc_radians(&self) -> (f32, f32) {
        let top = -core::f32::consts::FRAC_PI_2;
        let tau = core::f32::consts::TAU;
        match self.mode {
            ProgressMode::Determinate(v) => (top, sanitize_progress_ratio(v) * tau),
            ProgressMode::Indeterminate => {
                let p = self.phase.rem_euclid(1.0);
                let start = top + p * tau;
                let sweep = tau * (0.22 + 0.18 * (p * core::f32::consts::PI).sin().abs());
                (start, sweep)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clamps_nan_and_out_of_range_determinate_values() {
        assert!((sanitize_progress_ratio(f32::NAN) - 0.0).abs() < f32::EPSILON);
        assert!((sanitize_progress_ratio(f32::NEG_INFINITY) - 0.0).abs() < f32::EPSILON);
        assert!((sanitize_progress_ratio(-0.4) - 0.0).abs() < f32::EPSILON);
        assert!((sanitize_progress_ratio(1.8) - 1.0).abs() < f32::EPSILON);
        assert!((sanitize_progress_ratio(f32::INFINITY) - 1.0).abs() < f32::EPSILON);

        let p = ProgressState::determinate(0.42);
        assert_eq!(p.uia_percentage().map(f64::round), Some(42.0));
        assert_eq!(p.uia_value_text(), "42%");
    }

    #[test]
    fn indeterminate_phase_wraps_deterministically_and_freezes_when_paused() {
        let mut p = ProgressState::indeterminate();
        p.cycle_duration_secs = 2.0;

        let p1 = p.advance(0.5);
        assert!((p1 - 0.25).abs() < 1e-4);

        let p2 = p.advance(2.0);
        assert!((p2 - 0.25).abs() < 1e-4);

        p.set_status(ProgressStatus::Paused);
        let frozen = p.advance(0.5);
        assert!((frozen - p2).abs() < 1e-6);
    }
}
