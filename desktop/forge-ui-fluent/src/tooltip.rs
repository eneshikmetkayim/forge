//! Fluent 2 `Tooltip` deterministic hover/focus show-delay & hide-delay state machine,
//! viewport edge clamping, and UIA `ToolTip` / `HelpText` description binding.

use forge_ui_core::{Rect, Size};
use serde::{Deserialize, Serialize};

/// Default Fluent 2 tooltip show delay in seconds (`450 ms`).
pub const TOOLTIP_DEFAULT_SHOW_DELAY_SECS: f32 = 0.45;

/// Default Fluent 2 tooltip hide delay in seconds (`150 ms`).
pub const TOOLTIP_DEFAULT_HIDE_DELAY_SECS: f32 = 0.15;

/// Minimum inset margin in DIPs kept between a tooltip surface and viewport edges.
pub const TOOLTIP_VIEWPORT_MARGIN: f32 = 4.0;

/// Gap in DIPs between the tooltip surface and its anchor target rectangle.
pub const TOOLTIP_TARGET_GAP: f32 = 6.0;

/// Preferred placement of a tooltip relative to its target control.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TooltipPlacement {
    /// Centered above the target (flips to `Bottom` if clipped by top edge).
    #[default]
    Top,
    /// Centered below the target (flips to `Top` if clipped by bottom edge).
    Bottom,
    /// Centered to the left of the target (flips to `Right` if clipped by left edge).
    Left,
    /// Centered to the right of the target (flips to `Left` if clipped by right edge).
    Right,
}

/// Deterministic visibility timer phase of a [`TooltipState`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TooltipPhase {
    /// Tooltip is hidden and idle.
    #[default]
    Hidden,
    /// Target is hovered or focused; counting up toward `show_delay_secs`.
    PendingShow,
    /// Tooltip is visibly rendered.
    Visible,
    /// Pointer/focus left target; counting up toward `hide_delay_secs` before hiding.
    PendingHide,
}

/// Deterministic frame-clock controller state for a Fluent 2 `Tooltip`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TooltipState {
    /// Current tooltip text (also bound to target UIA `help_text`).
    pub text: String,
    /// Bounding rectangle of the hovered/focused target control in viewport DIPs.
    pub target_rect: Rect,
    /// Preferred relative placement.
    pub placement: TooltipPlacement,
    /// Delay in seconds before showing after hover/focus enter.
    pub show_delay_secs: f32,
    /// Delay in seconds before hiding after hover/focus leave.
    pub hide_delay_secs: f32,
    /// Active visibility timer phase.
    pub phase: TooltipPhase,
    /// Accumulated deterministic elapsed seconds in the current pending phase.
    pub elapsed_secs: f32,
    /// Optional widget key of the target control to bind UIA `help_text` onto.
    pub target_key: Option<String>,
}

impl Default for TooltipState {
    fn default() -> Self {
        Self::new(
            TOOLTIP_DEFAULT_SHOW_DELAY_SECS,
            TOOLTIP_DEFAULT_HIDE_DELAY_SECS,
        )
    }
}

impl TooltipState {
    /// Creates a hidden [`TooltipState`] with explicit deterministic `show_delay_secs` and
    /// `hide_delay_secs` timers.
    pub fn new(show_delay_secs: f32, hide_delay_secs: f32) -> Self {
        Self {
            text: String::new(),
            target_rect: Rect::ZERO,
            placement: TooltipPlacement::Top,
            show_delay_secs: if show_delay_secs.is_finite() {
                show_delay_secs.max(0.0)
            } else {
                TOOLTIP_DEFAULT_SHOW_DELAY_SECS
            },
            hide_delay_secs: if hide_delay_secs.is_finite() {
                hide_delay_secs.max(0.0)
            } else {
                TOOLTIP_DEFAULT_HIDE_DELAY_SECS
            },
            phase: TooltipPhase::Hidden,
            elapsed_secs: 0.0,
            target_key: None,
        }
    }

    /// Sets the preferred [`TooltipPlacement`].
    #[must_use]
    pub const fn with_placement(mut self, placement: TooltipPlacement) -> Self {
        self.placement = placement;
        self
    }

    /// Returns `true` while the tooltip should be painted (`Visible` or `PendingHide`).
    pub const fn is_visible(&self) -> bool {
        matches!(
            self.phase,
            TooltipPhase::Visible | TooltipPhase::PendingHide
        )
    }

    /// Triggers hover entry on a target control.
    pub fn on_hover_enter(
        &mut self,
        text: impl Into<String>,
        target_rect: Rect,
        target_key: Option<String>,
    ) {
        self.begin_target(text.into(), target_rect, target_key);
    }

    /// Triggers keyboard focus entry on a target control.
    pub fn on_focus_enter(
        &mut self,
        text: impl Into<String>,
        target_rect: Rect,
        target_key: Option<String>,
    ) {
        self.begin_target(text.into(), target_rect, target_key);
    }

    fn begin_target(&mut self, text: String, target_rect: Rect, target_key: Option<String>) {
        if text.trim().is_empty() {
            self.hide_immediate();
            return;
        }
        self.text = text;
        self.target_rect = target_rect;
        self.target_key = target_key;
        self.elapsed_secs = 0.0;
        match self.phase {
            TooltipPhase::Visible | TooltipPhase::PendingHide => {
                self.phase = TooltipPhase::Visible;
            }
            TooltipPhase::Hidden | TooltipPhase::PendingShow => {
                if self.show_delay_secs <= 0.0 {
                    self.phase = TooltipPhase::Visible;
                } else {
                    self.phase = TooltipPhase::PendingShow;
                }
            }
        }
    }

    /// Signals pointer hover departure from the target control.
    pub fn on_hover_leave(&mut self) {
        self.begin_leave();
    }

    /// Signals keyboard focus departure from the target control.
    pub fn on_focus_leave(&mut self) {
        self.begin_leave();
    }

    fn begin_leave(&mut self) {
        self.elapsed_secs = 0.0;
        match self.phase {
            TooltipPhase::PendingShow | TooltipPhase::Hidden => {
                self.phase = TooltipPhase::Hidden;
            }
            TooltipPhase::Visible | TooltipPhase::PendingHide => {
                if self.hide_delay_secs <= 0.0 {
                    self.phase = TooltipPhase::Hidden;
                } else {
                    self.phase = TooltipPhase::PendingHide;
                }
            }
        }
    }

    /// Immediately hides the tooltip without waiting for `hide_delay_secs`.
    pub const fn hide_immediate(&mut self) {
        self.phase = TooltipPhase::Hidden;
        self.elapsed_secs = 0.0;
    }

    /// Deterministically advances the tooltip state machine by `dt_secs` seconds.
    ///
    /// Returns `true` when the tooltip transitions into or out of visibility.
    pub fn advance(&mut self, dt_secs: f32) -> bool {
        if !dt_secs.is_finite() || dt_secs <= 0.0 {
            return false;
        }
        match self.phase {
            TooltipPhase::Hidden | TooltipPhase::Visible => false,
            TooltipPhase::PendingShow => {
                self.elapsed_secs += dt_secs;
                if self.elapsed_secs >= self.show_delay_secs {
                    self.phase = TooltipPhase::Visible;
                    self.elapsed_secs = 0.0;
                    true
                } else {
                    false
                }
            }
            TooltipPhase::PendingHide => {
                self.elapsed_secs += dt_secs;
                if self.elapsed_secs >= self.hide_delay_secs {
                    self.phase = TooltipPhase::Hidden;
                    self.elapsed_secs = 0.0;
                    true
                } else {
                    false
                }
            }
        }
    }

    /// Computes the final tooltip bounding [`Rect`] for measured `text_size` strictly
    /// clamped inside `viewport` so the tooltip never clips off any screen edge.
    pub fn compute_clamped_rect(&self, text_size: Size, viewport: Size) -> Rect {
        let max_w = (viewport.width - TOOLTIP_VIEWPORT_MARGIN * 2.0).max(24.0);
        let max_h = (viewport.height - TOOLTIP_VIEWPORT_MARGIN * 2.0).max(20.0);
        let width = (text_size.width + 20.0).clamp(40.0_f32.min(max_w), max_w);
        let height = (text_size.height + 12.0).clamp(26.0_f32.min(max_h), max_h);

        let target = self.target_rect;
        let (raw_x, raw_y) = match self.placement {
            TooltipPlacement::Top => {
                let cx = target.x + (target.width - width) * 0.5;
                let above_y = target.top() - height - TOOLTIP_TARGET_GAP;
                let y = if above_y >= TOOLTIP_VIEWPORT_MARGIN {
                    above_y
                } else {
                    target.bottom() + TOOLTIP_TARGET_GAP
                };
                (cx, y)
            }
            TooltipPlacement::Bottom => {
                let cx = target.x + (target.width - width) * 0.5;
                let below_y = target.bottom() + TOOLTIP_TARGET_GAP;
                let y = if below_y + height <= viewport.height - TOOLTIP_VIEWPORT_MARGIN {
                    below_y
                } else {
                    target.top() - height - TOOLTIP_TARGET_GAP
                };
                (cx, y)
            }
            TooltipPlacement::Left => {
                let cy = target.y + (target.height - height) * 0.5;
                let left_x = target.left() - width - TOOLTIP_TARGET_GAP;
                let x = if left_x >= TOOLTIP_VIEWPORT_MARGIN {
                    left_x
                } else {
                    target.right() + TOOLTIP_TARGET_GAP
                };
                (x, cy)
            }
            TooltipPlacement::Right => {
                let cy = target.y + (target.height - height) * 0.5;
                let right_x = target.right() + TOOLTIP_TARGET_GAP;
                let x = if right_x + width <= viewport.width - TOOLTIP_VIEWPORT_MARGIN {
                    right_x
                } else {
                    target.left() - width - TOOLTIP_TARGET_GAP
                };
                (x, cy)
            }
        };

        let max_x = (viewport.width - width - TOOLTIP_VIEWPORT_MARGIN).max(TOOLTIP_VIEWPORT_MARGIN);
        let max_y =
            (viewport.height - height - TOOLTIP_VIEWPORT_MARGIN).max(TOOLTIP_VIEWPORT_MARGIN);
        let clamped_x = raw_x.clamp(TOOLTIP_VIEWPORT_MARGIN, max_x);
        let clamped_y = raw_y.clamp(TOOLTIP_VIEWPORT_MARGIN, max_y);
        Rect::new(clamped_x, clamped_y, width, height)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tooltip_delay_state_machine_and_edge_clamping() {
        let mut tip = TooltipState::new(0.4, 0.2);
        assert!(!tip.is_visible());

        // Hover near top-left corner -> stays hidden until show_delay_secs elapses.
        tip.on_hover_enter(
            "Save document (Ctrl+S)",
            Rect::new(2.0, 2.0, 40.0, 24.0),
            Some(String::from("save_btn")),
        );
        assert!(!tip.advance(0.2));
        assert!(!tip.is_visible());
        assert!(tip.advance(0.25));
        assert!(tip.is_visible());

        // Clamped rect never clips offscreen at any corner.
        let vp = Size::new(320.0, 200.0);
        let rect = tip.compute_clamped_rect(Size::new(180.0, 16.0), vp);
        assert!(rect.left() >= TOOLTIP_VIEWPORT_MARGIN);
        assert!(rect.top() >= TOOLTIP_VIEWPORT_MARGIN);
        assert!(rect.right() <= vp.width - TOOLTIP_VIEWPORT_MARGIN + 0.01);
        assert!(rect.bottom() <= vp.height - TOOLTIP_VIEWPORT_MARGIN + 0.01);

        // Leave -> stays visible during hide delay, then hides.
        tip.on_hover_leave();
        assert!(tip.is_visible());
        assert!(!tip.advance(0.1));
        assert!(tip.is_visible());
        assert!(tip.advance(0.15));
        assert!(!tip.is_visible());
    }
}
