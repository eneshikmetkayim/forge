//! Fluent 2 resizable `SplitPane` layout controller supporting horizontal and vertical
//! split orientations, NaN-safe ratio clamping, per-pane minimum pixel constraints,
//! pointer drag resizing, double-click default reset, and keyboard divider nudging.

use forge_ui_core::{KeyEvent, Point, PointerEvent, Rect};
use serde::{Deserialize, Serialize};

/// Default primary/secondary split ratio (`0.5`, equal halves).
pub const SPLIT_PANE_DEFAULT_RATIO: f32 = 0.5;

/// Default draggable divider thickness in DIPs.
pub const SPLIT_PANE_DEFAULT_DIVIDER_THICKNESS: f32 = 6.0;

/// Default keyboard nudge step applied to `ratio` on arrow key presses (`5%`).
pub const SPLIT_PANE_DEFAULT_KEYBOARD_STEP: f32 = 0.05;

/// Axis along which a [`SplitPane`] divides its container bounds.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SplitOrientation {
    /// Primary pane on the left, vertical divider in the center, secondary pane on the right.
    #[default]
    Horizontal,
    /// Primary pane on top, horizontal divider in the center, secondary pane on the bottom.
    Vertical,
}

/// Deterministic controller for a resizable Fluent 2 `SplitPane`.
///
/// Guarantees that [`Self::compute_rects`] returns `(primary_rect, divider_rect, secondary_rect)`
/// with zero overlap and zero overflow for any finite or degenerate `bounds`, `ratio`,
/// `min_primary`, and `min_secondary` values.
///
/// # Examples
///
/// ```
/// use forge_ui_core::Rect;
/// use forge_ui_fluent::{SplitOrientation, SplitPane};
///
/// let pane = SplitPane::new(SplitOrientation::Horizontal)
///     .with_ratio(0.3)
///     .with_min_sizes(120.0, 150.0);
/// let bounds = Rect::new(0.0, 0.0, 606.0, 400.0);
/// let (primary, divider, secondary) = pane.compute_rects(bounds);
///
/// assert!(primary.intersect(divider).is_none());
/// assert!(divider.intersect(secondary).is_none());
/// assert!((primary.width + divider.width + secondary.width - bounds.width).abs() < 1e-3);
/// ```
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SplitPane {
    /// Split axis orientation ([`SplitOrientation::Horizontal`] or [`SplitOrientation::Vertical`]).
    pub orientation: SplitOrientation,
    /// Current split ratio in `[0.0, 1.0]`.
    pub ratio: f32,
    /// Default ratio restored on double-click or [`Self::reset_ratio`].
    pub default_ratio: f32,
    /// Minimum primary pane extent along the split axis in DIPs.
    pub min_primary: f32,
    /// Minimum secondary pane extent along the split axis in DIPs.
    pub min_secondary: f32,
    /// Divider thickness along the split axis in DIPs.
    pub divider_thickness: f32,
    /// Ratio delta applied per keyboard arrow nudge.
    pub keyboard_step: f32,
    dragging: bool,
    drag_grab_offset: f32,
}

impl Default for SplitPane {
    fn default() -> Self {
        Self::new(SplitOrientation::Horizontal)
    }
}

impl SplitPane {
    /// Creates a new [`SplitPane`] with `orientation`, `ratio = 0.5`, zero minimum pane
    /// constraints, and default divider thickness (`6.0` DIP).
    pub const fn new(orientation: SplitOrientation) -> Self {
        Self {
            orientation,
            ratio: SPLIT_PANE_DEFAULT_RATIO,
            default_ratio: SPLIT_PANE_DEFAULT_RATIO,
            min_primary: 0.0,
            min_secondary: 0.0,
            divider_thickness: SPLIT_PANE_DEFAULT_DIVIDER_THICKNESS,
            keyboard_step: SPLIT_PANE_DEFAULT_KEYBOARD_STEP,
            dragging: false,
            drag_grab_offset: 0.0,
        }
    }

    /// Sets the current and default split ratio (NaN-safe and clamped to `[0.0, 1.0]`).
    #[must_use]
    pub fn with_ratio(mut self, ratio: f32) -> Self {
        let clamped = sanitize_ratio(ratio, SPLIT_PANE_DEFAULT_RATIO);
        self.ratio = clamped;
        self.default_ratio = clamped;
        self
    }

    /// Sets the default reset ratio without altering the current ratio (NaN-safe, clamped).
    #[must_use]
    pub fn with_default_ratio(mut self, default_ratio: f32) -> Self {
        self.default_ratio = sanitize_ratio(default_ratio, SPLIT_PANE_DEFAULT_RATIO);
        self
    }

    /// Sets minimum primary and secondary pane pixel constraints (`>= 0.0`, NaN-safe).
    #[must_use]
    pub fn with_min_sizes(mut self, min_primary: f32, min_secondary: f32) -> Self {
        self.min_primary = sanitize_non_negative(min_primary);
        self.min_secondary = sanitize_non_negative(min_secondary);
        self
    }

    /// Sets the divider thickness in DIPs (`>= 0.0`, NaN-safe).
    #[must_use]
    pub fn with_divider_thickness(mut self, thickness: f32) -> Self {
        self.divider_thickness = sanitize_non_negative(thickness);
        self
    }

    /// Sets the keyboard nudge step in normalized ratio units (clamped to `(0.0, 1.0]`).
    #[must_use]
    pub fn with_keyboard_step(mut self, step: f32) -> Self {
        self.keyboard_step = if step.is_finite() && step > 0.0 {
            step.min(1.0)
        } else {
            SPLIT_PANE_DEFAULT_KEYBOARD_STEP
        };
        self
    }

    /// Returns `true` while the divider is actively being dragged by a pointer.
    pub const fn is_dragging(&self) -> bool {
        self.dragging
    }

    /// Returns the sanitized current split ratio in `[0.0, 1.0]`.
    pub fn ratio(&self) -> f32 {
        sanitize_ratio(self.ratio, self.default_ratio)
    }

    /// Sets `ratio` safely into `[0.0, 1.0]`. Non-finite (`NaN`/`inf`) inputs leave the
    /// ratio safely clamped (`NaN` preserves the existing valid ratio).
    pub fn set_ratio(&mut self, ratio: f32) -> bool {
        let prev = self.ratio();
        let next = if ratio.is_nan() {
            prev
        } else {
            ratio.clamp(0.0, 1.0)
        };
        self.ratio = next;
        (self.ratio - prev).abs() > f32::EPSILON
    }

    /// Sets `ratio` clamped both to `[0.0, 1.0]` and to the pixel `min_primary`/`min_secondary`
    /// constraints implied by `bounds`.
    pub fn set_ratio_in_bounds(&mut self, ratio: f32, bounds: Rect) -> bool {
        let prev = self.ratio();
        let candidate = if ratio.is_nan() {
            prev
        } else {
            ratio.clamp(0.0, 1.0)
        };
        let next = self.clamp_ratio_for_bounds(candidate, bounds);
        self.ratio = next;
        (self.ratio - prev).abs() > f32::EPSILON
    }

    /// Resets `ratio` back to `default_ratio` (clamped safely to `[0.0, 1.0]`).
    ///
    /// Returns `true` if `ratio` changed.
    pub fn reset_ratio(&mut self) -> bool {
        let target = sanitize_ratio(self.default_ratio, SPLIT_PANE_DEFAULT_RATIO);
        self.set_ratio(target)
    }

    /// Computes exact non-overlapping, non-overflowing `(primary_rect, divider_rect, secondary_rect)`
    /// inside `bounds` honoring `min_primary` and `min_secondary` constraints.
    pub fn compute_rects(&self, bounds: Rect) -> (Rect, Rect, Rect) {
        let total_w = sanitize_non_negative(bounds.width);
        let total_h = sanitize_non_negative(bounds.height);
        let origin_x = if bounds.x.is_finite() { bounds.x } else { 0.0 };
        let origin_y = if bounds.y.is_finite() { bounds.y } else { 0.0 };

        let total_axis = match self.orientation {
            SplitOrientation::Horizontal => total_w,
            SplitOrientation::Vertical => total_h,
        };
        let div_len = sanitize_non_negative(self.divider_thickness).min(total_axis);
        let avail = (total_axis - div_len).max(0.0);
        let desired = self.ratio() * avail;

        let min_p = sanitize_non_negative(self.min_primary);
        let min_s = sanitize_non_negative(self.min_secondary);

        let primary_len = if avail <= 0.0 {
            0.0
        } else if min_p + min_s <= avail {
            desired.clamp(min_p, avail - min_s)
        } else {
            let sum = min_p + min_s;
            if sum > 0.0 {
                (avail * (min_p / sum)).clamp(0.0, avail)
            } else {
                0.0
            }
        };
        let secondary_len = (avail - primary_len).max(0.0);

        match self.orientation {
            SplitOrientation::Horizontal => (
                Rect::new(origin_x, origin_y, primary_len, total_h),
                Rect::new(origin_x + primary_len, origin_y, div_len, total_h),
                Rect::new(
                    origin_x + primary_len + div_len,
                    origin_y,
                    secondary_len,
                    total_h,
                ),
            ),
            SplitOrientation::Vertical => (
                Rect::new(origin_x, origin_y, total_w, primary_len),
                Rect::new(origin_x, origin_y + primary_len, total_w, div_len),
                Rect::new(
                    origin_x,
                    origin_y + primary_len + div_len,
                    total_w,
                    secondary_len,
                ),
            ),
        }
    }

    /// Begins pointer drag resizing if `point` hits the divider rectangle within `bounds`.
    pub fn begin_drag(&mut self, point: Point, bounds: Rect) -> bool {
        let (_, divider_rect, _) = self.compute_rects(bounds);
        if divider_rect.contains(point) {
            self.dragging = true;
            self.drag_grab_offset = match self.orientation {
                SplitOrientation::Horizontal => point.x - divider_rect.x,
                SplitOrientation::Vertical => point.y - divider_rect.y,
            };
            true
        } else {
            false
        }
    }

    /// Updates `ratio` during an active divider drag to track `point` within `bounds`.
    ///
    /// Returns `true` if `ratio` changed.
    pub fn drag_to(&mut self, point: Point, bounds: Rect) -> bool {
        if !self.dragging || !point.x.is_finite() || !point.y.is_finite() {
            return false;
        }
        let total_axis = match self.orientation {
            SplitOrientation::Horizontal => sanitize_non_negative(bounds.width),
            SplitOrientation::Vertical => sanitize_non_negative(bounds.height),
        };
        let div_len = sanitize_non_negative(self.divider_thickness).min(total_axis);
        let avail = (total_axis - div_len).max(0.0);
        if avail <= f32::EPSILON {
            return false;
        }

        let origin_axis = match self.orientation {
            SplitOrientation::Horizontal => {
                if bounds.x.is_finite() {
                    bounds.x
                } else {
                    0.0
                }
            }
            SplitOrientation::Vertical => {
                if bounds.y.is_finite() {
                    bounds.y
                } else {
                    0.0
                }
            }
        };
        let pointer_axis = match self.orientation {
            SplitOrientation::Horizontal => point.x,
            SplitOrientation::Vertical => point.y,
        };
        let target_primary = pointer_axis - origin_axis - self.drag_grab_offset;
        let raw_ratio = (target_primary / avail).clamp(0.0, 1.0);
        self.set_ratio_in_bounds(raw_ratio, bounds)
    }

    /// Ends an active pointer drag, returning `true` if a drag was in progress.
    pub const fn end_drag(&mut self) -> bool {
        let was_dragging = self.dragging;
        self.dragging = false;
        self.drag_grab_offset = 0.0;
        was_dragging
    }

    /// Processes a [`PointerEvent`] against `bounds` to drive divider drag resizing.
    ///
    /// Returns `true` if the divider state or ratio changed.
    pub fn handle_pointer(&mut self, event: PointerEvent, bounds: Rect) -> bool {
        match event {
            PointerEvent::Down(point) => self.begin_drag(point, bounds),
            PointerEvent::Move(point) => self.drag_to(point, bounds),
            PointerEvent::Up(point) => {
                let moved = self.drag_to(point, bounds);
                let ended = self.end_drag();
                moved || ended
            }
            PointerEvent::Leave => self.end_drag(),
            PointerEvent::SecondaryDown(_) | PointerEvent::Wheel { .. } => false,
        }
    }

    /// Resets `ratio` to `default_ratio` if a double-click at `point` hits the divider
    /// rectangle within `bounds`.
    pub fn handle_double_click(&mut self, point: Point, bounds: Rect) -> bool {
        let (_, divider_rect, _) = self.compute_rects(bounds);
        if divider_rect.contains(point) {
            self.end_drag();
            let target = sanitize_ratio(self.default_ratio, SPLIT_PANE_DEFAULT_RATIO);
            self.set_ratio_in_bounds(target, bounds);
            true
        } else {
            false
        }
    }

    /// Nudges the divider using directional keyboard keys (`Left`/`Right` for
    /// [`SplitOrientation::Horizontal`], `Up`/`Down` for [`SplitOrientation::Vertical`],
    /// plus `Home`/`End`), clamped to `[0.0, 1.0]`.
    pub fn handle_key(&mut self, key: KeyEvent) -> bool {
        let Some(next) = self.next_ratio_for_key(key) else {
            return false;
        };
        self.set_ratio(next)
    }

    /// Nudges the divider using directional keyboard keys while clamping against the
    /// pixel `min_primary` and `min_secondary` constraints for `bounds`.
    pub fn handle_key_in_bounds(&mut self, key: KeyEvent, bounds: Rect) -> bool {
        let Some(next) = self.next_ratio_for_key(key) else {
            return false;
        };
        self.set_ratio_in_bounds(next, bounds)
    }

    fn next_ratio_for_key(&self, key: KeyEvent) -> Option<f32> {
        let step = if self.keyboard_step.is_finite() && self.keyboard_step > 0.0 {
            self.keyboard_step.min(1.0)
        } else {
            SPLIT_PANE_DEFAULT_KEYBOARD_STEP
        };
        let current = self.ratio();
        match (self.orientation, key) {
            (SplitOrientation::Horizontal, KeyEvent::Left(mods))
            | (SplitOrientation::Vertical, KeyEvent::Up(mods)) => {
                let delta = if mods.shift { step * 2.0 } else { step };
                Some((current - delta).clamp(0.0, 1.0))
            }
            (SplitOrientation::Horizontal, KeyEvent::Right(mods))
            | (SplitOrientation::Vertical, KeyEvent::Down(mods)) => {
                let delta = if mods.shift { step * 2.0 } else { step };
                Some((current + delta).clamp(0.0, 1.0))
            }
            (_, KeyEvent::Home(_)) => Some(0.0),
            (_, KeyEvent::End(_)) => Some(1.0),
            _ => None,
        }
    }

    fn clamp_ratio_for_bounds(&self, ratio: f32, bounds: Rect) -> f32 {
        let total_axis = match self.orientation {
            SplitOrientation::Horizontal => sanitize_non_negative(bounds.width),
            SplitOrientation::Vertical => sanitize_non_negative(bounds.height),
        };
        let div_len = sanitize_non_negative(self.divider_thickness).min(total_axis);
        let avail = (total_axis - div_len).max(0.0);
        if avail <= f32::EPSILON {
            return ratio.clamp(0.0, 1.0);
        }
        let min_p = sanitize_non_negative(self.min_primary);
        let min_s = sanitize_non_negative(self.min_secondary);
        if min_p + min_s <= avail {
            let min_ratio = (min_p / avail).clamp(0.0, 1.0);
            let max_ratio = ((avail - min_s) / avail).clamp(min_ratio, 1.0);
            ratio.clamp(min_ratio, max_ratio)
        } else {
            let sum = min_p + min_s;
            if sum > 0.0 {
                (min_p / sum).clamp(0.0, 1.0)
            } else {
                ratio.clamp(0.0, 1.0)
            }
        }
    }
}

fn sanitize_ratio(value: f32, fallback: f32) -> f32 {
    if value.is_finite() {
        value.clamp(0.0, 1.0)
    } else if fallback.is_finite() {
        fallback.clamp(0.0, 1.0)
    } else {
        SPLIT_PANE_DEFAULT_RATIO
    }
}

fn sanitize_non_negative(value: f32) -> f32 {
    if value.is_finite() && value > 0.0 {
        value
    } else {
        0.0
    }
}

#[cfg(test)]
mod tests {
    use forge_ui_core::Modifiers;

    use super::*;

    fn assert_partition_exact(
        bounds: Rect,
        orientation: SplitOrientation,
        primary: Rect,
        divider: Rect,
        secondary: Rect,
    ) {
        assert!(primary.intersect(divider).is_none());
        assert!(divider.intersect(secondary).is_none());
        assert!(primary.intersect(secondary).is_none());

        assert!(primary.left() >= bounds.left() - 1e-4);
        assert!(primary.top() >= bounds.top() - 1e-4);
        assert!(secondary.right() <= bounds.right() + 1e-4);
        assert!(secondary.bottom() <= bounds.bottom() + 1e-4);

        match orientation {
            SplitOrientation::Horizontal => {
                assert!((primary.right() - divider.left()).abs() < 1e-4);
                assert!((divider.right() - secondary.left()).abs() < 1e-4);
                assert!(
                    (primary.width + divider.width + secondary.width - bounds.width.max(0.0)).abs()
                        < 1e-3
                );
            }
            SplitOrientation::Vertical => {
                assert!((primary.bottom() - divider.top()).abs() < 1e-4);
                assert!((divider.bottom() - secondary.top()).abs() < 1e-4);
                assert!(
                    (primary.height + divider.height + secondary.height - bounds.height.max(0.0))
                        .abs()
                        < 1e-3
                );
            }
        }
    }

    #[test]
    fn horizontal_and_vertical_rects_respect_min_constraints_without_overlap_or_overflow() {
        let bounds = Rect::new(10.0, 20.0, 606.0, 406.0);
        let mut horiz = SplitPane::new(SplitOrientation::Horizontal)
            .with_ratio(0.5)
            .with_min_sizes(150.0, 200.0);

        // Ratio near 0 clamps to min_primary = 150.0.
        horiz.set_ratio(0.01);
        let (primary, divider, secondary) = horiz.compute_rects(bounds);
        assert!((primary.width - 150.0).abs() < 1e-3);
        assert!((divider.width - 6.0).abs() < 1e-3);
        assert!((secondary.width - 450.0).abs() < 1e-3);
        assert_partition_exact(
            bounds,
            SplitOrientation::Horizontal,
            primary,
            divider,
            secondary,
        );

        // Ratio near 1 clamps to min_secondary = 200.0 -> primary = 400.0.
        horiz.set_ratio(0.99);
        let (primary, divider, secondary) = horiz.compute_rects(bounds);
        assert!((primary.width - 400.0).abs() < 1e-3);
        assert!((secondary.width - 200.0).abs() < 1e-3);
        assert_partition_exact(
            bounds,
            SplitOrientation::Horizontal,
            primary,
            divider,
            secondary,
        );

        // NaN ratio never corrupts layout.
        horiz.ratio = f32::NAN;
        let (primary, divider, secondary) = horiz.compute_rects(bounds);
        assert_partition_exact(
            bounds,
            SplitOrientation::Horizontal,
            primary,
            divider,
            secondary,
        );

        // Tight bounds smaller than min_primary + min_secondary still partition with zero overflow.
        let tight = Rect::new(0.0, 0.0, 100.0, 100.0);
        let (primary, divider, secondary) = horiz.compute_rects(tight);
        assert_partition_exact(
            tight,
            SplitOrientation::Horizontal,
            primary,
            divider,
            secondary,
        );

        // Vertical orientation.
        let vert = SplitPane::new(SplitOrientation::Vertical)
            .with_ratio(0.25)
            .with_min_sizes(80.0, 120.0);
        let (vp, vd, vs) = vert.compute_rects(bounds);
        assert!((vp.height - 100.0).abs() < 1e-3);
        assert!((vd.height - 6.0).abs() < 1e-3);
        assert!((vs.height - 300.0).abs() < 1e-3);
        assert_partition_exact(bounds, SplitOrientation::Vertical, vp, vd, vs);
    }

    #[test]
    fn pointer_drag_double_click_reset_and_keyboard_nudging() {
        let bounds = Rect::new(0.0, 0.0, 506.0, 300.0);
        let mut pane = SplitPane::new(SplitOrientation::Horizontal)
            .with_ratio(0.4)
            .with_min_sizes(100.0, 100.0)
            .with_keyboard_step(0.1);

        let (_, div, _) = pane.compute_rects(bounds);
        assert!(pane.handle_pointer(PointerEvent::Down(div.center()), bounds));
        assert!(pane.is_dragging());

        // Drag right by +100 DIP -> primary moves from 200 to 300 (ratio = 0.6).
        assert!(pane.handle_pointer(PointerEvent::Move(div.center().offset(100.0, 0.0)), bounds));
        assert!((pane.ratio() - 0.6).abs() < 1e-3);
        assert!(pane.handle_pointer(PointerEvent::Up(div.center().offset(100.0, 0.0)), bounds));
        assert!(!pane.is_dragging());

        // Double-click divider resets back to default_ratio (0.4).
        let (_, moved_div, _) = pane.compute_rects(bounds);
        assert!(pane.handle_double_click(moved_div.center(), bounds));
        assert!((pane.ratio() - 0.4).abs() < 1e-3);

        // Keyboard Left/Right nudges Horizontal pane; Up/Down ignored.
        assert!(!pane.handle_key_in_bounds(KeyEvent::Up(Modifiers::NONE), bounds));
        assert!(pane.handle_key_in_bounds(KeyEvent::Right(Modifiers::NONE), bounds));
        assert!((pane.ratio() - 0.5).abs() < 1e-3);
        assert!(pane.handle_key_in_bounds(KeyEvent::Left(Modifiers::NONE), bounds));
        assert!((pane.ratio() - 0.4).abs() < 1e-3);

        // Vertical pane responds to Up/Down and ignores Left/Right.
        let mut vpane = SplitPane::new(SplitOrientation::Vertical)
            .with_ratio(0.5)
            .with_keyboard_step(0.1);
        assert!(!vpane.handle_key(KeyEvent::Left(Modifiers::NONE)));
        assert!(vpane.handle_key(KeyEvent::Down(Modifiers::NONE)));
        assert!((vpane.ratio() - 0.6).abs() < 1e-3);
        assert!(vpane.handle_key(KeyEvent::Up(Modifiers::NONE)));
        assert!((vpane.ratio() - 0.5).abs() < 1e-3);
    }
}
