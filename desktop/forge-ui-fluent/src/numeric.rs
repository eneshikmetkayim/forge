//! Fluent 2 numeric controls (`Slider`, `NumberBox`, and `UiaRangeMetadata`) with
//! NaN-safe range clamping, step quantization, keyboard/pointer scrubbing, formatted
//! text parse/commit with invalid-input rollback, and UI Automation `RangeValue` metadata.

use forge_ui_core::{AccessibleNode, KeyEvent, Point, PointerEvent, Rect};
use serde::{Deserialize, Serialize};

/// UI Automation `RangeValue` pattern metadata (`Minimum`, `Maximum`, `Value`, plus step sizes).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct UiaRangeMetadata {
    /// Minimum allowed range value (`UIA RangeValue::Minimum`).
    pub min: f64,
    /// Maximum allowed range value (`UIA RangeValue::Maximum`).
    pub max: f64,
    /// Current numeric value (`UIA RangeValue::Value`).
    pub current: f64,
    /// Small increment step (`UIA RangeValue::SmallChange`).
    pub small_change: f64,
    /// Large increment step (`UIA RangeValue::LargeChange`).
    pub large_change: f64,
}

impl UiaRangeMetadata {
    /// Applies `min`, `max`, `current`, and `small_change` range metadata onto an [`AccessibleNode`].
    pub const fn apply_to_node(self, node: &mut AccessibleNode) {
        node.range_min = Some(self.min);
        node.range_max = Some(self.max);
        node.range_value = Some(self.current);
        node.range_step = Some(self.small_change);
    }
}

/// Orientation for a Fluent 2 [`Slider`] track.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SliderOrientation {
    /// Left-to-right track (`min` on left, `max` on right).
    #[default]
    Horizontal,
    /// Bottom-to-top track (`min` at bottom, `max` at top).
    Vertical,
}

/// Deterministic controller for a Fluent 2 `Slider` range input.
///
/// Enforces NaN-safe `[min, max]` clamping, optional `step` quantization, full keyboard
/// navigation (`Left`/`Right`/`Up`/`Down`/`PageUp`/`PageDown`/`Home`/`End`), pointer
/// track scrubbing, and UIA `RangeValue` metadata export.
///
/// # Examples
///
/// ```
/// use forge_ui_core::{KeyEvent, Modifiers, Point, Rect};
/// use forge_ui_fluent::Slider;
///
/// let mut slider = Slider::new(0.0, 100.0, 20.0).with_step(5.0);
/// assert!(slider.handle_key(KeyEvent::Right(Modifiers::NONE)));
/// assert!((slider.value() - 25.0).abs() < 1e-9);
///
/// let track = Rect::new(0.0, 0.0, 200.0, 20.0);
/// let scrubbed = slider.scrub_to(Point::new(152.0, 10.0), track);
/// assert!((scrubbed - 75.0).abs() < 1e-9);
/// assert!((slider.uia_range().current - 75.0).abs() < 1e-9);
/// ```
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Slider {
    /// Accessible UIA label.
    pub label: String,
    /// Track orientation.
    pub orientation: SliderOrientation,
    /// Whether the slider accepts pointer and keyboard interaction.
    pub enabled: bool,
    min: f64,
    max: f64,
    value: f64,
    step: f64,
    large_change: f64,
    dragging: bool,
}

impl Default for Slider {
    fn default() -> Self {
        Self::new(0.0, 100.0, 0.0)
    }
}

impl Slider {
    /// Creates a new [`Slider`] over `[min, max]` initialized to `value` (NaN-safe & clamped)
    /// with default `step = 1.0` and `large_change = 10.0`.
    pub fn new(min: f64, max: f64, value: f64) -> Self {
        let (lo, hi) = sanitize_bounds(min, max);
        let default_step = default_step_for_range(lo, hi);
        let default_large = (default_step * 10.0).min((hi - lo).max(default_step));
        let sanitized_value = quantize_and_clamp(value, lo, hi, default_step, lo);
        Self {
            label: String::from("Slider"),
            orientation: SliderOrientation::Horizontal,
            enabled: true,
            min: lo,
            max: hi,
            value: sanitized_value,
            step: default_step,
            large_change: default_large,
            dragging: false,
        }
    }

    /// Sets the accessible UIA label.
    #[must_use]
    pub fn with_label(mut self, label: impl Into<String>) -> Self {
        self.label = label.into();
        self
    }

    /// Sets the track [`SliderOrientation`].
    #[must_use]
    pub const fn with_orientation(mut self, orientation: SliderOrientation) -> Self {
        self.orientation = orientation;
        self
    }

    /// Sets the quantization step (`> 0.0`; `0.0` or non-finite disables quantization and
    /// treats the slider as continuous) and re-quantizes the current value.
    #[must_use]
    pub fn with_step(mut self, step: f64) -> Self {
        self.step = if step.is_finite() && step > 0.0 {
            step
        } else {
            0.0
        };
        if self.step > 0.0 {
            self.large_change = self.step * 10.0;
        }
        self.value = quantize_and_clamp(self.value, self.min, self.max, self.step, self.min);
        self
    }

    /// Sets the large keyboard step used for `PageUp` / `PageDown`.
    #[must_use]
    pub fn with_large_change(mut self, large_change: f64) -> Self {
        if large_change.is_finite() && large_change > 0.0 {
            self.large_change = large_change;
        }
        self
    }

    /// Sets whether the slider is enabled.
    #[must_use]
    pub const fn with_enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }

    /// Returns the lower range bound.
    pub const fn min(&self) -> f64 {
        self.min
    }

    /// Returns the upper range bound.
    pub const fn max(&self) -> f64 {
        self.max
    }

    /// Returns the current quantized, clamped value.
    pub const fn value(&self) -> f64 {
        self.value
    }

    /// Returns the configured quantization step (`0.0` when continuous).
    pub const fn step(&self) -> f64 {
        self.step
    }

    /// Returns the `PageUp`/`PageDown` large step size.
    pub const fn large_change(&self) -> f64 {
        self.large_change
    }

    /// Returns `true` while the pointer is actively scrubbing the track.
    pub const fn is_dragging(&self) -> bool {
        self.dragging
    }

    /// Returns the normalized progress ratio in `[0.0, 1.0]`.
    pub fn normalized_ratio(&self) -> f64 {
        let span = self.max - self.min;
        if span <= f64::EPSILON {
            0.0
        } else {
            ((self.value - self.min) / span).clamp(0.0, 1.0)
        }
    }

    /// Sets the slider value with NaN-safe clamping to `[min, max]` and `step` quantization.
    ///
    /// A `NaN` argument is safely ignored (preserving the current finite value). Returns
    /// `true` if the value changed.
    pub fn set_value(&mut self, value: f64) -> bool {
        let next = quantize_and_clamp(value, self.min, self.max, self.step, self.value);
        let changed = (next - self.value).abs() > 1e-12;
        self.value = next;
        changed
    }

    /// Scrubs the slider to the quantized value corresponding to `point` inside `track_rect`,
    /// returning the new value.
    pub fn scrub_to(&mut self, point: Point, track_rect: Rect) -> f64 {
        if !self.enabled || !point.x.is_finite() || !point.y.is_finite() {
            return self.value;
        }
        let t = match self.orientation {
            SliderOrientation::Horizontal => {
                if !track_rect.width.is_finite() || track_rect.width <= f32::EPSILON {
                    0.0
                } else {
                    f64::from(((point.x - track_rect.x) / track_rect.width).clamp(0.0, 1.0))
                }
            }
            SliderOrientation::Vertical => {
                if !track_rect.height.is_finite() || track_rect.height <= f32::EPSILON {
                    0.0
                } else {
                    1.0 - f64::from(((point.y - track_rect.y) / track_rect.height).clamp(0.0, 1.0))
                }
            }
        };
        let raw = self.min + t * (self.max - self.min);
        let _ = self.set_value(raw);
        self.value
    }

    /// Computes the center [`Point`] of the slider thumb along `track_rect`.
    #[allow(clippy::cast_possible_truncation)]
    pub fn thumb_center(&self, track_rect: Rect) -> Point {
        let t = self.normalized_ratio() as f32;
        match self.orientation {
            SliderOrientation::Horizontal => Point::new(
                track_rect.x + t * track_rect.width.max(0.0),
                track_rect.y + track_rect.height.max(0.0) * 0.5,
            ),
            SliderOrientation::Vertical => Point::new(
                track_rect.x + track_rect.width.max(0.0) * 0.5,
                track_rect.y + (1.0 - t) * track_rect.height.max(0.0),
            ),
        }
    }

    /// Processes a [`PointerEvent`] against `track_rect` to drive track click and drag scrubbing.
    ///
    /// Returns `true` if the slider value or drag state changed.
    pub fn handle_pointer(&mut self, event: PointerEvent, track_rect: Rect) -> bool {
        if !self.enabled {
            self.dragging = false;
            return false;
        }
        match event {
            PointerEvent::Down(point) => {
                if track_rect.contains(point) {
                    self.dragging = true;
                    let prev = self.value;
                    let _ = self.scrub_to(point, track_rect);
                    (self.value - prev).abs() > 1e-12 || self.dragging
                } else {
                    false
                }
            }
            PointerEvent::Move(point) => {
                if self.dragging {
                    let prev = self.value;
                    let _ = self.scrub_to(point, track_rect);
                    (self.value - prev).abs() > 1e-12
                } else {
                    false
                }
            }
            PointerEvent::Up(point) => {
                if self.dragging {
                    let _ = self.scrub_to(point, track_rect);
                    self.dragging = false;
                    true
                } else {
                    false
                }
            }
            PointerEvent::Leave => {
                let was_dragging = self.dragging;
                self.dragging = false;
                was_dragging
            }
            PointerEvent::SecondaryDown(_) | PointerEvent::Wheel { .. } => false,
        }
    }

    /// Processes keyboard range navigation (`Left`/`Right`/`Up`/`Down`/`PageUp`/`PageDown`/`Home`/`End`).
    ///
    /// Returns `true` if the slider value changed.
    pub fn handle_key(&mut self, key: KeyEvent) -> bool {
        if !self.enabled {
            return false;
        }
        let small = self.effective_small_step();
        let large = self.effective_large_step();
        let target = match key {
            KeyEvent::Left(_) | KeyEvent::Down(_) => self.value - small,
            KeyEvent::Right(_) | KeyEvent::Up(_) => self.value + small,
            KeyEvent::PageDown(_) => self.value - large,
            KeyEvent::PageUp(_) => self.value + large,
            KeyEvent::Home(_) => self.min,
            KeyEvent::End(_) => self.max,
            _ => return false,
        };
        self.set_value(target)
    }

    /// Exports UI Automation `RangeValue` metadata (`min`, `max`, `current`, `small_change`,
    /// `large_change`).
    pub fn uia_range(&self) -> UiaRangeMetadata {
        UiaRangeMetadata {
            min: self.min,
            max: self.max,
            current: self.value,
            small_change: self.effective_small_step(),
            large_change: self.effective_large_step(),
        }
    }

    fn effective_small_step(&self) -> f64 {
        if self.step > 0.0 {
            self.step
        } else {
            let span = self.max - self.min;
            if span > 0.0 { span / 100.0 } else { 1.0 }
        }
    }

    fn effective_large_step(&self) -> f64 {
        if self.large_change.is_finite() && self.large_change > 0.0 {
            self.large_change
        } else {
            self.effective_small_step() * 10.0
        }
    }
}

/// Deterministic controller for a Fluent 2 formatted numeric spin control (`NumberBox`).
///
/// Supports `[min, max]` range clamping, `small_change` / `large_change` stepping via
/// `increment()` / `decrement()` and keyboard keys, formatted text editing with automatic
/// rollback to the last valid value on invalid input, and UIA `RangeValue` metadata.
///
/// # Examples
///
/// ```
/// use forge_ui_fluent::NumberBox;
///
/// let mut nb = NumberBox::new(0.0, 100.0, 10.0)
///     .with_small_change(2.5)
///     .with_large_change(10.0)
///     .with_precision(2);
/// assert_eq!(nb.text(), "10.00");
///
/// assert!(nb.increment());
/// assert_eq!(nb.text(), "12.50");
///
/// // Invalid text rolls back cleanly to last valid value.
/// assert!(!nb.parse_and_commit("not-a-number"));
/// assert!((nb.value() - 12.5).abs() < 1e-9);
/// assert_eq!(nb.text(), "12.50");
/// ```
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NumberBox {
    /// Accessible UIA label.
    pub label: String,
    /// Whether the control accepts interaction.
    pub enabled: bool,
    min: f64,
    max: f64,
    value: f64,
    small_change: f64,
    large_change: f64,
    precision: Option<usize>,
    text: String,
}

impl Default for NumberBox {
    fn default() -> Self {
        Self::new(0.0, 100.0, 0.0)
    }
}

impl NumberBox {
    /// Creates a new [`NumberBox`] over `[min, max]` initialized to `value` (NaN-safe & clamped),
    /// with default `small_change = 1.0` and `large_change = 10.0`.
    pub fn new(min: f64, max: f64, value: f64) -> Self {
        let (lo, hi) = sanitize_bounds(min, max);
        let initial = sanitize_in_range(value, lo, hi, lo);
        let mut nb = Self {
            label: String::from("NumberBox"),
            enabled: true,
            min: lo,
            max: hi,
            value: initial,
            small_change: 1.0,
            large_change: 10.0,
            precision: None,
            text: String::new(),
        };
        nb.text = nb.formatted_value();
        nb
    }

    /// Sets the accessible UIA label.
    #[must_use]
    pub fn with_label(mut self, label: impl Into<String>) -> Self {
        self.label = label.into();
        self
    }

    /// Sets the `small_change` step used by [`Self::increment`] / [`Self::decrement`] and
    /// `Up`/`Down` keys (must be finite and `> 0.0`).
    #[must_use]
    pub fn with_small_change(mut self, step: f64) -> Self {
        if step.is_finite() && step > 0.0 {
            self.small_change = step;
        }
        self
    }

    /// Sets the `large_change` step used by [`Self::increment_large`] / [`Self::decrement_large`]
    /// and `PageUp`/`PageDown` keys (must be finite and `> 0.0`).
    #[must_use]
    pub fn with_large_change(mut self, step: f64) -> Self {
        if step.is_finite() && step > 0.0 {
            self.large_change = step;
        }
        self
    }

    /// Sets fixed decimal-place formatting precision (e.g. `2` -> `"12.50"`) and refreshes
    /// the formatted display text.
    #[must_use]
    pub fn with_precision(mut self, decimals: usize) -> Self {
        self.precision = Some(decimals.min(12));
        self.text = self.formatted_value();
        self
    }

    /// Sets whether the control is enabled.
    #[must_use]
    pub const fn with_enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }

    /// Returns the lower range bound.
    pub const fn min(&self) -> f64 {
        self.min
    }

    /// Returns the upper range bound.
    pub const fn max(&self) -> f64 {
        self.max
    }

    /// Returns the last committed valid numeric value.
    pub const fn value(&self) -> f64 {
        self.value
    }

    /// Returns the configured small step size.
    pub const fn small_change(&self) -> f64 {
        self.small_change
    }

    /// Returns the configured large step size.
    pub const fn large_change(&self) -> f64 {
        self.large_change
    }

    /// Returns the current text buffer (draft or committed formatted value).
    pub fn text(&self) -> &str {
        &self.text
    }

    /// Formats the current committed [`Self::value`] according to `precision`.
    pub fn formatted_value(&self) -> String {
        let v = normalize_zero(self.value);
        match self.precision {
            Some(decimals) => format!("{v:.decimals$}"),
            None => format_compact_f64(v),
        }
    }

    /// Sets the numeric value (NaN-safe, clamped to `[min, max]`) and updates the formatted
    /// text buffer. Returns `true` if the committed value changed.
    pub fn set_value(&mut self, value: f64) -> bool {
        let next = sanitize_in_range(value, self.min, self.max, self.value);
        let changed = (next - self.value).abs() > 1e-12;
        self.value = next;
        self.text = self.formatted_value();
        changed
    }

    /// Increments the value by `small_change`, clamped to `max`.
    pub fn increment(&mut self) -> bool {
        if !self.enabled {
            return false;
        }
        self.set_value(self.value + self.small_change)
    }

    /// Decrements the value by `small_change`, clamped to `min`.
    pub fn decrement(&mut self) -> bool {
        if !self.enabled {
            return false;
        }
        self.set_value(self.value - self.small_change)
    }

    /// Increments the value by `large_change`, clamped to `max`.
    pub fn increment_large(&mut self) -> bool {
        if !self.enabled {
            return false;
        }
        self.set_value(self.value + self.large_change)
    }

    /// Decrements the value by `large_change`, clamped to `min`.
    pub fn decrement_large(&mut self) -> bool {
        if !self.enabled {
            return false;
        }
        self.set_value(self.value - self.large_change)
    }

    /// Replaces the uncommitted draft text buffer without parsing yet.
    pub fn set_text(&mut self, draft: impl Into<String>) {
        if self.enabled {
            self.text = draft.into();
        }
    }

    /// Parses `input` as a finite decimal number, clamps it to `[min, max]`, updates the
    /// committed value and formatted text, and returns `true`.
    ///
    /// If `input` cannot be parsed or is non-finite (`NaN`, `inf`, `-inf`), rolls back
    /// `self.text` to the formatted last valid value and returns `false`.
    pub fn parse_and_commit(&mut self, input: &str) -> bool {
        if !self.enabled {
            return false;
        }
        let trimmed = input.trim();
        if let Ok(parsed) = trimmed.parse::<f64>()
            && parsed.is_finite()
        {
            self.value = normalize_zero(parsed.clamp(self.min, self.max));
            self.text = self.formatted_value();
            true
        } else {
            self.text = self.formatted_value();
            false
        }
    }

    /// Commits the current draft [`Self::text`] buffer via [`Self::parse_and_commit`],
    /// rolling back to the last valid formatted value if invalid.
    pub fn commit_text(&mut self) -> bool {
        let draft = self.text.clone();
        self.parse_and_commit(&draft)
    }

    /// Discards uncommitted draft text and restores the formatted last valid value.
    pub fn rollback_text(&mut self) -> bool {
        let formatted = self.formatted_value();
        let changed = self.text != formatted;
        self.text = formatted;
        changed
    }

    /// Processes keyboard spin and edit commit events (`Up`/`Down`/`PageUp`/`PageDown`/`Home`/`End`/`Enter`/`Escape`).
    pub fn handle_key(&mut self, key: KeyEvent) -> bool {
        if !self.enabled {
            return false;
        }
        match key {
            KeyEvent::Up(_) => self.increment(),
            KeyEvent::Down(_) => self.decrement(),
            KeyEvent::PageUp(_) => self.increment_large(),
            KeyEvent::PageDown(_) => self.decrement_large(),
            KeyEvent::Home(_) => self.set_value(self.min),
            KeyEvent::End(_) => self.set_value(self.max),
            KeyEvent::Enter => self.commit_text(),
            KeyEvent::Escape => self.rollback_text(),
            _ => false,
        }
    }

    /// Exports UI Automation `RangeValue` metadata (`min`, `max`, `current`, `small_change`,
    /// `large_change`).
    pub const fn uia_range(&self) -> UiaRangeMetadata {
        UiaRangeMetadata {
            min: self.min,
            max: self.max,
            current: self.value,
            small_change: self.small_change,
            large_change: self.large_change,
        }
    }
}

fn sanitize_bounds(min: f64, max: f64) -> (f64, f64) {
    let lo = if min.is_finite() { min } else { 0.0 };
    let hi = if max.is_finite() { max } else { 100.0 };
    if lo <= hi {
        (normalize_zero(lo), normalize_zero(hi))
    } else {
        (normalize_zero(hi), normalize_zero(lo))
    }
}

fn default_step_for_range(min: f64, max: f64) -> f64 {
    let span = max - min;
    if span <= 0.0 || span >= 1.0 {
        1.0
    } else {
        span / 10.0
    }
}

fn sanitize_in_range(value: f64, min: f64, max: f64, fallback: f64) -> f64 {
    if value.is_nan() {
        normalize_zero(fallback.clamp(min, max))
    } else {
        normalize_zero(value.clamp(min, max))
    }
}

fn quantize_and_clamp(value: f64, min: f64, max: f64, step: f64, fallback: f64) -> f64 {
    let clamped = sanitize_in_range(value, min, max, fallback);
    if step.is_finite() && step > 0.0 {
        let steps = ((clamped - min) / step).round();
        let snapped = (min + steps * step).clamp(min, max);
        normalize_zero(snapped)
    } else {
        clamped
    }
}

fn normalize_zero(value: f64) -> f64 {
    if value == 0.0 { 0.0 } else { value }
}

fn format_compact_f64(value: f64) -> String {
    // Round tiny IEEE-754 decimal representation noise (e.g. 0.30000000000000004) cleanly.
    let rounded = (value * 1_000_000_000.0).round() / 1_000_000_000.0;
    let normalized = normalize_zero(rounded);
    format!("{normalized}")
}

#[cfg(test)]
mod tests {
    use forge_ui_core::{AccessibleNode, AccessibleRole, Modifiers, NodeId};

    use super::*;

    #[test]
    fn slider_nan_safety_quantization_keyboard_scrub_and_uia() {
        let mut s = Slider::new(0.0, 100.0, f64::NAN)
            .with_step(5.0)
            .with_large_change(25.0)
            .with_label("Volume");
        assert!((s.value() - 0.0).abs() < 1e-12);

        // Out-of-bounds and NaN values clamp cleanly.
        assert!(s.set_value(142.0));
        assert!((s.value() - 100.0).abs() < 1e-12);
        assert!(!s.set_value(f64::NAN));
        assert!((s.value() - 100.0).abs() < 1e-12);

        // Quantization snaps 37.2 to 35.0 and 37.6 to 40.0.
        assert!(s.set_value(37.2));
        assert!((s.value() - 35.0).abs() < 1e-12);
        assert!(s.set_value(37.6));
        assert!((s.value() - 40.0).abs() < 1e-12);

        // Full keyboard navigation.
        assert!(s.handle_key(KeyEvent::Right(Modifiers::NONE)));
        assert!((s.value() - 45.0).abs() < 1e-12);
        assert!(s.handle_key(KeyEvent::Up(Modifiers::NONE)));
        assert!((s.value() - 50.0).abs() < 1e-12);
        assert!(s.handle_key(KeyEvent::Left(Modifiers::NONE)));
        assert!((s.value() - 45.0).abs() < 1e-12);
        assert!(s.handle_key(KeyEvent::Down(Modifiers::NONE)));
        assert!((s.value() - 40.0).abs() < 1e-12);
        assert!(s.handle_key(KeyEvent::PageUp(Modifiers::NONE)));
        assert!((s.value() - 65.0).abs() < 1e-12);
        assert!(s.handle_key(KeyEvent::PageDown(Modifiers::NONE)));
        assert!((s.value() - 40.0).abs() < 1e-12);
        assert!(s.handle_key(KeyEvent::End(Modifiers::NONE)));
        assert!((s.value() - 100.0).abs() < 1e-12);
        assert!(s.handle_key(KeyEvent::Home(Modifiers::NONE)));
        assert!((s.value() - 0.0).abs() < 1e-12);

        // Pointer scrub along track.
        let track = Rect::new(20.0, 10.0, 200.0, 20.0);
        assert!(s.handle_pointer(PointerEvent::Down(Point::new(122.0, 15.0)), track));
        assert!(s.is_dragging());
        assert!((s.value() - 50.0).abs() < 1e-12);
        assert!(s.handle_pointer(PointerEvent::Move(Point::new(178.0, 15.0)), track));
        assert!((s.value() - 80.0).abs() < 1e-12);
        assert!(s.handle_pointer(PointerEvent::Up(Point::new(178.0, 15.0)), track));
        assert!(!s.is_dragging());

        // UIA RangeValue metadata.
        let range = s.uia_range();
        assert!((range.min - 0.0).abs() < 1e-12);
        assert!((range.max - 100.0).abs() < 1e-12);
        assert!((range.current - 80.0).abs() < 1e-12);
        let mut node =
            AccessibleNode::new(NodeId::new(1), AccessibleRole::ProgressBar, "Volume", track);
        range.apply_to_node(&mut node);
        assert_eq!(node.range_min, Some(0.0));
        assert_eq!(node.range_max, Some(100.0));
        assert_eq!(node.range_value, Some(80.0));
    }

    #[test]
    fn number_box_spin_formatting_parse_commit_and_invalid_rollback() {
        let mut nb = NumberBox::new(-10.0, 50.0, 12.0)
            .with_small_change(0.5)
            .with_large_change(5.0)
            .with_precision(2)
            .with_label("Opacity");

        assert_eq!(nb.text(), "12.00");
        assert!(nb.increment());
        assert!((nb.value() - 12.5).abs() < 1e-12);
        assert_eq!(nb.text(), "12.50");

        assert!(nb.decrement());
        assert!((nb.value() - 12.0).abs() < 1e-12);
        assert!(nb.increment_large());
        assert!((nb.value() - 17.0).abs() < 1e-12);
        assert!(nb.decrement_large());
        assert!((nb.value() - 12.0).abs() < 1e-12);

        // Valid parse & clamp.
        assert!(nb.parse_and_commit("  42.75 "));
        assert!((nb.value() - 42.75).abs() < 1e-12);
        assert_eq!(nb.text(), "42.75");

        assert!(nb.parse_and_commit("999.0"));
        assert!((nb.value() - 50.0).abs() < 1e-12);
        assert_eq!(nb.text(), "50.00");

        // Invalid inputs roll back cleanly to last valid value (50.00).
        for bad in ["", "   ", "abc", "NaN", "inf", "-inf", "12.3.4"] {
            nb.set_text(bad);
            assert!(!nb.commit_text(), "expected `{bad}` to be rejected");
            assert!((nb.value() - 50.0).abs() < 1e-12);
            assert_eq!(nb.text(), "50.00");
        }

        // UIA RangeValue metadata.
        let range = nb.uia_range();
        assert!((range.min - (-10.0)).abs() < 1e-12);
        assert!((range.max - 50.0).abs() < 1e-12);
        assert!((range.current - 50.0).abs() < 1e-12);
        assert!((range.small_change - 0.5).abs() < 1e-12);
        assert!((range.large_change - 5.0).abs() < 1e-12);
    }
}
