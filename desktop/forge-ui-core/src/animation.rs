//! Deterministic animation easing curves, scalar tweens, clocks, and keyed timelines.
//!
//! Every animation primitive advances strictly via caller-supplied `dt_ms: f32` steps
//! with zero wall-clock reads or thread sleeps, making all Fluent 2 motion curves
//! 100% deterministic and reproducible in unit and smoke tests.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// Standard Fluent 2 easing curves mapping normalized progress `t in [0.0, 1.0]` to an
/// eased interpolation factor in `[0.0, 1.0]`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Easing {
    /// Constant-velocity linear interpolation (`f(t) = t`).
    Linear,
    /// Cubic ease-out (`f(t) = 1 - (1 - t)^3`).
    #[default]
    EaseOutCubic,
    /// Symmetric cubic ease-in-out.
    EaseInOutCubic,
    /// Windows 11 Fluent 2 standard decelerate curve (`cubic-bezier(0.1, 0.9, 0.2, 1.0)`).
    FluentDecelerate,
}

impl Easing {
    /// Evaluates the easing curve at normalized time `t`, clamping out-of-range and
    /// non-finite values safely to `[0.0, 1.0]`.
    pub fn sample(self, t: f32) -> f32 {
        if !t.is_finite() || t <= 0.0 {
            return 0.0;
        }
        if t >= 1.0 {
            return 1.0;
        }

        match self {
            Self::Linear => t,
            Self::EaseOutCubic => {
                let inv = 1.0 - t;
                1.0 - inv * inv * inv
            }
            Self::EaseInOutCubic => {
                if t < 0.5 {
                    4.0 * t * t * t
                } else {
                    let k = -2.0 * t + 2.0;
                    1.0 - (k * k * k) * 0.5
                }
            }
            Self::FluentDecelerate => sample_cubic_bezier(0.1, 0.9, 0.2, 1.0, t),
        }
    }
}

fn cubic_bezier_coord(p1: f32, p2: f32, u: f32) -> f32 {
    let inv = 1.0 - u;
    3.0 * inv * inv * u * p1 + 3.0 * inv * u * u * p2 + u * u * u
}

/// Evaluates `y(t)` for a monotonic 2D cubic Bezier with endpoints `(0, 0)` and `(1, 1)`
/// and control points `(x1, y1)` and `(x2, y2)` via deterministic bisection.
fn sample_cubic_bezier(x1: f32, y1: f32, x2: f32, y2: f32, target_x: f32) -> f32 {
    let mut lo = 0.0_f32;
    let mut hi = 1.0_f32;
    for _ in 0..24 {
        let mid = f32::midpoint(lo, hi);
        if cubic_bezier_coord(x1, x2, mid) < target_x {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    let u = f32::midpoint(lo, hi);
    cubic_bezier_coord(y1, y2, u).clamp(0.0, 1.0)
}

/// Deterministic scalar interpolation tween advancing in milliseconds (`dt_ms`).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct ScalarTween {
    /// Starting scalar value at `elapsed_ms == 0.0`.
    pub from: f32,
    /// Target scalar value reached when `elapsed_ms >= duration_ms`.
    pub to: f32,
    /// Total animation duration in milliseconds (`>= 0.0`).
    pub duration_ms: f32,
    /// Elapsed animation time in milliseconds (`0.0..=duration_ms`).
    pub elapsed_ms: f32,
    /// Easing curve applied to normalized progress.
    pub easing: Easing,
}

impl ScalarTween {
    /// Creates a new [`ScalarTween`] from `from` to `to` over `duration_ms` milliseconds.
    pub fn new(from: f32, to: f32, duration_ms: f32, easing: Easing) -> Self {
        let safe_duration = if duration_ms.is_finite() {
            duration_ms.max(0.0)
        } else {
            0.0
        };
        Self {
            from,
            to,
            duration_ms: safe_duration,
            elapsed_ms: 0.0,
            easing,
        }
    }

    /// Creates an immediately completed [`ScalarTween`] resting at `value`.
    pub const fn completed(value: f32) -> Self {
        Self {
            from: value,
            to: value,
            duration_ms: 0.0,
            elapsed_ms: 0.0,
            easing: Easing::Linear,
        }
    }

    /// Returns normalized linear progress in `[0.0, 1.0]`.
    pub fn progress(&self) -> f32 {
        if self.duration_ms <= 0.0 {
            1.0
        } else {
            (self.elapsed_ms / self.duration_ms).clamp(0.0, 1.0)
        }
    }

    /// Returns the current interpolated scalar value without advancing time.
    pub fn value(&self) -> f32 {
        let p = self.progress();
        if p <= 0.0 {
            self.from
        } else if p >= 1.0 {
            self.to
        } else {
            let eased = self.easing.sample(p);
            self.from + (self.to - self.from) * eased
        }
    }

    /// Returns `true` when the tween has reached or passed `duration_ms`.
    pub fn is_complete(&self) -> bool {
        self.duration_ms <= 0.0 || self.elapsed_ms >= self.duration_ms
    }

    /// Advances the tween by `dt_ms` milliseconds (clamping negative or non-finite deltas
    /// to `0.0`) and returns the newly evaluated scalar value.
    pub fn advance(&mut self, dt_ms: f32) -> f32 {
        if dt_ms.is_finite() && dt_ms > 0.0 {
            self.elapsed_ms = (self.elapsed_ms + dt_ms).min(self.duration_ms.max(0.0));
        }
        self.value()
    }

    /// Smoothly retargets this tween mid-flight from its current value to `new_to` over
    /// `duration_ms` milliseconds, preserving visual continuity without jumps.
    pub fn retarget(&mut self, new_to: f32, duration_ms: f32) {
        let current = self.value();
        self.from = current;
        self.to = new_to;
        self.duration_ms = if duration_ms.is_finite() {
            duration_ms.max(0.0)
        } else {
            0.0
        };
        self.elapsed_ms = 0.0;
    }
}

/// Deterministic logical animation clock advanced explicitly by `dt_ms` steps.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct AnimationClock {
    elapsed_ms: f64,
    last_dt_ms: f32,
    tick_count: u64,
}

impl AnimationClock {
    /// Creates a new [`AnimationClock`] starting at `0.0` ms.
    pub const fn new() -> Self {
        Self {
            elapsed_ms: 0.0,
            last_dt_ms: 0.0,
            tick_count: 0,
        }
    }

    /// Advances the clock by `dt_ms` milliseconds (ignoring negative or non-finite steps)
    /// and returns the applied step in milliseconds.
    pub fn advance(&mut self, dt_ms: f32) -> f32 {
        let clamped = if dt_ms.is_finite() && dt_ms > 0.0 {
            dt_ms
        } else {
            0.0
        };
        self.elapsed_ms += f64::from(clamped);
        self.last_dt_ms = clamped;
        self.tick_count = self.tick_count.saturating_add(1);
        clamped
    }

    /// Returns total accumulated animation time in milliseconds.
    pub const fn elapsed_ms(&self) -> f64 {
        self.elapsed_ms
    }

    /// Returns the most recently applied time delta in milliseconds.
    pub const fn last_dt_ms(&self) -> f32 {
        self.last_dt_ms
    }

    /// Returns how many times [`Self::advance`] has been called.
    pub const fn tick_count(&self) -> u64 {
        self.tick_count
    }

    /// Resets the clock back to `0.0` ms and `0` ticks.
    pub const fn reset(&mut self) {
        self.elapsed_ms = 0.0;
        self.last_dt_ms = 0.0;
        self.tick_count = 0;
    }
}

/// Multi-track keyed animation timeline driving concurrent [`ScalarTween`] animations
/// deterministically through an internal [`AnimationClock`].
///
/// Completed tweens are automatically cleaned up from the active track set during
/// [`Self::advance`] while retaining their settled final value for seamless reads and
/// subsequent retargeting.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct AnimationTimeline {
    clock: AnimationClock,
    active: BTreeMap<String, ScalarTween>,
    settled: BTreeMap<String, f32>,
}

impl AnimationTimeline {
    /// Creates an empty [`AnimationTimeline`].
    pub const fn new() -> Self {
        Self {
            clock: AnimationClock::new(),
            active: BTreeMap::new(),
            settled: BTreeMap::new(),
        }
    }

    /// Returns a reference to the timeline's deterministic [`AnimationClock`].
    pub const fn clock(&self) -> &AnimationClock {
        &self.clock
    }

    /// Inserts or replaces a keyed [`ScalarTween`]. If the tween is already complete, its
    /// final value is recorded directly as settled.
    pub fn start(&mut self, key: impl Into<String>, tween: ScalarTween) {
        let key_str = key.into();
        if tween.is_complete() {
            self.active.remove(&key_str);
            self.settled.insert(key_str, tween.to);
        } else {
            self.settled.insert(key_str.clone(), tween.from);
            self.active.insert(key_str, tween);
        }
    }

    /// Starts or smoothly retargets the keyed animation toward `to` over `duration_ms`
    /// using `easing`.
    ///
    /// - If the track is currently animating, it retargets mid-flight from its live value.
    /// - Otherwise, it starts from the previously settled value (or `default_from`).
    pub fn animate_to(
        &mut self,
        key: impl Into<String>,
        default_from: f32,
        to: f32,
        duration_ms: f32,
        easing: Easing,
    ) {
        let key_str = key.into();
        if let Some(existing) = self.active.get_mut(&key_str) {
            existing.retarget(to, duration_ms);
            existing.easing = easing;
            if existing.is_complete() {
                self.active.remove(&key_str);
                self.settled.insert(key_str, to);
            }
            return;
        }

        let start_val = self.settled.get(&key_str).copied().unwrap_or(default_from);
        let tween = ScalarTween::new(start_val, to, duration_ms, easing);
        self.start(key_str, tween);
    }

    /// Advances the internal clock and all active tweens by `dt_ms` milliseconds, pruning
    /// completed tracks into settled state and returning the number of still-active tracks.
    pub fn advance(&mut self, dt_ms: f32) -> usize {
        let step = self.clock.advance(dt_ms);
        let mut completed_keys = Vec::new();
        for (key, tween) in &mut self.active {
            let val = tween.advance(step);
            self.settled.insert(key.clone(), val);
            if tween.is_complete() {
                completed_keys.push(key.clone());
            }
        }
        for key in completed_keys {
            if let Some(done) = self.active.remove(&key) {
                self.settled.insert(key, done.to);
            }
        }
        self.active.len()
    }

    /// Removes any already-completed tweens from the active map, returning how many were
    /// pruned.
    pub fn prune_completed(&mut self) -> usize {
        let done_keys: Vec<String> = self
            .active
            .iter()
            .filter(|(_, tween)| tween.is_complete())
            .map(|(k, _)| k.clone())
            .collect();
        let count = done_keys.len();
        for key in done_keys {
            if let Some(done) = self.active.remove(&key) {
                self.settled.insert(key, done.to);
            }
        }
        count
    }

    /// Returns the live or settled value of track `key`, if known.
    pub fn value(&self, key: &str) -> Option<f32> {
        self.active
            .get(key)
            .map(ScalarTween::value)
            .or_else(|| self.settled.get(key).copied())
    }

    /// Returns the live or settled value of track `key`, or `fallback` if never started.
    pub fn value_or(&self, key: &str, fallback: f32) -> f32 {
        self.value(key).unwrap_or(fallback)
    }

    /// Sets an immediate settled value for `key`, cancelling any active tween on that key.
    pub fn set_immediate(&mut self, key: impl Into<String>, value: f32) {
        let key_str = key.into();
        self.active.remove(&key_str);
        self.settled.insert(key_str, value);
    }

    /// Returns a shared reference to the active [`ScalarTween`] for `key`, if still running.
    pub fn tween(&self, key: &str) -> Option<&ScalarTween> {
        self.active.get(key)
    }

    /// Returns `true` when `key` currently has an in-flight active tween.
    pub fn is_animating(&self, key: &str) -> bool {
        self.active.contains_key(key)
    }

    /// Returns the number of currently active (non-completed) tweens.
    pub fn active_count(&self) -> usize {
        self.active.len()
    }

    /// Returns `true` when at least one tween is currently active.
    pub fn has_active(&self) -> bool {
        !self.active.is_empty()
    }

    /// Removes both active and settled entries for `key`.
    pub fn remove(&mut self, key: &str) {
        self.active.remove(key);
        self.settled.remove(key);
    }

    /// Clears all active and settled tracks and resets the internal clock.
    pub fn clear(&mut self) {
        self.active.clear();
        self.settled.clear();
        self.clock.reset();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn approx(a: f32, b: f32) -> bool {
        (a - b).abs() < 0.001
    }

    #[test]
    fn easing_curves_satisfy_boundaries_and_fluent_decelerate_monotonicity() {
        for easing in [
            Easing::Linear,
            Easing::EaseOutCubic,
            Easing::EaseInOutCubic,
            Easing::FluentDecelerate,
        ] {
            assert!(approx(easing.sample(-0.5), 0.0));
            assert!(approx(easing.sample(0.0), 0.0));
            assert!(approx(easing.sample(1.0), 1.0));
            assert!(approx(easing.sample(1.5), 1.0));
            assert!(approx(easing.sample(f32::NAN), 0.0));
        }

        // Verify strict monotonicity across 100 steps for FluentDecelerate and that it
        // accelerates quickly (midpoint > 0.80, well ahead of linear 0.50).
        let mut prev = -1.0_f32;
        for step in 0..=100_u16 {
            let t = f32::from(step) / 100.0;
            let sample = Easing::FluentDecelerate.sample(t);
            assert!(
                sample >= prev,
                "FluentDecelerate must be monotonic at t={t}: {sample} < {prev}"
            );
            assert!((0.0..=1.0).contains(&sample));
            prev = sample;
        }
        assert!(Easing::FluentDecelerate.sample(0.5) > 0.80);
        assert!(Easing::EaseOutCubic.sample(0.5) > 0.80);
        assert!(approx(Easing::EaseInOutCubic.sample(0.5), 0.5));
    }

    #[test]
    fn scalar_tween_boundaries_and_mid_flight_retargeting() {
        let mut tween = ScalarTween::new(10.0, 110.0, 200.0, Easing::Linear);
        assert!(approx(tween.value(), 10.0));
        assert!(!tween.is_complete());

        // Advance halfway -> 60.0.
        let mid = tween.advance(100.0);
        assert!(approx(mid, 60.0));
        assert!(!tween.is_complete());

        // Mid-flight retarget back to 0.0 over 100ms starts seamlessly from 60.0.
        tween.retarget(0.0, 100.0);
        assert!(approx(tween.from, 60.0));
        assert!(approx(tween.value(), 60.0));
        assert!(!tween.is_complete());

        let half_back = tween.advance(50.0);
        assert!(approx(half_back, 30.0));

        let end = tween.advance(80.0);
        assert!(approx(end, 0.0));
        assert!(tween.is_complete());
    }

    #[test]
    fn animation_timeline_drives_multiple_tracks_and_cleans_up_completed() {
        let mut timeline = AnimationTimeline::new();
        timeline.start(
            "thumb",
            ScalarTween::new(0.0, 1.0, 200.0, Easing::FluentDecelerate),
        );
        timeline.start(
            "progress",
            ScalarTween::new(0.0, 0.5, 400.0, Easing::EaseOutCubic),
        );

        assert_eq!(timeline.active_count(), 2);
        assert!(timeline.has_active());
        assert!(approx(timeline.value_or("thumb", -1.0), 0.0));
        assert!(approx(timeline.value_or("progress", -1.0), 0.0));

        // t = 0ms step preserves start values and active tracks.
        assert_eq!(timeline.advance(0.0), 2);
        assert!(approx(timeline.value_or("thumb", -1.0), 0.0));

        // t = 100ms: both tracks mid-flight.
        assert_eq!(timeline.advance(100.0), 2);
        let thumb_mid = timeline.value_or("thumb", 0.0);
        let prog_mid = timeline.value_or("progress", 0.0);
        assert!(thumb_mid > 0.5 && thumb_mid < 1.0);
        assert!(prog_mid > 0.1 && prog_mid < 0.5);

        // t = 200ms: "thumb" completes and is pruned from active tracks; "progress" stays active.
        assert_eq!(timeline.advance(100.0), 1);
        assert!(!timeline.is_animating("thumb"));
        assert!(timeline.is_animating("progress"));
        assert!(approx(timeline.value_or("thumb", 0.0), 1.0));

        // Retarget "progress" mid-flight to 1.0 over 100ms, then advance to completion.
        let before_retarget = timeline.value_or("progress", 0.0);
        timeline.animate_to("progress", 0.0, 1.0, 100.0, Easing::Linear);
        assert!(approx(timeline.value_or("progress", 0.0), before_retarget));

        assert_eq!(timeline.advance(100.0), 0);
        assert!(!timeline.has_active());
        assert_eq!(timeline.active_count(), 0);
        assert!(approx(timeline.value_or("progress", 0.0), 1.0));
        assert!(approx(timeline.value_or("thumb", 0.0), 1.0));
        assert_eq!(timeline.clock().tick_count(), 4);
        assert!((timeline.clock().elapsed_ms() - 300.0).abs() < 0.01);
    }
}
