//! Vertical scroll container state and scrollbar thumb metric calculations.

use serde::{Deserialize, Serialize};

/// Computed vertical scrollbar track and thumb geometry in DIPs.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct ScrollThumbMetrics {
    /// Total height of the scrollbar track in DIPs.
    pub track_height: f32,
    /// Vertical offset of the thumb relative to the top of the track in DIPs.
    pub thumb_offset: f32,
    /// Height of the draggable scrollbar thumb in DIPs.
    pub thumb_height: f32,
}

/// Deterministic vertical scroll state for a scrollable viewport.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct ScrollState {
    /// Current vertical scroll offset in DIPs (`0.0..=max_offset()`).
    pub offset_y: f32,
    /// Total measured height of the scrollable content in DIPs.
    pub content_height: f32,
    /// Visible height of the scroll viewport in DIPs.
    pub viewport_height: f32,
}

impl ScrollState {
    /// Creates a new [`ScrollState`] positioned at the top (`offset_y = 0.0`).
    pub fn new(content_height: f32, viewport_height: f32) -> Self {
        Self {
            offset_y: 0.0,
            content_height: content_height.max(0.0),
            viewport_height: viewport_height.max(0.0),
        }
    }

    /// Returns the maximum valid vertical scroll offset (`(content_height - viewport_height).max(0.0)`).
    pub fn max_offset(&self) -> f32 {
        (self.content_height - self.viewport_height).max(0.0)
    }

    /// Returns `true` when content overflows the viewport vertically.
    pub fn can_scroll(&self) -> bool {
        self.max_offset() > 0.0
    }

    /// Clamps `offset_y` to the valid `[0.0, max_offset()]` range.
    pub fn clamp(&mut self) {
        self.offset_y = self.offset_y.clamp(0.0, self.max_offset());
    }

    /// Updates `content_height` and `viewport_height` and clamps `offset_y`.
    pub fn set_metrics(&mut self, content_height: f32, viewport_height: f32) {
        self.content_height = content_height.max(0.0);
        self.viewport_height = viewport_height.max(0.0);
        self.clamp();
    }

    /// Sets `offset_y` and clamps it into `[0.0, max_offset()]`.
    pub fn set_offset(&mut self, offset_y: f32) {
        self.offset_y = offset_y;
        self.clamp();
    }

    /// Advances `offset_y` by `delta_y` DIPs (positive scrolls down, negative scrolls up),
    /// clamping to `[0.0, max_offset()]` and returning the updated `offset_y`.
    pub fn scroll_by(&mut self, delta_y: f32) -> f32 {
        self.offset_y = (self.offset_y + delta_y).clamp(0.0, self.max_offset());
        self.offset_y
    }

    /// Returns the normalized scroll progress in `[0.0, 1.0]`, or `0.0` when not scrollable.
    pub fn scroll_fraction(&self) -> f32 {
        let max = self.max_offset();
        if max <= 0.0 {
            0.0
        } else {
            (self.offset_y / max).clamp(0.0, 1.0)
        }
    }

    /// Computes vertical scrollbar thumb placement for a track of `track_height` DIPs and a
    /// minimum thumb length of `min_thumb_height` DIPs.
    ///
    /// Returns `None` when the viewport does not overflow vertically or `track_height <= 0.0`.
    pub fn thumb_metrics(
        &self,
        track_height: f32,
        min_thumb_height: f32,
    ) -> Option<ScrollThumbMetrics> {
        if !self.can_scroll() || track_height <= 0.0 || self.content_height <= 0.0 {
            return None;
        }
        let visible_ratio = (self.viewport_height / self.content_height).clamp(0.0, 1.0);
        let min_thumb = min_thumb_height.max(0.0).min(track_height);
        let thumb_height = (track_height * visible_ratio)
            .max(min_thumb)
            .min(track_height);
        let travel = (track_height - thumb_height).max(0.0);
        let thumb_offset = travel * self.scroll_fraction();

        Some(ScrollThumbMetrics {
            track_height,
            thumb_offset,
            thumb_height,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn approx(a: f32, b: f32) -> bool {
        (a - b).abs() < 0.01
    }

    #[test]
    fn scroll_state_clamps_offset_and_computes_thumb_metrics() {
        let mut scroll = ScrollState::new(1000.0, 400.0);
        assert!(approx(scroll.max_offset(), 600.0));
        assert!(scroll.can_scroll());
        assert!(approx(scroll.scroll_fraction(), 0.0));

        assert!(approx(scroll.scroll_by(150.0), 150.0));
        assert!(approx(scroll.scroll_fraction(), 0.25));

        // Clamp above max_offset and below 0.0.
        assert!(approx(scroll.scroll_by(10_000.0), 600.0));
        assert!(approx(scroll.scroll_fraction(), 1.0));
        assert!(approx(scroll.scroll_by(-9999.0), 0.0));

        // Midpoint thumb metrics.
        let _ = scroll.scroll_by(300.0);
        let thumb = scroll.thumb_metrics(200.0, 24.0);
        assert!(thumb.is_some());
        if let Some(m) = thumb {
            // visible ratio = 400 / 1000 = 0.4 => thumb_height = 80, travel = 120, offset = 60.
            assert!(approx(m.thumb_height, 80.0));
            assert!(approx(m.thumb_offset, 60.0));
        }

        // Non-overflowing content yields no thumb.
        let flat = ScrollState::new(300.0, 400.0);
        assert!(!flat.can_scroll());
        assert_eq!(flat.thumb_metrics(200.0, 24.0), None);
    }
}
