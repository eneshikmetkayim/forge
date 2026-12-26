//! Vertical scroll container state, scrollbar thumb metrics, and O(visible) virtualized
//! list viewport calculations.

use core::ops::Range;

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

/// Computed O(visible) materialized row range and layout metrics for a virtualized list.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct VisibleRange {
    /// First materialized logical row index (inclusive).
    pub start: usize,
    /// End materialized logical row index (exclusive, always `<= total_items`).
    pub end: usize,
    /// Total logical scrollable content height (`total_items * item_height`) in DIPs.
    pub total_content_height: f32,
    /// Vertical offset of row `start` relative to the viewport top in DIPs.
    pub first_item_y: f32,
}

impl VisibleRange {
    /// Returns the number of materialized rows in `start..end`.
    pub const fn len(&self) -> usize {
        self.end.saturating_sub(self.start)
    }

    /// Returns `true` when no rows are materialized (`start >= end`).
    pub const fn is_empty(&self) -> bool {
        self.start >= self.end
    }

    /// Returns the materialized row index range `start..end`.
    pub const fn indices(&self) -> Range<usize> {
        self.start..self.end
    }
}

/// Deterministic O(visible) virtualized list viewport calculator and row hit-tester.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct VirtualListViewport {
    /// Total logical number of items in the list.
    pub total_items: usize,
    /// Fixed height of each row in DIPs.
    pub item_height: f32,
    /// Visible height of the list viewport in DIPs.
    pub viewport_height: f32,
    /// Requested vertical scroll offset in DIPs (clamped automatically).
    pub scroll_offset_y: f32,
    /// Number of extra buffer rows materialized above and below the visible window.
    pub overscan: usize,
}

impl VirtualListViewport {
    /// Creates a new [`VirtualListViewport`] descriptor.
    pub fn new(
        total_items: usize,
        item_height: f32,
        viewport_height: f32,
        scroll_offset_y: f32,
        overscan: usize,
    ) -> Self {
        Self {
            total_items,
            item_height: item_height.max(0.0),
            viewport_height: viewport_height.max(0.0),
            scroll_offset_y,
            overscan,
        }
    }

    /// Computes the exact [`VisibleRange`] (`start..end`, total content height, and
    /// `first_item_y`) in `O(1)` time for arbitrary `total_items`.
    pub fn compute(
        total_items: usize,
        item_height: f32,
        viewport_height: f32,
        scroll_offset_y: f32,
        overscan: usize,
    ) -> VisibleRange {
        if total_items == 0
            || !item_height.is_finite()
            || item_height <= 0.0
            || !viewport_height.is_finite()
            || viewport_height <= 0.0
        {
            return VisibleRange {
                start: 0,
                end: 0,
                total_content_height: 0.0,
                first_item_y: 0.0,
            };
        }

        #[allow(clippy::cast_precision_loss)]
        let total_f64 = total_items as f64;
        let item_h = f64::from(item_height);
        let view_h = f64::from(viewport_height);
        let content_h = total_f64 * item_h;
        let max_offset = (content_h - view_h).max(0.0);
        let raw_offset = if scroll_offset_y.is_finite() {
            f64::from(scroll_offset_y)
        } else {
            0.0
        };
        let clamped_offset = raw_offset.clamp(0.0, max_offset);

        let first_visible = f64_to_usize_clamped((clamped_offset / item_h).floor(), total_items);
        let last_visible_excl =
            f64_to_usize_clamped(((clamped_offset + view_h) / item_h).ceil(), total_items);

        let start = first_visible.saturating_sub(overscan).min(total_items);
        let end = last_visible_excl
            .saturating_add(overscan)
            .min(total_items)
            .max(start);

        #[allow(clippy::cast_precision_loss, clippy::cast_possible_truncation)]
        let first_item_y = ((start as f64) * item_h - clamped_offset) as f32;
        #[allow(clippy::cast_possible_truncation)]
        let total_content_height = content_h as f32;

        VisibleRange {
            start,
            end,
            total_content_height,
            first_item_y,
        }
    }

    /// Computes the [`VisibleRange`] for this viewport instance.
    pub fn visible_range(&self) -> VisibleRange {
        Self::compute(
            self.total_items,
            self.item_height,
            self.viewport_height,
            self.scroll_offset_y,
            self.overscan,
        )
    }

    /// Returns the maximum valid scroll offset in DIPs.
    pub fn max_scroll_offset(&self) -> f32 {
        let range = self.visible_range();
        (range.total_content_height - self.viewport_height).max(0.0)
    }

    /// Returns `scroll_offset_y` clamped to `[0.0, max_scroll_offset()]`.
    pub fn clamped_scroll_offset(&self) -> f32 {
        let max = self.max_scroll_offset();
        if self.scroll_offset_y.is_finite() {
            self.scroll_offset_y.clamp(0.0, max)
        } else {
            0.0
        }
    }

    /// Converts this virtual viewport into an equivalent [`ScrollState`] for scrollbar
    /// rendering and wheel-scroll clamping.
    pub fn scroll_state(&self) -> ScrollState {
        let range = self.visible_range();
        let mut state = ScrollState::new(range.total_content_height, self.viewport_height);
        state.set_offset(self.clamped_scroll_offset());
        state
    }

    /// Maps a viewport-local vertical coordinate `local_y` (where `0.0` is the top edge
    /// of the list viewport) to the logical row index under the pointer, if any.
    pub fn hit_test_row(&self, local_y: f32) -> Option<usize> {
        if self.total_items == 0
            || !self.item_height.is_finite()
            || self.item_height <= 0.0
            || !self.viewport_height.is_finite()
            || self.viewport_height <= 0.0
            || !local_y.is_finite()
            || local_y < 0.0
            || local_y >= self.viewport_height
        {
            return None;
        }

        let content_y = f64::from(self.clamped_scroll_offset()) + f64::from(local_y);
        if content_y < 0.0 {
            return None;
        }
        let raw_idx = (content_y / f64::from(self.item_height)).floor();
        let row = f64_to_usize_clamped(raw_idx, self.total_items);
        (row < self.total_items).then_some(row)
    }
}

fn f64_to_usize_clamped(value: f64, upper_bound: usize) -> usize {
    if !value.is_finite() || value <= 0.0 {
        return 0;
    }
    #[allow(clippy::cast_precision_loss)]
    let max_f64 = upper_bound as f64;
    if value >= max_f64 {
        return upper_bound;
    }
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let converted = value as usize;
    converted.min(upper_bound)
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

    #[test]
    fn virtual_list_viewport_computes_o_visible_range_and_hit_tests_25k_rows() {
        // Empty list returns 0..0 cleanly.
        let empty = VirtualListViewport::compute(0, 32.0, 320.0, 100.0, 2);
        assert_eq!(empty.start, 0);
        assert_eq!(empty.end, 0);
        assert!(empty.is_empty());
        assert!(approx(empty.total_content_height, 0.0));

        // 25,000 items scrolled to row 12,500 (offset = 400,000 DIPs).
        let vp = VirtualListViewport::new(25_000, 32.0, 320.0, 12_500.0 * 32.0, 2);
        let range = vp.visible_range();
        assert_eq!(range.start, 12_498);
        assert_eq!(range.end, 12_512);
        assert_eq!(range.len(), 14);
        assert!(approx(range.total_content_height, 800_000.0));
        assert!(approx(range.first_item_y, -64.0));

        // Exact hit testing inside the scrolled viewport.
        assert_eq!(vp.hit_test_row(0.0), Some(12_500));
        assert_eq!(vp.hit_test_row(16.0), Some(12_500));
        assert_eq!(vp.hit_test_row(32.0), Some(12_501));
        assert_eq!(vp.hit_test_row(319.9), Some(12_509));
        assert_eq!(vp.hit_test_row(-1.0), None);
        assert_eq!(vp.hit_test_row(320.0), None);

        // Overscrolling past the end clamps cleanly to total_items.
        let bottom = VirtualListViewport::compute(25_000, 32.0, 320.0, 999_999_999.0, 2);
        assert_eq!(bottom.end, 25_000);
        assert_eq!(bottom.start, 24_988);
        assert_eq!(bottom.len(), 12);
    }
}
