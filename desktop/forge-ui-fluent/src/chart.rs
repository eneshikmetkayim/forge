//! Fluent 2 deterministic vector `DataChart` primitive (`Line`, `Bar`, `Sparkline`) with
//! NaN-safe auto-scaling, axis tick generation, normalized pixel geometry, hover hit-testing,
//! and Direct2D-ready display-list emission across Light, Dark, and High-Contrast themes.

use forge_ui_core::{Color, CornerRadius, DisplayList, Point, Rect, TextAlign};
use serde::{Deserialize, Serialize};

use crate::theme::{FluentCornerRadius, FluentTheme, TextStyle};

const DEFAULT_Y_TICK_COUNT: usize = 5;
const DEFAULT_HIT_RADIUS_DIP: f32 = 18.0;

/// Visual chart type supported by [`DataChart`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChartKind {
    /// Connected vector polyline with optional data markers, axes, and gridlines.
    #[default]
    Line,
    /// Grouped vertical bars anchored cleanly at the zero baseline (supporting negative values).
    Bar,
    /// Compact frameless polyline sparkline without axes, title, or legend chrome.
    Sparkline,
}

/// Semantic theme color token assigned to a [`ChartSeries`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChartColorToken {
    /// Theme primary accent fill.
    #[default]
    Accent,
    /// Semantic success color.
    Success,
    /// Semantic warning color.
    Warning,
    /// Semantic danger color.
    Danger,
    /// Muted secondary foreground color.
    Secondary,
    /// Explicit RGBA override (sanitized on resolution).
    Custom(Color),
}

impl ChartColorToken {
    /// Resolves this token to a finite clamped [`Color`] from `theme`.
    pub const fn resolve(self, theme: &FluentTheme) -> Color {
        match self {
            Self::Accent => theme.accent_fill,
            Self::Success => theme.success,
            Self::Warning => theme.warning,
            Self::Danger => theme.danger,
            Self::Secondary => theme.text_secondary,
            Self::Custom(c) => Color::new(
                sanitize_channel(c.r),
                sanitize_channel(c.g),
                sanitize_channel(c.b),
                sanitize_channel(c.a),
            ),
        }
    }
}

/// A single labeled numeric data point in a [`ChartSeries`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChartPoint {
    /// Category or timestamp label along the X axis.
    pub label: String,
    /// Numeric Y value (`NaN` / `±inf` are safely filtered during layout and rendering).
    pub value: f64,
}

impl ChartPoint {
    /// Creates a [`ChartPoint`] with an explicit category `label` and `value`.
    pub fn new(label: impl Into<String>, value: f64) -> Self {
        Self {
            label: label.into(),
            value,
        }
    }

    /// Creates an unlabeled [`ChartPoint`] suitable for compact sparklines.
    pub const fn value_only(value: f64) -> Self {
        Self {
            label: String::new(),
            value,
        }
    }
}

/// Named data series rendered by a [`DataChart`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChartSeries {
    /// Series display name shown in legends and hover tooltips.
    pub name: String,
    /// Ordered sequence of data points.
    pub points: Vec<ChartPoint>,
    /// Theme color token used to stroke or fill this series.
    pub color_token: ChartColorToken,
}

impl ChartSeries {
    /// Creates a [`ChartSeries`] with [`ChartColorToken::Accent`].
    pub fn new(name: impl Into<String>, points: Vec<ChartPoint>) -> Self {
        Self {
            name: name.into(),
            points,
            color_token: ChartColorToken::Accent,
        }
    }

    /// Sets the semantic [`ChartColorToken`] for this series.
    #[must_use]
    pub const fn with_color_token(mut self, color_token: ChartColorToken) -> Self {
        self.color_token = color_token;
        self
    }
}

/// Computed Y-axis tick mark and viewport pixel position.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChartAxisTick {
    /// Numeric value represented by this tick.
    pub value: f64,
    /// Clean human-readable label (e.g., `"0"`, `"25"`, `"-10.5"`).
    pub label: String,
    /// Vertical pixel coordinate inside the chart bounds (in DIPs).
    pub y: f32,
}

/// Computed viewport geometry for a single finite plotted point or bar.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChartPlottedPoint {
    /// Index into [`DataChart::series`].
    pub series_index: usize,
    /// Series name for tooltip formatting.
    pub series_name: String,
    /// Index into [`ChartSeries::points`].
    pub point_index: usize,
    /// Category label.
    pub label: String,
    /// Finite numeric value.
    pub value: f64,
    /// Anchor position in viewport DIPs (marker center for `Line`/`Sparkline`, bar cap center for `Bar`).
    pub position: Point,
    /// Non-negative bar rectangle when [`ChartKind::Bar`], or `None` for line/sparkline charts.
    pub bar_rect: Option<Rect>,
}

/// Hover hit-test result returned by [`ChartLayout::hit_test_point`] and [`DataChart::hit_test_point`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChartTooltipHit {
    /// Matched series index.
    pub series_index: usize,
    /// Matched series display name.
    pub series_name: String,
    /// Matched point index within the series.
    pub point_index: usize,
    /// Category label of the matched point.
    pub label: String,
    /// Finite numeric value of the matched point.
    pub value: f64,
    /// Viewport anchor point (in DIPs) for positioning a tooltip callout.
    pub anchor: Point,
    /// Euclidean distance in DIPs from the query point to the hit anchor (`0.0` when inside a bar).
    pub distance: f32,
}

/// Deterministic computed layout geometry of a [`DataChart`] inside a bounding [`Rect`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChartLayout {
    /// Sanitized outer chart bounding rectangle in DIPs.
    pub bounds: Rect,
    /// Inner data plot area rectangle in DIPs.
    pub plot_rect: Rect,
    /// Resolved finite lower Y-axis bound (`y_min < y_max`).
    pub y_min: f64,
    /// Resolved finite upper Y-axis bound (`y_min < y_max`).
    pub y_max: f64,
    /// Vertical pixel coordinate of `y = 0.0` clamped to `plot_rect`.
    pub baseline_y: f32,
    /// Computed horizontal gridline / Y-axis ticks from bottom (`y_min`) to top (`y_max`).
    pub y_ticks: Vec<ChartAxisTick>,
    /// All finite plotted points / bars in deterministic series-then-point order.
    pub plotted_points: Vec<ChartPlottedPoint>,
}

impl ChartLayout {
    /// Hit-tests viewport coordinates `(x, y)` against plotted bars and data markers,
    /// returning the closest [`ChartTooltipHit`] within hit tolerance, or `None`.
    pub fn hit_test_point(&self, x: f32, y: f32) -> Option<ChartTooltipHit> {
        if !x.is_finite() || !y.is_finite() || self.plotted_points.is_empty() {
            return None;
        }
        let query = Point::new(x, y);

        // 1. Direct bar containment hit takes priority for Bar charts.
        for pt in &self.plotted_points {
            if let Some(bar) = pt.bar_rect
                && bar.contains(query)
            {
                return Some(ChartTooltipHit {
                    series_index: pt.series_index,
                    series_name: pt.series_name.clone(),
                    point_index: pt.point_index,
                    label: pt.label.clone(),
                    value: pt.value,
                    anchor: pt.position,
                    distance: 0.0,
                });
            }
        }

        // 2. Nearest plotted marker within DEFAULT_HIT_RADIUS_DIP.
        let mut best: Option<(&ChartPlottedPoint, f32)> = None;
        for pt in &self.plotted_points {
            let dx = pt.position.x - x;
            let dy = pt.position.y - y;
            let dist = dx.hypot(dy);
            if dist <= DEFAULT_HIT_RADIUS_DIP && best.is_none_or(|(_, best_dist)| dist < best_dist)
            {
                best = Some((pt, dist));
            }
        }

        best.map(|(pt, distance)| ChartTooltipHit {
            series_index: pt.series_index,
            series_name: pt.series_name.clone(),
            point_index: pt.point_index,
            label: pt.label.clone(),
            value: pt.value,
            anchor: pt.position,
            distance,
        })
    }
}

/// Pure-safe vector `DataChart` configuration for Fluent 2 dashboards and telemetry UIs.
///
/// # Examples
///
/// ```
/// use forge_ui_core::{DisplayList, Rect};
/// use forge_ui_fluent::{ChartColorToken, ChartKind, ChartPoint, ChartSeries, DataChart, FluentTheme};
///
/// let chart = DataChart::new("Throughput (req/s)", ChartKind::Line)
///     .with_series(
///         ChartSeries::new(
///             "API",
///             vec![
///                 ChartPoint::new("T0", 120.0),
///                 ChartPoint::new("T1", 180.0),
///                 ChartPoint::new("T2", 155.0),
///             ],
///         )
///         .with_color_token(ChartColorToken::Accent),
///     );
///
/// let bounds = Rect::new(0.0, 0.0, 420.0, 220.0);
/// let mut dl = DisplayList::new();
/// let layout = chart.emit_to_display_list(bounds, &FluentTheme::dark(), &mut dl);
/// assert_eq!(layout.plotted_points.len(), 3);
/// assert!(!dl.is_empty());
/// ```
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[allow(clippy::struct_excessive_bools)]
pub struct DataChart {
    /// Chart title (rendered in header for `Line`/`Bar`, used as UIA accessible name for all kinds).
    pub title: String,
    /// Chart visualization kind (`Line`, `Bar`, or `Sparkline`).
    pub kind: ChartKind,
    /// Ordered data series.
    pub series: Vec<ChartSeries>,
    /// Optional explicit lower Y-axis bound (non-finite values are ignored safely).
    pub min_y: Option<f64>,
    /// Optional explicit upper Y-axis bound (non-finite values are ignored safely).
    pub max_y: Option<f64>,
    /// Number of Y-axis ticks / horizontal gridlines (`2..=10`, defaults to `5`).
    pub y_tick_count: usize,
    /// Whether horizontal gridlines are rendered for `Line` / `Bar` charts.
    pub show_gridlines: bool,
    /// Whether the series legend strip is rendered for `Line` / `Bar` charts.
    pub show_legend: bool,
    /// Whether point markers are rendered along `Line` series.
    pub show_markers: bool,
    /// Optional `(series_index, point_index)` currently hovered to highlight with a tooltip callout.
    pub hovered_point: Option<(usize, usize)>,
}

impl DataChart {
    /// Creates a [`DataChart`] with the given `title` and [`ChartKind`].
    pub fn new(title: impl Into<String>, kind: ChartKind) -> Self {
        let is_sparkline = kind == ChartKind::Sparkline;
        Self {
            title: title.into(),
            kind,
            series: Vec::new(),
            min_y: None,
            max_y: None,
            y_tick_count: DEFAULT_Y_TICK_COUNT,
            show_gridlines: !is_sparkline,
            show_legend: !is_sparkline,
            show_markers: kind == ChartKind::Line,
            hovered_point: None,
        }
    }

    /// Appends a [`ChartSeries`] to this chart.
    #[must_use]
    pub fn with_series(mut self, series: ChartSeries) -> Self {
        self.series.push(series);
        self
    }

    /// Sets explicit optional `[min_y, max_y]` Y-axis bounds (non-finite inputs are ignored).
    #[must_use]
    pub const fn with_y_bounds(mut self, min_y: Option<f64>, max_y: Option<f64>) -> Self {
        self.min_y = min_y;
        self.max_y = max_y;
        self
    }

    /// Sets the number of Y-axis ticks (clamped to `2..=10`).
    #[must_use]
    pub fn with_y_tick_count(mut self, count: usize) -> Self {
        self.y_tick_count = count.clamp(2, 10);
        self
    }

    /// Enables or disables horizontal gridlines.
    #[must_use]
    pub const fn with_gridlines(mut self, show: bool) -> Self {
        self.show_gridlines = show;
        self
    }

    /// Enables or disables the legend strip.
    #[must_use]
    pub const fn with_legend(mut self, show: bool) -> Self {
        self.show_legend = show;
        self
    }

    /// Enables or disables data-point markers on `Line` charts.
    #[must_use]
    pub const fn with_markers(mut self, show: bool) -> Self {
        self.show_markers = show;
        self
    }

    /// Sets an optional hovered `(series_index, point_index)` to emphasize with a tooltip overlay.
    #[must_use]
    pub const fn with_hovered_point(mut self, hovered: Option<(usize, usize)>) -> Self {
        self.hovered_point = hovered;
        self
    }

    /// Computes clean, strictly finite Y-axis bounds `(y_min, y_max)` with `y_min < y_max`,
    /// filtering all `NaN` and infinite values safely.
    pub fn resolve_y_bounds(&self) -> (f64, f64) {
        let mut data_min = f64::INFINITY;
        let mut data_max = f64::NEG_INFINITY;
        let mut has_finite = false;

        for s in &self.series {
            for pt in &s.points {
                if pt.value.is_finite() {
                    has_finite = true;
                    data_min = data_min.min(pt.value);
                    data_max = data_max.max(pt.value);
                }
            }
        }

        let explicit_min = self.min_y.filter(|v| v.is_finite());
        let explicit_max = self.max_y.filter(|v| v.is_finite());

        let (mut lo, mut hi) = if has_finite {
            let mut min_v = explicit_min.unwrap_or(data_min);
            let mut max_v = explicit_max.unwrap_or(data_max);
            if self.kind == ChartKind::Bar {
                if explicit_min.is_none() {
                    min_v = min_v.min(0.0);
                }
                if explicit_max.is_none() {
                    max_v = max_v.max(0.0);
                }
            }
            (min_v, max_v)
        } else {
            (explicit_min.unwrap_or(0.0), explicit_max.unwrap_or(1.0))
        };

        if lo > hi {
            core::mem::swap(&mut lo, &mut hi);
        }

        if (hi - lo).abs() <= 1e-9 {
            if lo.abs() <= 1e-9 {
                lo = if self.kind == ChartKind::Bar {
                    0.0
                } else {
                    -1.0
                };
                hi = 1.0;
            } else {
                let pad = (lo.abs() * 0.1).max(1.0);
                if self.kind == ChartKind::Bar && lo > 0.0 {
                    lo = 0.0;
                    hi += pad;
                } else if self.kind == ChartKind::Bar && lo < 0.0 {
                    lo -= pad;
                    hi = 0.0;
                } else {
                    lo -= pad;
                    hi += pad;
                }
            }
        }

        (lo, hi)
    }

    /// Computes normalized pixel geometry, axis ticks, and plotted points/bars within `bounds`.
    #[allow(clippy::too_many_lines)]
    pub fn compute_layout(&self, bounds: Rect) -> ChartLayout {
        let clean_bounds = sanitize_rect(bounds);
        let (y_min, y_max) = self.resolve_y_bounds();

        let plot_rect = self.compute_plot_rect(clean_bounds);
        let baseline_y = map_y_to_pixel(0.0, y_min, y_max, plot_rect);

        let tick_count = if self.kind == ChartKind::Sparkline {
            0
        } else {
            self.y_tick_count.clamp(2, 10)
        };
        let mut y_ticks = Vec::with_capacity(tick_count);
        if tick_count >= 2 && !plot_rect.is_empty() {
            #[allow(clippy::cast_precision_loss)]
            let denom = (tick_count - 1) as f64;
            for i in 0..tick_count {
                #[allow(clippy::cast_precision_loss)]
                let frac = (i as f64) / denom;
                let value = y_min + (y_max - y_min) * frac;
                let y = map_y_to_pixel(value, y_min, y_max, plot_rect);
                y_ticks.push(ChartAxisTick {
                    value,
                    label: format_tick_value(value),
                    y,
                });
            }
        }

        let mut plotted_points = Vec::new();
        let max_len = self
            .series
            .iter()
            .map(|s| s.points.len())
            .max()
            .unwrap_or(0);

        if !plot_rect.is_empty() && max_len > 0 {
            match self.kind {
                ChartKind::Line | ChartKind::Sparkline => {
                    for (s_idx, series) in self.series.iter().enumerate() {
                        let count = series.points.len();
                        for (p_idx, pt) in series.points.iter().enumerate() {
                            if !pt.value.is_finite() {
                                continue;
                            }
                            let x = map_x_line(p_idx, count.max(max_len), plot_rect);
                            let y = map_y_to_pixel(pt.value, y_min, y_max, plot_rect);
                            plotted_points.push(ChartPlottedPoint {
                                series_index: s_idx,
                                series_name: series.name.clone(),
                                point_index: p_idx,
                                label: pt.label.clone(),
                                value: pt.value,
                                position: Point::new(x, y),
                                bar_rect: None,
                            });
                        }
                    }
                }
                ChartKind::Bar => {
                    let series_count = self.series.len().max(1);
                    #[allow(clippy::cast_precision_loss)]
                    let group_w = plot_rect.width / (max_len as f32);
                    let group_pad = (group_w * 0.16).clamp(2.0, 12.0);
                    let inner_group_w = (group_w - group_pad * 2.0).max(2.0);
                    #[allow(clippy::cast_precision_loss)]
                    let slot_w = inner_group_w / (series_count as f32);
                    let bar_gap = if series_count > 1 {
                        (slot_w * 0.12).clamp(1.0, 4.0)
                    } else {
                        0.0
                    };
                    let bar_w = (slot_w - bar_gap).max(1.0);

                    for (s_idx, series) in self.series.iter().enumerate() {
                        for (p_idx, pt) in series.points.iter().enumerate() {
                            if !pt.value.is_finite() {
                                continue;
                            }
                            #[allow(clippy::cast_precision_loss)]
                            let group_x = plot_rect.x + (p_idx as f32) * group_w + group_pad;
                            #[allow(clippy::cast_precision_loss)]
                            let bar_x = group_x + (s_idx as f32) * slot_w + bar_gap * 0.5;
                            let val_y = map_y_to_pixel(pt.value, y_min, y_max, plot_rect);
                            let top = val_y.min(baseline_y);
                            let height = (val_y - baseline_y).abs().max(1.0);
                            let bar_rect = Rect::new(bar_x, top, bar_w, height);
                            let anchor = Point::new(bar_rect.center().x, val_y);
                            plotted_points.push(ChartPlottedPoint {
                                series_index: s_idx,
                                series_name: series.name.clone(),
                                point_index: p_idx,
                                label: pt.label.clone(),
                                value: pt.value,
                                position: anchor,
                                bar_rect: Some(bar_rect),
                            });
                        }
                    }
                }
            }
        }

        ChartLayout {
            bounds: clean_bounds,
            plot_rect,
            y_min,
            y_max,
            baseline_y,
            y_ticks,
            plotted_points,
        }
    }

    /// Hit-tests `(x, y)` in viewport DIP coordinates against this chart laid out in `bounds`.
    pub fn hit_test_point(&self, bounds: Rect, x: f32, y: f32) -> Option<ChartTooltipHit> {
        self.compute_layout(bounds).hit_test_point(x, y)
    }

    /// Emits crisp, NaN-free Fluent 2 [`DrawCommand`](forge_ui_core::DrawCommand)s into
    /// `display_list` for `bounds` under `theme`, returning the computed [`ChartLayout`].
    #[allow(clippy::too_many_lines)]
    pub fn emit_to_display_list(
        &self,
        bounds: Rect,
        theme: &FluentTheme,
        display_list: &mut DisplayList,
    ) -> ChartLayout {
        let layout = self.compute_layout(bounds);
        if layout.bounds.is_empty() {
            return layout;
        }

        let r = layout.bounds;
        let plot = layout.plot_rect;
        let card_radius = FluentCornerRadius::card();

        if self.kind != ChartKind::Sparkline {
            display_list.fill_rounded_rect(r, card_radius, theme.card_bg);
            display_list.stroke_rounded_rect(r, card_radius, theme.card_stroke, 1.0);
        }

        display_list.push_clip(r);

        if self.kind != ChartKind::Sparkline {
            // Header title.
            if !self.title.is_empty() {
                let title_rect = Rect::new(
                    r.x + 12.0,
                    r.y + 8.0,
                    (r.width - 24.0).max(0.0),
                    20.0_f32.min(r.height),
                );
                display_list.draw_text(
                    title_rect,
                    &self.title,
                    TextStyle::BodyStrong.style_id(),
                    theme.text_primary,
                    TextAlign::Start,
                );
            }

            // Legend strip.
            if self.show_legend && !self.series.is_empty() {
                self.emit_legend(r, theme, display_list);
            }

            // Gridlines & Y-axis tick labels.
            if !plot.is_empty() {
                let grid_color = if theme.is_high_contrast() {
                    theme.card_stroke.with_alpha(0.65)
                } else {
                    theme.card_stroke.with_alpha(0.75)
                };
                for tick in &layout.y_ticks {
                    if self.show_gridlines {
                        display_list.draw_line(
                            Point::new(plot.left(), tick.y),
                            Point::new(plot.right(), tick.y),
                            grid_color,
                            1.0,
                        );
                    }
                    let label_w = (plot.left() - r.left() - 8.0).max(0.0);
                    if label_w >= 12.0 {
                        display_list.draw_text(
                            Rect::new(r.left() + 4.0, (tick.y - 8.0).max(r.top()), label_w, 16.0),
                            &tick.label,
                            TextStyle::Caption.style_id(),
                            theme.text_secondary,
                            TextAlign::End,
                        );
                    }
                }

                // Axes lines.
                display_list.draw_line(
                    Point::new(plot.left(), plot.top()),
                    Point::new(plot.left(), plot.bottom()),
                    theme.control_stroke,
                    1.0,
                );
                display_list.draw_line(
                    Point::new(plot.left(), layout.baseline_y),
                    Point::new(plot.right(), layout.baseline_y),
                    theme.control_stroke,
                    1.2,
                );

                // Category X-axis labels from the first series (up to 6 evenly spaced labels).
                if let Some(first_series) = self.series.first() {
                    self.emit_x_labels(first_series, plot, theme, display_list);
                }
            }
        }

        // Emit data geometry inside plot_rect.
        if !plot.is_empty() {
            display_list.push_clip(Rect::new(
                plot.x - 4.0,
                plot.y - 4.0,
                plot.width + 8.0,
                plot.height + 8.0,
            ));

            match self.kind {
                ChartKind::Bar => self.emit_bars(&layout, theme, display_list),
                ChartKind::Line | ChartKind::Sparkline => {
                    self.emit_lines(&layout, theme, display_list);
                }
            }

            display_list.pop_clip();

            // Optional empty-data hint for Line/Bar charts.
            if layout.plotted_points.is_empty() && self.kind != ChartKind::Sparkline {
                display_list.draw_text(
                    Rect::new(
                        plot.x,
                        plot.center().y - 10.0,
                        plot.width,
                        20.0_f32.min(plot.height),
                    ),
                    "No data",
                    TextStyle::Caption.style_id(),
                    theme.text_secondary,
                    TextAlign::Center,
                );
            }

            // Optional hover tooltip callout.
            if let Some((hs, hp)) = self.hovered_point
                && let Some(pt) = layout
                    .plotted_points
                    .iter()
                    .find(|p| p.series_index == hs && p.point_index == hp)
            {
                Self::emit_hover_callout(r, pt, theme, display_list);
            }
        }

        display_list.pop_clip();
        layout
    }

    fn compute_plot_rect(&self, bounds: Rect) -> Rect {
        if bounds.is_empty() {
            return Rect::ZERO;
        }
        if self.kind == ChartKind::Sparkline {
            let pad = 4.0_f32.min(bounds.width * 0.2).min(bounds.height * 0.2);
            return Rect::new(
                bounds.x + pad,
                bounds.y + pad,
                (bounds.width - pad * 2.0).max(0.0),
                (bounds.height - pad * 2.0).max(0.0),
            );
        }

        let top_pad = if self.title.is_empty() { 14.0 } else { 32.0 }
            + if self.show_legend && !self.series.is_empty() {
                20.0
            } else {
                0.0
            };
        let left_pad = 48.0_f32.min(bounds.width * 0.3);
        let right_pad = 14.0;
        let bottom_pad = 26.0;

        Rect::new(
            bounds.x + left_pad,
            bounds.y + top_pad,
            (bounds.width - left_pad - right_pad).max(0.0),
            (bounds.height - top_pad - bottom_pad).max(0.0),
        )
    }

    fn emit_legend(&self, bounds: Rect, theme: &FluentTheme, display_list: &mut DisplayList) {
        let legend_y = bounds.y + if self.title.is_empty() { 8.0 } else { 30.0 };
        let mut cursor_x = bounds.x + 12.0;
        for series in &self.series {
            if cursor_x + 24.0 >= bounds.right() {
                break;
            }
            let color = series.color_token.resolve(theme);
            display_list.fill_rounded_rect(
                Rect::new(cursor_x, legend_y + 4.0, 10.0, 10.0),
                CornerRadius::uniform(2.0),
                color,
            );
            cursor_x += 14.0;
            #[allow(clippy::cast_precision_loss)]
            let label_w = ((series.name.len() as f32) * 7.2 + 12.0)
                .clamp(36.0, (bounds.right() - cursor_x).max(0.0));
            display_list.draw_text(
                Rect::new(cursor_x, legend_y, label_w, 18.0),
                &series.name,
                TextStyle::Caption.style_id(),
                theme.text_secondary,
                TextAlign::Start,
            );
            cursor_x += label_w + 8.0;
        }
    }

    fn emit_x_labels(
        &self,
        series: &ChartSeries,
        plot: Rect,
        theme: &FluentTheme,
        display_list: &mut DisplayList,
    ) {
        let len = series.points.len();
        if len == 0 {
            return;
        }
        let step = (len / 6).max(1);
        for (idx, pt) in series.points.iter().enumerate() {
            if pt.label.is_empty() || (idx % step != 0 && idx + 1 != len) {
                continue;
            }
            let x = match self.kind {
                ChartKind::Bar => {
                    #[allow(clippy::cast_precision_loss)]
                    let group_w = plot.width / (len as f32);
                    #[allow(clippy::cast_precision_loss)]
                    {
                        plot.x + (idx as f32 + 0.5) * group_w
                    }
                }
                ChartKind::Line | ChartKind::Sparkline => map_x_line(idx, len, plot),
            };
            let label_w = 56.0_f32.min(plot.width);
            let label_x =
                (x - label_w * 0.5).clamp(plot.left(), (plot.right() - label_w).max(plot.left()));
            display_list.draw_text(
                Rect::new(label_x, plot.bottom() + 4.0, label_w, 16.0),
                &pt.label,
                TextStyle::Caption.style_id(),
                theme.text_secondary,
                TextAlign::Center,
            );
        }
    }

    fn emit_bars(&self, layout: &ChartLayout, theme: &FluentTheme, display_list: &mut DisplayList) {
        for pt in &layout.plotted_points {
            let Some(bar_rect) = pt.bar_rect else {
                continue;
            };
            let color = self
                .series
                .get(pt.series_index)
                .map_or(theme.accent_fill, |s| s.color_token.resolve(theme));
            let radius =
                CornerRadius::uniform(2.0_f32.min(bar_rect.width * 0.5).min(bar_rect.height * 0.5));
            display_list.fill_rounded_rect(bar_rect, radius, color);
            if self.hovered_point == Some((pt.series_index, pt.point_index)) {
                display_list.stroke_rounded_rect(bar_rect, radius, theme.focus_ring, 2.0);
            }
        }
    }

    fn emit_lines(
        &self,
        layout: &ChartLayout,
        theme: &FluentTheme,
        display_list: &mut DisplayList,
    ) {
        let stroke_w = if self.kind == ChartKind::Sparkline {
            1.75
        } else {
            2.25
        };

        for (s_idx, series) in self.series.iter().enumerate() {
            let color = series.color_token.resolve(theme);
            let mut prev: Option<(usize, Point)> = None;

            for pt in layout
                .plotted_points
                .iter()
                .filter(|p| p.series_index == s_idx)
            {
                // Connect consecutive point indices cleanly; leave a visual break across filtered NaNs.
                if let Some((prev_idx, prev_pos)) = prev
                    && pt.point_index == prev_idx + 1
                {
                    display_list.draw_line(prev_pos, pt.position, color, stroke_w);
                }
                prev = Some((pt.point_index, pt.position));
            }

            // Draw data markers (or a single-point marker so single-point series remain clearly visible).
            let series_count = layout
                .plotted_points
                .iter()
                .filter(|p| p.series_index == s_idx)
                .count();
            let draw_markers = self.show_markers || series_count == 1;
            if draw_markers {
                let marker_size = if self.kind == ChartKind::Sparkline {
                    4.0
                } else {
                    6.0
                };
                let half = marker_size * 0.5;
                for pt in layout
                    .plotted_points
                    .iter()
                    .filter(|p| p.series_index == s_idx)
                {
                    let is_hovered = self.hovered_point == Some((s_idx, pt.point_index));
                    let size = if is_hovered {
                        marker_size + 2.0
                    } else {
                        marker_size
                    };
                    let h = if is_hovered { half + 1.0 } else { half };
                    let marker_rect = Rect::new(pt.position.x - h, pt.position.y - h, size, size);
                    display_list.fill_rounded_rect(
                        marker_rect,
                        CornerRadius::uniform(size * 0.5),
                        color,
                    );
                    if is_hovered {
                        display_list.stroke_rounded_rect(
                            marker_rect,
                            CornerRadius::uniform(size * 0.5),
                            theme.focus_ring,
                            1.5,
                        );
                    }
                }
            }
        }
    }

    fn emit_hover_callout(
        bounds: Rect,
        pt: &ChartPlottedPoint,
        theme: &FluentTheme,
        display_list: &mut DisplayList,
    ) {
        let text = if pt.label.is_empty() {
            format!("{}: {}", pt.series_name, format_tick_value(pt.value))
        } else {
            format!(
                "{} ({}): {}",
                pt.series_name,
                pt.label,
                format_tick_value(pt.value)
            )
        };
        #[allow(clippy::cast_precision_loss)]
        let box_w = ((text.len() as f32) * 6.8 + 16.0).clamp(64.0, (bounds.width - 12.0).max(64.0));
        let box_h = 24.0;
        let x = (pt.position.x - box_w * 0.5).clamp(
            bounds.left() + 6.0,
            (bounds.right() - box_w - 6.0).max(bounds.left() + 6.0),
        );
        let y = (pt.position.y - box_h - 8.0).clamp(
            bounds.top() + 6.0,
            (bounds.bottom() - box_h - 6.0).max(bounds.top() + 6.0),
        );
        let callout = Rect::new(x, y, box_w, box_h);
        let radius = FluentCornerRadius::control();
        display_list.fill_rounded_rect(callout, radius, theme.control_fill);
        display_list.stroke_rounded_rect(callout, radius, theme.accent_fill, 1.0);
        display_list.draw_text(
            Rect::new(
                callout.x + 6.0,
                callout.y + 3.0,
                (callout.width - 12.0).max(0.0),
                18.0,
            ),
            text,
            TextStyle::Caption.style_id(),
            theme.text_primary,
            TextAlign::Center,
        );
    }
}

const fn sanitize_channel(v: f32) -> f32 {
    if v.is_finite() {
        v.clamp(0.0, 1.0)
    } else {
        0.0
    }
}

const fn sanitize_coord(v: f32) -> f32 {
    if v.is_finite() { v } else { 0.0 }
}

const fn sanitize_extent(v: f32) -> f32 {
    if v.is_finite() && v > 0.0 { v } else { 0.0 }
}

const fn sanitize_rect(rect: Rect) -> Rect {
    Rect::new(
        sanitize_coord(rect.x),
        sanitize_coord(rect.y),
        sanitize_extent(rect.width),
        sanitize_extent(rect.height),
    )
}

fn map_x_line(index: usize, count: usize, plot: Rect) -> f32 {
    if count <= 1 {
        return plot.center().x;
    }
    #[allow(clippy::cast_precision_loss)]
    let frac = (index as f32) / ((count - 1) as f32);
    plot.x + frac.clamp(0.0, 1.0) * plot.width
}

fn map_y_to_pixel(value: f64, y_min: f64, y_max: f64, plot: Rect) -> f32 {
    let span = y_max - y_min;
    if !value.is_finite() || !span.is_finite() || span.abs() <= 1e-12 {
        return plot.bottom();
    }
    let norm = ((value - y_min) / span).clamp(0.0, 1.0);
    #[allow(clippy::cast_possible_truncation)]
    let y = plot.bottom() - (norm as f32) * plot.height;
    if y.is_finite() { y } else { plot.bottom() }
}

fn format_tick_value(value: f64) -> String {
    if !value.is_finite() {
        return String::from("0");
    }
    let clean = if value.abs() < 1e-9 { 0.0 } else { value };
    if (clean - clean.round()).abs() < 1e-6 {
        format!("{clean:.0}")
    } else {
        let s = format!("{clean:.2}");
        s.trim_end_matches('0').trim_end_matches('.').to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn degenerate_and_nan_series_produce_finite_bounds_and_layout() {
        let nan_chart = DataChart::new("NaN Safe", ChartKind::Line).with_series(ChartSeries::new(
            "Telemetry",
            vec![
                ChartPoint::new("A", f64::NAN),
                ChartPoint::new("B", 42.0),
                ChartPoint::new("C", f64::INFINITY),
                ChartPoint::new("D", 42.0),
            ],
        ));
        let (lo, hi) = nan_chart.resolve_y_bounds();
        assert!(lo.is_finite() && hi.is_finite() && hi > lo);

        let bounds = Rect::new(0.0, 0.0, 320.0, 180.0);
        let mut dl = DisplayList::new();
        let layout = nan_chart.emit_to_display_list(bounds, &FluentTheme::dark(), &mut dl);
        assert_eq!(layout.plotted_points.len(), 2);
        assert!(!dl.is_empty());

        let hit = layout.hit_test_point(
            layout.plotted_points[0].position.x,
            layout.plotted_points[0].position.y,
        );
        assert!(hit.is_some());
    }
}
