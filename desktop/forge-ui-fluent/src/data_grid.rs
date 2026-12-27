//! O(visible) virtualized Fluent 2 `DataGrid` supporting 25,000+ rows, stable column
//! sorting, horizontal & vertical scroll viewports, and keyboard row selection.

use core::cmp::Ordering;
use core::fmt;
use std::sync::Arc;

use forge_ui_core::{KeyEvent, ScrollState, TextAlign, VirtualListViewport, VisibleRange};
use serde::{Deserialize, Serialize};

/// Default fixed header row height in DIPs for [`crate::Widget::DataGrid`].
pub const DATA_GRID_HEADER_HEIGHT: f32 = 36.0;

/// Default horizontal scroll step in DIPs when pressing Left/Right arrows.
pub const DATA_GRID_H_SCROLL_STEP: f32 = 48.0;

/// Column sort direction cycled on header click (`None -> Ascending -> Descending -> None`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SortDirection {
    /// Unsorted natural row order.
    #[default]
    None,
    /// Sorted in ascending order.
    Ascending,
    /// Sorted in descending order.
    Descending,
}

impl SortDirection {
    /// Advances the click-to-sort cycle: `None -> Ascending -> Descending -> None`.
    #[must_use]
    pub const fn next_cycle(self) -> Self {
        match self {
            Self::None => Self::Ascending,
            Self::Ascending => Self::Descending,
            Self::Descending => Self::None,
        }
    }

    /// Returns the Fluent 2 sort indicator suffix rendered inside column headers.
    pub const fn indicator(self) -> &'static str {
        match self {
            Self::None => "",
            Self::Ascending => " ▲",
            Self::Descending => " ▼",
        }
    }

    /// Returns the canonical accessibility description of this sort direction.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Ascending => "ascending",
            Self::Descending => "descending",
        }
    }
}

/// Active sort specification targeting a specific column index.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DataGridSort {
    /// Zero-based column index currently sorted.
    pub column_index: usize,
    /// Active [`SortDirection`] (`Ascending` or `Descending`).
    pub direction: SortDirection,
}

/// Column schema definition for a Fluent 2 `DataGrid`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DataGridColumn {
    /// Stable programmatic column identifier.
    pub id: String,
    /// Column header label and accessible name.
    pub title: String,
    /// Fixed column width in DIPs.
    pub width: f32,
    /// Whether clicking the column header toggles sorting.
    pub sortable: bool,
    /// Horizontal text alignment for cells in this column.
    pub align: TextAlign,
}

impl DataGridColumn {
    /// Creates a sortable, left-aligned [`DataGridColumn`] with the given `id`, `title`, and `width`.
    pub fn new(id: impl Into<String>, title: impl Into<String>, width: f32) -> Self {
        Self {
            id: id.into(),
            title: title.into(),
            width: width.max(48.0),
            sortable: true,
            align: TextAlign::Start,
        }
    }

    /// Sets whether this column can be sorted by clicking its header.
    #[must_use]
    pub const fn sortable(mut self, value: bool) -> Self {
        self.sortable = value;
        self
    }

    /// Sets horizontal cell text alignment for this column.
    #[must_use]
    pub const fn align(mut self, align: TextAlign) -> Self {
        self.align = align;
        self
    }
}

/// Materialized row payload returned lazily for visible rows of a `DataGrid`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DataGridRow {
    /// Ordered cell text values matching the grid's columns.
    pub cells: Vec<String>,
}

impl DataGridRow {
    /// Creates a [`DataGridRow`] from an iterator of cell strings.
    pub fn new<I, S>(cells: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            cells: cells.into_iter().map(Into::into).collect(),
        }
    }
}

/// Shareable lazy O(1) row provider invoked strictly for materialized rows in `start..end`.
#[derive(Clone)]
pub struct DataGridRowProvider {
    func: Arc<dyn Fn(usize) -> DataGridRow + Send + Sync>,
}

impl DataGridRowProvider {
    /// Creates a [`DataGridRowProvider`] from a row-materialization closure receiving the
    /// logical row index.
    pub fn new<F>(func: F) -> Self
    where
        F: Fn(usize) -> DataGridRow + Send + Sync + 'static,
    {
        Self {
            func: Arc::new(func),
        }
    }

    /// Materializes the [`DataGridRow`] at logical row `index`.
    pub fn row(&self, index: usize) -> DataGridRow {
        (self.func)(index)
    }
}

impl fmt::Debug for DataGridRowProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DataGridRowProvider(..)")
    }
}

impl PartialEq for DataGridRowProvider {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.func, &other.func)
    }
}

/// Deterministic controller state for an O(visible) virtualized Fluent 2 `DataGrid`.
///
/// Handles 25,000+ rows in `O(visible)` layout/render time, click-to-sort column cycling
/// with stable row permutation support, horizontal/vertical scrolling, and keyboard row
/// selection (`Up`/`Down`/`PageUp`/`PageDown`/`Home`/`End`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DataGridState {
    /// Column schema definitions.
    pub columns: Vec<DataGridColumn>,
    /// Total logical number of rows in the table.
    pub total_rows: usize,
    /// Fixed height of each data row in DIPs.
    pub row_height: f32,
    /// Fixed height of the header bar in DIPs.
    pub header_height: f32,
    /// Viewport width in DIPs (used for horizontal scroll clamping).
    pub viewport_width: f32,
    /// Total viewport height in DIPs (header + scrollable body).
    pub viewport_height: f32,
    /// Overscan buffer rows materialized above and below the visible body window.
    pub overscan: usize,
    /// Current vertical scroll offset in DIPs.
    pub scroll_offset_y: f32,
    /// Current horizontal scroll offset in DIPs.
    pub scroll_offset_x: f32,
    /// Currently selected visual row index (`0..total_rows`), if any.
    pub selected_row: Option<usize>,
    /// Currently hovered visual row index (`0..total_rows`), if any.
    pub hovered_row: Option<usize>,
    /// Active sort specification, if sorted.
    pub sort: Option<DataGridSort>,
    /// Optional sorted permutation mapping `visual_row -> logical_row`.
    /// When `None`, visual row `i` maps directly to logical row `i` in O(1) with zero allocation.
    pub row_order: Option<Vec<usize>>,
}

impl DataGridState {
    /// Creates a new [`DataGridState`] with default `header_height = 36.0`, `overscan = 2`,
    /// and no initial sort or row permutation allocation.
    pub fn new(
        columns: Vec<DataGridColumn>,
        total_rows: usize,
        row_height: f32,
        viewport_width: f32,
        viewport_height: f32,
    ) -> Self {
        Self {
            columns,
            total_rows,
            row_height: row_height.max(1.0),
            header_height: DATA_GRID_HEADER_HEIGHT,
            viewport_width: viewport_width.max(1.0),
            viewport_height: viewport_height.max(DATA_GRID_HEADER_HEIGHT + 1.0),
            overscan: 2,
            scroll_offset_y: 0.0,
            scroll_offset_x: 0.0,
            selected_row: None,
            hovered_row: None,
            sort: None,
            row_order: None,
        }
    }

    /// Returns the vertical height available for scrollable data rows (excluding the header).
    pub fn body_height(&self) -> f32 {
        (self.viewport_height - self.header_height).max(1.0)
    }

    /// Returns the combined width of all columns in DIPs.
    pub fn total_columns_width(&self) -> f32 {
        self.columns.iter().map(|col| col.width).sum()
    }

    /// Returns the maximum valid horizontal scroll offset in DIPs.
    pub fn max_scroll_x(&self) -> f32 {
        (self.total_columns_width() - self.viewport_width).max(0.0)
    }

    /// Returns a [`VirtualListViewport`] describing the vertical body window.
    pub fn body_viewport(&self) -> VirtualListViewport {
        VirtualListViewport::new(
            self.total_rows,
            self.row_height,
            self.body_height(),
            self.scroll_offset_y,
            self.overscan,
        )
    }

    /// Computes the active O(visible) [`VisibleRange`] of visual rows.
    pub fn visible_range(&self) -> VisibleRange {
        self.body_viewport().visible_range()
    }

    /// Resolves a visual row index (`0..total_rows`) into its underlying logical row index
    /// in `O(1)` time.
    pub fn logical_row(&self, visual_row: usize) -> usize {
        self.row_order
            .as_ref()
            .and_then(|order| order.get(visual_row).copied())
            .unwrap_or(visual_row)
    }

    /// Returns the active [`SortDirection`] for column `column_index`.
    pub fn column_sort_direction(&self, column_index: usize) -> SortDirection {
        match self.sort {
            Some(active) if active.column_index == column_index => active.direction,
            _ => SortDirection::None,
        }
    }

    /// Toggles sorting on `column_index` (`None -> Ascending -> Descending -> None`) without
    /// rebuilding a row permutation (useful when the row provider itself maps sorted indices
    /// in O(1)). Returns the new [`SortDirection`].
    pub fn toggle_sort(&mut self, column_index: usize) -> SortDirection {
        let Some(col) = self.columns.get(column_index) else {
            return SortDirection::None;
        };
        if !col.sortable {
            return SortDirection::None;
        }
        let next_dir = match self.sort {
            Some(active) if active.column_index == column_index => active.direction.next_cycle(),
            _ => SortDirection::Ascending,
        };
        if next_dir == SortDirection::None {
            self.sort = None;
            self.row_order = None;
        } else {
            self.sort = Some(DataGridSort {
                column_index,
                direction: next_dir,
            });
        }
        next_dir
    }

    /// Toggles sorting on `column_index` and computes a **stable** row permutation using
    /// `compare_logical_rows(a, b, column_index) -> Ordering` (reversing order for
    /// [`SortDirection::Descending`] while preserving original relative order on ties!).
    pub fn toggle_sort_stable<F>(
        &mut self,
        column_index: usize,
        mut compare_logical_rows: F,
    ) -> SortDirection
    where
        F: FnMut(usize, usize, usize) -> Ordering,
    {
        let next_dir = self.toggle_sort(column_index);
        match next_dir {
            SortDirection::None => {
                self.row_order = None;
            }
            SortDirection::Ascending => {
                let mut indices: Vec<usize> = (0..self.total_rows).collect();
                indices.sort_by(|&a, &b| compare_logical_rows(a, b, column_index));
                self.row_order = Some(indices);
            }
            SortDirection::Descending => {
                let mut indices: Vec<usize> = (0..self.total_rows).collect();
                // Reverse comparison result while preserving stability on Equal (a < b).
                indices.sort_by(|&a, &b| compare_logical_rows(b, a, column_index));
                self.row_order = Some(indices);
            }
        }
        next_dir
    }

    /// Sets vertical scroll offset clamped to `[0.0, max_scroll_offset()]`.
    pub fn set_scroll_y(&mut self, offset_y: f32) {
        self.scroll_offset_y = offset_y;
        self.scroll_offset_y = self.body_viewport().clamped_scroll_offset();
    }

    /// Advances vertical scroll offset by `delta_y` DIPs (positive scrolls down) and returns
    /// the clamped offset.
    pub fn scroll_by_y(&mut self, delta_y: f32) -> f32 {
        let mut state = self.body_viewport().scroll_state();
        let next = state.scroll_by(delta_y);
        self.scroll_offset_y = next;
        next
    }

    /// Sets horizontal scroll offset clamped to `[0.0, max_scroll_x()]`.
    pub fn set_scroll_x(&mut self, offset_x: f32) {
        let max_x = self.max_scroll_x();
        self.scroll_offset_x = if offset_x.is_finite() {
            offset_x.clamp(0.0, max_x)
        } else {
            0.0
        };
    }

    /// Advances horizontal scroll offset by `delta_x` DIPs and returns the clamped offset.
    pub fn scroll_by_x(&mut self, delta_x: f32) -> f32 {
        self.set_scroll_x(self.scroll_offset_x + delta_x);
        self.scroll_offset_x
    }

    /// Returns a [`ScrollState`] representing the horizontal scroll bar metrics.
    pub fn horizontal_scroll_state(&self) -> ScrollState {
        let mut state = ScrollState::new(self.total_columns_width(), self.viewport_width);
        state.set_offset(self.scroll_offset_x);
        state
    }

    /// Selects visual row `row` (clamped to `< total_rows`), returning `true` if changed.
    pub fn select_row(&mut self, row: Option<usize>) -> bool {
        let clamped = row.filter(|&r| r < self.total_rows);
        if self.selected_row == clamped {
            false
        } else {
            self.selected_row = clamped;
            true
        }
    }

    /// Ensures visual row `row` is visible within the vertical viewport.
    pub fn ensure_visible(&mut self, row: usize) {
        if self.total_rows == 0 || row >= self.total_rows {
            return;
        }
        #[allow(clippy::cast_precision_loss)]
        let row_top = (row as f64) * f64::from(self.row_height);
        let row_bottom = row_top + f64::from(self.row_height);
        let view_h = f64::from(self.body_height());
        let view_top = f64::from(self.body_viewport().clamped_scroll_offset());
        let view_bottom = view_top + view_h;

        #[allow(clippy::cast_possible_truncation)]
        if row_top < view_top {
            self.set_scroll_y(row_top as f32);
        } else if row_bottom > view_bottom {
            self.set_scroll_y((row_bottom - view_h).max(0.0) as f32);
        }
    }

    /// Returns the number of full rows displayed per page (minimum `1`), used by
    /// `PageUp` and `PageDown`.
    pub fn page_rows(&self) -> usize {
        let ratio = (self.body_height() / self.row_height).floor();
        if !ratio.is_finite() || ratio <= 1.0 {
            return 1;
        }
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let rows = ratio as usize;
        rows.max(1)
    }

    /// Updates row selection or horizontal scroll for keyboard navigation (`Up`, `Down`,
    /// `PageUp`, `PageDown`, `Home`, `End`, `Left`, `Right`), returning `true` if state changed.
    pub fn handle_key(&mut self, key: KeyEvent) -> bool {
        if self.total_rows == 0 {
            return false;
        }
        let last = self.total_rows - 1;
        let page = self.page_rows();

        match key {
            KeyEvent::Left(_) => {
                let before = self.scroll_offset_x;
                let after = self.scroll_by_x(-DATA_GRID_H_SCROLL_STEP);
                return (after - before).abs() > f32::EPSILON;
            }
            KeyEvent::Right(_) => {
                let before = self.scroll_offset_x;
                let after = self.scroll_by_x(DATA_GRID_H_SCROLL_STEP);
                return (after - before).abs() > f32::EPSILON;
            }
            _ => {}
        }

        let next = match key {
            KeyEvent::Down(_) => match self.selected_row {
                None => Some(0),
                Some(r) => Some((r + 1).min(last)),
            },
            KeyEvent::Up(_) => match self.selected_row {
                None => Some(0),
                Some(r) => Some(r.saturating_sub(1)),
            },
            KeyEvent::PageDown(_) => match self.selected_row {
                None => Some(page.min(last)),
                Some(r) => Some(r.saturating_add(page).min(last)),
            },
            KeyEvent::PageUp(_) => match self.selected_row {
                None => Some(0),
                Some(r) => Some(r.saturating_sub(page)),
            },
            KeyEvent::Home(_) => Some(0),
            KeyEvent::End(_) => Some(last),
            _ => return false,
        };

        let prev_sel = self.selected_row;
        let prev_scroll = self.scroll_offset_y;
        self.selected_row = next;
        if let Some(row) = next {
            self.ensure_visible(row);
        }
        self.selected_row != prev_sel || (self.scroll_offset_y - prev_scroll).abs() > f32::EPSILON
    }
}

#[cfg(test)]
mod tests {
    use forge_ui_core::Modifiers;

    use super::*;

    fn sample_columns() -> Vec<DataGridColumn> {
        vec![
            DataGridColumn::new("id", "ID", 90.0),
            DataGridColumn::new("name", "Service", 200.0),
            DataGridColumn::new("tier", "Tier", 120.0),
            DataGridColumn::new("latency", "Latency", 140.0).align(TextAlign::End),
        ]
    }

    #[test]
    fn stable_column_sort_preserves_ties_and_cycles_none_asc_desc_none() {
        let rows = [
            (1_u32, "Alpha", 2_u32),
            (2_u32, "Beta", 1_u32),
            (3_u32, "Gamma", 2_u32),
            (4_u32, "Delta", 1_u32),
        ];
        let mut grid = DataGridState::new(sample_columns(), rows.len(), 32.0, 400.0, 200.0);

        // Sort by Tier (col 2): Ascending -> [1 (row 1), 1 (row 3), 2 (row 0), 2 (row 2)].
        let dir1 = grid.toggle_sort_stable(2, |a, b, _| rows[a].2.cmp(&rows[b].2));
        assert_eq!(dir1, SortDirection::Ascending);
        assert_eq!(
            (0..rows.len())
                .map(|v| grid.logical_row(v))
                .collect::<Vec<_>>(),
            vec![1, 3, 0, 2]
        );

        // Toggle again -> Descending: ties keep relative order [2 (row 0), 2 (row 2), 1 (row 1), 1 (row 3)].
        let dir2 = grid.toggle_sort_stable(2, |a, b, _| rows[a].2.cmp(&rows[b].2));
        assert_eq!(dir2, SortDirection::Descending);
        assert_eq!(
            (0..rows.len())
                .map(|v| grid.logical_row(v))
                .collect::<Vec<_>>(),
            vec![0, 2, 1, 3]
        );

        // Toggle third time -> None restores natural order [0, 1, 2, 3].
        let dir3 = grid.toggle_sort_stable(2, |a, b, _| rows[a].2.cmp(&rows[b].2));
        assert_eq!(dir3, SortDirection::None);
        assert!(grid.row_order.is_none());
        assert_eq!(
            (0..rows.len())
                .map(|v| grid.logical_row(v))
                .collect::<Vec<_>>(),
            vec![0, 1, 2, 3]
        );
    }

    #[test]
    fn keyboard_navigation_handles_25k_rows_page_up_down_home_end_and_horizontal_scroll() {
        let mut grid = DataGridState::new(sample_columns(), 25_000, 32.0, 320.0, 356.0);
        // body_height = 320.0 => page_rows = 10; total_columns_width = 550.0 => max_scroll_x = 230.0.
        assert_eq!(grid.page_rows(), 10);
        assert!((grid.max_scroll_x() - 230.0).abs() < 0.01);

        assert!(grid.handle_key(KeyEvent::Down(Modifiers::NONE)));
        assert_eq!(grid.selected_row, Some(0));
        assert!(grid.handle_key(KeyEvent::PageDown(Modifiers::NONE)));
        assert_eq!(grid.selected_row, Some(10));
        assert!(grid.handle_key(KeyEvent::PageUp(Modifiers::NONE)));
        assert_eq!(grid.selected_row, Some(0));
        assert!(grid.handle_key(KeyEvent::End(Modifiers::NONE)));
        assert_eq!(grid.selected_row, Some(24_999));
        assert!(grid.scroll_offset_y > 790_000.0);
        assert!(grid.handle_key(KeyEvent::Home(Modifiers::NONE)));
        assert_eq!(grid.selected_row, Some(0));
        assert!(grid.scroll_offset_y.abs() < 0.01);

        assert!(grid.handle_key(KeyEvent::Right(Modifiers::NONE)));
        assert!((grid.scroll_offset_x - DATA_GRID_H_SCROLL_STEP).abs() < 0.01);
        assert!(grid.handle_key(KeyEvent::Left(Modifiers::NONE)));
        assert!(grid.scroll_offset_x.abs() < 0.01);
    }
}
