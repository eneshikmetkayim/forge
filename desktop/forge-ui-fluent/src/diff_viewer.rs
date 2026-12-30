//! Pure-safe, deterministic, `O(visible)` LCS [`DiffViewerState`] and line diff engine.
//!
//! Computes side-by-side and unified diffs via [`compute_line_diff`] with:
//! - Exact common prefix/suffix trimming (`O(N)`),
//! - Exact 2D LCS dynamic programming on bounded windows (`<= 250,000` DP cells),
//! - Unique-line LIS anchor partitioning + bounded-window fallback on massive divergent
//!   files so 10,000+ line diffs complete quickly with strictly bounded memory,
//! - Paired `Removed` + `Added` -> `Modified` alignment preserving exact line conservation,
//! - Strictly `O(visible)` viewport row slicing (`visible_rows`) and cyclic hunk navigation
//!   (`next_hunk` / `prev_hunk`).

use core::ops::Range;
use std::collections::HashMap;

use serde::{Deserialize, Serialize};

/// Default visual row height in DIPs for [`DiffViewerState`].
pub const DEFAULT_DIFF_ROW_HEIGHT_PX: f32 = 20.0;

/// Default viewport height in DIPs for [`DiffViewerState`].
pub const DEFAULT_DIFF_VIEWPORT_HEIGHT_PX: f32 = 260.0;

/// Default per-side line cap protecting against unbounded memory consumption on hostile inputs.
pub const DEFAULT_MAX_DIFF_LINES: usize = 100_000;

/// Maximum DP table cells (`m * n`) permitted for exact 2D LCS (~1 MiB of `u32`).
const MAX_LCS_DP_CELLS: usize = 250_000;

/// Bounded lookahead window when neither exact DP nor unique anchors subdivide a huge edit block.
const FALLBACK_LOOKAHEAD_WINDOW: usize = 64;

/// Classification of a single aligned row in a [`DiffDocument`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiffRowKind {
    /// Identical line present on both left (`before`) and right (`after`).
    #[default]
    Unchanged,
    /// Line inserted on the right (`after`) side only.
    Added,
    /// Line deleted from the left (`before`) side only.
    Removed,
    /// Line modified in place (paired `Removed` + `Added` within a change hunk).
    Modified,
}

/// A single aligned row produced by [`compute_line_diff`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffRow {
    /// Row change classification.
    pub kind: DiffRowKind,
    /// 1-based line number in the `before` document, if present on the left.
    pub left_line: Option<usize>,
    /// 1-based line number in the `after` document, if present on the right.
    pub right_line: Option<usize>,
    /// Text content from the `before` document (empty when `left_line` is `None`).
    pub left_text: String,
    /// Text content from the `after` document (empty when `right_line` is `None`).
    pub right_text: String,
}

/// Aggregate line and hunk statistics for a [`DiffDocument`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffStats {
    /// Number of added lines (counts `Added` rows plus the new side of `Modified` rows).
    pub added: usize,
    /// Number of removed lines (counts `Removed` rows plus the old side of `Modified` rows).
    pub removed: usize,
    /// Number of unchanged lines.
    pub unchanged: usize,
    /// Number of contiguous change hunks.
    pub hunk_count: usize,
}

/// Contiguous non-`Unchanged` change block inside a [`DiffDocument`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffHunk {
    /// Inclusive 0-based start index into [`DiffDocument::rows`].
    pub start_row: usize,
    /// Exclusive 0-based end index into [`DiffDocument::rows`].
    pub end_row: usize,
    /// First 1-based left line number inside this hunk, if any.
    pub left_start: Option<usize>,
    /// First 1-based right line number inside this hunk, if any.
    pub right_start: Option<usize>,
}

/// Complete line diff output produced by [`compute_line_diff`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffDocument {
    /// Ordered aligned diff rows.
    pub rows: Vec<DiffRow>,
    /// Summary counts for added, removed, unchanged lines and change hunks.
    pub stats: DiffStats,
    /// Ordered change hunk descriptors for fast `O(1)` next/previous hunk jumps.
    pub hunks: Vec<DiffHunk>,
    /// `true` when either input exceeded the configured per-side line cap.
    pub truncated: bool,
}

impl DiffDocument {
    /// Returns the total number of aligned rows.
    pub fn row_count(&self) -> usize {
        self.rows.len()
    }

    /// Returns `true` when the diff contains zero changes (`hunk_count == 0`).
    pub const fn is_identical(&self) -> bool {
        self.stats.hunk_count == 0
    }
}

/// Visual layout mode for [`DiffViewerState`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiffViewMode {
    /// Two synchronized columns (`before` on the left, `after` on the right).
    #[default]
    SideBySide,
    /// Single-column unified patch view with `-` / `+` / `~` markers.
    Unified,
}

impl DiffViewMode {
    /// Human-readable label for UI badges and accessibility announcements.
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::SideBySide => "Side-by-Side",
            Self::Unified => "Unified",
        }
    }
}

/// UI Automation summary metadata for [`DiffViewerState`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiffViewerUiaMetadata {
    /// Accessible control name.
    pub name: String,
    /// Human-readable summary of diff statistics, active hunk, and view mode.
    pub summary: String,
    /// Total aligned row count.
    pub row_count: usize,
    /// Total change hunk count.
    pub hunk_count: usize,
    /// 1-based active hunk index, if any.
    pub active_hunk_1based: Option<usize>,
    /// Active view mode.
    pub mode: DiffViewMode,
}

/// Computes a deterministic line diff between `before` and `after` using the default bounded
/// line cap ([`DEFAULT_MAX_DIFF_LINES`]).
///
/// # Examples
///
/// ```
/// use forge_ui_fluent::{DiffRowKind, compute_line_diff};
///
/// let doc = compute_line_diff("a\nb\nc", "a\nB\nc\nd");
/// assert_eq!(doc.stats.unchanged, 2);
/// assert_eq!(doc.stats.removed, 1);
/// assert_eq!(doc.stats.added, 2);
/// assert_eq!(doc.stats.hunk_count, 2);
/// assert_eq!(doc.rows[1].kind, DiffRowKind::Modified);
/// assert_eq!(doc.rows[3].kind, DiffRowKind::Added);
/// ```
pub fn compute_line_diff(before: &str, after: &str) -> DiffDocument {
    compute_line_diff_bounded(before, after, DEFAULT_MAX_DIFF_LINES)
}

/// Computes a deterministic line diff between `before` and `after`, capping each side to at
/// most `max_lines_per_side` lines for bounded memory safety.
pub fn compute_line_diff_bounded(
    before: &str,
    after: &str,
    max_lines_per_side: usize,
) -> DiffDocument {
    let cap = max_lines_per_side.max(1);
    let mut left_lines = Vec::new();
    let mut truncated = false;
    for line in before.lines() {
        if left_lines.len() >= cap {
            truncated = true;
            break;
        }
        left_lines.push(line);
    }

    let mut right_lines = Vec::new();
    for line in after.lines() {
        if right_lines.len() >= cap {
            truncated = true;
            break;
        }
        right_lines.push(line);
    }

    let mut raw_ops = Vec::with_capacity(left_lines.len().max(right_lines.len()));
    diff_slice_recursive(&left_lines, 0, &right_lines, 0, &mut raw_ops);
    assemble_document(&left_lines, &right_lines, &raw_ops, truncated)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RawDiffOp {
    Equal(usize, usize),
    Remove(usize),
    Add(usize),
}

fn diff_slice_recursive(
    left: &[&str],
    left_base: usize,
    right: &[&str],
    right_base: usize,
    out: &mut Vec<RawDiffOp>,
) {
    let mut prefix = 0;
    let min_len = left.len().min(right.len());
    while prefix < min_len && left[prefix] == right[prefix] {
        out.push(RawDiffOp::Equal(left_base + prefix, right_base + prefix));
        prefix += 1;
    }

    let mut suffix = 0;
    let rem_left = left.len() - prefix;
    let rem_right = right.len() - prefix;
    let max_suffix = rem_left.min(rem_right);
    while suffix < max_suffix && left[left.len() - 1 - suffix] == right[right.len() - 1 - suffix] {
        suffix += 1;
    }

    let mid_left = &left[prefix..left.len() - suffix];
    let mid_right = &right[prefix..right.len() - suffix];
    let mid_left_base = left_base + prefix;
    let mid_right_base = right_base + prefix;

    if mid_left.is_empty() {
        for j in 0..mid_right.len() {
            out.push(RawDiffOp::Add(mid_right_base + j));
        }
    } else if mid_right.is_empty() {
        for i in 0..mid_left.len() {
            out.push(RawDiffOp::Remove(mid_left_base + i));
        }
    } else if mid_left
        .len()
        .checked_mul(mid_right.len())
        .is_some_and(|cells| cells <= MAX_LCS_DP_CELLS)
    {
        diff_exact_lcs_dp(mid_left, mid_left_base, mid_right, mid_right_base, out);
    } else {
        let anchors = find_unique_lis_anchors(mid_left, mid_right);
        if anchors.is_empty() {
            diff_bounded_window(mid_left, mid_left_base, mid_right, mid_right_base, out);
        } else {
            let mut prev_l = 0;
            let mut prev_r = 0;
            for (al, ar) in anchors {
                diff_slice_recursive(
                    &mid_left[prev_l..al],
                    mid_left_base + prev_l,
                    &mid_right[prev_r..ar],
                    mid_right_base + prev_r,
                    out,
                );
                out.push(RawDiffOp::Equal(mid_left_base + al, mid_right_base + ar));
                prev_l = al + 1;
                prev_r = ar + 1;
            }
            diff_slice_recursive(
                &mid_left[prev_l..],
                mid_left_base + prev_l,
                &mid_right[prev_r..],
                mid_right_base + prev_r,
                out,
            );
        }
    }

    let suffix_left_start = left.len() - suffix;
    let suffix_right_start = right.len() - suffix;
    for k in 0..suffix {
        out.push(RawDiffOp::Equal(
            left_base + suffix_left_start + k,
            right_base + suffix_right_start + k,
        ));
    }
}

/// Exact bottom-up LCS dynamic programming for bounded subproblems (`m * n <= 250,000`).
fn diff_exact_lcs_dp(
    left: &[&str],
    left_base: usize,
    right: &[&str],
    right_base: usize,
    out: &mut Vec<RawDiffOp>,
) {
    let m = left.len();
    let n = right.len();
    let stride = n + 1;
    let mut dp = vec![0_u32; (m + 1) * stride];

    for i in (0..m).rev() {
        let row_cur = i * stride;
        let row_next = (i + 1) * stride;
        for j in (0..n).rev() {
            dp[row_cur + j] = if left[i] == right[j] {
                dp[row_next + j + 1].saturating_add(1)
            } else {
                dp[row_next + j].max(dp[row_cur + j + 1])
            };
        }
    }

    let mut i = 0;
    let mut j = 0;
    while i < m && j < n {
        if left[i] == right[j] {
            out.push(RawDiffOp::Equal(left_base + i, right_base + j));
            i += 1;
            j += 1;
        } else if dp[(i + 1) * stride + j] >= dp[i * stride + j + 1] {
            out.push(RawDiffOp::Remove(left_base + i));
            i += 1;
        } else {
            out.push(RawDiffOp::Add(right_base + j));
            j += 1;
        }
    }
    while i < m {
        out.push(RawDiffOp::Remove(left_base + i));
        i += 1;
    }
    while j < n {
        out.push(RawDiffOp::Add(right_base + j));
        j += 1;
    }
}

/// Finds unique lines common to `left` and `right` and returns their Longest Increasing
/// Subsequence (Patience anchors) in `O((m + n) log k)` time and `O(m + n)` memory.
fn find_unique_lis_anchors(left: &[&str], right: &[&str]) -> Vec<(usize, usize)> {
    let mut left_counts: HashMap<&str, (usize, usize)> = HashMap::with_capacity(left.len());
    for (idx, &line) in left.iter().enumerate() {
        left_counts
            .entry(line)
            .and_modify(|e| e.0 = e.0.saturating_add(1))
            .or_insert((1, idx));
    }

    let mut right_counts: HashMap<&str, (usize, usize)> = HashMap::with_capacity(right.len());
    for (idx, &line) in right.iter().enumerate() {
        if left_counts.get(line).is_some_and(|&(count, _)| count == 1) {
            right_counts
                .entry(line)
                .and_modify(|e| e.0 = e.0.saturating_add(1))
                .or_insert((1, idx));
        }
    }

    let mut pairs: Vec<(usize, usize)> = Vec::new();
    for (left_idx, &line) in left.iter().enumerate() {
        if left_counts.get(line).is_some_and(|&(c, _)| c == 1)
            && let Some(&(1, right_idx)) = right_counts.get(line)
        {
            pairs.push((left_idx, right_idx));
        }
    }
    if pairs.is_empty() {
        return Vec::new();
    }

    // Standard O(K log K) patience LIS over `right_idx`.
    let mut tails: Vec<usize> = Vec::new();
    let mut prev: Vec<Option<usize>> = vec![None; pairs.len()];
    for (i, &(_, r_idx)) in pairs.iter().enumerate() {
        let pos = tails.partition_point(|&tail_i| pairs[tail_i].1 < r_idx);
        if pos > 0 {
            prev[i] = Some(tails[pos - 1]);
        }
        if pos == tails.len() {
            tails.push(i);
        } else {
            tails[pos] = i;
        }
    }

    let mut lis = Vec::with_capacity(tails.len());
    let mut cur = tails.last().copied();
    while let Some(idx) = cur {
        lis.push(pairs[idx]);
        cur = prev[idx];
    }
    lis.reverse();
    lis
}

/// Strictly `O(m + n)` time and `O(1)` auxiliary memory bounded-window synchronizer used
/// when a massive block has zero unique anchors and exceeds [`MAX_LCS_DP_CELLS`].
fn diff_bounded_window(
    left: &[&str],
    left_base: usize,
    right: &[&str],
    right_base: usize,
    out: &mut Vec<RawDiffOp>,
) {
    let mut i = 0;
    let mut j = 0;
    while i < left.len() && j < right.len() {
        if left[i] == right[j] {
            out.push(RawDiffOp::Equal(left_base + i, right_base + j));
            i += 1;
            j += 1;
            continue;
        }

        // Look ahead within a bounded window for the nearest synchronization line.
        let mut best: Option<(usize, usize, usize)> = None;
        let left_window = FALLBACK_LOOKAHEAD_WINDOW.min(left.len() - i);
        let right_window = FALLBACK_LOOKAHEAD_WINDOW.min(right.len() - j);
        for d in 1..=left_window.max(right_window) {
            if d < right_window && left[i] == right[j + d] {
                best = Some((d, 0, d));
                break;
            }
            if d < left_window && left[i + d] == right[j] {
                best = Some((d, d, 0));
                break;
            }
        }

        if let Some((_, skip_l, skip_r)) = best {
            for k in 0..skip_l {
                out.push(RawDiffOp::Remove(left_base + i + k));
            }
            for k in 0..skip_r {
                out.push(RawDiffOp::Add(right_base + j + k));
            }
            i += skip_l;
            j += skip_r;
        } else {
            out.push(RawDiffOp::Remove(left_base + i));
            out.push(RawDiffOp::Add(right_base + j));
            i += 1;
            j += 1;
        }
    }
    while i < left.len() {
        out.push(RawDiffOp::Remove(left_base + i));
        i += 1;
    }
    while j < right.len() {
        out.push(RawDiffOp::Add(right_base + j));
        j += 1;
    }
}

fn assemble_document(
    left_lines: &[&str],
    right_lines: &[&str],
    raw_ops: &[RawDiffOp],
    truncated: bool,
) -> DiffDocument {
    let mut rows = Vec::with_capacity(raw_ops.len());
    let mut stats = DiffStats::default();
    let mut hunks = Vec::new();

    let mut idx = 0;
    while idx < raw_ops.len() {
        match raw_ops[idx] {
            RawDiffOp::Equal(l, r) => {
                rows.push(DiffRow {
                    kind: DiffRowKind::Unchanged,
                    left_line: Some(l + 1),
                    right_line: Some(r + 1),
                    left_text: left_lines[l].to_owned(),
                    right_text: right_lines[r].to_owned(),
                });
                stats.unchanged += 1;
                idx += 1;
            }
            RawDiffOp::Remove(_) | RawDiffOp::Add(_) => {
                let hunk_start = rows.len();
                let mut removed_run = Vec::new();
                let mut added_run = Vec::new();
                while idx < raw_ops.len() {
                    match raw_ops[idx] {
                        RawDiffOp::Remove(l) => {
                            removed_run.push(l);
                            idx += 1;
                        }
                        RawDiffOp::Add(r) => {
                            added_run.push(r);
                            idx += 1;
                        }
                        RawDiffOp::Equal(_, _) => break,
                    }
                }

                let paired = removed_run.len().min(added_run.len());
                for k in 0..paired {
                    let l = removed_run[k];
                    let r = added_run[k];
                    rows.push(DiffRow {
                        kind: DiffRowKind::Modified,
                        left_line: Some(l + 1),
                        right_line: Some(r + 1),
                        left_text: left_lines[l].to_owned(),
                        right_text: right_lines[r].to_owned(),
                    });
                    stats.removed += 1;
                    stats.added += 1;
                }
                for &l in &removed_run[paired..] {
                    rows.push(DiffRow {
                        kind: DiffRowKind::Removed,
                        left_line: Some(l + 1),
                        right_line: None,
                        left_text: left_lines[l].to_owned(),
                        right_text: String::new(),
                    });
                    stats.removed += 1;
                }
                for &r in &added_run[paired..] {
                    rows.push(DiffRow {
                        kind: DiffRowKind::Added,
                        left_line: None,
                        right_line: Some(r + 1),
                        left_text: String::new(),
                        right_text: right_lines[r].to_owned(),
                    });
                    stats.added += 1;
                }

                let hunk_end = rows.len();
                let left_start = removed_run.first().map(|&l| l + 1);
                let right_start = added_run.first().map(|&r| r + 1);
                hunks.push(DiffHunk {
                    start_row: hunk_start,
                    end_row: hunk_end,
                    left_start,
                    right_start,
                });
            }
        }
    }

    stats.hunk_count = hunks.len();
    DiffDocument {
        rows,
        stats,
        hunks,
        truncated,
    }
}

/// Interactive `O(visible)` virtualized diff viewer controller supporting `SideBySide` and
/// `Unified` modes, cyclic hunk navigation, and bounded scroll clamping.
///
/// # Examples
///
/// ```
/// use forge_ui_fluent::{DiffViewMode, DiffViewerState};
///
/// let mut viewer = DiffViewerState::new("workspace.rs", "let a = 1;\nlet b = 2;", "let a = 1;\nlet b = 3;");
/// assert_eq!(viewer.document.stats.hunk_count, 1);
/// assert_eq!(viewer.next_hunk(), Some(0));
/// assert_eq!(viewer.toggle_mode(), DiffViewMode::Unified);
/// let visible = viewer.visible_rows(0.0, 200.0, 20.0);
/// assert_eq!(visible.len(), 2);
/// ```
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DiffViewerState {
    /// Diff viewer title (e.g. file path or comparison heading).
    pub title: String,
    /// Left pane heading (`before` label).
    pub left_label: String,
    /// Right pane heading (`after` label).
    pub right_label: String,
    /// Computed [`DiffDocument`].
    pub document: DiffDocument,
    /// Active visual presentation mode ([`DiffViewMode::SideBySide`] or [`DiffViewMode::Unified`]).
    pub mode: DiffViewMode,
    /// Vertical scroll offset in DIPs.
    pub scroll_top_px: f32,
    /// Height of each rendered diff row in DIPs.
    pub row_height_px: f32,
    /// Viewport height in DIPs.
    pub viewport_height_px: f32,
    /// Zero-based index into `document.hunks` for the active hunk, if any.
    pub active_hunk: Option<usize>,
    /// Whether the viewer accepts interaction.
    pub enabled: bool,
}

impl DiffViewerState {
    /// Creates a new [`DiffViewerState`] by diffing `before` and `after`.
    pub fn new(title: impl Into<String>, before: &str, after: &str) -> Self {
        let document = compute_line_diff(before, after);
        Self::from_document(title, document)
    }

    /// Creates a [`DiffViewerState`] from a precomputed [`DiffDocument`].
    pub fn from_document(title: impl Into<String>, document: DiffDocument) -> Self {
        let active_hunk = if document.hunks.is_empty() {
            None
        } else {
            Some(0)
        };
        Self {
            title: title.into(),
            left_label: String::from("Original"),
            right_label: String::from("Modified"),
            document,
            mode: DiffViewMode::SideBySide,
            scroll_top_px: 0.0,
            row_height_px: DEFAULT_DIFF_ROW_HEIGHT_PX,
            viewport_height_px: DEFAULT_DIFF_VIEWPORT_HEIGHT_PX,
            active_hunk,
            enabled: true,
        }
    }

    /// Sets custom left (`before`) and right (`after`) pane labels.
    #[must_use]
    pub fn with_labels(
        mut self,
        left_label: impl Into<String>,
        right_label: impl Into<String>,
    ) -> Self {
        self.left_label = left_label.into();
        self.right_label = right_label.into();
        self
    }

    /// Sets the initial [`DiffViewMode`].
    #[must_use]
    pub const fn with_mode(mut self, mode: DiffViewMode) -> Self {
        self.mode = mode;
        self
    }

    /// Recomputes the underlying diff from `before` and `after`, resetting scroll and active hunk.
    pub fn set_content(&mut self, before: &str, after: &str) {
        self.document = compute_line_diff(before, after);
        self.scroll_top_px = 0.0;
        self.active_hunk = if self.document.hunks.is_empty() {
            None
        } else {
            Some(0)
        };
    }

    /// Switches between [`DiffViewMode::SideBySide`] and [`DiffViewMode::Unified`].
    pub const fn set_mode(&mut self, mode: DiffViewMode) {
        self.mode = mode;
    }

    /// Toggles between [`DiffViewMode::SideBySide`] and [`DiffViewMode::Unified`], returning the
    /// newly active mode.
    pub const fn toggle_mode(&mut self) -> DiffViewMode {
        self.mode = match self.mode {
            DiffViewMode::SideBySide => DiffViewMode::Unified,
            DiffViewMode::Unified => DiffViewMode::SideBySide,
        };
        self.mode
    }

    /// Advances to the next change hunk (wrapping around) and scrolls it into view.
    ///
    /// Returns the newly active 0-based hunk index, or `None` if the diff has no hunks.
    pub fn next_hunk(&mut self) -> Option<usize> {
        let count = self.document.hunks.len();
        if count == 0 {
            self.active_hunk = None;
            return None;
        }
        let next = self.active_hunk.map_or(0, |cur| (cur + 1) % count);
        self.active_hunk = Some(next);
        self.scroll_to_hunk(next);
        Some(next)
    }

    /// Moves to the previous change hunk (wrapping around) and scrolls it into view.
    ///
    /// Returns the newly active 0-based hunk index, or `None` if the diff has no hunks.
    pub fn prev_hunk(&mut self) -> Option<usize> {
        let count = self.document.hunks.len();
        if count == 0 {
            self.active_hunk = None;
            return None;
        }
        let prev = self
            .active_hunk
            .map_or(count - 1, |cur| (cur + count - 1) % count);
        self.active_hunk = Some(prev);
        self.scroll_to_hunk(prev);
        Some(prev)
    }

    /// Scrolls `scroll_top_px` to position `hunk_index` near the top of the viewport.
    pub fn scroll_to_hunk(&mut self, hunk_index: usize) {
        if let Some(hunk) = self.document.hunks.get(hunk_index) {
            let row_h = sanitize_row_height(self.row_height_px);
            #[allow(clippy::cast_precision_loss)]
            let target = (hunk.start_row as f32) * row_h;
            self.set_scroll_top(target);
        }
    }

    /// Returns the maximum valid `scroll_top_px` for the current document and viewport height.
    pub fn max_scroll_top(&self) -> f32 {
        let row_h = sanitize_row_height(self.row_height_px);
        let vp_h = sanitize_non_negative(self.viewport_height_px);
        #[allow(clippy::cast_precision_loss)]
        let content_h = (self.document.rows.len() as f32) * row_h;
        (content_h - vp_h).max(0.0)
    }

    /// Sets `scroll_top_px`, clamping safely into `[0.0, max_scroll_top()]`.
    pub fn set_scroll_top(&mut self, offset_px: f32) -> f32 {
        let max_scroll = self.max_scroll_top();
        self.scroll_top_px = if offset_px.is_finite() {
            offset_px.clamp(0.0, max_scroll)
        } else {
            0.0
        };
        self.scroll_top_px
    }

    /// Scrolls vertically by `delta_y` DIPs and returns the clamped `scroll_top_px`.
    pub fn scroll_by(&mut self, delta_y: f32) -> f32 {
        let delta = if delta_y.is_finite() { delta_y } else { 0.0 };
        self.set_scroll_top(self.scroll_top_px + delta)
    }

    /// Computes the strictly `O(visible)` index range into [`DiffDocument::rows`] visible
    /// inside `[scroll_top_px, scroll_top_px + viewport_height_px]` for rows of `row_height_px`.
    pub fn visible_range(
        &self,
        scroll_top_px: f32,
        viewport_height_px: f32,
        row_height_px: f32,
    ) -> Range<usize> {
        let total = self.document.rows.len();
        if total == 0 {
            return 0..0;
        }
        let row_h = sanitize_row_height(row_height_px);
        let vp_h = sanitize_non_negative(viewport_height_px);
        if vp_h <= 0.0 {
            return 0..0;
        }
        let top = if scroll_top_px.is_finite() && scroll_top_px > 0.0 {
            scroll_top_px
        } else {
            0.0
        };

        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let start = ((top / row_h).floor() as usize).min(total);
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let visible_count = ((vp_h / row_h).ceil() as usize).saturating_add(2);
        let end = start.saturating_add(visible_count).min(total);
        start..end
    }

    /// Returns a zero-allocation `O(visible)` slice of [`DiffRow`]s covering the viewport.
    pub fn visible_rows(
        &self,
        scroll_top_px: f32,
        viewport_height_px: f32,
        row_height_px: f32,
    ) -> &[DiffRow] {
        let range = self.visible_range(scroll_top_px, viewport_height_px, row_height_px);
        &self.document.rows[range]
    }

    /// Builds UI Automation summary metadata for assistive technologies.
    pub fn uia_metadata(&self) -> DiffViewerUiaMetadata {
        let stats = self.document.stats;
        let hunk_part = match self.active_hunk {
            Some(idx) if stats.hunk_count > 0 => {
                format!("Hunk {}/{}", idx + 1, stats.hunk_count)
            }
            _ => format!("{} hunks", stats.hunk_count),
        };
        let summary = format!(
            "{} · +{} -{} ({} unchanged) · {hunk_part}",
            self.mode.display_name(),
            stats.added,
            stats.removed,
            stats.unchanged
        );
        DiffViewerUiaMetadata {
            name: if self.title.trim().is_empty() {
                String::from("Diff Viewer")
            } else {
                format!("Diff Viewer: {}", self.title)
            },
            summary,
            row_count: self.document.rows.len(),
            hunk_count: stats.hunk_count,
            active_hunk_1based: self.active_hunk.map(|h| h + 1),
            mode: self.mode,
        }
    }
}

fn sanitize_row_height(row_height_px: f32) -> f32 {
    if row_height_px.is_finite() && row_height_px >= 1.0 {
        row_height_px
    } else {
        DEFAULT_DIFF_ROW_HEIGHT_PX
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
    use super::*;

    fn verify_conservation(before: &str, after: &str, doc: &DiffDocument) {
        let expected_left: Vec<&str> = before.lines().collect();
        let expected_right: Vec<&str> = after.lines().collect();
        assert_eq!(doc.stats.unchanged + doc.stats.removed, expected_left.len());
        assert_eq!(doc.stats.unchanged + doc.stats.added, expected_right.len());

        let mut recon_left = Vec::new();
        let mut recon_right = Vec::new();
        for row in &doc.rows {
            if let Some(ln) = row.left_line {
                assert_eq!(ln, recon_left.len() + 1);
                recon_left.push(row.left_text.as_str());
            }
            if let Some(rn) = row.right_line {
                assert_eq!(rn, recon_right.len() + 1);
                recon_right.push(row.right_text.as_str());
            }
        }
        assert_eq!(recon_left, expected_left);
        assert_eq!(recon_right, expected_right);
    }

    #[test]
    fn line_diff_conserves_lines_and_classifies_all_row_kinds() {
        let before = "line1\nline2\nline3\nline4\nline5";
        let after = "line1\nLINE2\nline3\nline4_extra\nline4\nline6";
        let doc = compute_line_diff(before, after);
        verify_conservation(before, after, &doc);
        assert!(doc.rows.iter().any(|r| r.kind == DiffRowKind::Unchanged));
        assert!(doc.rows.iter().any(|r| r.kind == DiffRowKind::Modified));
        assert!(doc.rows.iter().any(|r| r.kind == DiffRowKind::Added));
        assert!(doc.stats.hunk_count >= 2);
    }

    #[test]
    fn ten_thousand_line_diff_is_bounded_and_visible_rows_are_o_visible() {
        use core::fmt::Write as _;

        let mut before = String::with_capacity(200_000);
        let mut after = String::with_capacity(200_000);
        for i in 0..10_000_usize {
            let _ = writeln!(before, "line_{i:05}_payload");
            if i % 500 == 123 {
                let _ = writeln!(after, "line_{i:05}_MODIFIED");
            } else {
                let _ = writeln!(after, "line_{i:05}_payload");
            }
        }

        let mut viewer = DiffViewerState::new("large.rs", &before, &after);
        verify_conservation(&before, &after, &viewer.document);
        assert_eq!(viewer.document.stats.hunk_count, 20);
        assert_eq!(viewer.document.stats.removed, 20);
        assert_eq!(viewer.document.stats.added, 20);
        assert_eq!(viewer.document.stats.unchanged, 9_980);

        // O(visible) slicing at deep scroll offset returns strictly ~15 rows, not 10,000!
        let visible = viewer.visible_rows(100_000.0, 260.0, 20.0);
        assert!(!visible.is_empty() && visible.len() <= 16);

        // Hunk navigation cycles cleanly across all 20 hunks.
        assert_eq!(viewer.active_hunk, Some(0));
        assert_eq!(viewer.next_hunk(), Some(1));
        assert_eq!(viewer.prev_hunk(), Some(0));
        assert_eq!(viewer.prev_hunk(), Some(19));
    }

    #[test]
    fn bounded_cap_protects_memory_on_oversized_inputs() {
        let before = "a\n".repeat(50);
        let after = "b\n".repeat(50);
        let doc = compute_line_diff_bounded(&before, &after, 10);
        assert!(doc.truncated);
        assert_eq!(doc.row_count(), 10);
        assert_eq!(doc.stats.removed, 10);
        assert_eq!(doc.stats.added, 10);
    }
}
