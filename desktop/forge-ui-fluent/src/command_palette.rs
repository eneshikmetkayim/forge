//! Pure-safe, deterministic Fluent 2 Command Palette (`Ctrl+K` / `Ctrl+Shift+P` fuzzy
//! command launcher) with subsequence fuzzy scoring, MRU recency boost, disabled-item
//! skipping, keyboard navigation, and UI Automation accessibility metadata.

use forge_ui_core::{AccessibleRole, KeyChord, KeyCode, KeyEvent, Modifiers};
use serde::{Deserialize, Serialize};

/// Default maximum number of filtered command rows rendered simultaneously.
pub const DEFAULT_PALETTE_MAX_VISIBLE: usize = 8;

/// Default page navigation step (`PageUp` / `PageDown`) inside [`CommandPaletteState`].
pub const DEFAULT_PALETTE_PAGE_STEP: usize = 5;

const MAX_MRU_HISTORY: usize = 64;
const MRU_TOP_BOOST: i32 = 36;
const MRU_DECAY_STEP: i32 = 4;

/// A single actionable command entry registered in a [`CommandPaletteState`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct CommandPaletteItem {
    /// Unique stable command identifier emitted when executed.
    pub id: String,
    /// Primary human-readable command title.
    pub title: String,
    /// Optional grouping category (for example `"File"`, `"View"`, or `"Editor"`).
    pub category: Option<String>,
    /// Optional keyboard shortcut hint displayed on the trailing edge (for example `"Ctrl+S"`).
    pub shortcut_hint: Option<String>,
    /// Optional secondary description shown below or beside the title.
    pub description: Option<String>,
    /// Whether this command is enabled and eligible for navigation and execution.
    pub enabled: bool,
}

impl CommandPaletteItem {
    /// Creates an enabled [`CommandPaletteItem`] with the given `id` and `title`.
    pub fn new(id: impl Into<String>, title: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            title: title.into(),
            category: None,
            shortcut_hint: None,
            description: None,
            enabled: true,
        }
    }

    /// Attaches an optional category label to this command.
    #[must_use]
    pub fn category(mut self, category: impl Into<String>) -> Self {
        self.category = Some(category.into());
        self
    }

    /// Attaches an optional keyboard shortcut hint to this command.
    #[must_use]
    pub fn shortcut_hint(mut self, hint: impl Into<String>) -> Self {
        self.shortcut_hint = Some(hint.into());
        self
    }

    /// Attaches an optional descriptive subtitle to this command.
    #[must_use]
    pub fn description(mut self, description: impl Into<String>) -> Self {
        self.description = Some(description.into());
        self
    }

    /// Sets whether this command is enabled.
    #[must_use]
    pub const fn enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }
}

/// Deterministic fuzzy subsequence score and matched character indices for `query` against
/// `candidate`.
///
/// Scoring awards bonuses for:
/// - Prefix alignment at character index `0` (plus a full contiguous prefix bonus)
/// - Word boundaries following whitespace or separators (`_`, `-`, `.`, `/`, `:`, `\`)
/// - CamelCase boundaries (lowercase followed by uppercase)
/// - Consecutive character matches
/// - Exact-case matches
///
/// Returns `Some((score, matched_char_indices))` when every character of the trimmed query
/// matches `candidate` in order (case-insensitively), or `None` when no subsequence match
/// exists. An empty or whitespace-only query returns `Some((0, Vec::new()))`.
///
/// # Examples
///
/// ```
/// use forge_ui_fluent::fuzzy_score;
///
/// let (prefix_score, prefix_idx) = fuzzy_score("fmt", "Format Document").unwrap();
/// let (mid_score, _) = fuzzy_score("fmt", "Confirm Timeout").unwrap();
/// assert!(prefix_score > mid_score);
/// assert_eq!(prefix_idx.len(), 3);
/// assert!(fuzzy_score("xyz", "Format Document").is_none());
/// ```
#[allow(clippy::too_many_lines)]
pub fn fuzzy_score(query: &str, candidate: &str) -> Option<(i32, Vec<usize>)> {
    let trimmed = query.trim();
    if trimmed.is_empty() {
        return Some((0, Vec::new()));
    }

    let q_chars: Vec<char> = trimmed.chars().collect();
    let c_chars: Vec<char> = candidate.chars().collect();
    let q_len = q_chars.len();
    let c_len = c_chars.len();
    if q_len > c_len {
        return None;
    }

    let q_lower: Vec<char> = q_chars.iter().flat_map(|c| c.to_lowercase()).collect();
    let c_lower: Vec<char> = c_chars.iter().flat_map(|c| c.to_lowercase()).collect();

    // Fall back to direct char-by-char lowercase comparison if case-folding expands length.
    let use_precomputed = q_lower.len() == q_len && c_lower.len() == c_len;
    let chars_equal = |qi: usize, ci: usize| -> bool {
        if use_precomputed {
            q_lower[qi] == c_lower[ci]
        } else {
            q_chars[qi].to_lowercase().eq(c_chars[ci].to_lowercase())
        }
    };

    // Quick subsequence feasibility check before allocating DP tables.
    {
        let mut qi = 0_usize;
        for ci in 0..c_len {
            if chars_equal(qi, ci) {
                qi += 1;
                if qi == q_len {
                    break;
                }
            }
        }
        if qi < q_len {
            return None;
        }
    }

    // Dynamic programming table: best[qi][ci] = best score matching q[0..=qi] ending at c[ci].
    // Bounded cleanly for extreme candidate sizes by using greedy-optimal fallback above 512.
    if q_len.saturating_mul(c_len) > 65_536 {
        return greedy_fuzzy_score(&q_chars, &c_chars, &chars_equal);
    }

    let neg_inf = i32::MIN / 4;
    let mut dp = vec![vec![neg_inf; c_len]; q_len];
    let mut parent = vec![vec![usize::MAX; c_len]; q_len];

    for ci in 0..c_len {
        if chars_equal(0, ci) {
            let mut score = 10 + position_bonus(&c_chars, ci);
            if q_chars[0] == c_chars[ci] {
                score += 2;
            }
            // Prefer earlier matches deterministically.
            let pos_penalty = i32::try_from(ci.min(32)).unwrap_or(32);
            dp[0][ci] = score - pos_penalty;
        }
    }

    for qi in 1..q_len {
        for ci in qi..c_len {
            if !chars_equal(qi, ci) {
                continue;
            }
            let base =
                10 + position_bonus(&c_chars, ci) + if q_chars[qi] == c_chars[ci] { 2 } else { 0 };

            let mut best_prev = neg_inf;
            let mut best_prev_idx = usize::MAX;
            for (prev_ci, &prev_score) in dp[qi - 1].iter().enumerate().take(ci).skip(qi - 1) {
                if prev_score <= neg_inf / 2 {
                    continue;
                }
                let transition = if prev_ci + 1 == ci {
                    // Consecutive match bonus.
                    18
                } else {
                    let gap = ci - prev_ci - 1;
                    -i32::try_from(gap.min(12)).unwrap_or(12)
                };
                let candidate_score = prev_score + base + transition;
                if candidate_score > best_prev {
                    best_prev = candidate_score;
                    best_prev_idx = prev_ci;
                }
            }
            if best_prev_idx != usize::MAX {
                dp[qi][ci] = best_prev;
                parent[qi][ci] = best_prev_idx;
            }
        }
    }

    let mut best_end = usize::MAX;
    let mut best_score = neg_inf;
    for (ci, &score) in dp[q_len - 1].iter().enumerate() {
        if score > best_score {
            best_score = score;
            best_end = ci;
        }
    }
    if best_end == usize::MAX {
        return None;
    }

    let mut indices = vec![0_usize; q_len];
    let mut cur = best_end;
    for qi in (0..q_len).rev() {
        indices[qi] = cur;
        cur = parent[qi][cur];
    }

    // Extra contiguous prefix bonus when the match begins at index 0 with zero gaps.
    let is_contiguous_prefix = indices
        .iter()
        .enumerate()
        .all(|(offset, &idx)| idx == offset);
    if is_contiguous_prefix {
        best_score += 24;
    }
    // Slight length tie-breaker so tighter matches outrank long noisy strings.
    let excess = c_len.saturating_sub(q_len).min(40);
    best_score -= i32::try_from(excess).unwrap_or(40) / 2;

    Some((best_score, indices))
}

fn greedy_fuzzy_score(
    q_chars: &[char],
    c_chars: &[char],
    chars_equal: &impl Fn(usize, usize) -> bool,
) -> Option<(i32, Vec<usize>)> {
    let mut indices = Vec::with_capacity(q_chars.len());
    let mut score = 0_i32;
    let mut qi = 0_usize;
    let mut prev_ci: Option<usize> = None;

    for ci in 0..c_chars.len() {
        if qi < q_chars.len() && chars_equal(qi, ci) {
            score += 10 + position_bonus(c_chars, ci);
            if q_chars[qi] == c_chars[ci] {
                score += 2;
            }
            if let Some(prev) = prev_ci {
                if prev + 1 == ci {
                    score += 18;
                } else {
                    let gap = (ci - prev - 1).min(12);
                    score -= i32::try_from(gap).unwrap_or(12);
                }
            }
            indices.push(ci);
            prev_ci = Some(ci);
            qi += 1;
        }
    }

    if qi == q_chars.len() {
        Some((score, indices))
    } else {
        None
    }
}

fn position_bonus(chars: &[char], idx: usize) -> i32 {
    if idx == 0 {
        return 30;
    }
    let prev = chars[idx - 1];
    let curr = chars[idx];
    if is_word_separator(prev) {
        25
    } else if prev.is_lowercase() && curr.is_uppercase() {
        22
    } else {
        0
    }
}

const fn is_word_separator(ch: char) -> bool {
    matches!(ch, ' ' | '\t' | '_' | '-' | '.' | '/' | '\\' | ':' | '>')
}

/// A single filtered and scored command returned by [`CommandPaletteState::filtered_items`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RankedCommand {
    /// Original index inside [`CommandPaletteState::items`].
    pub source_index: usize,
    /// Stable command identifier.
    pub id: String,
    /// Combined ranking score (fuzzy match score + MRU recency boost).
    pub score: i32,
    /// Matched character indices within the command's `title` for highlight rendering.
    pub title_match_indices: Vec<usize>,
}

/// High-level event emitted by [`CommandPaletteState`] actions and keyboard handling.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CommandPaletteEvent {
    /// State updated or ignored without opening, closing, or executing a command.
    None,
    /// Command palette overlay opened.
    Opened,
    /// Command palette overlay closed without executing a command.
    Closed,
    /// An enabled command was executed (`id`).
    Executed(String),
}

/// UI Automation accessibility metadata snapshot for [`CommandPaletteState`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandPaletteUiaMetadata {
    /// Semantic role for the floating palette surface ([`AccessibleRole::Dialog`]).
    pub dialog_role: AccessibleRole,
    /// Semantic role for the query input box ([`AccessibleRole::SearchBox`]).
    pub search_box_role: AccessibleRole,
    /// Semantic role for each filtered command row ([`AccessibleRole::ListItem`]).
    pub item_role: AccessibleRole,
    /// Accessible dialog title.
    pub dialog_name: String,
    /// Current search query text.
    pub query: String,
    /// Whether the palette overlay is currently open.
    pub open: bool,
    /// Zero-based selected index within the filtered result list, if any.
    pub selected_index: Option<usize>,
    /// Total number of filtered items matching `query`.
    pub item_count: usize,
    /// Live-region screen-reader announcement summarizing filtered results.
    pub announcement: String,
}

/// Deterministic controller state for a Fluent 2 Command Palette (`Ctrl+K` / `Ctrl+Shift+P`).
///
/// # Examples
///
/// ```
/// use forge_ui_core::{KeyEvent, Modifiers};
/// use forge_ui_fluent::{CommandPaletteEvent, CommandPaletteItem, CommandPaletteState};
///
/// let mut palette = CommandPaletteState::new(vec![
///     CommandPaletteItem::new("file.save", "Save Document").shortcut_hint("Ctrl+S"),
///     CommandPaletteItem::new("view.theme", "Toggle Theme").shortcut_hint("Ctrl+T"),
/// ]);
/// assert_eq!(palette.open(), CommandPaletteEvent::Opened);
/// palette.set_query("thm");
/// assert_eq!(
///     palette.handle_key(KeyEvent::Enter),
///     CommandPaletteEvent::Executed(String::from("view.theme"))
/// );
/// assert!(!palette.is_open());
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandPaletteState {
    /// Accessible dialog heading and overlay caption.
    pub title: String,
    /// Placeholder hint shown inside the search box when `query` is empty.
    pub placeholder: String,
    /// Whether the command palette overlay is currently open.
    pub open: bool,
    /// Current filter query text.
    pub query: String,
    /// Registered command catalog.
    pub items: Vec<CommandPaletteItem>,
    /// Selected index within [`Self::filtered_items`], guaranteed to point to an enabled item
    /// whenever any enabled filtered item exists.
    pub selected_index: Option<usize>,
    /// Maximum number of command rows shown at once in the overlay list.
    pub max_visible: usize,
    /// Number of rows jumped by `PageUp` / `PageDown`.
    pub page_step: usize,
    /// Most-recently-used command IDs ordered newest-first for recency ranking boost.
    pub mru_history: Vec<String>,
    /// Most recently executed command ID, if any.
    pub last_executed: Option<String>,
}

impl Default for CommandPaletteState {
    fn default() -> Self {
        Self::new(Vec::new())
    }
}

impl CommandPaletteState {
    /// Creates a closed [`CommandPaletteState`] populated with `items`.
    pub fn new(items: Vec<CommandPaletteItem>) -> Self {
        let mut state = Self {
            title: String::from("Command Palette"),
            placeholder: String::from("Type a command or search..."),
            open: false,
            query: String::new(),
            items,
            selected_index: None,
            max_visible: DEFAULT_PALETTE_MAX_VISIBLE,
            page_step: DEFAULT_PALETTE_PAGE_STEP,
            mru_history: Vec::new(),
            last_executed: None,
        };
        state.select_first_enabled();
        state
    }

    /// Customizes the palette's accessible dialog title.
    #[must_use]
    pub fn with_title(mut self, title: impl Into<String>) -> Self {
        self.title = title.into();
        self
    }

    /// Customizes the search box placeholder text.
    #[must_use]
    pub fn with_placeholder(mut self, placeholder: impl Into<String>) -> Self {
        self.placeholder = placeholder.into();
        self
    }

    /// Sets the maximum number of simultaneously visible result rows (`>= 1`).
    #[must_use]
    pub fn with_max_visible(mut self, max_visible: usize) -> Self {
        self.max_visible = max_visible.max(1);
        self
    }

    /// Returns `true` when the palette overlay is open.
    pub const fn is_open(&self) -> bool {
        self.open
    }

    /// Opens the palette, clears the query, and selects the first enabled matching command.
    pub fn open(&mut self) -> CommandPaletteEvent {
        if self.open {
            return CommandPaletteEvent::None;
        }
        self.open = true;
        self.query.clear();
        self.select_first_enabled();
        CommandPaletteEvent::Opened
    }

    /// Closes the palette overlay without executing a command.
    pub fn close(&mut self) -> CommandPaletteEvent {
        if !self.open {
            return CommandPaletteEvent::None;
        }
        self.open = false;
        CommandPaletteEvent::Closed
    }

    /// Toggles the palette open or closed.
    pub fn toggle(&mut self) -> CommandPaletteEvent {
        if self.open { self.close() } else { self.open() }
    }

    /// Replaces the search query and resets selection to the top-ranked enabled result.
    pub fn set_query(&mut self, query: impl Into<String>) {
        self.query = query.into();
        self.select_first_enabled();
    }

    /// Appends a single printable character to `query` and updates selection.
    pub fn insert_char(&mut self, ch: char) -> bool {
        if ch.is_control() {
            return false;
        }
        self.query.push(ch);
        self.select_first_enabled();
        true
    }

    /// Removes the trailing Unicode scalar from `query` and updates selection.
    pub fn backspace(&mut self) -> bool {
        if self.query.pop().is_none() {
            return false;
        }
        self.select_first_enabled();
        true
    }

    /// Clears `query` and re-selects the top-ranked enabled command.
    pub fn clear_query(&mut self) {
        self.query.clear();
        self.select_first_enabled();
    }

    /// Records `command_id` as the most recently executed command for MRU recency boosting.
    pub fn record_mru(&mut self, command_id: &str) {
        self.mru_history.retain(|id| id != command_id);
        self.mru_history.insert(0, command_id.to_owned());
        if self.mru_history.len() > MAX_MRU_HISTORY {
            self.mru_history.truncate(MAX_MRU_HISTORY);
        }
    }

    /// Computes the deterministic MRU recency score boost for `command_id`.
    pub fn mru_boost(&self, command_id: &str) -> i32 {
        let Some(pos) = self.mru_history.iter().position(|id| id == command_id) else {
            return 0;
        };
        let decay = i32::try_from(pos)
            .unwrap_or(i32::MAX)
            .saturating_mul(MRU_DECAY_STEP);
        MRU_TOP_BOOST.saturating_sub(decay).max(4)
    }

    /// Returns all matching commands ranked deterministically by fuzzy match score plus
    /// MRU recency boost, with source index as a stable tie-breaker.
    pub fn filtered_items(&self) -> Vec<RankedCommand> {
        let trimmed = self.query.trim();
        let mut ranked = Vec::new();

        for (idx, item) in self.items.iter().enumerate() {
            let mru = self.mru_boost(&item.id);
            if trimmed.is_empty() {
                ranked.push(RankedCommand {
                    source_index: idx,
                    id: item.id.clone(),
                    score: mru,
                    title_match_indices: Vec::new(),
                });
                continue;
            }

            if let Some((title_score, indices)) = fuzzy_score(trimmed, &item.title) {
                ranked.push(RankedCommand {
                    source_index: idx,
                    id: item.id.clone(),
                    score: title_score + 16 + mru,
                    title_match_indices: indices,
                });
                continue;
            }

            // Fallback: match against "<category> <title>" or description.
            let combined = match &item.category {
                Some(cat) => format!("{cat} {}", item.title),
                None => item.title.clone(),
            };
            if let Some((cat_score, _)) = fuzzy_score(trimmed, &combined) {
                ranked.push(RankedCommand {
                    source_index: idx,
                    id: item.id.clone(),
                    score: cat_score + mru,
                    title_match_indices: Vec::new(),
                });
                continue;
            }

            if let Some(desc) = &item.description
                && let Some((desc_score, _)) = fuzzy_score(trimmed, desc)
            {
                ranked.push(RankedCommand {
                    source_index: idx,
                    id: item.id.clone(),
                    score: desc_score - 12 + mru,
                    title_match_indices: Vec::new(),
                });
            }
        }

        ranked.sort_by(|a, b| {
            b.score
                .cmp(&a.score)
                .then_with(|| a.source_index.cmp(&b.source_index))
        });
        ranked
    }

    /// Returns the visible windowed slice `(window_start_index, items)` of up to
    /// `max_visible` ranked commands centered cleanly around `selected_index`.
    pub fn visible_window(&self) -> (usize, Vec<RankedCommand>) {
        let filtered = self.filtered_items();
        let limit = self.max_visible.max(1);
        if filtered.len() <= limit {
            return (0, filtered);
        }
        let sel = self.selected_index.unwrap_or(0).min(filtered.len() - 1);
        let start = if sel >= limit {
            (sel + 1 - limit).min(filtered.len() - limit)
        } else {
            0
        };
        let end = (start + limit).min(filtered.len());
        (start, filtered[start..end].to_vec())
    }

    /// Returns the currently selected [`CommandPaletteItem`], if any.
    pub fn selected_item(&self) -> Option<&CommandPaletteItem> {
        let idx = self.selected_index?;
        let filtered = self.filtered_items();
        let ranked = filtered.get(idx)?;
        self.items.get(ranked.source_index)
    }

    /// Moves selection down to the next enabled filtered item (wrapping around).
    pub fn move_down(&mut self) -> bool {
        let filtered = self.filtered_items();
        let len = filtered.len();
        if len == 0 {
            self.selected_index = None;
            return false;
        }
        let start = self.selected_index.map_or(0, |i| (i + 1) % len);
        for offset in 0..len {
            let idx = (start + offset) % len;
            if self.is_filtered_enabled(&filtered, idx) {
                let changed = self.selected_index != Some(idx);
                self.selected_index = Some(idx);
                return changed;
            }
        }
        self.selected_index = None;
        false
    }

    /// Moves selection up to the previous enabled filtered item (wrapping around).
    pub fn move_up(&mut self) -> bool {
        let filtered = self.filtered_items();
        let len = filtered.len();
        if len == 0 {
            self.selected_index = None;
            return false;
        }
        let start = self.selected_index.map_or(len - 1, |i| (i + len - 1) % len);
        for offset in 0..len {
            let idx = (start + len - offset) % len;
            if self.is_filtered_enabled(&filtered, idx) {
                let changed = self.selected_index != Some(idx);
                self.selected_index = Some(idx);
                return changed;
            }
        }
        self.selected_index = None;
        false
    }

    /// Moves selection to the first enabled filtered item (`Home`).
    pub fn move_home(&mut self) -> bool {
        let filtered = self.filtered_items();
        let next = (0..filtered.len()).find(|&idx| self.is_filtered_enabled(&filtered, idx));
        let changed = self.selected_index != next;
        self.selected_index = next;
        changed
    }

    /// Moves selection to the last enabled filtered item (`End`).
    pub fn move_end(&mut self) -> bool {
        let filtered = self.filtered_items();
        let next = (0..filtered.len())
            .rev()
            .find(|&idx| self.is_filtered_enabled(&filtered, idx));
        let changed = self.selected_index != next;
        self.selected_index = next;
        changed
    }

    /// Moves selection forward by `page_step` rows, landing on the nearest enabled item.
    pub fn move_page_down(&mut self) -> bool {
        let filtered = self.filtered_items();
        if filtered.is_empty() {
            self.selected_index = None;
            return false;
        }
        let step = self.page_step.max(1);
        let target = self
            .selected_index
            .map_or(0, |i| (i + step).min(filtered.len() - 1));
        let next = (target..filtered.len())
            .find(|&idx| self.is_filtered_enabled(&filtered, idx))
            .or_else(|| {
                (0..=target)
                    .rev()
                    .find(|&idx| self.is_filtered_enabled(&filtered, idx))
            });
        let changed = self.selected_index != next;
        self.selected_index = next;
        changed
    }

    /// Moves selection backward by `page_step` rows, landing on the nearest enabled item.
    pub fn move_page_up(&mut self) -> bool {
        let filtered = self.filtered_items();
        if filtered.is_empty() {
            self.selected_index = None;
            return false;
        }
        let step = self.page_step.max(1);
        let target = self.selected_index.map_or(0, |i| i.saturating_sub(step));
        let next = (0..=target)
            .rev()
            .find(|&idx| self.is_filtered_enabled(&filtered, idx))
            .or_else(|| {
                (target..filtered.len()).find(|&idx| self.is_filtered_enabled(&filtered, idx))
            });
        let changed = self.selected_index != next;
        self.selected_index = next;
        changed
    }

    /// Executes the filtered item at `filtered_index` if it exists and is enabled, recording
    /// MRU recency, closing the palette, and returning [`CommandPaletteEvent::Executed`].
    pub fn execute_filtered_index(&mut self, filtered_index: usize) -> CommandPaletteEvent {
        let filtered = self.filtered_items();
        let Some(ranked) = filtered.get(filtered_index) else {
            return CommandPaletteEvent::None;
        };
        let Some(item) = self.items.get(ranked.source_index) else {
            return CommandPaletteEvent::None;
        };
        if !item.enabled {
            return CommandPaletteEvent::None;
        }
        let id = item.id.clone();
        self.record_mru(&id);
        self.last_executed = Some(id.clone());
        self.open = false;
        CommandPaletteEvent::Executed(id)
    }

    /// Executes the currently selected enabled item, closing the palette and emitting
    /// [`CommandPaletteEvent::Executed`].
    pub fn execute_selected(&mut self) -> CommandPaletteEvent {
        let Some(idx) = self.selected_index else {
            return CommandPaletteEvent::None;
        };
        self.execute_filtered_index(idx)
    }

    /// Returns `true` when `key` is the standard Command Palette launcher chord (`Ctrl+K` or
    /// `Ctrl+Shift+P`).
    pub fn is_toggle_shortcut(key: KeyEvent) -> bool {
        matches!(
            key,
            KeyEvent::Shortcut(
                KeyChord {
                    modifiers: Modifiers {
                        ctrl: true,
                        shift: false,
                        alt: false,
                    },
                    key: KeyCode::Char('k' | 'K'),
                } | KeyChord {
                    modifiers: Modifiers {
                        ctrl: true,
                        shift: true,
                        alt: false,
                    },
                    key: KeyCode::Char('p' | 'P'),
                }
            )
        )
    }

    /// Routes keyboard events (`Ctrl+K` / `Ctrl+Shift+P` toggle, query typing, `Backspace`,
    /// `Up`/`Down`/`Home`/`End`/`PageUp`/`PageDown`, `Enter`, `Escape`).
    pub fn handle_key(&mut self, key: KeyEvent) -> CommandPaletteEvent {
        if Self::is_toggle_shortcut(key) {
            return self.toggle();
        }
        if !self.open {
            return CommandPaletteEvent::None;
        }
        match key {
            KeyEvent::Escape => self.close(),
            KeyEvent::Enter => self.execute_selected(),
            KeyEvent::Down(_) => {
                let _ = self.move_down();
                CommandPaletteEvent::None
            }
            KeyEvent::Up(_) => {
                let _ = self.move_up();
                CommandPaletteEvent::None
            }
            KeyEvent::Home(_) => {
                let _ = self.move_home();
                CommandPaletteEvent::None
            }
            KeyEvent::End(_) => {
                let _ = self.move_end();
                CommandPaletteEvent::None
            }
            KeyEvent::PageDown(_) => {
                let _ = self.move_page_down();
                CommandPaletteEvent::None
            }
            KeyEvent::PageUp(_) => {
                let _ = self.move_page_up();
                CommandPaletteEvent::None
            }
            KeyEvent::Backspace => {
                let _ = self.backspace();
                CommandPaletteEvent::None
            }
            KeyEvent::Char(ch) => {
                let _ = self.insert_char(ch);
                CommandPaletteEvent::None
            }
            _ => CommandPaletteEvent::None,
        }
    }

    /// Produces UI Automation accessibility metadata for this command palette.
    pub fn uia_metadata(&self) -> CommandPaletteUiaMetadata {
        let filtered = self.filtered_items();
        let item_count = filtered.len();
        let selected_index = self.selected_index.filter(|&i| i < item_count);
        let announcement = if !self.open {
            String::from("Command Palette closed")
        } else if item_count == 0 {
            format!("No commands matching '{}'", self.query)
        } else if item_count == 1 {
            String::from("1 command available")
        } else {
            format!("{item_count} commands available")
        };

        CommandPaletteUiaMetadata {
            dialog_role: AccessibleRole::Dialog,
            search_box_role: AccessibleRole::SearchBox,
            item_role: AccessibleRole::ListItem,
            dialog_name: self.title.clone(),
            query: self.query.clone(),
            open: self.open,
            selected_index,
            item_count,
            announcement,
        }
    }

    fn select_first_enabled(&mut self) {
        let filtered = self.filtered_items();
        self.selected_index =
            (0..filtered.len()).find(|&idx| self.is_filtered_enabled(&filtered, idx));
    }

    fn is_filtered_enabled(&self, filtered: &[RankedCommand], filtered_idx: usize) -> bool {
        filtered
            .get(filtered_idx)
            .and_then(|ranked| self.items.get(ranked.source_index))
            .is_some_and(|item| item.enabled)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fuzzy_score_rewards_prefix_word_boundary_camelcase_and_consecutive()
    -> Result<(), &'static str> {
        // Prefix beats non-prefix.
        let (prefix_s, prefix_idx) =
            fuzzy_score("save", "Save File").ok_or("expected prefix match")?;
        let (mid_s, _) = fuzzy_score("save", "AutoSave File").ok_or("expected mid match")?;
        assert!(prefix_s > mid_s);
        assert_eq!(prefix_idx, vec![0, 1, 2, 3]);

        // Word-boundary match beats scattered interior match.
        let (wb_s, wb_idx) =
            fuzzy_score("fd", "Format Document").ok_or("expected word-boundary match")?;
        let (sc_s, _) = fuzzy_score("fd", "Buffered Read").ok_or("expected scattered match")?;
        assert!(wb_s > sc_s);
        assert_eq!(wb_idx, vec![0, 7]);

        // CamelCase boundary match picks uppercase boundary.
        let (cc_s, cc_idx) =
            fuzzy_score("cp", "CommandPalette").ok_or("expected camelCase match")?;
        let (low_s, _) = fuzzy_score("cp", "Compact option").ok_or("expected lowercase match")?;
        assert!(cc_s > low_s);
        assert_eq!(cc_idx, vec![0, 7]);

        // Non-matching query returns None.
        assert!(fuzzy_score("zzz", "CommandPalette").is_none());
        // Empty query returns zero score with empty indices.
        assert_eq!(fuzzy_score("   ", "Anything"), Some((0, Vec::new())));
        Ok(())
    }

    #[test]
    fn palette_skips_disabled_items_applies_mru_boost_and_emits_events() {
        let mut palette = CommandPaletteState::new(vec![
            CommandPaletteItem::new("cmd.disabled_top", "Alpha Disabled").enabled(false),
            CommandPaletteItem::new("cmd.one", "Build Project")
                .category("Build")
                .shortcut_hint("Ctrl+B"),
            CommandPaletteItem::new("cmd.disabled_mid", "Build Disabled").enabled(false),
            CommandPaletteItem::new("cmd.two", "Build Release")
                .category("Build")
                .shortcut_hint("Ctrl+Shift+B"),
            CommandPaletteItem::new("cmd.three", "Toggle Theme")
                .category("View")
                .shortcut_hint("Ctrl+T"),
        ]);

        // Ctrl+K opens palette and skips disabled item 0 to land on index 1.
        assert_eq!(
            palette.handle_key(KeyEvent::Shortcut(KeyChord::ctrl(KeyCode::char('k')))),
            CommandPaletteEvent::Opened
        );
        assert!(palette.is_open());
        assert_eq!(palette.selected_index, Some(1));

        // Down skips disabled index 2 and lands on index 3 ("Build Release").
        let _ = palette.handle_key(KeyEvent::Down(Modifiers::NONE));
        assert_eq!(palette.selected_index, Some(3));
        assert_eq!(
            palette.selected_item().map(|i| i.id.as_str()),
            Some("cmd.two")
        );

        // Enter executes "cmd.two", records MRU, and closes palette.
        assert_eq!(
            palette.handle_key(KeyEvent::Enter),
            CommandPaletteEvent::Executed(String::from("cmd.two"))
        );
        assert!(!palette.is_open());

        // Re-opening via Ctrl+Shift+P boosts "cmd.two" to index 0!
        assert_eq!(
            palette.handle_key(KeyEvent::Shortcut(KeyChord::ctrl_shift(KeyCode::char('p')))),
            CommandPaletteEvent::Opened
        );
        let filtered = palette.filtered_items();
        assert_eq!(filtered[0].id, "cmd.two");
        assert_eq!(palette.selected_index, Some(0));

        // End / Home / PageDown / PageUp never land on disabled items.
        let _ = palette.handle_key(KeyEvent::End(Modifiers::NONE));
        assert!(palette.selected_item().is_some_and(|item| item.enabled));
        let _ = palette.handle_key(KeyEvent::Home(Modifiers::NONE));
        assert_eq!(palette.selected_index, Some(0));

        // Escape closes palette cleanly.
        assert_eq!(
            palette.handle_key(KeyEvent::Escape),
            CommandPaletteEvent::Closed
        );
        assert!(!palette.is_open());

        let uia = palette.uia_metadata();
        assert_eq!(uia.dialog_role, AccessibleRole::Dialog);
        assert_eq!(uia.search_box_role, AccessibleRole::SearchBox);
        assert_eq!(uia.item_role, AccessibleRole::ListItem);
    }
}
