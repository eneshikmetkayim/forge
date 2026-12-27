//! Fluent 2 `AutoSuggestBox` interactive search & autocomplete controller with
//! case-insensitive prefix-first + substring ranking, keyboard navigation, clear action,
//! and UI Automation combobox/suggestion-count announcement metadata.

use forge_ui_core::KeyEvent;
use serde::{Deserialize, Serialize};

/// Default maximum number of ranked suggestions rendered inside the dropdown popup.
pub const DEFAULT_MAX_VISIBLE_SUGGESTIONS: usize = 6;

/// A single ranked autocomplete candidate returned by [`AutoSuggestBox::ranked_suggestions`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RankedSuggestion {
    /// Original index inside [`AutoSuggestBox::suggestions`].
    pub source_index: usize,
    /// Display text of the matched suggestion.
    pub text: String,
    /// `true` when matched as a case-insensitive prefix; `false` for a non-prefix substring match.
    pub is_prefix_match: bool,
}

/// High-level result produced by [`AutoSuggestBox`] keyboard, pointer, or clear actions.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AutoSuggestOutcome {
    /// State changed (or remained idle) without committing or dismissing a query.
    None,
    /// User accepted a ranked suggestion from the dropdown list.
    SuggestionChosen(String),
    /// User pressed `Enter` with no highlighted suggestion, submitting the raw query text.
    QuerySubmitted(String),
    /// User cleared the query text.
    Cleared,
    /// User dismissed the open suggestion popup via `Escape`.
    Dismissed,
}

/// UI Automation metadata snapshot for an [`AutoSuggestBox`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutoSuggestUiaMetadata {
    /// Accessible combobox label.
    pub name: String,
    /// Current query text value.
    pub value: String,
    /// Whether the suggestion dropdown popup is currently expanded.
    pub expanded: bool,
    /// Total number of suggestions matching the current query.
    pub total_matches: usize,
    /// Number of visible suggestions rendered (clamped to `max_visible_suggestions`).
    pub visible_matches: usize,
    /// Currently keyboard-highlighted visible suggestion index, if any.
    pub active_index: Option<usize>,
    /// Live-region screen-reader announcement describing the active suggestion count.
    pub announcement: String,
}

/// Deterministic controller state for a Fluent 2 `AutoSuggestBox`.
///
/// # Examples
///
/// ```
/// use forge_ui_core::{KeyEvent, Modifiers};
/// use forge_ui_fluent::{AutoSuggestBox, AutoSuggestOutcome};
///
/// let mut suggest = AutoSuggestBox::new(
///     "Search Controls",
///     "Type to search...",
///     vec![
///         String::from("DataChart"),
///         String::from("CalendarDatePicker"),
///         String::from("DatePickerFlyout"),
///     ],
/// );
/// suggest.set_query("date");
/// let ranked = suggest.visible_suggestions();
/// assert_eq!(ranked[0].text, "DatePickerFlyout");
/// assert_eq!(ranked[1].text, "CalendarDatePicker");
///
/// assert_eq!(suggest.handle_key(KeyEvent::Down(Modifiers::NONE)), AutoSuggestOutcome::None);
/// assert_eq!(
///     suggest.handle_key(KeyEvent::Enter),
///     AutoSuggestOutcome::SuggestionChosen(String::from("DatePickerFlyout"))
/// );
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutoSuggestBox {
    /// Accessible combobox label.
    pub label: String,
    /// Placeholder hint shown when `query` is empty.
    pub placeholder: String,
    /// Current editable query string.
    pub query: String,
    /// Full source list of candidate suggestion strings.
    pub suggestions: Vec<String>,
    /// Maximum number of suggestions shown simultaneously in the dropdown popup.
    pub max_visible_suggestions: usize,
    /// Whether an empty query still lists suggestions when opened.
    pub show_suggestions_when_empty: bool,
    /// Whether the suggestion dropdown popup is currently open.
    pub popup_open: bool,
    /// Highlighted active index within [`Self::visible_suggestions`], if any.
    pub highlighted_index: Option<usize>,
    /// Most recently committed suggestion or submitted query, if any.
    pub last_submitted: Option<String>,
    /// Whether the control accepts pointer and keyboard interaction.
    pub enabled: bool,
}

impl AutoSuggestBox {
    /// Creates an enabled [`AutoSuggestBox`] with the given `label`, `placeholder`, and
    /// candidate `suggestions`.
    pub fn new(
        label: impl Into<String>,
        placeholder: impl Into<String>,
        suggestions: Vec<String>,
    ) -> Self {
        Self {
            label: label.into(),
            placeholder: placeholder.into(),
            query: String::new(),
            suggestions,
            max_visible_suggestions: DEFAULT_MAX_VISIBLE_SUGGESTIONS,
            show_suggestions_when_empty: false,
            popup_open: false,
            highlighted_index: None,
            last_submitted: None,
            enabled: true,
        }
    }

    /// Sets the maximum number of visible suggestions shown in the dropdown popup (`>= 1`).
    #[must_use]
    pub fn with_max_visible_suggestions(mut self, max_visible: usize) -> Self {
        self.max_visible_suggestions = max_visible.max(1);
        self
    }

    /// Sets whether suggestions are shown when `query` is empty.
    #[must_use]
    pub const fn with_show_suggestions_when_empty(mut self, show: bool) -> Self {
        self.show_suggestions_when_empty = show;
        self
    }

    /// Sets whether the control is enabled.
    #[must_use]
    pub const fn with_enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }

    /// Replaces the source suggestion list and reconciles the highlighted index cleanly.
    pub fn set_suggestions(&mut self, suggestions: Vec<String>) {
        self.suggestions = suggestions;
        self.reconcile_highlight();
    }

    /// Replaces `query`, opening the popup when non-empty (or closing when empty unless
    /// `show_suggestions_when_empty` is enabled) and clearing any stale suggestion highlight.
    pub fn set_query(&mut self, text: impl Into<String>) {
        if !self.enabled {
            return;
        }
        self.query = text.into();
        self.highlighted_index = None;
        self.popup_open = !self.query.is_empty() || self.show_suggestions_when_empty;
    }

    /// Appends a single printable character to `query` and opens the suggestion popup.
    pub fn insert_char(&mut self, ch: char) -> bool {
        if !self.enabled || ch.is_control() {
            return false;
        }
        self.query.push(ch);
        self.highlighted_index = None;
        self.popup_open = true;
        true
    }

    /// Removes the last Unicode scalar from `query`, closing the popup if the query becomes
    /// empty (unless `show_suggestions_when_empty` is `true`).
    pub fn backspace(&mut self) -> bool {
        if !self.enabled || self.query.pop().is_none() {
            return false;
        }
        self.highlighted_index = None;
        if self.query.is_empty() && !self.show_suggestions_when_empty {
            self.popup_open = false;
        }
        true
    }

    /// Clears `query`, closes the suggestion popup, and resets `highlighted_index`.
    pub fn clear(&mut self) -> AutoSuggestOutcome {
        if !self.enabled {
            return AutoSuggestOutcome::None;
        }
        let had_state =
            !self.query.is_empty() || self.popup_open || self.highlighted_index.is_some();
        self.query.clear();
        self.popup_open = false;
        self.highlighted_index = None;
        if had_state {
            AutoSuggestOutcome::Cleared
        } else {
            AutoSuggestOutcome::None
        }
    }

    /// Opens the suggestion popup when enabled.
    pub fn open_popup(&mut self) -> bool {
        if !self.enabled || self.popup_open {
            return false;
        }
        self.popup_open = true;
        self.reconcile_highlight();
        true
    }

    /// Closes the suggestion popup without altering `query`.
    pub fn close_popup(&mut self) -> bool {
        if !self.popup_open {
            return false;
        }
        self.popup_open = false;
        self.highlighted_index = None;
        true
    }

    /// Computes all case-insensitive ranked suggestions for the current `query`:
    /// prefix matches first (preserving deterministic source order), followed by
    /// non-prefix substring matches (preserving deterministic source order).
    pub fn ranked_suggestions(&self) -> Vec<RankedSuggestion> {
        let needle = self.query.trim().to_lowercase();
        if needle.is_empty() {
            if !self.show_suggestions_when_empty {
                return Vec::new();
            }
            return self
                .suggestions
                .iter()
                .enumerate()
                .map(|(idx, text)| RankedSuggestion {
                    source_index: idx,
                    text: text.clone(),
                    is_prefix_match: true,
                })
                .collect();
        }

        let mut prefixes = Vec::new();
        let mut substrings = Vec::new();
        for (idx, item) in self.suggestions.iter().enumerate() {
            let lower = item.to_lowercase();
            if lower.starts_with(&needle) {
                prefixes.push(RankedSuggestion {
                    source_index: idx,
                    text: item.clone(),
                    is_prefix_match: true,
                });
            } else if lower.contains(&needle) {
                substrings.push(RankedSuggestion {
                    source_index: idx,
                    text: item.clone(),
                    is_prefix_match: false,
                });
            }
        }
        prefixes.extend(substrings);
        prefixes
    }

    /// Returns up to `max_visible_suggestions` ranked suggestions for dropdown display.
    pub fn visible_suggestions(&self) -> Vec<RankedSuggestion> {
        let limit = self.max_visible_suggestions.max(1);
        let mut ranked = self.ranked_suggestions();
        ranked.truncate(limit);
        ranked
    }

    /// Commits the visible suggestion at `visible_index` (pointer click or keyboard `Enter`),
    /// copying its text into `query`, closing the popup, and recording `last_submitted`.
    pub fn select_suggestion(&mut self, visible_index: usize) -> AutoSuggestOutcome {
        if !self.enabled {
            return AutoSuggestOutcome::None;
        }
        let visible = self.visible_suggestions();
        let Some(chosen) = visible.get(visible_index) else {
            return AutoSuggestOutcome::None;
        };
        let text = chosen.text.clone();
        self.query.clone_from(&text);
        self.last_submitted = Some(text.clone());
        self.popup_open = false;
        self.highlighted_index = None;
        AutoSuggestOutcome::SuggestionChosen(text)
    }

    /// Submits the current raw `query` (or the actively highlighted suggestion when the
    /// popup is open and an item is highlighted).
    pub fn submit(&mut self) -> AutoSuggestOutcome {
        if !self.enabled {
            return AutoSuggestOutcome::None;
        }
        if self.popup_open
            && let Some(idx) = self.highlighted_index
        {
            let outcome = self.select_suggestion(idx);
            if outcome != AutoSuggestOutcome::None {
                return outcome;
            }
        }
        self.popup_open = false;
        self.highlighted_index = None;
        self.last_submitted = Some(self.query.clone());
        AutoSuggestOutcome::QuerySubmitted(self.query.clone())
    }

    /// Routes keyboard events (`Char`, `Backspace`, `Down`, `Up`, `Enter`, `Escape`) and
    /// returns the resulting [`AutoSuggestOutcome`].
    pub fn handle_key(&mut self, key: KeyEvent) -> AutoSuggestOutcome {
        if !self.enabled {
            return AutoSuggestOutcome::None;
        }
        match key {
            KeyEvent::Char(ch) => {
                let _ = self.insert_char(ch);
                AutoSuggestOutcome::None
            }
            KeyEvent::Backspace => {
                let _ = self.backspace();
                AutoSuggestOutcome::None
            }
            KeyEvent::Down(_) => {
                self.cycle_highlight(true);
                AutoSuggestOutcome::None
            }
            KeyEvent::Up(_) => {
                self.cycle_highlight(false);
                AutoSuggestOutcome::None
            }
            KeyEvent::Enter => self.submit(),
            KeyEvent::Escape => {
                if self.close_popup() {
                    AutoSuggestOutcome::Dismissed
                } else {
                    AutoSuggestOutcome::None
                }
            }
            _ => AutoSuggestOutcome::None,
        }
    }

    /// Returns the UI Automation combobox & suggestion-count announcement metadata.
    pub fn uia_metadata(&self) -> AutoSuggestUiaMetadata {
        let total = self.ranked_suggestions().len();
        let limit = self.max_visible_suggestions.max(1);
        let visible = total.min(limit);
        let announcement = match total {
            0 => String::from("No suggestions"),
            1 => String::from("1 suggestion available"),
            n => format!("{n} suggestions available"),
        };
        AutoSuggestUiaMetadata {
            name: self.label.clone(),
            value: self.query.clone(),
            expanded: self.popup_open,
            total_matches: total,
            visible_matches: visible,
            active_index: self.highlighted_index.filter(|&i| i < visible),
            announcement,
        }
    }

    fn cycle_highlight(&mut self, forward: bool) {
        let visible = self.visible_suggestions();
        if visible.is_empty() {
            self.highlighted_index = None;
            return;
        }
        self.popup_open = true;
        let len = visible.len();
        self.highlighted_index = match (self.highlighted_index, forward) {
            (None, true) => Some(0),
            (None | Some(0), false) => Some(len - 1),
            (Some(idx), true) => Some((idx + 1) % len),
            (Some(idx), false) => Some(idx - 1),
        };
    }

    fn reconcile_highlight(&mut self) {
        let visible_len = self.visible_suggestions().len();
        if visible_len == 0 {
            self.highlighted_index = None;
        } else if let Some(idx) = self.highlighted_index
            && idx >= visible_len
        {
            self.highlighted_index = Some(visible_len - 1);
        }
    }
}

#[cfg(test)]
mod tests {
    use forge_ui_core::Modifiers;

    use super::*;

    #[test]
    fn ranks_prefix_before_substring_and_respects_limit() {
        let mut box_state = AutoSuggestBox::new(
            "Commands",
            "Search...",
            vec![
                String::from("Open Chart"),
                String::from("Chart Settings"),
                String::from("chart.rs"),
                String::from("DataChart"),
            ],
        )
        .with_max_visible_suggestions(3);

        box_state.set_query("ch");
        let all = box_state.ranked_suggestions();
        assert_eq!(all.len(), 4);
        assert_eq!(all[0].text, "Chart Settings");
        assert!(all[0].is_prefix_match);
        assert_eq!(all[1].text, "chart.rs");
        assert!(all[1].is_prefix_match);
        assert_eq!(all[2].text, "Open Chart");
        assert!(!all[2].is_prefix_match);
        assert_eq!(all[3].text, "DataChart");
        assert!(!all[3].is_prefix_match);

        let visible = box_state.visible_suggestions();
        assert_eq!(visible.len(), 3);
        assert_eq!(
            box_state.uia_metadata().announcement,
            "4 suggestions available"
        );
    }

    #[test]
    fn keyboard_navigation_enter_escape_and_clear() {
        let mut box_state = AutoSuggestBox::new(
            "Files",
            "Find file...",
            vec![String::from("alpha.rs"), String::from("beta.rs")],
        );

        assert_eq!(
            box_state.handle_key(KeyEvent::Char('a')),
            AutoSuggestOutcome::None
        );
        assert!(box_state.popup_open);
        assert_eq!(
            box_state.handle_key(KeyEvent::Down(Modifiers::NONE)),
            AutoSuggestOutcome::None
        );
        assert_eq!(box_state.highlighted_index, Some(0));
        assert_eq!(
            box_state.handle_key(KeyEvent::Escape),
            AutoSuggestOutcome::Dismissed
        );
        assert!(!box_state.popup_open);

        assert_eq!(
            box_state.handle_key(KeyEvent::Enter),
            AutoSuggestOutcome::QuerySubmitted(String::from("a"))
        );
        assert_eq!(box_state.clear(), AutoSuggestOutcome::Cleared);
        assert_eq!(box_state.query, "");
    }
}
