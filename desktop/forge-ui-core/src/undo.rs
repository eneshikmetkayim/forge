//! Command-pattern undo/redo history engine (`UndoAction`, `FnUndoAction`, and `UndoStack`)
//! supporting bounded history eviction, redo clearing on new edits, and atomic composite
//! transaction groups (`begin_group` / `end_group`).

use core::fmt;
use std::collections::VecDeque;

/// Default maximum number of undo steps retained by [`UndoStack`].
pub const DEFAULT_MAX_HISTORY: usize = 100;

/// Reversible command operating on a mutable application state `S`.
pub trait UndoAction<S>: fmt::Debug {
    /// Human-readable description of this command (e.g. `"Insert text"`).
    fn label(&self) -> &str;

    /// Applies (or re-applies) this command to `state`.
    fn apply(&mut self, state: &mut S);

    /// Reverts this command on `state`.
    fn revert(&mut self, state: &mut S);
}

/// Closure-backed [`UndoAction`] adapter for lightweight reversible edits.
pub struct FnUndoAction<S, ApplyFn, RevertFn> {
    label: String,
    apply_fn: ApplyFn,
    revert_fn: RevertFn,
    _marker: core::marker::PhantomData<fn(&mut S)>,
}

impl<S, ApplyFn, RevertFn> FnUndoAction<S, ApplyFn, RevertFn>
where
    ApplyFn: FnMut(&mut S),
    RevertFn: FnMut(&mut S),
{
    /// Creates a new closure-backed [`UndoAction`] with the given `label`, `apply_fn`,
    /// and `revert_fn`.
    pub fn new(label: impl Into<String>, apply_fn: ApplyFn, revert_fn: RevertFn) -> Self {
        Self {
            label: label.into(),
            apply_fn,
            revert_fn,
            _marker: core::marker::PhantomData,
        }
    }
}

impl<S, ApplyFn, RevertFn> fmt::Debug for FnUndoAction<S, ApplyFn, RevertFn> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FnUndoAction")
            .field("label", &self.label)
            .finish_non_exhaustive()
    }
}

impl<S, ApplyFn, RevertFn> UndoAction<S> for FnUndoAction<S, ApplyFn, RevertFn>
where
    ApplyFn: FnMut(&mut S),
    RevertFn: FnMut(&mut S),
{
    fn label(&self) -> &str {
        &self.label
    }

    fn apply(&mut self, state: &mut S) {
        (self.apply_fn)(state);
    }

    fn revert(&mut self, state: &mut S) {
        (self.revert_fn)(state);
    }
}

/// Atomic composite transaction grouping multiple [`UndoAction`]s into one undo/redo step.
struct CompositeUndoAction<S> {
    label: String,
    actions: Vec<Box<dyn UndoAction<S>>>,
}

impl<S> fmt::Debug for CompositeUndoAction<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CompositeUndoAction")
            .field("label", &self.label)
            .field("count", &self.actions.len())
            .finish()
    }
}

impl<S> UndoAction<S> for CompositeUndoAction<S> {
    fn label(&self) -> &str {
        &self.label
    }

    fn apply(&mut self, state: &mut S) {
        for action in &mut self.actions {
            action.apply(state);
        }
    }

    fn revert(&mut self, state: &mut S) {
        for action in self.actions.iter_mut().rev() {
            action.revert(state);
        }
    }
}

/// Deterministic command-pattern undo/redo stack with bounded history eviction and
/// atomic composite transaction grouping.
///
/// # Examples
///
/// ```
/// use forge_ui_core::{FnUndoAction, UndoStack};
///
/// let mut value = 0_i32;
/// let mut history = UndoStack::new();
///
/// history.execute(
///     FnUndoAction::new("Add 5", |v: &mut i32| *v += 5, |v: &mut i32| *v -= 5),
///     &mut value,
/// );
/// assert_eq!(value, 5);
/// assert!(history.can_undo());
///
/// assert_eq!(history.undo(&mut value).as_deref(), Some("Add 5"));
/// assert_eq!(value, 0);
/// assert!(history.can_redo());
///
/// assert_eq!(history.redo(&mut value).as_deref(), Some("Add 5"));
/// assert_eq!(value, 5);
/// ```
pub struct UndoStack<S> {
    past: VecDeque<Box<dyn UndoAction<S>>>,
    future: Vec<Box<dyn UndoAction<S>>>,
    open_groups: Vec<CompositeUndoAction<S>>,
    max_history: usize,
}

impl<S> fmt::Debug for UndoStack<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UndoStack")
            .field("undo_len", &self.past.len())
            .field("redo_len", &self.future.len())
            .field("open_groups", &self.open_groups.len())
            .field("max_history", &self.max_history)
            .finish()
    }
}

impl<S> Default for UndoStack<S> {
    fn default() -> Self {
        Self::new()
    }
}

impl<S> UndoStack<S> {
    /// Creates an empty [`UndoStack`] with [`DEFAULT_MAX_HISTORY`] capacity.
    pub fn new() -> Self {
        Self::with_max_history(DEFAULT_MAX_HISTORY)
    }

    /// Creates an empty [`UndoStack`] retaining at most `max_history` undo entries.
    pub fn with_max_history(max_history: usize) -> Self {
        Self {
            past: VecDeque::new(),
            future: Vec::new(),
            open_groups: Vec::new(),
            max_history,
        }
    }

    /// Returns the configured maximum number of retained undo entries.
    pub const fn max_history(&self) -> usize {
        self.max_history
    }

    /// Updates `max_history`, immediately evicting the oldest undo entries if the stack
    /// currently exceeds the new limit.
    pub fn set_max_history(&mut self, max_history: usize) {
        self.max_history = max_history;
        self.evict_overflow();
    }

    /// Returns `true` when at least one completed undo entry is available and no composite
    /// group transaction is currently open.
    pub fn can_undo(&self) -> bool {
        self.open_groups.is_empty() && !self.past.is_empty()
    }

    /// Returns `true` when at least one redo entry is available and no composite group
    /// transaction is currently open.
    pub fn can_redo(&self) -> bool {
        self.open_groups.is_empty() && !self.future.is_empty()
    }

    /// Returns the number of committed entries on the undo stack.
    pub fn undo_len(&self) -> usize {
        self.past.len()
    }

    /// Returns the number of entries on the redo stack.
    pub fn redo_len(&self) -> usize {
        self.future.len()
    }

    /// Returns the label of the next command that [`Self::undo`] would revert, if any.
    pub fn undo_label(&self) -> Option<&str> {
        self.past.back().map(|a| a.label())
    }

    /// Returns the label of the next command that [`Self::redo`] would re-apply, if any.
    pub fn redo_label(&self) -> Option<&str> {
        self.future.last().map(|a| a.label())
    }

    /// Returns `true` when one or more composite transaction groups are currently open.
    pub fn is_in_group(&self) -> bool {
        !self.open_groups.is_empty()
    }

    /// Returns the nesting depth of currently open composite transaction groups.
    pub fn group_depth(&self) -> usize {
        self.open_groups.len()
    }

    /// Records an already-applied command onto the undo stack (or into the innermost open
    /// group transaction), clearing any pending redo history and evicting oldest entries
    /// if `max_history` is exceeded.
    pub fn push<A>(&mut self, action: A)
    where
        A: UndoAction<S> + 'static,
    {
        self.push_boxed(Box::new(action));
    }

    /// Records a pre-boxed command onto the undo stack (or innermost open group), clearing
    /// redo history and enforcing `max_history`.
    pub fn push_boxed(&mut self, action: Box<dyn UndoAction<S>>) {
        self.future.clear();
        if let Some(group) = self.open_groups.last_mut() {
            group.actions.push(action);
        } else {
            self.past.push_back(action);
            self.evict_overflow();
        }
    }

    /// Applies `action` to `state` and immediately records it via [`Self::push`].
    pub fn execute<A>(&mut self, mut action: A, state: &mut S)
    where
        A: UndoAction<S> + 'static,
    {
        action.apply(state);
        self.push(action);
    }

    /// Begins an atomic composite transaction group with the given `label`.
    ///
    /// All actions pushed until the matching [`Self::end_group`] call are combined and
    /// undone/redone as a single history step. Nested groups are supported.
    pub fn begin_group(&mut self, label: impl Into<String>) {
        self.open_groups.push(CompositeUndoAction {
            label: label.into(),
            actions: Vec::new(),
        });
    }

    /// Closes the innermost open composite transaction group.
    ///
    /// Returns `true` if a group was open and closed, or `false` if no group was open.
    /// Empty groups (with zero recorded actions) are discarded cleanly without adding a
    /// no-op entry to the undo stack.
    pub fn end_group(&mut self) -> bool
    where
        S: 'static,
    {
        let Some(group) = self.open_groups.pop() else {
            return false;
        };
        if !group.actions.is_empty() {
            self.push_boxed(Box::new(group));
        }
        true
    }

    /// Reverts the most recent undo entry on `state`, moves it to the redo stack, and
    /// returns its label.
    ///
    /// Returns `None` if the undo stack is empty or a composite group transaction is
    /// still open.
    pub fn undo(&mut self, state: &mut S) -> Option<String> {
        if !self.open_groups.is_empty() {
            return None;
        }
        let mut action = self.past.pop_back()?;
        let label = action.label().to_owned();
        action.revert(state);
        self.future.push(action);
        Some(label)
    }

    /// Re-applies the most recent redo entry on `state`, moves it back to the undo stack,
    /// and returns its label.
    ///
    /// Returns `None` if the redo stack is empty or a composite group transaction is
    /// still open.
    pub fn redo(&mut self, state: &mut S) -> Option<String> {
        if !self.open_groups.is_empty() {
            return None;
        }
        let mut action = self.future.pop()?;
        let label = action.label().to_owned();
        action.apply(state);
        self.past.push_back(action);
        self.evict_overflow();
        Some(label)
    }

    /// Clears all undo entries, redo entries, and open transaction groups.
    pub fn clear(&mut self) {
        self.past.clear();
        self.future.clear();
        self.open_groups.clear();
    }

    fn evict_overflow(&mut self) {
        while self.past.len() > self.max_history {
            let _ = self.past.pop_front();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug)]
    struct AppendChar {
        ch: char,
        label: String,
    }

    impl AppendChar {
        fn new(ch: char) -> Self {
            Self {
                ch,
                label: format!("Append '{ch}'"),
            }
        }
    }

    impl UndoAction<String> for AppendChar {
        fn label(&self) -> &str {
            &self.label
        }

        fn apply(&mut self, state: &mut String) {
            state.push(self.ch);
        }

        fn revert(&mut self, state: &mut String) {
            let _ = state.pop();
        }
    }

    #[test]
    fn push_undo_redo_and_clear_redo_on_new_edit() {
        let mut doc = String::new();
        let mut stack = UndoStack::new();

        assert!(!stack.can_undo());
        assert!(!stack.can_redo());
        assert_eq!(stack.undo_len(), 0);
        assert_eq!(stack.redo_len(), 0);

        stack.execute(AppendChar::new('A'), &mut doc);
        stack.execute(AppendChar::new('B'), &mut doc);
        stack.execute(AppendChar::new('C'), &mut doc);
        assert_eq!(doc, "ABC");
        assert_eq!(stack.undo_len(), 3);
        assert_eq!(stack.redo_len(), 0);
        assert_eq!(stack.undo_label(), Some("Append 'C'"));

        assert_eq!(stack.undo(&mut doc).as_deref(), Some("Append 'C'"));
        assert_eq!(stack.undo(&mut doc).as_deref(), Some("Append 'B'"));
        assert_eq!(doc, "A");
        assert_eq!(stack.undo_len(), 1);
        assert_eq!(stack.redo_len(), 2);
        assert_eq!(stack.redo_label(), Some("Append 'B'"));

        // Redo one step.
        assert_eq!(stack.redo(&mut doc).as_deref(), Some("Append 'B'"));
        assert_eq!(doc, "AB");
        assert_eq!(stack.undo_len(), 2);
        assert_eq!(stack.redo_len(), 1);

        // New edit clears remaining redo branch.
        stack.execute(AppendChar::new('Z'), &mut doc);
        assert_eq!(doc, "ABZ");
        assert_eq!(stack.undo_len(), 3);
        assert_eq!(stack.redo_len(), 0);
        assert!(!stack.can_redo());
        assert_eq!(stack.redo(&mut doc), None);
    }

    #[test]
    fn max_history_evicts_oldest_entries_cleanly() {
        let mut doc = String::new();
        let mut stack = UndoStack::with_max_history(3);

        for ch in ['1', '2', '3', '4', '5'] {
            stack.execute(AppendChar::new(ch), &mut doc);
        }
        assert_eq!(doc, "12345");
        assert_eq!(stack.undo_len(), 3);

        // Only '5', '4', '3' remain undoable; '1' and '2' were evicted.
        assert_eq!(stack.undo(&mut doc).as_deref(), Some("Append '5'"));
        assert_eq!(stack.undo(&mut doc).as_deref(), Some("Append '4'"));
        assert_eq!(stack.undo(&mut doc).as_deref(), Some("Append '3'"));
        assert_eq!(stack.undo(&mut doc), None);
        assert_eq!(doc, "12");

        // Shrinking max_history dynamically evicts oldest entries.
        assert!(stack.redo(&mut doc).is_some());
        assert!(stack.redo(&mut doc).is_some());
        assert!(stack.redo(&mut doc).is_some());
        assert_eq!(stack.undo_len(), 3);
        stack.set_max_history(1);
        assert_eq!(stack.undo_len(), 1);
        assert_eq!(stack.undo_label(), Some("Append '5'"));

        // Zero max_history evicts everything cleanly.
        stack.set_max_history(0);
        assert_eq!(stack.undo_len(), 0);
        stack.execute(AppendChar::new('X'), &mut doc);
        assert_eq!(stack.undo_len(), 0);
    }

    #[test]
    fn begin_group_and_end_group_commit_atomic_composite_steps() {
        let mut doc = String::new();
        let mut stack = UndoStack::new();

        stack.execute(AppendChar::new('['), &mut doc);

        stack.begin_group("Type word");
        assert!(stack.is_in_group());
        assert_eq!(stack.group_depth(), 1);
        stack.execute(AppendChar::new('F'), &mut doc);
        stack.execute(AppendChar::new('O'), &mut doc);
        stack.execute(AppendChar::new('R'), &mut doc);
        stack.execute(AppendChar::new('G'), &mut doc);
        stack.execute(AppendChar::new('E'), &mut doc);
        // Undo/redo blocked mid-group to preserve transaction atomicity.
        assert!(!stack.can_undo());
        assert_eq!(stack.undo(&mut doc), None);
        assert!(stack.end_group());
        assert!(!stack.is_in_group());
        assert!(!stack.end_group());

        assert_eq!(doc, "[FORGE");
        assert_eq!(stack.undo_len(), 2);
        assert_eq!(stack.undo_label(), Some("Type word"));

        // Single undo reverts all 5 characters in reverse order!
        assert_eq!(stack.undo(&mut doc).as_deref(), Some("Type word"));
        assert_eq!(doc, "[");
        assert_eq!(stack.undo_len(), 1);
        assert_eq!(stack.redo_len(), 1);

        // Single redo reapplies all 5 characters in forward order!
        assert_eq!(stack.redo(&mut doc).as_deref(), Some("Type word"));
        assert_eq!(doc, "[FORGE");

        // Empty group creates zero history steps.
        stack.begin_group("Empty");
        assert!(stack.end_group());
        assert_eq!(stack.undo_len(), 2);
    }

    #[test]
    fn nested_groups_flatten_into_single_outer_step() {
        let mut doc = String::new();
        let mut stack = UndoStack::new();

        stack.begin_group("Outer");
        stack.execute(AppendChar::new('A'), &mut doc);
        stack.begin_group("Inner");
        stack.execute(AppendChar::new('B'), &mut doc);
        stack.execute(AppendChar::new('C'), &mut doc);
        assert!(stack.end_group());
        stack.execute(AppendChar::new('D'), &mut doc);
        assert!(stack.end_group());

        assert_eq!(doc, "ABCD");
        assert_eq!(stack.undo_len(), 1);
        assert_eq!(stack.undo(&mut doc).as_deref(), Some("Outer"));
        assert_eq!(doc, "");
        assert_eq!(stack.redo(&mut doc).as_deref(), Some("Outer"));
        assert_eq!(doc, "ABCD");
    }
}
