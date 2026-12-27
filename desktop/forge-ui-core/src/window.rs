//! Multi-window lifecycle manager, theme polarity enum, ownership hierarchy, modal lock
//! enforcement, and deterministic bottom-up cascade close.

use core::fmt;
use std::collections::{BTreeMap, BTreeSet};

use forge_foundation::{ErrorCode, ForgeError, Result};
use serde::{Deserialize, Serialize};

use crate::dpi::DpiScale;
use crate::geometry::Rect;

/// Active Fluent 2 theme polarity (`Light`, `Dark`, or `HighContrast`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThemeMode {
    /// Windows 11 Fluent 2 Light mode.
    Light,
    /// Windows 11 Fluent 2 Dark mode.
    Dark,
    /// Windows 11 High Contrast accessibility mode.
    HighContrast,
}

impl ThemeMode {
    /// Returns `true` when the theme polarity is [`ThemeMode::Dark`].
    pub const fn is_dark(self) -> bool {
        matches!(self, Self::Dark)
    }

    /// Returns `true` when the theme polarity is [`ThemeMode::Light`].
    pub const fn is_light(self) -> bool {
        matches!(self, Self::Light)
    }

    /// Returns `true` when the theme polarity is [`ThemeMode::HighContrast`].
    pub const fn is_high_contrast(self) -> bool {
        matches!(self, Self::HighContrast)
    }

    /// Toggles between Light and Dark polarity (`Light` <-> `Dark`, `HighContrast` -> `Light`).
    #[must_use]
    pub const fn toggled(self) -> Self {
        match self {
            Self::Light => Self::Dark,
            Self::Dark | Self::HighContrast => Self::Light,
        }
    }

    /// Returns the canonical lowercase theme label (`"light"`, `"dark"`, or `"high_contrast"`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Light => "light",
            Self::Dark => "dark",
            Self::HighContrast => "high_contrast",
        }
    }
}

impl fmt::Display for ThemeMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Stable, opaque identifier for a managed window tracked by [`WindowManager`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct WindowHandleId(u64);

impl WindowHandleId {
    /// Wraps a raw numeric window identifier.
    pub const fn new(raw: u64) -> Self {
        Self(raw)
    }

    /// Returns the underlying numeric identifier.
    pub const fn raw(self) -> u64 {
        self.0
    }
}

impl fmt::Display for WindowHandleId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "win#{}", self.0)
    }
}

/// Specification used to open a top-level or owned child window in [`WindowManager`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ManagedWindowSpec {
    /// Window title displayed in chrome and accessibility metadata.
    pub title: String,
    /// Initial window bounds in DIPs (must have finite positive width and height).
    pub bounds: Rect,
    /// Initial per-window DPI scale.
    pub dpi_scale: DpiScale,
    /// Initial window theme mode.
    pub theme: ThemeMode,
    /// Optional owner window handle for owned tool windows or modal dialogs.
    pub owner: Option<WindowHandleId>,
    /// Whether this owned child window blocks input and activation on its owner until closed.
    pub modal: bool,
}

impl ManagedWindowSpec {
    /// Creates a top-level window specification with standard 96 DPI and Dark theme.
    pub fn top_level(title: impl Into<String>, bounds: Rect) -> Self {
        Self {
            title: title.into(),
            bounds,
            dpi_scale: DpiScale::STANDARD,
            theme: ThemeMode::Dark,
            owner: None,
            modal: false,
        }
    }

    /// Creates an owned child window specification attached to `owner`.
    pub fn owned_child(
        title: impl Into<String>,
        bounds: Rect,
        owner: WindowHandleId,
        modal: bool,
    ) -> Self {
        Self {
            title: title.into(),
            bounds,
            dpi_scale: DpiScale::STANDARD,
            theme: ThemeMode::Dark,
            owner: Some(owner),
            modal,
        }
    }

    /// Sets the initial [`DpiScale`].
    #[must_use]
    pub const fn with_dpi_scale(mut self, dpi_scale: DpiScale) -> Self {
        self.dpi_scale = dpi_scale;
        self
    }

    /// Sets the initial [`ThemeMode`].
    #[must_use]
    pub const fn with_theme(mut self, theme: ThemeMode) -> Self {
        self.theme = theme;
        self
    }
}

/// Live metadata tracked by [`WindowManager`] for an open window.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WindowRecord {
    /// Unique window handle ID.
    pub id: WindowHandleId,
    /// Current window title.
    pub title: String,
    /// Current window bounds in DIPs.
    pub bounds: Rect,
    /// Current per-window DPI scale.
    pub dpi_scale: DpiScale,
    /// Current window theme mode.
    pub theme: ThemeMode,
    /// Optional owner window handle.
    pub owner: Option<WindowHandleId>,
    /// Whether this window imposes a modal lock on its owner chain while open.
    pub modal: bool,
}

/// Headless-testable multi-window lifecycle, ownership, modal-lock, z-order, and focus
/// manager.
///
/// Enforces key desktop windowing invariants without requiring native OS handles:
/// - Ownership graphs are strictly acyclic (self-ownership and transitive cycles are rejected).
/// - While an owned modal child window is open, its owner (and ancestors) cannot be
///   activated or receive input.
/// - Closing an owner deterministically cascades close bottom-up across all owned
///   descendants before closing the owner itself.
#[derive(Debug, Default, Clone)]
pub struct WindowManager {
    next_id: u64,
    windows: BTreeMap<WindowHandleId, WindowRecord>,
    /// Bottom-to-top z-order stack (`last()` is the topmost window).
    z_order: Vec<WindowHandleId>,
    active_focus: Option<WindowHandleId>,
}

impl WindowManager {
    /// Creates an empty [`WindowManager`].
    pub const fn new() -> Self {
        Self {
            next_id: 1,
            windows: BTreeMap::new(),
            z_order: Vec::new(),
            active_focus: None,
        }
    }

    /// Opens a new top-level or owned child window and returns its [`WindowHandleId`].
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `bounds` are invalid/empty, `owner` does not exist, or
    /// `modal` is `true` without an `owner`.
    pub fn open(&mut self, spec: ManagedWindowSpec) -> Result<WindowHandleId> {
        validate_bounds(spec.bounds)?;

        if spec.modal && spec.owner.is_none() {
            return Err(window_error(
                "WindowManager::open",
                "modal window must specify an existing owner window",
            ));
        }

        if let Some(owner_id) = spec.owner
            && !self.windows.contains_key(&owner_id)
        {
            return Err(window_error(
                "WindowManager::open",
                format!("owner window {owner_id} does not exist"),
            ));
        }

        let id = WindowHandleId::new(self.next_id);
        self.next_id = self.next_id.saturating_add(1);

        let record = WindowRecord {
            id,
            title: spec.title,
            bounds: spec.bounds,
            dpi_scale: spec.dpi_scale,
            theme: spec.theme,
            owner: spec.owner,
            modal: spec.modal,
        };

        self.windows.insert(id, record);
        self.z_order.push(id);
        self.active_focus = Some(id);
        Ok(id)
    }

    /// Re-parents `id` under `new_owner`, rejecting nonexistent handles, ownership cycles
    /// (self, direct, or transitive), and detaching the owner of an active modal window.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if either handle is unknown, a cycle would be created, or a
    /// modal window would become ownerless.
    pub fn set_owner(
        &mut self,
        id: WindowHandleId,
        new_owner: Option<WindowHandleId>,
    ) -> Result<()> {
        let is_modal = self
            .windows
            .get(&id)
            .ok_or_else(|| {
                window_error("WindowManager::set_owner", format!("unknown window {id}"))
            })?
            .modal;

        if is_modal && new_owner.is_none() {
            return Err(window_error(
                "WindowManager::set_owner",
                format!("cannot clear owner of modal window {id}"),
            ));
        }

        if let Some(target_owner) = new_owner {
            if !self.windows.contains_key(&target_owner) {
                return Err(window_error(
                    "WindowManager::set_owner",
                    format!("owner window {target_owner} does not exist"),
                ));
            }
            if target_owner == id || self.is_descendant_of(target_owner, id) {
                return Err(window_error(
                    "WindowManager::set_owner",
                    format!(
                        "setting owner of {id} to {target_owner} would create an ownership cycle"
                    ),
                ));
            }
        }

        if let Some(record) = self.windows.get_mut(&id) {
            record.owner = new_owner;
        }
        if let Some(owner_id) = new_owner {
            self.ensure_above(id, owner_id);
        }
        Ok(())
    }

    /// Returns the topmost open modal descendant currently blocking input and activation on
    /// `id`, if any.
    pub fn blocking_modal_for(&self, id: WindowHandleId) -> Option<WindowHandleId> {
        if !self.windows.contains_key(&id) {
            return None;
        }
        for &candidate in self.z_order.iter().rev() {
            if candidate != id
                && let Some(rec) = self.windows.get(&candidate)
                && rec.modal
                && self.is_descendant_of(candidate, id)
            {
                return Some(candidate);
            }
        }
        None
    }

    /// Returns `true` when `id` is blocked by an open modal child/descendant window.
    pub fn is_blocked_by_modal(&self, id: WindowHandleId) -> bool {
        self.blocking_modal_for(id).is_some()
    }

    /// Returns `true` when `id` exists and is not blocked by any modal child window.
    pub fn can_receive_input(&self, id: WindowHandleId) -> bool {
        self.windows.contains_key(&id) && !self.is_blocked_by_modal(id)
    }

    /// Activates and raises `id` to the top of the z-order (keeping any owned descendants
    /// ordered above `id`).
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `id` does not exist or is currently blocked by an open
    /// modal child window.
    pub fn activate(&mut self, id: WindowHandleId) -> Result<()> {
        if !self.windows.contains_key(&id) {
            return Err(window_error(
                "WindowManager::activate",
                format!("unknown window {id}"),
            ));
        }

        if let Some(blocker) = self.blocking_modal_for(id) {
            return Err(window_error(
                "WindowManager::activate",
                format!("window {id} cannot be activated while modal child {blocker} is open"),
            ));
        }

        // Collect `id` and its owned descendants preserving their relative z-order so owned
        // children remain visually above their owner.
        let mut group = Vec::new();
        let mut group_set = BTreeSet::new();
        group.push(id);
        group_set.insert(id);
        for &win_id in &self.z_order {
            if win_id != id && self.is_descendant_of(win_id, id) {
                group.push(win_id);
                group_set.insert(win_id);
            }
        }

        self.z_order.retain(|win_id| !group_set.contains(win_id));
        self.z_order.extend(group);
        self.active_focus = Some(id);
        Ok(())
    }

    /// Closes `id` and deterministically cascades close bottom-up across all owned
    /// descendants (deepest children first, ending with `id`), returning the exact close
    /// sequence.
    ///
    /// Restores focus cleanly to the surviving owner (if unblocked) or the topmost
    /// remaining unblocked window.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `id` does not exist.
    pub fn close(&mut self, id: WindowHandleId) -> Result<Vec<WindowHandleId>> {
        let parent_owner = self
            .windows
            .get(&id)
            .ok_or_else(|| window_error("WindowManager::close", format!("unknown window {id}")))?
            .owner;

        let mut close_order = Vec::new();
        self.collect_bottom_up_close_order(id, &mut close_order);

        let closed_set: BTreeSet<WindowHandleId> = close_order.iter().copied().collect();
        for &closed_id in &close_order {
            self.windows.remove(&closed_id);
        }
        self.z_order.retain(|win_id| !closed_set.contains(win_id));

        if self
            .active_focus
            .is_none_or(|focused| closed_set.contains(&focused))
        {
            self.active_focus = self.choose_next_focus(parent_owner);
        }

        Ok(close_order)
    }

    /// Updates a window's title.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `id` does not exist.
    pub fn set_title(&mut self, id: WindowHandleId, title: impl Into<String>) -> Result<()> {
        let record = self.windows.get_mut(&id).ok_or_else(|| {
            window_error("WindowManager::set_title", format!("unknown window {id}"))
        })?;
        record.title = title.into();
        Ok(())
    }

    /// Updates a window's bounds in DIPs.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `id` does not exist or `bounds` are invalid/empty.
    pub fn set_bounds(&mut self, id: WindowHandleId, bounds: Rect) -> Result<()> {
        validate_bounds(bounds)?;
        let record = self.windows.get_mut(&id).ok_or_else(|| {
            window_error("WindowManager::set_bounds", format!("unknown window {id}"))
        })?;
        record.bounds = bounds;
        Ok(())
    }

    /// Updates a window's per-monitor [`DpiScale`].
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `id` does not exist.
    pub fn set_dpi_scale(&mut self, id: WindowHandleId, dpi_scale: DpiScale) -> Result<()> {
        let record = self.windows.get_mut(&id).ok_or_else(|| {
            window_error(
                "WindowManager::set_dpi_scale",
                format!("unknown window {id}"),
            )
        })?;
        record.dpi_scale = dpi_scale;
        Ok(())
    }

    /// Updates a single window's [`ThemeMode`].
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `id` does not exist.
    pub fn set_theme(&mut self, id: WindowHandleId, theme: ThemeMode) -> Result<()> {
        let record = self.windows.get_mut(&id).ok_or_else(|| {
            window_error("WindowManager::set_theme", format!("unknown window {id}"))
        })?;
        record.theme = theme;
        Ok(())
    }

    /// Broadcasts a system [`ThemeMode`] change to all open windows.
    pub fn broadcast_theme(&mut self, theme: ThemeMode) {
        for record in self.windows.values_mut() {
            record.theme = theme;
        }
    }

    /// Returns a read-only reference to the [`WindowRecord`] for `id`, if open.
    pub fn get(&self, id: WindowHandleId) -> Option<&WindowRecord> {
        self.windows.get(&id)
    }

    /// Returns the number of currently open windows.
    pub fn len(&self) -> usize {
        self.windows.len()
    }

    /// Returns `true` when no windows are currently open.
    pub fn is_empty(&self) -> bool {
        self.windows.is_empty()
    }

    /// Returns the bottom-to-top z-order stack (`last()` is topmost).
    pub fn z_order(&self) -> &[WindowHandleId] {
        &self.z_order
    }

    /// Returns the topmost window in the z-order stack, if any.
    pub fn topmost(&self) -> Option<WindowHandleId> {
        self.z_order.last().copied()
    }

    /// Returns the currently focused window, if any.
    pub const fn active_focus(&self) -> Option<WindowHandleId> {
        self.active_focus
    }

    /// Returns direct owned children of `owner` in deterministic ascending handle order.
    pub fn owned_children(&self, owner: WindowHandleId) -> Vec<WindowHandleId> {
        self.windows
            .values()
            .filter(|rec| rec.owner == Some(owner))
            .map(|rec| rec.id)
            .collect()
    }

    fn is_descendant_of(&self, candidate: WindowHandleId, ancestor: WindowHandleId) -> bool {
        let mut cursor = self.windows.get(&candidate).and_then(|rec| rec.owner);
        let mut visited = 0_usize;
        let limit = self.windows.len();
        while let Some(owner_id) = cursor {
            if owner_id == ancestor {
                return true;
            }
            visited += 1;
            if visited > limit {
                break;
            }
            cursor = self.windows.get(&owner_id).and_then(|rec| rec.owner);
        }
        false
    }

    fn collect_bottom_up_close_order(&self, root: WindowHandleId, out: &mut Vec<WindowHandleId>) {
        // Direct children in reverse z-order (topmost children closed first) for deterministic
        // bottom-up teardown.
        let mut direct_children: Vec<WindowHandleId> = self
            .z_order
            .iter()
            .rev()
            .copied()
            .filter(|id| {
                self.windows
                    .get(id)
                    .is_some_and(|rec| rec.owner == Some(root))
            })
            .collect();
        if direct_children.is_empty() {
            direct_children = self.owned_children(root);
        }
        for child in direct_children {
            self.collect_bottom_up_close_order(child, out);
        }
        out.push(root);
    }

    fn choose_next_focus(&self, preferred_owner: Option<WindowHandleId>) -> Option<WindowHandleId> {
        if let Some(owner_id) = preferred_owner
            && self.can_receive_input(owner_id)
        {
            return Some(owner_id);
        }
        self.z_order
            .iter()
            .rev()
            .copied()
            .find(|&id| self.can_receive_input(id))
    }

    fn ensure_above(&mut self, child: WindowHandleId, owner: WindowHandleId) {
        let child_pos = self.z_order.iter().position(|&id| id == child);
        let owner_pos = self.z_order.iter().position(|&id| id == owner);
        if let (Some(c_idx), Some(o_idx)) = (child_pos, owner_pos)
            && c_idx < o_idx
        {
            self.z_order.remove(c_idx);
            // `o_idx` shifted left by 1 after removing `c_idx` before it; insert right above owner.
            self.z_order.insert(o_idx, child);
        }
    }
}

fn validate_bounds(bounds: Rect) -> Result<()> {
    if !bounds.x.is_finite()
        || !bounds.y.is_finite()
        || !bounds.width.is_finite()
        || !bounds.height.is_finite()
        || bounds.is_empty()
    {
        return Err(window_error(
            "validate_bounds",
            "window bounds must have finite coordinates and positive width and height",
        ));
    }
    Ok(())
}

fn window_error(context: &str, message: impl Into<String>) -> ForgeError {
    ForgeError::new(ErrorCode::INVALID_CONTRACT, message).with_context(context)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn multi_window_z_order_activation_dpi_and_theme_broadcast() -> Result<()> {
        let mut mgr = WindowManager::new();
        let w1 = mgr.open(
            ManagedWindowSpec::top_level("Main", Rect::new(0.0, 0.0, 1024.0, 768.0))
                .with_dpi_scale(DpiScale::try_new(96)?)
                .with_theme(ThemeMode::Dark),
        )?;
        let w2 = mgr.open(
            ManagedWindowSpec::top_level("Inspector", Rect::new(100.0, 100.0, 480.0, 640.0))
                .with_dpi_scale(DpiScale::try_new(144)?)
                .with_theme(ThemeMode::Light),
        )?;

        assert_eq!(mgr.len(), 2);
        assert_eq!(mgr.z_order(), &[w1, w2]);
        assert_eq!(mgr.topmost(), Some(w2));
        assert_eq!(mgr.active_focus(), Some(w2));

        mgr.activate(w1)?;
        assert_eq!(mgr.z_order(), &[w2, w1]);
        assert_eq!(mgr.active_focus(), Some(w1));

        mgr.set_dpi_scale(w1, DpiScale::try_new(192)?)?;
        assert_eq!(mgr.get(w1).map(|r| r.dpi_scale.dpi()), Some(192));

        mgr.broadcast_theme(ThemeMode::HighContrast);
        assert_eq!(mgr.get(w1).map(|r| r.theme), Some(ThemeMode::HighContrast));
        assert_eq!(mgr.get(w2).map(|r| r.theme), Some(ThemeMode::HighContrast));
        Ok(())
    }

    #[test]
    fn modal_child_blocks_owner_input_and_activation_until_closed() -> Result<()> {
        let mut mgr = WindowManager::new();
        let main = mgr.open(ManagedWindowSpec::top_level(
            "Main",
            Rect::new(0.0, 0.0, 960.0, 600.0),
        ))?;
        let modal = mgr.open(ManagedWindowSpec::owned_child(
            "Settings Modal",
            Rect::new(120.0, 120.0, 400.0, 300.0),
            main,
            true,
        ))?;

        assert!(mgr.is_blocked_by_modal(main));
        assert!(!mgr.can_receive_input(main));
        assert!(mgr.can_receive_input(modal));
        assert_eq!(mgr.blocking_modal_for(main), Some(modal));

        // Activating blocked owner must fail and leave focus on modal child.
        assert!(mgr.activate(main).is_err());
        assert_eq!(mgr.active_focus(), Some(modal));
        assert_eq!(mgr.topmost(), Some(modal));

        // Nested modal blocks both main and first modal.
        let nested_modal = mgr.open(ManagedWindowSpec::owned_child(
            "Confirm Reset",
            Rect::new(160.0, 160.0, 320.0, 180.0),
            modal,
            true,
        ))?;
        assert!(mgr.is_blocked_by_modal(modal));
        assert!(mgr.is_blocked_by_modal(main));
        assert!(mgr.activate(modal).is_err());
        assert!(mgr.activate(main).is_err());

        // Closing nested modal restores focus to `modal` and unblocks it while `main` stays blocked.
        let closed_nested = mgr.close(nested_modal)?;
        assert_eq!(closed_nested, vec![nested_modal]);
        assert_eq!(mgr.active_focus(), Some(modal));
        assert!(mgr.can_receive_input(modal));
        assert!(mgr.is_blocked_by_modal(main));

        // Closing `modal` unblocks `main` and restores focus to `main`.
        let closed_modal = mgr.close(modal)?;
        assert_eq!(closed_modal, vec![modal]);
        assert!(!mgr.is_blocked_by_modal(main));
        assert!(mgr.can_receive_input(main));
        assert_eq!(mgr.active_focus(), Some(main));
        mgr.activate(main)?;
        Ok(())
    }

    #[test]
    fn ownership_cycle_and_invalid_specs_are_rejected() -> Result<()> {
        let mut mgr = WindowManager::new();

        // Modal without owner rejected.
        let bad_modal = ManagedWindowSpec {
            modal: true,
            ..ManagedWindowSpec::top_level("Orphan Modal", Rect::new(0.0, 0.0, 300.0, 200.0))
        };
        assert!(mgr.open(bad_modal).is_err());

        // Empty bounds rejected.
        assert!(
            mgr.open(ManagedWindowSpec::top_level(
                "Zero",
                Rect::new(0.0, 0.0, 0.0, 100.0)
            ))
            .is_err()
        );

        let a = mgr.open(ManagedWindowSpec::top_level(
            "A",
            Rect::new(0.0, 0.0, 400.0, 300.0),
        ))?;
        let b = mgr.open(ManagedWindowSpec::owned_child(
            "B",
            Rect::new(10.0, 10.0, 300.0, 200.0),
            a,
            false,
        ))?;
        let c = mgr.open(ManagedWindowSpec::owned_child(
            "C",
            Rect::new(20.0, 20.0, 200.0, 150.0),
            b,
            false,
        ))?;

        // Self-ownership cycle rejected.
        assert!(mgr.set_owner(a, Some(a)).is_err());
        // Direct 2-cycle (A -> B -> A) rejected.
        assert!(mgr.set_owner(a, Some(b)).is_err());
        // Transitive 3-cycle (A -> C -> B -> A) rejected.
        assert!(mgr.set_owner(a, Some(c)).is_err());
        // Unknown owner rejected.
        assert!(mgr.set_owner(a, Some(WindowHandleId::new(999))).is_err());
        Ok(())
    }

    #[test]
    fn closing_owner_cascades_deterministically_bottom_up() -> Result<()> {
        let mut mgr = WindowManager::new();
        let peer = mgr.open(ManagedWindowSpec::top_level(
            "Peer Top-Level",
            Rect::new(0.0, 0.0, 600.0, 400.0),
        ))?;
        let root = mgr.open(ManagedWindowSpec::top_level(
            "Root Owner",
            Rect::new(50.0, 50.0, 800.0, 600.0),
        ))?;
        let child_a = mgr.open(ManagedWindowSpec::owned_child(
            "Child A",
            Rect::new(80.0, 80.0, 400.0, 300.0),
            root,
            false,
        ))?;
        let child_b = mgr.open(ManagedWindowSpec::owned_child(
            "Child B",
            Rect::new(100.0, 100.0, 400.0, 300.0),
            root,
            false,
        ))?;
        let grandchild = mgr.open(ManagedWindowSpec::owned_child(
            "Grandchild of A",
            Rect::new(120.0, 120.0, 240.0, 180.0),
            child_a,
            true,
        ))?;

        let closed = mgr.close(root)?;
        // `grandchild` must close before `child_a`, and both children must close before `root`.
        assert_eq!(closed.len(), 4);
        assert_eq!(closed.last(), Some(&root));
        let pos_gc = closed.iter().position(|&id| id == grandchild);
        let pos_a = closed.iter().position(|&id| id == child_a);
        let pos_b = closed.iter().position(|&id| id == child_b);
        let pos_root = closed.iter().position(|&id| id == root);
        assert!(pos_gc < pos_a);
        assert!(pos_a < pos_root);
        assert!(pos_b < pos_root);

        // Surviving peer window remains open and receives focus cleanly.
        assert_eq!(mgr.len(), 1);
        assert_eq!(mgr.z_order(), &[peer]);
        assert_eq!(mgr.active_focus(), Some(peer));
        Ok(())
    }
}
