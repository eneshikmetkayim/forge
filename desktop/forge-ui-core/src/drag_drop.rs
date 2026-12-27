//! Headless-testable deterministic drag-and-drop state machine (`DragPayload`, `DragEffect`,
//! `DragPhase`, `DropCommit`, and `DragDropSession`).

use serde::{Deserialize, Serialize};

use crate::geometry::Point;
use crate::input::KeyEvent;
use crate::layout::NodeId;

/// Default pointer travel threshold in DIPs before a pointer press enters [`DragPhase::Active`].
pub const DEFAULT_DRAG_THRESHOLD: f32 = 4.0;

/// Typed data payload carried during a drag-and-drop operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DragPayload {
    /// Plain UTF-8 text payload.
    Text(String),
    /// One or more filesystem paths.
    FilePaths(Vec<String>),
    /// Application-defined custom payload identified by `kind`.
    Custom {
        /// Application or MIME-style payload format identifier.
        kind: String,
        /// Serialized payload data.
        data: String,
    },
}

/// Negotiated drop operation effect between drag source and hovered drop target.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DragEffect {
    /// Target does not accept the payload, or no valid target is hovered.
    #[default]
    None,
    /// Payload will be copied into the target.
    Copy,
    /// Payload will be moved from source to target.
    Move,
    /// A link or reference to the payload will be created at the target.
    Link,
}

/// Lifecycle phase of a [`DragDropSession`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DragPhase {
    /// No drag operation is active.
    #[default]
    Idle,
    /// Primary pointer pressed on a draggable source; awaiting threshold crossing.
    PendingThreshold,
    /// Pointer exceeded drag threshold; actively hovering targets and negotiating drop effect.
    Active,
    /// Payload was successfully committed onto an accepting drop target.
    Dropped,
    /// Drag was cancelled (e.g. `Escape`, release prior to threshold, or rejected target).
    Cancelled,
}

/// Committed drop event produced when an active drag releases over an accepting target.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DropCommit {
    /// Accepting drop target node identifier.
    pub target: NodeId,
    /// Viewport DIP position where the drop occurred.
    pub position: Point,
    /// Final negotiated [`DragEffect`] (guaranteed != [`DragEffect::None`]).
    pub effect: DragEffect,
    /// Delivered [`DragPayload`].
    pub payload: DragPayload,
}

/// Deterministic, OS-independent drag-and-drop session state machine.
///
/// Tracks threshold detection (default `4.0` DIP), target hover effect negotiation,
/// drop commitment, and `Escape` cancellation without requiring a Win32 window.
///
/// # Examples
///
/// ```
/// use forge_ui_core::{
///     DragDropSession, DragEffect, DragPayload, DragPhase, NodeId, Point,
/// };
///
/// let mut dnd = DragDropSession::new();
/// dnd.begin_press(
///     Some(NodeId::new(1)),
///     Point::new(10.0, 10.0),
///     DragPayload::Text(String::from("hello")),
///     &[DragEffect::Copy, DragEffect::Move],
/// );
/// assert_eq!(dnd.phase(), DragPhase::PendingThreshold);
///
/// // Small jitter stays pending.
/// assert_eq!(dnd.pointer_move(Point::new(12.0, 11.0)), DragPhase::PendingThreshold);
///
/// // Crossing 4.0 DIP activates drag.
/// assert_eq!(dnd.pointer_move(Point::new(16.0, 10.0)), DragPhase::Active);
/// assert_eq!(dnd.hover_target(Some(NodeId::new(2)), DragEffect::Move), DragEffect::Move);
///
/// let commit = dnd.pointer_up(Point::new(16.0, 10.0));
/// assert!(commit.is_some());
/// assert_eq!(dnd.phase(), DragPhase::Dropped);
/// ```
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DragDropSession {
    phase: DragPhase,
    threshold_dip: f32,
    origin: Option<Point>,
    current_position: Option<Point>,
    source: Option<NodeId>,
    payload: Option<DragPayload>,
    allowed_effects: Vec<DragEffect>,
    hovered_target: Option<NodeId>,
    current_effect: DragEffect,
    last_drop: Option<DropCommit>,
}

impl Default for DragDropSession {
    fn default() -> Self {
        Self::new()
    }
}

impl DragDropSession {
    /// Creates an idle [`DragDropSession`] with [`DEFAULT_DRAG_THRESHOLD`] (`4.0` DIP).
    pub const fn new() -> Self {
        Self {
            phase: DragPhase::Idle,
            threshold_dip: DEFAULT_DRAG_THRESHOLD,
            origin: None,
            current_position: None,
            source: None,
            payload: None,
            allowed_effects: Vec::new(),
            hovered_target: None,
            current_effect: DragEffect::None,
            last_drop: None,
        }
    }

    /// Creates an idle [`DragDropSession`] with a custom `threshold_dip` (clamped `>= 0.0`,
    /// with non-finite values mapped to [`DEFAULT_DRAG_THRESHOLD`]).
    pub fn with_threshold(threshold_dip: f32) -> Self {
        let mut session = Self::new();
        session.set_threshold(threshold_dip);
        session
    }

    /// Configures the drag-start pixel threshold in DIPs (`>= 0.0`; non-finite values fall
    /// back to [`DEFAULT_DRAG_THRESHOLD`]).
    pub fn set_threshold(&mut self, threshold_dip: f32) {
        self.threshold_dip = sanitize_threshold(threshold_dip);
    }

    /// Returns the active drag-start pixel threshold in DIPs.
    pub const fn threshold(&self) -> f32 {
        self.threshold_dip
    }

    /// Returns the current [`DragPhase`].
    pub const fn phase(&self) -> DragPhase {
        self.phase
    }

    /// Returns `true` when the session is in [`DragPhase::Active`].
    pub const fn is_active(&self) -> bool {
        matches!(self.phase, DragPhase::Active)
    }

    /// Returns the pointer origin where the drag press started, if any.
    pub const fn origin(&self) -> Option<Point> {
        self.origin
    }

    /// Returns the most recent pointer position, if any.
    pub const fn current_position(&self) -> Option<Point> {
        self.current_position
    }

    /// Returns the source [`NodeId`] that initiated the drag, if any.
    pub const fn source(&self) -> Option<NodeId> {
        self.source
    }

    /// Returns a reference to the in-flight [`DragPayload`], if any.
    pub const fn payload(&self) -> Option<&DragPayload> {
        self.payload.as_ref()
    }

    /// Returns the currently hovered drop target [`NodeId`], if any.
    pub const fn hovered_target(&self) -> Option<NodeId> {
        self.hovered_target
    }

    /// Returns the currently negotiated [`DragEffect`].
    pub const fn current_effect(&self) -> DragEffect {
        self.current_effect
    }

    /// Returns the most recent committed [`DropCommit`], if the last drag succeeded.
    pub const fn last_drop(&self) -> Option<&DropCommit> {
        self.last_drop.as_ref()
    }

    /// Starts a potential drag operation on pointer press in [`DragPhase::PendingThreshold`].
    pub fn begin_press(
        &mut self,
        source: Option<NodeId>,
        origin: Point,
        payload: DragPayload,
        allowed_effects: &[DragEffect],
    ) {
        self.phase = DragPhase::PendingThreshold;
        self.origin = Some(origin);
        self.current_position = Some(origin);
        self.source = source;
        self.payload = Some(payload);
        self.allowed_effects = allowed_effects
            .iter()
            .copied()
            .filter(|&e| e != DragEffect::None)
            .collect();
        self.hovered_target = None;
        self.current_effect = DragEffect::None;
        self.last_drop = None;
    }

    /// Advances pointer tracking during a pending or active drag and returns the updated
    /// [`DragPhase`].
    ///
    /// Transitions [`DragPhase::PendingThreshold`] -> [`DragPhase::Active`] once Euclidean
    /// travel distance from `origin` is `>= self.threshold()`.
    pub fn pointer_move(&mut self, position: Point) -> DragPhase {
        if !matches!(self.phase, DragPhase::PendingThreshold | DragPhase::Active) {
            return self.phase;
        }
        self.current_position = Some(position);

        if self.phase == DragPhase::PendingThreshold
            && let Some(origin) = self.origin
        {
            let dx = position.x - origin.x;
            let dy = position.y - origin.y;
            let dist = dx.hypot(dy);
            if dist.is_finite() && dist >= self.threshold_dip {
                self.phase = DragPhase::Active;
            }
        }
        self.phase
    }

    /// Negotiates the hover [`DragEffect`] for `target` against the source's allowed
    /// effects while the session is [`DragPhase::Active`].
    ///
    /// Returns the resulting negotiated [`DragEffect`].
    pub fn hover_target(
        &mut self,
        target: Option<NodeId>,
        requested_effect: DragEffect,
    ) -> DragEffect {
        if self.phase != DragPhase::Active {
            self.hovered_target = None;
            self.current_effect = DragEffect::None;
            return DragEffect::None;
        }
        self.hovered_target = target;
        let accepted = target.is_some()
            && requested_effect != DragEffect::None
            && self.allowed_effects.contains(&requested_effect);
        self.current_effect = if accepted {
            requested_effect
        } else {
            DragEffect::None
        };
        self.current_effect
    }

    /// Negotiates the hover [`DragEffect`] by passing the active [`DragPayload`] to
    /// `negotiator` when `target` is `Some` and the session is [`DragPhase::Active`].
    pub fn negotiate_target<F>(&mut self, target: Option<NodeId>, negotiator: F) -> DragEffect
    where
        F: FnOnce(&DragPayload) -> DragEffect,
    {
        if self.phase != DragPhase::Active {
            self.hovered_target = None;
            self.current_effect = DragEffect::None;
            return DragEffect::None;
        }
        let requested = match (target, self.payload.as_ref()) {
            (Some(_), Some(payload)) => negotiator(payload),
            _ => DragEffect::None,
        };
        self.hover_target(target, requested)
    }

    /// Completes the drag session on pointer release at `position`.
    ///
    /// - If [`DragPhase::Active`] with an accepting target (`current_effect != None`),
    ///   transitions to [`DragPhase::Dropped`] and returns `Some(DropCommit)`.
    /// - Otherwise, if pending or active without an accepting target, transitions to
    ///   [`DragPhase::Cancelled`] and returns `None`.
    pub fn pointer_up(&mut self, position: Point) -> Option<DropCommit> {
        match self.phase {
            DragPhase::Active => {
                self.current_position = Some(position);
                if let (Some(target), Some(payload)) = (self.hovered_target, self.payload.take())
                    && self.current_effect != DragEffect::None
                {
                    let commit = DropCommit {
                        target,
                        position,
                        effect: self.current_effect,
                        payload,
                    };
                    self.phase = DragPhase::Dropped;
                    self.hovered_target = None;
                    self.current_effect = DragEffect::None;
                    self.last_drop = Some(commit.clone());
                    return Some(commit);
                }
                self.phase = DragPhase::Cancelled;
                self.payload = None;
                self.hovered_target = None;
                self.current_effect = DragEffect::None;
                None
            }
            DragPhase::PendingThreshold => {
                self.current_position = Some(position);
                self.phase = DragPhase::Cancelled;
                self.payload = None;
                self.hovered_target = None;
                self.current_effect = DragEffect::None;
                None
            }
            DragPhase::Idle | DragPhase::Dropped | DragPhase::Cancelled => None,
        }
    }

    /// Cancels a pending or active drag session, transitioning to [`DragPhase::Cancelled`].
    ///
    /// Returns `true` if a pending/active drag was cancelled, or `false` otherwise.
    pub fn cancel(&mut self) -> bool {
        if matches!(self.phase, DragPhase::PendingThreshold | DragPhase::Active) {
            self.phase = DragPhase::Cancelled;
            self.payload = None;
            self.hovered_target = None;
            self.current_effect = DragEffect::None;
            true
        } else {
            false
        }
    }

    /// Processes a [`KeyEvent`]; `KeyEvent::Escape` cancels any pending or active drag.
    ///
    /// Returns `true` if the key event was consumed by cancelling the drag.
    pub fn handle_key(&mut self, key: KeyEvent) -> bool {
        if matches!(key, KeyEvent::Escape) {
            self.cancel()
        } else {
            false
        }
    }

    /// Resets the session back to [`DragPhase::Idle`] and clears all stored state.
    pub fn reset(&mut self) {
        self.phase = DragPhase::Idle;
        self.origin = None;
        self.current_position = None;
        self.source = None;
        self.payload = None;
        self.allowed_effects.clear();
        self.hovered_target = None;
        self.current_effect = DragEffect::None;
        self.last_drop = None;
    }
}

fn sanitize_threshold(threshold_dip: f32) -> f32 {
    if !threshold_dip.is_finite() {
        DEFAULT_DRAG_THRESHOLD
    } else if threshold_dip < 0.0 {
        0.0
    } else {
        threshold_dip
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn threshold_detection_effect_negotiation_and_drop_commit() {
        let mut session = DragDropSession::new();
        assert_eq!(session.phase(), DragPhase::Idle);
        assert!((session.threshold() - DEFAULT_DRAG_THRESHOLD).abs() < f32::EPSILON);

        let payload = DragPayload::FilePaths(vec![String::from("C:\\forge\\main.rs")]);
        session.begin_press(
            Some(NodeId::new(10)),
            Point::new(100.0, 100.0),
            payload.clone(),
            &[DragEffect::Copy, DragEffect::Link],
        );
        assert_eq!(session.phase(), DragPhase::PendingThreshold);

        // Travel of 3.0 DIP (< 4.0 DIP) stays PendingThreshold.
        assert_eq!(
            session.pointer_move(Point::new(103.0, 100.0)),
            DragPhase::PendingThreshold
        );
        assert_eq!(
            session.hover_target(Some(NodeId::new(20)), DragEffect::Copy),
            DragEffect::None
        );

        // Travel of 5.0 DIP (3-4-5 triangle) activates drag.
        assert_eq!(
            session.pointer_move(Point::new(103.0, 104.0)),
            DragPhase::Active
        );
        assert!(session.is_active());

        // Target requests Move, which is NOT in allowed_effects -> negotiates to None.
        assert_eq!(
            session.hover_target(Some(NodeId::new(20)), DragEffect::Move),
            DragEffect::None
        );

        // Target negotiates Copy based on payload type -> accepted.
        let eff = session.negotiate_target(Some(NodeId::new(20)), |p| match p {
            DragPayload::FilePaths(_) => DragEffect::Copy,
            _ => DragEffect::None,
        });
        assert_eq!(eff, DragEffect::Copy);
        assert_eq!(session.hovered_target(), Some(NodeId::new(20)));
        assert_eq!(session.current_effect(), DragEffect::Copy);

        let commit = session.pointer_up(Point::new(150.0, 200.0));
        assert_eq!(session.phase(), DragPhase::Dropped);
        assert_eq!(
            commit,
            Some(DropCommit {
                target: NodeId::new(20),
                position: Point::new(150.0, 200.0),
                effect: DragEffect::Copy,
                payload,
            })
        );
        assert!(session.last_drop().is_some());
    }

    #[test]
    fn escape_cancels_active_and_pending_drag_and_rejected_drop_cancels() {
        let mut session = DragDropSession::with_threshold(6.0);
        session.begin_press(
            Some(NodeId::new(1)),
            Point::new(0.0, 0.0),
            DragPayload::Custom {
                kind: String::from("application/x-forge-tab"),
                data: String::from("tab-3"),
            },
            &[DragEffect::Move],
        );

        // Escape during active drag cancels cleanly.
        assert_eq!(
            session.pointer_move(Point::new(10.0, 0.0)),
            DragPhase::Active
        );
        assert_eq!(
            session.hover_target(Some(NodeId::new(2)), DragEffect::Move),
            DragEffect::Move
        );
        assert!(session.handle_key(KeyEvent::Escape));
        assert_eq!(session.phase(), DragPhase::Cancelled);
        assert_eq!(session.payload(), None);
        assert_eq!(session.current_effect(), DragEffect::None);
        assert_eq!(session.pointer_up(Point::new(10.0, 0.0)), None);

        // Dropping over a target with DragEffect::None cancels instead of committing.
        session.begin_press(
            None,
            Point::new(0.0, 0.0),
            DragPayload::Text(String::from("note")),
            &[DragEffect::Copy],
        );
        assert_eq!(
            session.pointer_move(Point::new(0.0, 8.0)),
            DragPhase::Active
        );
        assert_eq!(
            session.hover_target(Some(NodeId::new(3)), DragEffect::Move),
            DragEffect::None
        );
        assert_eq!(session.pointer_up(Point::new(0.0, 8.0)), None);
        assert_eq!(session.phase(), DragPhase::Cancelled);

        // Non-finite threshold falls back cleanly to DEFAULT_DRAG_THRESHOLD.
        session.set_threshold(f32::NAN);
        assert!((session.threshold() - DEFAULT_DRAG_THRESHOLD).abs() < f32::EPSILON);
        session.reset();
        assert_eq!(session.phase(), DragPhase::Idle);
    }
}
