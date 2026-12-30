//! Deterministic virtual-clock alert rule evaluation engine (`AlertRuleEngine`).
//!
//! Evaluates numeric metric observations against declarative [`AlertRule`] definitions
//! using a four-state hysteresis machine:
//! `Inactive -> Pending (tracking pending_since_ms) -> Firing (emitting AlertEvent) -> Resolved`.
//!
//! Because all time progression is supplied explicitly via `now_ms: u64`, evaluation is
//! 100% deterministic in tests and production replay without wall-clock jitter.

use std::collections::BTreeMap;

use forge_foundation::{ErrorCode, ErrorDomain, ForgeError, Result};
use serde::{Deserialize, Serialize};

/// Error code returned when registering an invalid or duplicate [`AlertRule`].
pub const ERR_INVALID_ALERT_RULE: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 509);

/// Numeric comparison operator used to evaluate an [`AlertRule`] threshold.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Comparator {
    /// Triggers when `value > threshold`.
    Gt,
    /// Triggers when `value >= threshold`.
    Ge,
    /// Triggers when `value < threshold`.
    Lt,
    /// Triggers when `value <= threshold`.
    Le,
}

impl Comparator {
    /// Evaluates `value <op> threshold`. Non-finite (`NaN` / `±inf`) inputs never match.
    pub fn evaluate(self, value: f64, threshold: f64) -> bool {
        if !value.is_finite() || !threshold.is_finite() {
            return false;
        }
        match self {
            Self::Gt => value > threshold,
            Self::Ge => value >= threshold,
            Self::Lt => value < threshold,
            Self::Le => value <= threshold,
        }
    }

    /// Returns the symbolic string representation (`">"`, `">="`, `"<"`, or `"<="`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Gt => ">",
            Self::Ge => ">=",
            Self::Lt => "<",
            Self::Le => "<=",
        }
    }
}

/// Severity classification of an [`AlertRule`] and emitted [`AlertEvent`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum AlertSeverity {
    /// Informational notification.
    Info,
    /// Degraded condition requiring operator attention.
    Warning,
    /// Severe condition requiring immediate intervention.
    Critical,
}

impl AlertSeverity {
    /// Returns the canonical lowercase severity label (`"info"`, `"warning"`, or `"critical"`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Critical => "critical",
        }
    }
}

/// Declarative threshold alert rule evaluated by [`AlertRuleEngine`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AlertRule {
    /// Unique identifier for this rule within an [`AlertRuleEngine`].
    pub id: String,
    /// Metric name matched during [`AlertRuleEngine::evaluate`].
    pub metric_name: String,
    /// Comparison operator applied between observed metric value and `threshold`.
    pub comparator: Comparator,
    /// Finite numeric threshold value.
    pub threshold: f64,
    /// Continuous breach duration in milliseconds required before transitioning
    /// from [`AlertState::Pending`] to [`AlertState::Firing`].
    pub for_duration_ms: u64,
    /// Severity level attached to emitted [`AlertEvent`]s.
    pub severity: AlertSeverity,
    /// Cooldown suppression window in milliseconds after resolving, preventing
    /// alert flapping when noisy metrics oscillate across the threshold.
    pub cooldown_ms: u64,
}

impl AlertRule {
    /// Validates that `id` and `metric_name` are non-blank and `threshold` is finite.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_INVALID_ALERT_RULE`] if any rule field is invalid.
    pub fn validate(&self) -> Result<()> {
        if self.id.trim().is_empty() {
            return Err(ForgeError::new(
                ERR_INVALID_ALERT_RULE,
                "alert rule id must not be empty",
            ));
        }
        if self.metric_name.trim().is_empty() {
            return Err(ForgeError::new(
                ERR_INVALID_ALERT_RULE,
                format!("alert rule `{}` metric_name must not be empty", self.id),
            ));
        }
        if !self.threshold.is_finite() {
            return Err(ForgeError::new(
                ERR_INVALID_ALERT_RULE,
                format!("alert rule `{}` threshold must be finite", self.id),
            ));
        }
        Ok(())
    }
}

/// Lifecycle state of an alert rule inside [`AlertRuleEngine`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AlertState {
    /// Threshold condition is not breached and no cooldown is active.
    Inactive,
    /// Threshold condition has been continuously breached since `pending_since_ms`,
    /// awaiting `for_duration_ms` before firing.
    Pending {
        /// Virtual timestamp (ms) when the continuous breach started.
        pending_since_ms: u64,
    },
    /// Alert is actively firing after satisfying `for_duration_ms`.
    Firing {
        /// Virtual timestamp (ms) when the alert transitioned to firing.
        firing_since_ms: u64,
    },
    /// Alert resolved at `resolved_at_ms` and suppresses re-arming until `cooldown_until_ms`.
    Resolved {
        /// Virtual timestamp (ms) when the alert resolved.
        resolved_at_ms: u64,
        /// Virtual timestamp (ms) at which cooldown expires and the rule can re-arm.
        cooldown_until_ms: u64,
    },
}

/// Transition kind of an emitted [`AlertEvent`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AlertEventKind {
    /// Rule transitioned into [`AlertState::Firing`].
    Firing,
    /// Rule transitioned from [`AlertState::Firing`] into [`AlertState::Resolved`].
    Resolved,
}

/// Deterministic alert state-transition event emitted by [`AlertRuleEngine::evaluate`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AlertEvent {
    /// Identifier of the rule that emitted this event.
    pub rule_id: String,
    /// Metric name that triggered the transition.
    pub metric_name: String,
    /// Configured severity of the rule.
    pub severity: AlertSeverity,
    /// Whether the alert entered `Firing` or `Resolved`.
    pub kind: AlertEventKind,
    /// Metric value observed at the transition.
    pub observed_value: f64,
    /// Configured threshold of the rule.
    pub threshold: f64,
    /// Virtual timestamp (ms) at which the transition occurred.
    pub timestamp_ms: u64,
}

#[derive(Debug, Clone)]
struct RuleSlot {
    rule: AlertRule,
    state: AlertState,
}

/// Deterministic virtual-clock alert evaluation engine with hysteresis and cooldown.
#[derive(Debug, Clone, Default)]
pub struct AlertRuleEngine {
    rules: BTreeMap<String, RuleSlot>,
    events_emitted: u64,
}

impl AlertRuleEngine {
    /// Creates an empty [`AlertRuleEngine`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a validated [`AlertRule`] starting in [`AlertState::Inactive`].
    ///
    /// # Errors
    ///
    /// Returns [`ERR_INVALID_ALERT_RULE`] if `rule` fails validation or another rule
    /// with the same `rule.id` is already registered.
    pub fn add_rule(&mut self, rule: AlertRule) -> Result<()> {
        rule.validate()?;
        if self.rules.contains_key(&rule.id) {
            return Err(ForgeError::new(
                ERR_INVALID_ALERT_RULE,
                format!("duplicate alert rule id `{}`", rule.id),
            ));
        }
        let id = rule.id.clone();
        self.rules.insert(
            id,
            RuleSlot {
                rule,
                state: AlertState::Inactive,
            },
        );
        Ok(())
    }

    /// Removes the rule identified by `rule_id`, returning `true` if it existed.
    pub fn remove_rule(&mut self, rule_id: &str) -> bool {
        self.rules.remove(rule_id).is_some()
    }

    /// Returns the number of registered rules.
    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }

    /// Looks up a registered [`AlertRule`] by `rule_id`.
    pub fn rule(&self, rule_id: &str) -> Option<&AlertRule> {
        self.rules.get(rule_id).map(|slot| &slot.rule)
    }

    /// Returns the current [`AlertState`] for `rule_id`, if registered.
    pub fn state(&self, rule_id: &str) -> Option<AlertState> {
        self.rules.get(rule_id).map(|slot| slot.state)
    }

    /// Returns all currently firing rules in deterministic rule-ID order.
    pub fn firing_rules(&self) -> Vec<&AlertRule> {
        self.rules
            .values()
            .filter(|slot| matches!(slot.state, AlertState::Firing { .. }))
            .map(|slot| &slot.rule)
            .collect()
    }

    /// Returns the total number of [`AlertEvent`]s emitted by this engine.
    pub const fn events_emitted(&self) -> u64 {
        self.events_emitted
    }

    /// Evaluates a single metric observation `(metric_name, value)` at virtual timestamp
    /// `now_ms`, advancing matching rules deterministically and returning all emitted
    /// [`AlertEvent`]s in sorted rule-ID order.
    pub fn evaluate(&mut self, metric_name: &str, value: f64, now_ms: u64) -> Vec<AlertEvent> {
        let mut emitted = Vec::new();
        for slot in self.rules.values_mut() {
            if slot.rule.metric_name != metric_name {
                continue;
            }
            if let Some(event) = step_rule_slot(slot, value, now_ms) {
                self.events_emitted = self.events_emitted.saturating_add(1);
                emitted.push(event);
            }
        }
        emitted
    }

    /// Evaluates multiple `(metric_name, value)` samples at virtual timestamp `now_ms`,
    /// concatenating emitted [`AlertEvent`]s in evaluation order.
    pub fn evaluate_batch(&mut self, samples: &[(&str, f64)], now_ms: u64) -> Vec<AlertEvent> {
        let mut emitted = Vec::new();
        for &(metric_name, value) in samples {
            emitted.extend(self.evaluate(metric_name, value, now_ms));
        }
        emitted
    }
}

fn step_rule_slot(slot: &mut RuleSlot, value: f64, now_ms: u64) -> Option<AlertEvent> {
    let breached = slot.rule.comparator.evaluate(value, slot.rule.threshold);

    match slot.state {
        AlertState::Inactive => {
            if !breached {
                return None;
            }
            if slot.rule.for_duration_ms == 0 {
                slot.state = AlertState::Firing {
                    firing_since_ms: now_ms,
                };
                return Some(make_event(
                    &slot.rule,
                    AlertEventKind::Firing,
                    value,
                    now_ms,
                ));
            }
            slot.state = AlertState::Pending {
                pending_since_ms: now_ms,
            };
            None
        }
        AlertState::Pending { pending_since_ms } => {
            if !breached {
                slot.state = AlertState::Inactive;
                return None;
            }
            if now_ms.saturating_sub(pending_since_ms) >= slot.rule.for_duration_ms {
                slot.state = AlertState::Firing {
                    firing_since_ms: now_ms,
                };
                return Some(make_event(
                    &slot.rule,
                    AlertEventKind::Firing,
                    value,
                    now_ms,
                ));
            }
            None
        }
        AlertState::Firing { .. } => {
            if breached {
                return None;
            }
            let cooldown_until_ms = now_ms.saturating_add(slot.rule.cooldown_ms);
            slot.state = AlertState::Resolved {
                resolved_at_ms: now_ms,
                cooldown_until_ms,
            };
            Some(make_event(
                &slot.rule,
                AlertEventKind::Resolved,
                value,
                now_ms,
            ))
        }
        AlertState::Resolved {
            cooldown_until_ms, ..
        } => {
            if now_ms < cooldown_until_ms {
                // Cooldown active: suppress flapping regardless of transient re-breaches.
                return None;
            }
            if !breached {
                slot.state = AlertState::Inactive;
                return None;
            }
            if slot.rule.for_duration_ms == 0 {
                slot.state = AlertState::Firing {
                    firing_since_ms: now_ms,
                };
                return Some(make_event(
                    &slot.rule,
                    AlertEventKind::Firing,
                    value,
                    now_ms,
                ));
            }
            slot.state = AlertState::Pending {
                pending_since_ms: now_ms,
            };
            None
        }
    }
}

fn make_event(
    rule: &AlertRule,
    kind: AlertEventKind,
    observed_value: f64,
    timestamp_ms: u64,
) -> AlertEvent {
    AlertEvent {
        rule_id: rule.id.clone(),
        metric_name: rule.metric_name.clone(),
        severity: rule.severity,
        kind,
        observed_value,
        threshold: rule.threshold,
        timestamp_ms,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn comparators_evaluate_all_operators_and_reject_nan() {
        assert!(Comparator::Gt.evaluate(5.1, 5.0));
        assert!(!Comparator::Gt.evaluate(5.0, 5.0));
        assert!(Comparator::Ge.evaluate(5.0, 5.0));
        assert!(Comparator::Lt.evaluate(4.9, 5.0));
        assert!(!Comparator::Lt.evaluate(5.0, 5.0));
        assert!(Comparator::Le.evaluate(5.0, 5.0));
        assert!(!Comparator::Gt.evaluate(f64::NAN, 5.0));
        assert!(!Comparator::Lt.evaluate(f64::INFINITY, 5.0));
    }

    #[test]
    fn state_machine_transitions_and_cooldown_prevent_flapping() -> Result<()> {
        let mut engine = AlertRuleEngine::new();
        engine.add_rule(AlertRule {
            id: "cpu-high".to_owned(),
            metric_name: "cpu_pct".to_owned(),
            comparator: Comparator::Ge,
            threshold: 90.0,
            for_duration_ms: 5_000,
            severity: AlertSeverity::Critical,
            cooldown_ms: 10_000,
        })?;

        assert_eq!(engine.state("cpu-high"), Some(AlertState::Inactive));
        assert_eq!(engine.evaluate("cpu_pct", 92.0, 1_000), Vec::new());
        assert_eq!(
            engine.state("cpu-high"),
            Some(AlertState::Pending {
                pending_since_ms: 1_000
            })
        );

        // Still pending before 5_000 ms elapses.
        assert_eq!(engine.evaluate("cpu_pct", 95.0, 5_999), Vec::new());

        // Fires at t = 6_000 ms.
        let events = engine.evaluate("cpu_pct", 96.0, 6_000);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].kind, AlertEventKind::Firing);
        assert_eq!(
            engine.state("cpu-high"),
            Some(AlertState::Firing {
                firing_since_ms: 6_000
            })
        );

        // Resolves at t = 12_000 ms, entering cooldown until 22_000 ms.
        let resolved = engine.evaluate("cpu_pct", 40.0, 12_000);
        assert_eq!(resolved.len(), 1);
        assert_eq!(resolved[0].kind, AlertEventKind::Resolved);
        assert_eq!(
            engine.state("cpu-high"),
            Some(AlertState::Resolved {
                resolved_at_ms: 12_000,
                cooldown_until_ms: 22_000,
            })
        );

        // Flapping spikes during cooldown are ignored.
        assert_eq!(engine.evaluate("cpu_pct", 99.0, 15_000), Vec::new());
        assert_eq!(engine.evaluate("cpu_pct", 99.0, 21_999), Vec::new());
        assert!(matches!(
            engine.state("cpu-high"),
            Some(AlertState::Resolved { .. })
        ));

        // Once cooldown expires with healthy reading, transitions back to Inactive.
        assert_eq!(engine.evaluate("cpu_pct", 30.0, 22_000), Vec::new());
        assert_eq!(engine.state("cpu-high"), Some(AlertState::Inactive));
        Ok(())
    }
}
