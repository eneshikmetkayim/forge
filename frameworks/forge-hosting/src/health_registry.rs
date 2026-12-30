//! Structured liveness and readiness health probe registry ([`HealthRegistry`])
//! with deterministic RFC 8259 JSON serialization.
//!
//! Probes are stored in a `BTreeMap` keyed by name so evaluation order and
//! [`HealthReport::to_json`] output are 100% deterministic across runs without
//! introducing external serialization dependencies.

use core::fmt::{self, Write as _};
use std::collections::BTreeMap;
use std::sync::{Arc, PoisonError, RwLock};

use forge_foundation::{ForgeError, Result};

use crate::ERR_HEALTH_INVALID_PROBE;

/// Health status reported by an individual probe or aggregated across a
/// [`HealthReport`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HealthStatus {
    /// Component or service is fully operational.
    Healthy,
    /// Component or service is operational with reduced capacity or warnings.
    Degraded,
    /// Component or service has failed and cannot serve traffic safely.
    Unhealthy,
}

impl HealthStatus {
    /// Returns the canonical lowercase JSON status string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Healthy => "healthy",
            Self::Degraded => "degraded",
            Self::Unhealthy => "unhealthy",
        }
    }

    /// Combines two [`HealthStatus`] values, returning the more severe status
    /// (`Unhealthy > Degraded > Healthy`).
    #[must_use]
    pub const fn combine(self, other: Self) -> Self {
        match (self, other) {
            (Self::Unhealthy, _) | (_, Self::Unhealthy) => Self::Unhealthy,
            (Self::Degraded, _) | (_, Self::Degraded) => Self::Degraded,
            (Self::Healthy, Self::Healthy) => Self::Healthy,
        }
    }
}

impl fmt::Display for HealthStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Classification of a registered health probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProbeKind {
    /// Indicates whether the host process is alive and not deadlocked.
    Liveness,
    /// Indicates whether the host is ready to accept external traffic.
    Readiness,
}

impl ProbeKind {
    /// Returns the canonical lowercase JSON probe kind string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Liveness => "liveness",
            Self::Readiness => "readiness",
        }
    }
}

impl fmt::Display for ProbeKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Result returned by a single [`HealthProbe::check`] invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeOutcome {
    /// Observed [`HealthStatus`] of the probe.
    pub status: HealthStatus,
    /// Optional human-readable diagnostic detail.
    pub detail: Option<String>,
}

impl ProbeOutcome {
    /// Creates a [`HealthStatus::Healthy`] outcome with no detail message.
    pub const fn healthy() -> Self {
        Self {
            status: HealthStatus::Healthy,
            detail: None,
        }
    }

    /// Creates a [`HealthStatus::Healthy`] outcome with a diagnostic message.
    pub fn healthy_with_detail(detail: impl Into<String>) -> Self {
        Self {
            status: HealthStatus::Healthy,
            detail: Some(detail.into()),
        }
    }

    /// Creates a [`HealthStatus::Degraded`] outcome with a diagnostic message.
    pub fn degraded(detail: impl Into<String>) -> Self {
        Self {
            status: HealthStatus::Degraded,
            detail: Some(detail.into()),
        }
    }

    /// Creates a [`HealthStatus::Unhealthy`] outcome with a diagnostic message.
    pub fn unhealthy(detail: impl Into<String>) -> Self {
        Self {
            status: HealthStatus::Unhealthy,
            detail: Some(detail.into()),
        }
    }
}

/// Object-safe health probe evaluated by [`HealthRegistry`].
pub trait HealthProbe: Send + Sync + 'static {
    /// Evaluates the probe and returns its [`ProbeOutcome`].
    fn check(&self) -> ProbeOutcome;
}

struct FnHealthProbe<F>(F);

impl<F> HealthProbe for FnHealthProbe<F>
where
    F: Fn() -> ProbeOutcome + Send + Sync + 'static,
{
    fn check(&self) -> ProbeOutcome {
        (self.0)()
    }
}

/// Evaluated status entry for a single named probe in a [`HealthReport`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HealthCheckEntry {
    /// Unique probe name.
    pub name: String,
    /// Probe classification (`Liveness` or `Readiness`).
    pub kind: ProbeKind,
    /// Observed status.
    pub status: HealthStatus,
    /// Optional diagnostic detail string.
    pub detail: Option<String>,
}

/// Aggregated health report produced by [`HealthRegistry::evaluate`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HealthReport {
    /// Worst-case aggregated status across all evaluated checks (`Healthy` if empty).
    pub overall: HealthStatus,
    /// Evaluated check entries sorted deterministically by probe name.
    pub checks: Vec<HealthCheckEntry>,
}

impl HealthReport {
    /// Serializes this [`HealthReport`] to deterministic, compact RFC 8259 JSON.
    ///
    /// Field order is strictly fixed (`overall`, `checks`; per entry: `name`,
    /// `kind`, `status`, `detail`) and all string values are escaped per
    /// RFC 8259 §7.
    pub fn to_json(&self) -> String {
        let mut out = String::with_capacity(64 + self.checks.len() * 64);
        out.push_str("{\"overall\":");
        push_json_string(&mut out, self.overall.as_str());
        out.push_str(",\"checks\":[");

        for (idx, entry) in self.checks.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            out.push_str("{\"name\":");
            push_json_string(&mut out, &entry.name);
            out.push_str(",\"kind\":");
            push_json_string(&mut out, entry.kind.as_str());
            out.push_str(",\"status\":");
            push_json_string(&mut out, entry.status.as_str());
            out.push_str(",\"detail\":");
            match &entry.detail {
                Some(detail) => push_json_string(&mut out, detail),
                None => out.push_str("null"),
            }
            out.push('}');
        }

        out.push_str("]}");
        out
    }
}

struct RegisteredProbe {
    kind: ProbeKind,
    probe: Arc<dyn HealthProbe>,
}

/// Thread-safe registry of named [`ProbeKind::Liveness`] and
/// [`ProbeKind::Readiness`] health probes.
///
/// Cloning a [`HealthRegistry`] shares the underlying probe map.
#[derive(Clone, Default)]
pub struct HealthRegistry {
    probes: Arc<RwLock<BTreeMap<String, RegisteredProbe>>>,
}

impl HealthRegistry {
    /// Creates an empty [`HealthRegistry`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a named [`HealthProbe`] of the given [`ProbeKind`].
    ///
    /// # Errors
    ///
    /// Returns [`ERR_HEALTH_INVALID_PROBE`] if `name` is empty/whitespace-only
    /// or a probe with the same name is already registered.
    pub fn register(
        &self,
        name: impl Into<String>,
        kind: ProbeKind,
        probe: impl HealthProbe,
    ) -> Result<()> {
        let name = name.into();
        if name.trim().is_empty() {
            return Err(ForgeError::new(
                ERR_HEALTH_INVALID_PROBE,
                "health probe name must not be empty or whitespace-only",
            ));
        }

        let mut guard = self.probes.write().unwrap_or_else(PoisonError::into_inner);
        if guard.contains_key(&name) {
            return Err(ForgeError::new(
                ERR_HEALTH_INVALID_PROBE,
                format!("health probe '{name}' is already registered"),
            )
            .with_context(name));
        }
        guard.insert(
            name,
            RegisteredProbe {
                kind,
                probe: Arc::new(probe),
            },
        );
        Ok(())
    }

    /// Registers a closure-based health probe of the given [`ProbeKind`].
    ///
    /// # Errors
    ///
    /// Returns [`ERR_HEALTH_INVALID_PROBE`] if `name` is empty or duplicated.
    pub fn register_fn<F>(&self, name: impl Into<String>, kind: ProbeKind, check: F) -> Result<()>
    where
        F: Fn() -> ProbeOutcome + Send + Sync + 'static,
    {
        self.register(name, kind, FnHealthProbe(check))
    }

    /// Registers a closure-based [`ProbeKind::Liveness`] probe.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_HEALTH_INVALID_PROBE`] if `name` is empty or duplicated.
    pub fn register_liveness<F>(&self, name: impl Into<String>, check: F) -> Result<()>
    where
        F: Fn() -> ProbeOutcome + Send + Sync + 'static,
    {
        self.register_fn(name, ProbeKind::Liveness, check)
    }

    /// Registers a closure-based [`ProbeKind::Readiness`] probe.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_HEALTH_INVALID_PROBE`] if `name` is empty or duplicated.
    pub fn register_readiness<F>(&self, name: impl Into<String>, check: F) -> Result<()>
    where
        F: Fn() -> ProbeOutcome + Send + Sync + 'static,
    {
        self.register_fn(name, ProbeKind::Readiness, check)
    }

    /// Removes the named probe, returning `true` if it existed.
    pub fn unregister(&self, name: &str) -> bool {
        let mut guard = self.probes.write().unwrap_or_else(PoisonError::into_inner);
        guard.remove(name).is_some()
    }

    /// Returns the total number of registered probes.
    pub fn probe_count(&self) -> usize {
        let guard = self.probes.read().unwrap_or_else(PoisonError::into_inner);
        guard.len()
    }

    /// Evaluates all registered probes in deterministic sorted name order.
    pub fn evaluate(&self) -> HealthReport {
        self.evaluate_filtered(None)
    }

    /// Evaluates only probes matching `kind` in deterministic sorted name order.
    pub fn evaluate_kind(&self, kind: ProbeKind) -> HealthReport {
        self.evaluate_filtered(Some(kind))
    }

    /// Evaluates all [`ProbeKind::Liveness`] probes.
    pub fn evaluate_liveness(&self) -> HealthReport {
        self.evaluate_kind(ProbeKind::Liveness)
    }

    /// Evaluates all [`ProbeKind::Readiness`] probes.
    pub fn evaluate_readiness(&self) -> HealthReport {
        self.evaluate_kind(ProbeKind::Readiness)
    }

    fn evaluate_filtered(&self, filter: Option<ProbeKind>) -> HealthReport {
        // Snapshot Arc handles under read lock so probe execution never holds the registry lock.
        let snapshot: Vec<(String, ProbeKind, Arc<dyn HealthProbe>)> = {
            let guard = self.probes.read().unwrap_or_else(PoisonError::into_inner);
            guard
                .iter()
                .filter(|(_, entry)| filter.is_none_or(|k| entry.kind == k))
                .map(|(name, entry)| (name.clone(), entry.kind, Arc::clone(&entry.probe)))
                .collect()
        };

        let mut overall = HealthStatus::Healthy;
        let mut checks = Vec::with_capacity(snapshot.len());

        for (name, kind, probe) in snapshot {
            let outcome = probe.check();
            overall = overall.combine(outcome.status);
            checks.push(HealthCheckEntry {
                name,
                kind,
                status: outcome.status,
                detail: outcome.detail,
            });
        }

        HealthReport { overall, checks }
    }
}

impl fmt::Debug for HealthRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HealthRegistry")
            .field("probe_count", &self.probe_count())
            .finish()
    }
}

fn push_json_string(out: &mut String, input: &str) {
    out.push('"');
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evaluates_probes_deterministically_and_serializes_rfc8259_json() -> Result<()> {
        let registry = HealthRegistry::new();
        registry.register_readiness("z-database", || {
            ProbeOutcome::degraded("high latency\t\"pool\"")
        })?;
        registry.register_liveness("a-process", ProbeOutcome::healthy)?;

        let report = registry.evaluate();
        assert_eq!(report.overall, HealthStatus::Degraded);
        assert_eq!(report.checks.len(), 2);
        assert_eq!(report.checks[0].name, "a-process");
        assert_eq!(report.checks[1].name, "z-database");

        assert_eq!(
            report.to_json(),
            r#"{"overall":"degraded","checks":[{"name":"a-process","kind":"liveness","status":"healthy","detail":null},{"name":"z-database","kind":"readiness","status":"degraded","detail":"high latency\t\"pool\""}]}"#
        );

        let liveness = registry.evaluate_liveness();
        assert_eq!(liveness.overall, HealthStatus::Healthy);
        assert_eq!(liveness.checks.len(), 1);
        Ok(())
    }

    #[test]
    fn rejects_empty_and_duplicate_probe_names() -> Result<()> {
        let registry = HealthRegistry::new();
        assert!(matches!(
            registry.register_liveness("  ", ProbeOutcome::healthy),
            Err(err) if err.code() == ERR_HEALTH_INVALID_PROBE
        ));
        registry.register_liveness("alive", ProbeOutcome::healthy)?;
        assert!(matches!(
            registry.register_readiness("alive", ProbeOutcome::healthy),
            Err(err) if err.code() == ERR_HEALTH_INVALID_PROBE
        ));
        Ok(())
    }
}
