//! Deterministic database readiness health probe for `forge-data` stores.

use core::fmt;
use std::sync::{Arc, RwLock};
use std::time::Instant;

use forge_foundation::{ForgeError, Result};
use serde::{Deserialize, Serialize};

use crate::ERR_DATA_HEALTH_CHECK_FAILED;
use crate::identifier::Identifier;
use crate::store::{DataStore, InMemoryDataStore, Transaction};

/// Health state reported by [`DatabaseHealthProbe`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DatabaseHealthStatus {
    /// Store is reachable, transactions start cleanly, and required tables exist.
    Healthy,
    /// Store is reachable with non-fatal degradation.
    Degraded,
    /// Store is unreachable, locked/poisoned, or missing required schema tables.
    Unhealthy,
}

impl DatabaseHealthStatus {
    /// Returns `true` when this status is [`Self::Healthy`].
    pub const fn is_healthy(self) -> bool {
        matches!(self, Self::Healthy)
    }

    /// Returns the canonical status label (`"Healthy"`, `"Degraded"`, or `"Unhealthy"`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Healthy => "Healthy",
            Self::Degraded => "Degraded",
            Self::Unhealthy => "Unhealthy",
        }
    }
}

impl fmt::Display for DatabaseHealthStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Structured report emitted by [`DatabaseHealthProbe::check`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DatabaseHealthReport {
    /// Logical identifier of this database probe (for example `"primary-db"`).
    pub name: String,
    /// Observed [`DatabaseHealthStatus`].
    pub status: DatabaseHealthStatus,
    /// Measured probe latency in milliseconds.
    pub latency_ms: u64,
    /// Human-readable diagnostic summary.
    pub detail: String,
}

/// Deterministic readiness probe verifying lightweight transactional
/// connectivity and required table presence against a [`DataStore`].
pub struct DatabaseHealthProbe<S = InMemoryDataStore> {
    name: String,
    store: Arc<S>,
    required_tables: Vec<Identifier>,
    unavailable_reason: Arc<RwLock<Option<String>>>,
}

impl<S> Clone for DatabaseHealthProbe<S> {
    fn clone(&self) -> Self {
        Self {
            name: self.name.clone(),
            store: Arc::clone(&self.store),
            required_tables: self.required_tables.clone(),
            unavailable_reason: Arc::clone(&self.unavailable_reason),
        }
    }
}

impl<S> fmt::Debug for DatabaseHealthProbe<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DatabaseHealthProbe")
            .field("name", &self.name)
            .field("required_tables", &self.required_tables)
            .finish_non_exhaustive()
    }
}

impl<S: DataStore> DatabaseHealthProbe<S> {
    /// Creates a new [`DatabaseHealthProbe`] targeting `store`.
    pub fn new(name: impl Into<String>, store: Arc<S>) -> Self {
        Self {
            name: name.into(),
            store,
            required_tables: Vec::new(),
            unavailable_reason: Arc::new(RwLock::new(None)),
        }
    }

    /// Requires `table` to exist in `store` for this probe to report [`DatabaseHealthStatus::Healthy`].
    #[must_use]
    pub fn with_required_table(mut self, table: Identifier) -> Self {
        self.required_tables.push(table);
        self
    }

    /// Requires all tables in `tables` to exist in `store` for this probe to report healthy.
    #[must_use]
    pub fn with_required_tables(mut self, tables: impl IntoIterator<Item = Identifier>) -> Self {
        self.required_tables.extend(tables);
        self
    }

    /// Returns the probe's logical name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Marks the probed database deterministically unavailable with `reason`
    /// (for maintenance mode or deterministic outage testing).
    pub fn mark_unavailable(&self, reason: impl Into<String>) {
        if let Ok(mut guard) = self.unavailable_reason.write() {
            *guard = Some(reason.into());
        }
    }

    /// Clears any manual unavailability override so live store checks resume.
    pub fn mark_available(&self) {
        if let Ok(mut guard) = self.unavailable_reason.write() {
            *guard = None;
        }
    }

    /// Executes a lightweight readiness check against the underlying [`DataStore`].
    pub fn check(&self) -> DatabaseHealthReport {
        let started = Instant::now();

        if let Ok(guard) = self.unavailable_reason.read()
            && let Some(reason) = guard.as_ref()
        {
            return DatabaseHealthReport {
                name: self.name.clone(),
                status: DatabaseHealthStatus::Unhealthy,
                latency_ms: elapsed_ms(started),
                detail: reason.clone(),
            };
        }

        let tx = match self.store.begin_transaction() {
            Ok(tx) => tx,
            Err(err) => {
                return DatabaseHealthReport {
                    name: self.name.clone(),
                    status: DatabaseHealthStatus::Unhealthy,
                    latency_ms: elapsed_ms(started),
                    detail: format!("failed to begin readiness check transaction: {err}"),
                };
            }
        };

        let mut total_rows = 0_usize;
        for table in &self.required_tables {
            if !tx.has_table(table) {
                let _ = tx.rollback();
                return DatabaseHealthReport {
                    name: self.name.clone(),
                    status: DatabaseHealthStatus::Unhealthy,
                    latency_ms: elapsed_ms(started),
                    detail: format!("required table '{table}' is missing"),
                };
            }
            match tx.count(table) {
                Ok(count) => total_rows = total_rows.saturating_add(count),
                Err(err) => {
                    let _ = tx.rollback();
                    return DatabaseHealthReport {
                        name: self.name.clone(),
                        status: DatabaseHealthStatus::Unhealthy,
                        latency_ms: elapsed_ms(started),
                        detail: format!("failed to inspect table '{table}': {err}"),
                    };
                }
            }
        }

        if let Err(err) = tx.rollback() {
            return DatabaseHealthReport {
                name: self.name.clone(),
                status: DatabaseHealthStatus::Unhealthy,
                latency_ms: elapsed_ms(started),
                detail: format!("readiness check transaction rollback failed: {err}"),
            };
        }

        let detail = if self.required_tables.is_empty() {
            String::from("database connection healthy")
        } else {
            format!(
                "verified {} required table(s) ({total_rows} total rows)",
                self.required_tables.len()
            )
        };

        DatabaseHealthReport {
            name: self.name.clone(),
            status: DatabaseHealthStatus::Healthy,
            latency_ms: elapsed_ms(started),
            detail,
        }
    }

    /// Executes [`Self::check`] and returns `Err(ERR_DATA_HEALTH_CHECK_FAILED)`
    /// if the store reports [`DatabaseHealthStatus::Unhealthy`].
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_HEALTH_CHECK_FAILED`] when the probe status is [`DatabaseHealthStatus::Unhealthy`].
    pub fn check_result(&self) -> Result<DatabaseHealthReport> {
        let report = self.check();
        if report.status == DatabaseHealthStatus::Unhealthy {
            return Err(ForgeError::new(ERR_DATA_HEALTH_CHECK_FAILED, report.detail)
                .with_context(self.name.clone()));
        }
        Ok(report)
    }
}

fn elapsed_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use crate::store::{ColumnDef, ColumnType, TableSchema};

    use super::*;

    #[test]
    fn database_health_probe_verifies_required_tables_and_outage_toggle() -> Result<()> {
        let store = Arc::new(InMemoryDataStore::new());
        let orders = Identifier::new("orders")?;
        let probe = DatabaseHealthProbe::new("primary-db", Arc::clone(&store))
            .with_required_table(orders.clone());

        // Missing required table -> Unhealthy
        let missing = probe.check();
        assert_eq!(missing.status, DatabaseHealthStatus::Unhealthy);
        assert!(missing.detail.contains("orders"));
        assert!(matches!(
            probe.check_result(),
            Err(e) if e.code() == ERR_DATA_HEALTH_CHECK_FAILED
        ));

        // Create required table -> Healthy
        store.create_table(TableSchema::new(
            orders,
            vec![ColumnDef::new(Identifier::new("id")?, ColumnType::I64)],
        )?)?;
        let ok = probe.check_result()?;
        assert_eq!(ok.status, DatabaseHealthStatus::Healthy);
        assert_eq!(store.drop_rollback_count(), 0);

        // Manual outage toggle -> Unhealthy -> recover -> Healthy
        probe.mark_unavailable("maintenance window");
        let outage = probe.check();
        assert_eq!(outage.status, DatabaseHealthStatus::Unhealthy);
        assert_eq!(outage.detail, "maintenance window");

        probe.mark_available();
        assert!(probe.check().status.is_healthy());
        Ok(())
    }
}
