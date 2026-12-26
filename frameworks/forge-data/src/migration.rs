//! Idempotent, checksum-verified schema migration runner.

use forge_foundation::{ForgeError, Result};
use forge_security::{ct_eq_bytes, sha256_hex};
use serde::{Deserialize, Serialize};

use crate::identifier::Identifier;
use crate::query::ParamValue;
use crate::store::{ColumnDef, ColumnType, InMemoryDataStore, InMemoryTx, Row, TableSchema};
use crate::{ERR_DATA_MIGRATION_CHECKSUM_MISMATCH, ERR_DATA_MIGRATION_INVALID};

/// Internal table name used by [`MigrationRunner`] to track applied migrations.
pub const MIGRATIONS_TABLE: &str = "_forge_migrations";

/// A single ordered, checksummed schema migration step.
pub struct Migration {
    /// Strictly positive, monotonically increasing migration version number.
    pub version: u64,
    /// Human-readable migration name.
    pub name: &'static str,
    /// SHA-256 hex checksum computed via [`forge_security::sha256_hex`].
    pub checksum: String,
    /// Transactional migration body executed against an [`InMemoryTx`].
    pub apply: fn(&mut InMemoryTx<'_>) -> Result<()>,
}

impl Migration {
    /// Creates a [`Migration`] whose [`Self::checksum`] is computed via
    /// [`forge_security::sha256_hex`] from `version`, `name`, and `definition`.
    pub fn new(
        version: u64,
        name: &'static str,
        definition: &str,
        apply: fn(&mut InMemoryTx<'_>) -> Result<()>,
    ) -> Self {
        let canonical = format!("{version}:{name}:{definition}");
        let checksum = sha256_hex(canonical.as_bytes());
        Self {
            version,
            name,
            checksum,
            apply,
        }
    }

    /// Creates a [`Migration`] with a caller-supplied checksum string (primarily
    /// useful for migration verification or tampering tests).
    pub fn with_checksum(
        version: u64,
        name: &'static str,
        checksum: impl Into<String>,
        apply: fn(&mut InMemoryTx<'_>) -> Result<()>,
    ) -> Self {
        Self {
            version,
            name,
            checksum: checksum.into(),
            apply,
        }
    }
}

impl core::fmt::Debug for Migration {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Migration")
            .field("version", &self.version)
            .field("name", &self.name)
            .field("checksum", &self.checksum)
            .finish_non_exhaustive()
    }
}

/// Summary returned by [`MigrationRunner::run`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrationReport {
    /// Versions newly applied during this run, in execution order.
    pub applied: Vec<u64>,
    /// Versions already present in `_forge_migrations` with matching checksums.
    pub skipped: Vec<u64>,
    /// Total number of migrations recorded in `_forge_migrations` after this run.
    pub total_applied_in_store: usize,
}

/// Ordered, idempotent schema migration runner backed by `_forge_migrations`.
///
/// Running [`MigrationRunner::run`] executes all pending migrations inside a single
/// [`InMemoryTx`]:
///
/// - Creates `_forge_migrations` if it does not yet exist.
/// - Verifies that every already-applied version's stored SHA-256 checksum matches
///   the registered [`Migration::checksum`] using constant-time comparison; any
///   tampering fails with [`ERR_DATA_MIGRATION_CHECKSUM_MISMATCH`].
/// - Skips already-applied versions idempotently on repeated runs.
/// - Applies pending migrations in ascending version order and records each in
///   `_forge_migrations`.
/// - If any migration fails mid-sequence, the transaction drops without committing
///   and rolls back cleanly with zero partial writes.
#[derive(Debug)]
pub struct MigrationRunner {
    migrations: Vec<Migration>,
}

impl MigrationRunner {
    /// Validates and creates a [`MigrationRunner`] from strictly ascending migrations.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_MIGRATION_INVALID`] if any migration has `version == 0`,
    /// if `version` exceeds `i64::MAX`, or if versions are duplicated or not in
    /// strictly ascending order.
    pub fn new(migrations: Vec<Migration>) -> Result<Self> {
        let mut prev_version: Option<u64> = None;
        for m in &migrations {
            if m.version == 0 {
                return Err(ForgeError::new(
                    ERR_DATA_MIGRATION_INVALID,
                    "migration version must be greater than zero",
                )
                .with_context(m.name));
            }
            if i64::try_from(m.version).is_err() {
                return Err(ForgeError::new(
                    ERR_DATA_MIGRATION_INVALID,
                    "migration version exceeds supported 64-bit signed range",
                )
                .with_context(m.name));
            }
            if let Some(prev) = prev_version
                && m.version <= prev
            {
                return Err(ForgeError::new(
                    ERR_DATA_MIGRATION_INVALID,
                    "migrations must be supplied in strictly ascending version order without duplicates",
                )
                .with_context(format!("version {} after {}", m.version, prev)));
            }
            prev_version = Some(m.version);
        }

        Ok(Self { migrations })
    }

    /// Executes all pending migrations atomically against `store`.
    ///
    /// # Errors
    ///
    /// Returns:
    /// - [`ERR_DATA_MIGRATION_CHECKSUM_MISMATCH`] if an already-applied version's
    ///   checksum differs from the registered migration.
    /// - Any error returned by a migration's `apply` function (after rolling back
    ///   all uncommitted mutations cleanly via transaction `Drop`).
    /// - Store or transaction errors from [`InMemoryDataStore`].
    pub fn run(&self, store: &InMemoryDataStore) -> Result<MigrationReport> {
        let table = Identifier::new(MIGRATIONS_TABLE)?;
        let version_col = Identifier::new("version")?;
        let name_col = Identifier::new("name")?;
        let checksum_col = Identifier::new("checksum")?;

        let mut tx = store.begin_transaction()?;

        if !tx.has_table(&table) {
            let schema = TableSchema::new(
                table.clone(),
                vec![
                    ColumnDef::new(version_col.clone(), ColumnType::I64),
                    ColumnDef::new(name_col.clone(), ColumnType::Text),
                    ColumnDef::new(checksum_col.clone(), ColumnType::Text),
                ],
            )?;
            tx.create_table(schema)?;
        }

        let mut applied = Vec::new();
        let mut skipped = Vec::new();

        for migration in &self.migrations {
            let version_i64 = i64::try_from(migration.version).map_err(|_| {
                ForgeError::new(
                    ERR_DATA_MIGRATION_INVALID,
                    "migration version exceeds supported 64-bit signed range",
                )
            })?;

            let existing = tx.query_eq(&table, &version_col, &ParamValue::I64(version_i64))?;
            if let Some(record) = existing.first() {
                let stored_checksum = match record.get(&checksum_col) {
                    Some(ParamValue::Text(text)) => text.as_str(),
                    _ => "",
                };
                if !ct_eq_bytes(stored_checksum.as_bytes(), migration.checksum.as_bytes()) {
                    return Err(ForgeError::new(
                        ERR_DATA_MIGRATION_CHECKSUM_MISMATCH,
                        format!(
                            "checksum mismatch for already-applied migration v{} ({})",
                            migration.version, migration.name
                        ),
                    )
                    .with_context(format!(
                        "stored={stored_checksum}, expected={}",
                        migration.checksum
                    )));
                }
                skipped.push(migration.version);
                continue;
            }

            (migration.apply)(&mut tx)?;

            let record = Row::new()
                .with_column(version_col.clone(), version_i64)
                .with_column(name_col.clone(), migration.name)
                .with_column(checksum_col.clone(), migration.checksum.clone());
            tx.insert_row(&table, record)?;
            applied.push(migration.version);
        }

        let total_applied_in_store = tx.count(&table)?;
        tx.commit()?;

        Ok(MigrationReport {
            applied,
            skipped,
            total_applied_in_store,
        })
    }
}

#[cfg(test)]
mod tests {
    use forge_foundation::ErrorCode;

    use super::*;

    fn m1_create_users(tx: &mut InMemoryTx<'_>) -> Result<()> {
        let schema = TableSchema::new(
            Identifier::new("users")?,
            vec![
                ColumnDef::new(Identifier::new("id")?, ColumnType::I64),
                ColumnDef::new(Identifier::new("email")?, ColumnType::Text),
            ],
        )?;
        tx.create_table(schema)
    }

    fn m2_seed_admin(tx: &mut InMemoryTx<'_>) -> Result<()> {
        tx.insert_row(
            &Identifier::new("users")?,
            Row::new()
                .with_column(Identifier::new("id")?, 1_i64)
                .with_column(Identifier::new("email")?, "admin@forge.local"),
        )
    }

    fn m3_failing_after_partial_write(tx: &mut InMemoryTx<'_>) -> Result<()> {
        // Perform a real mutation before failing to prove rollback clears partial writes!
        tx.insert_row(
            &Identifier::new("users")?,
            Row::new()
                .with_column(Identifier::new("id")?, 99_i64)
                .with_column(Identifier::new("email")?, "partial@forge.local"),
        )?;
        Err(ForgeError::new(
            ErrorCode::INVALID_CONTRACT,
            "simulated mid-migration failure",
        ))
    }

    #[test]
    fn migrations_apply_in_order_and_are_idempotent_on_repeated_runs() -> Result<()> {
        let store = InMemoryDataStore::new();
        let runner = MigrationRunner::new(vec![
            Migration::new(
                1,
                "create_users",
                "CREATE TABLE users (id, email)",
                m1_create_users,
            ),
            Migration::new(
                2,
                "seed_admin",
                "INSERT INTO users VALUES (1, admin)",
                m2_seed_admin,
            ),
        ])?;

        let first = runner.run(&store)?;
        assert_eq!(first.applied, vec![1, 2]);
        assert_eq!(first.skipped, Vec::<u64>::new());
        assert_eq!(first.total_applied_in_store, 2);

        let users = Identifier::new("users")?;
        assert_eq!(store.count(&users)?, 1);

        // Second run skips both migrations idempotently and does not duplicate seed rows.
        let second = runner.run(&store)?;
        assert_eq!(second.applied, Vec::<u64>::new());
        assert_eq!(second.skipped, vec![1, 2]);
        assert_eq!(second.total_applied_in_store, 2);
        assert_eq!(store.count(&users)?, 1);

        // Verify `_forge_migrations` records exact SHA-256 hex checksums.
        let mig_table = Identifier::new(MIGRATIONS_TABLE)?;
        assert_eq!(store.count(&mig_table)?, 2);
        let rows = store.all_rows(&mig_table)?;
        let expected_v1_checksum = sha256_hex(b"1:create_users:CREATE TABLE users (id, email)");
        assert_eq!(
            rows[0].get_by_name("checksum"),
            Some(&ParamValue::Text(expected_v1_checksum))
        );
        Ok(())
    }

    #[test]
    fn detects_checksum_tampering_on_already_applied_migration() -> Result<()> {
        let store = InMemoryDataStore::new();
        let initial_runner = MigrationRunner::new(vec![Migration::new(
            1,
            "create_users",
            "CREATE TABLE users (id, email)",
            m1_create_users,
        )])?;
        initial_runner.run(&store)?;

        // Re-running with a tampered migration definition for v1 must fail cleanly.
        let tampered_runner = MigrationRunner::new(vec![
            Migration::new(
                1,
                "create_users",
                "CREATE TABLE users (id, email, tampered_col)",
                m1_create_users,
            ),
            Migration::new(2, "seed_admin", "INSERT INTO users", m2_seed_admin),
        ])?;

        let err = tampered_runner.run(&store);
        assert!(matches!(
            err,
            Err(e) if e.code() == ERR_DATA_MIGRATION_CHECKSUM_MISMATCH
        ));
        // v2 must NOT have been applied.
        assert_eq!(store.count(&Identifier::new("users")?)?, 0);
        assert_eq!(store.count(&Identifier::new(MIGRATIONS_TABLE)?)?, 1);
        Ok(())
    }

    #[test]
    fn mid_sequence_migration_failure_rolls_back_cleanly() -> Result<()> {
        let store = InMemoryDataStore::new();

        // First commit v1 + v2.
        let baseline = MigrationRunner::new(vec![
            Migration::new(1, "create_users", "CREATE TABLE users", m1_create_users),
            Migration::new(2, "seed_admin", "INSERT admin", m2_seed_admin),
        ])?;
        baseline.run(&store)?;
        assert_eq!(store.count(&Identifier::new("users")?)?, 1);

        // Now run with a failing v3 that performs a partial insert before erroring.
        let with_failing_v3 = MigrationRunner::new(vec![
            Migration::new(1, "create_users", "CREATE TABLE users", m1_create_users),
            Migration::new(2, "seed_admin", "INSERT admin", m2_seed_admin),
            Migration::new(
                3,
                "broken_migration",
                "BROKEN STEP",
                m3_failing_after_partial_write,
            ),
        ])?;

        let err = with_failing_v3.run(&store);
        assert!(err.is_err());

        // Partial write from v3 MUST be completely rolled back; v1 & v2 remain intact.
        assert_eq!(store.count(&Identifier::new("users")?)?, 1);
        assert_eq!(store.count(&Identifier::new(MIGRATIONS_TABLE)?)?, 2);
        assert_eq!(store.drop_rollback_count(), 1);
        Ok(())
    }

    #[test]
    fn fresh_store_mid_sequence_failure_leaves_zero_tables() -> Result<()> {
        let store = InMemoryDataStore::new();
        let runner = MigrationRunner::new(vec![
            Migration::new(1, "create_users", "CREATE TABLE users", m1_create_users),
            Migration::new(2, "broken_step", "BROKEN", m3_failing_after_partial_write),
        ])?;

        assert!(runner.run(&store).is_err());
        assert!(!store.has_table(&Identifier::new("users")?)?);
        assert!(!store.has_table(&Identifier::new(MIGRATIONS_TABLE)?)?);
        assert_eq!(store.drop_rollback_count(), 1);
        Ok(())
    }

    #[test]
    fn rejects_zero_duplicate_or_unsorted_migration_versions() {
        let zero = MigrationRunner::new(vec![Migration::new(0, "bad", "sql", m1_create_users)]);
        assert!(matches!(
            zero,
            Err(e) if e.code() == ERR_DATA_MIGRATION_INVALID
        ));

        let dup = MigrationRunner::new(vec![
            Migration::new(1, "a", "sql1", m1_create_users),
            Migration::new(1, "b", "sql2", m2_seed_admin),
        ]);
        assert!(matches!(
            dup,
            Err(e) if e.code() == ERR_DATA_MIGRATION_INVALID
        ));

        let unsorted = MigrationRunner::new(vec![
            Migration::new(2, "b", "sql2", m2_seed_admin),
            Migration::new(1, "a", "sql1", m1_create_users),
        ]);
        assert!(matches!(
            unsorted,
            Err(e) if e.code() == ERR_DATA_MIGRATION_INVALID
        ));
    }
}
