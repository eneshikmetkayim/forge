//! Idempotent, transactional, checksum-verified schema migration runner.
//!
//! Supports both:
//! - Crash-safe WAL-durable [`EmbeddedDatabase`] schema migrations persisted in
//!   [`SCHEMA_MIGRATIONS_TABLE`] (`_forge_schema_migrations`) with deterministic
//!   IEEE CRC32 checksums, declarative [`MigrationAction`]s or transactional
//!   [`EmbeddedTx`] closures, drift/tampering detection, and [`MigrationRunner::status`].
//! - Legacy [`InMemoryDataStore`] migrations persisted in [`MIGRATIONS_TABLE`]
//!   (`_forge_migrations`) with SHA-256 checksums for full backward compatibility.

use std::collections::BTreeMap;

use forge_foundation::{ForgeError, Result};
use forge_security::{ct_eq_bytes, sha256_hex};
use serde::{Deserialize, Serialize};

use crate::ddl::{ColumnDef as DdlColumnDef, ColumnType as DdlColumnType};
use crate::embedded::{CreateTableSpec, EmbeddedDatabase, EmbeddedTx};
use crate::identifier::Identifier;
use crate::index::CreateIndexSpec;
use crate::query::ParamValue;
use crate::store::{ColumnDef, ColumnType, InMemoryDataStore, InMemoryTx, Row, TableSchema};
use crate::wal::{BinaryEncoder, crc32_ieee, crc32_ieee_update};
use crate::{ERR_DATA_MIGRATION_CHECKSUM_MISMATCH, ERR_DATA_MIGRATION_INVALID};

/// Internal table name used by [`MigrationRunner::run`] on [`InMemoryDataStore`].
pub const MIGRATIONS_TABLE: &str = "_forge_migrations";

/// Internal WAL-durable table name used by [`MigrationRunner::apply_pending`]
/// and [`MigrationRunner::status`] on [`EmbeddedDatabase`].
pub const SCHEMA_MIGRATIONS_TABLE: &str = "_forge_schema_migrations";

/// Declarative schema or seed action executed inside a transactional
/// [`EmbeddedDatabase`] [`Migration`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum MigrationAction {
    /// Create a table using a validated [`CreateTableSpec`].
    CreateTable(CreateTableSpec),
    /// Drop a table (`if_exists` suppresses missing-table errors).
    DropTable {
        /// Target table identifier.
        table: Identifier,
        /// When `true`, dropping a missing table is a no-op.
        if_exists: bool,
    },
    /// Create a secondary B-Tree index using a validated [`CreateIndexSpec`].
    CreateIndex(CreateIndexSpec),
    /// Drop a secondary index (`if_exists` suppresses missing-index errors).
    DropIndex {
        /// Target index identifier.
        name: Identifier,
        /// When `true`, dropping a missing index is a no-op.
        if_exists: bool,
    },
    /// Insert a validated seed row into `table`.
    InsertRow {
        /// Target table identifier.
        table: Identifier,
        /// Row column values to insert.
        row: Row,
    },
}

impl MigrationAction {
    fn encode_for_checksum(&self, enc: &mut BinaryEncoder) -> Result<()> {
        match self {
            Self::CreateTable(spec) => {
                enc.write_u8(1);
                spec.encode(enc)?;
            }
            Self::DropTable { table, if_exists } => {
                enc.write_u8(2);
                enc.write_identifier(table)?;
                enc.write_bool(*if_exists);
            }
            Self::CreateIndex(spec) => {
                enc.write_u8(3);
                spec.encode(enc)?;
            }
            Self::DropIndex { name, if_exists } => {
                enc.write_u8(4);
                enc.write_identifier(name)?;
                enc.write_bool(*if_exists);
            }
            Self::InsertRow { table, row } => {
                enc.write_u8(5);
                enc.write_identifier(table)?;
                enc.write_row(row)?;
            }
        }
        Ok(())
    }

    fn execute(&self, tx: &mut EmbeddedTx<'_>) -> Result<()> {
        match self {
            Self::CreateTable(spec) => tx.create_table(spec),
            Self::DropTable { table, if_exists } => {
                let _ = tx.drop_table(table, *if_exists)?;
                Ok(())
            }
            Self::CreateIndex(spec) => tx.create_index(spec),
            Self::DropIndex { name, if_exists } => {
                let _ = tx.drop_index(name, *if_exists)?;
                Ok(())
            }
            Self::InsertRow { table, row } => {
                let _ = tx.insert(table, row.clone())?;
                Ok(())
            }
        }
    }
}

type EmbeddedMigrationFn = Box<dyn Fn(&mut EmbeddedTx<'_>) -> Result<()> + Send + Sync>;

enum MigrationBody {
    InMemory(fn(&mut InMemoryTx<'_>) -> Result<()>),
    EmbeddedActions(Vec<MigrationAction>),
    EmbeddedTxFn(EmbeddedMigrationFn),
}

/// A single ordered, checksummed schema migration step.
pub struct Migration {
    /// Strictly positive, monotonically increasing migration version number.
    pub version: u64,
    /// Human-readable migration name.
    pub name: String,
    /// Deterministic checksum string (`SHA-256` hex for [`Migration::new`],
    /// `IEEE CRC32` 8-character lowercase hex for [`Migration::from_actions`]
    /// and [`Migration::from_embedded_fn`]).
    pub checksum: String,
    description: String,
    crc32: u32,
    body: MigrationBody,
}

impl Migration {
    /// Creates an [`InMemoryDataStore`] [`Migration`] whose [`Self::checksum`] is
    /// computed via [`forge_security::sha256_hex`] from `version`, `name`, and
    /// `definition`.
    pub fn new(
        version: u64,
        name: impl Into<String>,
        definition: &str,
        apply: fn(&mut InMemoryTx<'_>) -> Result<()>,
    ) -> Self {
        let name = name.into();
        let canonical = format!("{version}:{name}:{definition}");
        let checksum = sha256_hex(canonical.as_bytes());
        let crc32 = crc32_ieee(canonical.as_bytes());
        Self {
            version,
            name,
            checksum,
            description: definition.to_owned(),
            crc32,
            body: MigrationBody::InMemory(apply),
        }
    }

    /// Creates an [`InMemoryDataStore`] [`Migration`] with a caller-supplied
    /// checksum string (useful for migration verification or tampering tests).
    pub fn with_checksum(
        version: u64,
        name: impl Into<String>,
        checksum: impl Into<String>,
        apply: fn(&mut InMemoryTx<'_>) -> Result<()>,
    ) -> Self {
        let name = name.into();
        let checksum = checksum.into();
        let crc32 = crc32_ieee(checksum.as_bytes());
        Self {
            version,
            name,
            checksum,
            description: String::new(),
            crc32,
            body: MigrationBody::InMemory(apply),
        }
    }

    /// Creates a declarative [`EmbeddedDatabase`] [`Migration`] executing a
    /// sequence of [`MigrationAction`] steps atomically.
    ///
    /// Computes a deterministic IEEE CRC32 checksum over `version`, `name`,
    /// `description`, and the canonical binary encoding of every step in `actions`.
    ///
    /// # Errors
    ///
    /// Returns [`crate::ERR_DATA_WAL_CORRUPTION`] if canonical action encoding
    /// fails.
    pub fn from_actions(
        version: u64,
        name: impl Into<String>,
        description: impl Into<String>,
        actions: Vec<MigrationAction>,
    ) -> Result<Self> {
        let name = name.into();
        let description = description.into();
        let crc = compute_actions_crc32(version, &name, &description, &actions)?;
        Ok(Self {
            version,
            name,
            checksum: format!("{crc:08x}"),
            description,
            crc32: crc,
            body: MigrationBody::EmbeddedActions(actions),
        })
    }

    /// Creates a transactional [`EmbeddedDatabase`] [`Migration`] backed by an
    /// arbitrary closure running inside an [`EmbeddedTx`].
    ///
    /// Computes a deterministic IEEE CRC32 checksum over `version`, `name`, and
    /// `description`.
    pub fn from_embedded_fn(
        version: u64,
        name: impl Into<String>,
        description: impl Into<String>,
        apply: impl Fn(&mut EmbeddedTx<'_>) -> Result<()> + Send + Sync + 'static,
    ) -> Self {
        let name = name.into();
        let description = description.into();
        let crc = compute_header_crc32(version, &name, &description);
        Self {
            version,
            name,
            checksum: format!("{crc:08x}"),
            description,
            crc32: crc,
            body: MigrationBody::EmbeddedTxFn(Box::new(apply)),
        }
    }

    /// Overrides the computed checksum string (primarily useful for testing
    /// checksum tampering and drift detection).
    #[must_use]
    pub fn with_custom_checksum(mut self, checksum: impl Into<String>) -> Self {
        self.checksum = checksum.into();
        self
    }

    /// Returns the migration version number.
    pub const fn version(&self) -> u64 {
        self.version
    }

    /// Returns the migration name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns the human-readable description or definition text.
    pub fn description(&self) -> &str {
        &self.description
    }

    /// Returns the canonical checksum string recorded in the migrations table.
    pub fn checksum(&self) -> &str {
        &self.checksum
    }

    /// Returns the deterministic IEEE 802.3 CRC32 digest computed for this migration.
    pub const fn crc32(&self) -> u32 {
        self.crc32
    }

    fn execute_in_embedded_tx(&self, tx: &mut EmbeddedTx<'_>) -> Result<()> {
        match &self.body {
            MigrationBody::EmbeddedActions(actions) => {
                for action in actions {
                    action.execute(tx)?;
                }
                Ok(())
            }
            MigrationBody::EmbeddedTxFn(func) => func(tx),
            MigrationBody::InMemory(_) => Err(ForgeError::new(
                ERR_DATA_MIGRATION_INVALID,
                format!(
                    "migration v{} ('{}') targets InMemoryDataStore and cannot be applied to EmbeddedDatabase",
                    self.version, self.name
                ),
            )),
        }
    }
}

impl core::fmt::Debug for Migration {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Migration")
            .field("version", &self.version)
            .field("name", &self.name)
            .field("checksum", &self.checksum)
            .field("crc32", &self.crc32)
            .finish_non_exhaustive()
    }
}

fn compute_header_crc32(version: u64, name: &str, description: &str) -> u32 {
    let mut crc = crc32_ieee(&version.to_le_bytes());
    crc = crc32_ieee_update(crc, b"\x00");
    crc = crc32_ieee_update(crc, name.as_bytes());
    crc = crc32_ieee_update(crc, b"\x00");
    crc32_ieee_update(crc, description.as_bytes())
}

fn compute_actions_crc32(
    version: u64,
    name: &str,
    description: &str,
    actions: &[MigrationAction],
) -> Result<u32> {
    let mut crc = compute_header_crc32(version, name, description);
    let mut enc = BinaryEncoder::new();
    let count = u32::try_from(actions.len()).map_err(|_| {
        ForgeError::new(
            ERR_DATA_MIGRATION_INVALID,
            "migration action count exceeds u32 limit",
        )
    })?;
    enc.write_u32(count);
    for action in actions {
        action.encode_for_checksum(&mut enc)?;
    }
    crc = crc32_ieee_update(crc, b"\x00");
    Ok(crc32_ieee_update(crc, enc.as_bytes()))
}

/// Record of an already-applied schema migration persisted in
/// [`SCHEMA_MIGRATIONS_TABLE`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppliedMigration {
    /// Applied migration version number.
    pub version: u64,
    /// Migration name recorded when applied.
    pub name: String,
    /// Deterministic checksum recorded when applied.
    pub checksum: String,
}

/// Summary of a registered migration that has not yet been applied.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingMigration {
    /// Pending migration version number.
    pub version: u64,
    /// Pending migration name.
    pub name: String,
    /// Expected deterministic checksum.
    pub checksum: String,
}

/// Schema migration status returned by [`MigrationRunner::status`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrationStatus {
    /// Highest applied migration version, or `None` if no migrations have been applied.
    pub current_version: Option<u64>,
    /// Applied migrations persisted in [`SCHEMA_MIGRATIONS_TABLE`], sorted ascending.
    pub applied: Vec<AppliedMigration>,
    /// Registered migrations not yet applied, sorted ascending.
    pub pending: Vec<PendingMigration>,
}

/// Summary returned by [`MigrationRunner::run`] and
/// [`MigrationRunner::apply_pending`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrationReport {
    /// Versions newly applied during this run, in execution order.
    pub applied: Vec<u64>,
    /// Versions already present in the migrations history table with matching checksums.
    pub skipped: Vec<u64>,
    /// Total number of migrations recorded in the store after this run.
    pub total_applied_in_store: usize,
}

/// Ordered, idempotent, checksum-verified schema migration runner.
///
/// - On [`EmbeddedDatabase`], [`MigrationRunner::apply_pending`] persists applied
///   history in [`SCHEMA_MIGRATIONS_TABLE`] (`_forge_schema_migrations`), sorts
///   registered migrations by ascending `version`, rejects version `0` or
///   duplicates, verifies checksum and name integrity of every already-applied
///   migration before running any pending step, and commits each pending
///   migration atomically (rolling back cleanly on failure).
/// - On [`InMemoryDataStore`], [`MigrationRunner::run`] executes all pending
///   migrations atomically inside an [`InMemoryTx`] backed by [`MIGRATIONS_TABLE`].
#[derive(Debug, Default)]
pub struct MigrationRunner {
    migrations: Vec<Migration>,
}

impl MigrationRunner {
    /// Creates an empty [`MigrationRunner`] ready for [`Self::register`] or
    /// [`Self::with_migration`].
    pub const fn empty() -> Self {
        Self {
            migrations: Vec::new(),
        }
    }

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
            validate_migration_version(m)?;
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

    /// Creates a [`MigrationRunner`] from migrations supplied in any order,
    /// validating non-zero unique versions and sorting by ascending `version`.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_MIGRATION_INVALID`] if any migration has `version == 0`,
    /// exceeds `i64::MAX`, or duplicates another version.
    pub fn from_unsorted(mut migrations: Vec<Migration>) -> Result<Self> {
        migrations.sort_by_key(|m| m.version);
        Self::new(migrations)
    }

    /// Appends a [`Migration`] to this runner (builder-style).
    #[must_use]
    pub fn with_migration(mut self, migration: Migration) -> Self {
        self.migrations.push(migration);
        self
    }

    /// Registers a [`Migration`] on this runner.
    pub fn register(&mut self, migration: Migration) -> &mut Self {
        self.migrations.push(migration);
        self
    }

    /// Validates and returns references to all registered migrations sorted by
    /// ascending `version`, rejecting version `0`, values `> i64::MAX`, and
    /// duplicate versions.
    fn sorted_validated(&self) -> Result<Vec<&Migration>> {
        let mut refs: Vec<&Migration> = self.migrations.iter().collect();
        refs.sort_by_key(|m| m.version);
        let mut prev_version: Option<u64> = None;
        for m in &refs {
            validate_migration_version(m)?;
            if let Some(prev) = prev_version
                && m.version == prev
            {
                return Err(ForgeError::new(
                    ERR_DATA_MIGRATION_INVALID,
                    format!("duplicate migration version {}", m.version),
                )
                .with_context(m.name.clone()));
            }
            prev_version = Some(m.version);
        }
        Ok(refs)
    }

    /// Inspects current migration status on `db` without mutating database state.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_MIGRATION_INVALID`] if registered migrations contain
    /// version `0` or duplicate versions, or propagates database read errors.
    pub fn status(&self, db: &EmbeddedDatabase) -> Result<MigrationStatus> {
        let ordered = self.sorted_validated()?;
        let applied_map = read_applied_embedded_migrations(db)?;

        let applied: Vec<AppliedMigration> = applied_map.values().cloned().collect();
        let current_version = applied.last().map(|a| a.version);
        let pending = ordered
            .into_iter()
            .filter(|m| !applied_map.contains_key(&m.version))
            .map(|m| PendingMigration {
                version: m.version,
                name: m.name.clone(),
                checksum: m.checksum.clone(),
            })
            .collect();

        Ok(MigrationStatus {
            current_version,
            applied,
            pending,
        })
    }

    /// Applies all pending migrations to `db` in ascending version order.
    ///
    /// 1. Validates and sorts registered migrations (rejecting version `0` and
    ///    duplicates before modifying `db`).
    /// 2. Ensures [`SCHEMA_MIGRATIONS_TABLE`] exists in `db`.
    /// 3. Verifies checksum and name integrity of every already-applied migration
    ///    BEFORE executing any pending migration; any tampering or drift fails
    ///    with [`ERR_DATA_MIGRATION_CHECKSUM_MISMATCH`].
    /// 4. Applies each pending migration inside its own atomic [`EmbeddedTx`]
    ///    alongside its history insert so any failure rolls back cleanly without
    ///    partial table, index, row, or history writes.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_MIGRATION_INVALID`],
    /// [`ERR_DATA_MIGRATION_CHECKSUM_MISMATCH`], or any transactional/DDL error
    /// produced while executing a pending migration.
    pub fn apply_pending(&self, db: &EmbeddedDatabase) -> Result<MigrationReport> {
        let ordered = self.sorted_validated()?;
        let table = Identifier::new(SCHEMA_MIGRATIONS_TABLE)?;
        let version_col = Identifier::new("version")?;
        let name_col = Identifier::new("name")?;
        let checksum_col = Identifier::new("checksum")?;

        // Ensure WAL-durable schema migration history table exists.
        ensure_schema_migrations_table(db, &table)?;

        let applied_map = read_applied_embedded_migrations(db)?;

        // Phase 1: Verify every already-applied migration BEFORE executing any pending step.
        for migration in &ordered {
            if let Some(record) = applied_map.get(&migration.version) {
                let checksum_matches =
                    ct_eq_bytes(record.checksum.as_bytes(), migration.checksum.as_bytes());
                let name_matches = record.name == migration.name;
                if !checksum_matches || !name_matches {
                    return Err(ForgeError::new(
                        ERR_DATA_MIGRATION_CHECKSUM_MISMATCH,
                        format!(
                            "integrity drift for already-applied migration v{} ('{}'): stored=('{}', {}), expected=('{}', {})",
                            migration.version,
                            migration.name,
                            record.name,
                            record.checksum,
                            migration.name,
                            migration.checksum
                        ),
                    )
                    .with_context(format!("version={}", migration.version)));
                }
            }
        }

        // Phase 2: Apply each pending migration atomically in ascending version order.
        let mut applied = Vec::new();
        let mut skipped = Vec::new();

        for migration in ordered {
            if applied_map.contains_key(&migration.version) {
                skipped.push(migration.version);
                continue;
            }

            let version_i64 = i64::try_from(migration.version).map_err(|_| {
                ForgeError::new(
                    ERR_DATA_MIGRATION_INVALID,
                    "migration version exceeds supported 64-bit signed range",
                )
            })?;

            let mut tx = db.begin_tx()?;
            migration.execute_in_embedded_tx(&mut tx)?;

            let history_row = Row::new()
                .with_column(version_col.clone(), version_i64)
                .with_column(name_col.clone(), migration.name.clone())
                .with_column(checksum_col.clone(), migration.checksum.clone());
            let _ = tx.insert(&table, history_row)?;
            tx.commit()?;

            applied.push(migration.version);
        }

        let total_applied_in_store = db.all_rows(&table)?.len();
        Ok(MigrationReport {
            applied,
            skipped,
            total_applied_in_store,
        })
    }

    /// Executes all pending [`InMemoryDataStore`] migrations atomically against
    /// `store`.
    ///
    /// # Errors
    ///
    /// Returns:
    /// - [`ERR_DATA_MIGRATION_INVALID`] if any migration targets
    ///   [`EmbeddedDatabase`] or fails version validation.
    /// - [`ERR_DATA_MIGRATION_CHECKSUM_MISMATCH`] if an already-applied version's
    ///   checksum differs from the registered migration.
    /// - Any error returned by a migration's `apply` function (after rolling back
    ///   all uncommitted mutations cleanly via transaction `Drop`).
    /// - Store or transaction errors from [`InMemoryDataStore`].
    pub fn run(&self, store: &InMemoryDataStore) -> Result<MigrationReport> {
        let ordered = self.sorted_validated()?;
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

        for migration in ordered {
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

            let MigrationBody::InMemory(apply_fn) = &migration.body else {
                return Err(ForgeError::new(
                    ERR_DATA_MIGRATION_INVALID,
                    format!(
                        "migration v{} ('{}') targets EmbeddedDatabase; use MigrationRunner::apply_pending",
                        migration.version, migration.name
                    ),
                ));
            };
            apply_fn(&mut tx)?;

            let record = Row::new()
                .with_column(version_col.clone(), version_i64)
                .with_column(name_col.clone(), migration.name.clone())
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

fn validate_migration_version(m: &Migration) -> Result<()> {
    if m.version == 0 {
        return Err(ForgeError::new(
            ERR_DATA_MIGRATION_INVALID,
            "migration version must be greater than zero",
        )
        .with_context(m.name.clone()));
    }
    if i64::try_from(m.version).is_err() {
        return Err(ForgeError::new(
            ERR_DATA_MIGRATION_INVALID,
            "migration version exceeds supported 64-bit signed range",
        )
        .with_context(m.name.clone()));
    }
    Ok(())
}

fn ensure_schema_migrations_table(db: &EmbeddedDatabase, table: &Identifier) -> Result<()> {
    if db.has_table(table)? {
        return Ok(());
    }
    let spec = CreateTableSpec::new(
        table.clone(),
        vec![
            DdlColumnDef::new("version", DdlColumnType::BigInt)?.primary_key(),
            DdlColumnDef::new("name", DdlColumnType::Text)?,
            DdlColumnDef::new("checksum", DdlColumnType::Text)?,
        ],
    )?
    .if_not_exists();
    db.create_table(&spec)
}

fn read_applied_embedded_migrations(
    db: &EmbeddedDatabase,
) -> Result<BTreeMap<u64, AppliedMigration>> {
    let table = Identifier::new(SCHEMA_MIGRATIONS_TABLE)?;
    if !db.has_table(&table)? {
        return Ok(BTreeMap::new());
    }
    let rows = db.all_rows(&table)?;
    let mut map = BTreeMap::new();
    for row in rows {
        let version = match row.get_by_name("version") {
            Some(ParamValue::I64(v)) => u64::try_from(*v).map_err(|_| {
                ForgeError::new(
                    ERR_DATA_MIGRATION_INVALID,
                    format!("negative migration version {v} found in {SCHEMA_MIGRATIONS_TABLE}"),
                )
            })?,
            _ => {
                return Err(ForgeError::new(
                    ERR_DATA_MIGRATION_INVALID,
                    format!("corrupt migration version column in {SCHEMA_MIGRATIONS_TABLE}"),
                ));
            }
        };
        let name = match row.get_by_name("name") {
            Some(ParamValue::Text(s)) => s.clone(),
            _ => String::new(),
        };
        let checksum = match row.get_by_name("checksum") {
            Some(ParamValue::Text(s)) => s.clone(),
            _ => String::new(),
        };
        map.insert(
            version,
            AppliedMigration {
                version,
                name,
                checksum,
            },
        );
    }
    Ok(map)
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
