//! Crash-safe, WAL-backed embedded relational database and query executor for
//! `forge-data`.
//!
//! [`EmbeddedDatabase`] pairs the pure-safe CRC32-checksummed Write-Ahead Log
//! and atomic snapshot compaction in [`crate::wal`] with full relational DDL
//! constraint enforcement, ACID transactions with [`RowVersion`] optimistic
//! concurrency, and an executable relational query engine supporting
//! [`SelectBuilder`] / [`QueryPlan`]:
//!
//! - `WHERE` predicates (`=`, `<>`, `<`, `<=`, `>`, `>=`, `IN (...)`, `IS NULL`,
//!   `IS NOT NULL`, compound `AND`)
//! - `INNER JOIN` and `LEFT JOIN` with table/alias column qualification
//! - `GROUP BY`, aggregate functions (`COUNT`, `SUM`, `AVG`, `MIN`, `MAX`), and
//!   `HAVING` predicates
//! - Multi-column `ORDER BY` (`ASC`/`DESC`) with deterministic `NULL` ordering
//!   (`NULL` sorts before non-`NULL` in `ASC`, and after non-`NULL` in `DESC`)
//! - `LIMIT` and `OFFSET` pagination

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
use std::sync::{Mutex, RwLock};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use forge_foundation::{ForgeError, Result};
use serde::{Deserialize, Serialize};

use crate::concurrency::RowVersion;
use crate::ddl::{
    ColumnDef as DdlColumnDef, ColumnType as DdlColumnType, CreateTableBuilder, DefaultValue,
    ForeignKeyDef, IntoIdentifier, ReferentialAction,
};
use crate::health::{DatabaseHealthReport, DatabaseHealthStatus};
use crate::identifier::Identifier;
use crate::query::{
    AggregateFunction, ColumnRef, ComparisonOp, HavingClause, HavingExpr, JoinClause, JoinType,
    ParamValue, SelectBuilder, SelectProjection, SortDirection, WherePredicate,
};
use crate::store::{ColumnType as StoreColumnType, DataStore, Row, TableSchema, Transaction};
use crate::wal::{
    BinaryDecoder, BinaryEncoder, RecoveryStats, SnapshotEnvelope, WalFile, WalRecord,
    WalRecordTag, WalWriter, read_snapshot, write_snapshot_atomic,
};
use crate::{
    ERR_DATA_CONCURRENCY_CONFLICT, ERR_DATA_INVALID_DDL, ERR_DATA_INVALID_QUERY,
    ERR_DATA_SCHEMA_VIOLATION, ERR_DATA_TABLE_EXISTS, ERR_DATA_TABLE_NOT_FOUND,
    ERR_DATA_TX_CONFLICT, ERR_DATA_WAL_CORRUPTION, ERR_DATA_WAL_IO,
};

const WAL_FILENAME: &str = "db.wal";
const SNAPSHOT_FILENAME: &str = "db.snap";

/// Validated executable table specification for [`EmbeddedDatabase::create_table`].
///
/// Can be constructed directly via [`CreateTableSpec::new`], bridged from a
/// [`CreateTableBuilder`] via [`CreateTableSpec::from_builder`], or bridged
/// from a [`TableSchema`] via [`CreateTableSpec::from_table_schema`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CreateTableSpec {
    /// Validated table identifier.
    pub table: Identifier,
    /// When `true`, creating an already-existing table is a no-op.
    pub if_not_exists: bool,
    /// Ordered column definitions including nullability, `UNIQUE`, and defaults.
    pub columns: Vec<DdlColumnDef>,
    /// Effective `PRIMARY KEY` column list (populated from either an inline
    /// `ColumnDef::primary_key` or table-level composite primary key).
    pub primary_key: Vec<Identifier>,
    /// Foreign-key constraints referencing parent tables.
    pub foreign_keys: Vec<ForeignKeyDef>,
}

impl CreateTableSpec {
    /// Constructs a validated [`CreateTableSpec`] from a table name and column definitions.
    ///
    /// If one column declares `.primary_key()`, it is automatically promoted into
    /// [`Self::primary_key`].
    ///
    /// # Errors
    ///
    /// Returns [`crate::ERR_DATA_INVALID_IDENTIFIER`] if `table` is invalid, or
    /// [`ERR_DATA_INVALID_DDL`] if columns or constraints fail validation.
    pub fn new(table: impl IntoIdentifier, columns: Vec<DdlColumnDef>) -> Result<Self> {
        let table = table.into_identifier()?;
        let inline_pks: Vec<Identifier> = columns
            .iter()
            .filter(|c| c.primary_key)
            .map(|c| c.name.clone())
            .collect();
        if inline_pks.len() > 1 {
            return Err(ForgeError::new(
                ERR_DATA_INVALID_DDL,
                format!(
                    "table '{table}' defines multiple inline PRIMARY KEY columns; use primary_key(...) for composite keys"
                ),
            ));
        }

        let spec = Self {
            table,
            if_not_exists: false,
            columns,
            primary_key: inline_pks,
            foreign_keys: Vec::new(),
        };
        spec.validate()?;
        Ok(spec)
    }

    /// Converts a [`CreateTableBuilder`] into a validated [`CreateTableSpec`].
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_INVALID_DDL`] if the builder fails DDL validation.
    pub fn from_builder(builder: &CreateTableBuilder) -> Result<Self> {
        // Reuse CreateTableBuilder's full validation rules.
        let _ = builder.build()?;

        let inline_pks: Vec<Identifier> = builder
            .column_defs()
            .iter()
            .filter(|c| c.primary_key)
            .map(|c| c.name.clone())
            .collect();

        let primary_key = if builder.primary_key_columns().is_empty() {
            inline_pks
        } else {
            builder.primary_key_columns().to_vec()
        };

        let mut columns = builder.column_defs().to_vec();
        // Ensure all table-level PK columns are marked NOT NULL.
        for col in &mut columns {
            if primary_key.contains(&col.name) {
                col.nullable = false;
            }
        }

        let spec = Self {
            table: builder.table().clone(),
            if_not_exists: builder.is_if_not_exists(),
            columns,
            primary_key,
            foreign_keys: builder.foreign_key_defs().to_vec(),
        };
        spec.validate()?;
        Ok(spec)
    }

    /// Bridges a [`TableSchema`] from [`crate::store`] into a [`CreateTableSpec`].
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_INVALID_DDL`] if validation fails.
    pub fn from_table_schema(schema: &TableSchema) -> Result<Self> {
        let mut columns = Vec::with_capacity(schema.columns().len());
        for col in schema.columns() {
            let ddl_type = match col.col_type {
                StoreColumnType::Bool => DdlColumnType::Boolean,
                StoreColumnType::I64 => DdlColumnType::BigInt,
                StoreColumnType::F64 => DdlColumnType::Double,
                StoreColumnType::Text | StoreColumnType::Any => DdlColumnType::Text,
                StoreColumnType::Bytes => DdlColumnType::Blob,
            };
            let mut def = DdlColumnDef::new(col.name.clone(), ddl_type)?;
            if col.nullable {
                def = def.nullable();
            }
            columns.push(def);
        }
        Self::new(schema.name().clone(), columns)
    }

    /// Enables `IF NOT EXISTS` creation semantics.
    #[must_use]
    pub const fn if_not_exists(mut self) -> Self {
        self.if_not_exists = true;
        self
    }

    /// Declares a single or composite `PRIMARY KEY` and enforces `NOT NULL` on
    /// all key columns.
    ///
    /// # Errors
    ///
    /// Returns [`crate::ERR_DATA_INVALID_IDENTIFIER`] or [`ERR_DATA_INVALID_DDL`]
    /// if the key column list is empty, contains duplicates, or references an
    /// unknown column.
    pub fn primary_key<I: IntoIdentifier>(
        mut self,
        cols: impl IntoIterator<Item = I>,
    ) -> Result<Self> {
        let pk_cols: Vec<Identifier> = cols
            .into_iter()
            .map(IntoIdentifier::into_identifier)
            .collect::<Result<_>>()?;
        if pk_cols.is_empty() {
            return Err(ForgeError::new(
                ERR_DATA_INVALID_DDL,
                "PRIMARY KEY requires at least one column",
            ));
        }
        for col in &mut self.columns {
            col.primary_key = pk_cols.len() == 1 && pk_cols[0] == col.name;
            if pk_cols.contains(&col.name) {
                col.nullable = false;
            }
        }
        self.primary_key = pk_cols;
        self.validate()?;
        Ok(self)
    }

    /// Attaches a validated [`ForeignKeyDef`] constraint to this specification.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_INVALID_DDL`] if the foreign key references an undefined
    /// local column or duplicates a constraint name.
    pub fn foreign_key(mut self, fk: ForeignKeyDef) -> Result<Self> {
        self.foreign_keys.push(fk);
        self.validate()?;
        Ok(self)
    }

    /// Finds a column definition by [`Identifier`].
    pub fn column(&self, name: &Identifier) -> Option<&DdlColumnDef> {
        self.columns.iter().find(|c| &c.name == name)
    }

    /// Validates internal consistency of all columns, primary keys, and foreign keys.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_INVALID_DDL`] on any structural schema error.
    pub fn validate(&self) -> Result<()> {
        if self.columns.is_empty() {
            return Err(ForgeError::new(
                ERR_DATA_INVALID_DDL,
                format!("table '{}' must define at least one column", self.table),
            ));
        }

        let mut seen_cols = BTreeSet::new();
        for col in &self.columns {
            col.col_type.validate()?;
            if !seen_cols.insert(col.name.as_str().to_ascii_lowercase()) {
                return Err(ForgeError::new(
                    ERR_DATA_INVALID_DDL,
                    format!("duplicate column '{}' in table '{}'", col.name, self.table),
                ));
            }
            if !col.nullable && matches!(col.default, Some(DefaultValue::Null)) {
                return Err(ForgeError::new(
                    ERR_DATA_INVALID_DDL,
                    format!("NOT NULL column '{}' cannot have DEFAULT NULL", col.name),
                ));
            }
            if let Some(DefaultValue::Float(v)) = col.default
                && !v.is_finite()
            {
                return Err(ForgeError::new(
                    ERR_DATA_INVALID_DDL,
                    format!("DEFAULT float literal for '{}' must be finite", col.name),
                ));
            }
        }

        let mut seen_pk = BTreeSet::new();
        for pk_col in &self.primary_key {
            if !seen_pk.insert(pk_col.as_str().to_ascii_lowercase()) {
                return Err(ForgeError::new(
                    ERR_DATA_INVALID_DDL,
                    format!("duplicate column '{pk_col}' in PRIMARY KEY"),
                ));
            }
            let Some(col_def) = self.column(pk_col) else {
                return Err(ForgeError::new(
                    ERR_DATA_INVALID_DDL,
                    format!(
                        "PRIMARY KEY column '{pk_col}' is not defined in table '{}'",
                        self.table
                    ),
                ));
            };
            if col_def.nullable {
                return Err(ForgeError::new(
                    ERR_DATA_INVALID_DDL,
                    format!("PRIMARY KEY column '{pk_col}' cannot be nullable"),
                ));
            }
        }

        let mut seen_constraints = BTreeSet::new();
        for fk in &self.foreign_keys {
            if let Some(name) = &fk.constraint_name
                && !seen_constraints.insert(name.as_str().to_ascii_lowercase())
            {
                return Err(ForgeError::new(
                    ERR_DATA_INVALID_DDL,
                    format!(
                        "duplicate constraint name '{name}' in table '{}'",
                        self.table
                    ),
                ));
            }
            if fk.columns.is_empty() || fk.columns.len() != fk.ref_columns.len() {
                return Err(ForgeError::new(
                    ERR_DATA_INVALID_DDL,
                    "FOREIGN KEY local and referenced column counts must be non-empty and equal",
                ));
            }
            for col in &fk.columns {
                if self.column(col).is_none() {
                    return Err(ForgeError::new(
                        ERR_DATA_INVALID_DDL,
                        format!(
                            "FOREIGN KEY column '{col}' is not defined in table '{}'",
                            self.table
                        ),
                    ));
                }
            }
        }

        Ok(())
    }

    fn encode(&self, enc: &mut BinaryEncoder) -> Result<()> {
        enc.write_identifier(&self.table)?;
        enc.write_bool(self.if_not_exists);
        let col_len = u32::try_from(self.columns.len())
            .map_err(|_| wal_corrupt("column count exceeds u32"))?;
        enc.write_u32(col_len);
        for col in &self.columns {
            enc.write_ddl_column_def(col)?;
        }
        let pk_len = u32::try_from(self.primary_key.len())
            .map_err(|_| wal_corrupt("primary key count exceeds u32"))?;
        enc.write_u32(pk_len);
        for pk in &self.primary_key {
            enc.write_identifier(pk)?;
        }
        let fk_len = u32::try_from(self.foreign_keys.len())
            .map_err(|_| wal_corrupt("foreign key count exceeds u32"))?;
        enc.write_u32(fk_len);
        for fk in &self.foreign_keys {
            enc.write_foreign_key_def(fk)?;
        }
        Ok(())
    }

    fn decode(dec: &mut BinaryDecoder<'_>) -> Result<Self> {
        let table = dec.read_identifier()?;
        let if_not_exists = dec.read_bool()?;
        let col_count = usize::try_from(dec.read_u32()?)
            .map_err(|_| wal_corrupt("column count exceeds usize"))?;
        let mut columns = Vec::with_capacity(col_count);
        for _ in 0..col_count {
            columns.push(dec.read_ddl_column_def()?);
        }
        let pk_count = usize::try_from(dec.read_u32()?)
            .map_err(|_| wal_corrupt("primary key count exceeds usize"))?;
        let mut primary_key = Vec::with_capacity(pk_count);
        for _ in 0..pk_count {
            primary_key.push(dec.read_identifier()?);
        }
        let fk_count = usize::try_from(dec.read_u32()?)
            .map_err(|_| wal_corrupt("foreign key count exceeds usize"))?;
        let mut foreign_keys = Vec::with_capacity(fk_count);
        for _ in 0..fk_count {
            foreign_keys.push(dec.read_foreign_key_def()?);
        }
        let spec = Self {
            table,
            if_not_exists,
            columns,
            primary_key,
            foreign_keys,
        };
        spec.validate().map_err(|err| {
            wal_corrupt("invalid CreateTableSpec in WAL/snapshot").with_source(err)
        })?;
        Ok(spec)
    }
}

impl TryFrom<&CreateTableBuilder> for CreateTableSpec {
    type Error = ForgeError;

    fn try_from(builder: &CreateTableBuilder) -> Result<Self> {
        Self::from_builder(builder)
    }
}

impl TryFrom<&TableSchema> for CreateTableSpec {
    type Error = ForgeError;

    fn try_from(schema: &TableSchema) -> Result<Self> {
        Self::from_table_schema(schema)
    }
}

/// A persisted row paired with its internal row identifier and optimistic
/// concurrency [`RowVersion`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StoredRow {
    /// Internal monotonic identifier unique within its table.
    pub row_id: u64,
    /// Optimistic concurrency version token (starts at [`RowVersion::INITIAL`]).
    pub version: RowVersion,
    /// Normalized column values conforming to the table's [`CreateTableSpec`].
    pub row: Row,
}

/// Summary statistics returned by [`EmbeddedDatabase::checkpoint`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckpointStats {
    /// Number of tables captured in the compacted snapshot.
    pub tables: usize,
    /// Total number of rows across all tables captured in the snapshot.
    pub rows: usize,
    /// Size of the newly written atomic snapshot file in bytes (`0` in memory mode).
    pub snapshot_bytes: u64,
    /// WAL file size in bytes immediately before checkpoint rotation (`0` in memory mode).
    pub wal_bytes_before: u64,
    /// WAL file size in bytes immediately after checkpoint rotation (`0` in memory mode).
    pub wal_bytes_after: u64,
    /// Highest monotonic LSN recorded after checkpoint completion.
    pub last_lsn: u64,
}

/// Executable relational query plan bridged from [`SelectBuilder`] or built
/// directly for [`EmbeddedDatabase::execute_plan`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QueryPlan {
    /// Primary `FROM` table identifier.
    pub table: Identifier,
    /// Optional alias for the primary `FROM` table.
    pub table_alias: Option<Identifier>,
    /// Projected columns and aggregate expressions (empty means `SELECT *`).
    pub projections: Vec<SelectProjection>,
    /// Ordered `INNER JOIN` / `LEFT JOIN` clauses.
    pub joins: Vec<JoinClause>,
    /// Compound `AND` `WHERE` predicates.
    pub predicates: Vec<WherePredicate>,
    /// `GROUP BY` columns.
    pub group_by: Vec<ColumnRef>,
    /// Compound `AND` `HAVING` predicates.
    pub having: Vec<HavingClause>,
    /// Multi-column `ORDER BY` sort specification.
    pub order_by: Vec<(ColumnRef, SortDirection)>,
    /// Maximum number of rows to return.
    pub limit: Option<u64>,
    /// Number of leading rows to skip.
    pub offset: Option<u64>,
}

impl QueryPlan {
    /// Starts an empty [`QueryPlan`] targeting `table`.
    pub const fn new(table: Identifier) -> Self {
        Self {
            table,
            table_alias: None,
            projections: Vec::new(),
            joins: Vec::new(),
            predicates: Vec::new(),
            group_by: Vec::new(),
            having: Vec::new(),
            order_by: Vec::new(),
            limit: None,
            offset: None,
        }
    }

    /// Converts a [`SelectBuilder`] into an executable [`QueryPlan`].
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_INVALID_QUERY`] if the builder contains negative
    /// `LIMIT`/`OFFSET` parameters or an empty `WHERE IN ()` list.
    pub fn from_select(builder: &SelectBuilder) -> Result<Self> {
        for pred in builder.predicate_list() {
            if let WherePredicate::In(col, vals) = pred
                && vals.is_empty()
            {
                return Err(ForgeError::new(
                    ERR_DATA_INVALID_QUERY,
                    format!(
                        "WHERE IN clause for column '{}' requires at least one value",
                        col.column()
                    ),
                ));
            }
        }
        Ok(Self {
            table: builder.table_ref().clone(),
            table_alias: builder.table_alias_ref().cloned(),
            projections: builder.projection_list().to_vec(),
            joins: builder.join_list().to_vec(),
            predicates: builder.predicate_list().to_vec(),
            group_by: builder.group_by_list().to_vec(),
            having: builder.having_list().to_vec(),
            order_by: builder.order_by_list().to_vec(),
            limit: builder.limit_u64()?,
            offset: builder.offset_u64()?,
        })
    }
}

impl TryFrom<&SelectBuilder> for QueryPlan {
    type Error = ForgeError;

    fn try_from(builder: &SelectBuilder) -> Result<Self> {
        Self::from_select(builder)
    }
}

// ============================================================================
// Internal database state & WAL op encoding
// ============================================================================

#[derive(Debug, Clone)]
struct EmbeddedTable {
    spec: CreateTableSpec,
    next_row_id: u64,
    rows: Vec<StoredRow>,
}

impl EmbeddedTable {
    const fn new(spec: CreateTableSpec) -> Self {
        Self {
            spec,
            next_row_id: 1,
            rows: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Default)]
struct DbState {
    version: u64,
    tables: BTreeMap<Identifier, EmbeddedTable>,
}

#[derive(Debug, Clone)]
enum WalOp {
    CreateTable(CreateTableSpec),
    DropTable {
        table: Identifier,
        if_exists: bool,
    },
    InsertRow {
        table: Identifier,
        stored: StoredRow,
    },
    UpdateRow {
        table: Identifier,
        stored: StoredRow,
    },
    DeleteRow {
        table: Identifier,
        row_id: u64,
    },
}

impl WalOp {
    fn encode(&self) -> Result<(WalRecordTag, Vec<u8>)> {
        let mut enc = BinaryEncoder::new();
        let tag = match self {
            Self::CreateTable(spec) => {
                spec.encode(&mut enc)?;
                WalRecordTag::CreateTable
            }
            Self::DropTable { table, if_exists } => {
                enc.write_identifier(table)?;
                enc.write_bool(*if_exists);
                WalRecordTag::DropTable
            }
            Self::InsertRow { table, stored } => {
                enc.write_identifier(table)?;
                enc.write_u64(stored.row_id);
                enc.write_row_version(stored.version);
                enc.write_row(&stored.row)?;
                WalRecordTag::InsertRow
            }
            Self::UpdateRow { table, stored } => {
                enc.write_identifier(table)?;
                enc.write_u64(stored.row_id);
                enc.write_row_version(stored.version);
                enc.write_row(&stored.row)?;
                WalRecordTag::UpdateRow
            }
            Self::DeleteRow { table, row_id } => {
                enc.write_identifier(table)?;
                enc.write_u64(*row_id);
                WalRecordTag::DeleteRow
            }
        };
        Ok((tag, enc.into_bytes()))
    }

    fn decode(record: &WalRecord) -> Result<Option<Self>> {
        let mut dec = BinaryDecoder::new(&record.payload);
        let op = match record.tag {
            WalRecordTag::CreateTable => {
                let spec = CreateTableSpec::decode(&mut dec)?;
                dec.ensure_eof()?;
                Some(Self::CreateTable(spec))
            }
            WalRecordTag::DropTable => {
                let table = dec.read_identifier()?;
                let if_exists = dec.read_bool()?;
                dec.ensure_eof()?;
                Some(Self::DropTable { table, if_exists })
            }
            WalRecordTag::InsertRow => {
                let table = dec.read_identifier()?;
                let row_id = dec.read_u64()?;
                let version = dec.read_row_version()?;
                let row = dec.read_row()?;
                dec.ensure_eof()?;
                Some(Self::InsertRow {
                    table,
                    stored: StoredRow {
                        row_id,
                        version,
                        row,
                    },
                })
            }
            WalRecordTag::UpdateRow => {
                let table = dec.read_identifier()?;
                let row_id = dec.read_u64()?;
                let version = dec.read_row_version()?;
                let row = dec.read_row()?;
                dec.ensure_eof()?;
                Some(Self::UpdateRow {
                    table,
                    stored: StoredRow {
                        row_id,
                        version,
                        row,
                    },
                })
            }
            WalRecordTag::DeleteRow => {
                let table = dec.read_identifier()?;
                let row_id = dec.read_u64()?;
                dec.ensure_eof()?;
                Some(Self::DeleteRow { table, row_id })
            }
            WalRecordTag::BeginTx
            | WalRecordTag::CommitTx
            | WalRecordTag::RollbackTx
            | WalRecordTag::Checkpoint => None,
        };
        Ok(op)
    }
}

impl DbState {
    fn encode_snapshot(&self) -> Result<Vec<u8>> {
        let mut enc = BinaryEncoder::new();
        let table_count =
            u32::try_from(self.tables.len()).map_err(|_| wal_corrupt("table count exceeds u32"))?;
        enc.write_u32(table_count);
        for table in self.tables.values() {
            table.spec.encode(&mut enc)?;
            enc.write_u64(table.next_row_id);
            let row_count = u32::try_from(table.rows.len())
                .map_err(|_| wal_corrupt("row count exceeds u32"))?;
            enc.write_u32(row_count);
            for stored in &table.rows {
                enc.write_u64(stored.row_id);
                enc.write_row_version(stored.version);
                enc.write_row(&stored.row)?;
            }
        }
        Ok(enc.into_bytes())
    }

    fn decode_snapshot(payload: &[u8]) -> Result<Self> {
        let mut dec = BinaryDecoder::new(payload);
        let table_count = usize::try_from(dec.read_u32()?)
            .map_err(|_| wal_corrupt("table count exceeds usize"))?;
        let mut tables = BTreeMap::new();
        for _ in 0..table_count {
            let spec = CreateTableSpec::decode(&mut dec)?;
            let next_row_id = dec.read_u64()?;
            let row_count = usize::try_from(dec.read_u32()?)
                .map_err(|_| wal_corrupt("row count exceeds usize"))?;
            let mut rows = Vec::with_capacity(row_count);
            for _ in 0..row_count {
                let row_id = dec.read_u64()?;
                let version = dec.read_row_version()?;
                let row = dec.read_row()?;
                rows.push(StoredRow {
                    row_id,
                    version,
                    row,
                });
            }
            tables.insert(
                spec.table.clone(),
                EmbeddedTable {
                    spec,
                    next_row_id,
                    rows,
                },
            );
        }
        dec.ensure_eof()?;
        Ok(Self { version: 0, tables })
    }

    fn apply_replayed_op(&mut self, op: WalOp) -> Result<()> {
        match op {
            WalOp::CreateTable(spec) => {
                if !self.tables.contains_key(&spec.table) {
                    self.tables
                        .insert(spec.table.clone(), EmbeddedTable::new(spec));
                }
            }
            WalOp::DropTable { table, .. } => {
                self.tables.remove(&table);
            }
            WalOp::InsertRow { table, stored } => {
                let tbl = self.tables.get_mut(&table).ok_or_else(|| {
                    wal_corrupt(format!("WAL replay references missing table '{table}'"))
                })?;
                if stored.row_id >= tbl.next_row_id {
                    tbl.next_row_id = stored.row_id.saturating_add(1);
                }
                tbl.rows.push(stored);
            }
            WalOp::UpdateRow { table, stored } => {
                let tbl = self.tables.get_mut(&table).ok_or_else(|| {
                    wal_corrupt(format!(
                        "WAL replay update references missing table '{table}'"
                    ))
                })?;
                if let Some(existing) = tbl.rows.iter_mut().find(|r| r.row_id == stored.row_id) {
                    *existing = stored;
                } else {
                    return Err(wal_corrupt(format!(
                        "WAL replay update references missing row_id {} in table '{table}'",
                        stored.row_id
                    )));
                }
            }
            WalOp::DeleteRow { table, row_id } => {
                let tbl = self.tables.get_mut(&table).ok_or_else(|| {
                    wal_corrupt(format!(
                        "WAL replay delete references missing table '{table}'"
                    ))
                })?;
                tbl.rows.retain(|r| r.row_id != row_id);
            }
        }
        Ok(())
    }

    fn create_table(&mut self, spec: &CreateTableSpec, ops: &mut Vec<WalOp>) -> Result<()> {
        spec.validate()?;
        if self.tables.contains_key(&spec.table) {
            if spec.if_not_exists {
                return Ok(());
            }
            return Err(ForgeError::new(
                ERR_DATA_TABLE_EXISTS,
                format!("table '{}' already exists", spec.table),
            )
            .with_context(spec.table.as_str()));
        }

        // Validate referenced parent tables and columns for every FK.
        for fk in &spec.foreign_keys {
            if fk.ref_table == spec.table {
                for ref_col in &fk.ref_columns {
                    if spec.column(ref_col).is_none() {
                        return Err(ForgeError::new(
                            ERR_DATA_SCHEMA_VIOLATION,
                            format!(
                                "self-referencing FOREIGN KEY column '{ref_col}' does not exist in '{}'",
                                spec.table
                            ),
                        ));
                    }
                }
            } else {
                let parent = self.tables.get(&fk.ref_table).ok_or_else(|| {
                    ForgeError::new(
                        ERR_DATA_SCHEMA_VIOLATION,
                        format!(
                            "FOREIGN KEY references non-existent parent table '{}'",
                            fk.ref_table
                        ),
                    )
                    .with_context(fk.ref_table.as_str())
                })?;
                for ref_col in &fk.ref_columns {
                    if parent.spec.column(ref_col).is_none() {
                        return Err(ForgeError::new(
                            ERR_DATA_SCHEMA_VIOLATION,
                            format!(
                                "FOREIGN KEY references missing column '{}.{}'",
                                fk.ref_table, ref_col
                            ),
                        ));
                    }
                }
            }
        }

        self.tables
            .insert(spec.table.clone(), EmbeddedTable::new(spec.clone()));
        ops.push(WalOp::CreateTable(spec.clone()));
        Ok(())
    }

    fn drop_table(
        &mut self,
        table: &Identifier,
        if_exists: bool,
        ops: &mut Vec<WalOp>,
    ) -> Result<bool> {
        if !self.tables.contains_key(table) {
            if if_exists {
                return Ok(false);
            }
            return Err(ForgeError::new(
                ERR_DATA_TABLE_NOT_FOUND,
                format!("table '{table}' not found"),
            )
            .with_context(table.as_str()));
        }

        // Reject drop if another existing table defines a foreign key referencing this table.
        for (other_name, other_tbl) in &self.tables {
            if other_name == table {
                continue;
            }
            if other_tbl
                .spec
                .foreign_keys
                .iter()
                .any(|fk| &fk.ref_table == table)
            {
                return Err(ForgeError::new(
                    ERR_DATA_SCHEMA_VIOLATION,
                    format!(
                        "cannot drop table '{table}': referenced by FOREIGN KEY in table '{other_name}'"
                    ),
                )
                .with_context(table.as_str()));
            }
        }

        self.tables.remove(table);
        ops.push(WalOp::DropTable {
            table: table.clone(),
            if_exists,
        });
        Ok(true)
    }

    fn insert_row(
        &mut self,
        table: &Identifier,
        row: Row,
        ops: &mut Vec<WalOp>,
    ) -> Result<StoredRow> {
        let tbl = self.tables.get(table).ok_or_else(|| {
            ForgeError::new(
                ERR_DATA_TABLE_NOT_FOUND,
                format!("table '{table}' not found"),
            )
            .with_context(table.as_str())
        })?;

        let normalized = validate_and_normalize_row(&tbl.spec, row)?;
        check_uniqueness_constraints(&tbl.spec, &tbl.rows, &normalized, None)?;
        check_child_foreign_keys(&self.tables, &tbl.spec, &normalized)?;

        let tbl_mut = self.tables.get_mut(table).ok_or_else(|| {
            ForgeError::new(
                ERR_DATA_TABLE_NOT_FOUND,
                format!("table '{table}' not found"),
            )
        })?;
        let row_id = tbl_mut.next_row_id;
        tbl_mut.next_row_id = row_id.checked_add(1).ok_or_else(|| {
            ForgeError::new(
                ERR_DATA_SCHEMA_VIOLATION,
                "internal row_id counter overflow",
            )
        })?;
        let stored = StoredRow {
            row_id,
            version: RowVersion::INITIAL,
            row: normalized,
        };
        tbl_mut.rows.push(stored.clone());
        ops.push(WalOp::InsertRow {
            table: table.clone(),
            stored: stored.clone(),
        });
        Ok(stored)
    }

    fn find_update_targets(
        &self,
        table: &Identifier,
        filter_col: &Identifier,
        filter_val: &ParamValue,
        updates: &[(Identifier, ParamValue)],
        expected_version: Option<RowVersion>,
    ) -> Result<(CreateTableSpec, Vec<usize>)> {
        let tbl = self.tables.get(table).ok_or_else(|| {
            ForgeError::new(
                ERR_DATA_TABLE_NOT_FOUND,
                format!("table '{table}' not found"),
            )
            .with_context(table.as_str())
        })?;
        if tbl.spec.column(filter_col).is_none() {
            return Err(ForgeError::new(
                ERR_DATA_SCHEMA_VIOLATION,
                format!("filter column '{table}.{filter_col}' does not exist"),
            ));
        }
        for (col, val) in updates {
            let col_def = tbl.spec.column(col).ok_or_else(|| {
                ForgeError::new(
                    ERR_DATA_SCHEMA_VIOLATION,
                    format!("update column '{table}.{col}' does not exist"),
                )
            })?;
            validate_column_value(&tbl.spec.table, col_def, val)?;
        }

        let matching_indices: Vec<usize> = tbl
            .rows
            .iter()
            .enumerate()
            .filter_map(|(idx, stored)| {
                stored
                    .row
                    .get(filter_col)
                    .is_some_and(|v| v.matches_value(filter_val))
                    .then_some(idx)
            })
            .collect();

        if let Some(expected) = expected_version {
            if matching_indices.is_empty() {
                return Err(ForgeError::new(
                    ERR_DATA_CONCURRENCY_CONFLICT,
                    format!("optimistic update failed: target row not found in '{table}'"),
                ));
            }
            if matching_indices.len() > 1 {
                return Err(ForgeError::new(
                    ERR_DATA_CONCURRENCY_CONFLICT,
                    format!(
                        "optimistic update requires a unique row key; {} rows matched in '{table}'",
                        matching_indices.len()
                    ),
                ));
            }
            let current_ver = tbl
                .rows
                .get(matching_indices[0])
                .map(|r| r.version)
                .ok_or_else(|| {
                    ForgeError::new(ERR_DATA_CONCURRENCY_CONFLICT, "target row disappeared")
                })?;
            if current_ver != expected {
                return Err(ForgeError::new(
                    ERR_DATA_CONCURRENCY_CONFLICT,
                    format!(
                        "optimistic concurrency conflict on '{table}': expected {expected}, found {current_ver}"
                    ),
                ));
            }
        }

        Ok((tbl.spec.clone(), matching_indices))
    }

    fn update_matching(
        &mut self,
        table: &Identifier,
        filter_col: &Identifier,
        filter_val: &ParamValue,
        updates: &[(Identifier, ParamValue)],
        expected_version: Option<RowVersion>,
        ops: &mut Vec<WalOp>,
    ) -> Result<(usize, Option<RowVersion>)> {
        let (spec, matching_indices) =
            self.find_update_targets(table, filter_col, filter_val, updates, expected_version)?;
        if matching_indices.is_empty() {
            return Ok((0, None));
        }

        // Stage all updates against a cloned state so any mid-batch constraint error
        // leaves the caller's state completely clean.
        let mut candidate = self.clone();
        let mut staged_ops = Vec::new();
        let mut last_new_version = None;

        for idx in matching_indices {
            let old_stored = candidate
                .tables
                .get(table)
                .and_then(|t| t.rows.get(idx))
                .cloned()
                .ok_or_else(|| {
                    ForgeError::new(
                        ERR_DATA_SCHEMA_VIOLATION,
                        "row index vanished during update",
                    )
                })?;

            let mut new_row = old_stored.row.clone();
            for (col, val) in updates {
                new_row.insert(col.clone(), val.clone());
            }
            let normalized = validate_and_normalize_row(&spec, new_row)?;
            let next_ver = old_stored.version.next()?;

            {
                let tbl = candidate.tables.get(table).ok_or_else(|| {
                    ForgeError::new(
                        ERR_DATA_TABLE_NOT_FOUND,
                        format!("table '{table}' not found"),
                    )
                })?;
                check_uniqueness_constraints(
                    &spec,
                    &tbl.rows,
                    &normalized,
                    Some(old_stored.row_id),
                )?;
            }
            check_child_foreign_keys(&candidate.tables, &spec, &normalized)?;

            let updated_stored = StoredRow {
                row_id: old_stored.row_id,
                version: next_ver,
                row: normalized,
            };
            if let Some(tbl_mut) = candidate.tables.get_mut(table) {
                tbl_mut.rows[idx] = updated_stored.clone();
            }
            staged_ops.push(WalOp::UpdateRow {
                table: table.clone(),
                stored: updated_stored.clone(),
            });
            last_new_version = Some(next_ver);

            // Enforce parent-side referential integrity if referenced columns changed.
            enforce_parent_fk_on_update(
                &mut candidate.tables,
                table,
                &old_stored.row,
                &updated_stored.row,
                &mut staged_ops,
            )?;
        }

        let modified = staged_ops
            .iter()
            .filter(|op| matches!(op, WalOp::UpdateRow { table: t, .. } if t == table))
            .count();
        *self = candidate;
        ops.extend(staged_ops);
        Ok((modified, last_new_version))
    }

    fn delete_matching(
        &mut self,
        table: &Identifier,
        filter_col: &Identifier,
        filter_val: &ParamValue,
        ops: &mut Vec<WalOp>,
    ) -> Result<usize> {
        let matched_rows: Vec<StoredRow> = {
            let tbl = self.tables.get(table).ok_or_else(|| {
                ForgeError::new(
                    ERR_DATA_TABLE_NOT_FOUND,
                    format!("table '{table}' not found"),
                )
                .with_context(table.as_str())
            })?;
            if tbl.spec.column(filter_col).is_none() {
                return Err(ForgeError::new(
                    ERR_DATA_SCHEMA_VIOLATION,
                    format!("delete filter column '{table}.{filter_col}' does not exist"),
                ));
            }
            tbl.rows
                .iter()
                .filter(|stored| {
                    stored
                        .row
                        .get(filter_col)
                        .is_some_and(|v| v.matches_value(filter_val))
                })
                .cloned()
                .collect()
        };

        if matched_rows.is_empty() {
            return Ok(0);
        }

        let mut candidate = self.clone();
        let mut staged_ops = Vec::new();
        let delete_ids: BTreeSet<u64> = matched_rows.iter().map(|r| r.row_id).collect();

        if let Some(tbl_mut) = candidate.tables.get_mut(table) {
            tbl_mut.rows.retain(|r| !delete_ids.contains(&r.row_id));
        }
        for stored in &matched_rows {
            staged_ops.push(WalOp::DeleteRow {
                table: table.clone(),
                row_id: stored.row_id,
            });
        }

        // Enforce foreign keys from child tables referencing the deleted rows.
        for deleted in &matched_rows {
            enforce_parent_fk_on_delete(
                &mut candidate.tables,
                table,
                &deleted.row,
                &mut staged_ops,
            )?;
        }

        *self = candidate;
        ops.extend(staged_ops);
        Ok(matched_rows.len())
    }

    fn query_eq(
        &self,
        table: &Identifier,
        column: &Identifier,
        value: &ParamValue,
    ) -> Result<Vec<Row>> {
        let tbl = self.tables.get(table).ok_or_else(|| {
            ForgeError::new(
                ERR_DATA_TABLE_NOT_FOUND,
                format!("table '{table}' not found"),
            )
            .with_context(table.as_str())
        })?;
        if tbl.spec.column(column).is_none() {
            return Err(ForgeError::new(
                ERR_DATA_SCHEMA_VIOLATION,
                format!("query column '{table}.{column}' does not exist"),
            ));
        }
        Ok(tbl
            .rows
            .iter()
            .filter(|stored| {
                stored
                    .row
                    .get(column)
                    .is_some_and(|v| v.matches_value(value))
            })
            .map(|stored| stored.row.clone())
            .collect())
    }

    fn all_rows(&self, table: &Identifier) -> Result<Vec<Row>> {
        let tbl = self.tables.get(table).ok_or_else(|| {
            ForgeError::new(
                ERR_DATA_TABLE_NOT_FOUND,
                format!("table '{table}' not found"),
            )
            .with_context(table.as_str())
        })?;
        Ok(tbl.rows.iter().map(|s| s.row.clone()).collect())
    }

    fn stored_rows(&self, table: &Identifier) -> Result<Vec<StoredRow>> {
        let tbl = self.tables.get(table).ok_or_else(|| {
            ForgeError::new(
                ERR_DATA_TABLE_NOT_FOUND,
                format!("table '{table}' not found"),
            )
            .with_context(table.as_str())
        })?;
        Ok(tbl.rows.clone())
    }

    fn get_row_version(
        &self,
        table: &Identifier,
        key_col: &Identifier,
        key_val: &ParamValue,
    ) -> Result<Option<RowVersion>> {
        let tbl = self.tables.get(table).ok_or_else(|| {
            ForgeError::new(
                ERR_DATA_TABLE_NOT_FOUND,
                format!("table '{table}' not found"),
            )
            .with_context(table.as_str())
        })?;
        if tbl.spec.column(key_col).is_none() {
            return Err(ForgeError::new(
                ERR_DATA_SCHEMA_VIOLATION,
                format!("column '{table}.{key_col}' does not exist"),
            ));
        }
        let matches: Vec<RowVersion> = tbl
            .rows
            .iter()
            .filter(|s| s.row.get(key_col).is_some_and(|v| v.matches_value(key_val)))
            .map(|s| s.version)
            .collect();
        match matches.as_slice() {
            [] => Ok(None),
            [ver] => Ok(Some(*ver)),
            _ => Err(ForgeError::new(
                ERR_DATA_CONCURRENCY_CONFLICT,
                format!("get_row_version matched multiple rows for '{table}.{key_col}'"),
            )),
        }
    }

    fn count(&self, table: &Identifier) -> Result<usize> {
        let tbl = self.tables.get(table).ok_or_else(|| {
            ForgeError::new(
                ERR_DATA_TABLE_NOT_FOUND,
                format!("table '{table}' not found"),
            )
            .with_context(table.as_str())
        })?;
        Ok(tbl.rows.len())
    }
}

// ============================================================================
// Schema validation & foreign-key constraint enforcement helpers
// ============================================================================

fn validate_and_normalize_row(spec: &CreateTableSpec, mut row: Row) -> Result<Row> {
    for col_name in row.columns().keys() {
        if spec.column(col_name).is_none() {
            return Err(ForgeError::new(
                ERR_DATA_SCHEMA_VIOLATION,
                format!(
                    "row contains unknown column '{}' not defined in table '{}'",
                    col_name, spec.table
                ),
            ));
        }
    }

    let mut normalized = Row::new();
    for col in &spec.columns {
        let val = match row.columns().get(&col.name) {
            Some(v) => v.clone(),
            None => materialize_default(col),
        };
        validate_column_value(&spec.table, col, &val)?;
        normalized.insert(col.name.clone(), val);
    }
    // Consume `row` cleanly (already read all known columns).
    let _ = &mut row;
    Ok(normalized)
}

fn materialize_default(col: &DdlColumnDef) -> ParamValue {
    match &col.default {
        None | Some(DefaultValue::Null) => ParamValue::Null,
        Some(DefaultValue::Bool(b)) => ParamValue::Bool(*b),
        Some(DefaultValue::Int(i)) => ParamValue::I64(*i),
        Some(DefaultValue::Float(f)) => ParamValue::F64(*f),
        Some(DefaultValue::Text(s)) => ParamValue::Text(s.clone()),
        Some(DefaultValue::CurrentTimestamp) => {
            let secs = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0_i64, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
            match col.col_type {
                DdlColumnType::BigInt | DdlColumnType::Integer => ParamValue::I64(secs),
                _ => ParamValue::Text(format_unix_utc_iso8601(secs)),
            }
        }
    }
}

fn format_unix_utc_iso8601(unix_secs: i64) -> String {
    let secs = unix_secs.max(0);
    let days = secs / 86_400;
    let rem = secs % 86_400;
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;

    // Howard Hinnant's civil_from_days algorithm (pure integer, zero deps).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);

    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}Z")
}

fn validate_column_value(table: &Identifier, col: &DdlColumnDef, val: &ParamValue) -> Result<()> {
    if matches!(val, ParamValue::Null) {
        if !col.nullable {
            return Err(ForgeError::new(
                ERR_DATA_SCHEMA_VIOLATION,
                format!("NOT NULL constraint violated for '{table}.{}'", col.name),
            )
            .with_context(format!("{table}.{}", col.name)));
        }
        return Ok(());
    }

    let ok = match (col.col_type, val) {
        (DdlColumnType::Integer, ParamValue::I64(v)) => i32::try_from(*v).is_ok(),
        (DdlColumnType::BigInt, ParamValue::I64(_))
        | (DdlColumnType::Text, ParamValue::Text(_))
        | (DdlColumnType::Boolean, ParamValue::Bool(_))
        | (DdlColumnType::Double, ParamValue::F64(_))
        | (DdlColumnType::Blob, ParamValue::Bytes(_))
        | (DdlColumnType::TimestampUtc, ParamValue::Text(_) | ParamValue::I64(_))
        | (
            DdlColumnType::Decimal { .. },
            ParamValue::Text(_) | ParamValue::F64(_) | ParamValue::I64(_),
        ) => true,
        (DdlColumnType::VarChar(max_len), ParamValue::Text(s)) => {
            usize::try_from(max_len).is_ok_and(|limit| s.chars().count() <= limit)
        }
        _ => false,
    };

    if !ok {
        return Err(ForgeError::new(
            ERR_DATA_SCHEMA_VIOLATION,
            format!(
                "value does not conform to column type {:?} for '{table}.{}'",
                col.col_type, col.name
            ),
        )
        .with_context(format!("{table}.{}", col.name)));
    }
    Ok(())
}

fn check_uniqueness_constraints(
    spec: &CreateTableSpec,
    existing_rows: &[StoredRow],
    candidate: &Row,
    exclude_row_id: Option<u64>,
) -> Result<()> {
    // 1. PRIMARY KEY uniqueness.
    if !spec.primary_key.is_empty() {
        let cand_tuple = extract_tuple(candidate, &spec.primary_key);
        for existing in existing_rows {
            if Some(existing.row_id) == exclude_row_id {
                continue;
            }
            let existing_tuple = extract_tuple(&existing.row, &spec.primary_key);
            if tuples_match(&cand_tuple, &existing_tuple) {
                return Err(ForgeError::new(
                    ERR_DATA_SCHEMA_VIOLATION,
                    format!(
                        "PRIMARY KEY uniqueness constraint violated on table '{}'",
                        spec.table
                    ),
                )
                .with_context(spec.table.as_str()));
            }
        }
    }

    // 2. Column-level UNIQUE constraints (SQL semantics: NULL values are distinct).
    for col in &spec.columns {
        if !col.unique {
            continue;
        }
        let Some(val) = candidate.get(&col.name) else {
            continue;
        };
        if matches!(val, ParamValue::Null) {
            continue;
        }
        for existing in existing_rows {
            if Some(existing.row_id) == exclude_row_id {
                continue;
            }
            if existing
                .row
                .get(&col.name)
                .is_some_and(|other| !matches!(other, ParamValue::Null) && other.matches_value(val))
            {
                return Err(ForgeError::new(
                    ERR_DATA_SCHEMA_VIOLATION,
                    format!(
                        "UNIQUE constraint violated on '{}.{}'",
                        spec.table, col.name
                    ),
                )
                .with_context(format!("{}.{}", spec.table, col.name)));
            }
        }
    }

    Ok(())
}

fn check_child_foreign_keys(
    tables: &BTreeMap<Identifier, EmbeddedTable>,
    spec: &CreateTableSpec,
    candidate: &Row,
) -> Result<()> {
    for fk in &spec.foreign_keys {
        let child_tuple = extract_tuple(candidate, &fk.columns);
        // SQL MATCH SIMPLE: if any FK column is NULL, no parent lookup is required.
        if child_tuple.iter().any(|v| matches!(v, ParamValue::Null)) {
            continue;
        }

        let parent = tables.get(&fk.ref_table).ok_or_else(|| {
            ForgeError::new(
                ERR_DATA_SCHEMA_VIOLATION,
                format!(
                    "FOREIGN KEY violation on '{}': parent table '{}' does not exist",
                    spec.table, fk.ref_table
                ),
            )
        })?;

        let parent_exists = parent.rows.iter().any(|p_row| {
            let parent_tuple = extract_tuple(&p_row.row, &fk.ref_columns);
            tuples_match(&child_tuple, &parent_tuple)
        });
        if !parent_exists {
            return Err(ForgeError::new(
                ERR_DATA_SCHEMA_VIOLATION,
                format!(
                    "FOREIGN KEY constraint violated on '{}': referenced key not found in '{}'",
                    spec.table, fk.ref_table
                ),
            )
            .with_context(spec.table.as_str()));
        }
    }
    Ok(())
}

fn enforce_parent_fk_on_delete(
    tables: &mut BTreeMap<Identifier, EmbeddedTable>,
    parent_table: &Identifier,
    deleted_parent_row: &Row,
    ops: &mut Vec<WalOp>,
) -> Result<()> {
    // Collect referencing (child_table, fk) pairs first to satisfy borrow checker cleanly.
    let referencing: Vec<(Identifier, ForeignKeyDef)> = tables
        .iter()
        .flat_map(|(child_name, child_tbl)| {
            child_tbl
                .spec
                .foreign_keys
                .iter()
                .filter(|fk| &fk.ref_table == parent_table)
                .cloned()
                .map(|fk| (child_name.clone(), fk))
                .collect::<Vec<_>>()
        })
        .collect();

    for (child_name, fk) in referencing {
        let deleted_key = extract_tuple(deleted_parent_row, &fk.ref_columns);
        if deleted_key.iter().any(|v| matches!(v, ParamValue::Null)) {
            continue;
        }

        // If another remaining row in parent_table still holds this key, FK remains satisfied.
        let still_present = tables.get(parent_table).is_some_and(|pt| {
            pt.rows
                .iter()
                .any(|r| tuples_match(&extract_tuple(&r.row, &fk.ref_columns), &deleted_key))
        });
        if still_present {
            continue;
        }

        let matching_child_rows: Vec<StoredRow> = tables.get(&child_name).map_or_default(|ct| {
            ct.rows
                .iter()
                .filter(|cr| tuples_match(&extract_tuple(&cr.row, &fk.columns), &deleted_key))
                .cloned()
                .collect()
        });

        if matching_child_rows.is_empty() {
            continue;
        }

        match fk.on_delete.unwrap_or(ReferentialAction::Restrict) {
            ReferentialAction::NoAction | ReferentialAction::Restrict => {
                return Err(ForgeError::new(
                    ERR_DATA_SCHEMA_VIOLATION,
                    format!(
                        "FOREIGN KEY constraint prevented DELETE on '{parent_table}': referenced by '{child_name}'"
                    ),
                ));
            }
            ReferentialAction::Cascade => {
                let ids: BTreeSet<u64> = matching_child_rows.iter().map(|r| r.row_id).collect();
                if let Some(child_tbl) = tables.get_mut(&child_name) {
                    child_tbl.rows.retain(|r| !ids.contains(&r.row_id));
                }
                for child_row in &matching_child_rows {
                    ops.push(WalOp::DeleteRow {
                        table: child_name.clone(),
                        row_id: child_row.row_id,
                    });
                    enforce_parent_fk_on_delete(tables, &child_name, &child_row.row, ops)?;
                }
            }
            ReferentialAction::SetNull => {
                let child_spec =
                    tables
                        .get(&child_name)
                        .map(|t| t.spec.clone())
                        .ok_or_else(|| {
                            ForgeError::new(
                                ERR_DATA_TABLE_NOT_FOUND,
                                format!("table '{child_name}' missing"),
                            )
                        })?;
                for child_row in &matching_child_rows {
                    let mut updated_row = child_row.row.clone();
                    for col in &fk.columns {
                        updated_row.insert(col.clone(), ParamValue::Null);
                    }
                    let normalized = validate_and_normalize_row(&child_spec, updated_row)?;
                    let next_ver = child_row.version.next()?;
                    let stored = StoredRow {
                        row_id: child_row.row_id,
                        version: next_ver,
                        row: normalized,
                    };
                    if let Some(child_tbl) = tables.get_mut(&child_name)
                        && let Some(slot) = child_tbl
                            .rows
                            .iter_mut()
                            .find(|r| r.row_id == child_row.row_id)
                    {
                        *slot = stored.clone();
                    }
                    ops.push(WalOp::UpdateRow {
                        table: child_name.clone(),
                        stored,
                    });
                }
            }
        }
    }
    Ok(())
}

fn enforce_parent_fk_on_update(
    tables: &mut BTreeMap<Identifier, EmbeddedTable>,
    parent_table: &Identifier,
    old_parent_row: &Row,
    new_parent_row: &Row,
    ops: &mut Vec<WalOp>,
) -> Result<()> {
    let referencing: Vec<(Identifier, ForeignKeyDef)> = tables
        .iter()
        .flat_map(|(child_name, child_tbl)| {
            child_tbl
                .spec
                .foreign_keys
                .iter()
                .filter(|fk| &fk.ref_table == parent_table)
                .cloned()
                .map(|fk| (child_name.clone(), fk))
                .collect::<Vec<_>>()
        })
        .collect();

    for (child_name, fk) in referencing {
        let old_key = extract_tuple(old_parent_row, &fk.ref_columns);
        let new_key = extract_tuple(new_parent_row, &fk.ref_columns);
        if tuples_match(&old_key, &new_key) || old_key.iter().any(|v| matches!(v, ParamValue::Null))
        {
            continue;
        }

        let still_present = tables.get(parent_table).is_some_and(|pt| {
            pt.rows
                .iter()
                .any(|r| tuples_match(&extract_tuple(&r.row, &fk.ref_columns), &old_key))
        });
        if still_present {
            continue;
        }

        let matching_child_rows: Vec<StoredRow> = tables.get(&child_name).map_or_default(|ct| {
            ct.rows
                .iter()
                .filter(|cr| tuples_match(&extract_tuple(&cr.row, &fk.columns), &old_key))
                .cloned()
                .collect()
        });

        if matching_child_rows.is_empty() {
            continue;
        }

        match fk.on_update.unwrap_or(ReferentialAction::Restrict) {
            ReferentialAction::NoAction | ReferentialAction::Restrict => {
                return Err(ForgeError::new(
                    ERR_DATA_SCHEMA_VIOLATION,
                    format!(
                        "FOREIGN KEY constraint prevented UPDATE on '{parent_table}': referenced by '{child_name}'"
                    ),
                ));
            }
            ReferentialAction::Cascade | ReferentialAction::SetNull => {
                let is_cascade = matches!(fk.on_update, Some(ReferentialAction::Cascade));
                let child_spec =
                    tables
                        .get(&child_name)
                        .map(|t| t.spec.clone())
                        .ok_or_else(|| {
                            ForgeError::new(
                                ERR_DATA_TABLE_NOT_FOUND,
                                format!("table '{child_name}' missing"),
                            )
                        })?;
                for child_row in &matching_child_rows {
                    let mut updated_row = child_row.row.clone();
                    for (idx, col) in fk.columns.iter().enumerate() {
                        let next_val = if is_cascade {
                            new_key[idx].clone()
                        } else {
                            ParamValue::Null
                        };
                        updated_row.insert(col.clone(), next_val);
                    }
                    let normalized = validate_and_normalize_row(&child_spec, updated_row)?;
                    let next_ver = child_row.version.next()?;
                    let stored = StoredRow {
                        row_id: child_row.row_id,
                        version: next_ver,
                        row: normalized,
                    };
                    if let Some(child_tbl) = tables.get_mut(&child_name)
                        && let Some(slot) = child_tbl
                            .rows
                            .iter_mut()
                            .find(|r| r.row_id == child_row.row_id)
                    {
                        *slot = stored.clone();
                    }
                    ops.push(WalOp::UpdateRow {
                        table: child_name.clone(),
                        stored,
                    });
                }
            }
        }
    }
    Ok(())
}

fn extract_tuple(row: &Row, cols: &[Identifier]) -> Vec<ParamValue> {
    cols.iter()
        .map(|col| row.get(col).cloned().unwrap_or(ParamValue::Null))
        .collect()
}

fn tuples_match(left: &[ParamValue], right: &[ParamValue]) -> bool {
    left.len() == right.len()
        && left
            .iter()
            .zip(right.iter())
            .all(|(a, b)| a.matches_value(b))
}

// ============================================================================
// EmbeddedDatabase & EmbeddedTx
// ============================================================================

#[derive(Debug)]
struct WalBackend {
    dir: Option<PathBuf>,
    writer: Option<WalWriter>,
    next_tx_id: u64,
    last_lsn: u64,
}

/// Thread-safe, crash-safe embedded relational database backed by an IEEE CRC32
/// Write-Ahead Log and atomic snapshot compaction (or pure in-memory mode).
#[derive(Debug)]
pub struct EmbeddedDatabase {
    commit_lock: Mutex<WalBackend>,
    state: RwLock<DbState>,
    recovery_stats: RecoveryStats,
    drop_rollbacks: AtomicU64,
}

impl EmbeddedDatabase {
    /// Opens or creates a durable [`EmbeddedDatabase`] stored under `dir`.
    ///
    /// On open, cleans up any incomplete `.tmp` staging files from an earlier
    /// crash, loads `<dir>/db.snap` if present (verifying its CRC32 checksum),
    /// replays `<dir>/db.wal` (skipping already-snapshotted transactions,
    /// discarding uncommitted transactions, truncating any torn tail frame, and
    /// failing on mid-log corruption).
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_WAL_IO`] on filesystem errors or
    /// [`ERR_DATA_WAL_CORRUPTION`] if the snapshot or any non-tail WAL frame is
    /// corrupted.
    pub fn open(dir: impl AsRef<Path>) -> Result<Self> {
        let dir = dir.as_ref().to_path_buf();
        fs::create_dir_all(&dir).map_err(|err| {
            ForgeError::new(
                ERR_DATA_WAL_IO,
                format!(
                    "failed to create database directory '{}': {err}",
                    dir.display()
                ),
            )
        })?;

        // Clean up any stale temporary staging files left behind by an interrupted checkpoint.
        let _ = fs::remove_file(dir.join("db.snap.tmp"));
        let _ = fs::remove_file(dir.join("db.wal.tmp"));

        let snap_path = dir.join(SNAPSHOT_FILENAME);
        let wal_path = dir.join(WAL_FILENAME);

        let mut db_state = DbState::default();
        let mut checkpoint_lsn = 0_u64;
        let mut next_tx_id = 1_u64;
        let mut replayed_from_snapshot = false;

        if let Some(envelope) = read_snapshot(&snap_path)? {
            db_state = DbState::decode_snapshot(&envelope.payload)?;
            checkpoint_lsn = envelope.checkpoint_lsn;
            next_tx_id = next_tx_id.max(envelope.next_tx_id);
            replayed_from_snapshot = true;
        }

        let wal_file = WalFile::new(&wal_path);
        let (mut writer, replay) = wal_file.open_writer()?;

        let mut replayed_committed_txs = 0_u64;
        for tx in &replay.committed {
            if tx.commit_lsn <= checkpoint_lsn {
                continue;
            }
            for rec in &tx.records {
                if let Some(op) = WalOp::decode(rec)? {
                    db_state.apply_replayed_op(op)?;
                }
            }
            replayed_committed_txs += 1;
        }

        let last_lsn = checkpoint_lsn.max(replay.stats.last_lsn);
        writer.advance_lsn_floor(last_lsn);
        next_tx_id = next_tx_id.max(replay.max_tx_id.saturating_add(1));

        let mut stats = replay.stats;
        stats.committed_txs = replayed_committed_txs;
        stats.last_lsn = last_lsn;
        stats.replayed_from_snapshot = replayed_from_snapshot;
        if replayed_from_snapshot {
            stats.last_checkpoint_lsn = Some(checkpoint_lsn);
        }

        Ok(Self {
            commit_lock: Mutex::new(WalBackend {
                dir: Some(dir),
                writer: Some(writer),
                next_tx_id,
                last_lsn,
            }),
            state: RwLock::new(db_state),
            recovery_stats: stats,
            drop_rollbacks: AtomicU64::new(0),
        })
    }

    /// Creates a fast, pure in-memory [`EmbeddedDatabase`] with identical schema,
    /// transactional, optimistic concurrency, and relational query semantics.
    pub fn open_in_memory() -> Self {
        Self {
            commit_lock: Mutex::new(WalBackend {
                dir: None,
                writer: None,
                next_tx_id: 1,
                last_lsn: 0,
            }),
            state: RwLock::new(DbState::default()),
            recovery_stats: RecoveryStats::default(),
            drop_rollbacks: AtomicU64::new(0),
        }
    }

    /// Returns the filesystem path of the WAL file, or `None` for in-memory databases.
    pub fn wal_path(&self) -> Option<PathBuf> {
        self.commit_lock
            .lock()
            .ok()
            .and_then(|b| b.dir.as_ref().map(|d| d.join(WAL_FILENAME)))
    }

    /// Returns the filesystem path of the atomic snapshot file, or `None` for in-memory databases.
    pub fn snapshot_path(&self) -> Option<PathBuf> {
        self.commit_lock
            .lock()
            .ok()
            .and_then(|b| b.dir.as_ref().map(|d| d.join(SNAPSHOT_FILENAME)))
    }

    /// Returns the [`RecoveryStats`] recorded when this database was opened.
    pub const fn recovery_stats(&self) -> RecoveryStats {
        self.recovery_stats
    }

    /// Returns the count of uncommitted transactions automatically rolled back on [`Drop`].
    pub fn drop_rollback_count(&self) -> u64 {
        self.drop_rollbacks.load(AtomicOrdering::Relaxed)
    }

    /// Begins a new isolated ACID transaction ([`EmbeddedTx`]).
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_TX_CONFLICT`] if the internal state lock is poisoned.
    pub fn begin_tx(&self) -> Result<EmbeddedTx<'_>> {
        let guard = self.state.read().map_err(|_| {
            ForgeError::new(
                ERR_DATA_TX_CONFLICT,
                "embedded database state lock is poisoned",
            )
        })?;
        Ok(EmbeddedTx {
            db: self,
            base_version: guard.version,
            staged: guard.clone(),
            ops: Vec::new(),
            has_optimistic_check: false,
            finalized: false,
        })
    }

    /// Executes a single-operation durable write under `commit_lock`, allowing
    /// concurrent reads while serializing concurrent writers cleanly without
    /// spurious transaction conflicts.
    fn execute_serialized_write<T>(
        &self,
        op_fn: impl FnOnce(&mut DbState, &mut Vec<WalOp>) -> Result<T>,
    ) -> Result<T> {
        let mut backend = self.commit_lock.lock().map_err(|_| {
            ForgeError::new(
                ERR_DATA_TX_CONFLICT,
                "embedded database commit lock is poisoned",
            )
        })?;

        let mut candidate = {
            let guard = self.state.read().map_err(|_| {
                ForgeError::new(
                    ERR_DATA_TX_CONFLICT,
                    "embedded database state lock is poisoned",
                )
            })?;
            guard.clone()
        };

        let mut ops = Vec::new();
        let output = op_fn(&mut candidate, &mut ops)?;
        if ops.is_empty() {
            return Ok(output);
        }

        let mut frames = Vec::with_capacity(ops.len() + 2);
        frames.push((WalRecordTag::BeginTx, Vec::new()));
        for op in &ops {
            frames.push(op.encode()?);
        }
        frames.push((WalRecordTag::CommitTx, Vec::new()));

        let tx_id = backend.next_tx_id;
        if let Some(writer) = backend.writer.as_mut() {
            let new_lsn = writer.append_batch_and_sync(tx_id, &frames)?;
            backend.next_tx_id = tx_id.saturating_add(1);
            backend.last_lsn = new_lsn;
        }

        let mut live = self.state.write().map_err(|_| {
            ForgeError::new(
                ERR_DATA_TX_CONFLICT,
                "embedded database state lock is poisoned",
            )
        })?;
        candidate.version = live.version.saturating_add(1);
        *live = candidate;
        Ok(output)
    }

    /// Creates a new table atomically using `spec`.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_TABLE_EXISTS`], [`ERR_DATA_INVALID_DDL`],
    /// [`ERR_DATA_SCHEMA_VIOLATION`], or [`ERR_DATA_WAL_IO`].
    pub fn create_table(&self, spec: &CreateTableSpec) -> Result<()> {
        self.execute_serialized_write(|state, ops| state.create_table(spec, ops))
    }

    /// Drops `table` atomically. Returns `Ok(true)` if dropped, or `Ok(false)`
    /// when `if_exists` is `true` and the table did not exist.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_TABLE_NOT_FOUND`], [`ERR_DATA_SCHEMA_VIOLATION`], or
    /// [`ERR_DATA_WAL_IO`].
    pub fn drop_table(&self, table: &Identifier, if_exists: bool) -> Result<bool> {
        self.execute_serialized_write(|state, ops| state.drop_table(table, if_exists, ops))
    }

    /// Returns `true` if `table` currently exists in the committed database.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_TX_CONFLICT`] if the internal lock is poisoned.
    pub fn has_table(&self, table: &Identifier) -> Result<bool> {
        let guard = self.state.read().map_err(|_| {
            ForgeError::new(
                ERR_DATA_TX_CONFLICT,
                "embedded database state lock is poisoned",
            )
        })?;
        Ok(guard.tables.contains_key(table))
    }

    /// Returns the sorted list of existing table identifiers.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_TX_CONFLICT`] if the internal lock is poisoned.
    pub fn table_names(&self) -> Result<Vec<Identifier>> {
        let guard = self.state.read().map_err(|_| {
            ForgeError::new(
                ERR_DATA_TX_CONFLICT,
                "embedded database state lock is poisoned",
            )
        })?;
        Ok(guard.tables.keys().cloned().collect())
    }

    /// Returns the [`CreateTableSpec`] of `table`, if it exists.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_TX_CONFLICT`] if the internal lock is poisoned.
    pub fn table_spec(&self, table: &Identifier) -> Result<Option<CreateTableSpec>> {
        let guard = self.state.read().map_err(|_| {
            ForgeError::new(
                ERR_DATA_TX_CONFLICT,
                "embedded database state lock is poisoned",
            )
        })?;
        Ok(guard.tables.get(table).map(|t| t.spec.clone()))
    }

    /// Inserts a row atomically and returns the committed [`StoredRow`] with
    /// [`RowVersion::INITIAL`].
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_TABLE_NOT_FOUND`], [`ERR_DATA_SCHEMA_VIOLATION`], or
    /// [`ERR_DATA_WAL_IO`].
    pub fn insert(&self, table: &Identifier, row: Row) -> Result<StoredRow> {
        self.execute_serialized_write(|state, ops| state.insert_row(table, row, ops))
    }

    /// Updates all committed rows in `table` where `filter_col == filter_val`
    /// atomically, returning the count of modified rows.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_TABLE_NOT_FOUND`], [`ERR_DATA_SCHEMA_VIOLATION`], or
    /// [`ERR_DATA_WAL_IO`].
    pub fn update(
        &self,
        table: &Identifier,
        filter_col: &Identifier,
        filter_val: &ParamValue,
        updates: &[(Identifier, ParamValue)],
    ) -> Result<usize> {
        self.execute_serialized_write(|state, ops| {
            let (count, _) =
                state.update_matching(table, filter_col, filter_val, updates, None, ops)?;
            Ok(count)
        })
    }

    /// Performs a durable optimistic-concurrency update on the unique row matching
    /// `key_col == key_val`, verifying its [`RowVersion`] equals `expected_version`
    /// and advancing it to `expected_version + 1`.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_CONCURRENCY_CONFLICT`] on missing row, non-unique match,
    /// stale version, or concurrent commit conflict; propagates schema and I/O errors.
    pub fn update_with_version(
        &self,
        table: &Identifier,
        key_col: &Identifier,
        key_val: &ParamValue,
        expected_version: RowVersion,
        updates: &[(Identifier, ParamValue)],
    ) -> Result<RowVersion> {
        self.execute_serialized_write(|state, ops| {
            let (_, next_ver) = state.update_matching(
                table,
                key_col,
                key_val,
                updates,
                Some(expected_version),
                ops,
            )?;
            next_ver.ok_or_else(|| {
                ForgeError::new(
                    ERR_DATA_CONCURRENCY_CONFLICT,
                    "optimistic update did not produce an updated row version",
                )
            })
        })
    }

    /// Deletes all committed rows in `table` where `filter_col == filter_val`
    /// atomically, returning the count of deleted rows.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_TABLE_NOT_FOUND`], [`ERR_DATA_SCHEMA_VIOLATION`], or
    /// [`ERR_DATA_WAL_IO`].
    pub fn delete(
        &self,
        table: &Identifier,
        filter_col: &Identifier,
        filter_val: &ParamValue,
    ) -> Result<usize> {
        self.execute_serialized_write(|state, ops| {
            state.delete_matching(table, filter_col, filter_val, ops)
        })
    }

    /// Returns all committed rows in `table`.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_TABLE_NOT_FOUND`] or [`ERR_DATA_TX_CONFLICT`].
    pub fn all_rows(&self, table: &Identifier) -> Result<Vec<Row>> {
        let guard = self.state.read().map_err(|_| {
            ForgeError::new(
                ERR_DATA_TX_CONFLICT,
                "embedded database state lock is poisoned",
            )
        })?;
        guard.all_rows(table)
    }

    /// Returns all committed [`StoredRow`] entries (including internal `row_id`
    /// and [`RowVersion`]) in `table`.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_TABLE_NOT_FOUND`] or [`ERR_DATA_TX_CONFLICT`].
    pub fn stored_rows(&self, table: &Identifier) -> Result<Vec<StoredRow>> {
        let guard = self.state.read().map_err(|_| {
            ForgeError::new(
                ERR_DATA_TX_CONFLICT,
                "embedded database state lock is poisoned",
            )
        })?;
        guard.stored_rows(table)
    }

    /// Returns the committed [`RowVersion`] for the unique row matching
    /// `key_col == key_val`, or `Ok(None)` if absent.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_TABLE_NOT_FOUND`], [`ERR_DATA_SCHEMA_VIOLATION`],
    /// [`ERR_DATA_CONCURRENCY_CONFLICT`], or [`ERR_DATA_TX_CONFLICT`].
    pub fn get_row_version(
        &self,
        table: &Identifier,
        key_col: &Identifier,
        key_val: &ParamValue,
    ) -> Result<Option<RowVersion>> {
        let guard = self.state.read().map_err(|_| {
            ForgeError::new(
                ERR_DATA_TX_CONFLICT,
                "embedded database state lock is poisoned",
            )
        })?;
        guard.get_row_version(table, key_col, key_val)
    }

    /// Executes a [`SelectBuilder`] query against a consistent snapshot of the
    /// committed database state.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_TABLE_NOT_FOUND`], [`ERR_DATA_SCHEMA_VIOLATION`],
    /// [`ERR_DATA_INVALID_QUERY`], or [`ERR_DATA_TX_CONFLICT`].
    pub fn execute_select(&self, builder: &SelectBuilder) -> Result<Vec<Row>> {
        let plan = QueryPlan::from_select(builder)?;
        self.execute_plan(&plan)
    }

    /// Executes a compiled [`QueryPlan`] against a consistent snapshot of the
    /// committed database state.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_TABLE_NOT_FOUND`], [`ERR_DATA_SCHEMA_VIOLATION`],
    /// [`ERR_DATA_INVALID_QUERY`], or [`ERR_DATA_TX_CONFLICT`].
    pub fn execute_plan(&self, plan: &QueryPlan) -> Result<Vec<Row>> {
        let guard = self.state.read().map_err(|_| {
            ForgeError::new(
                ERR_DATA_TX_CONFLICT,
                "embedded database state lock is poisoned",
            )
        })?;
        execute_query_plan(&guard, plan)
    }

    /// Performs an atomic snapshot checkpoint and WAL compaction.
    ///
    /// Writes a CRC32-protected snapshot to `<dir>/db.snap.tmp`, calls
    /// `sync_data`, atomically replaces `<dir>/db.snap`, and rotates
    /// `<dir>/db.wal` to a compact file containing a single checkpoint marker.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_TX_CONFLICT`] if a lock is poisoned, or
    /// [`ERR_DATA_WAL_IO`] / [`ERR_DATA_WAL_CORRUPTION`] on persistence failure.
    pub fn checkpoint(&self) -> Result<CheckpointStats> {
        // Lock ordering invariant: acquire commit_lock before state.
        let mut backend = self.commit_lock.lock().map_err(|_| {
            ForgeError::new(
                ERR_DATA_TX_CONFLICT,
                "embedded database commit lock is poisoned",
            )
        })?;
        let state_guard = self.state.read().map_err(|_| {
            ForgeError::new(
                ERR_DATA_TX_CONFLICT,
                "embedded database state lock is poisoned",
            )
        })?;

        let tables = state_guard.tables.len();
        let rows: usize = state_guard.tables.values().map(|t| t.rows.len()).sum();

        let Some(dir) = backend.dir.clone() else {
            return Ok(CheckpointStats {
                tables,
                rows,
                snapshot_bytes: 0,
                wal_bytes_before: 0,
                wal_bytes_after: 0,
                last_lsn: backend.last_lsn,
            });
        };

        let payload = state_guard.encode_snapshot()?;
        drop(state_guard);

        let wal_bytes_before = backend.writer.as_ref().map_or(0, WalWriter::file_len);
        let checkpoint_lsn = backend.last_lsn;
        let next_tx_id = backend.next_tx_id;

        let snap_path = dir.join(SNAPSHOT_FILENAME);
        let envelope = SnapshotEnvelope {
            checkpoint_lsn,
            next_tx_id,
            payload,
        };
        let snapshot_bytes = write_snapshot_atomic(&snap_path, &envelope)?;

        let marker_lsn = checkpoint_lsn.checked_add(1).ok_or_else(|| {
            ForgeError::new(
                ERR_DATA_WAL_CORRUPTION,
                "WAL LSN counter overflowed u64::MAX",
            )
        })?;

        // Drop the open WAL writer handle before atomic rename (required on Windows).
        backend.writer = None;
        let wal_file = WalFile::new(dir.join(WAL_FILENAME));
        let (new_writer, wal_bytes_after) =
            wal_file.rotate_with_checkpoint(checkpoint_lsn, marker_lsn)?;
        backend.writer = Some(new_writer);
        backend.last_lsn = marker_lsn;

        Ok(CheckpointStats {
            tables,
            rows,
            snapshot_bytes,
            wal_bytes_before,
            wal_bytes_after,
            last_lsn: marker_lsn,
        })
    }

    /// Executes a deterministic readiness health probe returning a
    /// [`DatabaseHealthReport`], verifying transactional start/rollback and
    /// reporting current table and row counts.
    pub fn health_probe(&self, name: impl Into<String>) -> DatabaseHealthReport {
        let name = name.into();
        let started = Instant::now();

        let tx = match self.begin_tx() {
            Ok(tx) => tx,
            Err(err) => {
                return DatabaseHealthReport {
                    name,
                    status: DatabaseHealthStatus::Unhealthy,
                    latency_ms: elapsed_ms(started),
                    detail: format!("failed to begin readiness transaction: {err}"),
                };
            }
        };

        let table_count = tx.staged.tables.len();
        let row_count: usize = tx.staged.tables.values().map(|t| t.rows.len()).sum();
        if let Err(err) = tx.rollback() {
            return DatabaseHealthReport {
                name,
                status: DatabaseHealthStatus::Unhealthy,
                latency_ms: elapsed_ms(started),
                detail: format!("readiness transaction rollback failed: {err}"),
            };
        }

        let mode = match self.commit_lock.lock() {
            Ok(guard) if guard.dir.is_some() => "durable-wal",
            Ok(_) => "in-memory",
            Err(_) => {
                return DatabaseHealthReport {
                    name,
                    status: DatabaseHealthStatus::Unhealthy,
                    latency_ms: elapsed_ms(started),
                    detail: String::from("commit lock is poisoned"),
                };
            }
        };

        DatabaseHealthReport {
            name,
            status: DatabaseHealthStatus::Healthy,
            latency_ms: elapsed_ms(started),
            detail: format!(
                "embedded database ({mode}) healthy: {table_count} table(s), {row_count} row(s)"
            ),
        }
    }
}

/// Isolated ACID transaction handle over an [`EmbeddedDatabase`].
///
/// Mutations are staged in memory until [`EmbeddedTx::commit`] writes and syncs
/// them atomically to the WAL and publishes them into live state. Calling
/// [`EmbeddedTx::rollback`] or dropping the handle without committing leaves
/// zero partial mutations in memory or on disk.
#[derive(Debug)]
pub struct EmbeddedTx<'a> {
    db: &'a EmbeddedDatabase,
    base_version: u64,
    staged: DbState,
    ops: Vec<WalOp>,
    has_optimistic_check: bool,
    finalized: bool,
}

impl EmbeddedTx<'_> {
    /// Creates a table inside this transaction using `spec`.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_TABLE_EXISTS`], [`ERR_DATA_INVALID_DDL`], or
    /// [`ERR_DATA_SCHEMA_VIOLATION`].
    pub fn create_table(&mut self, spec: &CreateTableSpec) -> Result<()> {
        self.staged.create_table(spec, &mut self.ops)
    }

    /// Drops a table inside this transaction.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_TABLE_NOT_FOUND`] or [`ERR_DATA_SCHEMA_VIOLATION`].
    pub fn drop_table(&mut self, table: &Identifier, if_exists: bool) -> Result<bool> {
        self.staged.drop_table(table, if_exists, &mut self.ops)
    }

    /// Returns `true` if `table` exists in this transaction's view.
    pub fn has_table(&self, table: &Identifier) -> bool {
        self.staged.tables.contains_key(table)
    }

    /// Inserts a validated row inside this transaction, returning the staged
    /// [`StoredRow`] with [`RowVersion::INITIAL`].
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_TABLE_NOT_FOUND`] or [`ERR_DATA_SCHEMA_VIOLATION`].
    pub fn insert(&mut self, table: &Identifier, row: Row) -> Result<StoredRow> {
        self.staged.insert_row(table, row, &mut self.ops)
    }

    /// Updates matching rows where `filter_col == filter_val`, returning the
    /// count of modified rows.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_TABLE_NOT_FOUND`] or [`ERR_DATA_SCHEMA_VIOLATION`].
    pub fn update(
        &mut self,
        table: &Identifier,
        filter_col: &Identifier,
        filter_val: &ParamValue,
        updates: &[(Identifier, ParamValue)],
    ) -> Result<usize> {
        let (count, _) = self.staged.update_matching(
            table,
            filter_col,
            filter_val,
            updates,
            None,
            &mut self.ops,
        )?;
        Ok(count)
    }

    /// Optimistically updates the unique row matching `key_col == key_val` if
    /// its [`RowVersion`] equals `expected_version`, returning the incremented
    /// [`RowVersion`].
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_CONCURRENCY_CONFLICT`] on missing row, multiple
    /// matching rows, or version mismatch; propagates schema errors.
    pub fn update_with_version(
        &mut self,
        table: &Identifier,
        key_col: &Identifier,
        key_val: &ParamValue,
        expected_version: RowVersion,
        updates: &[(Identifier, ParamValue)],
    ) -> Result<RowVersion> {
        self.has_optimistic_check = true;
        let (_, new_ver) = self.staged.update_matching(
            table,
            key_col,
            key_val,
            updates,
            Some(expected_version),
            &mut self.ops,
        )?;
        new_ver.ok_or_else(|| {
            ForgeError::new(
                ERR_DATA_CONCURRENCY_CONFLICT,
                "optimistic update did not produce an updated row version",
            )
        })
    }

    /// Deletes matching rows where `filter_col == filter_val`, returning the
    /// count of deleted rows.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_TABLE_NOT_FOUND`] or [`ERR_DATA_SCHEMA_VIOLATION`].
    pub fn delete(
        &mut self,
        table: &Identifier,
        filter_col: &Identifier,
        filter_val: &ParamValue,
    ) -> Result<usize> {
        self.staged
            .delete_matching(table, filter_col, filter_val, &mut self.ops)
    }

    /// Returns all rows currently visible in `table` within this transaction.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_TABLE_NOT_FOUND`].
    pub fn all_rows(&self, table: &Identifier) -> Result<Vec<Row>> {
        self.staged.all_rows(table)
    }

    /// Returns all [`StoredRow`] entries currently visible in `table`.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_TABLE_NOT_FOUND`].
    pub fn stored_rows(&self, table: &Identifier) -> Result<Vec<StoredRow>> {
        self.staged.stored_rows(table)
    }

    /// Returns the [`RowVersion`] of the unique row matching `key_col == key_val`.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_TABLE_NOT_FOUND`], [`ERR_DATA_SCHEMA_VIOLATION`], or
    /// [`ERR_DATA_CONCURRENCY_CONFLICT`].
    pub fn get_row_version(
        &self,
        table: &Identifier,
        key_col: &Identifier,
        key_val: &ParamValue,
    ) -> Result<Option<RowVersion>> {
        self.staged.get_row_version(table, key_col, key_val)
    }

    /// Queries rows in `table` where `column == value` within this transaction.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_TABLE_NOT_FOUND`] or [`ERR_DATA_SCHEMA_VIOLATION`].
    pub fn query_eq(
        &self,
        table: &Identifier,
        column: &Identifier,
        value: &ParamValue,
    ) -> Result<Vec<Row>> {
        self.staged.query_eq(table, column, value)
    }

    /// Returns the row count of `table` within this transaction.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_TABLE_NOT_FOUND`].
    pub fn count(&self, table: &Identifier) -> Result<usize> {
        self.staged.count(table)
    }

    /// Executes a [`SelectBuilder`] against this transaction's staged view.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_TABLE_NOT_FOUND`], [`ERR_DATA_SCHEMA_VIOLATION`], or
    /// [`ERR_DATA_INVALID_QUERY`].
    pub fn execute_select(&self, builder: &SelectBuilder) -> Result<Vec<Row>> {
        let plan = QueryPlan::from_select(builder)?;
        self.execute_plan(&plan)
    }

    /// Executes a [`QueryPlan`] against this transaction's staged view.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_TABLE_NOT_FOUND`], [`ERR_DATA_SCHEMA_VIOLATION`], or
    /// [`ERR_DATA_INVALID_QUERY`].
    pub fn execute_plan(&self, plan: &QueryPlan) -> Result<Vec<Row>> {
        execute_query_plan(&self.staged, plan)
    }

    /// Atomically persists all staged mutations to the WAL (`sync_data`) and
    /// publishes them to the [`EmbeddedDatabase`].
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_CONCURRENCY_CONFLICT`] or [`ERR_DATA_TX_CONFLICT`] if
    /// another transaction committed concurrently, or [`ERR_DATA_WAL_IO`] if WAL
    /// persistence fails.
    pub fn commit(mut self) -> Result<()> {
        if self.ops.is_empty() {
            self.finalized = true;
            return Ok(());
        }

        // Encode all WAL frames upfront before acquiring locks.
        let mut frames = Vec::with_capacity(self.ops.len() + 2);
        frames.push((WalRecordTag::BeginTx, Vec::new()));
        for op in &self.ops {
            frames.push(op.encode()?);
        }
        frames.push((WalRecordTag::CommitTx, Vec::new()));

        // Strict lock ordering: commit_lock -> state.write().
        let mut backend = self.db.commit_lock.lock().map_err(|_| {
            ForgeError::new(
                ERR_DATA_TX_CONFLICT,
                "embedded database commit lock is poisoned",
            )
        })?;
        let mut live = self.db.state.write().map_err(|_| {
            ForgeError::new(
                ERR_DATA_TX_CONFLICT,
                "embedded database state lock is poisoned",
            )
        })?;

        if live.version != self.base_version {
            self.finalized = true;
            let code = if self.has_optimistic_check {
                ERR_DATA_CONCURRENCY_CONFLICT
            } else {
                ERR_DATA_TX_CONFLICT
            };
            return Err(ForgeError::new(
                code,
                "concurrent transaction committed before this transaction could commit",
            ));
        }

        let tx_id = backend.next_tx_id;
        if let Some(writer) = backend.writer.as_mut() {
            let new_lsn = writer.append_batch_and_sync(tx_id, &frames)?;
            backend.next_tx_id = tx_id.saturating_add(1);
            backend.last_lsn = new_lsn;
        }

        let mut next_state = std::mem::take(&mut self.staged);
        next_state.version = self.base_version.saturating_add(1);
        *live = next_state;
        self.finalized = true;
        Ok(())
    }

    /// Explicitly discards all staged changes, leaving both memory and disk untouched.
    ///
    /// # Errors
    ///
    /// Infallible; returns `Ok(())`.
    pub fn rollback(mut self) -> Result<()> {
        self.finalized = true;
        self.ops.clear();
        Ok(())
    }
}

impl Drop for EmbeddedTx<'_> {
    fn drop(&mut self) {
        if !self.finalized {
            self.db.drop_rollbacks.fetch_add(1, AtomicOrdering::Relaxed);
            self.ops.clear();
        }
    }
}

// ============================================================================
// DataStore & Transaction trait integration
// ============================================================================

impl Transaction for EmbeddedTx<'_> {
    fn create_table(&mut self, schema: TableSchema) -> Result<()> {
        let spec = CreateTableSpec::from_table_schema(&schema)?;
        Self::create_table(self, &spec)
    }

    fn has_table(&self, table: &Identifier) -> bool {
        Self::has_table(self, table)
    }

    fn insert_row(&mut self, table: &Identifier, row: Row) -> Result<()> {
        let _ = Self::insert(self, table, row)?;
        Ok(())
    }

    fn query_eq(
        &self,
        table: &Identifier,
        column: &Identifier,
        value: &ParamValue,
    ) -> Result<Vec<Row>> {
        Self::query_eq(self, table, column, value)
    }

    fn all_rows(&self, table: &Identifier) -> Result<Vec<Row>> {
        Self::all_rows(self, table)
    }

    fn update_eq(
        &mut self,
        table: &Identifier,
        filter_col: &Identifier,
        filter_val: &ParamValue,
        updates: &[(Identifier, ParamValue)],
    ) -> Result<usize> {
        Self::update(self, table, filter_col, filter_val, updates)
    }

    fn delete_eq(
        &mut self,
        table: &Identifier,
        column: &Identifier,
        value: &ParamValue,
    ) -> Result<usize> {
        Self::delete(self, table, column, value)
    }

    fn count(&self, table: &Identifier) -> Result<usize> {
        Self::count(self, table)
    }

    fn commit(self) -> Result<()> {
        Self::commit(self)
    }

    fn rollback(self) -> Result<()> {
        Self::rollback(self)
    }
}

impl DataStore for EmbeddedDatabase {
    type Tx<'a> = EmbeddedTx<'a>;

    fn create_table(&self, schema: TableSchema) -> Result<()> {
        let spec = CreateTableSpec::from_table_schema(&schema)?;
        Self::create_table(self, &spec)
    }

    fn has_table(&self, table: &Identifier) -> Result<bool> {
        Self::has_table(self, table)
    }

    fn insert_row(&self, table: &Identifier, row: Row) -> Result<()> {
        let _ = Self::insert(self, table, row)?;
        Ok(())
    }

    fn query_eq(
        &self,
        table: &Identifier,
        column: &Identifier,
        value: &ParamValue,
    ) -> Result<Vec<Row>> {
        let guard = self.state.read().map_err(|_| {
            ForgeError::new(
                ERR_DATA_TX_CONFLICT,
                "embedded database state lock is poisoned",
            )
        })?;
        guard.query_eq(table, column, value)
    }

    fn all_rows(&self, table: &Identifier) -> Result<Vec<Row>> {
        Self::all_rows(self, table)
    }

    fn update_eq(
        &self,
        table: &Identifier,
        filter_col: &Identifier,
        filter_val: &ParamValue,
        updates: &[(Identifier, ParamValue)],
    ) -> Result<usize> {
        Self::update(self, table, filter_col, filter_val, updates)
    }

    fn delete_eq(
        &self,
        table: &Identifier,
        column: &Identifier,
        value: &ParamValue,
    ) -> Result<usize> {
        Self::delete(self, table, column, value)
    }

    fn count(&self, table: &Identifier) -> Result<usize> {
        let guard = self.state.read().map_err(|_| {
            ForgeError::new(
                ERR_DATA_TX_CONFLICT,
                "embedded database state lock is poisoned",
            )
        })?;
        guard.count(table)
    }

    fn begin_transaction(&self) -> Result<Self::Tx<'_>> {
        Self::begin_tx(self)
    }
}

// ============================================================================
// Relational Query Executor
// ============================================================================

#[derive(Debug, Clone)]
struct EvalCell {
    table: Identifier,
    alias: Option<Identifier>,
    column: Identifier,
    value: ParamValue,
}

#[derive(Debug, Clone)]
struct EvalRow {
    cells: Vec<EvalCell>,
}

impl EvalRow {
    fn from_table_row(
        table: &Identifier,
        alias: Option<&Identifier>,
        spec: &CreateTableSpec,
        row: &Row,
    ) -> Self {
        let mut cells = Vec::with_capacity(spec.columns.len());
        for col in &spec.columns {
            let val = row.get(&col.name).cloned().unwrap_or(ParamValue::Null);
            cells.push(EvalCell {
                table: table.clone(),
                alias: alias.cloned(),
                column: col.name.clone(),
                value: val,
            });
        }
        Self { cells }
    }

    fn null_padded(table: &Identifier, alias: Option<&Identifier>, spec: &CreateTableSpec) -> Self {
        let mut cells = Vec::with_capacity(spec.columns.len());
        for col in &spec.columns {
            cells.push(EvalCell {
                table: table.clone(),
                alias: alias.cloned(),
                column: col.name.clone(),
                value: ParamValue::Null,
            });
        }
        Self { cells }
    }

    fn combined(&self, other: &Self) -> Self {
        let mut cells = Vec::with_capacity(self.cells.len() + other.cells.len());
        cells.extend(self.cells.iter().cloned());
        cells.extend(other.cells.iter().cloned());
        Self { cells }
    }

    fn resolve(&self, col_ref: &ColumnRef) -> Result<&ParamValue> {
        let mut found: Option<&ParamValue> = None;
        for cell in &self.cells {
            if &cell.column != col_ref.column() {
                continue;
            }
            let qual_matches = match col_ref.qualifier() {
                None => true,
                Some(q) => cell.alias.as_ref() == Some(q) || &cell.table == q,
            };
            if qual_matches {
                if found.is_some() {
                    return Err(ForgeError::new(
                        ERR_DATA_INVALID_QUERY,
                        format!("ambiguous column reference '{}'", col_ref.column()),
                    ));
                }
                found = Some(&cell.value);
            }
        }
        found.ok_or_else(|| {
            ForgeError::new(
                ERR_DATA_SCHEMA_VIOLATION,
                format!("column '{}' not found in query scope", col_ref.column()),
            )
        })
    }
}

#[derive(Debug, Clone)]
struct ScopeSchema {
    /// `(table_name, optional_alias, column_name)` for static column validation even when 0 rows exist.
    entries: Vec<(Identifier, Option<Identifier>, Identifier)>,
}

impl ScopeSchema {
    fn from_table(table: &Identifier, alias: Option<&Identifier>, spec: &CreateTableSpec) -> Self {
        let entries = spec
            .columns
            .iter()
            .map(|c| (table.clone(), alias.cloned(), c.name.clone()))
            .collect();
        Self { entries }
    }

    fn extend_table(
        &mut self,
        table: &Identifier,
        alias: Option<&Identifier>,
        spec: &CreateTableSpec,
    ) {
        for c in &spec.columns {
            self.entries
                .push((table.clone(), alias.cloned(), c.name.clone()));
        }
    }

    fn validate_col_ref(&self, col_ref: &ColumnRef) -> Result<()> {
        let mut matches = 0_usize;
        for (table, alias, col) in &self.entries {
            if col != col_ref.column() {
                continue;
            }
            let qual_matches = match col_ref.qualifier() {
                None => true,
                Some(q) => alias.as_ref() == Some(q) || table == q,
            };
            if qual_matches {
                matches += 1;
            }
        }
        match matches {
            0 => Err(ForgeError::new(
                ERR_DATA_SCHEMA_VIOLATION,
                format!(
                    "column '{}' does not exist in query scope",
                    col_ref.column()
                ),
            )),
            1 => Ok(()),
            _ => Err(ForgeError::new(
                ERR_DATA_INVALID_QUERY,
                format!("ambiguous column reference '{}'", col_ref.column()),
            )),
        }
    }
}

/// Wrapper providing a total `Eq` + `Ord` ordering for `GROUP BY` keys (treating
/// `NULL == NULL` as required by SQL `GROUP BY`).
#[derive(Debug, Clone)]
struct GroupKeyValue(ParamValue);

impl PartialEq for GroupKeyValue {
    fn eq(&self, other: &Self) -> bool {
        cmp_param_total(&self.0, &other.0) == Ordering::Equal
    }
}

impl Eq for GroupKeyValue {}

impl PartialOrd for GroupKeyValue {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for GroupKeyValue {
    fn cmp(&self, other: &Self) -> Ordering {
        cmp_param_total(&self.0, &other.0)
    }
}

struct ProjectedEntry {
    output: Row,
    source_rows: Vec<EvalRow>,
}

fn execute_query_plan(state: &DbState, plan: &QueryPlan) -> Result<Vec<Row>> {
    // 1. Load primary FROM table and execute JOINs.
    let (scope, current_rows) = load_from_and_joins(state, plan)?;

    // 2. Validate WHERE / GROUP BY / HAVING / SELECT column references upfront.
    validate_plan_references(&scope, plan)?;

    // 3. Apply WHERE predicates (compound AND).
    let mut filtered = Vec::with_capacity(current_rows.len());
    for row in current_rows {
        if eval_where_all(&row, &plan.predicates)? {
            filtered.push(row);
        }
    }

    // 4. GROUP BY, Aggregates, HAVING, and SELECT projection.
    let is_aggregate = !plan.group_by.is_empty()
        || !plan.having.is_empty()
        || plan.projections.iter().any(|p| {
            matches!(
                p,
                SelectProjection::CountAll { .. } | SelectProjection::Aggregate { .. }
            )
        });

    let mut entries = if is_aggregate {
        execute_grouped_and_having(filtered, plan)?
    } else {
        execute_non_grouped(filtered, plan)?
    };

    // 5. Multi-column ORDER BY with deterministic NULL ordering.
    if !plan.order_by.is_empty() {
        entries = apply_order_by(entries, &plan.order_by)?;
    }

    // 6. OFFSET and LIMIT pagination.
    let offset = plan
        .offset
        .map_or(0_usize, |v| usize::try_from(v).unwrap_or(usize::MAX));
    let iter = entries.into_iter().skip(offset);
    let rows: Vec<Row> = match plan.limit {
        Some(lim) => {
            let take_n = usize::try_from(lim).unwrap_or(usize::MAX);
            iter.take(take_n).map(|e| e.output).collect()
        }
        None => iter.map(|e| e.output).collect(),
    };

    Ok(rows)
}

fn load_from_and_joins(state: &DbState, plan: &QueryPlan) -> Result<(ScopeSchema, Vec<EvalRow>)> {
    let base_tbl = state.tables.get(&plan.table).ok_or_else(|| {
        ForgeError::new(
            ERR_DATA_TABLE_NOT_FOUND,
            format!("table '{}' not found", plan.table),
        )
        .with_context(plan.table.as_str())
    })?;

    let mut scope = ScopeSchema::from_table(&plan.table, plan.table_alias.as_ref(), &base_tbl.spec);
    let mut current_rows: Vec<EvalRow> = base_tbl
        .rows
        .iter()
        .map(|s| {
            EvalRow::from_table_row(
                &plan.table,
                plan.table_alias.as_ref(),
                &base_tbl.spec,
                &s.row,
            )
        })
        .collect();

    for join in &plan.joins {
        let right_tbl = state.tables.get(&join.table).ok_or_else(|| {
            ForgeError::new(
                ERR_DATA_TABLE_NOT_FOUND,
                format!("joined table '{}' not found", join.table),
            )
            .with_context(join.table.as_str())
        })?;
        scope.extend_table(&join.table, join.alias.as_ref(), &right_tbl.spec);
        scope.validate_col_ref(&join.left_col)?;
        scope.validate_col_ref(&join.right_col)?;

        let right_eval_rows: Vec<EvalRow> = right_tbl
            .rows
            .iter()
            .map(|s| {
                EvalRow::from_table_row(&join.table, join.alias.as_ref(), &right_tbl.spec, &s.row)
            })
            .collect();
        let right_null = EvalRow::null_padded(&join.table, join.alias.as_ref(), &right_tbl.spec);

        let mut joined = Vec::new();
        for left_row in &current_rows {
            let mut matched = false;
            for right_row in &right_eval_rows {
                let combined = left_row.combined(right_row);
                let lv = combined.resolve(&join.left_col)?;
                let rv = combined.resolve(&join.right_col)?;
                if !matches!(lv, ParamValue::Null)
                    && !matches!(rv, ParamValue::Null)
                    && compare_sql(lv, rv) == Some(Ordering::Equal)
                {
                    joined.push(combined);
                    matched = true;
                }
            }
            if !matched && join.kind == JoinType::Left {
                joined.push(left_row.combined(&right_null));
            }
        }
        current_rows = joined;
    }

    Ok((scope, current_rows))
}

fn apply_order_by(
    entries: Vec<ProjectedEntry>,
    order_by: &[(ColumnRef, SortDirection)],
) -> Result<Vec<ProjectedEntry>> {
    let mut sort_keys: Vec<Vec<ParamValue>> = Vec::with_capacity(entries.len());
    for entry in &entries {
        let mut keys = Vec::with_capacity(order_by.len());
        for (col_ref, _) in order_by {
            keys.push(resolve_order_by_value(entry, col_ref)?);
        }
        sort_keys.push(keys);
    }

    let mut indexed: Vec<(usize, ProjectedEntry)> = entries.into_iter().enumerate().collect();
    indexed.sort_by(|(idx_a, _), (idx_b, _)| {
        for (term_idx, (_, dir)) in order_by.iter().enumerate() {
            let ord = cmp_param_total(&sort_keys[*idx_a][term_idx], &sort_keys[*idx_b][term_idx]);
            let directed = match dir {
                SortDirection::Asc => ord,
                SortDirection::Desc => ord.reverse(),
            };
            if directed != Ordering::Equal {
                return directed;
            }
        }
        Ordering::Equal
    });
    Ok(indexed.into_iter().map(|(_, e)| e).collect())
}

fn validate_plan_references(scope: &ScopeSchema, plan: &QueryPlan) -> Result<()> {
    for pred in &plan.predicates {
        match pred {
            WherePredicate::Eq(col, _)
            | WherePredicate::Ne(col, _)
            | WherePredicate::Gt(col, _)
            | WherePredicate::Gte(col, _)
            | WherePredicate::Lt(col, _)
            | WherePredicate::Lte(col, _)
            | WherePredicate::IsNull(col)
            | WherePredicate::IsNotNull(col) => scope.validate_col_ref(col)?,
            WherePredicate::In(col, vals) => {
                if vals.is_empty() {
                    return Err(ForgeError::new(
                        ERR_DATA_INVALID_QUERY,
                        "WHERE IN clause requires at least one bound value",
                    ));
                }
                scope.validate_col_ref(col)?;
            }
        }
    }
    for col in &plan.group_by {
        scope.validate_col_ref(col)?;
    }
    for h in &plan.having {
        match &h.expr {
            HavingExpr::Column(col) | HavingExpr::Aggregate { column: col, .. } => {
                scope.validate_col_ref(col)?;
            }
            HavingExpr::CountAll => {}
        }
    }
    for proj in &plan.projections {
        match proj {
            SelectProjection::Column { column, .. }
            | SelectProjection::Aggregate { column, .. } => scope.validate_col_ref(column)?,
            SelectProjection::CountAll { .. } => {}
        }
    }
    Ok(())
}

fn eval_where_all(row: &EvalRow, predicates: &[WherePredicate]) -> Result<bool> {
    for pred in predicates {
        let passed = match pred {
            WherePredicate::Eq(col, val) => {
                let cell = row.resolve(col)?;
                compare_sql(cell, val) == Some(Ordering::Equal)
            }
            WherePredicate::Ne(col, val) => {
                let cell = row.resolve(col)?;
                matches!(
                    compare_sql(cell, val),
                    Some(Ordering::Less | Ordering::Greater)
                )
            }
            WherePredicate::Gt(col, val) => {
                let cell = row.resolve(col)?;
                compare_sql(cell, val) == Some(Ordering::Greater)
            }
            WherePredicate::Gte(col, val) => {
                let cell = row.resolve(col)?;
                matches!(
                    compare_sql(cell, val),
                    Some(Ordering::Greater | Ordering::Equal)
                )
            }
            WherePredicate::Lt(col, val) => {
                let cell = row.resolve(col)?;
                compare_sql(cell, val) == Some(Ordering::Less)
            }
            WherePredicate::Lte(col, val) => {
                let cell = row.resolve(col)?;
                matches!(
                    compare_sql(cell, val),
                    Some(Ordering::Less | Ordering::Equal)
                )
            }
            WherePredicate::In(col, vals) => {
                let cell = row.resolve(col)?;
                !matches!(cell, ParamValue::Null)
                    && vals
                        .iter()
                        .any(|v| compare_sql(cell, v) == Some(Ordering::Equal))
            }
            WherePredicate::IsNull(col) => matches!(row.resolve(col)?, ParamValue::Null),
            WherePredicate::IsNotNull(col) => !matches!(row.resolve(col)?, ParamValue::Null),
        };
        if !passed {
            return Ok(false);
        }
    }
    Ok(true)
}

fn execute_non_grouped(rows: Vec<EvalRow>, plan: &QueryPlan) -> Result<Vec<ProjectedEntry>> {
    let mut entries = Vec::with_capacity(rows.len());
    for eval_row in rows {
        let mut out = Row::new();
        if plan.projections.is_empty() {
            for cell in &eval_row.cells {
                // Keep first table's column if duplicate unqualified names exist in SELECT *.
                if out.get(&cell.column).is_none() {
                    out.insert(cell.column.clone(), cell.value.clone());
                }
            }
        } else {
            for proj in &plan.projections {
                if let SelectProjection::Column { column, alias } = proj {
                    let val = eval_row.resolve(column)?.clone();
                    let out_key = alias.clone().unwrap_or_else(|| column.column().clone());
                    out.insert(out_key, val);
                }
            }
        }
        entries.push(ProjectedEntry {
            output: out,
            source_rows: vec![eval_row],
        });
    }
    Ok(entries)
}

fn execute_grouped_and_having(rows: Vec<EvalRow>, plan: &QueryPlan) -> Result<Vec<ProjectedEntry>> {
    // Group rows while preserving first-seen deterministic group order.
    let mut key_to_idx: BTreeMap<Vec<GroupKeyValue>, usize> = BTreeMap::new();
    let mut groups: Vec<Vec<EvalRow>> = Vec::new();

    if plan.group_by.is_empty() {
        // Ungrouped aggregate query (e.g., SELECT COUNT(*), SUM(x) FROM t):
        // always forms exactly one group (even when 0 rows match WHERE).
        groups.push(rows);
    } else {
        for eval_row in rows {
            let mut key = Vec::with_capacity(plan.group_by.len());
            for g_col in &plan.group_by {
                key.push(GroupKeyValue(eval_row.resolve(g_col)?.clone()));
            }
            if let Some(&idx) = key_to_idx.get(&key) {
                groups[idx].push(eval_row);
            } else {
                let idx = groups.len();
                key_to_idx.insert(key, idx);
                groups.push(vec![eval_row]);
            }
        }
    }

    let mut entries = Vec::new();
    for group_rows in groups {
        if !eval_having_all(&group_rows, &plan.having)? {
            continue;
        }
        let output = project_group_row(&group_rows, plan)?;
        entries.push(ProjectedEntry {
            output,
            source_rows: group_rows,
        });
    }
    Ok(entries)
}

fn eval_having_all(group_rows: &[EvalRow], clauses: &[HavingClause]) -> Result<bool> {
    for clause in clauses {
        let lhs = match &clause.expr {
            HavingExpr::CountAll => {
                let count = i64::try_from(group_rows.len()).map_err(|_| {
                    ForgeError::new(ERR_DATA_INVALID_QUERY, "COUNT(*) overflowed i64")
                })?;
                ParamValue::I64(count)
            }
            HavingExpr::Aggregate { func, column } => compute_aggregate(*func, column, group_rows)?,
            HavingExpr::Column(col) => match group_rows.first() {
                Some(first) => first.resolve(col)?.clone(),
                None => ParamValue::Null,
            },
        };

        let matched = match clause.op {
            ComparisonOp::Eq => compare_sql(&lhs, &clause.value) == Some(Ordering::Equal),
            ComparisonOp::Ne => matches!(
                compare_sql(&lhs, &clause.value),
                Some(Ordering::Less | Ordering::Greater)
            ),
            ComparisonOp::Gt => compare_sql(&lhs, &clause.value) == Some(Ordering::Greater),
            ComparisonOp::Gte => matches!(
                compare_sql(&lhs, &clause.value),
                Some(Ordering::Greater | Ordering::Equal)
            ),
            ComparisonOp::Lt => compare_sql(&lhs, &clause.value) == Some(Ordering::Less),
            ComparisonOp::Lte => matches!(
                compare_sql(&lhs, &clause.value),
                Some(Ordering::Less | Ordering::Equal)
            ),
        };
        if !matched {
            return Ok(false);
        }
    }
    Ok(true)
}

fn project_group_row(group_rows: &[EvalRow], plan: &QueryPlan) -> Result<Row> {
    let mut out = Row::new();
    if plan.projections.is_empty() {
        for g_col in &plan.group_by {
            let val = match group_rows.first() {
                Some(first) => first.resolve(g_col)?.clone(),
                None => ParamValue::Null,
            };
            out.insert(g_col.column().clone(), val);
        }
        return Ok(out);
    }

    for proj in &plan.projections {
        match proj {
            SelectProjection::Column { column, alias } => {
                let val = match group_rows.first() {
                    Some(first) => first.resolve(column)?.clone(),
                    None => ParamValue::Null,
                };
                let key = alias.clone().unwrap_or_else(|| column.column().clone());
                out.insert(key, val);
            }
            SelectProjection::CountAll { alias } => {
                let count = i64::try_from(group_rows.len()).map_err(|_| {
                    ForgeError::new(ERR_DATA_INVALID_QUERY, "COUNT(*) overflowed i64")
                })?;
                let key = match alias {
                    Some(a) => a.clone(),
                    None => Identifier::new("count")?,
                };
                out.insert(key, ParamValue::I64(count));
            }
            SelectProjection::Aggregate {
                func,
                column,
                alias,
            } => {
                let val = compute_aggregate(*func, column, group_rows)?;
                let key = match alias {
                    Some(a) => a.clone(),
                    None => default_aggregate_identifier(*func, column)?,
                };
                out.insert(key, val);
            }
        }
    }
    Ok(out)
}

fn default_aggregate_identifier(func: AggregateFunction, col: &ColumnRef) -> Result<Identifier> {
    let prefix = match func {
        AggregateFunction::Count => "count",
        AggregateFunction::Sum => "sum",
        AggregateFunction::Avg => "avg",
        AggregateFunction::Min => "min",
        AggregateFunction::Max => "max",
    };
    Identifier::new(format!("{prefix}_{}", col.column().as_str()))
}

fn compute_aggregate(
    func: AggregateFunction,
    column: &ColumnRef,
    rows: &[EvalRow],
) -> Result<ParamValue> {
    match func {
        AggregateFunction::Count => compute_agg_count(column, rows),
        AggregateFunction::Sum => compute_agg_sum(column, rows),
        AggregateFunction::Avg => compute_agg_avg(column, rows),
        AggregateFunction::Min => compute_agg_extremum(column, rows, true),
        AggregateFunction::Max => compute_agg_extremum(column, rows, false),
    }
}

fn compute_agg_count(column: &ColumnRef, rows: &[EvalRow]) -> Result<ParamValue> {
    let mut cnt = 0_i64;
    for r in rows {
        if !matches!(r.resolve(column)?, ParamValue::Null) {
            cnt = cnt
                .checked_add(1)
                .ok_or_else(|| ForgeError::new(ERR_DATA_INVALID_QUERY, "COUNT overflowed i64"))?;
        }
    }
    Ok(ParamValue::I64(cnt))
}

fn compute_agg_sum(column: &ColumnRef, rows: &[EvalRow]) -> Result<ParamValue> {
    let mut has_value = false;
    let mut use_float = false;
    let mut int_sum = 0_i64;
    let mut float_sum = 0.0_f64;

    for r in rows {
        match r.resolve(column)? {
            ParamValue::Null => {}
            ParamValue::I64(v) => {
                has_value = true;
                if use_float {
                    float_sum += i64_to_f64_lossy(*v);
                } else {
                    int_sum = int_sum.checked_add(*v).ok_or_else(|| {
                        ForgeError::new(ERR_DATA_INVALID_QUERY, "SUM integer overflow")
                    })?;
                }
            }
            ParamValue::F64(v) => {
                has_value = true;
                if !use_float {
                    use_float = true;
                    float_sum = i64_to_f64_lossy(int_sum);
                }
                float_sum += *v;
            }
            _ => {
                return Err(ForgeError::new(
                    ERR_DATA_INVALID_QUERY,
                    format!("SUM requires numeric column '{}'", column.column()),
                ));
            }
        }
    }

    if !has_value {
        Ok(ParamValue::Null)
    } else if use_float {
        Ok(ParamValue::F64(float_sum))
    } else {
        Ok(ParamValue::I64(int_sum))
    }
}

fn compute_agg_avg(column: &ColumnRef, rows: &[EvalRow]) -> Result<ParamValue> {
    let mut count = 0_u64;
    let mut sum = 0.0_f64;
    for r in rows {
        match r.resolve(column)? {
            ParamValue::Null => {}
            ParamValue::I64(v) => {
                count += 1;
                sum += i64_to_f64_lossy(*v);
            }
            ParamValue::F64(v) => {
                count += 1;
                sum += *v;
            }
            _ => {
                return Err(ForgeError::new(
                    ERR_DATA_INVALID_QUERY,
                    format!("AVG requires numeric column '{}'", column.column()),
                ));
            }
        }
    }
    if count == 0 {
        Ok(ParamValue::Null)
    } else {
        Ok(ParamValue::F64(sum / u64_to_f64_lossy(count)))
    }
}

fn compute_agg_extremum(column: &ColumnRef, rows: &[EvalRow], is_min: bool) -> Result<ParamValue> {
    let mut best: Option<ParamValue> = None;
    for r in rows {
        let val = r.resolve(column)?;
        if matches!(val, ParamValue::Null) {
            continue;
        }
        match &best {
            None => best = Some(val.clone()),
            Some(current) => {
                let ord = compare_sql(val, current).ok_or_else(|| {
                    ForgeError::new(
                        ERR_DATA_INVALID_QUERY,
                        format!("incomparable values in aggregate on '{}'", column.column()),
                    )
                })?;
                if (is_min && ord == Ordering::Less) || (!is_min && ord == Ordering::Greater) {
                    best = Some(val.clone());
                }
            }
        }
    }
    Ok(best.unwrap_or(ParamValue::Null))
}

fn resolve_order_by_value(entry: &ProjectedEntry, col_ref: &ColumnRef) -> Result<ParamValue> {
    // Allow unqualified ORDER BY to match projected aliases first (e.g., `ORDER BY total DESC`).
    if col_ref.qualifier().is_none()
        && let Some(val) = entry.output.get(col_ref.column())
    {
        return Ok(val.clone());
    }
    if let Some(first) = entry.source_rows.first() {
        return Ok(first.resolve(col_ref)?.clone());
    }
    Err(ForgeError::new(
        ERR_DATA_SCHEMA_VIOLATION,
        format!("ORDER BY column '{}' not found", col_ref.column()),
    ))
}

/// Three-valued SQL comparison for `WHERE`, `JOIN ON`, and `HAVING`.
/// Returns `None` when either operand is `NULL`, `NaN`, or incompatible in type.
fn compare_sql(left: &ParamValue, right: &ParamValue) -> Option<Ordering> {
    match (left, right) {
        (ParamValue::Bool(a), ParamValue::Bool(b)) => Some(a.cmp(b)),
        (ParamValue::I64(a), ParamValue::I64(b)) => Some(a.cmp(b)),
        (ParamValue::F64(a), ParamValue::F64(b)) => a.partial_cmp(b),
        (ParamValue::I64(a), ParamValue::F64(b)) => compare_i64_f64(*a, *b),
        (ParamValue::F64(a), ParamValue::I64(b)) => compare_i64_f64(*b, *a).map(Ordering::reverse),
        (ParamValue::Text(a), ParamValue::Text(b)) => Some(a.cmp(b)),
        (ParamValue::Bytes(a), ParamValue::Bytes(b)) => Some(a.cmp(b)),
        _ => None,
    }
}

/// Deterministic total order for `ORDER BY` and `GROUP BY`:
/// `Null < Bool < Numeric (I64/F64) < Text < Bytes`.
///
/// In `ASC`, `NULL` sorts first; in `DESC`, `NULL` sorts last.
fn cmp_param_total(left: &ParamValue, right: &ParamValue) -> Ordering {
    let rank = |v: &ParamValue| -> u8 {
        match v {
            ParamValue::Null => 0,
            ParamValue::Bool(_) => 1,
            ParamValue::I64(_) | ParamValue::F64(_) => 2,
            ParamValue::Text(_) => 3,
            ParamValue::Bytes(_) => 4,
        }
    };

    let rl = rank(left);
    let rr = rank(right);
    if rl != rr {
        return rl.cmp(&rr);
    }

    match (left, right) {
        (ParamValue::Bool(a), ParamValue::Bool(b)) => a.cmp(b),
        (ParamValue::I64(a), ParamValue::I64(b)) => a.cmp(b),
        (ParamValue::F64(a), ParamValue::F64(b)) => a.total_cmp(b),
        (ParamValue::I64(a), ParamValue::F64(b)) => {
            compare_i64_f64(*a, *b).unwrap_or(Ordering::Less)
        }
        (ParamValue::F64(a), ParamValue::I64(b)) => {
            compare_i64_f64(*b, *a).map_or(Ordering::Greater, Ordering::reverse)
        }
        (ParamValue::Text(a), ParamValue::Text(b)) => a.cmp(b),
        (ParamValue::Bytes(a), ParamValue::Bytes(b)) => a.cmp(b),
        _ => Ordering::Equal,
    }
}

/// Exact comparison between an `i64` and an IEEE-754 `f64` without precision loss.
#[allow(clippy::cast_possible_truncation)]
fn compare_i64_f64(i: i64, f: f64) -> Option<Ordering> {
    // Exact powers of two representable with zero rounding error in f64:
    const MIN_I64_F64: f64 = -9_223_372_036_854_775_808.0; // -2^63
    const MAX_I64_PLUS_ONE_F64: f64 = 9_223_372_036_854_775_808.0; // +2^63

    if f.is_nan() {
        return None;
    }

    if f < MIN_I64_F64 {
        return Some(Ordering::Greater);
    }
    if f >= MAX_I64_PLUS_ONE_F64 {
        return Some(Ordering::Less);
    }
    let trunc = f.trunc();
    // Guaranteed: -2^63 <= trunc <= 2^63 - 1024, so casting trunc to i64 is exact.
    let trunc_i64 = trunc as i64;
    match i.cmp(&trunc_i64) {
        Ordering::Equal => 0.0_f64.partial_cmp(&(f - trunc)),
        other => Some(other),
    }
}

#[allow(clippy::cast_precision_loss)]
const fn i64_to_f64_lossy(v: i64) -> f64 {
    v as f64
}

#[allow(clippy::cast_precision_loss)]
const fn u64_to_f64_lossy(v: u64) -> f64 {
    v as f64
}

fn wal_corrupt(msg: impl Into<String>) -> ForgeError {
    ForgeError::new(ERR_DATA_WAL_CORRUPTION, msg)
}

fn elapsed_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}
