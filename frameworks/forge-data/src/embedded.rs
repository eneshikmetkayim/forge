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

use core::fmt;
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
use crate::fts::{FtsHit, FtsIndex, FtsIndexSpec, FtsSearchOptions, extract_fts_pk};
use crate::health::{DatabaseHealthReport, DatabaseHealthStatus};
use crate::identifier::Identifier;
use crate::index::{CreateIndexSpec, SecondaryIndex, ValueRangeBound};
use crate::query::{
    AggregateFunction, ColumnRef, ComparisonOp, HavingClause, HavingExpr, JoinClause, JoinType,
    ParamValue, SelectBuilder, SelectProjection, SortDirection, SqlValue, WherePredicate,
};
use crate::sql_exec::{
    SqlExecResult, SqlParserLimits, SqlStatement, execute_read_statement, execute_select_stmt,
    execute_write_statement, explain_select_stmt, parse_sql_with_limits,
};
use crate::store::{ColumnType as StoreColumnType, DataStore, Row, TableSchema, Transaction};
use crate::wal::{
    BinaryDecoder, BinaryEncoder, RecoveryStats, SnapshotEnvelope, WalFile, WalRecord,
    WalRecordTag, WalWriter, read_snapshot, write_snapshot_atomic,
};
use crate::{
    ERR_DATA_CONCURRENCY_CONFLICT, ERR_DATA_INDEX_EXISTS, ERR_DATA_INDEX_NOT_FOUND,
    ERR_DATA_INVALID_DDL, ERR_DATA_INVALID_QUERY, ERR_DATA_SAVEPOINT_NOT_FOUND,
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

    pub(crate) fn encode(&self, enc: &mut BinaryEncoder) -> Result<()> {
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

/// Conflict detection target for [`EmbeddedTx::upsert`] and
/// [`EmbeddedDatabase::upsert`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConflictTarget {
    /// Detect conflicts against the table's `PRIMARY KEY`.
    PrimaryKey,
    /// Detect conflicts against a named `UNIQUE` secondary index on the table.
    UniqueIndex(Identifier),
    /// Detect conflicts against an explicit set of columns backed by the
    /// table's `PRIMARY KEY`, a column-level `UNIQUE` constraint, or a
    /// `UNIQUE` secondary index.
    Columns(Vec<Identifier>),
}

/// Resolution action applied when an `UPSERT` encounters a conflicting row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConflictAction {
    /// Leave the existing conflicting row untouched and return
    /// [`UpsertOutcome::Ignored`].
    DoNothing,
    /// Update only the listed column names on the conflicting row using values
    /// from the incoming row, increment [`RowVersion`], refresh affected
    /// secondary and FTS indexes, validate constraints, and return
    /// [`UpsertOutcome::Updated`].
    DoUpdate(Vec<String>),
}

/// Outcome returned by [`EmbeddedTx::upsert`] and [`EmbeddedDatabase::upsert`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum UpsertOutcome {
    /// No conflicting row existed; the incoming row was inserted cleanly.
    Inserted,
    /// A conflicting row existed and was updated in place via
    /// [`ConflictAction::DoUpdate`].
    Updated,
    /// A conflicting row existed and was left untouched via
    /// [`ConflictAction::DoNothing`].
    Ignored,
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

/// Access strategy chosen by the [`EmbeddedDatabase`] query planner for a table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AccessPath {
    /// Full sequential scan over every row in `table`.
    TableScan {
        /// Scanned table identifier.
        table: Identifier,
    },
    /// Point (`=`) or multi-point (`IN`) lookup via the table's `PRIMARY KEY`.
    PrimaryKeySeek {
        /// Target table identifier.
        table: Identifier,
    },
    /// Point (`=`) or multi-point (`IN`) lookup via a secondary B-Tree index.
    IndexSeek {
        /// Target table identifier.
        table: Identifier,
        /// Selected secondary index name.
        index_name: Identifier,
        /// Leading index columns bound by the seek.
        columns: Vec<Identifier>,
    },
    /// Ordered range scan (`<`, `<=`, `>`, `>=`) via a secondary B-Tree index.
    IndexRangeScan {
        /// Target table identifier.
        table: Identifier,
        /// Selected secondary index name.
        index_name: Identifier,
        /// Index columns covered by the range scan (optional equality prefix + range column).
        columns: Vec<Identifier>,
    },
}

impl fmt::Display for AccessPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TableScan { table } => write!(f, "TableScan({table})"),
            Self::PrimaryKeySeek { table } => write!(f, "PrimaryKeySeek({table})"),
            Self::IndexSeek {
                table,
                index_name,
                columns,
            } => {
                let cols = join_identifiers(columns);
                write!(f, "IndexSeek({table} USING {index_name}({cols}))")
            }
            Self::IndexRangeScan {
                table,
                index_name,
                columns,
            } => {
                let cols = join_identifiers(columns);
                write!(f, "IndexRangeScan({table} USING {index_name}({cols}))")
            }
        }
    }
}

/// Join step detail reported inside [`QueryExplainPlan`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JoinExplainStep {
    /// `INNER JOIN` or `LEFT JOIN`.
    pub kind: JoinType,
    /// Joined right-hand table name.
    pub table: Identifier,
    /// Optional joined table alias.
    pub alias: Option<Identifier>,
    /// Access path used to probe the joined table.
    pub access_path: AccessPath,
    /// Human-readable `ON` predicate summary.
    pub condition: String,
}

/// Structured query execution plan produced by [`EmbeddedDatabase::explain_select`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueryExplainPlan {
    /// Access path chosen for the primary (`FROM`) driving table.
    pub access_path: AccessPath,
    /// Predicates pushed into the primary key or secondary B-Tree index lookup.
    pub pushed_predicates: Vec<String>,
    /// Remaining `WHERE` predicates evaluated as post-scan/post-join filters.
    pub residual_filters: Vec<String>,
    /// Ordered join steps (`INNER JOIN` / `LEFT JOIN`).
    pub joins: Vec<JoinExplainStep>,
    /// `GROUP BY` columns, if any.
    pub group_by: Vec<String>,
    /// `HAVING` predicates, if any.
    pub having: Vec<String>,
    /// `ORDER BY` sort keys, if any.
    pub order_by: Vec<String>,
    /// Configured `LIMIT`, if any.
    pub limit: Option<u64>,
    /// Configured `OFFSET`, if any.
    pub offset: Option<u64>,
}

impl fmt::Display for QueryExplainPlan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "AccessPath: {}", self.access_path)?;
        if !self.pushed_predicates.is_empty() {
            writeln!(f, "IndexPushdown: {}", self.pushed_predicates.join(" AND "))?;
        }
        if !self.residual_filters.is_empty() {
            writeln!(f, "Filter: {}", self.residual_filters.join(" AND "))?;
        }
        for join in &self.joins {
            let kind = match join.kind {
                JoinType::Inner => "INNER JOIN",
                JoinType::Left => "LEFT JOIN",
            };
            let alias = join
                .alias
                .as_ref()
                .map_or_else(String::new, |a| format!(" AS {a}"));
            writeln!(
                f,
                "Join: {kind} {}{alias} ON {} [{}]",
                join.table, join.condition, join.access_path
            )?;
        }
        if !self.group_by.is_empty() {
            writeln!(f, "GroupBy: {}", self.group_by.join(", "))?;
        }
        if !self.having.is_empty() {
            writeln!(f, "Having: {}", self.having.join(" AND "))?;
        }
        if !self.order_by.is_empty() {
            writeln!(f, "Sort: {}", self.order_by.join(", "))?;
        }
        if let Some(lim) = self.limit {
            writeln!(f, "Limit: {lim}")?;
        }
        if let Some(off) = self.offset {
            writeln!(f, "Offset: {off}")?;
        }
        Ok(())
    }
}

/// Execution metrics returned by [`EmbeddedDatabase::execute_select_with_stats`]
/// and [`EmbeddedDatabase::execute_plan_with_stats`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueryExecutionStats {
    /// Structured query plan executed.
    pub explain: QueryExplainPlan,
    /// Number of driving-table rows examined (index candidates or full table rows).
    pub rows_scanned: usize,
    /// Number of rows returned after filtering, grouping, sorting, and pagination.
    pub rows_returned: usize,
}

fn join_identifiers(cols: &[Identifier]) -> String {
    cols.iter()
        .map(Identifier::as_str)
        .collect::<Vec<_>>()
        .join(", ")
}

// ============================================================================
// Internal database state & WAL op encoding
// ============================================================================

#[derive(Debug, Clone)]
struct EmbeddedTable {
    spec: CreateTableSpec,
    next_row_id: u64,
    rows: Vec<StoredRow>,
    pk_index: Option<SecondaryIndex>,
}

impl EmbeddedTable {
    fn new(spec: CreateTableSpec) -> Self {
        let pk_index = build_pk_index_for_spec(&spec);
        Self {
            spec,
            next_row_id: 1,
            rows: Vec::new(),
            pk_index,
        }
    }

    fn row_by_id(&self, row_id: u64) -> Option<&StoredRow> {
        self.rows
            .binary_search_by_key(&row_id, |r| r.row_id)
            .ok()
            .and_then(|idx| self.rows.get(idx))
    }

    fn column_types_for(&self, columns: &[Identifier]) -> Vec<DdlColumnType> {
        columns
            .iter()
            .map(|c| {
                self.spec
                    .column(c)
                    .map_or(DdlColumnType::Text, |def| def.col_type)
            })
            .collect()
    }
}

fn build_pk_index_for_spec(spec: &CreateTableSpec) -> Option<SecondaryIndex> {
    if spec.primary_key.is_empty() {
        return None;
    }
    let idx_name = Identifier::new("_forge_pk").ok()?;
    let idx_spec = CreateIndexSpec {
        name: idx_name,
        table: spec.table.clone(),
        columns: spec.primary_key.clone(),
        unique: true,
        if_not_exists: true,
    };
    Some(SecondaryIndex::new(idx_spec))
}

#[derive(Debug, Clone, Default)]
pub(crate) struct DbState {
    version: u64,
    tables: BTreeMap<Identifier, EmbeddedTable>,
    indexes: BTreeMap<Identifier, SecondaryIndex>,
    fts_indexes: BTreeMap<Identifier, FtsIndex>,
}

#[derive(Debug, Clone)]
pub(crate) enum WalOp {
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
    CreateIndex(CreateIndexSpec),
    DropIndex {
        name: Identifier,
        if_exists: bool,
    },
    CreateFtsIndex(FtsIndexSpec),
    DropFtsIndex {
        name: Identifier,
        if_exists: bool,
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
            Self::CreateIndex(spec) => {
                spec.encode(&mut enc)?;
                WalRecordTag::CreateIndex
            }
            Self::DropIndex { name, if_exists } => {
                enc.write_identifier(name)?;
                enc.write_bool(*if_exists);
                WalRecordTag::DropIndex
            }
            Self::CreateFtsIndex(spec) => {
                spec.encode(&mut enc)?;
                WalRecordTag::CreateFtsIndex
            }
            Self::DropFtsIndex { name, if_exists } => {
                enc.write_identifier(name)?;
                enc.write_bool(*if_exists);
                WalRecordTag::DropFtsIndex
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
            WalRecordTag::CreateIndex => {
                let spec = CreateIndexSpec::decode(&mut dec)?;
                dec.ensure_eof()?;
                Some(Self::CreateIndex(spec))
            }
            WalRecordTag::DropIndex => {
                let name = dec.read_identifier()?;
                let if_exists = dec.read_bool()?;
                dec.ensure_eof()?;
                Some(Self::DropIndex { name, if_exists })
            }
            WalRecordTag::CreateFtsIndex => {
                let spec = FtsIndexSpec::decode(&mut dec)?;
                dec.ensure_eof()?;
                Some(Self::CreateFtsIndex(spec))
            }
            WalRecordTag::DropFtsIndex => {
                let name = dec.read_identifier()?;
                let if_exists = dec.read_bool()?;
                dec.ensure_eof()?;
                Some(Self::DropFtsIndex { name, if_exists })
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
        let index_count = u32::try_from(self.indexes.len())
            .map_err(|_| wal_corrupt("index count exceeds u32"))?;
        enc.write_u32(index_count);
        for idx in self.indexes.values() {
            idx.spec().encode(&mut enc)?;
        }
        let fts_count = u32::try_from(self.fts_indexes.len())
            .map_err(|_| wal_corrupt("FTS index count exceeds u32"))?;
        enc.write_u32(fts_count);
        for fts in self.fts_indexes.values() {
            fts.spec().encode(&mut enc)?;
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
            rows.sort_by_key(|r| r.row_id);
            let mut pk_index = build_pk_index_for_spec(&spec);
            if let Some(pk) = pk_index.as_mut() {
                pk.rebuild(&rows).map_err(|err| {
                    wal_corrupt("snapshot primary key index rebuild failed").with_source(err)
                })?;
            }
            tables.insert(
                spec.table.clone(),
                EmbeddedTable {
                    spec,
                    next_row_id,
                    rows,
                    pk_index,
                },
            );
        }

        let mut indexes = BTreeMap::new();
        if !dec.is_eof() {
            let index_count = usize::try_from(dec.read_u32()?)
                .map_err(|_| wal_corrupt("index count exceeds usize"))?;
            for _ in 0..index_count {
                let spec = CreateIndexSpec::decode(&mut dec)?;
                let tbl = tables.get(&spec.table).ok_or_else(|| {
                    wal_corrupt(format!(
                        "snapshot index '{}' references missing table '{}'",
                        spec.name, spec.table
                    ))
                })?;
                let mut idx = SecondaryIndex::new(spec.clone());
                idx.rebuild(&tbl.rows).map_err(|err| {
                    wal_corrupt(format!(
                        "snapshot secondary index '{}' rebuild failed",
                        spec.name
                    ))
                    .with_source(err)
                })?;
                indexes.insert(spec.name, idx);
            }
        }

        let mut fts_indexes = BTreeMap::new();
        if !dec.is_eof() {
            let fts_count = usize::try_from(dec.read_u32()?)
                .map_err(|_| wal_corrupt("FTS index count exceeds usize"))?;
            for _ in 0..fts_count {
                let spec = FtsIndexSpec::decode(&mut dec)?;
                let tbl = tables.get(&spec.table).ok_or_else(|| {
                    wal_corrupt(format!(
                        "snapshot FTS index '{}' references missing table '{}'",
                        spec.name, spec.table
                    ))
                })?;
                let mut fts = FtsIndex::new(spec.clone());
                fts.rebuild(&tbl.spec.primary_key, &tbl.rows);
                fts_indexes.insert(spec.name, fts);
            }
        }

        dec.ensure_eof()?;
        Ok(Self {
            version: 0,
            tables,
            indexes,
            fts_indexes,
        })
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
                self.indexes.retain(|_, idx| idx.spec().table != table);
                self.fts_indexes.retain(|_, fts| fts.spec().table != table);
            }
            WalOp::CreateIndex(spec) => self.replay_create_index(spec)?,
            WalOp::DropIndex { name, .. } => {
                self.indexes.remove(&name);
            }
            WalOp::CreateFtsIndex(spec) => self.replay_create_fts_index(spec)?,
            WalOp::DropFtsIndex { name, .. } => {
                self.fts_indexes.remove(&name);
            }
            WalOp::InsertRow { table, stored } => self.replay_insert_row(&table, stored)?,
            WalOp::UpdateRow { table, stored } => self.replay_update_row(&table, &stored)?,
            WalOp::DeleteRow { table, row_id } => self.replay_delete_row(&table, row_id)?,
        }
        Ok(())
    }

    fn replay_create_index(&mut self, spec: CreateIndexSpec) -> Result<()> {
        if self.indexes.contains_key(&spec.name) {
            return Ok(());
        }
        let tbl = self.tables.get(&spec.table).ok_or_else(|| {
            wal_corrupt(format!(
                "WAL replay create_index '{}' references missing table '{}'",
                spec.name, spec.table
            ))
        })?;
        let mut idx = SecondaryIndex::new(spec.clone());
        idx.rebuild(&tbl.rows).map_err(|err| {
            wal_corrupt(format!(
                "WAL replay rebuild failed for index '{}'",
                spec.name
            ))
            .with_source(err)
        })?;
        self.indexes.insert(spec.name, idx);
        Ok(())
    }

    fn replay_create_fts_index(&mut self, spec: FtsIndexSpec) -> Result<()> {
        if self.fts_indexes.contains_key(&spec.name) {
            return Ok(());
        }
        let tbl = self.tables.get(&spec.table).ok_or_else(|| {
            wal_corrupt(format!(
                "WAL replay create_fts_index '{}' references missing table '{}'",
                spec.name, spec.table
            ))
        })?;
        let mut fts = FtsIndex::new(spec.clone());
        fts.rebuild(&tbl.spec.primary_key, &tbl.rows);
        self.fts_indexes.insert(spec.name, fts);
        Ok(())
    }

    fn replay_insert_row(&mut self, table: &Identifier, stored: StoredRow) -> Result<()> {
        let tbl = self
            .tables
            .get_mut(table)
            .ok_or_else(|| wal_corrupt(format!("WAL replay references missing table '{table}'")))?;
        let pk_key = extract_fts_pk(stored.row_id, &stored.row, &tbl.spec.primary_key);
        if stored.row_id >= tbl.next_row_id {
            tbl.next_row_id = stored.row_id.saturating_add(1);
        }
        if let Some(pk) = tbl.pk_index.as_mut() {
            pk.insert_row(stored.row_id, &stored.row).map_err(|err| {
                wal_corrupt(format!("WAL replay PK index insert failed on '{table}'"))
                    .with_source(err)
            })?;
        }
        for idx in self.indexes.values_mut() {
            if &idx.spec().table == table {
                idx.insert_row(stored.row_id, &stored.row).map_err(|err| {
                    wal_corrupt(format!(
                        "WAL replay index '{}' insert failed",
                        idx.spec().name
                    ))
                    .with_source(err)
                })?;
            }
        }
        for fts in self.fts_indexes.values_mut() {
            if &fts.spec().table == table {
                fts.index_row(stored.row_id, pk_key.clone(), &stored.row);
            }
        }
        if tbl.rows.last().is_some_and(|r| r.row_id >= stored.row_id) {
            let pos = tbl.rows.partition_point(|r| r.row_id < stored.row_id);
            tbl.rows.insert(pos, stored);
        } else {
            tbl.rows.push(stored);
        }
        Ok(())
    }

    fn replay_update_row(&mut self, table: &Identifier, stored: &StoredRow) -> Result<()> {
        let tbl = self.tables.get_mut(table).ok_or_else(|| {
            wal_corrupt(format!(
                "WAL replay update references missing table '{table}'"
            ))
        })?;
        let pk_key = extract_fts_pk(stored.row_id, &stored.row, &tbl.spec.primary_key);
        let old_row = if let Ok(pos) = tbl.rows.binary_search_by_key(&stored.row_id, |r| r.row_id) {
            let prev = tbl.rows[pos].row.clone();
            tbl.rows[pos] = stored.clone();
            prev
        } else {
            return Err(wal_corrupt(format!(
                "WAL replay update references missing row_id {} in table '{table}'",
                stored.row_id
            )));
        };
        if let Some(pk) = tbl.pk_index.as_mut() {
            pk.update_row(stored.row_id, &old_row, &stored.row)
                .map_err(|err| {
                    wal_corrupt(format!("WAL replay PK index update failed on '{table}'"))
                        .with_source(err)
                })?;
        }
        for idx in self.indexes.values_mut() {
            if &idx.spec().table == table {
                idx.update_row(stored.row_id, &old_row, &stored.row)
                    .map_err(|err| {
                        wal_corrupt(format!(
                            "WAL replay index '{}' update failed",
                            idx.spec().name
                        ))
                        .with_source(err)
                    })?;
            }
        }
        for fts in self.fts_indexes.values_mut() {
            if &fts.spec().table == table {
                fts.update_row(stored.row_id, pk_key.clone(), &stored.row);
            }
        }
        Ok(())
    }

    fn replay_delete_row(&mut self, table: &Identifier, row_id: u64) -> Result<()> {
        let tbl = self.tables.get_mut(table).ok_or_else(|| {
            wal_corrupt(format!(
                "WAL replay delete references missing table '{table}'"
            ))
        })?;
        if let Ok(pos) = tbl.rows.binary_search_by_key(&row_id, |r| r.row_id) {
            let removed = tbl.rows.remove(pos);
            if let Some(pk) = tbl.pk_index.as_mut() {
                pk.remove_row(row_id, &removed.row);
            }
            for idx in self.indexes.values_mut() {
                if &idx.spec().table == table {
                    idx.remove_row(row_id, &removed.row);
                }
            }
            for fts in self.fts_indexes.values_mut() {
                if &fts.spec().table == table {
                    fts.remove_row(row_id);
                }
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
        self.indexes.retain(|_, idx| &idx.spec().table != table);
        self.fts_indexes.retain(|_, fts| &fts.spec().table != table);
        ops.push(WalOp::DropTable {
            table: table.clone(),
            if_exists,
        });
        Ok(true)
    }

    fn create_index(&mut self, spec: &CreateIndexSpec, ops: &mut Vec<WalOp>) -> Result<()> {
        spec.validate()?;
        if self.indexes.contains_key(&spec.name) {
            if spec.if_not_exists {
                return Ok(());
            }
            return Err(ForgeError::new(
                ERR_DATA_INDEX_EXISTS,
                format!("index '{}' already exists", spec.name),
            )
            .with_context(spec.name.as_str()));
        }

        let tbl = self.tables.get(&spec.table).ok_or_else(|| {
            ForgeError::new(
                ERR_DATA_TABLE_NOT_FOUND,
                format!("table '{}' not found for index '{}'", spec.table, spec.name),
            )
            .with_context(spec.table.as_str())
        })?;

        for col in &spec.columns {
            if tbl.spec.column(col).is_none() {
                return Err(ForgeError::new(
                    ERR_DATA_SCHEMA_VIOLATION,
                    format!(
                        "index '{}' references non-existent column '{}.{}'",
                        spec.name, spec.table, col
                    ),
                )
                .with_context(format!("{}.{col}", spec.table)));
            }
        }

        let mut idx = SecondaryIndex::new(spec.clone());
        idx.rebuild(&tbl.rows)?;
        self.indexes.insert(spec.name.clone(), idx);
        ops.push(WalOp::CreateIndex(spec.clone()));
        Ok(())
    }

    fn drop_index(
        &mut self,
        name: &Identifier,
        if_exists: bool,
        ops: &mut Vec<WalOp>,
    ) -> Result<bool> {
        if !self.indexes.contains_key(name) {
            if if_exists {
                return Ok(false);
            }
            return Err(ForgeError::new(
                ERR_DATA_INDEX_NOT_FOUND,
                format!("index '{name}' not found"),
            )
            .with_context(name.as_str()));
        }
        self.indexes.remove(name);
        ops.push(WalOp::DropIndex {
            name: name.clone(),
            if_exists,
        });
        Ok(true)
    }

    fn create_fts_index(&mut self, spec: &FtsIndexSpec, ops: &mut Vec<WalOp>) -> Result<()> {
        spec.validate()?;
        if self.fts_indexes.contains_key(&spec.name) {
            if spec.if_not_exists {
                return Ok(());
            }
            return Err(ForgeError::new(
                ERR_DATA_INDEX_EXISTS,
                format!("FTS index '{}' already exists", spec.name),
            )
            .with_context(spec.name.as_str()));
        }

        let tbl = self.tables.get(&spec.table).ok_or_else(|| {
            ForgeError::new(
                ERR_DATA_TABLE_NOT_FOUND,
                format!(
                    "table '{}' not found for FTS index '{}'",
                    spec.table, spec.name
                ),
            )
            .with_context(spec.table.as_str())
        })?;

        for col in &spec.columns {
            if tbl.spec.column(col).is_none() {
                return Err(ForgeError::new(
                    ERR_DATA_SCHEMA_VIOLATION,
                    format!(
                        "FTS index '{}' references non-existent column '{}.{}'",
                        spec.name, spec.table, col
                    ),
                )
                .with_context(format!("{}.{col}", spec.table)));
            }
        }

        let mut fts = FtsIndex::new(spec.clone());
        fts.rebuild(&tbl.spec.primary_key, &tbl.rows);
        self.fts_indexes.insert(spec.name.clone(), fts);
        ops.push(WalOp::CreateFtsIndex(spec.clone()));
        Ok(())
    }

    fn drop_fts_index(
        &mut self,
        name: &Identifier,
        if_exists: bool,
        ops: &mut Vec<WalOp>,
    ) -> Result<bool> {
        if !self.fts_indexes.contains_key(name) {
            if if_exists {
                return Ok(false);
            }
            return Err(ForgeError::new(
                ERR_DATA_INDEX_NOT_FOUND,
                format!("FTS index '{name}' not found"),
            )
            .with_context(name.as_str()));
        }
        self.fts_indexes.remove(name);
        ops.push(WalOp::DropFtsIndex {
            name: name.clone(),
            if_exists,
        });
        Ok(true)
    }

    fn search_fts(
        &self,
        table: &Identifier,
        index_name: &Identifier,
        query: &str,
        options: FtsSearchOptions,
    ) -> Result<Vec<FtsHit>> {
        if !self.tables.contains_key(table) {
            return Err(ForgeError::new(
                ERR_DATA_TABLE_NOT_FOUND,
                format!("table '{table}' not found"),
            )
            .with_context(table.as_str()));
        }
        let fts = self.fts_indexes.get(index_name).ok_or_else(|| {
            ForgeError::new(
                ERR_DATA_INDEX_NOT_FOUND,
                format!("FTS index '{index_name}' not found"),
            )
            .with_context(index_name.as_str())
        })?;
        if &fts.spec().table != table {
            return Err(ForgeError::new(
                ERR_DATA_SCHEMA_VIOLATION,
                format!(
                    "FTS index '{index_name}' belongs to table '{}', not '{table}'",
                    fts.spec().table
                ),
            )
            .with_context(index_name.as_str()));
        }
        Ok(fts.search(query, options.limit, options.require_all_terms))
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
        for idx in self.indexes.values() {
            if &idx.spec().table == table {
                idx.check_unique(&normalized, None)?;
            }
        }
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
        let pk_key = extract_fts_pk(row_id, &stored.row, &tbl_mut.spec.primary_key);
        if let Some(pk) = tbl_mut.pk_index.as_mut() {
            pk.insert_row(row_id, &stored.row)?;
        }
        for idx in self.indexes.values_mut() {
            if &idx.spec().table == table {
                idx.insert_row(row_id, &stored.row)?;
            }
        }
        for fts in self.fts_indexes.values_mut() {
            if &fts.spec().table == table {
                fts.index_row(row_id, pk_key.clone(), &stored.row);
            }
        }
        tbl_mut.rows.push(stored.clone());
        ops.push(WalOp::InsertRow {
            table: table.clone(),
            stored: stored.clone(),
        });
        Ok(stored)
    }

    fn find_upsert_conflict(
        &self,
        table: &Identifier,
        normalized: &Row,
        target: &ConflictTarget,
    ) -> Result<Option<u64>> {
        let tbl = self.tables.get(table).ok_or_else(|| {
            ForgeError::new(
                ERR_DATA_TABLE_NOT_FOUND,
                format!("table '{table}' not found"),
            )
            .with_context(table.as_str())
        })?;

        match target {
            ConflictTarget::PrimaryKey => find_pk_conflict(table, tbl, normalized),
            ConflictTarget::UniqueIndex(idx_name) => {
                self.find_unique_index_conflict(table, tbl, normalized, idx_name)
            }
            ConflictTarget::Columns(cols) => {
                self.find_columns_conflict(table, tbl, normalized, cols)
            }
        }
    }

    fn find_unique_index_conflict(
        &self,
        table: &Identifier,
        tbl: &EmbeddedTable,
        normalized: &Row,
        idx_name: &Identifier,
    ) -> Result<Option<u64>> {
        let idx = self.indexes.get(idx_name).ok_or_else(|| {
            ForgeError::new(
                ERR_DATA_INDEX_NOT_FOUND,
                format!("UPSERT conflict target index '{idx_name}' not found"),
            )
            .with_context(idx_name.as_str())
        })?;
        if &idx.spec().table != table {
            return Err(ForgeError::new(
                ERR_DATA_SCHEMA_VIOLATION,
                format!(
                    "UPSERT conflict target index '{idx_name}' belongs to table '{}', not '{table}'",
                    idx.spec().table
                ),
            ));
        }
        if !idx.spec().unique {
            return Err(ForgeError::new(
                ERR_DATA_SCHEMA_VIOLATION,
                format!(
                    "UPSERT conflict target index '{idx_name}' on table '{table}' must be UNIQUE"
                ),
            ));
        }
        let key_tuple = extract_tuple(normalized, &idx.spec().columns);
        if key_tuple.iter().any(|v| matches!(v, ParamValue::Null)) {
            return Ok(None);
        }
        let col_types = tbl.column_types_for(&idx.spec().columns);
        let candidates = idx.seek_prefix(&key_tuple, &col_types);
        for row_id in candidates {
            if let Some(existing) = tbl.row_by_id(row_id)
                && tuples_match(
                    &extract_tuple(&existing.row, &idx.spec().columns),
                    &key_tuple,
                )
            {
                return Ok(Some(row_id));
            }
        }
        Ok(None)
    }

    fn find_columns_conflict(
        &self,
        table: &Identifier,
        tbl: &EmbeddedTable,
        normalized: &Row,
        cols: &[Identifier],
    ) -> Result<Option<u64>> {
        if cols.is_empty() {
            return Err(ForgeError::new(
                ERR_DATA_INVALID_QUERY,
                "UPSERT conflict target column list must not be empty",
            ));
        }
        for col in cols {
            if tbl.spec.column(col).is_none() {
                return Err(ForgeError::new(
                    ERR_DATA_SCHEMA_VIOLATION,
                    format!("UPSERT conflict column '{table}.{col}' does not exist"),
                ));
            }
        }

        let target_set: BTreeSet<&Identifier> = cols.iter().collect();
        let pk_set: BTreeSet<&Identifier> = tbl.spec.primary_key.iter().collect();
        if !tbl.spec.primary_key.is_empty()
            && target_set.len() == tbl.spec.primary_key.len()
            && target_set == pk_set
        {
            return find_pk_conflict(table, tbl, normalized);
        }

        for idx in self.indexes.values() {
            if &idx.spec().table == table && idx.spec().unique {
                let idx_set: BTreeSet<&Identifier> = idx.spec().columns.iter().collect();
                if target_set.len() == idx.spec().columns.len() && target_set == idx_set {
                    return self.find_unique_index_conflict(
                        table,
                        tbl,
                        normalized,
                        &idx.spec().name,
                    );
                }
            }
        }

        if cols.len() == 1
            && let Some(col_def) = tbl.spec.column(&cols[0])
            && col_def.unique
        {
            let Some(val) = normalized.get(&col_def.name) else {
                return Ok(None);
            };
            if matches!(val, ParamValue::Null) {
                return Ok(None);
            }
            return Ok(tbl.rows.iter().find_map(|existing| {
                existing
                    .row
                    .get(&col_def.name)
                    .is_some_and(|other| {
                        !matches!(other, ParamValue::Null) && other.matches_value(val)
                    })
                    .then_some(existing.row_id)
            }));
        }

        Err(ForgeError::new(
            ERR_DATA_SCHEMA_VIOLATION,
            format!(
                "UPSERT conflict target columns ({}) do not match PRIMARY KEY or any UNIQUE constraint/index on '{table}'",
                join_identifiers(cols)
            ),
        ))
    }

    fn validate_upsert_input(
        &self,
        table: &Identifier,
        row: Row,
        action: &ConflictAction,
    ) -> Result<(CreateTableSpec, Vec<Identifier>, Row)> {
        let tbl = self.tables.get(table).ok_or_else(|| {
            ForgeError::new(
                ERR_DATA_TABLE_NOT_FOUND,
                format!("table '{table}' not found"),
            )
            .with_context(table.as_str())
        })?;
        let normalized = validate_and_normalize_row(&tbl.spec, row)?;
        let update_cols = match action {
            ConflictAction::DoNothing => Vec::new(),
            ConflictAction::DoUpdate(col_names) => {
                if col_names.is_empty() {
                    return Err(ForgeError::new(
                        ERR_DATA_INVALID_QUERY,
                        "UPSERT ON CONFLICT DO UPDATE requires at least one column to update",
                    ));
                }
                let mut idents = Vec::with_capacity(col_names.len());
                for raw_col in col_names {
                    let ident = Identifier::new(raw_col.as_str())?;
                    if tbl.spec.column(&ident).is_none() {
                        return Err(ForgeError::new(
                            ERR_DATA_SCHEMA_VIOLATION,
                            format!("UPSERT update column '{table}.{ident}' does not exist"),
                        ));
                    }
                    idents.push(ident);
                }
                idents
            }
        };
        Ok((tbl.spec.clone(), update_cols, normalized))
    }

    fn upsert_row(
        &mut self,
        table: &Identifier,
        row: Row,
        target: &ConflictTarget,
        action: &ConflictAction,
        ops: &mut Vec<WalOp>,
    ) -> Result<UpsertOutcome> {
        let (spec, update_cols, normalized) = self.validate_upsert_input(table, row, action)?;
        let conflict_row_id = self.find_upsert_conflict(table, &normalized, target)?;
        let Some(row_id) = conflict_row_id else {
            let _ = self.insert_row(table, normalized, ops)?;
            return Ok(UpsertOutcome::Inserted);
        };

        if matches!(action, ConflictAction::DoNothing) {
            return Ok(UpsertOutcome::Ignored);
        }

        self.apply_upsert_update(table, &spec, row_id, &update_cols, &normalized, ops)?;
        Ok(UpsertOutcome::Updated)
    }

    fn apply_upsert_update(
        &mut self,
        table: &Identifier,
        spec: &CreateTableSpec,
        row_id: u64,
        update_cols: &[Identifier],
        normalized: &Row,
        ops: &mut Vec<WalOp>,
    ) -> Result<()> {
        let mut candidate = self.clone();
        let mut staged_ops = Vec::new();

        let (pos, old_stored) = {
            let tbl = candidate.tables.get(table).ok_or_else(|| {
                ForgeError::new(
                    ERR_DATA_TABLE_NOT_FOUND,
                    format!("table '{table}' not found"),
                )
            })?;
            let pos = tbl
                .rows
                .binary_search_by_key(&row_id, |r| r.row_id)
                .map_err(|_| {
                    ForgeError::new(
                        ERR_DATA_SCHEMA_VIOLATION,
                        format!("conflicting row_id {row_id} disappeared during UPSERT"),
                    )
                })?;
            (pos, tbl.rows[pos].clone())
        };

        let mut new_row = old_stored.row.clone();
        for col_ident in update_cols {
            let incoming_val = normalized
                .get(col_ident)
                .cloned()
                .unwrap_or(ParamValue::Null);
            new_row.insert(col_ident.clone(), incoming_val);
        }

        let normalized_updated = validate_and_normalize_row(spec, new_row)?;
        let next_ver = old_stored.version.next()?;

        {
            let tbl = candidate.tables.get(table).ok_or_else(|| {
                ForgeError::new(
                    ERR_DATA_TABLE_NOT_FOUND,
                    format!("table '{table}' not found"),
                )
            })?;
            check_uniqueness_constraints(
                spec,
                &tbl.rows,
                &normalized_updated,
                Some(old_stored.row_id),
            )?;
            for index in candidate.indexes.values() {
                if &index.spec().table == table {
                    index.check_unique(&normalized_updated, Some(old_stored.row_id))?;
                }
            }
        }
        check_child_foreign_keys(&candidate.tables, spec, &normalized_updated)?;

        let updated_stored = StoredRow {
            row_id: old_stored.row_id,
            version: next_ver,
            row: normalized_updated,
        };
        let pk_key = extract_fts_pk(
            updated_stored.row_id,
            &updated_stored.row,
            &spec.primary_key,
        );

        if let Some(tbl_mut) = candidate.tables.get_mut(table) {
            if let Some(pk) = tbl_mut.pk_index.as_mut() {
                pk.update_row(old_stored.row_id, &old_stored.row, &updated_stored.row)?;
            }
            tbl_mut.rows[pos] = updated_stored.clone();
        }
        for index in candidate.indexes.values_mut() {
            if &index.spec().table == table {
                index.update_row(old_stored.row_id, &old_stored.row, &updated_stored.row)?;
            }
        }
        for fts in candidate.fts_indexes.values_mut() {
            if &fts.spec().table == table {
                fts.update_row(old_stored.row_id, pk_key.clone(), &updated_stored.row);
            }
        }

        staged_ops.push(WalOp::UpdateRow {
            table: table.clone(),
            stored: updated_stored.clone(),
        });

        enforce_parent_fk_on_update(
            &mut candidate.tables,
            &mut candidate.indexes,
            &mut candidate.fts_indexes,
            table,
            &old_stored.row,
            &updated_stored.row,
            &mut staged_ops,
        )?;

        *self = candidate;
        ops.extend(staged_ops);
        Ok(())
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
                for index in candidate.indexes.values() {
                    if &index.spec().table == table {
                        index.check_unique(&normalized, Some(old_stored.row_id))?;
                    }
                }
            }
            check_child_foreign_keys(&candidate.tables, &spec, &normalized)?;

            let updated_stored = StoredRow {
                row_id: old_stored.row_id,
                version: next_ver,
                row: normalized,
            };
            let pk_key = extract_fts_pk(
                updated_stored.row_id,
                &updated_stored.row,
                &spec.primary_key,
            );
            if let Some(tbl_mut) = candidate.tables.get_mut(table) {
                if let Some(pk) = tbl_mut.pk_index.as_mut() {
                    pk.update_row(old_stored.row_id, &old_stored.row, &updated_stored.row)?;
                }
                tbl_mut.rows[idx] = updated_stored.clone();
            }
            for index in candidate.indexes.values_mut() {
                if &index.spec().table == table {
                    index.update_row(old_stored.row_id, &old_stored.row, &updated_stored.row)?;
                }
            }
            for fts in candidate.fts_indexes.values_mut() {
                if &fts.spec().table == table {
                    fts.update_row(old_stored.row_id, pk_key.clone(), &updated_stored.row);
                }
            }
            staged_ops.push(WalOp::UpdateRow {
                table: table.clone(),
                stored: updated_stored.clone(),
            });
            last_new_version = Some(next_ver);

            // Enforce parent-side referential integrity if referenced columns changed.
            enforce_parent_fk_on_update(
                &mut candidate.tables,
                &mut candidate.indexes,
                &mut candidate.fts_indexes,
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
            if let Some(pk) = tbl_mut.pk_index.as_mut() {
                for deleted in &matched_rows {
                    pk.remove_row(deleted.row_id, &deleted.row);
                }
            }
            tbl_mut.rows.retain(|r| !delete_ids.contains(&r.row_id));
        }
        for index in candidate.indexes.values_mut() {
            if &index.spec().table == table {
                for deleted in &matched_rows {
                    index.remove_row(deleted.row_id, &deleted.row);
                }
            }
        }
        for fts in candidate.fts_indexes.values_mut() {
            if &fts.spec().table == table {
                for deleted in &matched_rows {
                    fts.remove_row(deleted.row_id);
                }
            }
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
                &mut candidate.indexes,
                &mut candidate.fts_indexes,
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

    pub(crate) fn table_spec_ref(&self, table: &Identifier) -> Option<&CreateTableSpec> {
        self.tables.get(table).map(|t| &t.spec)
    }

    pub(crate) fn create_table_internal(
        &mut self,
        spec: &CreateTableSpec,
        ops: &mut Vec<WalOp>,
    ) -> Result<()> {
        self.create_table(spec, ops)
    }

    pub(crate) fn insert_row_internal(
        &mut self,
        table: &Identifier,
        row: Row,
        ops: &mut Vec<WalOp>,
    ) -> Result<StoredRow> {
        self.insert_row(table, row, ops)
    }

    pub(crate) fn upsert_row_with_overrides(
        &mut self,
        table: &Identifier,
        row: Row,
        target: &ConflictTarget,
        override_updates: Option<&[(Identifier, ParamValue)]>,
        ops: &mut Vec<WalOp>,
    ) -> Result<UpsertOutcome> {
        let Some(overrides) = override_updates else {
            return self.upsert_row(table, row, target, &ConflictAction::DoNothing, ops);
        };
        if overrides.is_empty() {
            return Err(ForgeError::new(
                ERR_DATA_INVALID_QUERY,
                "UPSERT ON CONFLICT DO UPDATE requires at least one column assignment",
            ));
        }

        let (spec, normalized, update_cols) = {
            let tbl = self.tables.get(table).ok_or_else(|| {
                ForgeError::new(
                    ERR_DATA_TABLE_NOT_FOUND,
                    format!("table '{table}' not found"),
                )
                .with_context(table.as_str())
            })?;
            let normalized = validate_and_normalize_row(&tbl.spec, row)?;
            let mut cols = Vec::with_capacity(overrides.len());
            for (col, val) in overrides {
                let col_def = tbl.spec.column(col).ok_or_else(|| {
                    ForgeError::new(
                        ERR_DATA_SCHEMA_VIOLATION,
                        format!("UPSERT update column '{table}.{col}' does not exist"),
                    )
                })?;
                validate_column_value(&tbl.spec.table, col_def, val)?;
                cols.push(col.clone());
            }
            (tbl.spec.clone(), normalized, cols)
        };

        let conflict_row_id = self.find_upsert_conflict(table, &normalized, target)?;
        let Some(row_id) = conflict_row_id else {
            let _ = self.insert_row(table, normalized, ops)?;
            return Ok(UpsertOutcome::Inserted);
        };

        let mut merged_incoming = normalized;
        for (col, val) in overrides {
            merged_incoming.insert(col.clone(), val.clone());
        }
        self.apply_upsert_update(table, &spec, row_id, &update_cols, &merged_incoming, ops)?;
        Ok(UpsertOutcome::Updated)
    }

    pub(crate) fn normalize_row_for_table(&self, table: &Identifier, row: Row) -> Result<Row> {
        let tbl = self.tables.get(table).ok_or_else(|| {
            ForgeError::new(
                ERR_DATA_TABLE_NOT_FOUND,
                format!("table '{table}' not found"),
            )
            .with_context(table.as_str())
        })?;
        validate_and_normalize_row(&tbl.spec, row)
    }

    pub(crate) fn explain_plan_ref(&self, plan: &QueryPlan) -> Result<QueryExplainPlan> {
        explain_query_plan(self, plan)
    }

    pub(crate) fn execute_plan_ref(
        &self,
        plan: &QueryPlan,
    ) -> Result<(Vec<Row>, QueryExecutionStats)> {
        execute_query_plan_with_stats(self, plan)
    }

    pub(crate) fn execute_plan_with_filter_ref<F>(
        &self,
        plan: &QueryPlan,
        row_filter: F,
    ) -> Result<(Vec<Row>, QueryExecutionStats)>
    where
        F: Fn(&dyn SqlRowResolver) -> Result<bool>,
    {
        execute_query_plan_with_stats_and_filter(self, plan, Some(&row_filter))
    }

    pub(crate) fn update_where_internal<F>(
        &mut self,
        table: &Identifier,
        predicate: F,
        updates: &[(Identifier, ParamValue)],
        ops: &mut Vec<WalOp>,
    ) -> Result<usize>
    where
        F: Fn(&Row) -> Result<bool>,
    {
        let (spec, matching_indices) = {
            let tbl = self.tables.get(table).ok_or_else(|| {
                ForgeError::new(
                    ERR_DATA_TABLE_NOT_FOUND,
                    format!("table '{table}' not found"),
                )
                .with_context(table.as_str())
            })?;
            for (col, val) in updates {
                let col_def = tbl.spec.column(col).ok_or_else(|| {
                    ForgeError::new(
                        ERR_DATA_SCHEMA_VIOLATION,
                        format!("update column '{table}.{col}' does not exist"),
                    )
                })?;
                validate_column_value(&tbl.spec.table, col_def, val)?;
            }
            let mut indices = Vec::new();
            for (idx, stored) in tbl.rows.iter().enumerate() {
                if predicate(&stored.row)? {
                    indices.push(idx);
                }
            }
            (tbl.spec.clone(), indices)
        };

        if matching_indices.is_empty() {
            return Ok(0);
        }
        self.apply_updates_to_indices(table, &spec, &matching_indices, updates, ops)
    }

    fn apply_updates_to_indices(
        &mut self,
        table: &Identifier,
        spec: &CreateTableSpec,
        matching_indices: &[usize],
        updates: &[(Identifier, ParamValue)],
        ops: &mut Vec<WalOp>,
    ) -> Result<usize> {
        let mut candidate = self.clone();
        let mut staged_ops = Vec::new();

        for &idx in matching_indices {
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
            let normalized = validate_and_normalize_row(spec, new_row)?;
            let next_ver = old_stored.version.next()?;

            {
                let tbl = candidate.tables.get(table).ok_or_else(|| {
                    ForgeError::new(
                        ERR_DATA_TABLE_NOT_FOUND,
                        format!("table '{table}' not found"),
                    )
                })?;
                check_uniqueness_constraints(
                    spec,
                    &tbl.rows,
                    &normalized,
                    Some(old_stored.row_id),
                )?;
                for index in candidate.indexes.values() {
                    if &index.spec().table == table {
                        index.check_unique(&normalized, Some(old_stored.row_id))?;
                    }
                }
            }
            check_child_foreign_keys(&candidate.tables, spec, &normalized)?;

            let updated_stored = StoredRow {
                row_id: old_stored.row_id,
                version: next_ver,
                row: normalized,
            };
            let pk_key = extract_fts_pk(
                updated_stored.row_id,
                &updated_stored.row,
                &spec.primary_key,
            );
            if let Some(tbl_mut) = candidate.tables.get_mut(table) {
                if let Some(pk) = tbl_mut.pk_index.as_mut() {
                    pk.update_row(old_stored.row_id, &old_stored.row, &updated_stored.row)?;
                }
                tbl_mut.rows[idx] = updated_stored.clone();
            }
            for index in candidate.indexes.values_mut() {
                if &index.spec().table == table {
                    index.update_row(old_stored.row_id, &old_stored.row, &updated_stored.row)?;
                }
            }
            for fts in candidate.fts_indexes.values_mut() {
                if &fts.spec().table == table {
                    fts.update_row(old_stored.row_id, pk_key.clone(), &updated_stored.row);
                }
            }
            staged_ops.push(WalOp::UpdateRow {
                table: table.clone(),
                stored: updated_stored.clone(),
            });

            enforce_parent_fk_on_update(
                &mut candidate.tables,
                &mut candidate.indexes,
                &mut candidate.fts_indexes,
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
        Ok(modified)
    }

    pub(crate) fn delete_where_internal<F>(
        &mut self,
        table: &Identifier,
        predicate: F,
        ops: &mut Vec<WalOp>,
    ) -> Result<usize>
    where
        F: Fn(&Row) -> Result<bool>,
    {
        let matched_rows: Vec<StoredRow> = {
            let tbl = self.tables.get(table).ok_or_else(|| {
                ForgeError::new(
                    ERR_DATA_TABLE_NOT_FOUND,
                    format!("table '{table}' not found"),
                )
                .with_context(table.as_str())
            })?;
            let mut matched = Vec::new();
            for stored in &tbl.rows {
                if predicate(&stored.row)? {
                    matched.push(stored.clone());
                }
            }
            matched
        };

        if matched_rows.is_empty() {
            return Ok(0);
        }

        let mut candidate = self.clone();
        let mut staged_ops = Vec::new();
        let delete_ids: BTreeSet<u64> = matched_rows.iter().map(|r| r.row_id).collect();

        if let Some(tbl_mut) = candidate.tables.get_mut(table) {
            if let Some(pk) = tbl_mut.pk_index.as_mut() {
                for deleted in &matched_rows {
                    pk.remove_row(deleted.row_id, &deleted.row);
                }
            }
            tbl_mut.rows.retain(|r| !delete_ids.contains(&r.row_id));
        }
        for index in candidate.indexes.values_mut() {
            if &index.spec().table == table {
                for deleted in &matched_rows {
                    index.remove_row(deleted.row_id, &deleted.row);
                }
            }
        }
        for fts in candidate.fts_indexes.values_mut() {
            if &fts.spec().table == table {
                for deleted in &matched_rows {
                    fts.remove_row(deleted.row_id);
                }
            }
        }
        for stored in &matched_rows {
            staged_ops.push(WalOp::DeleteRow {
                table: table.clone(),
                row_id: stored.row_id,
            });
        }

        for deleted in &matched_rows {
            enforce_parent_fk_on_delete(
                &mut candidate.tables,
                &mut candidate.indexes,
                &mut candidate.fts_indexes,
                table,
                &deleted.row,
                &mut staged_ops,
            )?;
        }

        *self = candidate;
        ops.extend(staged_ops);
        Ok(matched_rows.len())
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

fn find_pk_conflict(
    table: &Identifier,
    tbl: &EmbeddedTable,
    normalized: &Row,
) -> Result<Option<u64>> {
    if tbl.spec.primary_key.is_empty() {
        return Err(ForgeError::new(
            ERR_DATA_INVALID_QUERY,
            format!(
                "UPSERT ON CONFLICT PRIMARY KEY requires table '{table}' to define a PRIMARY KEY"
            ),
        ));
    }
    let pk_tuple = extract_tuple(normalized, &tbl.spec.primary_key);
    if let Some(pk_idx) = &tbl.pk_index {
        let col_types = tbl.column_types_for(&tbl.spec.primary_key);
        let candidates = pk_idx.seek_prefix(&pk_tuple, &col_types);
        for row_id in candidates {
            if let Some(existing) = tbl.row_by_id(row_id)
                && tuples_match(
                    &extract_tuple(&existing.row, &tbl.spec.primary_key),
                    &pk_tuple,
                )
            {
                return Ok(Some(row_id));
            }
        }
        return Ok(None);
    }
    Ok(tbl.rows.iter().find_map(|existing| {
        tuples_match(
            &extract_tuple(&existing.row, &tbl.spec.primary_key),
            &pk_tuple,
        )
        .then_some(existing.row_id)
    }))
}

fn apply_fk_cascade_delete(
    tables: &mut BTreeMap<Identifier, EmbeddedTable>,
    indexes: &mut BTreeMap<Identifier, SecondaryIndex>,
    fts_indexes: &mut BTreeMap<Identifier, FtsIndex>,
    child_name: &Identifier,
    matching_child_rows: &[StoredRow],
    ops: &mut Vec<WalOp>,
) -> Result<()> {
    let ids: BTreeSet<u64> = matching_child_rows.iter().map(|r| r.row_id).collect();
    if let Some(child_tbl) = tables.get_mut(child_name) {
        if let Some(pk) = child_tbl.pk_index.as_mut() {
            for child_row in matching_child_rows {
                pk.remove_row(child_row.row_id, &child_row.row);
            }
        }
        child_tbl.rows.retain(|r| !ids.contains(&r.row_id));
    }
    for index in indexes.values_mut() {
        if &index.spec().table == child_name {
            for child_row in matching_child_rows {
                index.remove_row(child_row.row_id, &child_row.row);
            }
        }
    }
    for fts in fts_indexes.values_mut() {
        if &fts.spec().table == child_name {
            for child_row in matching_child_rows {
                fts.remove_row(child_row.row_id);
            }
        }
    }
    for child_row in matching_child_rows {
        ops.push(WalOp::DeleteRow {
            table: child_name.clone(),
            row_id: child_row.row_id,
        });
        enforce_parent_fk_on_delete(
            tables,
            indexes,
            fts_indexes,
            child_name,
            &child_row.row,
            ops,
        )?;
    }
    Ok(())
}

fn enforce_parent_fk_on_delete(
    tables: &mut BTreeMap<Identifier, EmbeddedTable>,
    indexes: &mut BTreeMap<Identifier, SecondaryIndex>,
    fts_indexes: &mut BTreeMap<Identifier, FtsIndex>,
    parent_table: &Identifier,
    deleted_parent_row: &Row,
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
        let deleted_key = extract_tuple(deleted_parent_row, &fk.ref_columns);
        if deleted_key.iter().any(|v| matches!(v, ParamValue::Null)) {
            continue;
        }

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
                apply_fk_cascade_delete(
                    tables,
                    indexes,
                    fts_indexes,
                    &child_name,
                    &matching_child_rows,
                    ops,
                )?;
            }
            ReferentialAction::SetNull => {
                for child_row in &matching_child_rows {
                    let mut updated_row = child_row.row.clone();
                    for col in &fk.columns {
                        updated_row.insert(col.clone(), ParamValue::Null);
                    }
                    apply_fk_child_row_update(
                        tables,
                        indexes,
                        fts_indexes,
                        &child_name,
                        child_row,
                        updated_row,
                        ops,
                    )?;
                }
            }
        }
    }
    Ok(())
}

fn enforce_parent_fk_on_update(
    tables: &mut BTreeMap<Identifier, EmbeddedTable>,
    indexes: &mut BTreeMap<Identifier, SecondaryIndex>,
    fts_indexes: &mut BTreeMap<Identifier, FtsIndex>,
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
                    apply_fk_child_row_update(
                        tables,
                        indexes,
                        fts_indexes,
                        &child_name,
                        child_row,
                        updated_row,
                        ops,
                    )?;
                }
            }
        }
    }
    Ok(())
}

fn apply_fk_child_row_update(
    tables: &mut BTreeMap<Identifier, EmbeddedTable>,
    indexes: &mut BTreeMap<Identifier, SecondaryIndex>,
    fts_indexes: &mut BTreeMap<Identifier, FtsIndex>,
    child_name: &Identifier,
    child_row: &StoredRow,
    updated_row: Row,
    ops: &mut Vec<WalOp>,
) -> Result<()> {
    let child_spec = tables
        .get(child_name)
        .map(|t| t.spec.clone())
        .ok_or_else(|| {
            ForgeError::new(
                ERR_DATA_TABLE_NOT_FOUND,
                format!("table '{child_name}' missing"),
            )
        })?;
    let normalized = validate_and_normalize_row(&child_spec, updated_row)?;
    for index in indexes.values() {
        if &index.spec().table == child_name {
            index.check_unique(&normalized, Some(child_row.row_id))?;
        }
    }
    let next_ver = child_row.version.next()?;
    let stored = StoredRow {
        row_id: child_row.row_id,
        version: next_ver,
        row: normalized,
    };
    let pk_key = extract_fts_pk(stored.row_id, &stored.row, &child_spec.primary_key);
    if let Some(child_tbl) = tables.get_mut(child_name) {
        if let Some(pk) = child_tbl.pk_index.as_mut() {
            pk.update_row(child_row.row_id, &child_row.row, &stored.row)?;
        }
        if let Some(slot) = child_tbl
            .rows
            .iter_mut()
            .find(|r| r.row_id == child_row.row_id)
        {
            *slot = stored.clone();
        }
    }
    for index in indexes.values_mut() {
        if &index.spec().table == child_name {
            index.update_row(child_row.row_id, &child_row.row, &stored.row)?;
        }
    }
    for fts in fts_indexes.values_mut() {
        if &fts.spec().table == child_name {
            fts.update_row(child_row.row_id, pk_key.clone(), &stored.row);
        }
    }
    ops.push(WalOp::UpdateRow {
        table: child_name.clone(),
        stored,
    });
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
            savepoints: Vec::new(),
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

    /// Drops `table` atomically (along with any dependent secondary indexes).
    /// Returns `Ok(true)` if dropped, or `Ok(false)` when `if_exists` is `true`
    /// and the table did not exist.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_TABLE_NOT_FOUND`], [`ERR_DATA_SCHEMA_VIOLATION`], or
    /// [`ERR_DATA_WAL_IO`].
    pub fn drop_table(&self, table: &Identifier, if_exists: bool) -> Result<bool> {
        self.execute_serialized_write(|state, ops| state.drop_table(table, if_exists, ops))
    }

    /// Creates a secondary B-Tree index atomically using `spec` and persists it
    /// to the WAL.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_INDEX_EXISTS`], [`ERR_DATA_TABLE_NOT_FOUND`],
    /// [`ERR_DATA_INVALID_DDL`], [`ERR_DATA_SCHEMA_VIOLATION`] (including
    /// duplicate non-`NULL` keys on a `UNIQUE` index), or [`ERR_DATA_WAL_IO`].
    pub fn create_index(&self, spec: &CreateIndexSpec) -> Result<()> {
        self.execute_serialized_write(|state, ops| state.create_index(spec, ops))
    }

    /// Drops the secondary index named `name` atomically. Returns `Ok(true)` if
    /// dropped, or `Ok(false)` when `if_exists` is `true` and the index did not
    /// exist.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_INDEX_NOT_FOUND`] or [`ERR_DATA_WAL_IO`].
    pub fn drop_index(&self, name: &Identifier, if_exists: bool) -> Result<bool> {
        self.execute_serialized_write(|state, ops| state.drop_index(name, if_exists, ops))
    }

    /// Returns `true` if a secondary index named `name` exists.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_TX_CONFLICT`] if the internal lock is poisoned.
    pub fn has_index(&self, name: &Identifier) -> Result<bool> {
        let guard = self.state.read().map_err(|_| {
            ForgeError::new(
                ERR_DATA_TX_CONFLICT,
                "embedded database state lock is poisoned",
            )
        })?;
        Ok(guard.indexes.contains_key(name))
    }

    /// Returns the sorted list of existing secondary index identifiers.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_TX_CONFLICT`] if the internal lock is poisoned.
    pub fn index_names(&self) -> Result<Vec<Identifier>> {
        let guard = self.state.read().map_err(|_| {
            ForgeError::new(
                ERR_DATA_TX_CONFLICT,
                "embedded database state lock is poisoned",
            )
        })?;
        Ok(guard.indexes.keys().cloned().collect())
    }

    /// Returns the [`CreateIndexSpec`] of secondary index `name`, if it exists.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_TX_CONFLICT`] if the internal lock is poisoned.
    pub fn index_spec(&self, name: &Identifier) -> Result<Option<CreateIndexSpec>> {
        let guard = self.state.read().map_err(|_| {
            ForgeError::new(
                ERR_DATA_TX_CONFLICT,
                "embedded database state lock is poisoned",
            )
        })?;
        Ok(guard.indexes.get(name).map(|i| i.spec().clone()))
    }

    /// Returns all secondary index specifications attached to `table`, sorted by
    /// index name.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_TX_CONFLICT`] if the internal lock is poisoned.
    pub fn table_indexes(&self, table: &Identifier) -> Result<Vec<CreateIndexSpec>> {
        let guard = self.state.read().map_err(|_| {
            ForgeError::new(
                ERR_DATA_TX_CONFLICT,
                "embedded database state lock is poisoned",
            )
        })?;
        Ok(guard
            .indexes
            .values()
            .filter(|i| &i.spec().table == table)
            .map(|i| i.spec().clone())
            .collect())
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

    /// Atomically executes an `UPSERT` (`INSERT ... ON CONFLICT`) against
    /// `table`, resolving conflicts on `target` via `action`.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_TABLE_NOT_FOUND`], [`ERR_DATA_INDEX_NOT_FOUND`],
    /// [`ERR_DATA_INVALID_QUERY`], [`ERR_DATA_SCHEMA_VIOLATION`], or
    /// [`ERR_DATA_WAL_IO`].
    pub fn upsert(
        &self,
        table: &Identifier,
        row: Row,
        target: &ConflictTarget,
        action: &ConflictAction,
    ) -> Result<UpsertOutcome> {
        self.execute_serialized_write(|state, ops| {
            state.upsert_row(table, row, target, action, ops)
        })
    }

    /// Creates a pure-safe Okapi BM25 full-text search index atomically and
    /// persists its metadata to the WAL.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_INDEX_EXISTS`], [`ERR_DATA_TABLE_NOT_FOUND`],
    /// [`ERR_DATA_INVALID_DDL`], [`ERR_DATA_SCHEMA_VIOLATION`], or
    /// [`ERR_DATA_WAL_IO`].
    pub fn create_fts_index(&self, spec: &FtsIndexSpec) -> Result<()> {
        self.execute_serialized_write(|state, ops| state.create_fts_index(spec, ops))
    }

    /// Drops the full-text search index named `name` atomically. Returns
    /// `Ok(true)` if dropped, or `Ok(false)` when `if_exists` is `true` and
    /// the index did not exist.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_INDEX_NOT_FOUND`] or [`ERR_DATA_WAL_IO`].
    pub fn drop_fts_index(&self, name: &Identifier, if_exists: bool) -> Result<bool> {
        self.execute_serialized_write(|state, ops| state.drop_fts_index(name, if_exists, ops))
    }

    /// Returns `true` if a full-text search index named `name` exists.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_TX_CONFLICT`] if the internal lock is poisoned.
    pub fn has_fts_index(&self, name: &Identifier) -> Result<bool> {
        let guard = self.state.read().map_err(|_| {
            ForgeError::new(
                ERR_DATA_TX_CONFLICT,
                "embedded database state lock is poisoned",
            )
        })?;
        Ok(guard.fts_indexes.contains_key(name))
    }

    /// Returns the sorted list of existing full-text search index identifiers.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_TX_CONFLICT`] if the internal lock is poisoned.
    pub fn fts_index_names(&self) -> Result<Vec<Identifier>> {
        let guard = self.state.read().map_err(|_| {
            ForgeError::new(
                ERR_DATA_TX_CONFLICT,
                "embedded database state lock is poisoned",
            )
        })?;
        Ok(guard.fts_indexes.keys().cloned().collect())
    }

    /// Returns the [`FtsIndexSpec`] of full-text search index `name`, if present.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_TX_CONFLICT`] if the internal lock is poisoned.
    pub fn fts_index_spec(&self, name: &Identifier) -> Result<Option<FtsIndexSpec>> {
        let guard = self.state.read().map_err(|_| {
            ForgeError::new(
                ERR_DATA_TX_CONFLICT,
                "embedded database state lock is poisoned",
            )
        })?;
        Ok(guard.fts_indexes.get(name).map(|fts| fts.spec().clone()))
    }

    /// Executes an Okapi BM25 full-text search (OR semantics) against
    /// `index_name` on `table`, returning at most `limit` ranked [`FtsHit`]s.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_TABLE_NOT_FOUND`], [`ERR_DATA_INDEX_NOT_FOUND`],
    /// [`ERR_DATA_SCHEMA_VIOLATION`], or [`ERR_DATA_TX_CONFLICT`].
    pub fn search_fts(
        &self,
        table: &Identifier,
        index_name: &Identifier,
        query: &str,
        limit: usize,
    ) -> Result<Vec<FtsHit>> {
        self.search_fts_with_options(table, index_name, query, FtsSearchOptions::new(limit))
    }

    /// Executes an Okapi BM25 full-text search with explicit [`FtsSearchOptions`]
    /// (`limit` and `require_all_terms` AND vs OR semantics).
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_TABLE_NOT_FOUND`], [`ERR_DATA_INDEX_NOT_FOUND`],
    /// [`ERR_DATA_SCHEMA_VIOLATION`], or [`ERR_DATA_TX_CONFLICT`].
    pub fn search_fts_with_options(
        &self,
        table: &Identifier,
        index_name: &Identifier,
        query: &str,
        options: FtsSearchOptions,
    ) -> Result<Vec<FtsHit>> {
        let guard = self.state.read().map_err(|_| {
            ForgeError::new(
                ERR_DATA_TX_CONFLICT,
                "embedded database state lock is poisoned",
            )
        })?;
        guard.search_fts(table, index_name, query, options)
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
    /// committed database state, using secondary B-Tree indexes or primary-key
    /// lookups automatically when applicable.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_TABLE_NOT_FOUND`], [`ERR_DATA_SCHEMA_VIOLATION`],
    /// [`ERR_DATA_INVALID_QUERY`], or [`ERR_DATA_TX_CONFLICT`].
    pub fn execute_select(&self, builder: &SelectBuilder) -> Result<Vec<Row>> {
        let plan = QueryPlan::from_select(builder)?;
        self.execute_plan(&plan)
    }

    /// Executes a [`SelectBuilder`] query and returns both the resulting rows
    /// and [`QueryExecutionStats`] (including the [`QueryExplainPlan`] and rows
    /// scanned).
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_TABLE_NOT_FOUND`], [`ERR_DATA_SCHEMA_VIOLATION`],
    /// [`ERR_DATA_INVALID_QUERY`], or [`ERR_DATA_TX_CONFLICT`].
    pub fn execute_select_with_stats(
        &self,
        builder: &SelectBuilder,
    ) -> Result<(Vec<Row>, QueryExecutionStats)> {
        let plan = QueryPlan::from_select(builder)?;
        self.execute_plan_with_stats(&plan)
    }

    /// Executes a compiled [`QueryPlan`] against a consistent snapshot of the
    /// committed database state.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_TABLE_NOT_FOUND`], [`ERR_DATA_SCHEMA_VIOLATION`],
    /// [`ERR_DATA_INVALID_QUERY`], or [`ERR_DATA_TX_CONFLICT`].
    pub fn execute_plan(&self, plan: &QueryPlan) -> Result<Vec<Row>> {
        let (rows, _) = self.execute_plan_with_stats(plan)?;
        Ok(rows)
    }

    /// Executes a compiled [`QueryPlan`] and returns both the resulting rows
    /// and [`QueryExecutionStats`].
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_TABLE_NOT_FOUND`], [`ERR_DATA_SCHEMA_VIOLATION`],
    /// [`ERR_DATA_INVALID_QUERY`], or [`ERR_DATA_TX_CONFLICT`].
    pub fn execute_plan_with_stats(
        &self,
        plan: &QueryPlan,
    ) -> Result<(Vec<Row>, QueryExecutionStats)> {
        let guard = self.state.read().map_err(|_| {
            ForgeError::new(
                ERR_DATA_TX_CONFLICT,
                "embedded database state lock is poisoned",
            )
        })?;
        execute_query_plan_with_stats(&guard, plan)
    }

    /// Plans `plan` against the current committed tables and secondary indexes
    /// without executing it, returning a structured [`QueryExplainPlan`].
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_TABLE_NOT_FOUND`], [`ERR_DATA_SCHEMA_VIOLATION`],
    /// [`ERR_DATA_INVALID_QUERY`], or [`ERR_DATA_TX_CONFLICT`].
    pub fn explain_select(&self, plan: &QueryPlan) -> Result<QueryExplainPlan> {
        let guard = self.state.read().map_err(|_| {
            ForgeError::new(
                ERR_DATA_TX_CONFLICT,
                "embedded database state lock is poisoned",
            )
        })?;
        explain_query_plan(&guard, plan)
    }

    /// Convenience wrapper over [`Self::explain_select`] accepting a
    /// [`SelectBuilder`] directly.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_TABLE_NOT_FOUND`], [`ERR_DATA_SCHEMA_VIOLATION`],
    /// [`ERR_DATA_INVALID_QUERY`], or [`ERR_DATA_TX_CONFLICT`].
    pub fn explain_select_builder(&self, builder: &SelectBuilder) -> Result<QueryExplainPlan> {
        let plan = QueryPlan::from_select(builder)?;
        self.explain_select(&plan)
    }

    /// Executes an already-parsed [`SqlStatement`] (for example from
    /// [`crate::PreparedSqlCache`]) with freshly bound positional `$1..$n`
    /// parameters, skipping SQL lexing and parsing.
    ///
    /// # Errors
    ///
    /// Propagates parameter-binding, schema, constraint, query, or WAL persistence errors.
    pub fn execute_prepared_sql(
        &self,
        stmt: &SqlStatement,
        params: &[SqlValue],
    ) -> Result<SqlExecResult> {
        match stmt {
            SqlStatement::Select(_) | SqlStatement::ExplainSelect(_) => {
                let guard = self.state.read().map_err(|_| {
                    ForgeError::new(
                        ERR_DATA_TX_CONFLICT,
                        "embedded database state lock is poisoned",
                    )
                })?;
                execute_read_statement(&guard, stmt, params)
            }
            SqlStatement::CreateTable(_)
            | SqlStatement::Insert(_)
            | SqlStatement::Update(_)
            | SqlStatement::Delete(_) => self.execute_serialized_write(|state, ops| {
                execute_write_statement(state, stmt, params, ops)
            }),
        }
    }

    /// Executes an already-parsed `SELECT` [`SqlStatement`] with freshly bound
    /// positional `$1..$n` parameters.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_INVALID_QUERY`] if `stmt` is not a `SELECT`, or
    /// propagates parameter-binding or table/schema errors.
    pub fn query_prepared_sql(&self, stmt: &SqlStatement, params: &[SqlValue]) -> Result<Vec<Row>> {
        let SqlStatement::Select(select) = stmt else {
            return Err(ForgeError::new(
                ERR_DATA_INVALID_QUERY,
                "query_prepared_sql requires a SELECT statement",
            ));
        };
        let guard = self.state.read().map_err(|_| {
            ForgeError::new(
                ERR_DATA_TX_CONFLICT,
                "embedded database state lock is poisoned",
            )
        })?;
        execute_select_stmt(&guard, select, params)
    }

    /// Plans an already-parsed `SELECT` or `EXPLAIN SELECT` [`SqlStatement`]
    /// with freshly bound positional `$1..$n` parameters.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_INVALID_QUERY`] if `stmt` is not `SELECT` / `EXPLAIN SELECT`,
    /// or propagates parameter-binding or table/schema errors.
    pub fn explain_prepared_sql(
        &self,
        stmt: &SqlStatement,
        params: &[SqlValue],
    ) -> Result<QueryExplainPlan> {
        let (SqlStatement::Select(select) | SqlStatement::ExplainSelect(select)) = stmt else {
            return Err(ForgeError::new(
                ERR_DATA_INVALID_QUERY,
                "explain_prepared_sql requires a SELECT or EXPLAIN SELECT statement",
            ));
        };
        let guard = self.state.read().map_err(|_| {
            ForgeError::new(
                ERR_DATA_TX_CONFLICT,
                "embedded database state lock is poisoned",
            )
        })?;
        explain_select_stmt(&guard, select, params)
    }

    /// Parses and executes a parameterized SQL-subset statement (`CREATE TABLE`,
    /// `INSERT`, `SELECT`, `UPDATE`, `DELETE`, or `EXPLAIN SELECT`) with strict
    /// `$1..$n` positional parameter binding and default [`SqlParserLimits`].
    ///
    /// # Errors
    ///
    /// Returns [`crate::ERR_DATA_SQL_PARSE`] on syntax/limit/multi-statement
    /// errors, or propagates schema, constraint, query, or WAL persistence errors.
    pub fn execute_sql(&self, sql: &str, params: &[SqlValue]) -> Result<SqlExecResult> {
        self.execute_sql_with_limits(sql, params, SqlParserLimits::default())
    }

    /// Variant of [`Self::execute_sql`] enforcing custom [`SqlParserLimits`].
    ///
    /// # Errors
    ///
    /// Returns [`crate::ERR_DATA_SQL_PARSE`] on syntax/limit/multi-statement
    /// errors, or propagates schema, constraint, query, or WAL persistence errors.
    pub fn execute_sql_with_limits(
        &self,
        sql: &str,
        params: &[SqlValue],
        limits: SqlParserLimits,
    ) -> Result<SqlExecResult> {
        let stmt = parse_sql_with_limits(sql, limits).map_err(ForgeError::from)?;
        match stmt {
            SqlStatement::Select(_) | SqlStatement::ExplainSelect(_) => {
                let guard = self.state.read().map_err(|_| {
                    ForgeError::new(
                        ERR_DATA_TX_CONFLICT,
                        "embedded database state lock is poisoned",
                    )
                })?;
                execute_read_statement(&guard, &stmt, params)
            }
            SqlStatement::CreateTable(_)
            | SqlStatement::Insert(_)
            | SqlStatement::Update(_)
            | SqlStatement::Delete(_) => self.execute_serialized_write(|state, ops| {
                execute_write_statement(state, &stmt, params, ops)
            }),
        }
    }

    /// Parses and executes a parameterized `SELECT` statement returning matching
    /// [`Row`]s using [`SqlParserLimits::default`].
    ///
    /// # Errors
    ///
    /// Returns [`crate::ERR_DATA_SQL_PARSE`] on parse errors,
    /// [`ERR_DATA_INVALID_QUERY`] if `sql` is not a `SELECT`, or table/schema errors.
    pub fn query_sql(&self, sql: &str, params: &[SqlValue]) -> Result<Vec<Row>> {
        self.query_sql_with_limits(sql, params, SqlParserLimits::default())
    }

    /// Variant of [`Self::query_sql`] enforcing custom [`SqlParserLimits`].
    ///
    /// # Errors
    ///
    /// Returns [`crate::ERR_DATA_SQL_PARSE`] on parse errors,
    /// [`ERR_DATA_INVALID_QUERY`] if `sql` is not a `SELECT`, or table/schema errors.
    pub fn query_sql_with_limits(
        &self,
        sql: &str,
        params: &[SqlValue],
        limits: SqlParserLimits,
    ) -> Result<Vec<Row>> {
        let stmt = parse_sql_with_limits(sql, limits).map_err(ForgeError::from)?;
        let SqlStatement::Select(select) = stmt else {
            return Err(ForgeError::new(
                ERR_DATA_INVALID_QUERY,
                "query_sql requires a SELECT statement",
            ));
        };
        let guard = self.state.read().map_err(|_| {
            ForgeError::new(
                ERR_DATA_TX_CONFLICT,
                "embedded database state lock is poisoned",
            )
        })?;
        execute_select_stmt(&guard, &select, params)
    }

    /// Parses and plans an `EXPLAIN SELECT ...` (or `SELECT ...`) statement,
    /// returning its structured [`QueryExplainPlan`] (including B-Tree index
    /// seeks and range scans).
    ///
    /// # Errors
    ///
    /// Returns [`crate::ERR_DATA_SQL_PARSE`] on parse errors,
    /// [`ERR_DATA_INVALID_QUERY`] if `sql` is not `SELECT` / `EXPLAIN SELECT`,
    /// or table/schema errors.
    pub fn explain_sql(&self, sql: &str, params: &[SqlValue]) -> Result<QueryExplainPlan> {
        self.explain_sql_with_limits(sql, params, SqlParserLimits::default())
    }

    /// Variant of [`Self::explain_sql`] enforcing custom [`SqlParserLimits`].
    ///
    /// # Errors
    ///
    /// Returns [`crate::ERR_DATA_SQL_PARSE`] on parse errors,
    /// [`ERR_DATA_INVALID_QUERY`] if `sql` is not `SELECT` / `EXPLAIN SELECT`,
    /// or table/schema errors.
    pub fn explain_sql_with_limits(
        &self,
        sql: &str,
        params: &[SqlValue],
        limits: SqlParserLimits,
    ) -> Result<QueryExplainPlan> {
        let stmt = parse_sql_with_limits(sql, limits).map_err(ForgeError::from)?;
        let (SqlStatement::Select(select) | SqlStatement::ExplainSelect(select)) = stmt else {
            return Err(ForgeError::new(
                ERR_DATA_INVALID_QUERY,
                "explain_sql requires a SELECT or EXPLAIN SELECT statement",
            ));
        };
        let guard = self.state.read().map_err(|_| {
            ForgeError::new(
                ERR_DATA_TX_CONFLICT,
                "embedded database state lock is poisoned",
            )
        })?;
        explain_select_stmt(&guard, &select, params)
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

#[derive(Debug, Clone)]
struct SavepointFrame {
    name: Identifier,
    staged_state: DbState,
    ops_len: usize,
    has_optimistic_check: bool,
}

/// Isolated ACID transaction handle over an [`EmbeddedDatabase`].
///
/// Mutations are staged in memory until [`EmbeddedTx::commit`] writes and syncs
/// them atomically to the WAL and publishes them into live state. Calling
/// [`EmbeddedTx::rollback`] or dropping the handle without committing leaves
/// zero partial mutations in memory or on disk. Nested savepoints are supported
/// via [`EmbeddedTx::savepoint`], [`EmbeddedTx::rollback_to_savepoint`], and
/// [`EmbeddedTx::release_savepoint`].
#[derive(Debug)]
pub struct EmbeddedTx<'a> {
    db: &'a EmbeddedDatabase,
    base_version: u64,
    staged: DbState,
    ops: Vec<WalOp>,
    savepoints: Vec<SavepointFrame>,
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

    /// Drops a table inside this transaction (along with dependent indexes).
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_TABLE_NOT_FOUND`] or [`ERR_DATA_SCHEMA_VIOLATION`].
    pub fn drop_table(&mut self, table: &Identifier, if_exists: bool) -> Result<bool> {
        self.staged.drop_table(table, if_exists, &mut self.ops)
    }

    /// Creates a secondary B-Tree index inside this transaction using `spec`.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_INDEX_EXISTS`], [`ERR_DATA_TABLE_NOT_FOUND`],
    /// [`ERR_DATA_INVALID_DDL`], or [`ERR_DATA_SCHEMA_VIOLATION`].
    pub fn create_index(&mut self, spec: &CreateIndexSpec) -> Result<()> {
        self.staged.create_index(spec, &mut self.ops)
    }

    /// Drops a secondary index inside this transaction.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_INDEX_NOT_FOUND`].
    pub fn drop_index(&mut self, name: &Identifier, if_exists: bool) -> Result<bool> {
        self.staged.drop_index(name, if_exists, &mut self.ops)
    }

    /// Returns `true` if `name` exists as a secondary index in this transaction's view.
    pub fn has_index(&self, name: &Identifier) -> bool {
        self.staged.indexes.contains_key(name)
    }

    /// Returns the [`CreateIndexSpec`] of `name` in this transaction's view, if present.
    pub fn index_spec(&self, name: &Identifier) -> Option<CreateIndexSpec> {
        self.staged.indexes.get(name).map(|i| i.spec().clone())
    }

    /// Returns `true` if `table` exists in this transaction's view.
    pub fn has_table(&self, table: &Identifier) -> bool {
        self.staged.tables.contains_key(table)
    }

    /// Creates a nested transactional `SAVEPOINT` named `name`.
    ///
    /// Re-creating a savepoint with an existing name shadows the earlier one
    /// per SQL standard semantics.
    ///
    /// # Errors
    ///
    /// Returns [`crate::ERR_DATA_INVALID_IDENTIFIER`] if `name` is empty or not
    /// a valid SQL identifier.
    pub fn savepoint(&mut self, name: &str) -> Result<()> {
        let ident = Identifier::new(name)?;
        self.savepoints.push(SavepointFrame {
            name: ident,
            staged_state: self.staged.clone(),
            ops_len: self.ops.len(),
            has_optimistic_check: self.has_optimistic_check,
        });
        Ok(())
    }

    /// Reverts all staged table rows, secondary indexes, FTS indexes, and
    /// pending WAL operations back to the most recent savepoint named `name`,
    /// preserving outer transaction mutations AND keeping the savepoint itself
    /// active per SQL standard (`ROLLBACK TO SAVEPOINT`).
    ///
    /// Any inner savepoints created after `name` are discarded.
    ///
    /// # Errors
    ///
    /// Returns [`crate::ERR_DATA_INVALID_IDENTIFIER`] if `name` is invalid, or
    /// [`ERR_DATA_SAVEPOINT_NOT_FOUND`] if no active savepoint has that name.
    pub fn rollback_to_savepoint(&mut self, name: &str) -> Result<()> {
        let ident = Identifier::new(name)?;
        let pos = self
            .savepoints
            .iter()
            .rposition(|sp| sp.name == ident)
            .ok_or_else(|| {
                ForgeError::new(
                    ERR_DATA_SAVEPOINT_NOT_FOUND,
                    format!("savepoint '{ident}' does not exist in active transaction"),
                )
                .with_context(ident.as_str())
            })?;

        self.savepoints.truncate(pos + 1);
        let frame = &self.savepoints[pos];
        self.staged = frame.staged_state.clone();
        self.ops.truncate(frame.ops_len);
        self.has_optimistic_check = frame.has_optimistic_check;
        Ok(())
    }

    /// Discards the most recent savepoint named `name` along with any inner
    /// savepoints created after it, keeping all staged mutations inside the
    /// active transaction (`RELEASE SAVEPOINT`).
    ///
    /// # Errors
    ///
    /// Returns [`crate::ERR_DATA_INVALID_IDENTIFIER`] if `name` is invalid, or
    /// [`ERR_DATA_SAVEPOINT_NOT_FOUND`] if no active savepoint has that name.
    pub fn release_savepoint(&mut self, name: &str) -> Result<()> {
        let ident = Identifier::new(name)?;
        let pos = self
            .savepoints
            .iter()
            .rposition(|sp| sp.name == ident)
            .ok_or_else(|| {
                ForgeError::new(
                    ERR_DATA_SAVEPOINT_NOT_FOUND,
                    format!("savepoint '{ident}' does not exist in active transaction"),
                )
                .with_context(ident.as_str())
            })?;

        self.savepoints.truncate(pos);
        Ok(())
    }

    /// Returns the number of currently active savepoints in this transaction.
    pub const fn savepoint_depth(&self) -> usize {
        self.savepoints.len()
    }

    /// Creates a pure-safe Okapi BM25 full-text search index inside this
    /// transaction using `spec`.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_INDEX_EXISTS`], [`ERR_DATA_TABLE_NOT_FOUND`],
    /// [`ERR_DATA_INVALID_DDL`], or [`ERR_DATA_SCHEMA_VIOLATION`].
    pub fn create_fts_index(&mut self, spec: &FtsIndexSpec) -> Result<()> {
        self.staged.create_fts_index(spec, &mut self.ops)
    }

    /// Drops a full-text search index inside this transaction.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_INDEX_NOT_FOUND`].
    pub fn drop_fts_index(&mut self, name: &Identifier, if_exists: bool) -> Result<bool> {
        self.staged.drop_fts_index(name, if_exists, &mut self.ops)
    }

    /// Returns `true` if `name` exists as a full-text search index in this
    /// transaction's view.
    pub fn has_fts_index(&self, name: &Identifier) -> bool {
        self.staged.fts_indexes.contains_key(name)
    }

    /// Returns the [`FtsIndexSpec`] of `name` in this transaction's view, if present.
    pub fn fts_index_spec(&self, name: &Identifier) -> Option<FtsIndexSpec> {
        self.staged
            .fts_indexes
            .get(name)
            .map(|fts| fts.spec().clone())
    }

    /// Executes an Okapi BM25 full-text search (OR semantics) against this
    /// transaction's staged view.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_TABLE_NOT_FOUND`], [`ERR_DATA_INDEX_NOT_FOUND`], or
    /// [`ERR_DATA_SCHEMA_VIOLATION`].
    pub fn search_fts(
        &self,
        table: &Identifier,
        index_name: &Identifier,
        query: &str,
        limit: usize,
    ) -> Result<Vec<FtsHit>> {
        self.staged
            .search_fts(table, index_name, query, FtsSearchOptions::new(limit))
    }

    /// Executes an Okapi BM25 full-text search with explicit [`FtsSearchOptions`]
    /// against this transaction's staged view.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_TABLE_NOT_FOUND`], [`ERR_DATA_INDEX_NOT_FOUND`], or
    /// [`ERR_DATA_SCHEMA_VIOLATION`].
    pub fn search_fts_with_options(
        &self,
        table: &Identifier,
        index_name: &Identifier,
        query: &str,
        options: FtsSearchOptions,
    ) -> Result<Vec<FtsHit>> {
        self.staged.search_fts(table, index_name, query, options)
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

    /// Executes an `UPSERT` (`INSERT ... ON CONFLICT`) inside this transaction,
    /// detecting conflicts on `target` (`PRIMARY KEY`, `UNIQUE` secondary index,
    /// or unique column set) and applying `action` (`DoNothing` or `DoUpdate`).
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_TABLE_NOT_FOUND`], [`ERR_DATA_INDEX_NOT_FOUND`],
    /// [`ERR_DATA_INVALID_QUERY`], or [`ERR_DATA_SCHEMA_VIOLATION`].
    pub fn upsert(
        &mut self,
        table: &Identifier,
        row: Row,
        target: &ConflictTarget,
        action: &ConflictAction,
    ) -> Result<UpsertOutcome> {
        self.staged
            .upsert_row(table, row, target, action, &mut self.ops)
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
        let (rows, _) = execute_query_plan_with_stats(&self.staged, plan)?;
        Ok(rows)
    }

    /// Plans `plan` against this transaction's staged tables and indexes,
    /// returning a structured [`QueryExplainPlan`].
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_TABLE_NOT_FOUND`], [`ERR_DATA_SCHEMA_VIOLATION`], or
    /// [`ERR_DATA_INVALID_QUERY`].
    pub fn explain_select(&self, plan: &QueryPlan) -> Result<QueryExplainPlan> {
        explain_query_plan(&self.staged, plan)
    }

    /// Convenience wrapper over [`Self::explain_select`] accepting a
    /// [`SelectBuilder`] directly.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_TABLE_NOT_FOUND`], [`ERR_DATA_SCHEMA_VIOLATION`], or
    /// [`ERR_DATA_INVALID_QUERY`].
    pub fn explain_select_builder(&self, builder: &SelectBuilder) -> Result<QueryExplainPlan> {
        let plan = QueryPlan::from_select(builder)?;
        self.explain_select(&plan)
    }

    /// Executes an already-parsed [`SqlStatement`] inside this transaction's
    /// staged view with freshly bound positional `$1..$n` parameters.
    ///
    /// # Errors
    ///
    /// Propagates parameter-binding, schema, constraint, or query errors.
    pub fn execute_prepared_sql(
        &mut self,
        stmt: &SqlStatement,
        params: &[SqlValue],
    ) -> Result<SqlExecResult> {
        execute_write_statement(&mut self.staged, stmt, params, &mut self.ops)
    }

    /// Executes an already-parsed `SELECT` [`SqlStatement`] against this
    /// transaction's staged view.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_INVALID_QUERY`] if `stmt` is not a `SELECT`, or
    /// propagates parameter-binding or table/schema errors.
    pub fn query_prepared_sql(&self, stmt: &SqlStatement, params: &[SqlValue]) -> Result<Vec<Row>> {
        let SqlStatement::Select(select) = stmt else {
            return Err(ForgeError::new(
                ERR_DATA_INVALID_QUERY,
                "query_prepared_sql requires a SELECT statement",
            ));
        };
        execute_select_stmt(&self.staged, select, params)
    }

    /// Plans an already-parsed `SELECT` or `EXPLAIN SELECT` [`SqlStatement`]
    /// against this transaction's staged view.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_INVALID_QUERY`] if `stmt` is not `SELECT` / `EXPLAIN SELECT`,
    /// or propagates parameter-binding or table/schema errors.
    pub fn explain_prepared_sql(
        &self,
        stmt: &SqlStatement,
        params: &[SqlValue],
    ) -> Result<QueryExplainPlan> {
        let (SqlStatement::Select(select) | SqlStatement::ExplainSelect(select)) = stmt else {
            return Err(ForgeError::new(
                ERR_DATA_INVALID_QUERY,
                "explain_prepared_sql requires a SELECT or EXPLAIN SELECT statement",
            ));
        };
        explain_select_stmt(&self.staged, select, params)
    }

    /// Executes a parameterized SQL-subset statement inside this transaction's
    /// staged view (participating in savepoints, rollback, and atomic commit).
    ///
    /// # Errors
    ///
    /// Returns [`crate::ERR_DATA_SQL_PARSE`] on syntax/limit/multi-statement
    /// errors, or propagates schema, constraint, or query errors.
    pub fn execute_sql(&mut self, sql: &str, params: &[SqlValue]) -> Result<SqlExecResult> {
        self.execute_sql_with_limits(sql, params, SqlParserLimits::default())
    }

    /// Variant of [`Self::execute_sql`] enforcing custom [`SqlParserLimits`].
    ///
    /// # Errors
    ///
    /// Returns [`crate::ERR_DATA_SQL_PARSE`] on syntax/limit/multi-statement
    /// errors, or propagates schema, constraint, or query errors.
    pub fn execute_sql_with_limits(
        &mut self,
        sql: &str,
        params: &[SqlValue],
        limits: SqlParserLimits,
    ) -> Result<SqlExecResult> {
        let stmt = parse_sql_with_limits(sql, limits).map_err(ForgeError::from)?;
        execute_write_statement(&mut self.staged, &stmt, params, &mut self.ops)
    }

    /// Executes a parameterized `SELECT` statement against this transaction's
    /// staged view.
    ///
    /// # Errors
    ///
    /// Returns [`crate::ERR_DATA_SQL_PARSE`] on parse errors,
    /// [`ERR_DATA_INVALID_QUERY`] if `sql` is not a `SELECT`, or table/schema errors.
    pub fn query_sql(&self, sql: &str, params: &[SqlValue]) -> Result<Vec<Row>> {
        self.query_sql_with_limits(sql, params, SqlParserLimits::default())
    }

    /// Variant of [`Self::query_sql`] enforcing custom [`SqlParserLimits`].
    ///
    /// # Errors
    ///
    /// Returns [`crate::ERR_DATA_SQL_PARSE`] on parse errors,
    /// [`ERR_DATA_INVALID_QUERY`] if `sql` is not a `SELECT`, or table/schema errors.
    pub fn query_sql_with_limits(
        &self,
        sql: &str,
        params: &[SqlValue],
        limits: SqlParserLimits,
    ) -> Result<Vec<Row>> {
        let stmt = parse_sql_with_limits(sql, limits).map_err(ForgeError::from)?;
        let SqlStatement::Select(select) = stmt else {
            return Err(ForgeError::new(
                ERR_DATA_INVALID_QUERY,
                "query_sql requires a SELECT statement",
            ));
        };
        execute_select_stmt(&self.staged, &select, params)
    }

    /// Plans an `EXPLAIN SELECT ...` (or `SELECT ...`) statement against this
    /// transaction's staged view.
    ///
    /// # Errors
    ///
    /// Returns [`crate::ERR_DATA_SQL_PARSE`] on parse errors,
    /// [`ERR_DATA_INVALID_QUERY`] if `sql` is not `SELECT` / `EXPLAIN SELECT`,
    /// or table/schema errors.
    pub fn explain_sql(&self, sql: &str, params: &[SqlValue]) -> Result<QueryExplainPlan> {
        self.explain_sql_with_limits(sql, params, SqlParserLimits::default())
    }

    /// Variant of [`Self::explain_sql`] enforcing custom [`SqlParserLimits`].
    ///
    /// # Errors
    ///
    /// Returns [`crate::ERR_DATA_SQL_PARSE`] on parse errors,
    /// [`ERR_DATA_INVALID_QUERY`] if `sql` is not `SELECT` / `EXPLAIN SELECT`,
    /// or table/schema errors.
    pub fn explain_sql_with_limits(
        &self,
        sql: &str,
        params: &[SqlValue],
        limits: SqlParserLimits,
    ) -> Result<QueryExplainPlan> {
        let stmt = parse_sql_with_limits(sql, limits).map_err(ForgeError::from)?;
        let (SqlStatement::Select(select) | SqlStatement::ExplainSelect(select)) = stmt else {
            return Err(ForgeError::new(
                ERR_DATA_INVALID_QUERY,
                "explain_sql requires a SELECT or EXPLAIN SELECT statement",
            ));
        };
        explain_select_stmt(&self.staged, &select, params)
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
        self.savepoints.clear();
        Ok(())
    }
}

impl Drop for EmbeddedTx<'_> {
    fn drop(&mut self) {
        if !self.finalized {
            self.db.drop_rollbacks.fetch_add(1, AtomicOrdering::Relaxed);
            self.ops.clear();
            self.savepoints.clear();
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

#[derive(Debug, Clone)]
enum DriverStrategy {
    TableScan,
    PrimaryKeySeek {
        prefix: Vec<ParamValue>,
        in_values: Option<Vec<ParamValue>>,
        matched_pred_indices: BTreeSet<usize>,
    },
    IndexSeek {
        index_name: Identifier,
        prefix: Vec<ParamValue>,
        in_values: Option<Vec<ParamValue>>,
        matched_pred_indices: BTreeSet<usize>,
    },
    IndexRangeScan {
        index_name: Identifier,
        prefix: Vec<ParamValue>,
        bound: ValueRangeBound,
        matched_pred_indices: BTreeSet<usize>,
    },
}

#[derive(Debug, Clone)]
enum JoinProbeStrategy {
    TableScan,
    PrimaryKey {
        outer_col: ColumnRef,
    },
    SecondaryIndex {
        outer_col: ColumnRef,
        index_name: Identifier,
    },
}

struct PlannedQuery {
    driver: DriverStrategy,
    join_strategies: Vec<JoinProbeStrategy>,
    explain: QueryExplainPlan,
}

#[derive(Debug, Clone, Copy)]
enum RangeOp {
    Gt,
    Gte,
    Lt,
    Lte,
}

#[derive(Default)]
struct DrivingPredicates {
    equalities: BTreeMap<Identifier, Vec<(usize, ParamValue)>>,
    in_lists: BTreeMap<Identifier, Vec<(usize, Vec<ParamValue>)>>,
    ranges: BTreeMap<Identifier, Vec<(usize, RangeOp, ParamValue)>>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct CandidateScore {
    tier: u8,
    matched_cols: usize,
    tightness: u8,
    is_unique: bool,
    inv_in_len: usize,
    inv_total_cols: usize,
}

fn explain_query_plan(state: &DbState, plan: &QueryPlan) -> Result<QueryExplainPlan> {
    Ok(plan_query(state, plan)?.explain)
}

fn plan_query(state: &DbState, plan: &QueryPlan) -> Result<PlannedQuery> {
    let base_tbl = state.tables.get(&plan.table).ok_or_else(|| {
        ForgeError::new(
            ERR_DATA_TABLE_NOT_FOUND,
            format!("table '{}' not found", plan.table),
        )
        .with_context(plan.table.as_str())
    })?;

    let mut scope = ScopeSchema::from_table(&plan.table, plan.table_alias.as_ref(), &base_tbl.spec);
    let mut join_strategies = Vec::with_capacity(plan.joins.len());
    let mut join_steps = Vec::with_capacity(plan.joins.len());

    for join in &plan.joins {
        let right_tbl = state.tables.get(&join.table).ok_or_else(|| {
            ForgeError::new(
                ERR_DATA_TABLE_NOT_FOUND,
                format!("joined table '{}' not found", join.table),
            )
            .with_context(join.table.as_str())
        })?;
        let prev_scope = scope.clone();
        let right_scope =
            ScopeSchema::from_table(&join.table, join.alias.as_ref(), &right_tbl.spec);
        scope.extend_table(&join.table, join.alias.as_ref(), &right_tbl.spec);
        scope.validate_col_ref(&join.left_col)?;
        scope.validate_col_ref(&join.right_col)?;

        let (strategy, access_path) =
            plan_join_probe(state, join, &prev_scope, &right_scope, right_tbl);
        join_strategies.push(strategy);
        join_steps.push(JoinExplainStep {
            kind: join.kind,
            table: join.table.clone(),
            alias: join.alias.clone(),
            access_path,
            condition: format!(
                "{} = {}",
                format_col_ref(&join.left_col),
                format_col_ref(&join.right_col)
            ),
        });
    }

    validate_plan_references(&scope, plan)?;

    let driving = collect_driving_predicates(plan, &base_tbl.spec);
    let (driver, access_path) = select_driver_strategy(state, plan, base_tbl, &driving);
    let matched_indices = match &driver {
        DriverStrategy::TableScan => BTreeSet::new(),
        DriverStrategy::PrimaryKeySeek {
            matched_pred_indices,
            ..
        }
        | DriverStrategy::IndexSeek {
            matched_pred_indices,
            ..
        }
        | DriverStrategy::IndexRangeScan {
            matched_pred_indices,
            ..
        } => matched_pred_indices.clone(),
    };

    let mut pushed_predicates = Vec::new();
    let mut residual_filters = Vec::new();
    for (idx, pred) in plan.predicates.iter().enumerate() {
        let formatted = format_where_predicate(pred);
        if matched_indices.contains(&idx) {
            pushed_predicates.push(formatted);
        } else {
            residual_filters.push(formatted);
        }
    }

    let explain = QueryExplainPlan {
        access_path,
        pushed_predicates,
        residual_filters,
        joins: join_steps,
        group_by: plan.group_by.iter().map(format_col_ref).collect(),
        having: plan.having.iter().map(format_having_clause).collect(),
        order_by: plan
            .order_by
            .iter()
            .map(|(c, d)| {
                let dir = match d {
                    SortDirection::Asc => "ASC",
                    SortDirection::Desc => "DESC",
                };
                format!("{} {dir}", format_col_ref(c))
            })
            .collect(),
        limit: plan.limit,
        offset: plan.offset,
    };

    Ok(PlannedQuery {
        driver,
        join_strategies,
        explain,
    })
}

fn plan_join_probe(
    state: &DbState,
    join: &JoinClause,
    prev_scope: &ScopeSchema,
    right_scope: &ScopeSchema,
    right_tbl: &EmbeddedTable,
) -> (JoinProbeStrategy, AccessPath) {
    let probe_pair = if prev_scope.validate_col_ref(&join.left_col).is_ok()
        && right_scope.validate_col_ref(&join.right_col).is_ok()
    {
        Some((join.left_col.clone(), join.right_col.column().clone()))
    } else if prev_scope.validate_col_ref(&join.right_col).is_ok()
        && right_scope.validate_col_ref(&join.left_col).is_ok()
    {
        Some((join.right_col.clone(), join.left_col.column().clone()))
    } else {
        None
    };

    let Some((outer_col, inner_col)) = probe_pair else {
        return (
            JoinProbeStrategy::TableScan,
            AccessPath::TableScan {
                table: join.table.clone(),
            },
        );
    };

    if right_tbl.spec.primary_key.len() == 1
        && right_tbl.spec.primary_key[0] == inner_col
        && right_tbl.pk_index.is_some()
    {
        return (
            JoinProbeStrategy::PrimaryKey { outer_col },
            AccessPath::PrimaryKeySeek {
                table: join.table.clone(),
            },
        );
    }

    let mut best_idx: Option<&SecondaryIndex> = None;
    for idx in state.indexes.values() {
        let spec = idx.spec();
        if spec.table != join.table || spec.columns.first() != Some(&inner_col) {
            continue;
        }
        let replace = match best_idx {
            None => true,
            Some(curr) => {
                let curr_key = (
                    !curr.spec().unique,
                    curr.spec().columns.len(),
                    curr.spec().name.as_str(),
                );
                let cand_key = (!spec.unique, spec.columns.len(), spec.name.as_str());
                cand_key < curr_key
            }
        };
        if replace {
            best_idx = Some(idx);
        }
    }

    if let Some(idx) = best_idx {
        let idx_name = idx.spec().name.clone();
        return (
            JoinProbeStrategy::SecondaryIndex {
                outer_col,
                index_name: idx_name.clone(),
            },
            AccessPath::IndexSeek {
                table: join.table.clone(),
                index_name: idx_name,
                columns: vec![inner_col],
            },
        );
    }

    (
        JoinProbeStrategy::TableScan,
        AccessPath::TableScan {
            table: join.table.clone(),
        },
    )
}

fn collect_driving_predicates(plan: &QueryPlan, base_spec: &CreateTableSpec) -> DrivingPredicates {
    let mut out = DrivingPredicates::default();
    for (idx, pred) in plan.predicates.iter().enumerate() {
        match pred {
            WherePredicate::Eq(col, val) if targets_driving_table(col, plan, base_spec) => {
                out.equalities
                    .entry(col.column().clone())
                    .or_default()
                    .push((idx, val.clone()));
            }
            WherePredicate::In(col, vals) if targets_driving_table(col, plan, base_spec) => {
                out.in_lists
                    .entry(col.column().clone())
                    .or_default()
                    .push((idx, vals.clone()));
            }
            WherePredicate::Gt(col, val) if targets_driving_table(col, plan, base_spec) => {
                out.ranges.entry(col.column().clone()).or_default().push((
                    idx,
                    RangeOp::Gt,
                    val.clone(),
                ));
            }
            WherePredicate::Gte(col, val) if targets_driving_table(col, plan, base_spec) => {
                out.ranges.entry(col.column().clone()).or_default().push((
                    idx,
                    RangeOp::Gte,
                    val.clone(),
                ));
            }
            WherePredicate::Lt(col, val) if targets_driving_table(col, plan, base_spec) => {
                out.ranges.entry(col.column().clone()).or_default().push((
                    idx,
                    RangeOp::Lt,
                    val.clone(),
                ));
            }
            WherePredicate::Lte(col, val) if targets_driving_table(col, plan, base_spec) => {
                out.ranges.entry(col.column().clone()).or_default().push((
                    idx,
                    RangeOp::Lte,
                    val.clone(),
                ));
            }
            _ => {}
        }
    }
    out
}

fn targets_driving_table(
    col_ref: &ColumnRef,
    plan: &QueryPlan,
    base_spec: &CreateTableSpec,
) -> bool {
    if base_spec.column(col_ref.column()).is_none() {
        return false;
    }
    match col_ref.qualifier() {
        None => true,
        Some(q) => plan.table_alias.as_ref() == Some(q) || &plan.table == q,
    }
}

fn select_driver_strategy(
    state: &DbState,
    plan: &QueryPlan,
    base_tbl: &EmbeddedTable,
    driving: &DrivingPredicates,
) -> (DriverStrategy, AccessPath) {
    let mut best: Option<(CandidateScore, DriverStrategy, AccessPath)> = None;

    // 1. Evaluate Primary Key seek candidate.
    if let Some((score, strat, path)) = evaluate_pk_candidate(plan, base_tbl, driving) {
        best = Some((score, strat, path));
    }

    // 2. Evaluate all secondary indexes on the driving table in deterministic name order.
    for idx in state.indexes.values() {
        if idx.spec().table != plan.table {
            continue;
        }
        if let Some((score, strat, path)) = evaluate_index_candidate(plan, idx.spec(), driving) {
            let take = match &best {
                None => true,
                Some((curr_score, _, _)) => score > *curr_score,
            };
            if take {
                best = Some((score, strat, path));
            }
        }
    }

    match best {
        Some((_, strat, path)) => (strat, path),
        None => (
            DriverStrategy::TableScan,
            AccessPath::TableScan {
                table: plan.table.clone(),
            },
        ),
    }
}

fn evaluate_pk_candidate(
    plan: &QueryPlan,
    base_tbl: &EmbeddedTable,
    driving: &DrivingPredicates,
) -> Option<(CandidateScore, DriverStrategy, AccessPath)> {
    if base_tbl.spec.primary_key.is_empty() || base_tbl.pk_index.is_none() {
        return None;
    }
    let pk_cols = &base_tbl.spec.primary_key;

    let mut prefix = Vec::with_capacity(pk_cols.len());
    let mut matched = BTreeSet::new();
    for col in pk_cols {
        if let Some(eqs) = driving.equalities.get(col)
            && let Some((pred_idx, val)) = eqs.first()
        {
            prefix.push(val.clone());
            matched.insert(*pred_idx);
        } else {
            break;
        }
    }

    if prefix.len() == pk_cols.len() {
        let score = CandidateScore {
            tier: 5,
            matched_cols: pk_cols.len(),
            tightness: 2,
            is_unique: true,
            inv_in_len: usize::MAX,
            inv_total_cols: usize::MAX - pk_cols.len(),
        };
        return Some((
            score,
            DriverStrategy::PrimaryKeySeek {
                prefix,
                in_values: None,
                matched_pred_indices: matched,
            },
            AccessPath::PrimaryKeySeek {
                table: plan.table.clone(),
            },
        ));
    }

    if pk_cols.len() == 1
        && let Some(ins) = driving.in_lists.get(&pk_cols[0])
        && let Some((pred_idx, vals)) = ins.iter().min_by_key(|(_, v)| v.len())
    {
        matched.insert(*pred_idx);
        let score = CandidateScore {
            tier: 3,
            matched_cols: 1,
            tightness: 1,
            is_unique: true,
            inv_in_len: usize::MAX.saturating_sub(vals.len()),
            inv_total_cols: usize::MAX - 1,
        };
        return Some((
            score,
            DriverStrategy::PrimaryKeySeek {
                prefix: Vec::new(),
                in_values: Some(vals.clone()),
                matched_pred_indices: matched,
            },
            AccessPath::PrimaryKeySeek {
                table: plan.table.clone(),
            },
        ));
    }

    None
}

fn evaluate_index_candidate(
    plan: &QueryPlan,
    spec: &CreateIndexSpec,
    driving: &DrivingPredicates,
) -> Option<(CandidateScore, DriverStrategy, AccessPath)> {
    let mut prefix = Vec::new();
    let mut matched_cols = Vec::new();
    let mut matched_preds = BTreeSet::new();

    for col in &spec.columns {
        if let Some(eqs) = driving.equalities.get(col)
            && let Some((pred_idx, val)) = eqs.first()
        {
            prefix.push(val.clone());
            matched_cols.push(col.clone());
            matched_preds.insert(*pred_idx);
        } else {
            break;
        }
    }

    let total_cols = spec.columns.len();
    if prefix.len() < total_cols {
        let next_col = &spec.columns[prefix.len()];

        // Check IN (...) on the next column after equality prefix.
        if let Some(ins) = driving.in_lists.get(next_col)
            && let Some((pred_idx, vals)) = ins.iter().min_by_key(|(_, v)| v.len())
        {
            matched_cols.push(next_col.clone());
            matched_preds.insert(*pred_idx);
            let score = CandidateScore {
                tier: if prefix.is_empty() { 3 } else { 4 },
                matched_cols: matched_cols.len(),
                tightness: 1,
                is_unique: spec.unique && matched_cols.len() == total_cols,
                inv_in_len: usize::MAX.saturating_sub(vals.len()),
                inv_total_cols: usize::MAX.saturating_sub(total_cols),
            };
            let path = AccessPath::IndexSeek {
                table: plan.table.clone(),
                index_name: spec.name.clone(),
                columns: matched_cols,
            };
            let strat = DriverStrategy::IndexSeek {
                index_name: spec.name.clone(),
                prefix,
                in_values: Some(vals.clone()),
                matched_pred_indices: matched_preds,
            };
            return Some((score, strat, path));
        }

        // Check range bounds (<, <=, >, >=) on the next column after equality prefix.
        if let Some(ranges) = driving.ranges.get(next_col) {
            let (bound, range_preds) = build_tight_range_bound(ranges);
            matched_cols.push(next_col.clone());
            matched_preds.extend(range_preds);
            let tightness = u8::from(bound.lower.is_some()) + u8::from(bound.upper.is_some());
            let score = CandidateScore {
                tier: if prefix.is_empty() { 2 } else { 4 },
                matched_cols: matched_cols.len(),
                tightness,
                is_unique: spec.unique,
                inv_in_len: 0,
                inv_total_cols: usize::MAX.saturating_sub(total_cols),
            };
            let path = AccessPath::IndexRangeScan {
                table: plan.table.clone(),
                index_name: spec.name.clone(),
                columns: matched_cols,
            };
            let strat = DriverStrategy::IndexRangeScan {
                index_name: spec.name.clone(),
                prefix,
                bound,
                matched_pred_indices: matched_preds,
            };
            return Some((score, strat, path));
        }
    }

    if !prefix.is_empty() {
        let is_full_unique = spec.unique && prefix.len() == total_cols;
        let score = CandidateScore {
            tier: if is_full_unique { 5 } else { 4 },
            matched_cols: matched_cols.len(),
            tightness: 2,
            is_unique: spec.unique,
            inv_in_len: usize::MAX,
            inv_total_cols: usize::MAX.saturating_sub(total_cols),
        };
        let path = AccessPath::IndexSeek {
            table: plan.table.clone(),
            index_name: spec.name.clone(),
            columns: matched_cols,
        };
        let strat = DriverStrategy::IndexSeek {
            index_name: spec.name.clone(),
            prefix,
            in_values: None,
            matched_pred_indices: matched_preds,
        };
        return Some((score, strat, path));
    }

    None
}

fn build_tight_range_bound(
    ranges: &[(usize, RangeOp, ParamValue)],
) -> (ValueRangeBound, Vec<usize>) {
    let mut lower: Option<(ParamValue, bool)> = None;
    let mut upper: Option<(ParamValue, bool)> = None;
    let mut matched = Vec::with_capacity(ranges.len());

    for (pred_idx, op, val) in ranges {
        matched.push(*pred_idx);
        match op {
            RangeOp::Gt | RangeOp::Gte => {
                let inc = matches!(op, RangeOp::Gte);
                lower = match lower {
                    None => Some((val.clone(), inc)),
                    Some((cur_v, cur_inc)) => match compare_sql(val, &cur_v) {
                        Some(Ordering::Equal) => Some((cur_v, cur_inc && inc)),
                        Some(Ordering::Less) => Some((cur_v, cur_inc)),
                        Some(Ordering::Greater) | None => Some((val.clone(), inc)),
                    },
                };
            }
            RangeOp::Lt | RangeOp::Lte => {
                let inc = matches!(op, RangeOp::Lte);
                upper = match upper {
                    None => Some((val.clone(), inc)),
                    Some((cur_v, cur_inc)) => match compare_sql(val, &cur_v) {
                        Some(Ordering::Equal) => Some((cur_v, cur_inc && inc)),
                        Some(Ordering::Greater) => Some((cur_v, cur_inc)),
                        Some(Ordering::Less) | None => Some((val.clone(), inc)),
                    },
                };
            }
        }
    }

    (ValueRangeBound { lower, upper }, matched)
}

pub(crate) trait SqlRowResolver {
    fn resolve_col(&self, col: &ColumnRef) -> Result<&ParamValue>;
}

impl SqlRowResolver for EvalRow {
    fn resolve_col(&self, col: &ColumnRef) -> Result<&ParamValue> {
        self.resolve(col)
    }
}

impl SqlRowResolver for Row {
    fn resolve_col(&self, col: &ColumnRef) -> Result<&ParamValue> {
        Ok(self.get(col.column()).unwrap_or(&ParamValue::Null))
    }
}

type ExtraRowFilter<'a> = dyn Fn(&dyn SqlRowResolver) -> Result<bool> + 'a;

fn execute_query_plan_with_stats(
    state: &DbState,
    plan: &QueryPlan,
) -> Result<(Vec<Row>, QueryExecutionStats)> {
    execute_query_plan_with_stats_and_filter(state, plan, None)
}

fn execute_query_plan_with_stats_and_filter(
    state: &DbState,
    plan: &QueryPlan,
    extra_filter: Option<&ExtraRowFilter<'_>>,
) -> Result<(Vec<Row>, QueryExecutionStats)> {
    // 1. Plan query (validates tables, joins, column scopes, and selects optimal access paths).
    let planned = plan_query(state, plan)?;

    // 2. Load driving table rows via chosen access path and execute JOINs.
    let (current_rows, rows_scanned) = load_from_and_joins(state, plan, &planned)?;

    // 3. Apply WHERE predicates (compound AND) + optional disjunctive SQL filter.
    let mut filtered = Vec::with_capacity(current_rows.len());
    for row in current_rows {
        let pass_plan = eval_where_all(&row, &plan.predicates)?;
        let pass_extra = match extra_filter {
            Some(filter_fn) => filter_fn(&row)?,
            None => true,
        };
        if pass_plan && pass_extra {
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

    let exec_stats = QueryExecutionStats {
        explain: planned.explain,
        rows_scanned,
        rows_returned: rows.len(),
    };
    Ok((rows, exec_stats))
}

fn load_driving_rows(
    state: &DbState,
    plan: &QueryPlan,
    base_tbl: &EmbeddedTable,
    driver: &DriverStrategy,
) -> (Vec<EvalRow>, usize) {
    let candidate_ids: Option<BTreeSet<u64>> = match driver {
        DriverStrategy::TableScan => None,
        DriverStrategy::PrimaryKeySeek {
            prefix, in_values, ..
        } => base_tbl.pk_index.as_ref().map(|pk| {
            let col_types = base_tbl.column_types_for(&pk.spec().columns);
            match in_values {
                Some(vals) => pk.seek_in(prefix, vals, &col_types),
                None => pk.seek_prefix(prefix, &col_types),
            }
        }),
        DriverStrategy::IndexSeek {
            index_name,
            prefix,
            in_values,
            ..
        } => state.indexes.get(index_name).map(|idx| {
            let col_types = base_tbl.column_types_for(&idx.spec().columns);
            match in_values {
                Some(vals) => idx.seek_in(prefix, vals, &col_types),
                None => idx.seek_prefix(prefix, &col_types),
            }
        }),
        DriverStrategy::IndexRangeScan {
            index_name,
            prefix,
            bound,
            ..
        } => state.indexes.get(index_name).map(|idx| {
            let col_types = base_tbl.column_types_for(&idx.spec().columns);
            idx.range_scan(prefix, bound, &col_types)
        }),
    };

    if let Some(ids) = candidate_ids {
        // BTreeSet iteration yields ascending row_id order — identical to TableScan!
        let mut rows = Vec::with_capacity(ids.len());
        for rid in ids {
            if let Some(stored) = base_tbl.row_by_id(rid) {
                rows.push(EvalRow::from_table_row(
                    &plan.table,
                    plan.table_alias.as_ref(),
                    &base_tbl.spec,
                    &stored.row,
                ));
            }
        }
        let scanned = rows.len();
        (rows, scanned)
    } else {
        let rows: Vec<EvalRow> = base_tbl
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
        let scanned = rows.len();
        (rows, scanned)
    }
}

fn load_from_and_joins(
    state: &DbState,
    plan: &QueryPlan,
    planned: &PlannedQuery,
) -> Result<(Vec<EvalRow>, usize)> {
    let base_tbl = state.tables.get(&plan.table).ok_or_else(|| {
        ForgeError::new(
            ERR_DATA_TABLE_NOT_FOUND,
            format!("table '{}' not found", plan.table),
        )
        .with_context(plan.table.as_str())
    })?;

    let (mut current_rows, rows_scanned) =
        load_driving_rows(state, plan, base_tbl, &planned.driver);

    for (join, strategy) in plan.joins.iter().zip(&planned.join_strategies) {
        let right_tbl = state.tables.get(&join.table).ok_or_else(|| {
            ForgeError::new(
                ERR_DATA_TABLE_NOT_FOUND,
                format!("joined table '{}' not found", join.table),
            )
            .with_context(join.table.as_str())
        })?;
        current_rows = execute_join_step(state, &current_rows, join, strategy, right_tbl)?;
    }

    Ok((current_rows, rows_scanned))
}

fn execute_join_step(
    state: &DbState,
    current_rows: &[EvalRow],
    join: &JoinClause,
    strategy: &JoinProbeStrategy,
    right_tbl: &EmbeddedTable,
) -> Result<Vec<EvalRow>> {
    let right_null = EvalRow::null_padded(&join.table, join.alias.as_ref(), &right_tbl.spec);
    let mut joined = Vec::new();

    match strategy {
        JoinProbeStrategy::PrimaryKey { outer_col } => {
            if let Some(pk) = right_tbl.pk_index.as_ref() {
                execute_indexed_join_probe(
                    current_rows,
                    join,
                    outer_col,
                    pk,
                    right_tbl,
                    &right_null,
                    &mut joined,
                )?;
            } else {
                execute_table_scan_join(current_rows, join, right_tbl, &right_null, &mut joined)?;
            }
        }
        JoinProbeStrategy::SecondaryIndex {
            outer_col,
            index_name,
        } => {
            if let Some(idx) = state.indexes.get(index_name) {
                execute_indexed_join_probe(
                    current_rows,
                    join,
                    outer_col,
                    idx,
                    right_tbl,
                    &right_null,
                    &mut joined,
                )?;
            } else {
                execute_table_scan_join(current_rows, join, right_tbl, &right_null, &mut joined)?;
            }
        }
        JoinProbeStrategy::TableScan => {
            execute_table_scan_join(current_rows, join, right_tbl, &right_null, &mut joined)?;
        }
    }

    Ok(joined)
}

fn execute_indexed_join_probe(
    current_rows: &[EvalRow],
    join: &JoinClause,
    outer_col: &ColumnRef,
    index: &SecondaryIndex,
    right_tbl: &EmbeddedTable,
    right_null: &EvalRow,
    joined: &mut Vec<EvalRow>,
) -> Result<()> {
    let col_types = right_tbl.column_types_for(&index.spec().columns);
    for left_row in current_rows {
        let mut matched = false;
        let outer_val = left_row.resolve(outer_col)?;
        if !matches!(outer_val, ParamValue::Null) {
            for rid in index.seek_prefix(core::slice::from_ref(outer_val), &col_types) {
                if let Some(stored) = right_tbl.row_by_id(rid) {
                    let right_row = EvalRow::from_table_row(
                        &join.table,
                        join.alias.as_ref(),
                        &right_tbl.spec,
                        &stored.row,
                    );
                    let combined = left_row.combined(&right_row);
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
            }
        }
        if !matched && join.kind == JoinType::Left {
            joined.push(left_row.combined(right_null));
        }
    }
    Ok(())
}

fn execute_table_scan_join(
    current_rows: &[EvalRow],
    join: &JoinClause,
    right_tbl: &EmbeddedTable,
    right_null: &EvalRow,
    joined: &mut Vec<EvalRow>,
) -> Result<()> {
    let right_eval_rows: Vec<EvalRow> = right_tbl
        .rows
        .iter()
        .map(|s| EvalRow::from_table_row(&join.table, join.alias.as_ref(), &right_tbl.spec, &s.row))
        .collect();

    for left_row in current_rows {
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
            joined.push(left_row.combined(right_null));
        }
    }
    Ok(())
}

fn format_col_ref(col: &ColumnRef) -> String {
    match col.qualifier() {
        Some(q) => format!("{q}.{}", col.column()),
        None => col.column().as_str().to_owned(),
    }
}

fn format_param_value(val: &ParamValue) -> String {
    match val {
        ParamValue::Null => String::from("NULL"),
        ParamValue::Bool(b) => b.to_string(),
        ParamValue::I64(i) => i.to_string(),
        ParamValue::F64(f) => f.to_string(),
        ParamValue::Text(s) => format!("'{s}'"),
        ParamValue::Bytes(b) => format!("BLOB({} bytes)", b.len()),
    }
}

fn format_where_predicate(pred: &WherePredicate) -> String {
    match pred {
        WherePredicate::Eq(c, v) => format!("{} = {}", format_col_ref(c), format_param_value(v)),
        WherePredicate::Ne(c, v) => format!("{} <> {}", format_col_ref(c), format_param_value(v)),
        WherePredicate::Gt(c, v) => format!("{} > {}", format_col_ref(c), format_param_value(v)),
        WherePredicate::Gte(c, v) => format!("{} >= {}", format_col_ref(c), format_param_value(v)),
        WherePredicate::Lt(c, v) => format!("{} < {}", format_col_ref(c), format_param_value(v)),
        WherePredicate::Lte(c, v) => format!("{} <= {}", format_col_ref(c), format_param_value(v)),
        WherePredicate::In(c, vals) => {
            let items: Vec<String> = vals.iter().map(format_param_value).collect();
            format!("{} IN ({})", format_col_ref(c), items.join(", "))
        }
        WherePredicate::IsNull(c) => format!("{} IS NULL", format_col_ref(c)),
        WherePredicate::IsNotNull(c) => format!("{} IS NOT NULL", format_col_ref(c)),
    }
}

fn format_having_clause(clause: &HavingClause) -> String {
    let lhs = match &clause.expr {
        HavingExpr::Column(c) => format_col_ref(c),
        HavingExpr::CountAll => String::from("COUNT(*)"),
        HavingExpr::Aggregate { func, column } => {
            let f_name = match func {
                AggregateFunction::Count => "COUNT",
                AggregateFunction::Sum => "SUM",
                AggregateFunction::Avg => "AVG",
                AggregateFunction::Min => "MIN",
                AggregateFunction::Max => "MAX",
            };
            format!("{f_name}({})", format_col_ref(column))
        }
    };
    let op = match clause.op {
        ComparisonOp::Eq => "=",
        ComparisonOp::Ne => "<>",
        ComparisonOp::Gt => ">",
        ComparisonOp::Gte => ">=",
        ComparisonOp::Lt => "<",
        ComparisonOp::Lte => "<=",
    };
    format!("{lhs} {op} {}", format_param_value(&clause.value))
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
pub(crate) fn compare_sql(left: &ParamValue, right: &ParamValue) -> Option<Ordering> {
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
pub(crate) fn cmp_param_total(left: &ParamValue, right: &ParamValue) -> Ordering {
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
