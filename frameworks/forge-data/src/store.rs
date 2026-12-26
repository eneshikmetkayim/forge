//! Transactional relational store traits and atomic in-memory implementation.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::RwLock;
use std::sync::atomic::{AtomicU64, Ordering};

use forge_foundation::{ForgeError, Result};
use serde::{Deserialize, Serialize};

use crate::identifier::Identifier;
use crate::query::ParamValue;
use crate::{
    ERR_DATA_SCHEMA_VIOLATION, ERR_DATA_TABLE_EXISTS, ERR_DATA_TABLE_NOT_FOUND,
    ERR_DATA_TX_CONFLICT,
};

/// Column value type enforced by [`TableSchema`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ColumnType {
    /// Boolean column (`ParamValue::Bool`).
    Bool,
    /// 64-bit signed integer column (`ParamValue::I64`).
    I64,
    /// 64-bit floating-point column (`ParamValue::F64`).
    F64,
    /// UTF-8 text column (`ParamValue::Text`).
    Text,
    /// Binary blob column (`ParamValue::Bytes`).
    Bytes,
    /// Accepts any non-null [`ParamValue`] variant.
    Any,
}

impl ColumnType {
    const fn accepts_non_null(self, value: &ParamValue) -> bool {
        matches!(
            (self, value),
            (Self::Bool, ParamValue::Bool(_))
                | (Self::I64, ParamValue::I64(_))
                | (Self::F64, ParamValue::F64(_))
                | (Self::Text, ParamValue::Text(_))
                | (Self::Bytes, ParamValue::Bytes(_))
                | (Self::Any, _)
        )
    }
}

/// Column definition within a [`TableSchema`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ColumnDef {
    /// Validated SQL column name.
    pub name: Identifier,
    /// Expected value type for non-null values.
    pub col_type: ColumnType,
    /// Whether `ParamValue::Null` (or omission) is permitted for this column.
    pub nullable: bool,
}

impl ColumnDef {
    /// Creates a non-nullable [`ColumnDef`].
    pub const fn new(name: Identifier, col_type: ColumnType) -> Self {
        Self {
            name,
            col_type,
            nullable: false,
        }
    }

    /// Sets whether this column permits `NULL` values.
    #[must_use]
    pub const fn with_nullable(mut self, nullable: bool) -> Self {
        self.nullable = nullable;
        self
    }
}

/// Schema describing a relational table's validated name and columns.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TableSchema {
    name: Identifier,
    columns: Vec<ColumnDef>,
}

impl TableSchema {
    /// Constructs a validated [`TableSchema`].
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_SCHEMA_VIOLATION`] if `columns` is empty or contains
    /// duplicate column names.
    pub fn new(name: Identifier, columns: Vec<ColumnDef>) -> Result<Self> {
        if columns.is_empty() {
            return Err(ForgeError::new(
                ERR_DATA_SCHEMA_VIOLATION,
                "table schema must define at least one column",
            )
            .with_context(name.as_str()));
        }

        let mut seen = BTreeSet::new();
        for col in &columns {
            if !seen.insert(col.name.clone()) {
                return Err(ForgeError::new(
                    ERR_DATA_SCHEMA_VIOLATION,
                    "table schema contains duplicate column name",
                )
                .with_context(col.name.as_str()));
            }
        }

        Ok(Self { name, columns })
    }

    /// Returns the validated table name.
    pub const fn name(&self) -> &Identifier {
        &self.name
    }

    /// Returns the ordered column definitions.
    pub fn columns(&self) -> &[ColumnDef] {
        &self.columns
    }

    /// Finds a column definition by [`Identifier`].
    pub fn column(&self, name: &Identifier) -> Option<&ColumnDef> {
        self.columns.iter().find(|c| &c.name == name)
    }

    /// Validates a [`Row`] against this schema and fills omitted nullable columns with `Null`.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_SCHEMA_VIOLATION`] if `row` references an unknown column,
    /// omits a non-nullable column, supplies `Null` for a non-nullable column, or
    /// supplies a value whose type does not match the column's [`ColumnType`].
    pub fn validate_and_normalize_row(&self, mut row: Row) -> Result<Row> {
        for col_name in row.columns.keys() {
            if self.column(col_name).is_none() {
                return Err(ForgeError::new(
                    ERR_DATA_SCHEMA_VIOLATION,
                    "row contains column not defined in table schema",
                )
                .with_context(format!("{}.{}", self.name, col_name)));
            }
        }

        let mut normalized = BTreeMap::new();
        for col in &self.columns {
            let val = row.columns.remove(&col.name).unwrap_or(ParamValue::Null);
            self.validate_column_value(col, &val)?;
            normalized.insert(col.name.clone(), val);
        }

        Ok(Row {
            columns: normalized,
        })
    }

    fn validate_column_value(&self, col: &ColumnDef, val: &ParamValue) -> Result<()> {
        if matches!(val, ParamValue::Null) {
            if !col.nullable {
                return Err(ForgeError::new(
                    ERR_DATA_SCHEMA_VIOLATION,
                    "non-nullable column cannot be NULL",
                )
                .with_context(format!("{}.{}", self.name, col.name)));
            }
            return Ok(());
        }

        if !col.col_type.accepts_non_null(val) {
            return Err(ForgeError::new(
                ERR_DATA_SCHEMA_VIOLATION,
                "value type does not match column schema",
            )
            .with_context(format!("{}.{}", self.name, col.name)));
        }

        Ok(())
    }
}

/// A relational table row mapping validated column [`Identifier`]s to [`ParamValue`]s.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Row {
    columns: BTreeMap<Identifier, ParamValue>,
}

impl Row {
    /// Creates an empty [`Row`].
    pub const fn new() -> Self {
        Self {
            columns: BTreeMap::new(),
        }
    }

    /// Builder-style helper inserting a column value into this row.
    #[must_use]
    pub fn with_column(mut self, col: Identifier, val: impl Into<ParamValue>) -> Self {
        self.columns.insert(col, val.into());
        self
    }

    /// Inserts or replaces a column value in this row.
    pub fn insert(&mut self, col: Identifier, val: impl Into<ParamValue>) -> Option<ParamValue> {
        self.columns.insert(col, val.into())
    }

    /// Retrieves a column value by [`Identifier`].
    pub fn get(&self, col: &Identifier) -> Option<&ParamValue> {
        self.columns.get(col)
    }

    /// Retrieves a column value by string column name.
    pub fn get_by_name(&self, name: &str) -> Option<&ParamValue> {
        self.columns
            .iter()
            .find(|(k, _)| k.as_str() == name)
            .map(|(_, v)| v)
    }

    /// Returns the underlying column map.
    pub const fn columns(&self) -> &BTreeMap<Identifier, ParamValue> {
        &self.columns
    }
}

/// Transactional CRUD operations with atomic commit and rollback semantics.
pub trait Transaction: Sized {
    /// Creates a new table with `schema` inside this transaction.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_TABLE_EXISTS`] if a table with the same name already exists.
    fn create_table(&mut self, schema: TableSchema) -> Result<()>;

    /// Returns `true` if `table` exists in the transaction's current view.
    fn has_table(&self, table: &Identifier) -> bool;

    /// Inserts a validated [`Row`] into `table`.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_TABLE_NOT_FOUND`] if `table` does not exist, or
    /// [`ERR_DATA_SCHEMA_VIOLATION`] if `row` does not conform to the table's schema.
    fn insert_row(&mut self, table: &Identifier, row: Row) -> Result<()>;

    /// Returns all rows in `table` where `column == value`.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_TABLE_NOT_FOUND`] or [`ERR_DATA_SCHEMA_VIOLATION`] if
    /// the table or column does not exist.
    fn query_eq(
        &self,
        table: &Identifier,
        column: &Identifier,
        value: &ParamValue,
    ) -> Result<Vec<Row>>;

    /// Returns all rows currently stored in `table`.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_TABLE_NOT_FOUND`] if `table` does not exist.
    fn all_rows(&self, table: &Identifier) -> Result<Vec<Row>>;

    /// Updates matching rows where `filter_col == filter_val` with `updates`,
    /// returning the number of rows modified.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_TABLE_NOT_FOUND`] or [`ERR_DATA_SCHEMA_VIOLATION`] if
    /// the table, filter column, or any updated column/value is invalid.
    fn update_eq(
        &mut self,
        table: &Identifier,
        filter_col: &Identifier,
        filter_val: &ParamValue,
        updates: &[(Identifier, ParamValue)],
    ) -> Result<usize>;

    /// Deletes all rows in `table` where `column == value`, returning the number
    /// of rows removed.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_TABLE_NOT_FOUND`] or [`ERR_DATA_SCHEMA_VIOLATION`] if
    /// the table or column does not exist.
    fn delete_eq(
        &mut self,
        table: &Identifier,
        column: &Identifier,
        value: &ParamValue,
    ) -> Result<usize>;

    /// Returns the total number of rows currently stored in `table`.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_TABLE_NOT_FOUND`] if `table` does not exist.
    fn count(&self, table: &Identifier) -> Result<usize>;

    /// Atomically commits all staged changes to the backing store.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_TX_CONFLICT`] if a concurrent transaction modified the
    /// store before commit or if the store lock is poisoned.
    fn commit(self) -> Result<()>;

    /// Explicitly discards all staged changes, leaving the backing store untouched.
    ///
    /// # Errors
    ///
    /// Returns an error only if rollback bookkeeping fails (infallible for in-memory stores).
    fn rollback(self) -> Result<()>;
}

/// Repository and transaction factory abstraction over a relational data store.
pub trait DataStore {
    /// Concrete transaction handle type scoped to this store.
    type Tx<'a>: Transaction
    where
        Self: 'a;

    /// Creates a new table atomically.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_TABLE_EXISTS`] if `schema.name()` already exists.
    fn create_table(&self, schema: TableSchema) -> Result<()>;

    /// Returns `true` if `table` currently exists in the store.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_TX_CONFLICT`] if the store lock is poisoned.
    fn has_table(&self, table: &Identifier) -> Result<bool>;

    /// Inserts a validated [`Row`] atomically.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_TABLE_NOT_FOUND`] or [`ERR_DATA_SCHEMA_VIOLATION`].
    fn insert_row(&self, table: &Identifier, row: Row) -> Result<()>;

    /// Queries rows in `table` where `column == value`.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_TABLE_NOT_FOUND`] or [`ERR_DATA_SCHEMA_VIOLATION`].
    fn query_eq(
        &self,
        table: &Identifier,
        column: &Identifier,
        value: &ParamValue,
    ) -> Result<Vec<Row>>;

    /// Returns all rows currently committed in `table`.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_TABLE_NOT_FOUND`].
    fn all_rows(&self, table: &Identifier) -> Result<Vec<Row>>;

    /// Updates matching rows atomically and returns the modified row count.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_TABLE_NOT_FOUND`] or [`ERR_DATA_SCHEMA_VIOLATION`].
    fn update_eq(
        &self,
        table: &Identifier,
        filter_col: &Identifier,
        filter_val: &ParamValue,
        updates: &[(Identifier, ParamValue)],
    ) -> Result<usize>;

    /// Deletes matching rows atomically and returns the deleted row count.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_TABLE_NOT_FOUND`] or [`ERR_DATA_SCHEMA_VIOLATION`].
    fn delete_eq(
        &self,
        table: &Identifier,
        column: &Identifier,
        value: &ParamValue,
    ) -> Result<usize>;

    /// Returns the row count of `table`.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_TABLE_NOT_FOUND`].
    fn count(&self, table: &Identifier) -> Result<usize>;

    /// Begins a new isolated transaction against a consistent snapshot of the store.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_TX_CONFLICT`] if the store lock is poisoned.
    fn begin_transaction(&self) -> Result<Self::Tx<'_>>;
}

#[derive(Debug, Clone)]
struct TableData {
    schema: TableSchema,
    rows: Vec<Row>,
}

#[derive(Debug, Clone, Default)]
struct StoreState {
    version: u64,
    tables: BTreeMap<Identifier, TableData>,
}

impl StoreState {
    fn create_table(&mut self, schema: TableSchema) -> Result<()> {
        let name = schema.name().clone();
        if self.tables.contains_key(&name) {
            return Err(ForgeError::new(
                ERR_DATA_TABLE_EXISTS,
                "table already exists in data store",
            )
            .with_context(name.as_str()));
        }
        self.tables.insert(
            name,
            TableData {
                schema,
                rows: Vec::new(),
            },
        );
        Ok(())
    }

    fn has_table(&self, table: &Identifier) -> bool {
        self.tables.contains_key(table)
    }

    fn insert_row(&mut self, table: &Identifier, row: Row) -> Result<()> {
        let data = self.tables.get_mut(table).ok_or_else(|| {
            ForgeError::new(ERR_DATA_TABLE_NOT_FOUND, "table not found")
                .with_context(table.as_str())
        })?;
        let normalized = data.schema.validate_and_normalize_row(row)?;
        data.rows.push(normalized);
        Ok(())
    }

    fn query_eq(
        &self,
        table: &Identifier,
        column: &Identifier,
        value: &ParamValue,
    ) -> Result<Vec<Row>> {
        let data = self.tables.get(table).ok_or_else(|| {
            ForgeError::new(ERR_DATA_TABLE_NOT_FOUND, "table not found")
                .with_context(table.as_str())
        })?;
        if data.schema.column(column).is_none() {
            return Err(ForgeError::new(
                ERR_DATA_SCHEMA_VIOLATION,
                "query column does not exist in table schema",
            )
            .with_context(format!("{table}.{column}")));
        }

        Ok(data
            .rows
            .iter()
            .filter(|row| {
                row.get(column)
                    .is_some_and(|existing| existing.matches_value(value))
            })
            .cloned()
            .collect())
    }

    fn all_rows(&self, table: &Identifier) -> Result<Vec<Row>> {
        let data = self.tables.get(table).ok_or_else(|| {
            ForgeError::new(ERR_DATA_TABLE_NOT_FOUND, "table not found")
                .with_context(table.as_str())
        })?;
        Ok(data.rows.clone())
    }

    fn update_eq(
        &mut self,
        table: &Identifier,
        filter_col: &Identifier,
        filter_val: &ParamValue,
        updates: &[(Identifier, ParamValue)],
    ) -> Result<usize> {
        let data = self.tables.get_mut(table).ok_or_else(|| {
            ForgeError::new(ERR_DATA_TABLE_NOT_FOUND, "table not found")
                .with_context(table.as_str())
        })?;

        if data.schema.column(filter_col).is_none() {
            return Err(ForgeError::new(
                ERR_DATA_SCHEMA_VIOLATION,
                "filter column does not exist in table schema",
            )
            .with_context(format!("{table}.{filter_col}")));
        }

        // Validate all update columns and values upfront before mutating any row.
        for (col, val) in updates {
            let col_def = data.schema.column(col).ok_or_else(|| {
                ForgeError::new(
                    ERR_DATA_SCHEMA_VIOLATION,
                    "update column does not exist in table schema",
                )
                .with_context(format!("{table}.{col}"))
            })?;
            data.schema.validate_column_value(col_def, val)?;
        }

        let mut modified_count = 0_usize;
        for row in &mut data.rows {
            if row
                .get(filter_col)
                .is_some_and(|existing| existing.matches_value(filter_val))
            {
                for (col, val) in updates {
                    row.insert(col.clone(), val.clone());
                }
                modified_count += 1;
            }
        }

        Ok(modified_count)
    }

    fn delete_eq(
        &mut self,
        table: &Identifier,
        column: &Identifier,
        value: &ParamValue,
    ) -> Result<usize> {
        let data = self.tables.get_mut(table).ok_or_else(|| {
            ForgeError::new(ERR_DATA_TABLE_NOT_FOUND, "table not found")
                .with_context(table.as_str())
        })?;
        if data.schema.column(column).is_none() {
            return Err(ForgeError::new(
                ERR_DATA_SCHEMA_VIOLATION,
                "delete filter column does not exist in table schema",
            )
            .with_context(format!("{table}.{column}")));
        }

        let before = data.rows.len();
        data.rows.retain(|row| {
            !row.get(column)
                .is_some_and(|existing| existing.matches_value(value))
        });
        Ok(before - data.rows.len())
    }

    fn count(&self, table: &Identifier) -> Result<usize> {
        let data = self.tables.get(table).ok_or_else(|| {
            ForgeError::new(ERR_DATA_TABLE_NOT_FOUND, "table not found")
                .with_context(table.as_str())
        })?;
        Ok(data.rows.len())
    }
}

/// Thread-safe in-memory relational store with snapshot-isolated atomic transactions.
///
/// Transactions created via [`InMemoryDataStore::begin_transaction`] stage all DDL and
/// DML operations against an isolated snapshot. Calling [`Transaction::commit`]
/// publishes the staged state atomically; calling [`Transaction::rollback`] or
/// dropping an uncommitted [`InMemoryTx`] (for example via `?` early return on an
/// error) automatically discards all staged mutations with zero partial writes.
#[derive(Debug, Default)]
pub struct InMemoryDataStore {
    state: RwLock<StoreState>,
    drop_rollbacks: AtomicU64,
}

impl InMemoryDataStore {
    /// Creates an empty [`InMemoryDataStore`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the number of transactions automatically rolled back on [`Drop`].
    pub fn drop_rollback_count(&self) -> u64 {
        self.drop_rollbacks.load(Ordering::Relaxed)
    }

    /// Begins a new isolated [`InMemoryTx`] against the current committed snapshot.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_TX_CONFLICT`] if the internal lock is poisoned.
    pub fn begin_transaction(&self) -> Result<InMemoryTx<'_>> {
        let guard = self.state.read().map_err(|_| {
            ForgeError::new(
                ERR_DATA_TX_CONFLICT,
                "in-memory data store lock is poisoned",
            )
        })?;
        Ok(InMemoryTx {
            store: self,
            base_version: guard.version,
            staged: guard.clone(),
            finalized: false,
        })
    }

    /// Creates a new table atomically.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_TABLE_EXISTS`] or [`ERR_DATA_TX_CONFLICT`].
    pub fn create_table(&self, schema: TableSchema) -> Result<()> {
        let mut tx = self.begin_transaction()?;
        tx.create_table(schema)?;
        tx.commit()
    }

    /// Returns `true` if `table` exists in the committed store.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_TX_CONFLICT`] if the internal lock is poisoned.
    pub fn has_table(&self, table: &Identifier) -> Result<bool> {
        let guard = self.state.read().map_err(|_| {
            ForgeError::new(
                ERR_DATA_TX_CONFLICT,
                "in-memory data store lock is poisoned",
            )
        })?;
        Ok(guard.has_table(table))
    }

    /// Inserts a validated [`Row`] atomically.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_TABLE_NOT_FOUND`], [`ERR_DATA_SCHEMA_VIOLATION`], or
    /// [`ERR_DATA_TX_CONFLICT`].
    pub fn insert_row(&self, table: &Identifier, row: Row) -> Result<()> {
        let mut tx = self.begin_transaction()?;
        tx.insert_row(table, row)?;
        tx.commit()
    }

    /// Queries committed rows where `column == value`.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_TABLE_NOT_FOUND`], [`ERR_DATA_SCHEMA_VIOLATION`], or
    /// [`ERR_DATA_TX_CONFLICT`].
    pub fn query_eq(
        &self,
        table: &Identifier,
        column: &Identifier,
        value: &ParamValue,
    ) -> Result<Vec<Row>> {
        let guard = self.state.read().map_err(|_| {
            ForgeError::new(
                ERR_DATA_TX_CONFLICT,
                "in-memory data store lock is poisoned",
            )
        })?;
        guard.query_eq(table, column, value)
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
                "in-memory data store lock is poisoned",
            )
        })?;
        guard.all_rows(table)
    }

    /// Updates committed rows matching `filter_col == filter_val` atomically.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_TABLE_NOT_FOUND`], [`ERR_DATA_SCHEMA_VIOLATION`], or
    /// [`ERR_DATA_TX_CONFLICT`].
    pub fn update_eq(
        &self,
        table: &Identifier,
        filter_col: &Identifier,
        filter_val: &ParamValue,
        updates: &[(Identifier, ParamValue)],
    ) -> Result<usize> {
        let mut tx = self.begin_transaction()?;
        let modified_count = tx.update_eq(table, filter_col, filter_val, updates)?;
        tx.commit()?;
        Ok(modified_count)
    }

    /// Deletes committed rows matching `column == value` atomically.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_TABLE_NOT_FOUND`], [`ERR_DATA_SCHEMA_VIOLATION`], or
    /// [`ERR_DATA_TX_CONFLICT`].
    pub fn delete_eq(
        &self,
        table: &Identifier,
        column: &Identifier,
        value: &ParamValue,
    ) -> Result<usize> {
        let mut tx = self.begin_transaction()?;
        let deleted = tx.delete_eq(table, column, value)?;
        tx.commit()?;
        Ok(deleted)
    }

    /// Returns the number of committed rows in `table`.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_TABLE_NOT_FOUND`] or [`ERR_DATA_TX_CONFLICT`].
    pub fn count(&self, table: &Identifier) -> Result<usize> {
        let guard = self.state.read().map_err(|_| {
            ForgeError::new(
                ERR_DATA_TX_CONFLICT,
                "in-memory data store lock is poisoned",
            )
        })?;
        guard.count(table)
    }
}

impl DataStore for InMemoryDataStore {
    type Tx<'a> = InMemoryTx<'a>;

    fn create_table(&self, schema: TableSchema) -> Result<()> {
        Self::create_table(self, schema)
    }

    fn has_table(&self, table: &Identifier) -> Result<bool> {
        Self::has_table(self, table)
    }

    fn insert_row(&self, table: &Identifier, row: Row) -> Result<()> {
        Self::insert_row(self, table, row)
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
        &self,
        table: &Identifier,
        filter_col: &Identifier,
        filter_val: &ParamValue,
        updates: &[(Identifier, ParamValue)],
    ) -> Result<usize> {
        Self::update_eq(self, table, filter_col, filter_val, updates)
    }

    fn delete_eq(
        &self,
        table: &Identifier,
        column: &Identifier,
        value: &ParamValue,
    ) -> Result<usize> {
        Self::delete_eq(self, table, column, value)
    }

    fn count(&self, table: &Identifier) -> Result<usize> {
        Self::count(self, table)
    }

    fn begin_transaction(&self) -> Result<Self::Tx<'_>> {
        Self::begin_transaction(self)
    }
}

/// An isolated, staged transaction over an [`InMemoryDataStore`].
///
/// Dropping an [`InMemoryTx`] without calling [`InMemoryTx::commit`] automatically
/// rolls back all staged changes, leaving the underlying [`InMemoryDataStore`] in
/// its exact pre-transaction state.
#[derive(Debug)]
pub struct InMemoryTx<'a> {
    store: &'a InMemoryDataStore,
    base_version: u64,
    staged: StoreState,
    finalized: bool,
}

impl InMemoryTx<'_> {
    /// Creates a new table inside this transaction's staged state.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_TABLE_EXISTS`] if the table already exists.
    pub fn create_table(&mut self, schema: TableSchema) -> Result<()> {
        self.staged.create_table(schema)
    }

    /// Returns `true` if `table` exists in this transaction's staged state.
    pub fn has_table(&self, table: &Identifier) -> bool {
        self.staged.has_table(table)
    }

    /// Inserts a validated [`Row`] into `table` within this transaction.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_TABLE_NOT_FOUND`] or [`ERR_DATA_SCHEMA_VIOLATION`].
    pub fn insert_row(&mut self, table: &Identifier, row: Row) -> Result<()> {
        self.staged.insert_row(table, row)
    }

    /// Queries rows in this transaction's staged state where `column == value`.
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

    /// Returns all rows in `table` from this transaction's staged state.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_TABLE_NOT_FOUND`].
    pub fn all_rows(&self, table: &Identifier) -> Result<Vec<Row>> {
        self.staged.all_rows(table)
    }

    /// Updates matching rows in this transaction's staged state.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_TABLE_NOT_FOUND`] or [`ERR_DATA_SCHEMA_VIOLATION`].
    pub fn update_eq(
        &mut self,
        table: &Identifier,
        filter_col: &Identifier,
        filter_val: &ParamValue,
        updates: &[(Identifier, ParamValue)],
    ) -> Result<usize> {
        self.staged
            .update_eq(table, filter_col, filter_val, updates)
    }

    /// Deletes matching rows in this transaction's staged state.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_TABLE_NOT_FOUND`] or [`ERR_DATA_SCHEMA_VIOLATION`].
    pub fn delete_eq(
        &mut self,
        table: &Identifier,
        column: &Identifier,
        value: &ParamValue,
    ) -> Result<usize> {
        self.staged.delete_eq(table, column, value)
    }

    /// Returns the row count of `table` in this transaction's staged state.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_TABLE_NOT_FOUND`].
    pub fn count(&self, table: &Identifier) -> Result<usize> {
        self.staged.count(table)
    }

    /// Atomically publishes all staged mutations to the backing [`InMemoryDataStore`].
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_TX_CONFLICT`] if another transaction committed after this
    /// transaction started, or if the internal store lock is poisoned.
    pub fn commit(mut self) -> Result<()> {
        let mut guard = self.store.state.write().map_err(|_| {
            ForgeError::new(
                ERR_DATA_TX_CONFLICT,
                "in-memory data store lock is poisoned",
            )
        })?;
        if guard.version != self.base_version {
            self.finalized = true;
            return Err(ForgeError::new(
                ERR_DATA_TX_CONFLICT,
                "concurrent modification detected during transaction commit",
            ));
        }

        let mut next = core::mem::take(&mut self.staged);
        next.version = self.base_version.saturating_add(1);
        *guard = next;
        self.finalized = true;
        Ok(())
    }

    /// Explicitly discards all staged changes, leaving the backing store untouched.
    ///
    /// # Errors
    ///
    /// Currently infallible for [`InMemoryTx`].
    pub fn rollback(mut self) -> Result<()> {
        self.finalized = true;
        self.staged = StoreState::default();
        Ok(())
    }
}

impl Drop for InMemoryTx<'_> {
    fn drop(&mut self) {
        if !self.finalized {
            self.staged = StoreState::default();
            self.store.drop_rollbacks.fetch_add(1, Ordering::Relaxed);
        }
    }
}

impl Transaction for InMemoryTx<'_> {
    fn create_table(&mut self, schema: TableSchema) -> Result<()> {
        Self::create_table(self, schema)
    }

    fn has_table(&self, table: &Identifier) -> bool {
        Self::has_table(self, table)
    }

    fn insert_row(&mut self, table: &Identifier, row: Row) -> Result<()> {
        Self::insert_row(self, table, row)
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
        Self::update_eq(self, table, filter_col, filter_val, updates)
    }

    fn delete_eq(
        &mut self,
        table: &Identifier,
        column: &Identifier,
        value: &ParamValue,
    ) -> Result<usize> {
        Self::delete_eq(self, table, column, value)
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

#[cfg(test)]
mod tests {
    use super::*;

    fn users_schema() -> Result<TableSchema> {
        TableSchema::new(
            Identifier::new("users")?,
            vec![
                ColumnDef::new(Identifier::new("id")?, ColumnType::I64),
                ColumnDef::new(Identifier::new("name")?, ColumnType::Text),
                ColumnDef::new(Identifier::new("bio")?, ColumnType::Text).with_nullable(true),
            ],
        )
    }

    #[test]
    fn crud_operations_work_end_to_end() -> Result<()> {
        let store = InMemoryDataStore::new();
        let users = Identifier::new("users")?;
        let id = Identifier::new("id")?;
        let name = Identifier::new("name")?;

        store.create_table(users_schema()?)?;
        assert!(store.has_table(&users)?);
        assert_eq!(store.count(&users)?, 0);

        store.insert_row(
            &users,
            Row::new()
                .with_column(id.clone(), 1_i64)
                .with_column(name.clone(), "Alice"),
        )?;
        store.insert_row(
            &users,
            Row::new()
                .with_column(id.clone(), 2_i64)
                .with_column(name.clone(), "Bob"),
        )?;
        assert_eq!(store.count(&users)?, 2);

        let found = store.query_eq(&users, &id, &ParamValue::I64(1))?;
        assert_eq!(found.len(), 1);
        assert_eq!(
            found[0].get_by_name("name"),
            Some(&ParamValue::from("Alice"))
        );
        assert_eq!(found[0].get_by_name("bio"), Some(&ParamValue::Null));

        let updated = store.update_eq(
            &users,
            &id,
            &ParamValue::I64(2),
            &[(name.clone(), ParamValue::from("Robert"))],
        )?;
        assert_eq!(updated, 1);

        let bob_rows = store.query_eq(&users, &name, &ParamValue::from("Robert"))?;
        assert_eq!(bob_rows.len(), 1);
        assert_eq!(bob_rows[0].get(&id), Some(&ParamValue::I64(2)));

        let deleted = store.delete_eq(&users, &id, &ParamValue::I64(1))?;
        assert_eq!(deleted, 1);
        assert_eq!(store.count(&users)?, 1);
        Ok(())
    }

    #[test]
    fn transaction_commit_is_isolated_and_atomic() -> Result<()> {
        let store = InMemoryDataStore::new();
        let users = Identifier::new("users")?;
        let id = Identifier::new("id")?;
        let name = Identifier::new("name")?;
        store.create_table(users_schema()?)?;

        let mut tx = store.begin_transaction()?;
        tx.insert_row(
            &users,
            Row::new()
                .with_column(id.clone(), 10_i64)
                .with_column(name.clone(), "Staged"),
        )?;

        // Visible inside tx, NOT yet visible in committed store.
        assert_eq!(tx.count(&users)?, 1);
        assert_eq!(store.count(&users)?, 0);

        tx.commit()?;
        assert_eq!(store.count(&users)?, 1);
        assert_eq!(store.drop_rollback_count(), 0);
        Ok(())
    }

    #[test]
    fn explicit_rollback_discards_all_staged_changes() -> Result<()> {
        let store = InMemoryDataStore::new();
        let users = Identifier::new("users")?;
        let id = Identifier::new("id")?;
        let name = Identifier::new("name")?;
        store.create_table(users_schema()?)?;
        store.insert_row(
            &users,
            Row::new()
                .with_column(id.clone(), 1_i64)
                .with_column(name.clone(), "Initial"),
        )?;

        let mut tx = store.begin_transaction()?;
        tx.insert_row(
            &users,
            Row::new()
                .with_column(id.clone(), 2_i64)
                .with_column(name.clone(), "Transient"),
        )?;
        tx.update_eq(
            &users,
            &id,
            &ParamValue::I64(1),
            &[(name.clone(), ParamValue::from("Modified"))],
        )?;
        assert_eq!(tx.count(&users)?, 2);

        tx.rollback()?;

        assert_eq!(store.count(&users)?, 1);
        let rows = store.query_eq(&users, &id, &ParamValue::I64(1))?;
        assert_eq!(rows[0].get(&name), Some(&ParamValue::from("Initial")));
        assert_eq!(store.drop_rollback_count(), 0);
        Ok(())
    }

    #[test]
    fn dropping_uncommitted_transaction_on_error_rolls_back_atomically() -> Result<()> {
        let store = InMemoryDataStore::new();
        let users = Identifier::new("users")?;
        let id = Identifier::new("id")?;
        let name = Identifier::new("name")?;
        store.create_table(users_schema()?)?;
        store.insert_row(
            &users,
            Row::new()
                .with_column(id.clone(), 1_i64)
                .with_column(name.clone(), "Baseline"),
        )?;

        // Helper performs multiple valid mutations, then hits an error via `?` so `tx` drops.
        let failing_work = || -> Result<()> {
            let mut tx = store.begin_transaction()?;
            tx.insert_row(
                &users,
                Row::new()
                    .with_column(id.clone(), 2_i64)
                    .with_column(name.clone(), "ShouldNotPersist"),
            )?;
            tx.update_eq(
                &users,
                &id,
                &ParamValue::I64(1),
                &[(name.clone(), ParamValue::from("CorruptedPartialWrite"))],
            )?;
            // Trigger a schema error (wrong type for `id`) -> early return drops `tx`!
            tx.insert_row(
                &users,
                Row::new()
                    .with_column(id.clone(), "not-an-integer")
                    .with_column(name.clone(), "Boom"),
            )?;
            tx.commit()
        };

        let result = failing_work();
        assert!(matches!(
            result,
            Err(err) if err.code() == ERR_DATA_SCHEMA_VIOLATION
        ));

        // Exact prior database state must be preserved with zero partial writes.
        assert_eq!(store.drop_rollback_count(), 1);
        assert_eq!(store.count(&users)?, 1);
        let rows = store.query_eq(&users, &id, &ParamValue::I64(1))?;
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].get(&name), Some(&ParamValue::from("Baseline")));
        Ok(())
    }

    #[test]
    fn concurrent_commit_conflict_is_detected() -> Result<()> {
        let store = InMemoryDataStore::new();
        let users = Identifier::new("users")?;
        let id = Identifier::new("id")?;
        let name = Identifier::new("name")?;
        store.create_table(users_schema()?)?;

        let mut tx1 = store.begin_transaction()?;
        let mut tx2 = store.begin_transaction()?;

        tx1.insert_row(
            &users,
            Row::new()
                .with_column(id.clone(), 1_i64)
                .with_column(name.clone(), "First"),
        )?;
        tx1.commit()?;

        tx2.insert_row(
            &users,
            Row::new()
                .with_column(id, 2_i64)
                .with_column(name, "Second"),
        )?;
        let conflict = tx2.commit();
        assert!(matches!(
            conflict,
            Err(err) if err.code() == ERR_DATA_TX_CONFLICT
        ));
        assert_eq!(store.count(&users)?, 1);
        Ok(())
    }

    #[test]
    fn generic_data_store_and_transaction_traits_work() -> Result<()> {
        fn insert_via_trait<S: DataStore>(store: &S, table: &Identifier, id: i64) -> Result<()> {
            let mut tx = store.begin_transaction()?;
            tx.insert_row(
                table,
                Row::new()
                    .with_column(Identifier::new("id")?, id)
                    .with_column(Identifier::new("name")?, "TraitUser"),
            )?;
            tx.commit()
        }

        let store = InMemoryDataStore::new();
        let users = Identifier::new("users")?;
        DataStore::create_table(&store, users_schema()?)?;
        insert_via_trait(&store, &users, 7)?;
        assert_eq!(DataStore::count(&store, &users)?, 1);
        Ok(())
    }
}
