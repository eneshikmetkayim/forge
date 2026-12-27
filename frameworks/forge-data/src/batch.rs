//! Atomic transactional batch execution for parameterized statements and CRUD
//! operations in `forge-data`.

use forge_foundation::{ForgeError, Result};
use serde::{Deserialize, Serialize};

use crate::ERR_DATA_INVALID_QUERY;
use crate::identifier::Identifier;
use crate::query::{BuiltQuery, ParamValue};
use crate::store::{DataStore, Row, TableSchema, Transaction};

/// A single parameterized operation executed atomically inside a batch transaction.
#[derive(Debug, Clone, PartialEq)]
pub enum BatchOperation {
    /// Creates a table with `schema`.
    CreateTable(TableSchema),
    /// Inserts a parameterized [`Row`] into `table`.
    Insert {
        /// Validated target table identifier.
        table: Identifier,
        /// Row values to insert.
        row: Row,
    },
    /// Updates rows matching `filter_col == filter_val` with parameterized values.
    UpdateEq {
        /// Validated target table identifier.
        table: Identifier,
        /// Filter column identifier.
        filter_col: Identifier,
        /// Bound filter parameter value.
        filter_val: ParamValue,
        /// Bound `(column, value)` assignments.
        updates: Vec<(Identifier, ParamValue)>,
    },
    /// Deletes rows matching `column == value`.
    DeleteEq {
        /// Validated target table identifier.
        table: Identifier,
        /// Filter column identifier.
        column: Identifier,
        /// Bound filter parameter value.
        value: ParamValue,
    },
    /// Executes a strictly parameterized [`BuiltQuery`] produced by
    /// [`crate::QueryBuilder`] (`INSERT INTO`, `UPDATE ... WHERE col = ?`, or
    /// `DELETE FROM ... WHERE col = ?`).
    ParameterizedSql(BuiltQuery),
}

impl BatchOperation {
    /// Creates a [`BatchOperation::CreateTable`] step.
    pub const fn create_table(schema: TableSchema) -> Self {
        Self::CreateTable(schema)
    }

    /// Creates a [`BatchOperation::Insert`] step.
    pub const fn insert(table: Identifier, row: Row) -> Self {
        Self::Insert { table, row }
    }

    /// Creates a [`BatchOperation::UpdateEq`] step.
    pub fn update_eq(
        table: Identifier,
        filter_col: Identifier,
        filter_val: impl Into<ParamValue>,
        updates: Vec<(Identifier, ParamValue)>,
    ) -> Self {
        Self::UpdateEq {
            table,
            filter_col,
            filter_val: filter_val.into(),
            updates,
        }
    }

    /// Creates a [`BatchOperation::DeleteEq`] step.
    pub fn delete_eq(table: Identifier, column: Identifier, value: impl Into<ParamValue>) -> Self {
        Self::DeleteEq {
            table,
            column,
            value: value.into(),
        }
    }

    /// Creates a [`BatchOperation::ParameterizedSql`] step from a compiled [`BuiltQuery`].
    pub const fn parameterized_sql(query: BuiltQuery) -> Self {
        Self::ParameterizedSql(query)
    }
}

/// Summary returned when a transactional batch commits atomically.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchReport {
    /// Total number of statements executed before committing.
    pub statements_executed: usize,
    /// Total number of rows inserted, updated, or deleted across the batch.
    pub rows_affected: usize,
}

/// Fluent builder for assembling and atomically executing a batch of
/// parameterized statements inside a single transaction.
#[derive(Debug, Default, Clone)]
pub struct BatchExecutor {
    operations: Vec<BatchOperation>,
}

impl BatchExecutor {
    /// Creates an empty [`BatchExecutor`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Appends a [`BatchOperation`] to this batch.
    #[must_use]
    pub fn push(mut self, operation: BatchOperation) -> Self {
        self.operations.push(operation);
        self
    }

    /// Appends a [`BatchOperation::CreateTable`] step.
    #[must_use]
    pub fn create_table(self, schema: TableSchema) -> Self {
        self.push(BatchOperation::create_table(schema))
    }

    /// Appends a [`BatchOperation::Insert`] step.
    #[must_use]
    pub fn insert(self, table: Identifier, row: Row) -> Self {
        self.push(BatchOperation::insert(table, row))
    }

    /// Appends a [`BatchOperation::UpdateEq`] step.
    #[must_use]
    pub fn update_eq(
        self,
        table: Identifier,
        filter_col: Identifier,
        filter_val: impl Into<ParamValue>,
        updates: Vec<(Identifier, ParamValue)>,
    ) -> Self {
        self.push(BatchOperation::update_eq(
            table, filter_col, filter_val, updates,
        ))
    }

    /// Appends a [`BatchOperation::DeleteEq`] step.
    #[must_use]
    pub fn delete_eq(
        self,
        table: Identifier,
        column: Identifier,
        value: impl Into<ParamValue>,
    ) -> Self {
        self.push(BatchOperation::delete_eq(table, column, value))
    }

    /// Appends a compiled parameterized [`BuiltQuery`] step.
    #[must_use]
    pub fn push_query(self, query: BuiltQuery) -> Self {
        self.push(BatchOperation::parameterized_sql(query))
    }

    /// Returns the number of queued operations in this batch.
    pub fn len(&self) -> usize {
        self.operations.len()
    }

    /// Returns `true` if no operations have been queued.
    pub fn is_empty(&self) -> bool {
        self.operations.is_empty()
    }

    /// Returns the queued operations slice.
    pub fn operations(&self) -> &[BatchOperation] {
        &self.operations
    }

    /// Executes all queued operations atomically in a single transaction on `store`.
    ///
    /// # Errors
    ///
    /// If any statement fails, rolls back the transaction cleanly with zero
    /// partial rows committed and returns the triggering [`ForgeError`].
    pub fn execute<S: DataStore>(&self, store: &S) -> Result<BatchReport> {
        execute_batch_in_tx(store, &self.operations)
    }
}

/// Executes `operations` atomically inside a single transaction against `store`.
///
/// Either every statement succeeds and the transaction commits, or the first
/// error triggers a full transaction rollback leaving zero partial writes.
///
/// # Errors
///
/// Propagates any schema, table, query, or transaction error from executing
/// `operations` or committing the transaction.
pub fn execute_batch_in_tx<S: DataStore>(
    store: &S,
    operations: &[BatchOperation],
) -> Result<BatchReport> {
    let mut tx = store.begin_transaction()?;
    let mut statements_executed = 0_usize;
    let mut rows_affected = 0_usize;

    for op in operations {
        let outcome = apply_operation(&mut tx, op);
        match outcome {
            Ok(affected) => {
                statements_executed += 1;
                rows_affected = rows_affected.saturating_add(affected);
            }
            Err(err) => {
                let _ = tx.rollback();
                return Err(err);
            }
        }
    }

    tx.commit()?;
    Ok(BatchReport {
        statements_executed,
        rows_affected,
    })
}

fn apply_operation<T: Transaction>(tx: &mut T, op: &BatchOperation) -> Result<usize> {
    match op {
        BatchOperation::CreateTable(schema) => {
            tx.create_table(schema.clone())?;
            Ok(0)
        }
        BatchOperation::Insert { table, row } => {
            tx.insert_row(table, row.clone())?;
            Ok(1)
        }
        BatchOperation::UpdateEq {
            table,
            filter_col,
            filter_val,
            updates,
        } => tx.update_eq(table, filter_col, filter_val, updates),
        BatchOperation::DeleteEq {
            table,
            column,
            value,
        } => tx.delete_eq(table, column, value),
        BatchOperation::ParameterizedSql(built) => execute_built_query(tx, built),
    }
}

fn execute_built_query<T: Transaction>(tx: &mut T, built: &BuiltQuery) -> Result<usize> {
    let sql = built.sql.trim();
    if let Some(rest) = sql.strip_prefix("INSERT INTO ") {
        execute_insert_sql(tx, rest, &built.params)
    } else if let Some(rest) = sql.strip_prefix("UPDATE ") {
        execute_update_sql(tx, rest, &built.params)
    } else if let Some(rest) = sql.strip_prefix("DELETE FROM ") {
        execute_delete_sql(tx, rest, &built.params)
    } else {
        Err(ForgeError::new(
            ERR_DATA_INVALID_QUERY,
            "batch parameterized SQL supports only INSERT INTO, UPDATE, and DELETE FROM statements",
        ))
    }
}

fn execute_insert_sql<T: Transaction>(
    tx: &mut T,
    rest: &str,
    params: &[ParamValue],
) -> Result<usize> {
    let (raw_table, after_table) = rest.split_once(" (").ok_or_else(|| {
        ForgeError::new(ERR_DATA_INVALID_QUERY, "malformed parameterized INSERT SQL")
    })?;
    let (cols_part, vals_part) = after_table.split_once(") VALUES (").ok_or_else(|| {
        ForgeError::new(ERR_DATA_INVALID_QUERY, "malformed parameterized INSERT SQL")
    })?;
    let vals_inner = vals_part.strip_suffix(')').ok_or_else(|| {
        ForgeError::new(ERR_DATA_INVALID_QUERY, "malformed parameterized INSERT SQL")
    })?;

    let table = parse_quoted_ident(raw_table)?;
    let cols: Vec<Identifier> = cols_part
        .split(',')
        .map(parse_quoted_ident)
        .collect::<Result<Vec<_>>>()?;
    let placeholders: Vec<&str> = vals_inner.split(',').map(str::trim).collect();

    if cols.len() != placeholders.len() || cols.len() != params.len() {
        return Err(ForgeError::new(
            ERR_DATA_INVALID_QUERY,
            "INSERT column/placeholder count does not match bound parameter count",
        ));
    }

    let mut row = Row::new();
    for (idx, (col, ph)) in cols.into_iter().zip(placeholders).enumerate() {
        let param_idx = resolve_placeholder_index(ph, idx)?;
        let val = params.get(param_idx).ok_or_else(|| {
            ForgeError::new(
                ERR_DATA_INVALID_QUERY,
                "parameter placeholder index out of bounds",
            )
        })?;
        row.insert(col, val.clone());
    }

    tx.insert_row(&table, row)?;
    Ok(1)
}

fn execute_update_sql<T: Transaction>(
    tx: &mut T,
    rest: &str,
    params: &[ParamValue],
) -> Result<usize> {
    let (raw_table, after_table) = rest.split_once(" SET ").ok_or_else(|| {
        ForgeError::new(ERR_DATA_INVALID_QUERY, "malformed parameterized UPDATE SQL")
    })?;
    let (set_part, where_part) = after_table.split_once(" WHERE ").ok_or_else(|| {
        ForgeError::new(
            ERR_DATA_INVALID_QUERY,
            "batch UPDATE SQL requires a parameterized WHERE equality predicate",
        )
    })?;

    let table = parse_quoted_ident(raw_table)?;
    let mut updates = Vec::new();
    let mut cursor = 0_usize;

    for assignment in set_part.split(',') {
        let (raw_col, raw_ph) = assignment.split_once('=').ok_or_else(|| {
            ForgeError::new(ERR_DATA_INVALID_QUERY, "malformed UPDATE SET assignment")
        })?;
        let col = parse_quoted_ident(raw_col)?;
        let param_idx = resolve_placeholder_index(raw_ph.trim(), cursor)?;
        let val = params.get(param_idx).ok_or_else(|| {
            ForgeError::new(
                ERR_DATA_INVALID_QUERY,
                "parameter placeholder index out of bounds",
            )
        })?;
        updates.push((col, val.clone()));
        cursor += 1;
    }

    let (raw_filter_col, raw_filter_ph) = where_part.split_once('=').ok_or_else(|| {
        ForgeError::new(
            ERR_DATA_INVALID_QUERY,
            "batch UPDATE WHERE clause supports single equality predicate",
        )
    })?;
    let filter_col = parse_quoted_ident(raw_filter_col)?;
    let filter_idx = resolve_placeholder_index(raw_filter_ph.trim(), cursor)?;
    let filter_val = params.get(filter_idx).ok_or_else(|| {
        ForgeError::new(
            ERR_DATA_INVALID_QUERY,
            "parameter placeholder index out of bounds",
        )
    })?;
    if cursor + 1 != params.len() {
        return Err(ForgeError::new(
            ERR_DATA_INVALID_QUERY,
            "UPDATE bound parameter count does not match placeholders",
        ));
    }

    tx.update_eq(&table, &filter_col, filter_val, &updates)
}

fn execute_delete_sql<T: Transaction>(
    tx: &mut T,
    rest: &str,
    params: &[ParamValue],
) -> Result<usize> {
    let (raw_table, where_part) = rest.split_once(" WHERE ").ok_or_else(|| {
        ForgeError::new(
            ERR_DATA_INVALID_QUERY,
            "batch DELETE SQL requires a parameterized WHERE equality predicate",
        )
    })?;
    let table = parse_quoted_ident(raw_table)?;
    let (raw_col, raw_ph) = where_part.split_once('=').ok_or_else(|| {
        ForgeError::new(
            ERR_DATA_INVALID_QUERY,
            "batch DELETE WHERE clause supports single equality predicate",
        )
    })?;
    let col = parse_quoted_ident(raw_col)?;
    let param_idx = resolve_placeholder_index(raw_ph.trim(), 0)?;
    let val = params.get(param_idx).ok_or_else(|| {
        ForgeError::new(
            ERR_DATA_INVALID_QUERY,
            "parameter placeholder index out of bounds",
        )
    })?;
    if params.len() != 1 {
        return Err(ForgeError::new(
            ERR_DATA_INVALID_QUERY,
            "DELETE bound parameter count does not match placeholders",
        ));
    }

    tx.delete_eq(&table, &col, val)
}

fn parse_quoted_ident(raw: &str) -> Result<Identifier> {
    let trimmed = raw.trim();
    let unquoted = trimmed
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .or_else(|| trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')))
        .unwrap_or(trimmed);
    Identifier::new(unquoted)
}

fn resolve_placeholder_index(placeholder: &str, positional_zero_based: usize) -> Result<usize> {
    if placeholder == "?" {
        return Ok(positional_zero_based);
    }
    if let Some(num_str) = placeholder
        .strip_prefix('$')
        .or_else(|| placeholder.strip_prefix("@p"))
    {
        let one_based = num_str.parse::<usize>().map_err(|_| {
            ForgeError::new(
                ERR_DATA_INVALID_QUERY,
                format!("invalid SQL placeholder '{placeholder}'"),
            )
        })?;
        return one_based.checked_sub(1).ok_or_else(|| {
            ForgeError::new(
                ERR_DATA_INVALID_QUERY,
                format!("SQL placeholder index must be >= 1: '{placeholder}'"),
            )
        });
    }

    Err(ForgeError::new(
        ERR_DATA_INVALID_QUERY,
        format!("unrecognized SQL parameter placeholder '{placeholder}'"),
    ))
}

#[cfg(test)]
mod tests {
    use crate::ERR_DATA_SCHEMA_VIOLATION;
    use crate::query::{QueryBuilder, SqlDialect};
    use crate::store::{ColumnDef, ColumnType, InMemoryDataStore};

    use super::*;

    fn orders_schema() -> Result<TableSchema> {
        TableSchema::new(
            Identifier::new("orders")?,
            vec![
                ColumnDef::new(Identifier::new("id")?, ColumnType::I64),
                ColumnDef::new(Identifier::new("customer")?, ColumnType::Text),
                ColumnDef::new(Identifier::new("amount")?, ColumnType::I64),
            ],
        )
    }

    #[test]
    fn batch_commits_all_parameterized_statements_atomically() -> Result<()> {
        let store = InMemoryDataStore::new();
        let orders = Identifier::new("orders")?;
        let id = Identifier::new("id")?;
        let customer = Identifier::new("customer")?;
        let amount = Identifier::new("amount")?;
        store.create_table(orders_schema()?)?;

        let qb = QueryBuilder::new(SqlDialect::Postgres);
        let q1 = qb
            .insert_into(orders.clone())
            .value(id.clone(), 1_i64)
            .value(customer.clone(), "Alice")
            .value(amount.clone(), 100_i64)
            .build()?;
        let q2 = qb
            .insert_into(orders.clone())
            .value(id.clone(), 2_i64)
            .value(customer.clone(), "Bob")
            .value(amount.clone(), 200_i64)
            .build()?;
        let q3 = qb
            .update(orders.clone())
            .set(amount.clone(), 250_i64)
            .where_eq(id.clone(), 2_i64)
            .build()?;

        let report = BatchExecutor::new()
            .push_query(q1)
            .push_query(q2)
            .push_query(q3)
            .execute(&store)?;

        assert_eq!(report.statements_executed, 3);
        assert_eq!(report.rows_affected, 3);
        assert_eq!(store.count(&orders)?, 2);

        let bob = store.query_eq(&orders, &id, &ParamValue::I64(2))?;
        assert_eq!(bob.len(), 1);
        assert_eq!(bob[0].get(&amount), Some(&ParamValue::I64(250)));

        // Parameterized DELETE in a follow-up batch
        let del = qb.delete_from(orders.clone()).where_eq(id, 1_i64).build()?;
        let del_report = BatchExecutor::new().push_query(del).execute(&store)?;
        assert_eq!(del_report.statements_executed, 1);
        assert_eq!(del_report.rows_affected, 1);
        assert_eq!(store.count(&orders)?, 1);
        Ok(())
    }

    #[test]
    fn batch_rolls_back_all_prior_writes_when_later_statement_fails() -> Result<()> {
        let store = InMemoryDataStore::new();
        let orders = Identifier::new("orders")?;
        let id = Identifier::new("id")?;
        let customer = Identifier::new("customer")?;
        let amount = Identifier::new("amount")?;
        store.create_table(orders_schema()?)?;

        let qb = QueryBuilder::new(SqlDialect::SqlServer);
        let good_insert = qb
            .insert_into(orders.clone())
            .value(id.clone(), 10_i64)
            .value(customer.clone(), "ShouldRollBack")
            .value(amount.clone(), 500_i64)
            .build()?;
        // Wrong type for `amount` (Text instead of I64) -> schema violation on step 2!
        let bad_insert = qb
            .insert_into(orders.clone())
            .value(id.clone(), 11_i64)
            .value(customer, "BrokenRow")
            .value(amount, "not-an-integer")
            .build()?;

        let res = BatchExecutor::new()
            .push_query(good_insert)
            .push_query(bad_insert)
            .execute(&store);

        assert!(matches!(
            res,
            Err(e) if e.code() == ERR_DATA_SCHEMA_VIOLATION
        ));
        // Zero partial rows committed!
        assert_eq!(store.count(&orders)?, 0);
        assert_eq!(store.query_eq(&orders, &id, &ParamValue::I64(10))?.len(), 0);
        Ok(())
    }
}
