//! Strictly parameterized, multi-dialect SQL query builders.

use core::fmt::Write as _;
use std::collections::BTreeSet;

use forge_foundation::{ForgeError, Result};
use serde::{Deserialize, Serialize};

use crate::identifier::Identifier;
use crate::pagination::PageRequest;
use crate::{ERR_DATA_INVALID_PAGE, ERR_DATA_INVALID_QUERY};

/// Target SQL dialect controlling identifier quoting and parameter placeholder syntax.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SqlDialect {
    /// ANSI SQL (`"ident"`, `?`).
    Ansi,
    /// `PostgreSQL` (`"ident"`, `$1`, `$2`, ...).
    Postgres,
    /// Microsoft SQL Server (`[ident]`, `@p1`, `@p2`, ...).
    SqlServer,
    /// `SQLite` (`"ident"`, `?`).
    Sqlite,
}

impl SqlDialect {
    /// Formats the 1-based parameter placeholder for this dialect.
    pub fn placeholder(self, one_based_index: usize) -> String {
        match self {
            Self::Ansi | Self::Sqlite => String::from("?"),
            Self::Postgres => format!("${one_based_index}"),
            Self::SqlServer => format!("@p{one_based_index}"),
        }
    }
}

/// A strongly typed bound parameter value for SQL queries and in-memory rows.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum ParamValue {
    /// SQL `NULL`.
    Null,
    /// Boolean value.
    Bool(bool),
    /// Signed 64-bit integer.
    I64(i64),
    /// 64-bit IEEE-754 floating-point number.
    F64(f64),
    /// UTF-8 text string.
    Text(String),
    /// Raw binary blob.
    Bytes(Vec<u8>),
}

impl ParamValue {
    /// Compares two [`ParamValue`] instances for equality, treating identical `NaN`
    /// bit patterns as equal for deterministic in-memory matching.
    pub fn matches_value(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Null, Self::Null) => true,
            (Self::Bool(a), Self::Bool(b)) => a == b,
            (Self::I64(a), Self::I64(b)) => a == b,
            (Self::F64(a), Self::F64(b)) => a.to_bits() == b.to_bits(),
            (Self::Text(a), Self::Text(b)) => a == b,
            (Self::Bytes(a), Self::Bytes(b)) => a == b,
            _ => false,
        }
    }
}

impl From<bool> for ParamValue {
    fn from(value: bool) -> Self {
        Self::Bool(value)
    }
}

impl From<i64> for ParamValue {
    fn from(value: i64) -> Self {
        Self::I64(value)
    }
}

impl From<i32> for ParamValue {
    fn from(value: i32) -> Self {
        Self::I64(i64::from(value))
    }
}

impl From<f64> for ParamValue {
    fn from(value: f64) -> Self {
        Self::F64(value)
    }
}

impl From<String> for ParamValue {
    fn from(value: String) -> Self {
        Self::Text(value)
    }
}

impl From<&str> for ParamValue {
    fn from(value: &str) -> Self {
        Self::Text(value.to_owned())
    }
}

impl From<Vec<u8>> for ParamValue {
    fn from(value: Vec<u8>) -> Self {
        Self::Bytes(value)
    }
}

impl From<&[u8]> for ParamValue {
    fn from(value: &[u8]) -> Self {
        Self::Bytes(value.to_vec())
    }
}

impl<T> From<Option<T>> for ParamValue
where
    T: Into<Self>,
{
    fn from(value: Option<T>) -> Self {
        match value {
            Some(inner) => inner.into(),
            None => Self::Null,
        }
    }
}

/// Sort direction for `ORDER BY` clauses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SortDirection {
    /// Ascending (`ASC`).
    Asc,
    /// Descending (`DESC`).
    Desc,
}

impl SortDirection {
    const fn as_sql(self) -> &'static str {
        match self {
            Self::Asc => "ASC",
            Self::Desc => "DESC",
        }
    }
}

/// A compiled SQL statement and its ordered list of bound parameter values.
///
/// User values are exclusively stored in [`BuiltQuery::params`] and are never
/// interpolated into [`BuiltQuery::sql`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BuiltQuery {
    /// Dialect-formatted SQL text containing only validated identifiers and placeholders.
    pub sql: String,
    /// Ordered bound parameter values corresponding to each placeholder in [`Self::sql`].
    pub params: Vec<ParamValue>,
}

impl BuiltQuery {
    /// Returns the compiled SQL string.
    pub fn sql(&self) -> &str {
        &self.sql
    }

    /// Returns the slice of bound parameter values.
    pub fn params(&self) -> &[ParamValue] {
        &self.params
    }
}

/// Entry point for constructing strictly parameterized queries in a target [`SqlDialect`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QueryBuilder {
    dialect: SqlDialect,
}

impl QueryBuilder {
    /// Creates a new [`QueryBuilder`] targeting `dialect`.
    pub const fn new(dialect: SqlDialect) -> Self {
        Self { dialect }
    }

    /// Returns the configured [`SqlDialect`].
    pub const fn dialect(&self) -> SqlDialect {
        self.dialect
    }

    /// Starts a `SELECT` query against `table`.
    pub const fn select(&self, table: Identifier) -> SelectBuilder {
        SelectBuilder {
            dialect: self.dialect,
            table,
            columns: Vec::new(),
            predicates: Vec::new(),
            order_by: Vec::new(),
            limit: None,
            offset: None,
        }
    }

    /// Starts an `INSERT INTO` query targeting `table`.
    pub const fn insert_into(&self, table: Identifier) -> InsertBuilder {
        InsertBuilder {
            dialect: self.dialect,
            table,
            entries: Vec::new(),
        }
    }

    /// Starts an `UPDATE` query targeting `table`.
    pub const fn update(&self, table: Identifier) -> UpdateBuilder {
        UpdateBuilder {
            dialect: self.dialect,
            table,
            assignments: Vec::new(),
            predicates: Vec::new(),
        }
    }

    /// Starts a `DELETE FROM` query targeting `table`.
    pub const fn delete_from(&self, table: Identifier) -> DeleteBuilder {
        DeleteBuilder {
            dialect: self.dialect,
            table,
            predicates: Vec::new(),
        }
    }
}

#[derive(Debug, Clone)]
enum Predicate {
    Eq(Identifier, ParamValue),
    Ne(Identifier, ParamValue),
    Gt(Identifier, ParamValue),
    Lt(Identifier, ParamValue),
    In(Identifier, Vec<ParamValue>),
}

fn append_where_clause(
    dialect: SqlDialect,
    predicates: Vec<Predicate>,
    sql: &mut String,
    params: &mut Vec<ParamValue>,
) -> Result<()> {
    if predicates.is_empty() {
        return Ok(());
    }

    sql.push_str(" WHERE ");
    for (idx, pred) in predicates.into_iter().enumerate() {
        if idx > 0 {
            sql.push_str(" AND ");
        }
        match pred {
            Predicate::Eq(col, val) => {
                params.push(val);
                let ph = dialect.placeholder(params.len());
                let _ = write!(sql, "{} = {ph}", col.quote(dialect));
            }
            Predicate::Ne(col, val) => {
                params.push(val);
                let ph = dialect.placeholder(params.len());
                let _ = write!(sql, "{} <> {ph}", col.quote(dialect));
            }
            Predicate::Gt(col, val) => {
                params.push(val);
                let ph = dialect.placeholder(params.len());
                let _ = write!(sql, "{} > {ph}", col.quote(dialect));
            }
            Predicate::Lt(col, val) => {
                params.push(val);
                let ph = dialect.placeholder(params.len());
                let _ = write!(sql, "{} < {ph}", col.quote(dialect));
            }
            Predicate::In(col, vals) => {
                if vals.is_empty() {
                    return Err(ForgeError::new(
                        ERR_DATA_INVALID_QUERY,
                        "WHERE IN clause requires at least one bound value",
                    )
                    .with_context(col.as_str()));
                }
                let mut placeholders = Vec::with_capacity(vals.len());
                for val in vals {
                    params.push(val);
                    placeholders.push(dialect.placeholder(params.len()));
                }
                let _ = write!(
                    sql,
                    "{} IN ({})",
                    col.quote(dialect),
                    placeholders.join(", ")
                );
            }
        }
    }

    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LimitOffsetValue {
    Literal(u64),
    Param(i64),
}

/// Builder for strictly parameterized `SELECT` queries.
#[derive(Debug, Clone)]
pub struct SelectBuilder {
    dialect: SqlDialect,
    table: Identifier,
    columns: Vec<Identifier>,
    predicates: Vec<Predicate>,
    order_by: Vec<(Identifier, SortDirection)>,
    limit: Option<LimitOffsetValue>,
    offset: Option<LimitOffsetValue>,
}

impl SelectBuilder {
    /// Adds a single projected column to the `SELECT` list.
    #[must_use]
    pub fn column(mut self, col: Identifier) -> Self {
        self.columns.push(col);
        self
    }

    /// Appends multiple projected columns to the `SELECT` list.
    #[must_use]
    pub fn columns(mut self, cols: impl IntoIterator<Item = Identifier>) -> Self {
        self.columns.extend(cols);
        self
    }

    /// Adds a `column = <param>` predicate.
    #[must_use]
    pub fn where_eq(mut self, col: Identifier, value: impl Into<ParamValue>) -> Self {
        self.predicates.push(Predicate::Eq(col, value.into()));
        self
    }

    /// Adds a `column <> <param>` predicate.
    #[must_use]
    pub fn where_ne(mut self, col: Identifier, value: impl Into<ParamValue>) -> Self {
        self.predicates.push(Predicate::Ne(col, value.into()));
        self
    }

    /// Adds a `column > <param>` predicate.
    #[must_use]
    pub fn where_gt(mut self, col: Identifier, value: impl Into<ParamValue>) -> Self {
        self.predicates.push(Predicate::Gt(col, value.into()));
        self
    }

    /// Adds a `column < <param>` predicate.
    #[must_use]
    pub fn where_lt(mut self, col: Identifier, value: impl Into<ParamValue>) -> Self {
        self.predicates.push(Predicate::Lt(col, value.into()));
        self
    }

    /// Adds a `column IN (<param1>, <param2>, ...)` predicate.
    #[must_use]
    pub fn where_in(
        mut self,
        col: Identifier,
        values: impl IntoIterator<Item = ParamValue>,
    ) -> Self {
        self.predicates
            .push(Predicate::In(col, values.into_iter().collect()));
        self
    }

    /// Appends an `ORDER BY` term.
    #[must_use]
    pub fn order_by(mut self, col: Identifier, direction: SortDirection) -> Self {
        self.order_by.push((col, direction));
        self
    }

    /// Sets the maximum number of rows returned.
    #[must_use]
    pub const fn limit(mut self, limit: u64) -> Self {
        self.limit = Some(LimitOffsetValue::Literal(limit));
        self
    }

    /// Sets the number of rows skipped before returning results.
    #[must_use]
    pub const fn offset(mut self, offset: u64) -> Self {
        self.offset = Some(LimitOffsetValue::Literal(offset));
        self
    }

    /// Applies a validated [`PageRequest`] using strictly bound parameter
    /// placeholders for `LIMIT`/`OFFSET` (and keyset `WHERE` / `ORDER BY`
    /// clauses in keyset mode).
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_INVALID_PAGE`] if `limit` or `offset` exceeds `i64::MAX`.
    pub fn paginate(mut self, page: &PageRequest) -> Result<Self> {
        let limit_i64 = i64::try_from(page.limit()).map_err(|_| {
            ForgeError::new(
                ERR_DATA_INVALID_PAGE,
                "pagination limit exceeds signed 64-bit SQL parameter range",
            )
        })?;

        if let Some(cursor) = page.keyset_cursor() {
            if let Some(after) = &cursor.after {
                self = match cursor.direction {
                    SortDirection::Asc => self.where_gt(cursor.column.clone(), after.clone()),
                    SortDirection::Desc => self.where_lt(cursor.column.clone(), after.clone()),
                };
            }
            if !self.order_by.iter().any(|(col, _)| col == &cursor.column) {
                self.order_by
                    .push((cursor.column.clone(), cursor.direction));
            }
            self.limit = Some(LimitOffsetValue::Param(limit_i64));
            self.offset = None;
        } else {
            let offset_i64 = i64::try_from(page.offset_value()).map_err(|_| {
                ForgeError::new(
                    ERR_DATA_INVALID_PAGE,
                    "pagination offset exceeds signed 64-bit SQL parameter range",
                )
            })?;
            self.limit = Some(LimitOffsetValue::Param(limit_i64));
            self.offset = Some(LimitOffsetValue::Param(offset_i64));
        }

        Ok(self)
    }

    /// Compiles this builder into a [`BuiltQuery`].
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_INVALID_QUERY`] if an empty `where_in` list was provided.
    pub fn build(self) -> Result<BuiltQuery> {
        let dialect = self.dialect;
        let projection = if self.columns.is_empty() {
            String::from("*")
        } else {
            self.columns
                .iter()
                .map(|c| c.quote(dialect))
                .collect::<Vec<_>>()
                .join(", ")
        };

        let mut sql = format!("SELECT {projection} FROM {}", self.table.quote(dialect));
        let mut params = Vec::new();
        append_where_clause(dialect, self.predicates, &mut sql, &mut params)?;

        if !self.order_by.is_empty() {
            sql.push_str(" ORDER BY ");
            let terms = self
                .order_by
                .iter()
                .map(|(col, dir)| format!("{} {}", col.quote(dialect), dir.as_sql()))
                .collect::<Vec<_>>()
                .join(", ");
            sql.push_str(&terms);
        }

        match dialect {
            SqlDialect::Ansi | SqlDialect::Postgres | SqlDialect::Sqlite => {
                match self.limit {
                    Some(LimitOffsetValue::Literal(limit)) => {
                        let _ = write!(sql, " LIMIT {limit}");
                    }
                    Some(LimitOffsetValue::Param(limit)) => {
                        params.push(ParamValue::I64(limit));
                        let ph = dialect.placeholder(params.len());
                        let _ = write!(sql, " LIMIT {ph}");
                    }
                    None => {}
                }
                match self.offset {
                    Some(LimitOffsetValue::Literal(offset)) => {
                        let _ = write!(sql, " OFFSET {offset}");
                    }
                    Some(LimitOffsetValue::Param(offset)) => {
                        params.push(ParamValue::I64(offset));
                        let ph = dialect.placeholder(params.len());
                        let _ = write!(sql, " OFFSET {ph}");
                    }
                    None => {}
                }
            }
            SqlDialect::SqlServer => {
                if self.limit.is_some() || self.offset.is_some() {
                    if self.order_by.is_empty() {
                        sql.push_str(" ORDER BY (SELECT NULL)");
                    }
                    match self.offset {
                        Some(LimitOffsetValue::Literal(offset)) => {
                            let _ = write!(sql, " OFFSET {offset} ROWS");
                        }
                        Some(LimitOffsetValue::Param(offset)) => {
                            params.push(ParamValue::I64(offset));
                            let ph = dialect.placeholder(params.len());
                            let _ = write!(sql, " OFFSET {ph} ROWS");
                        }
                        None => {
                            sql.push_str(" OFFSET 0 ROWS");
                        }
                    }
                    match self.limit {
                        Some(LimitOffsetValue::Literal(limit)) => {
                            let _ = write!(sql, " FETCH NEXT {limit} ROWS ONLY");
                        }
                        Some(LimitOffsetValue::Param(limit)) => {
                            params.push(ParamValue::I64(limit));
                            let ph = dialect.placeholder(params.len());
                            let _ = write!(sql, " FETCH NEXT {ph} ROWS ONLY");
                        }
                        None => {}
                    }
                }
            }
        }

        Ok(BuiltQuery { sql, params })
    }
}

/// Builder for strictly parameterized `INSERT INTO` queries.
#[derive(Debug, Clone)]
pub struct InsertBuilder {
    dialect: SqlDialect,
    table: Identifier,
    entries: Vec<(Identifier, ParamValue)>,
}

impl InsertBuilder {
    /// Adds a column/value pair to the `INSERT` statement.
    #[must_use]
    pub fn value(mut self, col: Identifier, val: impl Into<ParamValue>) -> Self {
        self.entries.push((col, val.into()));
        self
    }

    /// Appends multiple column/value pairs to the `INSERT` statement.
    #[must_use]
    pub fn values(mut self, pairs: impl IntoIterator<Item = (Identifier, ParamValue)>) -> Self {
        self.entries.extend(pairs);
        self
    }

    /// Compiles this builder into a [`BuiltQuery`].
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_INVALID_QUERY`] if no columns were specified or if a
    /// duplicate column name is present.
    pub fn build(self) -> Result<BuiltQuery> {
        if self.entries.is_empty() {
            return Err(ForgeError::new(
                ERR_DATA_INVALID_QUERY,
                "INSERT statement requires at least one column value",
            ));
        }

        let dialect = self.dialect;
        let mut seen = BTreeSet::new();
        let mut cols = Vec::with_capacity(self.entries.len());
        let mut placeholders = Vec::with_capacity(self.entries.len());
        let mut params = Vec::with_capacity(self.entries.len());

        for (col, val) in self.entries {
            if !seen.insert(col.clone()) {
                return Err(ForgeError::new(
                    ERR_DATA_INVALID_QUERY,
                    "duplicate column in INSERT statement",
                )
                .with_context(col.as_str()));
            }
            cols.push(col.quote(dialect));
            params.push(val);
            placeholders.push(dialect.placeholder(params.len()));
        }

        let sql = format!(
            "INSERT INTO {} ({}) VALUES ({})",
            self.table.quote(dialect),
            cols.join(", "),
            placeholders.join(", ")
        );

        Ok(BuiltQuery { sql, params })
    }
}

/// Builder for strictly parameterized `UPDATE` queries.
#[derive(Debug, Clone)]
pub struct UpdateBuilder {
    dialect: SqlDialect,
    table: Identifier,
    assignments: Vec<(Identifier, ParamValue)>,
    predicates: Vec<Predicate>,
}

impl UpdateBuilder {
    /// Adds a `column = <param>` assignment to the `SET` clause.
    #[must_use]
    pub fn set(mut self, col: Identifier, val: impl Into<ParamValue>) -> Self {
        self.assignments.push((col, val.into()));
        self
    }

    /// Adds a `column = <param>` predicate.
    #[must_use]
    pub fn where_eq(mut self, col: Identifier, value: impl Into<ParamValue>) -> Self {
        self.predicates.push(Predicate::Eq(col, value.into()));
        self
    }

    /// Adds a `column <> <param>` predicate.
    #[must_use]
    pub fn where_ne(mut self, col: Identifier, value: impl Into<ParamValue>) -> Self {
        self.predicates.push(Predicate::Ne(col, value.into()));
        self
    }

    /// Adds a `column > <param>` predicate.
    #[must_use]
    pub fn where_gt(mut self, col: Identifier, value: impl Into<ParamValue>) -> Self {
        self.predicates.push(Predicate::Gt(col, value.into()));
        self
    }

    /// Adds a `column < <param>` predicate.
    #[must_use]
    pub fn where_lt(mut self, col: Identifier, value: impl Into<ParamValue>) -> Self {
        self.predicates.push(Predicate::Lt(col, value.into()));
        self
    }

    /// Adds a `column IN (<param1>, <param2>, ...)` predicate.
    #[must_use]
    pub fn where_in(
        mut self,
        col: Identifier,
        values: impl IntoIterator<Item = ParamValue>,
    ) -> Self {
        self.predicates
            .push(Predicate::In(col, values.into_iter().collect()));
        self
    }

    /// Compiles this builder into a [`BuiltQuery`].
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_INVALID_QUERY`] if no `SET` assignments were provided,
    /// if a duplicate column is assigned, or if an empty `where_in` list was provided.
    pub fn build(self) -> Result<BuiltQuery> {
        if self.assignments.is_empty() {
            return Err(ForgeError::new(
                ERR_DATA_INVALID_QUERY,
                "UPDATE statement requires at least one SET assignment",
            ));
        }

        let dialect = self.dialect;
        let mut seen = BTreeSet::new();
        let mut set_parts = Vec::with_capacity(self.assignments.len());
        let mut params = Vec::new();

        for (col, val) in self.assignments {
            if !seen.insert(col.clone()) {
                return Err(ForgeError::new(
                    ERR_DATA_INVALID_QUERY,
                    "duplicate column in UPDATE SET clause",
                )
                .with_context(col.as_str()));
            }
            params.push(val);
            let ph = dialect.placeholder(params.len());
            set_parts.push(format!("{} = {ph}", col.quote(dialect)));
        }

        let mut sql = format!(
            "UPDATE {} SET {}",
            self.table.quote(dialect),
            set_parts.join(", ")
        );
        append_where_clause(dialect, self.predicates, &mut sql, &mut params)?;

        Ok(BuiltQuery { sql, params })
    }
}

/// Builder for strictly parameterized `DELETE FROM` queries.
#[derive(Debug, Clone)]
pub struct DeleteBuilder {
    dialect: SqlDialect,
    table: Identifier,
    predicates: Vec<Predicate>,
}

impl DeleteBuilder {
    /// Adds a `column = <param>` predicate.
    #[must_use]
    pub fn where_eq(mut self, col: Identifier, value: impl Into<ParamValue>) -> Self {
        self.predicates.push(Predicate::Eq(col, value.into()));
        self
    }

    /// Adds a `column <> <param>` predicate.
    #[must_use]
    pub fn where_ne(mut self, col: Identifier, value: impl Into<ParamValue>) -> Self {
        self.predicates.push(Predicate::Ne(col, value.into()));
        self
    }

    /// Adds a `column > <param>` predicate.
    #[must_use]
    pub fn where_gt(mut self, col: Identifier, value: impl Into<ParamValue>) -> Self {
        self.predicates.push(Predicate::Gt(col, value.into()));
        self
    }

    /// Adds a `column < <param>` predicate.
    #[must_use]
    pub fn where_lt(mut self, col: Identifier, value: impl Into<ParamValue>) -> Self {
        self.predicates.push(Predicate::Lt(col, value.into()));
        self
    }

    /// Adds a `column IN (<param1>, <param2>, ...)` predicate.
    #[must_use]
    pub fn where_in(
        mut self,
        col: Identifier,
        values: impl IntoIterator<Item = ParamValue>,
    ) -> Self {
        self.predicates
            .push(Predicate::In(col, values.into_iter().collect()));
        self
    }

    /// Compiles this builder into a [`BuiltQuery`].
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_INVALID_QUERY`] if an empty `where_in` list was provided.
    pub fn build(self) -> Result<BuiltQuery> {
        let dialect = self.dialect;
        let mut sql = format!("DELETE FROM {}", self.table.quote(dialect));
        let mut params = Vec::new();
        append_where_clause(dialect, self.predicates, &mut sql, &mut params)?;

        Ok(BuiltQuery { sql, params })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn select_builder_emits_dialect_specific_placeholders_and_never_interpolates_values()
    -> Result<()> {
        let injection_payload = "admin' OR '1'='1'; DROP TABLE users--";

        let pg = QueryBuilder::new(SqlDialect::Postgres)
            .select(Identifier::new("users")?)
            .columns([Identifier::new("id")?, Identifier::new("username")?])
            .where_eq(Identifier::new("username")?, injection_payload)
            .where_ne(Identifier::new("status")?, "deleted")
            .where_gt(Identifier::new("age")?, 18_i64)
            .where_lt(Identifier::new("score")?, 100.5_f64)
            .where_in(
                Identifier::new("role")?,
                [ParamValue::from("admin"), ParamValue::from("editor")],
            )
            .order_by(Identifier::new("id")?, SortDirection::Desc)
            .limit(25)
            .offset(50)
            .build()?;

        assert_eq!(
            pg.sql,
            "SELECT \"id\", \"username\" FROM \"users\" \
             WHERE \"username\" = $1 AND \"status\" <> $2 AND \"age\" > $3 \
             AND \"score\" < $4 AND \"role\" IN ($5, $6) \
             ORDER BY \"id\" DESC LIMIT 25 OFFSET 50"
        );
        assert!(!pg.sql.contains("DROP TABLE"));
        assert!(!pg.sql.contains("OR '1'='1'"));
        assert_eq!(
            pg.params,
            vec![
                ParamValue::Text(injection_payload.to_owned()),
                ParamValue::Text(String::from("deleted")),
                ParamValue::I64(18),
                ParamValue::F64(100.5),
                ParamValue::Text(String::from("admin")),
                ParamValue::Text(String::from("editor")),
            ]
        );

        let mssql = QueryBuilder::new(SqlDialect::SqlServer)
            .select(Identifier::new("users")?)
            .column(Identifier::new("id")?)
            .where_eq(Identifier::new("username")?, injection_payload)
            .order_by(Identifier::new("id")?, SortDirection::Asc)
            .limit(10)
            .offset(20)
            .build()?;

        assert_eq!(
            mssql.sql,
            "SELECT [id] FROM [users] WHERE [username] = @p1 ORDER BY [id] ASC OFFSET 20 ROWS FETCH NEXT 10 ROWS ONLY"
        );
        assert!(!mssql.sql.contains("DROP TABLE"));
        assert_eq!(mssql.params, vec![ParamValue::from(injection_payload)]);

        let sqlite = QueryBuilder::new(SqlDialect::Sqlite)
            .select(Identifier::new("users")?)
            .where_eq(Identifier::new("active")?, true)
            .build()?;

        assert_eq!(sqlite.sql, "SELECT * FROM \"users\" WHERE \"active\" = ?");
        assert_eq!(sqlite.params, vec![ParamValue::Bool(true)]);

        let ansi = QueryBuilder::new(SqlDialect::Ansi)
            .select(Identifier::new("users")?)
            .where_eq(Identifier::new("raw_key")?, vec![1_u8, 2, 3])
            .build()?;

        assert_eq!(ansi.sql, "SELECT * FROM \"users\" WHERE \"raw_key\" = ?");
        assert_eq!(ansi.params, vec![ParamValue::Bytes(vec![1, 2, 3])]);
        Ok(())
    }

    #[test]
    fn insert_update_delete_builders_bind_all_values_in_order() -> Result<()> {
        let ins = QueryBuilder::new(SqlDialect::Postgres)
            .insert_into(Identifier::new("accounts")?)
            .value(Identifier::new("name")?, "Alice; DROP TABLE accounts;")
            .value(Identifier::new("balance")?, 500_i64)
            .value(Identifier::new("notes")?, ParamValue::Null)
            .build()?;

        assert_eq!(
            ins.sql(),
            "INSERT INTO \"accounts\" (\"name\", \"balance\", \"notes\") VALUES ($1, $2, $3)"
        );
        assert!(!ins.sql().contains("DROP TABLE"));
        assert_eq!(
            ins.params(),
            &[
                ParamValue::from("Alice; DROP TABLE accounts;"),
                ParamValue::I64(500),
                ParamValue::Null,
            ]
        );

        let upd = QueryBuilder::new(SqlDialect::SqlServer)
            .update(Identifier::new("accounts")?)
            .set(Identifier::new("balance")?, 750_i64)
            .set(Identifier::new("active")?, true)
            .where_eq(Identifier::new("id")?, 42_i64)
            .where_ne(Identifier::new("status")?, "locked")
            .build()?;

        assert_eq!(
            upd.sql,
            "UPDATE [accounts] SET [balance] = @p1, [active] = @p2 WHERE [id] = @p3 AND [status] <> @p4"
        );
        assert_eq!(
            upd.params,
            vec![
                ParamValue::I64(750),
                ParamValue::Bool(true),
                ParamValue::I64(42),
                ParamValue::from("locked"),
            ]
        );

        let del = QueryBuilder::new(SqlDialect::Sqlite)
            .delete_from(Identifier::new("sessions")?)
            .where_lt(Identifier::new("expires_at")?, 1_700_000_000_i64)
            .where_in(
                Identifier::new("kind")?,
                [ParamValue::from("guest"), ParamValue::from("ephemeral")],
            )
            .build()?;

        assert_eq!(
            del.sql,
            "DELETE FROM \"sessions\" WHERE \"expires_at\" < ? AND \"kind\" IN (?, ?)"
        );
        assert_eq!(
            del.params,
            vec![
                ParamValue::I64(1_700_000_000),
                ParamValue::from("guest"),
                ParamValue::from("ephemeral"),
            ]
        );
        Ok(())
    }

    #[test]
    fn rejects_empty_insert_empty_update_duplicate_columns_and_empty_in() -> Result<()> {
        let empty_ins = QueryBuilder::new(SqlDialect::Postgres)
            .insert_into(Identifier::new("t")?)
            .build();
        assert!(matches!(
            empty_ins,
            Err(err) if err.code() == ERR_DATA_INVALID_QUERY
        ));

        let dup_ins = QueryBuilder::new(SqlDialect::Postgres)
            .insert_into(Identifier::new("t")?)
            .value(Identifier::new("c")?, 1_i64)
            .value(Identifier::new("c")?, 2_i64)
            .build();
        assert!(matches!(
            dup_ins,
            Err(err) if err.code() == ERR_DATA_INVALID_QUERY
        ));

        let empty_upd = QueryBuilder::new(SqlDialect::Postgres)
            .update(Identifier::new("t")?)
            .build();
        assert!(matches!(
            empty_upd,
            Err(err) if err.code() == ERR_DATA_INVALID_QUERY
        ));

        let empty_in = QueryBuilder::new(SqlDialect::Postgres)
            .select(Identifier::new("t")?)
            .where_in(Identifier::new("id")?, [])
            .build();
        assert!(matches!(
            empty_in,
            Err(err) if err.code() == ERR_DATA_INVALID_QUERY
        ));
        Ok(())
    }
}
