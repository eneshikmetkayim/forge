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

/// Alias for [`ParamValue`] representing a strictly bound SQL parameter value.
pub type SqlValue = ParamValue;

/// A validated SQL column reference, either unqualified (`"col"`) or
/// table/alias-qualified (`"tbl"."col"`).
///
/// Every component is a validated [`Identifier`], ensuring zero raw SQL string
/// interpolation in `SELECT`, `JOIN ... ON`, `WHERE`, `GROUP BY`, `HAVING`, and
/// `ORDER BY` clauses.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ColumnRef {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    qualifier: Option<Identifier>,
    column: Identifier,
}

impl ColumnRef {
    /// Creates an unqualified column reference (`"column"`).
    pub const fn unqualified(column: Identifier) -> Self {
        Self {
            qualifier: None,
            column,
        }
    }

    /// Creates a table- or alias-qualified column reference (`"qualifier"."column"`).
    pub const fn qualified(qualifier: Identifier, column: Identifier) -> Self {
        Self {
            qualifier: Some(qualifier),
            column,
        }
    }

    /// Returns the optional table/alias qualifier.
    pub const fn qualifier(&self) -> Option<&Identifier> {
        self.qualifier.as_ref()
    }

    /// Returns the validated column [`Identifier`].
    pub const fn column(&self) -> &Identifier {
        &self.column
    }

    /// Formats this column reference with dialect-appropriate identifier quoting.
    pub fn quote(&self, dialect: SqlDialect) -> String {
        match &self.qualifier {
            Some(qual) => format!("{}.{}", qual.quote(dialect), self.column.quote(dialect)),
            None => self.column.quote(dialect),
        }
    }

    fn matches_unqualified(&self, col: &Identifier) -> bool {
        self.qualifier.is_none() && &self.column == col
    }

    fn display_label(&self) -> String {
        match &self.qualifier {
            Some(qual) => format!("{qual}.{}", self.column),
            None => self.column.as_str().to_owned(),
        }
    }
}

impl From<Identifier> for ColumnRef {
    fn from(column: Identifier) -> Self {
        Self::unqualified(column)
    }
}

impl From<(Identifier, Identifier)> for ColumnRef {
    fn from((qualifier, column): (Identifier, Identifier)) -> Self {
        Self::qualified(qualifier, column)
    }
}

/// SQL `JOIN` strategy supported by [`SelectBuilder`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum JoinType {
    /// `INNER JOIN`.
    Inner,
    /// `LEFT JOIN`.
    Left,
}

impl JoinType {
    const fn as_sql(self) -> &'static str {
        match self {
            Self::Inner => "INNER JOIN",
            Self::Left => "LEFT JOIN",
        }
    }
}

/// A validated SQL `JOIN` clause with optional table alias and `ON` equality condition.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct JoinClause {
    /// `INNER JOIN` or `LEFT JOIN`.
    pub kind: JoinType,
    /// Validated joined table name.
    pub table: Identifier,
    /// Optional validated table alias (`AS <alias>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alias: Option<Identifier>,
    /// Left-hand validated column reference in `ON <left_col> = <right_col>`.
    pub left_col: ColumnRef,
    /// Right-hand validated column reference in `ON <left_col> = <right_col>`.
    pub right_col: ColumnRef,
}

/// Fluent builder for constructing a strictly validated [`JoinClause`] via `.on(left_col, right_col)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JoinSpec {
    kind: JoinType,
    table: Identifier,
    alias: Option<Identifier>,
}

impl JoinSpec {
    /// Starts an `INNER JOIN <table>` specification.
    pub const fn inner(table: Identifier) -> Self {
        Self {
            kind: JoinType::Inner,
            table,
            alias: None,
        }
    }

    /// Starts a `LEFT JOIN <table>` specification.
    pub const fn left(table: Identifier) -> Self {
        Self {
            kind: JoinType::Left,
            table,
            alias: None,
        }
    }

    /// Attaches a validated SQL alias (`AS <alias>`) to the joined table.
    #[must_use]
    pub fn alias(mut self, alias: Identifier) -> Self {
        self.alias = Some(alias);
        self
    }

    /// Completes the join with a validated `ON <left_col> = <right_col>` equality condition.
    pub fn on(self, left_col: impl Into<ColumnRef>, right_col: impl Into<ColumnRef>) -> JoinClause {
        JoinClause {
            kind: self.kind,
            table: self.table,
            alias: self.alias,
            left_col: left_col.into(),
            right_col: right_col.into(),
        }
    }
}

/// Comparison operator for parameterized `HAVING` clauses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ComparisonOp {
    /// Equality (`=`).
    Eq,
    /// Inequality (`<>`).
    Ne,
    /// Greater than (`>`).
    Gt,
    /// Greater than or equal (`>=`).
    Gte,
    /// Less than (`<`).
    Lt,
    /// Less than or equal (`<=`).
    Lte,
}

impl ComparisonOp {
    const fn as_sql(self) -> &'static str {
        match self {
            Self::Eq => "=",
            Self::Ne => "<>",
            Self::Gt => ">",
            Self::Gte => ">=",
            Self::Lt => "<",
            Self::Lte => "<=",
        }
    }
}

/// Standard SQL aggregate function for validated `HAVING` expressions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AggregateFunction {
    /// `COUNT(<col>)`.
    Count,
    /// `SUM(<col>)`.
    Sum,
    /// `AVG(<col>)`.
    Avg,
    /// `MIN(<col>)`.
    Min,
    /// `MAX(<col>)`.
    Max,
}

impl AggregateFunction {
    const fn as_sql(self) -> &'static str {
        match self {
            Self::Count => "COUNT",
            Self::Sum => "SUM",
            Self::Avg => "AVG",
            Self::Min => "MIN",
            Self::Max => "MAX",
        }
    }
}

/// Validated left-hand expression in a parameterized `HAVING` predicate.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum HavingExpr {
    /// Unqualified or qualified column reference (`"col"` or `"tbl"."col"`).
    Column(ColumnRef),
    /// `COUNT(*)`.
    CountAll,
    /// Aggregate over a validated column reference (e.g., `SUM("o"."amount")`).
    Aggregate {
        /// SQL aggregate function.
        func: AggregateFunction,
        /// Validated column argument.
        column: ColumnRef,
    },
}

impl HavingExpr {
    /// Constructs a column-reference `HAVING` expression.
    pub fn column(col: impl Into<ColumnRef>) -> Self {
        Self::Column(col.into())
    }

    /// Constructs a `COUNT(*)` `HAVING` expression.
    pub const fn count_all() -> Self {
        Self::CountAll
    }

    /// Constructs a `COUNT(<col>)` `HAVING` expression.
    pub fn count(col: impl Into<ColumnRef>) -> Self {
        Self::Aggregate {
            func: AggregateFunction::Count,
            column: col.into(),
        }
    }

    /// Constructs a `SUM(<col>)` `HAVING` expression.
    pub fn sum(col: impl Into<ColumnRef>) -> Self {
        Self::Aggregate {
            func: AggregateFunction::Sum,
            column: col.into(),
        }
    }

    /// Constructs a `AVG(<col>)` `HAVING` expression.
    pub fn avg(col: impl Into<ColumnRef>) -> Self {
        Self::Aggregate {
            func: AggregateFunction::Avg,
            column: col.into(),
        }
    }

    /// Constructs a `MIN(<col>)` `HAVING` expression.
    pub fn min(col: impl Into<ColumnRef>) -> Self {
        Self::Aggregate {
            func: AggregateFunction::Min,
            column: col.into(),
        }
    }

    /// Constructs a `MAX(<col>)` `HAVING` expression.
    pub fn max(col: impl Into<ColumnRef>) -> Self {
        Self::Aggregate {
            func: AggregateFunction::Max,
            column: col.into(),
        }
    }

    fn format_sql(&self, dialect: SqlDialect) -> String {
        match self {
            Self::Column(col) => col.quote(dialect),
            Self::CountAll => String::from("COUNT(*)"),
            Self::Aggregate { func, column } => {
                format!("{}({})", func.as_sql(), column.quote(dialect))
            }
        }
    }
}

impl From<Identifier> for HavingExpr {
    fn from(col: Identifier) -> Self {
        Self::Column(ColumnRef::unqualified(col))
    }
}

impl From<ColumnRef> for HavingExpr {
    fn from(col: ColumnRef) -> Self {
        Self::Column(col)
    }
}

impl From<(Identifier, Identifier)> for HavingExpr {
    fn from(pair: (Identifier, Identifier)) -> Self {
        Self::Column(ColumnRef::from(pair))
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
            table_alias: None,
            columns: Vec::new(),
            joins: Vec::new(),
            predicates: Vec::new(),
            group_by: Vec::new(),
            having: Vec::new(),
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

/// A validated item in a `SELECT` projection list.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SelectProjection {
    /// A column reference (`"col"` or `"tbl"."col"`), with an optional `AS "alias"`.
    Column {
        /// Validated source column reference.
        column: ColumnRef,
        /// Optional output column alias.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        alias: Option<Identifier>,
    },
    /// `COUNT(*)` with an optional `AS "alias"`.
    CountAll {
        /// Optional output column alias.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        alias: Option<Identifier>,
    },
    /// An aggregate over a validated column reference (e.g., `SUM("o"."amount") AS "total"`).
    Aggregate {
        /// Aggregate function to evaluate.
        func: AggregateFunction,
        /// Validated column argument.
        column: ColumnRef,
        /// Optional output column alias.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        alias: Option<Identifier>,
    },
}

impl SelectProjection {
    fn format_sql(&self, dialect: SqlDialect) -> String {
        let mut expr = match self {
            Self::Column { column, .. } => column.quote(dialect),
            Self::CountAll { .. } => String::from("COUNT(*)"),
            Self::Aggregate { func, column, .. } => {
                format!("{}({})", func.as_sql(), column.quote(dialect))
            }
        };
        let alias = match self {
            Self::Column { alias, .. }
            | Self::CountAll { alias }
            | Self::Aggregate { alias, .. } => alias.as_ref(),
        };
        if let Some(alias) = alias {
            let _ = write!(expr, " AS {}", alias.quote(dialect));
        }
        expr
    }
}

/// A validated `WHERE` predicate term evaluated in compound `AND` order.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum WherePredicate {
    /// `column = <param>`.
    Eq(ColumnRef, ParamValue),
    /// `column <> <param>`.
    Ne(ColumnRef, ParamValue),
    /// `column > <param>`.
    Gt(ColumnRef, ParamValue),
    /// `column >= <param>`.
    Gte(ColumnRef, ParamValue),
    /// `column < <param>`.
    Lt(ColumnRef, ParamValue),
    /// `column <= <param>`.
    Lte(ColumnRef, ParamValue),
    /// `column IN (<param1>, ...)`.
    In(ColumnRef, Vec<ParamValue>),
    /// `column IS NULL`.
    IsNull(ColumnRef),
    /// `column IS NOT NULL`.
    IsNotNull(ColumnRef),
}

/// A validated `HAVING` predicate term evaluated after `GROUP BY`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HavingClause {
    /// Left-hand column or aggregate expression.
    pub expr: HavingExpr,
    /// Comparison operator.
    pub op: ComparisonOp,
    /// Bound comparison value.
    pub value: ParamValue,
}

fn append_where_clause(
    dialect: SqlDialect,
    predicates: Vec<WherePredicate>,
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
            WherePredicate::Eq(col, val) => {
                params.push(val);
                let ph = dialect.placeholder(params.len());
                let _ = write!(sql, "{} = {ph}", col.quote(dialect));
            }
            WherePredicate::Ne(col, val) => {
                params.push(val);
                let ph = dialect.placeholder(params.len());
                let _ = write!(sql, "{} <> {ph}", col.quote(dialect));
            }
            WherePredicate::Gt(col, val) => {
                params.push(val);
                let ph = dialect.placeholder(params.len());
                let _ = write!(sql, "{} > {ph}", col.quote(dialect));
            }
            WherePredicate::Gte(col, val) => {
                params.push(val);
                let ph = dialect.placeholder(params.len());
                let _ = write!(sql, "{} >= {ph}", col.quote(dialect));
            }
            WherePredicate::Lt(col, val) => {
                params.push(val);
                let ph = dialect.placeholder(params.len());
                let _ = write!(sql, "{} < {ph}", col.quote(dialect));
            }
            WherePredicate::Lte(col, val) => {
                params.push(val);
                let ph = dialect.placeholder(params.len());
                let _ = write!(sql, "{} <= {ph}", col.quote(dialect));
            }
            WherePredicate::In(col, vals) => {
                if vals.is_empty() {
                    return Err(ForgeError::new(
                        ERR_DATA_INVALID_QUERY,
                        "WHERE IN clause requires at least one bound value",
                    )
                    .with_context(col.display_label()));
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
            WherePredicate::IsNull(col) => {
                let _ = write!(sql, "{} IS NULL", col.quote(dialect));
            }
            WherePredicate::IsNotNull(col) => {
                let _ = write!(sql, "{} IS NOT NULL", col.quote(dialect));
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
///
/// Supports validated projections, `FROM` table aliases, `INNER JOIN` / `LEFT JOIN`,
/// parameterized `WHERE` (including `IN`), `GROUP BY`, parameterized `HAVING`,
/// multi-column `ORDER BY`, and literal or parameterized `LIMIT` / `OFFSET`.
#[derive(Debug, Clone)]
pub struct SelectBuilder {
    dialect: SqlDialect,
    table: Identifier,
    table_alias: Option<Identifier>,
    columns: Vec<SelectProjection>,
    joins: Vec<JoinClause>,
    predicates: Vec<WherePredicate>,
    group_by: Vec<ColumnRef>,
    having: Vec<HavingClause>,
    order_by: Vec<(ColumnRef, SortDirection)>,
    limit: Option<LimitOffsetValue>,
    offset: Option<LimitOffsetValue>,
}

impl SelectBuilder {
    /// Returns the target [`SqlDialect`] configured for this builder.
    pub const fn dialect(&self) -> SqlDialect {
        self.dialect
    }

    /// Attaches a validated table alias (`FROM "table" AS "alias"`) to the primary table.
    #[must_use]
    pub fn from_alias(mut self, alias: Identifier) -> Self {
        self.table_alias = Some(alias);
        self
    }

    /// Adds a single projected column (`Identifier` or qualified [`ColumnRef`]) to the `SELECT` list.
    #[must_use]
    pub fn column(mut self, col: impl Into<ColumnRef>) -> Self {
        self.columns.push(SelectProjection::Column {
            column: col.into(),
            alias: None,
        });
        self
    }

    /// Adds a single projected column with an output alias (`AS "alias"`).
    #[must_use]
    pub fn column_as(mut self, col: impl Into<ColumnRef>, alias: Identifier) -> Self {
        self.columns.push(SelectProjection::Column {
            column: col.into(),
            alias: Some(alias),
        });
        self
    }

    /// Adds a `COUNT(*)` projection with an optional output alias.
    #[must_use]
    pub fn select_count_all(mut self, alias: Option<Identifier>) -> Self {
        self.columns.push(SelectProjection::CountAll { alias });
        self
    }

    /// Adds an aggregate projection (e.g., `SUM("amount") AS "total"`).
    #[must_use]
    pub fn select_aggregate(
        mut self,
        func: AggregateFunction,
        col: impl Into<ColumnRef>,
        alias: Option<Identifier>,
    ) -> Self {
        self.columns.push(SelectProjection::Aggregate {
            func,
            column: col.into(),
            alias,
        });
        self
    }

    /// Appends multiple projected columns to the `SELECT` list.
    #[must_use]
    pub fn columns<C>(mut self, cols: impl IntoIterator<Item = C>) -> Self
    where
        C: Into<ColumnRef>,
    {
        self.columns
            .extend(cols.into_iter().map(|c| SelectProjection::Column {
                column: c.into(),
                alias: None,
            }));
        self
    }

    /// Appends a pre-built validated [`JoinClause`] (for example from [`JoinSpec::inner`]
    /// or [`JoinSpec::left`] followed by `.on(...)`).
    #[must_use]
    pub fn join(mut self, clause: JoinClause) -> Self {
        self.joins.push(clause);
        self
    }

    /// Appends a validated `INNER JOIN <table> [AS <alias>] ON <left_col> = <right_col>` clause.
    #[must_use]
    pub fn inner_join(
        mut self,
        table: Identifier,
        alias: Option<Identifier>,
        left_col: impl Into<ColumnRef>,
        right_col: impl Into<ColumnRef>,
    ) -> Self {
        self.joins.push(JoinClause {
            kind: JoinType::Inner,
            table,
            alias,
            left_col: left_col.into(),
            right_col: right_col.into(),
        });
        self
    }

    /// Appends a validated `LEFT JOIN <table> [AS <alias>] ON <left_col> = <right_col>` clause.
    #[must_use]
    pub fn left_join(
        mut self,
        table: Identifier,
        alias: Option<Identifier>,
        left_col: impl Into<ColumnRef>,
        right_col: impl Into<ColumnRef>,
    ) -> Self {
        self.joins.push(JoinClause {
            kind: JoinType::Left,
            table,
            alias,
            left_col: left_col.into(),
            right_col: right_col.into(),
        });
        self
    }

    /// Adds a `column = <param>` predicate.
    #[must_use]
    pub fn where_eq(mut self, col: impl Into<ColumnRef>, value: impl Into<ParamValue>) -> Self {
        self.predicates
            .push(WherePredicate::Eq(col.into(), value.into()));
        self
    }

    /// Adds a `column <> <param>` predicate.
    #[must_use]
    pub fn where_ne(mut self, col: impl Into<ColumnRef>, value: impl Into<ParamValue>) -> Self {
        self.predicates
            .push(WherePredicate::Ne(col.into(), value.into()));
        self
    }

    /// Adds a `column > <param>` predicate.
    #[must_use]
    pub fn where_gt(mut self, col: impl Into<ColumnRef>, value: impl Into<ParamValue>) -> Self {
        self.predicates
            .push(WherePredicate::Gt(col.into(), value.into()));
        self
    }

    /// Adds a `column >= <param>` predicate.
    #[must_use]
    pub fn where_gte(mut self, col: impl Into<ColumnRef>, value: impl Into<ParamValue>) -> Self {
        self.predicates
            .push(WherePredicate::Gte(col.into(), value.into()));
        self
    }

    /// Adds a `column < <param>` predicate.
    #[must_use]
    pub fn where_lt(mut self, col: impl Into<ColumnRef>, value: impl Into<ParamValue>) -> Self {
        self.predicates
            .push(WherePredicate::Lt(col.into(), value.into()));
        self
    }

    /// Adds a `column <= <param>` predicate.
    #[must_use]
    pub fn where_lte(mut self, col: impl Into<ColumnRef>, value: impl Into<ParamValue>) -> Self {
        self.predicates
            .push(WherePredicate::Lte(col.into(), value.into()));
        self
    }

    /// Adds a `column IN (<param1>, <param2>, ...)` predicate with strictly bound parameters.
    ///
    /// **Empty list behavior:** An empty `values` list is rejected deterministically during
    /// [`SelectBuilder::build`] with [`ERR_DATA_INVALID_QUERY`] rather than emitting invalid
    /// `IN ()` SQL.
    #[must_use]
    pub fn where_in(
        mut self,
        col: impl Into<ColumnRef>,
        values: impl IntoIterator<Item = ParamValue>,
    ) -> Self {
        self.predicates
            .push(WherePredicate::In(col.into(), values.into_iter().collect()));
        self
    }

    /// Adds a `column IS NULL` predicate.
    #[must_use]
    pub fn where_is_null(mut self, col: impl Into<ColumnRef>) -> Self {
        self.predicates.push(WherePredicate::IsNull(col.into()));
        self
    }

    /// Adds a `column IS NOT NULL` predicate.
    #[must_use]
    pub fn where_is_not_null(mut self, col: impl Into<ColumnRef>) -> Self {
        self.predicates.push(WherePredicate::IsNotNull(col.into()));
        self
    }

    /// Appends one or more validated columns to the `GROUP BY` clause.
    #[must_use]
    pub fn group_by<C>(mut self, cols: impl IntoIterator<Item = C>) -> Self
    where
        C: Into<ColumnRef>,
    {
        self.group_by.extend(cols.into_iter().map(Into::into));
        self
    }

    /// Appends a single validated column to the `GROUP BY` clause.
    #[must_use]
    pub fn group_by_column(mut self, col: impl Into<ColumnRef>) -> Self {
        self.group_by.push(col.into());
        self
    }

    /// Appends a strictly parameterized `HAVING <expr> <op> <param>` predicate.
    ///
    /// Multiple `having` calls are combined with `AND`.
    #[must_use]
    pub fn having(
        mut self,
        expr: impl Into<HavingExpr>,
        op: ComparisonOp,
        value: impl Into<ParamValue>,
    ) -> Self {
        self.having.push(HavingClause {
            expr: expr.into(),
            op,
            value: value.into(),
        });
        self
    }

    /// Appends an `ORDER BY` term. Can be called multiple times for multi-column sorting.
    #[must_use]
    pub fn order_by(mut self, col: impl Into<ColumnRef>, direction: SortDirection) -> Self {
        self.order_by.push((col.into(), direction));
        self
    }

    /// Appends multiple `(column, SortDirection)` terms to the `ORDER BY` clause.
    #[must_use]
    pub fn order_by_columns<C>(
        mut self,
        terms: impl IntoIterator<Item = (C, SortDirection)>,
    ) -> Self
    where
        C: Into<ColumnRef>,
    {
        self.order_by
            .extend(terms.into_iter().map(|(c, d)| (c.into(), d)));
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
            if !self
                .order_by
                .iter()
                .any(|(col, _)| col.matches_unqualified(&cursor.column))
            {
                self.order_by.push((
                    ColumnRef::unqualified(cursor.column.clone()),
                    cursor.direction,
                ));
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
                .map(|c| c.format_sql(dialect))
                .collect::<Vec<_>>()
                .join(", ")
        };

        let mut sql = format!("SELECT {projection} FROM {}", self.table.quote(dialect));
        if let Some(alias) = &self.table_alias {
            let _ = write!(sql, " AS {}", alias.quote(dialect));
        }

        for join in &self.joins {
            let _ = write!(sql, " {} {}", join.kind.as_sql(), join.table.quote(dialect));
            if let Some(alias) = &join.alias {
                let _ = write!(sql, " AS {}", alias.quote(dialect));
            }
            let _ = write!(
                sql,
                " ON {} = {}",
                join.left_col.quote(dialect),
                join.right_col.quote(dialect)
            );
        }

        let mut params = Vec::new();
        append_where_clause(dialect, self.predicates, &mut sql, &mut params)?;

        if !self.group_by.is_empty() {
            sql.push_str(" GROUP BY ");
            let grouped = self
                .group_by
                .iter()
                .map(|col| col.quote(dialect))
                .collect::<Vec<_>>()
                .join(", ");
            sql.push_str(&grouped);
        }

        if !self.having.is_empty() {
            sql.push_str(" HAVING ");
            for (idx, pred) in self.having.into_iter().enumerate() {
                if idx > 0 {
                    sql.push_str(" AND ");
                }
                params.push(pred.value);
                let ph = dialect.placeholder(params.len());
                let _ = write!(
                    sql,
                    "{} {} {ph}",
                    pred.expr.format_sql(dialect),
                    pred.op.as_sql()
                );
            }
        }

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

        append_select_limit_offset(
            dialect,
            self.limit,
            self.offset,
            self.order_by.is_empty(),
            &mut sql,
            &mut params,
        );

        Ok(BuiltQuery { sql, params })
    }

    pub(crate) const fn table_ref(&self) -> &Identifier {
        &self.table
    }

    pub(crate) const fn table_alias_ref(&self) -> Option<&Identifier> {
        self.table_alias.as_ref()
    }

    pub(crate) fn projection_list(&self) -> &[SelectProjection] {
        &self.columns
    }

    pub(crate) fn join_list(&self) -> &[JoinClause] {
        &self.joins
    }

    pub(crate) fn predicate_list(&self) -> &[WherePredicate] {
        &self.predicates
    }

    pub(crate) fn group_by_list(&self) -> &[ColumnRef] {
        &self.group_by
    }

    pub(crate) fn having_list(&self) -> &[HavingClause] {
        &self.having
    }

    pub(crate) fn order_by_list(&self) -> &[(ColumnRef, SortDirection)] {
        &self.order_by
    }

    pub(crate) fn limit_u64(&self) -> Result<Option<u64>> {
        match self.limit {
            None => Ok(None),
            Some(LimitOffsetValue::Literal(v)) => Ok(Some(v)),
            Some(LimitOffsetValue::Param(v)) => u64::try_from(v).map(Some).map_err(|_| {
                ForgeError::new(
                    ERR_DATA_INVALID_QUERY,
                    "SELECT LIMIT parameter must be non-negative",
                )
            }),
        }
    }

    pub(crate) fn offset_u64(&self) -> Result<Option<u64>> {
        match self.offset {
            None => Ok(None),
            Some(LimitOffsetValue::Literal(v)) => Ok(Some(v)),
            Some(LimitOffsetValue::Param(v)) => u64::try_from(v).map(Some).map_err(|_| {
                ForgeError::new(
                    ERR_DATA_INVALID_QUERY,
                    "SELECT OFFSET parameter must be non-negative",
                )
            }),
        }
    }
}

fn append_select_limit_offset(
    dialect: SqlDialect,
    limit: Option<LimitOffsetValue>,
    offset: Option<LimitOffsetValue>,
    order_by_empty: bool,
    sql: &mut String,
    params: &mut Vec<ParamValue>,
) {
    match dialect {
        SqlDialect::Ansi | SqlDialect::Postgres | SqlDialect::Sqlite => {
            match limit {
                Some(LimitOffsetValue::Literal(val)) => {
                    let _ = write!(sql, " LIMIT {val}");
                }
                Some(LimitOffsetValue::Param(val)) => {
                    params.push(ParamValue::I64(val));
                    let ph = dialect.placeholder(params.len());
                    let _ = write!(sql, " LIMIT {ph}");
                }
                None => {}
            }
            match offset {
                Some(LimitOffsetValue::Literal(val)) => {
                    let _ = write!(sql, " OFFSET {val}");
                }
                Some(LimitOffsetValue::Param(val)) => {
                    params.push(ParamValue::I64(val));
                    let ph = dialect.placeholder(params.len());
                    let _ = write!(sql, " OFFSET {ph}");
                }
                None => {}
            }
        }
        SqlDialect::SqlServer => {
            if limit.is_some() || offset.is_some() {
                if order_by_empty {
                    sql.push_str(" ORDER BY (SELECT NULL)");
                }
                match offset {
                    Some(LimitOffsetValue::Literal(val)) => {
                        let _ = write!(sql, " OFFSET {val} ROWS");
                    }
                    Some(LimitOffsetValue::Param(val)) => {
                        params.push(ParamValue::I64(val));
                        let ph = dialect.placeholder(params.len());
                        let _ = write!(sql, " OFFSET {ph} ROWS");
                    }
                    None => {
                        sql.push_str(" OFFSET 0 ROWS");
                    }
                }
                match limit {
                    Some(LimitOffsetValue::Literal(val)) => {
                        let _ = write!(sql, " FETCH NEXT {val} ROWS ONLY");
                    }
                    Some(LimitOffsetValue::Param(val)) => {
                        params.push(ParamValue::I64(val));
                        let ph = dialect.placeholder(params.len());
                        let _ = write!(sql, " FETCH NEXT {ph} ROWS ONLY");
                    }
                    None => {}
                }
            }
        }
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
    predicates: Vec<WherePredicate>,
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
        self.predicates.push(WherePredicate::Eq(
            ColumnRef::unqualified(col),
            value.into(),
        ));
        self
    }

    /// Adds a `column <> <param>` predicate.
    #[must_use]
    pub fn where_ne(mut self, col: Identifier, value: impl Into<ParamValue>) -> Self {
        self.predicates.push(WherePredicate::Ne(
            ColumnRef::unqualified(col),
            value.into(),
        ));
        self
    }

    /// Adds a `column > <param>` predicate.
    #[must_use]
    pub fn where_gt(mut self, col: Identifier, value: impl Into<ParamValue>) -> Self {
        self.predicates.push(WherePredicate::Gt(
            ColumnRef::unqualified(col),
            value.into(),
        ));
        self
    }

    /// Adds a `column < <param>` predicate.
    #[must_use]
    pub fn where_lt(mut self, col: Identifier, value: impl Into<ParamValue>) -> Self {
        self.predicates.push(WherePredicate::Lt(
            ColumnRef::unqualified(col),
            value.into(),
        ));
        self
    }

    /// Adds a `column IN (<param1>, <param2>, ...)` predicate.
    #[must_use]
    pub fn where_in(
        mut self,
        col: Identifier,
        values: impl IntoIterator<Item = ParamValue>,
    ) -> Self {
        self.predicates.push(WherePredicate::In(
            ColumnRef::unqualified(col),
            values.into_iter().collect(),
        ));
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
    predicates: Vec<WherePredicate>,
}

impl DeleteBuilder {
    /// Adds a `column = <param>` predicate.
    #[must_use]
    pub fn where_eq(mut self, col: Identifier, value: impl Into<ParamValue>) -> Self {
        self.predicates.push(WherePredicate::Eq(
            ColumnRef::unqualified(col),
            value.into(),
        ));
        self
    }

    /// Adds a `column <> <param>` predicate.
    #[must_use]
    pub fn where_ne(mut self, col: Identifier, value: impl Into<ParamValue>) -> Self {
        self.predicates.push(WherePredicate::Ne(
            ColumnRef::unqualified(col),
            value.into(),
        ));
        self
    }

    /// Adds a `column > <param>` predicate.
    #[must_use]
    pub fn where_gt(mut self, col: Identifier, value: impl Into<ParamValue>) -> Self {
        self.predicates.push(WherePredicate::Gt(
            ColumnRef::unqualified(col),
            value.into(),
        ));
        self
    }

    /// Adds a `column < <param>` predicate.
    #[must_use]
    pub fn where_lt(mut self, col: Identifier, value: impl Into<ParamValue>) -> Self {
        self.predicates.push(WherePredicate::Lt(
            ColumnRef::unqualified(col),
            value.into(),
        ));
        self
    }

    /// Adds a `column IN (<param1>, <param2>, ...)` predicate.
    #[must_use]
    pub fn where_in(
        mut self,
        col: Identifier,
        values: impl IntoIterator<Item = ParamValue>,
    ) -> Self {
        self.predicates.push(WherePredicate::In(
            ColumnRef::unqualified(col),
            values.into_iter().collect(),
        ));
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

    #[test]
    fn select_supports_joins_where_in_group_by_having_and_multi_order_by() -> Result<()> {
        let orders = Identifier::new("orders")?;
        let o = Identifier::new("o")?;
        let users = Identifier::new("users")?;
        let u = Identifier::new("u")?;
        let profiles = Identifier::new("profiles")?;
        let p = Identifier::new("p")?;

        let built = QueryBuilder::new(SqlDialect::Postgres)
            .select(orders)
            .from_alias(o.clone())
            .columns([
                ColumnRef::qualified(u.clone(), Identifier::new("region")?),
                ColumnRef::qualified(p.clone(), Identifier::new("tier")?),
            ])
            .inner_join(
                users,
                Some(u.clone()),
                (o.clone(), Identifier::new("user_id")?),
                (u.clone(), Identifier::new("id")?),
            )
            .join(JoinSpec::left(profiles).alias(p.clone()).on(
                (u.clone(), Identifier::new("id")?),
                (p.clone(), Identifier::new("user_id")?),
            ))
            .where_in(
                (o.clone(), Identifier::new("status")?),
                vec![SqlValue::from("paid"), SqlValue::from("shipped")],
            )
            .where_gt((o.clone(), Identifier::new("amount")?), 10_i64)
            .group_by([
                ColumnRef::qualified(u.clone(), Identifier::new("region")?),
                ColumnRef::qualified(p.clone(), Identifier::new("tier")?),
            ])
            .having(
                HavingExpr::sum((o, Identifier::new("amount")?)),
                ComparisonOp::Gte,
                500_i64,
            )
            .having(HavingExpr::count_all(), ComparisonOp::Gt, 2_i64)
            .order_by_columns([
                (
                    ColumnRef::qualified(u, Identifier::new("region")?),
                    SortDirection::Asc,
                ),
                (
                    ColumnRef::qualified(p, Identifier::new("tier")?),
                    SortDirection::Desc,
                ),
            ])
            .limit(20)
            .build()?;

        assert_eq!(
            built.sql,
            "SELECT \"u\".\"region\", \"p\".\"tier\" \
             FROM \"orders\" AS \"o\" \
             INNER JOIN \"users\" AS \"u\" ON \"o\".\"user_id\" = \"u\".\"id\" \
             LEFT JOIN \"profiles\" AS \"p\" ON \"u\".\"id\" = \"p\".\"user_id\" \
             WHERE \"o\".\"status\" IN ($1, $2) AND \"o\".\"amount\" > $3 \
             GROUP BY \"u\".\"region\", \"p\".\"tier\" \
             HAVING SUM(\"o\".\"amount\") >= $4 AND COUNT(*) > $5 \
             ORDER BY \"u\".\"region\" ASC, \"p\".\"tier\" DESC LIMIT 20"
        );
        assert_eq!(
            built.params,
            vec![
                ParamValue::from("paid"),
                ParamValue::from("shipped"),
                ParamValue::I64(10),
                ParamValue::I64(500),
                ParamValue::I64(2),
            ]
        );
        Ok(())
    }

    #[test]
    fn joins_group_by_having_and_where_in_quote_correctly_across_sql_server_and_sqlite()
    -> Result<()> {
        let mssql = QueryBuilder::new(SqlDialect::SqlServer)
            .select(Identifier::new("invoices")?)
            .column(ColumnRef::qualified(
                Identifier::new("invoices")?,
                Identifier::new("tenant_id")?,
            ))
            .left_join(
                Identifier::new("tenants")?,
                None,
                (Identifier::new("invoices")?, Identifier::new("tenant_id")?),
                (Identifier::new("tenants")?, Identifier::new("id")?),
            )
            .where_in(
                Identifier::new("currency")?,
                vec![SqlValue::from("USD"), SqlValue::from("EUR")],
            )
            .group_by_column(ColumnRef::qualified(
                Identifier::new("invoices")?,
                Identifier::new("tenant_id")?,
            ))
            .having(
                HavingExpr::count(Identifier::new("id")?),
                ComparisonOp::Lte,
                100_i64,
            )
            .order_by(Identifier::new("tenant_id")?, SortDirection::Asc)
            .order_by(Identifier::new("id")?, SortDirection::Desc)
            .build()?;

        assert_eq!(
            mssql.sql,
            "SELECT [invoices].[tenant_id] FROM [invoices] \
             LEFT JOIN [tenants] ON [invoices].[tenant_id] = [tenants].[id] \
             WHERE [currency] IN (@p1, @p2) \
             GROUP BY [invoices].[tenant_id] \
             HAVING COUNT([id]) <= @p3 \
             ORDER BY [tenant_id] ASC, [id] DESC"
        );
        assert_eq!(
            mssql.params,
            vec![
                ParamValue::from("USD"),
                ParamValue::from("EUR"),
                ParamValue::I64(100),
            ]
        );

        let sqlite = QueryBuilder::new(SqlDialect::Sqlite)
            .select(Identifier::new("events")?)
            .where_in(
                Identifier::new("kind")?,
                vec![SqlValue::from("click"), SqlValue::from("view")],
            )
            .group_by([Identifier::new("kind")?])
            .having(Identifier::new("kind")?, ComparisonOp::Ne, "bot")
            .build()?;

        assert_eq!(
            sqlite.sql,
            "SELECT * FROM \"events\" WHERE \"kind\" IN (?, ?) GROUP BY \"kind\" HAVING \"kind\" <> ?"
        );
        assert_eq!(
            sqlite.params,
            vec![
                ParamValue::from("click"),
                ParamValue::from("view"),
                ParamValue::from("bot"),
            ]
        );
        Ok(())
    }
}
