//! Safe, pure-Rust recursive-descent SQL-subset lexer, parser, and executor
//! running directly on [`EmbeddedDatabase`] and [`EmbeddedTx`].
//!
//! All external values are bound strictly via positional `$1..$n` parameters
//! (`&[SqlValue]`) so SQL injection via string concatenation is structurally
//! impossible. Enforces strict [`SqlParserLimits`] (`max_sql_bytes`,
//! `max_expr_depth`) against parser `DoS` and rejects multi-statement smuggling
//! (`; DROP TABLE ...`) with line/column [`SqlParseError`] diagnostics.
//!
//! # Supported SQL Subset
//!
//! - `CREATE TABLE [IF NOT EXISTS] <name> (<col> <INT|TEXT|BOOL|FLOAT|BLOB> [PRIMARY KEY] [NOT NULL] [UNIQUE], ...)`
//! - `INSERT INTO <table> [(<cols>)] VALUES ($1, $2, ...)[, (...)] [ON CONFLICT [(<cols>)] DO NOTHING | ON CONFLICT (<cols>) DO UPDATE SET <col> = <val|EXCLUDED.col>, ...]`
//! - `SELECT <cols|aggregates|*> FROM <table> [[AS] <alias>] [(INNER|LEFT [OUTER]) JOIN <t> [[AS] <a>] ON <l> = <r>, ...] [WHERE <expr>] [GROUP BY <col>, ...] [HAVING <agg_expr> <op> <val> [AND ...]] [ORDER BY <col> [ASC|DESC], ...] [LIMIT <n>] [OFFSET <n>]`
//! - `UPDATE <table> SET <col> = <val>, ... [WHERE <expr>]`
//! - `DELETE FROM <table> [WHERE <expr>]`
//! - `EXPLAIN SELECT ...` returning [`QueryExplainPlan`] (proving B-Tree index seeks and join probes fire through the SQL frontend)

use core::cmp::Ordering;
use core::fmt;

use forge_foundation::{ForgeError, Result};
use serde::{Deserialize, Serialize};

use crate::ddl::{ColumnDef as DdlColumnDef, ColumnType as DdlColumnType};
use crate::embedded::{
    ConflictTarget, CreateTableSpec, DbState, QueryExplainPlan, QueryPlan, SqlRowResolver,
    UpsertOutcome, WalOp, compare_sql,
};
use crate::identifier::Identifier;
use crate::query::{
    AggregateFunction, ColumnRef, ComparisonOp, HavingClause, HavingExpr, JoinClause, JoinType,
    ParamValue, SelectProjection, SortDirection, SqlValue, WherePredicate,
};
use crate::store::Row;
use crate::{
    ERR_DATA_INVALID_QUERY, ERR_DATA_SCHEMA_VIOLATION, ERR_DATA_SQL_PARSE, ERR_DATA_TABLE_NOT_FOUND,
};

/// Default maximum SQL input length in bytes (`64 KiB`).
pub const DEFAULT_MAX_SQL_BYTES: usize = 64 * 1024;

/// Default maximum recursive expression nesting depth (`64`).
pub const DEFAULT_MAX_EXPR_DEPTH: usize = 64;

/// Hard defensive limits enforced by the SQL lexer and recursive-descent parser.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SqlParserLimits {
    /// Maximum permitted SQL text length in bytes.
    pub max_sql_bytes: usize,
    /// Maximum permitted expression nesting depth (parentheses / boolean chains).
    pub max_expr_depth: usize,
}

impl SqlParserLimits {
    /// Creates [`SqlParserLimits`] with default bounds (`64 KiB`, depth `64`).
    pub const fn new() -> Self {
        Self {
            max_sql_bytes: DEFAULT_MAX_SQL_BYTES,
            max_expr_depth: DEFAULT_MAX_EXPR_DEPTH,
        }
    }

    /// Overrides the maximum SQL input byte length.
    #[must_use]
    pub const fn with_max_sql_bytes(mut self, max_sql_bytes: usize) -> Self {
        self.max_sql_bytes = max_sql_bytes;
        self
    }

    /// Overrides the maximum recursive expression depth.
    #[must_use]
    pub const fn with_max_expr_depth(mut self, max_expr_depth: usize) -> Self {
        self.max_expr_depth = max_expr_depth;
        self
    }
}

impl Default for SqlParserLimits {
    fn default() -> Self {
        Self::new()
    }
}

/// Structured SQL lexing/parsing diagnostic with 1-based line and column offsets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SqlParseError {
    /// Human-readable error message.
    pub message: String,
    /// 1-based line number where the error occurred.
    pub line: usize,
    /// 1-based column number (UTF-8 char offset within the line) where the error occurred.
    pub column: usize,
    /// 0-based byte offset into the input SQL string.
    pub byte_offset: usize,
}

impl SqlParseError {
    /// Creates a new [`SqlParseError`].
    pub fn new(message: impl Into<String>, line: usize, column: usize, byte_offset: usize) -> Self {
        Self {
            message: message.into(),
            line,
            column,
            byte_offset,
        }
    }
}

impl fmt::Display for SqlParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "SQL parse error at line {}, column {}: {}",
            self.line, self.column, self.message
        )
    }
}

impl std::error::Error for SqlParseError {}

impl From<SqlParseError> for ForgeError {
    fn from(err: SqlParseError) -> Self {
        Self::new(ERR_DATA_SQL_PARSE, err.to_string())
            .with_context(format!("line={},col={}", err.line, err.column))
    }
}

/// A value expression inside `INSERT VALUES`, `UPDATE SET`, or `WHERE` comparisons.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum SqlValueExpr {
    /// 1-based positional parameter placeholder (`$1`, `$2`, ...).
    Param(usize),
    /// Constant SQL literal (`NULL`, boolean, integer, float, string, or hex blob).
    Literal(SqlValue),
}

impl SqlValueExpr {
    /// Resolves this expression against bound positional `params`.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_INVALID_QUERY`] if a positional parameter `$n` is out of bounds.
    pub fn resolve(&self, params: &[SqlValue]) -> Result<SqlValue> {
        match self {
            Self::Param(idx) => {
                if *idx == 0 || *idx > params.len() {
                    return Err(ForgeError::new(
                        ERR_DATA_INVALID_QUERY,
                        format!(
                            "missing bound SQL parameter ${idx} (provided {} parameter(s))",
                            params.len()
                        ),
                    )
                    .with_context(format!("${idx}")));
                }
                Ok(params[*idx - 1].clone())
            }
            Self::Literal(val) => Ok(val.clone()),
        }
    }
}

/// Limit or offset count specified either as a non-negative integer literal or `$n` parameter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SqlCountExpr {
    /// Non-negative integer literal.
    Literal(u64),
    /// 1-based positional parameter placeholder (`$n`).
    Param(usize),
}

impl SqlCountExpr {
    fn resolve(self, label: &str, params: &[SqlValue]) -> Result<u64> {
        match self {
            Self::Literal(n) => Ok(n),
            Self::Param(idx) => {
                let val = SqlValueExpr::Param(idx).resolve(params)?;
                match val {
                    ParamValue::I64(n) if n >= 0 => Ok(u64::try_from(n).unwrap_or(0)),
                    ParamValue::I64(n) => Err(ForgeError::new(
                        ERR_DATA_INVALID_QUERY,
                        format!("{label} parameter ${idx} must be non-negative, got {n}"),
                    )),
                    _ => Err(ForgeError::new(
                        ERR_DATA_INVALID_QUERY,
                        format!("{label} parameter ${idx} must be an integer"),
                    )),
                }
            }
        }
    }
}

/// Parsed boolean predicate expression in a `WHERE` clause.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum SqlExpr {
    /// Binary comparison (`col <op> val`).
    Compare {
        /// Target column reference.
        column: ColumnRef,
        /// Comparison operator (`=`, `!=`/`<>`, `<`, `<=`, `>`, `>=`).
        op: ComparisonOp,
        /// Right-hand bound parameter or constant literal.
        value: SqlValueExpr,
    },
    /// `<col> IS NULL`.
    IsNull(ColumnRef),
    /// `<col> IS NOT NULL`.
    IsNotNull(ColumnRef),
    /// `<col> IN (<val1>, <val2>, ...)`.
    InList {
        /// Target column reference.
        column: ColumnRef,
        /// Non-empty list of bound parameters or constant literals.
        values: Vec<SqlValueExpr>,
    },
    /// Logical conjunction (`left AND right`).
    And(Box<Self>, Box<Self>),
    /// Logical disjunction (`left OR right`).
    Or(Box<Self>, Box<Self>),
}

/// Value expression on the right-hand side of `ON CONFLICT ... DO UPDATE SET <col> = <val>`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum SqlUpsertValue {
    /// Bound positional parameter (`$1..$n`) or constant SQL literal.
    Expr(SqlValueExpr),
    /// Reference to the conflicting incoming row's value (`EXCLUDED.<col>`).
    Excluded(Identifier),
}

/// Resolution action for an `INSERT ... ON CONFLICT` clause.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum SqlConflictAction {
    /// `DO NOTHING`: leave the existing conflicting row untouched.
    DoNothing,
    /// `DO UPDATE SET <col> = <val>, ...`: update listed columns on the conflicting row.
    DoUpdate(Vec<(Identifier, SqlUpsertValue)>),
}

/// Parsed `ON CONFLICT [(<cols>)] DO NOTHING | DO UPDATE SET ...` clause.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SqlOnConflictClause {
    /// Target conflict columns (`empty` defaults to `PRIMARY KEY` for `DO NOTHING`).
    pub target_columns: Vec<Identifier>,
    /// Conflict resolution action.
    pub action: SqlConflictAction,
}

/// Parsed `HAVING` predicate term (`<agg_or_col> <op> <val>`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SqlHavingClause {
    /// Left-hand aggregate or column expression (`COUNT(*)`, `SUM(col)`, etc.).
    pub expr: HavingExpr,
    /// Comparison operator.
    pub op: ComparisonOp,
    /// Right-hand bound parameter or constant literal.
    pub value: SqlValueExpr,
}

/// Parsed `INSERT INTO` statement with optional `ON CONFLICT` upsert handling.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SqlInsertStmt {
    /// Target table identifier.
    pub table: Identifier,
    /// Optional explicit column list; when empty, values bind positionally to table columns.
    pub columns: Vec<Identifier>,
    /// One or more value rows (`VALUES (...), (...)`).
    pub rows: Vec<Vec<SqlValueExpr>>,
    /// Optional `ON CONFLICT` upsert specification.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub on_conflict: Option<SqlOnConflictClause>,
}

/// Parsed `SELECT` statement supporting `JOIN`, aggregates, `GROUP BY`, and `HAVING`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SqlSelectStmt {
    /// Target table identifier.
    pub table: Identifier,
    /// Optional table alias (`FROM <table> [AS] <alias>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub table_alias: Option<Identifier>,
    /// Projected columns and aggregate expressions (`empty` represents `SELECT *`).
    pub projections: Vec<SelectProjection>,
    /// Ordered `INNER JOIN` and `LEFT JOIN` clauses.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub joins: Vec<JoinClause>,
    /// Optional `WHERE` filter expression.
    pub where_clause: Option<SqlExpr>,
    /// `GROUP BY` column references.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub group_by: Vec<ColumnRef>,
    /// Compound `AND` `HAVING` predicates.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub having: Vec<SqlHavingClause>,
    /// Ordered `ORDER BY` sort keys.
    pub order_by: Vec<(ColumnRef, SortDirection)>,
    /// Optional `LIMIT` clause.
    pub limit: Option<SqlCountExpr>,
    /// Optional `OFFSET` clause.
    pub offset: Option<SqlCountExpr>,
}

/// Parsed `UPDATE` statement.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SqlUpdateStmt {
    /// Target table identifier.
    pub table: Identifier,
    /// Non-empty `SET col = val` assignments.
    pub assignments: Vec<(Identifier, SqlValueExpr)>,
    /// Optional `WHERE` filter expression.
    pub where_clause: Option<SqlExpr>,
}

/// Parsed `DELETE FROM` statement.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SqlDeleteStmt {
    /// Target table identifier.
    pub table: Identifier,
    /// Optional `WHERE` filter expression.
    pub where_clause: Option<SqlExpr>,
}

/// Top-level AST produced by [`parse_sql`] and [`parse_sql_with_limits`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum SqlStatement {
    /// `CREATE TABLE [IF NOT EXISTS] ...`
    CreateTable(CreateTableSpec),
    /// `INSERT INTO ... VALUES ...`
    Insert(SqlInsertStmt),
    /// `SELECT ... FROM ...`
    Select(SqlSelectStmt),
    /// `UPDATE ... SET ...`
    Update(SqlUpdateStmt),
    /// `DELETE FROM ...`
    Delete(SqlDeleteStmt),
    /// `EXPLAIN SELECT ...`
    ExplainSelect(SqlSelectStmt),
}

/// Execution output returned by [`crate::EmbeddedDatabase::execute_sql`] and
/// [`crate::EmbeddedTx::execute_sql`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum SqlExecResult {
    /// Number of rows inserted, updated, or deleted (`0` for `CREATE TABLE`).
    AffectedRows(usize),
    /// Result rows returned by a `SELECT` query.
    Rows(Vec<Row>),
    /// Structured query planner output returned by `EXPLAIN SELECT`.
    Explain(Box<QueryExplainPlan>),
}

impl SqlExecResult {
    /// Returns the affected row count if this outcome is [`Self::AffectedRows`].
    pub const fn affected_rows(&self) -> Option<usize> {
        match self {
            Self::AffectedRows(n) => Some(*n),
            Self::Rows(_) | Self::Explain(_) => None,
        }
    }

    /// Returns the borrowed row slice if this outcome is [`Self::Rows`].
    pub fn rows(&self) -> Option<&[Row]> {
        match self {
            Self::Rows(rows) => Some(rows),
            Self::AffectedRows(_) | Self::Explain(_) => None,
        }
    }

    /// Consumes this outcome and extracts [`Self::Rows`], or returns [`ERR_DATA_INVALID_QUERY`].
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_INVALID_QUERY`] if the executed statement was not a `SELECT`.
    pub fn into_rows(self) -> Result<Vec<Row>> {
        match self {
            Self::Rows(rows) => Ok(rows),
            Self::AffectedRows(_) | Self::Explain(_) => Err(ForgeError::new(
                ERR_DATA_INVALID_QUERY,
                "SQL statement did not return query rows",
            )),
        }
    }

    /// Returns the borrowed [`QueryExplainPlan`] if this outcome is [`Self::Explain`].
    pub fn explain(&self) -> Option<&QueryExplainPlan> {
        match self {
            Self::Explain(plan) => Some(plan.as_ref()),
            Self::AffectedRows(_) | Self::Rows(_) => None,
        }
    }

    /// Consumes this outcome and extracts [`Self::Explain`], or returns [`ERR_DATA_INVALID_QUERY`].
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_INVALID_QUERY`] if the executed statement was not `EXPLAIN SELECT`.
    pub fn into_explain(self) -> Result<QueryExplainPlan> {
        match self {
            Self::Explain(plan) => Ok(*plan),
            Self::AffectedRows(_) | Self::Rows(_) => Err(ForgeError::new(
                ERR_DATA_INVALID_QUERY,
                "SQL statement did not return an EXPLAIN plan",
            )),
        }
    }
}

/// Parses a single SQL-subset statement using [`SqlParserLimits::default`].
///
/// # Errors
///
/// Returns a [`SqlParseError`] with 1-based line/column coordinates on lexical
/// errors, syntax errors, limit violations, or multi-statement smuggling.
pub fn parse_sql(sql: &str) -> core::result::Result<SqlStatement, SqlParseError> {
    parse_sql_with_limits(sql, SqlParserLimits::default())
}

/// Parses a single SQL-subset statement enforcing explicit [`SqlParserLimits`].
///
/// # Errors
///
/// Returns a [`SqlParseError`] with 1-based line/column coordinates on lexical
/// errors, syntax errors, `max_sql_bytes` / `max_expr_depth` violations, or
/// multi-statement smuggling.
pub fn parse_sql_with_limits(
    sql: &str,
    limits: SqlParserLimits,
) -> core::result::Result<SqlStatement, SqlParseError> {
    if limits.max_sql_bytes == 0 || limits.max_expr_depth == 0 {
        return Err(SqlParseError::new(
            "SQL parser limits (max_sql_bytes and max_expr_depth) must be greater than zero",
            1,
            1,
            0,
        ));
    }
    if sql.len() > limits.max_sql_bytes {
        return Err(SqlParseError::new(
            format!(
                "SQL input length ({} bytes) exceeds max_sql_bytes limit ({})",
                sql.len(),
                limits.max_sql_bytes
            ),
            1,
            1,
            0,
        ));
    }

    let tokens = tokenize(sql)?;
    let mut parser = Parser::new(tokens, limits.max_expr_depth);
    parser.parse_single_statement()
}

// ============================================================================
// Lexer
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Span {
    line: usize,
    column: usize,
    byte_offset: usize,
}

#[derive(Debug, Clone, PartialEq)]
enum TokenKind {
    Ident(String),
    Param(usize),
    IntLit(i64),
    FloatLit(f64),
    StringLit(String),
    BlobLit(Vec<u8>),
    LParen,
    RParen,
    Comma,
    Semicolon,
    Dot,
    Star,
    Eq,
    Ne,
    Lt,
    Lte,
    Gt,
    Gte,
    Eof,
}

#[derive(Debug, Clone)]
struct Token {
    kind: TokenKind,
    span: Span,
}

struct Lexer<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
    line: usize,
    col: usize,
}

impl<'a> Lexer<'a> {
    const fn new(src: &'a str) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            pos: 0,
            line: 1,
            col: 1,
        }
    }

    const fn span(&self) -> Span {
        Span {
            line: self.line,
            column: self.col,
            byte_offset: self.pos,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn peek_next(&self) -> Option<u8> {
        self.bytes.get(self.pos + 1).copied()
    }

    fn advance_ascii(&mut self) -> Option<u8> {
        let b = self.peek()?;
        self.pos += 1;
        if b == b'\n' {
            self.line += 1;
            self.col = 1;
        } else {
            self.col += 1;
        }
        Some(b)
    }

    fn err_at(span: Span, msg: impl Into<String>) -> SqlParseError {
        SqlParseError::new(msg, span.line, span.column, span.byte_offset)
    }

    fn skip_whitespace(&mut self) {
        while let Some(b) = self.peek() {
            if b.is_ascii_whitespace() {
                let _ = self.advance_ascii();
            } else {
                break;
            }
        }
    }

    fn next_token(&mut self) -> core::result::Result<Token, SqlParseError> {
        self.skip_whitespace();
        let span = self.span();
        let Some(b) = self.peek() else {
            return Ok(Token {
                kind: TokenKind::Eof,
                span,
            });
        };

        if b == 0 {
            return Err(Self::err_at(span, "NUL byte is not permitted in SQL input"));
        }

        // Reject SQL comment syntax to prevent comment-truncation smuggling.
        if b == b'-' && self.peek_next() == Some(b'-') {
            return Err(Self::err_at(
                span,
                "SQL line comments ('--') are not permitted",
            ));
        }
        if b == b'/' && self.peek_next() == Some(b'*') {
            return Err(Self::err_at(
                span,
                "SQL block comments ('/* ... */') are not permitted",
            ));
        }

        if let Some(kind) = self.lex_single_char_punctuation(b) {
            return Ok(Token { kind, span });
        }

        match b {
            b'!' | b'<' | b'>' => self.lex_comparison_op(b, span),
            b'$' => self.lex_param(span),
            b'\'' => self.lex_string(span),
            b'"' => self.lex_quoted_ident(span),
            b'x' | b'X' if self.peek_next() == Some(b'\'') => self.lex_blob(span),
            b'-' if self.peek_next().is_some_and(|n| n.is_ascii_digit()) => self.lex_number(span),
            b'0'..=b'9' => self.lex_number(span),
            b'A'..=b'Z' | b'a'..=b'z' | b'_' => Ok(self.lex_ident(span)),
            _ => {
                let ch = self.src[self.pos..].chars().next().unwrap_or('?');
                Err(Self::err_at(
                    span,
                    format!("unexpected character '{ch}' in SQL input"),
                ))
            }
        }
    }

    fn lex_single_char_punctuation(&mut self, b: u8) -> Option<TokenKind> {
        let kind = match b {
            b'(' => TokenKind::LParen,
            b')' => TokenKind::RParen,
            b',' => TokenKind::Comma,
            b';' => TokenKind::Semicolon,
            b'.' => TokenKind::Dot,
            b'*' => TokenKind::Star,
            b'=' => TokenKind::Eq,
            _ => return None,
        };
        let _ = self.advance_ascii();
        Some(kind)
    }

    fn lex_comparison_op(
        &mut self,
        b: u8,
        span: Span,
    ) -> core::result::Result<Token, SqlParseError> {
        match b {
            b'!' => {
                if self.peek_next() == Some(b'=') {
                    let _ = self.advance_ascii();
                    let _ = self.advance_ascii();
                    Ok(Token {
                        kind: TokenKind::Ne,
                        span,
                    })
                } else {
                    Err(Self::err_at(
                        span,
                        "unexpected character '!'; expected '!='",
                    ))
                }
            }
            b'<' => {
                let _ = self.advance_ascii();
                let kind = match self.peek() {
                    Some(b'=') => {
                        let _ = self.advance_ascii();
                        TokenKind::Lte
                    }
                    Some(b'>') => {
                        let _ = self.advance_ascii();
                        TokenKind::Ne
                    }
                    _ => TokenKind::Lt,
                };
                Ok(Token { kind, span })
            }
            _ => {
                let _ = self.advance_ascii();
                let kind = if self.peek() == Some(b'=') {
                    let _ = self.advance_ascii();
                    TokenKind::Gte
                } else {
                    TokenKind::Gt
                };
                Ok(Token { kind, span })
            }
        }
    }

    fn lex_param(&mut self, span: Span) -> core::result::Result<Token, SqlParseError> {
        let _ = self.advance_ascii(); // consume '$'
        let start = self.pos;
        while self.peek().is_some_and(|b| b.is_ascii_digit()) {
            let _ = self.advance_ascii();
        }
        if self.pos == start {
            return Err(Self::err_at(
                span,
                "expected 1-based parameter index after '$' (for example $1)",
            ));
        }
        let digits = &self.src[start..self.pos];
        let idx = digits.parse::<usize>().map_err(|_| {
            Self::err_at(
                span,
                format!("parameter placeholder '${digits}' is out of range"),
            )
        })?;
        if idx == 0 {
            return Err(Self::err_at(
                span,
                "positional SQL parameters are 1-based; '$0' is not allowed",
            ));
        }
        Ok(Token {
            kind: TokenKind::Param(idx),
            span,
        })
    }

    fn lex_string(&mut self, span: Span) -> core::result::Result<Token, SqlParseError> {
        let _ = self.advance_ascii(); // opening '\''
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let ch = self.src[self.pos..]
                .chars()
                .next()
                .ok_or_else(|| Self::err_at(span, "unterminated string literal"))?;
            if ch == '\0' {
                return Err(Self::err_at(
                    self.span(),
                    "NUL byte is not permitted in string literal",
                ));
            }
            self.pos += ch.len_utf8();
            if ch == '\n' {
                self.line += 1;
                self.col = 1;
            } else {
                self.col += 1;
            }
            if ch == '\'' {
                if self.peek() == Some(b'\'') {
                    let _ = self.advance_ascii();
                    out.push('\'');
                } else {
                    return Ok(Token {
                        kind: TokenKind::StringLit(out),
                        span,
                    });
                }
            } else {
                out.push(ch);
            }
        }
        Err(Self::err_at(span, "unterminated string literal"))
    }

    fn lex_blob(&mut self, span: Span) -> core::result::Result<Token, SqlParseError> {
        let _ = self.advance_ascii(); // 'x'/'X'
        let _ = self.advance_ascii(); // '\''
        let start = self.pos;
        while let Some(b) = self.peek() {
            if b == b'\'' {
                let hex = &self.src[start..self.pos];
                let _ = self.advance_ascii();
                let bytes = decode_hex_blob(hex).map_err(|msg| Self::err_at(span, msg))?;
                return Ok(Token {
                    kind: TokenKind::BlobLit(bytes),
                    span,
                });
            }
            if !b.is_ascii_hexdigit() {
                return Err(Self::err_at(
                    self.span(),
                    "BLOB literal must contain only ASCII hexadecimal digits",
                ));
            }
            let _ = self.advance_ascii();
        }
        Err(Self::err_at(span, "unterminated hex BLOB literal"))
    }

    fn lex_quoted_ident(&mut self, span: Span) -> core::result::Result<Token, SqlParseError> {
        let _ = self.advance_ascii(); // opening '"'
        let start = self.pos;
        while let Some(b) = self.peek() {
            if b == b'"' {
                let raw = &self.src[start..self.pos];
                let _ = self.advance_ascii();
                if Identifier::new(raw).is_err() {
                    return Err(Self::err_at(
                        span,
                        format!("invalid quoted SQL identifier '{raw}'"),
                    ));
                }
                return Ok(Token {
                    kind: TokenKind::Ident(raw.to_owned()),
                    span,
                });
            }
            if b == b'\n' || b == b'\r' || b == 0 {
                return Err(Self::err_at(
                    self.span(),
                    "invalid character inside quoted identifier",
                ));
            }
            let _ = self.advance_ascii();
        }
        Err(Self::err_at(span, "unterminated double-quoted identifier"))
    }

    fn lex_number(&mut self, span: Span) -> core::result::Result<Token, SqlParseError> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            let _ = self.advance_ascii();
        }
        while self.peek().is_some_and(|b| b.is_ascii_digit()) {
            let _ = self.advance_ascii();
        }
        let mut is_float = false;
        if self.peek() == Some(b'.') && self.peek_next().is_some_and(|b| b.is_ascii_digit()) {
            is_float = true;
            let _ = self.advance_ascii();
            while self.peek().is_some_and(|b| b.is_ascii_digit()) {
                let _ = self.advance_ascii();
            }
        }
        let raw = &self.src[start..self.pos];
        if is_float {
            let val = raw.parse::<f64>().map_err(|_| {
                Self::err_at(span, format!("invalid floating-point literal '{raw}'"))
            })?;
            if !val.is_finite() {
                return Err(Self::err_at(
                    span,
                    format!("floating-point literal '{raw}' must be finite"),
                ));
            }
            Ok(Token {
                kind: TokenKind::FloatLit(val),
                span,
            })
        } else {
            let val = raw.parse::<i64>().map_err(|_| {
                Self::err_at(span, format!("invalid 64-bit integer literal '{raw}'"))
            })?;
            Ok(Token {
                kind: TokenKind::IntLit(val),
                span,
            })
        }
    }

    fn lex_ident(&mut self, span: Span) -> Token {
        let start = self.pos;
        while self
            .peek()
            .is_some_and(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            let _ = self.advance_ascii();
        }
        let raw = &self.src[start..self.pos];
        Token {
            kind: TokenKind::Ident(raw.to_owned()),
            span,
        }
    }
}

fn decode_hex_blob(hex: &str) -> core::result::Result<Vec<u8>, String> {
    if !hex.len().is_multiple_of(2) {
        return Err(String::from(
            "hex BLOB literal must contain an even number of hex digits",
        ));
    }
    let bytes = hex.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let mut i = 0;
    while i < bytes.len() {
        let hi = hex_nibble(bytes[i])
            .ok_or_else(|| String::from("invalid hex digit in BLOB literal"))?;
        let lo = hex_nibble(bytes[i + 1])
            .ok_or_else(|| String::from("invalid hex digit in BLOB literal"))?;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Ok(out)
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn tokenize(sql: &str) -> core::result::Result<Vec<Token>, SqlParseError> {
    let mut lexer = Lexer::new(sql);
    let mut tokens = Vec::new();
    loop {
        let tok = lexer.next_token()?;
        let is_eof = matches!(tok.kind, TokenKind::Eof);
        tokens.push(tok);
        if is_eof {
            break;
        }
    }
    Ok(tokens)
}

// ============================================================================
// Recursive-Descent Parser
// ============================================================================

struct Parser {
    tokens: Vec<Token>,
    pos: usize,
    max_expr_depth: usize,
    expr_depth: usize,
}

impl Parser {
    const fn new(tokens: Vec<Token>, max_expr_depth: usize) -> Self {
        Self {
            tokens,
            pos: 0,
            max_expr_depth,
            expr_depth: 0,
        }
    }

    fn current(&self) -> &Token {
        self.tokens
            .get(self.pos)
            .unwrap_or_else(|| &self.tokens[self.tokens.len() - 1])
    }

    fn peek_kind(&self) -> &TokenKind {
        &self.current().kind
    }

    fn peek_next_kind(&self) -> Option<&TokenKind> {
        self.tokens.get(self.pos + 1).map(|t| &t.kind)
    }

    fn advance(&mut self) -> Token {
        let tok = self.current().clone();
        if self.pos + 1 < self.tokens.len() {
            self.pos += 1;
        }
        tok
    }

    fn err_here(&self, msg: impl Into<String>) -> SqlParseError {
        let s = self.current().span;
        SqlParseError::new(msg, s.line, s.column, s.byte_offset)
    }

    fn err_at(span: Span, msg: impl Into<String>) -> SqlParseError {
        SqlParseError::new(msg, span.line, span.column, span.byte_offset)
    }

    fn is_keyword(&self, kw: &str) -> bool {
        matches!(&self.current().kind, TokenKind::Ident(s) if s.eq_ignore_ascii_case(kw))
    }

    fn consume_keyword(&mut self, kw: &str) -> bool {
        if self.is_keyword(kw) {
            let _ = self.advance();
            true
        } else {
            false
        }
    }

    fn expect_keyword(&mut self, kw: &str) -> core::result::Result<(), SqlParseError> {
        if self.consume_keyword(kw) {
            Ok(())
        } else {
            Err(self.err_here(format!("expected keyword '{kw}'")))
        }
    }

    fn expect_token(
        &mut self,
        expected: &TokenKind,
        label: &str,
    ) -> core::result::Result<(), SqlParseError> {
        if self.peek_kind() == expected {
            let _ = self.advance();
            Ok(())
        } else {
            Err(self.err_here(format!("expected {label}")))
        }
    }

    fn expect_ident(&mut self) -> core::result::Result<Identifier, SqlParseError> {
        let tok = self.current().clone();
        match tok.kind {
            TokenKind::Ident(raw) => {
                let _ = self.advance();
                Identifier::new(raw).map_err(|err| Self::err_at(tok.span, err.message()))
            }
            _ => Err(Self::err_at(tok.span, "expected SQL identifier")),
        }
    }

    fn parse_column_ref(&mut self) -> core::result::Result<ColumnRef, SqlParseError> {
        let first = self.expect_ident()?;
        if matches!(self.peek_kind(), TokenKind::Dot) {
            let _ = self.advance();
            let second = self.expect_ident()?;
            Ok(ColumnRef::qualified(first, second))
        } else {
            Ok(ColumnRef::unqualified(first))
        }
    }

    fn parse_single_statement(&mut self) -> core::result::Result<SqlStatement, SqlParseError> {
        if matches!(self.peek_kind(), TokenKind::Eof) {
            return Err(self.err_here("empty SQL statement"));
        }

        let stmt = if self.is_keyword("CREATE") {
            self.parse_create_table()?
        } else if self.is_keyword("INSERT") {
            self.parse_insert()?
        } else if self.is_keyword("SELECT") {
            SqlStatement::Select(self.parse_select()?)
        } else if self.is_keyword("UPDATE") {
            self.parse_update()?
        } else if self.is_keyword("DELETE") {
            self.parse_delete()?
        } else if self.is_keyword("EXPLAIN") {
            let _ = self.advance();
            SqlStatement::ExplainSelect(self.parse_select()?)
        } else {
            return Err(self.err_here(
                "unsupported SQL statement; expected CREATE TABLE, INSERT, SELECT, UPDATE, DELETE, or EXPLAIN SELECT",
            ));
        };

        // Allow at most one optional trailing semicolon; reject any trailing tokens / multi-statement smuggling.
        if matches!(self.peek_kind(), TokenKind::Semicolon) {
            let semi_span = self.current().span;
            let _ = self.advance();
            if !matches!(self.peek_kind(), TokenKind::Eof) {
                return Err(Self::err_at(
                    semi_span,
                    "multi-statement SQL is not permitted (unexpected token after ';')",
                ));
            }
        } else if !matches!(self.peek_kind(), TokenKind::Eof) {
            return Err(self.err_here("unexpected trailing token at end of SQL statement"));
        }

        Ok(stmt)
    }

    fn parse_create_table(&mut self) -> core::result::Result<SqlStatement, SqlParseError> {
        let start_span = self.current().span;
        self.expect_keyword("CREATE")?;
        self.expect_keyword("TABLE")?;

        let if_not_exists = if self.consume_keyword("IF") {
            self.expect_keyword("NOT")?;
            self.expect_keyword("EXISTS")?;
            true
        } else {
            false
        };

        let table = self.expect_ident()?;
        self.expect_token(&TokenKind::LParen, "'('")?;

        let mut columns = Vec::new();
        let mut table_pk: Vec<Identifier> = Vec::new();

        loop {
            if self.consume_keyword("PRIMARY") {
                self.expect_keyword("KEY")?;
                self.expect_token(&TokenKind::LParen, "'('")?;
                loop {
                    table_pk.push(self.expect_ident()?);
                    if matches!(self.peek_kind(), TokenKind::Comma) {
                        let _ = self.advance();
                    } else {
                        break;
                    }
                }
                self.expect_token(&TokenKind::RParen, "')'")?;
            } else {
                let col_def = self.parse_column_def()?;
                columns.push(col_def);
            }

            if matches!(self.peek_kind(), TokenKind::Comma) {
                let _ = self.advance();
                if matches!(self.peek_kind(), TokenKind::RParen) {
                    return Err(
                        self.err_here("unexpected trailing comma in CREATE TABLE column list")
                    );
                }
            } else {
                break;
            }
        }

        self.expect_token(&TokenKind::RParen, "')'")?;

        let mut spec = CreateTableSpec::new(table, columns)
            .map_err(|err| Self::err_at(start_span, err.message()))?;
        if if_not_exists {
            spec = spec.if_not_exists();
        }
        if !table_pk.is_empty() {
            spec = spec
                .primary_key(table_pk)
                .map_err(|err| Self::err_at(start_span, err.message()))?;
        }
        Ok(SqlStatement::CreateTable(spec))
    }

    fn parse_column_def(&mut self) -> core::result::Result<DdlColumnDef, SqlParseError> {
        let col_span = self.current().span;
        let name = self.expect_ident()?;
        let col_type = self.parse_column_type()?;

        // SQL default: nullable unless NOT NULL or PRIMARY KEY is specified.
        let mut def = DdlColumnDef::new(name, col_type)
            .map_err(|err| Self::err_at(col_span, err.message()))?
            .nullable();

        loop {
            if self.consume_keyword("PRIMARY") {
                self.expect_keyword("KEY")?;
                def = def.primary_key();
            } else if self.consume_keyword("NOT") {
                self.expect_keyword("NULL")?;
                def = def.not_null();
            } else if self.consume_keyword("UNIQUE") {
                def = def.unique();
            } else if self.consume_keyword("NULL") {
                if !def.primary_key {
                    def = def.nullable();
                }
            } else {
                break;
            }
        }

        Ok(def)
    }

    fn parse_column_type(&mut self) -> core::result::Result<DdlColumnType, SqlParseError> {
        let tok = self.current().clone();
        let TokenKind::Ident(type_name) = tok.kind else {
            return Err(Self::err_at(
                tok.span,
                "expected column type (INT, TEXT, BOOL, FLOAT, or BLOB)",
            ));
        };
        let _ = self.advance();

        if type_name.eq_ignore_ascii_case("INT")
            || type_name.eq_ignore_ascii_case("INTEGER")
            || type_name.eq_ignore_ascii_case("BIGINT")
        {
            Ok(DdlColumnType::BigInt)
        } else if type_name.eq_ignore_ascii_case("TEXT") {
            Ok(DdlColumnType::Text)
        } else if type_name.eq_ignore_ascii_case("VARCHAR") {
            if matches!(self.peek_kind(), TokenKind::LParen) {
                let _ = self.advance();
                let len_tok = self.current().clone();
                let len = match len_tok.kind {
                    TokenKind::IntLit(n) if n > 0 => u32::try_from(n).map_err(|_| {
                        Self::err_at(len_tok.span, "VARCHAR length out of u32 range")
                    })?,
                    _ => {
                        return Err(Self::err_at(
                            len_tok.span,
                            "VARCHAR length must be a positive integer",
                        ));
                    }
                };
                let _ = self.advance();
                self.expect_token(&TokenKind::RParen, "')'")?;
                Ok(DdlColumnType::VarChar(len))
            } else {
                Ok(DdlColumnType::Text)
            }
        } else if type_name.eq_ignore_ascii_case("BOOL")
            || type_name.eq_ignore_ascii_case("BOOLEAN")
        {
            Ok(DdlColumnType::Boolean)
        } else if type_name.eq_ignore_ascii_case("FLOAT")
            || type_name.eq_ignore_ascii_case("DOUBLE")
            || type_name.eq_ignore_ascii_case("REAL")
        {
            if type_name.eq_ignore_ascii_case("DOUBLE") {
                let _ = self.consume_keyword("PRECISION");
            }
            Ok(DdlColumnType::Double)
        } else if type_name.eq_ignore_ascii_case("BLOB") || type_name.eq_ignore_ascii_case("BYTEA")
        {
            Ok(DdlColumnType::Blob)
        } else {
            Err(Self::err_at(
                tok.span,
                format!(
                    "unsupported column type '{type_name}'; expected INT, TEXT, BOOL, FLOAT, or BLOB"
                ),
            ))
        }
    }

    fn parse_insert(&mut self) -> core::result::Result<SqlStatement, SqlParseError> {
        self.expect_keyword("INSERT")?;
        self.expect_keyword("INTO")?;
        let table = self.expect_ident()?;

        let mut columns = Vec::new();
        if matches!(self.peek_kind(), TokenKind::LParen) {
            let _ = self.advance();
            loop {
                columns.push(self.expect_ident()?);
                if matches!(self.peek_kind(), TokenKind::Comma) {
                    let _ = self.advance();
                } else {
                    break;
                }
            }
            self.expect_token(&TokenKind::RParen, "')'")?;
        }

        self.expect_keyword("VALUES")?;
        let mut rows = Vec::new();
        loop {
            let tuple_span = self.current().span;
            self.expect_token(&TokenKind::LParen, "'('")?;
            let mut values = Vec::new();
            loop {
                values.push(self.parse_value_expr()?);
                if matches!(self.peek_kind(), TokenKind::Comma) {
                    let _ = self.advance();
                } else {
                    break;
                }
            }
            self.expect_token(&TokenKind::RParen, "')'")?;
            if !columns.is_empty() && values.len() != columns.len() {
                return Err(Self::err_at(
                    tuple_span,
                    format!(
                        "INSERT column count ({}) does not match VALUES count ({})",
                        columns.len(),
                        values.len()
                    ),
                ));
            }
            rows.push(values);
            if matches!(self.peek_kind(), TokenKind::Comma) {
                let _ = self.advance();
            } else {
                break;
            }
        }

        let on_conflict = if self.consume_keyword("ON") {
            Some(self.parse_on_conflict()?)
        } else {
            None
        };

        Ok(SqlStatement::Insert(SqlInsertStmt {
            table,
            columns,
            rows,
            on_conflict,
        }))
    }

    fn parse_on_conflict(&mut self) -> core::result::Result<SqlOnConflictClause, SqlParseError> {
        self.expect_keyword("CONFLICT")?;

        let mut target_columns = Vec::new();
        if matches!(self.peek_kind(), TokenKind::LParen) {
            let _ = self.advance();
            if matches!(self.peek_kind(), TokenKind::RParen) {
                return Err(
                    self.err_here("ON CONFLICT (...) target must specify at least one column")
                );
            }
            loop {
                target_columns.push(self.expect_ident()?);
                if matches!(self.peek_kind(), TokenKind::Comma) {
                    let _ = self.advance();
                } else {
                    break;
                }
            }
            self.expect_token(&TokenKind::RParen, "')'")?;
        }

        self.expect_keyword("DO")?;
        if self.consume_keyword("NOTHING") {
            return Ok(SqlOnConflictClause {
                target_columns,
                action: SqlConflictAction::DoNothing,
            });
        }

        if self.consume_keyword("UPDATE") {
            if target_columns.is_empty() {
                return Err(self.err_here(
                    "ON CONFLICT DO UPDATE requires explicit conflict target column(s) in parentheses",
                ));
            }
            self.expect_keyword("SET")?;
            let mut assignments = Vec::new();
            loop {
                let col = self.expect_ident()?;
                self.expect_token(&TokenKind::Eq, "'='")?;
                let val = self.parse_upsert_value()?;
                assignments.push((col, val));
                if matches!(self.peek_kind(), TokenKind::Comma) {
                    let _ = self.advance();
                } else {
                    break;
                }
            }
            return Ok(SqlOnConflictClause {
                target_columns,
                action: SqlConflictAction::DoUpdate(assignments),
            });
        }

        Err(self.err_here("expected 'NOTHING' or 'UPDATE' after 'ON CONFLICT ... DO'"))
    }

    fn parse_upsert_value(&mut self) -> core::result::Result<SqlUpsertValue, SqlParseError> {
        if self.is_keyword("EXCLUDED") && matches!(self.peek_next_kind(), Some(TokenKind::Dot)) {
            let _ = self.advance(); // EXCLUDED
            let _ = self.advance(); // '.'
            let col = self.expect_ident()?;
            return Ok(SqlUpsertValue::Excluded(col));
        }
        Ok(SqlUpsertValue::Expr(self.parse_value_expr()?))
    }

    fn parse_select(&mut self) -> core::result::Result<SqlSelectStmt, SqlParseError> {
        self.expect_keyword("SELECT")?;

        let mut projections = Vec::new();
        if matches!(self.peek_kind(), TokenKind::Star) {
            let _ = self.advance();
        } else {
            loop {
                projections.push(self.parse_select_projection()?);
                if matches!(self.peek_kind(), TokenKind::Comma) {
                    let _ = self.advance();
                } else {
                    break;
                }
            }
        }

        self.expect_keyword("FROM")?;
        let table = self.expect_ident()?;
        let table_alias = self.parse_optional_table_alias()?;

        let mut joins = Vec::new();
        while let Some(join_kind) = self.try_consume_join_kind()? {
            let join_table = self.expect_ident()?;
            let join_alias = self.parse_optional_table_alias()?;
            self.expect_keyword("ON")?;
            let left_col = self.parse_column_ref()?;
            self.expect_token(&TokenKind::Eq, "'='")?;
            let right_col = self.parse_column_ref()?;
            joins.push(JoinClause {
                kind: join_kind,
                table: join_table,
                alias: join_alias,
                left_col,
                right_col,
            });
        }

        let where_clause = if self.consume_keyword("WHERE") {
            Some(self.parse_expr()?)
        } else {
            None
        };

        let mut group_by = Vec::new();
        if self.consume_keyword("GROUP") {
            self.expect_keyword("BY")?;
            loop {
                group_by.push(self.parse_column_ref()?);
                if matches!(self.peek_kind(), TokenKind::Comma) {
                    let _ = self.advance();
                } else {
                    break;
                }
            }
        }

        let having = if self.consume_keyword("HAVING") {
            self.parse_having_clauses()?
        } else {
            Vec::new()
        };

        let mut order_by = Vec::new();
        if self.consume_keyword("ORDER") {
            self.expect_keyword("BY")?;
            loop {
                let col = self.parse_column_ref()?;
                let dir = if self.consume_keyword("DESC") {
                    SortDirection::Desc
                } else {
                    let _ = self.consume_keyword("ASC");
                    SortDirection::Asc
                };
                order_by.push((col, dir));
                if matches!(self.peek_kind(), TokenKind::Comma) {
                    let _ = self.advance();
                } else {
                    break;
                }
            }
        }

        let limit = if self.consume_keyword("LIMIT") {
            Some(self.parse_count_expr("LIMIT")?)
        } else {
            None
        };

        let offset = if self.consume_keyword("OFFSET") {
            Some(self.parse_count_expr("OFFSET")?)
        } else {
            None
        };

        Ok(SqlSelectStmt {
            table,
            table_alias,
            projections,
            joins,
            where_clause,
            group_by,
            having,
            order_by,
            limit,
            offset,
        })
    }

    fn parse_select_projection(&mut self) -> core::result::Result<SelectProjection, SqlParseError> {
        if let TokenKind::Ident(func_name) = self.peek_kind().clone()
            && matches!(self.peek_next_kind(), Some(TokenKind::LParen))
        {
            let agg = self.parse_aggregate_expr(&func_name)?;
            let alias = if self.consume_keyword("AS") {
                Some(self.expect_ident()?)
            } else {
                None
            };
            return Ok(match agg {
                HavingExpr::CountAll => SelectProjection::CountAll { alias },
                HavingExpr::Aggregate { func, column } => SelectProjection::Aggregate {
                    func,
                    column,
                    alias,
                },
                HavingExpr::Column(column) => SelectProjection::Column { column, alias },
            });
        }

        let col = self.parse_column_ref()?;
        let alias = if self.consume_keyword("AS") {
            Some(self.expect_ident()?)
        } else {
            None
        };
        Ok(SelectProjection::Column { column: col, alias })
    }

    fn parse_aggregate_expr(
        &mut self,
        func_name: &str,
    ) -> core::result::Result<HavingExpr, SqlParseError> {
        let span = self.current().span;
        let _ = self.advance(); // function name
        self.expect_token(&TokenKind::LParen, "'('")?;

        if func_name.eq_ignore_ascii_case("COUNT") {
            if matches!(self.peek_kind(), TokenKind::Star) {
                let _ = self.advance();
                self.expect_token(&TokenKind::RParen, "')'")?;
                return Ok(HavingExpr::CountAll);
            }
            let column = self.parse_column_ref()?;
            self.expect_token(&TokenKind::RParen, "')'")?;
            return Ok(HavingExpr::Aggregate {
                func: AggregateFunction::Count,
                column,
            });
        }

        let func = if func_name.eq_ignore_ascii_case("SUM") {
            AggregateFunction::Sum
        } else if func_name.eq_ignore_ascii_case("AVG") {
            AggregateFunction::Avg
        } else if func_name.eq_ignore_ascii_case("MIN") {
            AggregateFunction::Min
        } else if func_name.eq_ignore_ascii_case("MAX") {
            AggregateFunction::Max
        } else {
            return Err(Self::err_at(
                span,
                format!(
                    "unsupported SQL aggregate function '{func_name}'; expected COUNT, SUM, AVG, MIN, or MAX"
                ),
            ));
        };

        let column = self.parse_column_ref()?;
        self.expect_token(&TokenKind::RParen, "')'")?;
        Ok(HavingExpr::Aggregate { func, column })
    }

    fn parse_optional_table_alias(
        &mut self,
    ) -> core::result::Result<Option<Identifier>, SqlParseError> {
        if self.consume_keyword("AS") {
            return Ok(Some(self.expect_ident()?));
        }
        if let TokenKind::Ident(word) = self.peek_kind()
            && !is_select_clause_keyword(word)
        {
            return Ok(Some(self.expect_ident()?));
        }
        Ok(None)
    }

    fn try_consume_join_kind(&mut self) -> core::result::Result<Option<JoinType>, SqlParseError> {
        if self.consume_keyword("INNER") {
            self.expect_keyword("JOIN")?;
            Ok(Some(JoinType::Inner))
        } else if self.consume_keyword("LEFT") {
            let _ = self.consume_keyword("OUTER");
            self.expect_keyword("JOIN")?;
            Ok(Some(JoinType::Left))
        } else if self.consume_keyword("JOIN") {
            Ok(Some(JoinType::Inner))
        } else {
            Ok(None)
        }
    }

    fn parse_having_clauses(
        &mut self,
    ) -> core::result::Result<Vec<SqlHavingClause>, SqlParseError> {
        let mut clauses = Vec::new();
        self.parse_having_conjunction(&mut clauses)?;
        Ok(clauses)
    }

    fn parse_having_conjunction(
        &mut self,
        out: &mut Vec<SqlHavingClause>,
    ) -> core::result::Result<(), SqlParseError> {
        self.enter_expr()?;
        let result = (|| {
            let mut chain = 0_usize;
            loop {
                if matches!(self.peek_kind(), TokenKind::LParen) {
                    let _ = self.advance();
                    self.parse_having_conjunction(out)?;
                    self.expect_token(&TokenKind::RParen, "')'")?;
                } else {
                    out.push(self.parse_single_having_term()?);
                }

                if self.consume_keyword("AND") {
                    chain += 1;
                    if self.expr_depth.saturating_add(chain) > self.max_expr_depth {
                        return Err(self.err_here(format!(
                            "SQL expression nesting exceeded max_expr_depth limit ({})",
                            self.max_expr_depth
                        )));
                    }
                } else {
                    break;
                }
            }
            Ok(())
        })();
        self.exit_expr();
        result
    }

    fn parse_single_having_term(&mut self) -> core::result::Result<SqlHavingClause, SqlParseError> {
        let expr = if let TokenKind::Ident(func_name) = self.peek_kind().clone()
            && matches!(self.peek_next_kind(), Some(TokenKind::LParen))
        {
            self.parse_aggregate_expr(&func_name)?
        } else {
            HavingExpr::Column(self.parse_column_ref()?)
        };

        let op_tok = self.current().clone();
        let op = match op_tok.kind {
            TokenKind::Eq => ComparisonOp::Eq,
            TokenKind::Ne => ComparisonOp::Ne,
            TokenKind::Lt => ComparisonOp::Lt,
            TokenKind::Lte => ComparisonOp::Lte,
            TokenKind::Gt => ComparisonOp::Gt,
            TokenKind::Gte => ComparisonOp::Gte,
            _ => {
                return Err(Self::err_at(
                    op_tok.span,
                    "expected comparison operator (=, !=, <>, <, <=, >, >=) in HAVING clause",
                ));
            }
        };
        let _ = self.advance();
        let value = self.parse_value_expr()?;
        Ok(SqlHavingClause { expr, op, value })
    }

    fn parse_update(&mut self) -> core::result::Result<SqlStatement, SqlParseError> {
        self.expect_keyword("UPDATE")?;
        let table = self.expect_ident()?;
        self.expect_keyword("SET")?;

        let mut assignments = Vec::new();
        loop {
            let col = self.expect_ident()?;
            self.expect_token(&TokenKind::Eq, "'='")?;
            let val = self.parse_value_expr()?;
            assignments.push((col, val));
            if matches!(self.peek_kind(), TokenKind::Comma) {
                let _ = self.advance();
            } else {
                break;
            }
        }

        let where_clause = if self.consume_keyword("WHERE") {
            Some(self.parse_expr()?)
        } else {
            None
        };

        Ok(SqlStatement::Update(SqlUpdateStmt {
            table,
            assignments,
            where_clause,
        }))
    }

    fn parse_delete(&mut self) -> core::result::Result<SqlStatement, SqlParseError> {
        self.expect_keyword("DELETE")?;
        self.expect_keyword("FROM")?;
        let table = self.expect_ident()?;

        let where_clause = if self.consume_keyword("WHERE") {
            Some(self.parse_expr()?)
        } else {
            None
        };

        Ok(SqlStatement::Delete(SqlDeleteStmt {
            table,
            where_clause,
        }))
    }

    fn parse_count_expr(
        &mut self,
        label: &str,
    ) -> core::result::Result<SqlCountExpr, SqlParseError> {
        let tok = self.current().clone();
        match tok.kind {
            TokenKind::IntLit(n) if n >= 0 => {
                let _ = self.advance();
                Ok(SqlCountExpr::Literal(u64::try_from(n).unwrap_or(0)))
            }
            TokenKind::Param(idx) => {
                let _ = self.advance();
                Ok(SqlCountExpr::Param(idx))
            }
            _ => Err(Self::err_at(
                tok.span,
                format!("{label} requires a non-negative integer literal or $n parameter"),
            )),
        }
    }

    fn parse_value_expr(&mut self) -> core::result::Result<SqlValueExpr, SqlParseError> {
        let tok = self.current().clone();
        match tok.kind {
            TokenKind::Param(idx) => {
                let _ = self.advance();
                Ok(SqlValueExpr::Param(idx))
            }
            TokenKind::IntLit(v) => {
                let _ = self.advance();
                Ok(SqlValueExpr::Literal(SqlValue::I64(v)))
            }
            TokenKind::FloatLit(v) => {
                let _ = self.advance();
                Ok(SqlValueExpr::Literal(SqlValue::F64(v)))
            }
            TokenKind::StringLit(s) => {
                let _ = self.advance();
                Ok(SqlValueExpr::Literal(SqlValue::Text(s)))
            }
            TokenKind::BlobLit(b) => {
                let _ = self.advance();
                Ok(SqlValueExpr::Literal(SqlValue::Bytes(b)))
            }
            TokenKind::Ident(s) if s.eq_ignore_ascii_case("TRUE") => {
                let _ = self.advance();
                Ok(SqlValueExpr::Literal(SqlValue::Bool(true)))
            }
            TokenKind::Ident(s) if s.eq_ignore_ascii_case("FALSE") => {
                let _ = self.advance();
                Ok(SqlValueExpr::Literal(SqlValue::Bool(false)))
            }
            TokenKind::Ident(s) if s.eq_ignore_ascii_case("NULL") => {
                let _ = self.advance();
                Ok(SqlValueExpr::Literal(SqlValue::Null))
            }
            _ => Err(Self::err_at(
                tok.span,
                "expected positional parameter ($1..$n) or constant literal value",
            )),
        }
    }

    fn enter_expr(&mut self) -> core::result::Result<(), SqlParseError> {
        self.expr_depth = self.expr_depth.saturating_add(1);
        if self.expr_depth > self.max_expr_depth {
            return Err(self.err_here(format!(
                "SQL expression nesting exceeded max_expr_depth limit ({})",
                self.max_expr_depth
            )));
        }
        Ok(())
    }

    fn exit_expr(&mut self) {
        self.expr_depth = self.expr_depth.saturating_sub(1);
    }

    fn parse_expr(&mut self) -> core::result::Result<SqlExpr, SqlParseError> {
        self.parse_or_expr()
    }

    fn parse_or_expr(&mut self) -> core::result::Result<SqlExpr, SqlParseError> {
        self.enter_expr()?;
        let result = (|| {
            let mut left = self.parse_and_expr()?;
            let mut chain = 0_usize;
            while self.consume_keyword("OR") {
                chain += 1;
                if self.expr_depth.saturating_add(chain) > self.max_expr_depth {
                    return Err(self.err_here(format!(
                        "SQL expression nesting exceeded max_expr_depth limit ({})",
                        self.max_expr_depth
                    )));
                }
                let right = self.parse_and_expr()?;
                left = SqlExpr::Or(Box::new(left), Box::new(right));
            }
            Ok(left)
        })();
        self.exit_expr();
        result
    }

    fn parse_and_expr(&mut self) -> core::result::Result<SqlExpr, SqlParseError> {
        self.enter_expr()?;
        let result = (|| {
            let mut left = self.parse_primary_expr()?;
            let mut chain = 0_usize;
            while self.consume_keyword("AND") {
                chain += 1;
                if self.expr_depth.saturating_add(chain) > self.max_expr_depth {
                    return Err(self.err_here(format!(
                        "SQL expression nesting exceeded max_expr_depth limit ({})",
                        self.max_expr_depth
                    )));
                }
                let right = self.parse_primary_expr()?;
                left = SqlExpr::And(Box::new(left), Box::new(right));
            }
            Ok(left)
        })();
        self.exit_expr();
        result
    }

    fn parse_primary_expr(&mut self) -> core::result::Result<SqlExpr, SqlParseError> {
        if matches!(self.peek_kind(), TokenKind::LParen) {
            let _ = self.advance();
            let inner = self.parse_expr()?;
            self.expect_token(&TokenKind::RParen, "')'")?;
            return Ok(inner);
        }

        let col = self.parse_column_ref()?;

        if self.consume_keyword("IS") {
            let negated = self.consume_keyword("NOT");
            self.expect_keyword("NULL")?;
            return Ok(if negated {
                SqlExpr::IsNotNull(col)
            } else {
                SqlExpr::IsNull(col)
            });
        }

        if self.consume_keyword("IN") {
            self.expect_token(&TokenKind::LParen, "'('")?;
            let mut values = Vec::new();
            if matches!(self.peek_kind(), TokenKind::RParen) {
                return Err(self.err_here("IN (...) list must contain at least one value"));
            }
            loop {
                values.push(self.parse_value_expr()?);
                if matches!(self.peek_kind(), TokenKind::Comma) {
                    let _ = self.advance();
                } else {
                    break;
                }
            }
            self.expect_token(&TokenKind::RParen, "')'")?;
            return Ok(SqlExpr::InList {
                column: col,
                values,
            });
        }

        let op_tok = self.current().clone();
        let op = match op_tok.kind {
            TokenKind::Eq => ComparisonOp::Eq,
            TokenKind::Ne => ComparisonOp::Ne,
            TokenKind::Lt => ComparisonOp::Lt,
            TokenKind::Lte => ComparisonOp::Lte,
            TokenKind::Gt => ComparisonOp::Gt,
            TokenKind::Gte => ComparisonOp::Gte,
            _ => {
                return Err(Self::err_at(
                    op_tok.span,
                    "expected comparison operator (=, !=, <>, <, <=, >, >=), IS [NOT] NULL, or IN (...)",
                ));
            }
        };
        let _ = self.advance();
        let value = self.parse_value_expr()?;
        Ok(SqlExpr::Compare {
            column: col,
            op,
            value,
        })
    }
}

// ============================================================================
// Executor over EmbeddedDatabase DbState
// ============================================================================

#[derive(Debug, Clone)]
enum BoundExpr {
    Compare {
        column: ColumnRef,
        op: ComparisonOp,
        value: SqlValue,
    },
    IsNull(ColumnRef),
    IsNotNull(ColumnRef),
    InList {
        column: ColumnRef,
        values: Vec<SqlValue>,
    },
    And(Box<Self>, Box<Self>),
    Or(Box<Self>, Box<Self>),
}

impl BoundExpr {
    fn from_ast(expr: &SqlExpr, params: &[SqlValue]) -> Result<Self> {
        match expr {
            SqlExpr::Compare { column, op, value } => Ok(Self::Compare {
                column: column.clone(),
                op: *op,
                value: value.resolve(params)?,
            }),
            SqlExpr::IsNull(col) => Ok(Self::IsNull(col.clone())),
            SqlExpr::IsNotNull(col) => Ok(Self::IsNotNull(col.clone())),
            SqlExpr::InList { column, values } => {
                let mut bound = Vec::with_capacity(values.len());
                for v in values {
                    bound.push(v.resolve(params)?);
                }
                Ok(Self::InList {
                    column: column.clone(),
                    values: bound,
                })
            }
            SqlExpr::And(l, r) => Ok(Self::And(
                Box::new(Self::from_ast(l, params)?),
                Box::new(Self::from_ast(r, params)?),
            )),
            SqlExpr::Or(l, r) => Ok(Self::Or(
                Box::new(Self::from_ast(l, params)?),
                Box::new(Self::from_ast(r, params)?),
            )),
        }
    }

    fn validate_for_table(&self, table: &Identifier, spec: &CreateTableSpec) -> Result<()> {
        match self {
            Self::Compare { column, .. }
            | Self::IsNull(column)
            | Self::IsNotNull(column)
            | Self::InList { column, .. } => validate_col_for_table(table, spec, column),
            Self::And(l, r) | Self::Or(l, r) => {
                l.validate_for_table(table, spec)?;
                r.validate_for_table(table, spec)
            }
        }
    }

    fn try_flatten_conjunction(&self, out: &mut Vec<WherePredicate>) -> bool {
        match self {
            Self::Compare { column, op, value } => {
                let pred = match op {
                    ComparisonOp::Eq => WherePredicate::Eq(column.clone(), value.clone()),
                    ComparisonOp::Ne => WherePredicate::Ne(column.clone(), value.clone()),
                    ComparisonOp::Lt => WherePredicate::Lt(column.clone(), value.clone()),
                    ComparisonOp::Lte => WherePredicate::Lte(column.clone(), value.clone()),
                    ComparisonOp::Gt => WherePredicate::Gt(column.clone(), value.clone()),
                    ComparisonOp::Gte => WherePredicate::Gte(column.clone(), value.clone()),
                };
                out.push(pred);
                true
            }
            Self::IsNull(col) => {
                out.push(WherePredicate::IsNull(col.clone()));
                true
            }
            Self::IsNotNull(col) => {
                out.push(WherePredicate::IsNotNull(col.clone()));
                true
            }
            Self::InList { column, values } => {
                out.push(WherePredicate::In(column.clone(), values.clone()));
                true
            }
            Self::And(l, r) => l.try_flatten_conjunction(out) && r.try_flatten_conjunction(out),
            Self::Or(_, _) => false,
        }
    }

    fn eval_with_resolver(&self, resolver: &dyn SqlRowResolver) -> Result<bool> {
        match self {
            Self::Compare { column, op, value } => {
                let cell = resolver.resolve_col(column)?;
                let matched = match op {
                    ComparisonOp::Eq => compare_sql(cell, value) == Some(Ordering::Equal),
                    ComparisonOp::Ne => matches!(
                        compare_sql(cell, value),
                        Some(Ordering::Less | Ordering::Greater)
                    ),
                    ComparisonOp::Lt => compare_sql(cell, value) == Some(Ordering::Less),
                    ComparisonOp::Lte => matches!(
                        compare_sql(cell, value),
                        Some(Ordering::Less | Ordering::Equal)
                    ),
                    ComparisonOp::Gt => compare_sql(cell, value) == Some(Ordering::Greater),
                    ComparisonOp::Gte => matches!(
                        compare_sql(cell, value),
                        Some(Ordering::Greater | Ordering::Equal)
                    ),
                };
                Ok(matched)
            }
            Self::IsNull(col) => Ok(matches!(resolver.resolve_col(col)?, ParamValue::Null)),
            Self::IsNotNull(col) => Ok(!matches!(resolver.resolve_col(col)?, ParamValue::Null)),
            Self::InList { column, values } => {
                let cell = resolver.resolve_col(column)?;
                Ok(!matches!(cell, ParamValue::Null)
                    && values
                        .iter()
                        .any(|v| compare_sql(cell, v) == Some(Ordering::Equal)))
            }
            Self::And(l, r) => {
                Ok(l.eval_with_resolver(resolver)? && r.eval_with_resolver(resolver)?)
            }
            Self::Or(l, r) => {
                Ok(l.eval_with_resolver(resolver)? || r.eval_with_resolver(resolver)?)
            }
        }
    }

    fn eval_row(&self, row: &Row) -> Result<bool> {
        self.eval_with_resolver(row)
    }

    fn format_display(&self) -> String {
        match self {
            Self::Compare { column, op, value } => {
                let op_str = match op {
                    ComparisonOp::Eq => "=",
                    ComparisonOp::Ne => "<>",
                    ComparisonOp::Lt => "<",
                    ComparisonOp::Lte => "<=",
                    ComparisonOp::Gt => ">",
                    ComparisonOp::Gte => ">=",
                };
                format!(
                    "{} {op_str} {}",
                    format_col_label(column),
                    format_val(value)
                )
            }
            Self::IsNull(col) => format!("{} IS NULL", format_col_label(col)),
            Self::IsNotNull(col) => format!("{} IS NOT NULL", format_col_label(col)),
            Self::InList { column, values } => {
                let items: Vec<String> = values.iter().map(format_val).collect();
                format!("{} IN ({})", format_col_label(column), items.join(", "))
            }
            Self::And(l, r) => format!("({} AND {})", l.format_display(), r.format_display()),
            Self::Or(l, r) => format!("({} OR {})", l.format_display(), r.format_display()),
        }
    }
}

fn format_col_label(col: &ColumnRef) -> String {
    match col.qualifier() {
        Some(q) => format!("{q}.{}", col.column()),
        None => col.column().as_str().to_owned(),
    }
}

fn format_val(val: &SqlValue) -> String {
    match val {
        ParamValue::Null => String::from("NULL"),
        ParamValue::Bool(b) => b.to_string(),
        ParamValue::I64(i) => i.to_string(),
        ParamValue::F64(f) => f.to_string(),
        ParamValue::Text(s) => format!("'{s}'"),
        ParamValue::Bytes(b) => format!("BLOB({} bytes)", b.len()),
    }
}

fn validate_col_for_table(
    table: &Identifier,
    spec: &CreateTableSpec,
    col_ref: &ColumnRef,
) -> Result<()> {
    if let Some(q) = col_ref.qualifier()
        && q != table
    {
        return Err(ForgeError::new(
            ERR_DATA_SCHEMA_VIOLATION,
            format!("unknown table qualifier '{q}' for table '{table}'"),
        ));
    }
    if spec.column(col_ref.column()).is_none() {
        return Err(ForgeError::new(
            ERR_DATA_SCHEMA_VIOLATION,
            format!(
                "column '{}' does not exist in table '{table}'",
                col_ref.column()
            ),
        ));
    }
    Ok(())
}

pub(crate) fn execute_read_statement(
    state: &DbState,
    stmt: &SqlStatement,
    params: &[SqlValue],
) -> Result<SqlExecResult> {
    match stmt {
        SqlStatement::Select(select) => Ok(SqlExecResult::Rows(execute_select_stmt(
            state, select, params,
        )?)),
        SqlStatement::ExplainSelect(select) => Ok(SqlExecResult::Explain(Box::new(
            explain_select_stmt(state, select, params)?,
        ))),
        _ => Err(ForgeError::new(
            ERR_DATA_INVALID_QUERY,
            "expected a read-only SELECT or EXPLAIN SELECT statement",
        )),
    }
}

pub(crate) fn execute_write_statement(
    state: &mut DbState,
    stmt: &SqlStatement,
    params: &[SqlValue],
    ops: &mut Vec<WalOp>,
) -> Result<SqlExecResult> {
    match stmt {
        SqlStatement::CreateTable(spec) => {
            state.create_table_internal(spec, ops)?;
            Ok(SqlExecResult::AffectedRows(0))
        }
        SqlStatement::Insert(insert) => {
            let inserted = execute_insert_stmt(state, insert, params, ops)?;
            Ok(SqlExecResult::AffectedRows(inserted))
        }
        SqlStatement::Update(update) => {
            let modified = execute_update_stmt(state, update, params, ops)?;
            Ok(SqlExecResult::AffectedRows(modified))
        }
        SqlStatement::Delete(delete) => {
            let deleted = execute_delete_stmt(state, delete, params, ops)?;
            Ok(SqlExecResult::AffectedRows(deleted))
        }
        SqlStatement::Select(_) | SqlStatement::ExplainSelect(_) => {
            execute_read_statement(state, stmt, params)
        }
    }
}

fn execute_insert_stmt(
    state: &mut DbState,
    stmt: &SqlInsertStmt,
    params: &[SqlValue],
    ops: &mut Vec<WalOp>,
) -> Result<usize> {
    let spec = state
        .table_spec_ref(&stmt.table)
        .ok_or_else(|| {
            ForgeError::new(
                ERR_DATA_TABLE_NOT_FOUND,
                format!("table '{}' not found", stmt.table),
            )
            .with_context(stmt.table.as_str())
        })?
        .clone();

    let target_cols: Vec<Identifier> = if stmt.columns.is_empty() {
        spec.columns.iter().map(|c| c.name.clone()).collect()
    } else {
        stmt.columns.clone()
    };

    // Build all rows upfront before mutating state so any parameter/type error aborts cleanly.
    let mut rows_to_insert = Vec::with_capacity(stmt.rows.len());
    for value_row in &stmt.rows {
        if value_row.len() != target_cols.len() {
            return Err(ForgeError::new(
                ERR_DATA_SCHEMA_VIOLATION,
                format!(
                    "INSERT into '{}' expected {} value(s), got {}",
                    stmt.table,
                    target_cols.len(),
                    value_row.len()
                ),
            ));
        }
        let mut row = Row::new();
        for (col, val_expr) in target_cols.iter().zip(value_row.iter()) {
            let val = val_expr.resolve(params)?;
            row.insert(col.clone(), val);
        }
        rows_to_insert.push(row);
    }

    // Stage into a cloned DbState for multi-row atomicity.
    let mut candidate = state.clone();
    let mut staged_ops = Vec::new();
    let affected = match &stmt.on_conflict {
        None => {
            for row in rows_to_insert {
                let _ = candidate.insert_row_internal(&stmt.table, row, &mut staged_ops)?;
            }
            stmt.rows.len()
        }
        Some(conflict) => execute_upsert_rows(
            &mut candidate,
            &stmt.table,
            &spec,
            rows_to_insert,
            conflict,
            params,
            &mut staged_ops,
        )?,
    };

    *state = candidate;
    ops.extend(staged_ops);
    Ok(affected)
}

fn execute_upsert_rows(
    candidate: &mut DbState,
    table: &Identifier,
    spec: &CreateTableSpec,
    rows: Vec<Row>,
    conflict: &SqlOnConflictClause,
    params: &[SqlValue],
    staged_ops: &mut Vec<WalOp>,
) -> Result<usize> {
    let target = if conflict.target_columns.is_empty() {
        ConflictTarget::PrimaryKey
    } else {
        ConflictTarget::Columns(conflict.target_columns.clone())
    };
    let mut affected = 0_usize;

    for row in rows {
        let outcome = match &conflict.action {
            SqlConflictAction::DoNothing => {
                candidate.upsert_row_with_overrides(table, row, &target, None, staged_ops)?
            }
            SqlConflictAction::DoUpdate(assignments) => {
                let normalized_incoming = candidate.normalize_row_for_table(table, row)?;
                let resolved_updates =
                    resolve_upsert_updates(table, spec, assignments, &normalized_incoming, params)?;
                candidate.upsert_row_with_overrides(
                    table,
                    normalized_incoming,
                    &target,
                    Some(&resolved_updates),
                    staged_ops,
                )?
            }
        };
        if outcome != UpsertOutcome::Ignored {
            affected += 1;
        }
    }
    Ok(affected)
}

fn resolve_upsert_updates(
    table: &Identifier,
    spec: &CreateTableSpec,
    assignments: &[(Identifier, SqlUpsertValue)],
    incoming: &Row,
    params: &[SqlValue],
) -> Result<Vec<(Identifier, ParamValue)>> {
    let mut out = Vec::with_capacity(assignments.len());
    for (col, val_expr) in assignments {
        let val = match val_expr {
            SqlUpsertValue::Expr(expr) => expr.resolve(params)?,
            SqlUpsertValue::Excluded(excl_col) => {
                if spec.column(excl_col).is_none() {
                    return Err(ForgeError::new(
                        ERR_DATA_SCHEMA_VIOLATION,
                        format!("EXCLUDED column '{excl_col}' does not exist in table '{table}'"),
                    ));
                }
                incoming.get(excl_col).cloned().unwrap_or(ParamValue::Null)
            }
        };
        out.push((col.clone(), val));
    }
    Ok(out)
}

fn execute_update_stmt(
    state: &mut DbState,
    stmt: &SqlUpdateStmt,
    params: &[SqlValue],
    ops: &mut Vec<WalOp>,
) -> Result<usize> {
    let spec = state
        .table_spec_ref(&stmt.table)
        .ok_or_else(|| {
            ForgeError::new(
                ERR_DATA_TABLE_NOT_FOUND,
                format!("table '{}' not found", stmt.table),
            )
            .with_context(stmt.table.as_str())
        })?
        .clone();

    let mut updates = Vec::with_capacity(stmt.assignments.len());
    for (col, val_expr) in &stmt.assignments {
        updates.push((col.clone(), val_expr.resolve(params)?));
    }

    let bound_where = match &stmt.where_clause {
        Some(expr) => {
            let bound = BoundExpr::from_ast(expr, params)?;
            bound.validate_for_table(&stmt.table, &spec)?;
            Some(bound)
        }
        None => None,
    };

    state.update_where_internal(
        &stmt.table,
        |row| match &bound_where {
            Some(expr) => expr.eval_row(row),
            None => Ok(true),
        },
        &updates,
        ops,
    )
}

fn execute_delete_stmt(
    state: &mut DbState,
    stmt: &SqlDeleteStmt,
    params: &[SqlValue],
    ops: &mut Vec<WalOp>,
) -> Result<usize> {
    let spec = state
        .table_spec_ref(&stmt.table)
        .ok_or_else(|| {
            ForgeError::new(
                ERR_DATA_TABLE_NOT_FOUND,
                format!("table '{}' not found", stmt.table),
            )
            .with_context(stmt.table.as_str())
        })?
        .clone();

    let bound_where = match &stmt.where_clause {
        Some(expr) => {
            let bound = BoundExpr::from_ast(expr, params)?;
            bound.validate_for_table(&stmt.table, &spec)?;
            Some(bound)
        }
        None => None,
    };

    state.delete_where_internal(
        &stmt.table,
        |row| match &bound_where {
            Some(expr) => expr.eval_row(row),
            None => Ok(true),
        },
        ops,
    )
}

pub(crate) fn explain_select_stmt(
    state: &DbState,
    stmt: &SqlSelectStmt,
    params: &[SqlValue],
) -> Result<QueryExplainPlan> {
    let limit = match stmt.limit {
        Some(l) => Some(l.resolve("LIMIT", params)?),
        None => None,
    };
    let offset = match stmt.offset {
        Some(o) => Some(o.resolve("OFFSET", params)?),
        None => None,
    };

    let bound_where = match &stmt.where_clause {
        Some(expr) => Some(BoundExpr::from_ast(expr, params)?),
        None => None,
    };
    let bound_having = bind_having_clauses(&stmt.having, params)?;

    let mut conjunctive_preds = Vec::new();
    let is_conjunctive = bound_where
        .as_ref()
        .is_none_or(|b| b.try_flatten_conjunction(&mut conjunctive_preds));

    if is_conjunctive {
        let plan = build_query_plan(stmt, conjunctive_preds, bound_having, limit, offset);
        return state.explain_plan_ref(&plan);
    }

    // Disjunctive (OR) WHERE query: plan the base query without pushed predicates,
    // validate column references, and record the OR expression as a residual filter.
    let base_plan = build_query_plan(stmt, Vec::new(), bound_having, limit, offset);
    let mut explained = state.explain_plan_ref(&base_plan)?;
    if let Some(ref expr) = bound_where {
        explained.residual_filters.push(expr.format_display());
    }
    Ok(explained)
}

pub(crate) fn execute_select_stmt(
    state: &DbState,
    stmt: &SqlSelectStmt,
    params: &[SqlValue],
) -> Result<Vec<Row>> {
    let limit = match stmt.limit {
        Some(l) => Some(l.resolve("LIMIT", params)?),
        None => None,
    };
    let offset = match stmt.offset {
        Some(o) => Some(o.resolve("OFFSET", params)?),
        None => None,
    };

    let bound_where = match &stmt.where_clause {
        Some(expr) => Some(BoundExpr::from_ast(expr, params)?),
        None => None,
    };
    let bound_having = bind_having_clauses(&stmt.having, params)?;

    let mut conjunctive_preds = Vec::new();
    let is_conjunctive = bound_where
        .as_ref()
        .is_none_or(|b| b.try_flatten_conjunction(&mut conjunctive_preds));

    if is_conjunctive {
        // Delegates directly to EmbeddedDatabase's B-Tree index-aware QueryPlan executor
        // (supporting INNER/LEFT JOIN, GROUP BY, aggregates, HAVING, ORDER BY, LIMIT, OFFSET)!
        let plan = build_query_plan(stmt, conjunctive_preds, bound_having, limit, offset);
        let (rows, _) = state.execute_plan_ref(&plan)?;
        return Ok(rows);
    }

    // Disjunctive (OR) WHERE evaluation over QueryPlan (including JOIN/GROUP BY/HAVING).
    let plan = build_query_plan(stmt, Vec::new(), bound_having, limit, offset);
    let Some(ref expr) = bound_where else {
        let (rows, _) = state.execute_plan_ref(&plan)?;
        return Ok(rows);
    };
    let (rows, _) =
        state.execute_plan_with_filter_ref(&plan, |resolve| expr.eval_with_resolver(resolve))?;
    Ok(rows)
}

fn bind_having_clauses(
    clauses: &[SqlHavingClause],
    params: &[SqlValue],
) -> Result<Vec<HavingClause>> {
    let mut out = Vec::with_capacity(clauses.len());
    for clause in clauses {
        out.push(HavingClause {
            expr: clause.expr.clone(),
            op: clause.op,
            value: clause.value.resolve(params)?,
        });
    }
    Ok(out)
}

fn build_query_plan(
    stmt: &SqlSelectStmt,
    predicates: Vec<WherePredicate>,
    having: Vec<HavingClause>,
    limit: Option<u64>,
    offset: Option<u64>,
) -> QueryPlan {
    QueryPlan {
        table: stmt.table.clone(),
        table_alias: stmt.table_alias.clone(),
        projections: stmt.projections.clone(),
        joins: stmt.joins.clone(),
        predicates,
        group_by: stmt.group_by.clone(),
        having,
        order_by: stmt.order_by.clone(),
        limit,
        offset,
    }
}

fn is_select_clause_keyword(word: &str) -> bool {
    word.eq_ignore_ascii_case("WHERE")
        || word.eq_ignore_ascii_case("INNER")
        || word.eq_ignore_ascii_case("LEFT")
        || word.eq_ignore_ascii_case("RIGHT")
        || word.eq_ignore_ascii_case("FULL")
        || word.eq_ignore_ascii_case("CROSS")
        || word.eq_ignore_ascii_case("OUTER")
        || word.eq_ignore_ascii_case("JOIN")
        || word.eq_ignore_ascii_case("ON")
        || word.eq_ignore_ascii_case("GROUP")
        || word.eq_ignore_ascii_case("HAVING")
        || word.eq_ignore_ascii_case("ORDER")
        || word.eq_ignore_ascii_case("LIMIT")
        || word.eq_ignore_ascii_case("OFFSET")
        || word.eq_ignore_ascii_case("UNION")
        || word.eq_ignore_ascii_case("SET")
        || word.eq_ignore_ascii_case("VALUES")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AccessPath, CreateIndexSpec, EmbeddedDatabase};

    fn seed_analytical_fixture() -> Result<EmbeddedDatabase> {
        let db = EmbeddedDatabase::open_in_memory();
        db.execute_sql(
            "CREATE TABLE customers (id INT PRIMARY KEY, region TEXT NOT NULL, name TEXT NOT NULL)",
            &[],
        )?;
        db.execute_sql(
            "CREATE TABLE orders (id INT PRIMARY KEY, customer_id INT NOT NULL, amount INT, status TEXT NOT NULL)",
            &[],
        )?;
        db.create_index(&CreateIndexSpec::new(
            "idx_orders_customer",
            "orders",
            ["customer_id"],
        )?)?;
        db.execute_sql(
            "INSERT INTO customers (id, region, name) VALUES
             (1, 'east', 'Ada'), (2, 'east', 'Lin'), (3, 'west', 'Kai'), (4, 'north', 'Zoe')",
            &[],
        )?;
        db.execute_sql(
            "INSERT INTO orders (id, customer_id, amount, status) VALUES
             (10, 1, 100, 'paid'), (11, 1, 200, 'paid'), (12, 2, 150, 'paid'),
             (13, 3, 50, 'paid'), (14, 3, NULL, 'paid'), (15, 2, 500, 'void')",
            &[],
        )?;
        Ok(db)
    }

    #[test]
    fn analytical_sql_joins_group_by_aggregates_and_having() -> Result<()> {
        let db = seed_analytical_fixture()?;

        // INNER JOIN + GROUP BY + COUNT(*)/COUNT(col)/SUM/AVG/MIN/MAX + HAVING + ORDER BY
        let rows = db.query_sql(
            "SELECT c.region,
                    COUNT(*) AS order_cnt,
                    COUNT(o.amount) AS priced_cnt,
                    SUM(o.amount) AS total_amount,
                    AVG(o.amount) AS avg_amount,
                    MIN(o.amount) AS min_amount,
                    MAX(o.amount) AS max_amount
             FROM customers c
             INNER JOIN orders o ON c.id = o.customer_id
             WHERE o.status = $1
             GROUP BY c.region
             HAVING COUNT(*) >= $2 AND SUM(o.amount) > $3
             ORDER BY c.region ASC",
            &[
                SqlValue::Text("paid".to_owned()),
                SqlValue::I64(2),
                SqlValue::I64(100),
            ],
        )?;
        assert_eq!(rows.len(), 1);
        assert_eq!(
            rows[0].get_by_name("region"),
            Some(&SqlValue::Text("east".to_owned()))
        );
        assert_eq!(rows[0].get_by_name("order_cnt"), Some(&SqlValue::I64(3)));
        assert_eq!(rows[0].get_by_name("priced_cnt"), Some(&SqlValue::I64(3)));
        assert_eq!(
            rows[0].get_by_name("total_amount"),
            Some(&SqlValue::I64(450))
        );
        assert_eq!(
            rows[0].get_by_name("avg_amount"),
            Some(&SqlValue::F64(150.0))
        );
        assert_eq!(rows[0].get_by_name("min_amount"), Some(&SqlValue::I64(100)));
        assert_eq!(rows[0].get_by_name("max_amount"), Some(&SqlValue::I64(200)));

        // LEFT JOIN preserves customer 4 ('north') with 0 orders (COUNT(o.id) == 0)
        let left_rows = db.query_sql(
            "SELECT c.name, COUNT(o.id) AS placed
             FROM customers AS c
             LEFT JOIN orders AS o ON c.id = o.customer_id
             GROUP BY c.name
             ORDER BY c.name ASC",
            &[],
        )?;
        assert_eq!(left_rows.len(), 4);
        assert_eq!(
            left_rows[3].get_by_name("name"),
            Some(&SqlValue::Text("Zoe".to_owned()))
        );
        assert_eq!(left_rows[3].get_by_name("placed"), Some(&SqlValue::I64(0)));

        // EXPLAIN SELECT reports JOIN, GROUP BY, and HAVING metadata
        let explain = db.explain_sql(
            "EXPLAIN SELECT c.region, COUNT(*) AS cnt
             FROM customers c
             INNER JOIN orders o ON c.id = o.customer_id
             GROUP BY c.region
             HAVING COUNT(*) >= $1",
            &[SqlValue::I64(1)],
        )?;
        assert_eq!(explain.joins.len(), 1);
        assert_eq!(explain.group_by.len(), 1);
        assert_eq!(explain.having.len(), 1);
        Ok(())
    }

    #[test]
    fn sql_insert_on_conflict_do_nothing_and_do_update_with_wal_persistence() -> Result<()> {
        let dir = std::env::temp_dir().join(format!("forge-sql-upsert-wal-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);

        {
            let db = EmbeddedDatabase::open(&dir)?;
            db.execute_sql(
                "CREATE TABLE metrics (
                    id INT PRIMARY KEY,
                    key TEXT NOT NULL UNIQUE,
                    hits INT NOT NULL,
                    label TEXT NOT NULL
                )",
                &[],
            )?;

            // Initial insert
            let inserted = db.execute_sql(
                "INSERT INTO metrics (id, key, hits, label) VALUES ($1, $2, $3, $4)
                 ON CONFLICT (id) DO NOTHING",
                &[
                    SqlValue::I64(1),
                    SqlValue::Text("req.home".to_owned()),
                    SqlValue::I64(10),
                    SqlValue::Text("v1".to_owned()),
                ],
            )?;
            assert_eq!(inserted, SqlExecResult::AffectedRows(1));

            // Conflicting PK with DO NOTHING -> 0 affected rows, original preserved
            let ignored = db.execute_sql(
                "INSERT INTO metrics (id, key, hits, label) VALUES ($1, $2, $3, $4)
                 ON CONFLICT (id) DO NOTHING",
                &[
                    SqlValue::I64(1),
                    SqlValue::Text("req.home".to_owned()),
                    SqlValue::I64(999),
                    SqlValue::Text("ignored".to_owned()),
                ],
            )?;
            assert_eq!(ignored, SqlExecResult::AffectedRows(0));

            // Conflicting PK with DO UPDATE SET using both $param and EXCLUDED.<col>
            let updated = db.execute_sql(
                "INSERT INTO metrics (id, key, hits, label) VALUES ($1, $2, $3, $4)
                 ON CONFLICT (id) DO UPDATE SET hits = EXCLUDED.hits, label = $5",
                &[
                    SqlValue::I64(1),
                    SqlValue::Text("req.home".to_owned()),
                    SqlValue::I64(42),
                    SqlValue::Text("unused".to_owned()),
                    SqlValue::Text("v2".to_owned()),
                ],
            )?;
            assert_eq!(updated, SqlExecResult::AffectedRows(1));

            // Conflict on UNIQUE column (`key`)
            let updated_unique = db.execute_sql(
                "INSERT INTO metrics (id, key, hits, label) VALUES ($1, $2, $3, $4)
                 ON CONFLICT (key) DO UPDATE SET hits = $5",
                &[
                    SqlValue::I64(99),
                    SqlValue::Text("req.home".to_owned()),
                    SqlValue::I64(1),
                    SqlValue::Text("v3".to_owned()),
                    SqlValue::I64(77),
                ],
            )?;
            assert_eq!(updated_unique, SqlExecResult::AffectedRows(1));
        }

        // Reopen from WAL and verify upserted state survived crash-safe recovery!
        {
            let reopened = EmbeddedDatabase::open(&dir)?;
            let rows = reopened.query_sql(
                "SELECT id, key, hits, label FROM metrics WHERE id = $1",
                &[SqlValue::I64(1)],
            )?;
            assert_eq!(rows.len(), 1);
            assert_eq!(rows[0].get_by_name("hits"), Some(&SqlValue::I64(77)));
            assert_eq!(
                rows[0].get_by_name("label"),
                Some(&SqlValue::Text("v2".to_owned()))
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn sql_crud_predicates_or_in_null_order_limit_offset_and_transactions() -> Result<()> {
        let db = EmbeddedDatabase::open_in_memory();

        let created = db.execute_sql(
            "CREATE TABLE IF NOT EXISTS products (
                id INT PRIMARY KEY,
                sku TEXT NOT NULL UNIQUE,
                name TEXT NOT NULL,
                price FLOAT,
                active BOOL NOT NULL,
                raw_tag BLOB
            )",
            &[],
        )?;
        assert_eq!(created, SqlExecResult::AffectedRows(0));

        // Idempotent IF NOT EXISTS
        db.execute_sql(
            "CREATE TABLE IF NOT EXISTS products (id INT PRIMARY KEY, sku TEXT)",
            &[],
        )?;

        // Parameterized INSERT + literal constant INSERT
        let ins = db.execute_sql(
            "INSERT INTO products (id, sku, name, price, active, raw_tag)
             VALUES ($1, $2, $3, $4, $5, $6)",
            &[
                SqlValue::I64(1),
                SqlValue::Text("SKU-001".to_owned()),
                SqlValue::Text("Widget Alpha".to_owned()),
                SqlValue::F64(19.5),
                SqlValue::Bool(true),
                SqlValue::Bytes(vec![0xDE, 0xAD]),
            ],
        )?;
        assert_eq!(ins, SqlExecResult::AffectedRows(1));

        db.execute_sql(
            "INSERT INTO products (id, sku, name, price, active, raw_tag)
             VALUES (2, 'SKU-002', 'Widget Beta', NULL, false, X'cafe'),
                    (3, 'SKU-003', 'Gadget Gamma', 49.0, true, NULL),
                    (4, 'SKU-004', 'Gadget Delta', 12.0, true, X'0102')",
            &[],
        )?;

        // SELECT with OR, IS NULL, ORDER BY DESC, LIMIT, OFFSET
        let rows = db.query_sql(
            "SELECT id, sku, price FROM products
             WHERE price IS NULL OR (active = $1 AND price >= $2)
             ORDER BY id DESC
             LIMIT $3 OFFSET $4",
            &[
                SqlValue::Bool(true),
                SqlValue::F64(15.0),
                SqlValue::I64(2),
                SqlValue::I64(1),
            ],
        )?;
        // Matching ids: 1 (19.5), 2 (NULL), 3 (49.0) -> DESC: [3, 2, 1] -> OFFSET 1 LIMIT 2: [2, 1]
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].get_by_name("id"), Some(&SqlValue::I64(2)));
        assert_eq!(rows[1].get_by_name("id"), Some(&SqlValue::I64(1)));

        // SELECT with IN (...), != / <>, IS NOT NULL
        let in_rows = db.query_sql(
            "SELECT sku FROM products
             WHERE id IN ($1, $2, $3) AND price IS NOT NULL AND sku != $4
             ORDER BY id ASC",
            &[
                SqlValue::I64(1),
                SqlValue::I64(2),
                SqlValue::I64(4),
                SqlValue::Text("SKU-001".to_owned()),
            ],
        )?;
        assert_eq!(in_rows.len(), 1);
        assert_eq!(
            in_rows[0].get_by_name("sku"),
            Some(&SqlValue::Text("SKU-004".to_owned()))
        );

        // Parameterized SQL injection payload is bound strictly as literal text, never executed!
        let injection_attempt = "SKU-001' OR '1'='1'; DROP TABLE products--";
        let blocked_rows = db.query_sql(
            "SELECT id FROM products WHERE sku = $1",
            &[SqlValue::Text(injection_attempt.to_owned())],
        )?;
        assert_eq!(blocked_rows.len(), 0);
        assert!(db.has_table(&Identifier::new("products")?)?);

        // UPDATE with WHERE
        let updated = db.execute_sql(
            "UPDATE products SET price = $1, active = true WHERE id = $2 OR sku = $3",
            &[
                SqlValue::F64(25.0),
                SqlValue::I64(2),
                SqlValue::Text("SKU-004".to_owned()),
            ],
        )?;
        assert_eq!(updated, SqlExecResult::AffectedRows(2));

        // Transaction rollback isolates SQL mutations
        {
            let mut tx = db.begin_tx()?;
            let del = tx.execute_sql("DELETE FROM products WHERE id <> $1", &[SqlValue::I64(1)])?;
            assert_eq!(del, SqlExecResult::AffectedRows(3));
            assert_eq!(tx.query_sql("SELECT * FROM products", &[])?.len(), 1);
            tx.rollback()?;
        }
        assert_eq!(db.query_sql("SELECT * FROM products", &[])?.len(), 4);

        // Committed DELETE
        let deleted = db.execute_sql(
            "DELETE FROM products WHERE price < $1",
            &[SqlValue::F64(20.0)],
        )?;
        assert_eq!(deleted, SqlExecResult::AffectedRows(1));
        assert_eq!(db.query_sql("SELECT id FROM products", &[])?.len(), 3);
        Ok(())
    }

    #[test]
    fn explain_select_uses_btree_index_seek_and_primary_key_seek() -> Result<()> {
        let db = EmbeddedDatabase::open_in_memory();
        db.execute_sql(
            "CREATE TABLE orders (id INT PRIMARY KEY, customer TEXT NOT NULL, amount INT NOT NULL)",
            &[],
        )?;
        db.create_index(&CreateIndexSpec::new(
            "idx_orders_customer",
            "orders",
            ["customer"],
        )?)?;
        db.create_index(&CreateIndexSpec::new(
            "idx_orders_amount",
            "orders",
            ["amount"],
        )?)?;

        for i in 1..=10 {
            db.execute_sql(
                "INSERT INTO orders (id, customer, amount) VALUES ($1, $2, $3)",
                &[
                    SqlValue::I64(i),
                    SqlValue::Text(format!("cust-{i}")),
                    SqlValue::I64(i * 100),
                ],
            )?;
        }

        // Secondary B-Tree IndexSeek via EXPLAIN SELECT
        let explain_res = db.execute_sql(
            "EXPLAIN SELECT id, amount FROM orders WHERE customer = $1",
            &[SqlValue::Text("cust-7".to_owned())],
        )?;
        let plan = explain_res.into_explain()?;
        assert_eq!(
            plan.access_path,
            AccessPath::IndexSeek {
                table: Identifier::new("orders")?,
                index_name: Identifier::new("idx_orders_customer")?,
                columns: vec![Identifier::new("customer")?],
            }
        );

        // PrimaryKeySeek via explain_sql
        let pk_plan = db.explain_sql(
            "EXPLAIN SELECT * FROM orders WHERE id = $1",
            &[SqlValue::I64(5)],
        )?;
        assert_eq!(
            pk_plan.access_path,
            AccessPath::PrimaryKeySeek {
                table: Identifier::new("orders")?,
            }
        );

        // B-Tree IndexRangeScan via explain_sql
        let range_plan = db.explain_sql(
            "EXPLAIN SELECT id FROM orders WHERE amount >= $1 AND amount <= $2",
            &[SqlValue::I64(300), SqlValue::I64(700)],
        )?;
        assert_eq!(
            range_plan.access_path,
            AccessPath::IndexRangeScan {
                table: Identifier::new("orders")?,
                index_name: Identifier::new("idx_orders_amount")?,
                columns: vec![Identifier::new("amount")?],
            }
        );
        Ok(())
    }

    #[test]
    fn parser_rejects_multistatement_smuggling_and_dos_limits_with_line_column() -> Result<()> {
        // Multi-statement smuggling rejected with exact line/column at ';'
        let Err(err) = parse_sql("SELECT * FROM users;\nDROP TABLE users") else {
            return Err(ForgeError::foundation(
                1199,
                "multi-statement smuggling must fail",
            ));
        };
        assert_eq!(err.line, 1);
        assert_eq!(err.column, 20);
        assert!(err.message.contains("multi-statement"));

        // Comment smuggling rejected
        let Err(comment_err) = parse_sql("SELECT * FROM users -- bypass") else {
            return Err(ForgeError::foundation(
                1199,
                "SQL comments must be rejected",
            ));
        };
        assert_eq!(comment_err.line, 1);
        assert_eq!(comment_err.column, 21);

        // max_sql_bytes DoS guard
        let small_limits = SqlParserLimits::new().with_max_sql_bytes(16);
        let Err(len_err) = parse_sql_with_limits("SELECT id, name FROM accounts", small_limits)
        else {
            return Err(ForgeError::foundation(1199, "oversized SQL must fail"));
        };
        assert!(len_err.message.contains("max_sql_bytes"));

        // max_expr_depth DoS guard (deep parentheses)
        let shallow = SqlParserLimits::new().with_max_expr_depth(4);
        let deep_sql = "SELECT * FROM t WHERE (((((a = $1)))))";
        let Err(depth_err) = parse_sql_with_limits(deep_sql, shallow) else {
            return Err(ForgeError::foundation(1199, "deep expression must fail"));
        };
        assert!(depth_err.message.contains("max_expr_depth"));

        // $0 parameter rejected
        let Err(zero_param) = parse_sql("SELECT * FROM t WHERE id = $0") else {
            return Err(ForgeError::foundation(1199, "$0 must fail"));
        };
        assert_eq!(zero_param.line, 1);
        assert_eq!(zero_param.column, 28);
        Ok(())
    }
}
