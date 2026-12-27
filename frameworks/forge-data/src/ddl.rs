//! Type-safe, multi-dialect SQL DDL schema builder for `forge-data`.
//!
//! Strictly validates every table, column, constraint, and index name through
//! [`Identifier`] before emitting dialect-quoted DDL for [`SqlDialect::Ansi`],
//! [`SqlDialect::Postgres`], [`SqlDialect::SqlServer`], and
//! [`SqlDialect::Sqlite`].
//!
//! # Provided Types
//!
//! - [`ColumnType`]: portable logical column types mapped to dialect-native SQL
//!   types (`TEXT`/`NVARCHAR(MAX)`, `VARCHAR(n)`/`NVARCHAR(n)`, `BIGINT`,
//!   `BLOB`/`BYTEA`/`VARBINARY(MAX)`, `TIMESTAMP`/`TIMESTAMPTZ`/`DATETIME2`,
//!   `BOOLEAN`/`BIT`/`INTEGER`, `DOUBLE PRECISION`/`FLOAT`/`REAL`, `DECIMAL`).
//! - [`ReferentialAction`]: `NO ACTION`, `RESTRICT`, `CASCADE`, `SET NULL`.
//! - [`DefaultValue`]: injection-safe typed column default expressions.
//! - [`ColumnDef`] and [`ForeignKeyDef`]: validated column and foreign-key
//!   definitions.
//! - [`CreateTableBuilder`], [`CreateIndexBuilder`], [`AlterTableAddColumn`],
//!   and [`DropTableBuilder`]: fluent DDL builders returning structured
//!   [`ForgeError`]s on invalid identifiers, duplicate columns, `VarChar(0)`,
//!   invalid `Decimal` precision/scale, or inconsistent constraints.

use core::fmt::Write as _;
use std::collections::BTreeSet;

use forge_foundation::{ForgeError, Result};
use serde::{Deserialize, Serialize};

use crate::ERR_DATA_INVALID_DDL;
use crate::identifier::Identifier;
use crate::query::SqlDialect;

/// Maximum supported decimal precision across ANSI SQL, `PostgreSQL`, and SQL Server.
pub const MAX_DECIMAL_PRECISION: u8 = 38;

/// Trait accepting either an already-validated [`Identifier`] or a string
/// validated through [`Identifier::new`].
pub trait IntoIdentifier {
    /// Converts `self` into a strictly validated [`Identifier`].
    ///
    /// # Errors
    ///
    /// Returns [`crate::ERR_DATA_INVALID_IDENTIFIER`] if validation fails.
    fn into_identifier(self) -> Result<Identifier>;
}

impl IntoIdentifier for Identifier {
    fn into_identifier(self) -> Result<Identifier> {
        Ok(self)
    }
}

impl IntoIdentifier for &Identifier {
    fn into_identifier(self) -> Result<Identifier> {
        Ok(self.clone())
    }
}

impl IntoIdentifier for &str {
    fn into_identifier(self) -> Result<Identifier> {
        Identifier::new(self)
    }
}

impl IntoIdentifier for String {
    fn into_identifier(self) -> Result<Identifier> {
        Identifier::new(self)
    }
}

/// Portable logical SQL column data type rendered per [`SqlDialect`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ColumnType {
    /// 32-bit signed integer (`INTEGER` / `INT`).
    Integer,
    /// 64-bit signed integer (`BIGINT`).
    BigInt,
    /// Unbounded UTF-8 text (`TEXT` / `NVARCHAR(MAX)`).
    Text,
    /// Length-bounded string (`VARCHAR(n)` / `NVARCHAR(n)`). Length must be `>= 1`.
    VarChar(u32),
    /// Boolean value (`BOOLEAN` / `BIT` / `INTEGER`).
    Boolean,
    /// 64-bit IEEE-754 floating-point number (`DOUBLE PRECISION` / `FLOAT` / `REAL`).
    Double,
    /// Fixed-point exact decimal (`DECIMAL(precision, scale)`).
    /// Requires `1 <= precision <= 38` and `scale <= precision`.
    Decimal {
        /// Total number of significant decimal digits (`1..=38`).
        precision: u8,
        /// Number of fractional decimal digits (`0..=precision`).
        scale: u8,
    },
    /// Binary large object (`BLOB` / `BYTEA` / `VARBINARY(MAX)`).
    Blob,
    /// UTC timestamp (`TIMESTAMP` / `TIMESTAMPTZ` / `DATETIME2` / `TEXT`).
    TimestampUtc,
}

impl ColumnType {
    /// Validates column type parameters (`VarChar(0)` and invalid `Decimal`
    /// precision/scale are rejected).
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_INVALID_DDL`] if `VarChar(0)` or an invalid
    /// `Decimal { precision, scale }` is supplied.
    pub fn validate(self) -> Result<()> {
        match self {
            Self::VarChar(0) => Err(ddl_error("VarChar length must be at least 1")),
            Self::Decimal { precision, scale } => {
                if precision == 0 || precision > MAX_DECIMAL_PRECISION {
                    return Err(ddl_error(format!(
                        "Decimal precision must be in 1..={MAX_DECIMAL_PRECISION}, got {precision}"
                    )));
                }
                if scale > precision {
                    return Err(ddl_error(format!(
                        "Decimal scale ({scale}) must not exceed precision ({precision})"
                    )));
                }
                Ok(())
            }
            Self::Integer
            | Self::BigInt
            | Self::Text
            | Self::VarChar(_)
            | Self::Boolean
            | Self::Double
            | Self::Blob
            | Self::TimestampUtc => Ok(()),
        }
    }

    /// Renders this logical type into the accurate SQL type syntax for `dialect`.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_INVALID_DDL`] if [`Self::validate`] fails.
    pub fn to_sql(self, dialect: SqlDialect) -> Result<String> {
        self.validate()?;
        let sql = match (self, dialect) {
            (Self::Integer, SqlDialect::SqlServer) => String::from("INT"),
            (Self::Integer, SqlDialect::Ansi | SqlDialect::Postgres | SqlDialect::Sqlite) => {
                String::from("INTEGER")
            }

            (Self::BigInt, _) => String::from("BIGINT"),

            (Self::Text, SqlDialect::SqlServer) => String::from("NVARCHAR(MAX)"),
            (Self::Text, SqlDialect::Ansi | SqlDialect::Postgres | SqlDialect::Sqlite) => {
                String::from("TEXT")
            }

            (Self::VarChar(len), SqlDialect::SqlServer) => format!("NVARCHAR({len})"),
            (Self::VarChar(len), SqlDialect::Ansi | SqlDialect::Postgres | SqlDialect::Sqlite) => {
                format!("VARCHAR({len})")
            }

            (Self::Boolean, SqlDialect::Ansi | SqlDialect::Postgres) => String::from("BOOLEAN"),
            (Self::Boolean, SqlDialect::SqlServer) => String::from("BIT"),
            (Self::Boolean, SqlDialect::Sqlite) => String::from("INTEGER"),

            (Self::Double, SqlDialect::Ansi | SqlDialect::Postgres) => {
                String::from("DOUBLE PRECISION")
            }
            (Self::Double, SqlDialect::SqlServer) => String::from("FLOAT"),
            (Self::Double, SqlDialect::Sqlite) => String::from("REAL"),

            (Self::Decimal { precision, scale }, _) => format!("DECIMAL({precision}, {scale})"),

            (Self::Blob, SqlDialect::Ansi | SqlDialect::Sqlite) => String::from("BLOB"),
            (Self::Blob, SqlDialect::Postgres) => String::from("BYTEA"),
            (Self::Blob, SqlDialect::SqlServer) => String::from("VARBINARY(MAX)"),

            (Self::TimestampUtc, SqlDialect::Ansi) => String::from("TIMESTAMP"),
            (Self::TimestampUtc, SqlDialect::Postgres) => String::from("TIMESTAMPTZ"),
            (Self::TimestampUtc, SqlDialect::SqlServer) => String::from("DATETIME2"),
            (Self::TimestampUtc, SqlDialect::Sqlite) => String::from("TEXT"),
        };
        Ok(sql)
    }
}

/// Foreign key referential action for `ON DELETE` and `ON UPDATE` clauses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ReferentialAction {
    /// `NO ACTION`.
    NoAction,
    /// `RESTRICT`.
    Restrict,
    /// `CASCADE`.
    Cascade,
    /// `SET NULL`.
    SetNull,
}

impl ReferentialAction {
    /// Returns the canonical SQL keywords for this referential action.
    pub const fn as_sql(self) -> &'static str {
        match self {
            Self::NoAction => "NO ACTION",
            Self::Restrict => "RESTRICT",
            Self::Cascade => "CASCADE",
            Self::SetNull => "SET NULL",
        }
    }
}

/// Type-safe SQL column `DEFAULT` value avoiding raw SQL interpolation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum DefaultValue {
    /// SQL `NULL`.
    Null,
    /// Boolean literal (`TRUE`/`FALSE` or `1`/`0` depending on dialect).
    Bool(bool),
    /// Signed 64-bit integer literal.
    Int(i64),
    /// Finite 64-bit floating-point literal.
    Float(f64),
    /// Single-quoted SQL string literal with `'` escaped as `''`.
    Text(String),
    /// Current UTC timestamp (`CURRENT_TIMESTAMP` / `SYSUTCDATETIME()`).
    CurrentTimestamp,
}

impl DefaultValue {
    fn to_sql(&self, dialect: SqlDialect) -> Result<String> {
        match self {
            Self::Null => Ok(String::from("NULL")),
            Self::Bool(b) => match dialect {
                SqlDialect::Ansi | SqlDialect::Postgres => {
                    Ok(String::from(if *b { "TRUE" } else { "FALSE" }))
                }
                SqlDialect::SqlServer | SqlDialect::Sqlite => {
                    Ok(String::from(if *b { "1" } else { "0" }))
                }
            },
            Self::Int(v) => Ok(v.to_string()),
            Self::Float(v) => {
                if !v.is_finite() {
                    return Err(ddl_error(format!(
                        "DEFAULT float literal must be finite, got {v}"
                    )));
                }
                let normalized = if *v == 0.0 { 0.0 } else { *v };
                Ok(normalized.to_string())
            }
            Self::Text(text) => {
                if text.contains('\0') {
                    return Err(ddl_error("DEFAULT text literal must not contain NUL bytes"));
                }
                let escaped = text.replace('\'', "''");
                match dialect {
                    SqlDialect::SqlServer => Ok(format!("N'{escaped}'")),
                    SqlDialect::Ansi | SqlDialect::Postgres | SqlDialect::Sqlite => {
                        Ok(format!("'{escaped}'"))
                    }
                }
            }
            Self::CurrentTimestamp => match dialect {
                SqlDialect::SqlServer => Ok(String::from("SYSUTCDATETIME()")),
                SqlDialect::Ansi | SqlDialect::Postgres | SqlDialect::Sqlite => {
                    Ok(String::from("CURRENT_TIMESTAMP"))
                }
            },
        }
    }
}

/// Validated DDL column definition for [`CreateTableBuilder`] and
/// [`AlterTableAddColumn`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ColumnDef {
    /// Validated SQL column identifier.
    pub name: Identifier,
    /// Portable logical column type.
    pub col_type: ColumnType,
    /// Whether `NULL` values are permitted (default `false` -> `NOT NULL`).
    pub nullable: bool,
    /// Whether this column declares an inline `PRIMARY KEY` constraint.
    pub primary_key: bool,
    /// Whether this column declares an inline `UNIQUE` constraint.
    pub unique: bool,
    /// Optional type-safe `DEFAULT` value.
    pub default: Option<DefaultValue>,
}

impl ColumnDef {
    /// Constructs a validated non-nullable [`ColumnDef`].
    ///
    /// # Errors
    ///
    /// Returns [`crate::ERR_DATA_INVALID_IDENTIFIER`] if `name` is invalid, or
    /// [`ERR_DATA_INVALID_DDL`] if `col_type` fails validation.
    pub fn new(name: impl IntoIdentifier, col_type: ColumnType) -> Result<Self> {
        let name = name.into_identifier()?;
        col_type.validate()?;
        Ok(Self {
            name,
            col_type,
            nullable: false,
            primary_key: false,
            unique: false,
            default: None,
        })
    }

    /// Marks this column as nullable (`NULL` permitted).
    #[must_use]
    pub const fn nullable(mut self) -> Self {
        self.nullable = true;
        self
    }

    /// Marks this column as `NOT NULL`.
    #[must_use]
    pub const fn not_null(mut self) -> Self {
        self.nullable = false;
        self
    }

    /// Explicitly sets whether this column permits `NULL`.
    #[must_use]
    pub const fn with_nullable(mut self, nullable: bool) -> Self {
        self.nullable = nullable;
        self
    }

    /// Marks this column as an inline `PRIMARY KEY` (implies `NOT NULL`).
    #[must_use]
    pub const fn primary_key(mut self) -> Self {
        self.primary_key = true;
        self.nullable = false;
        self
    }

    /// Marks this column as `UNIQUE`.
    #[must_use]
    pub const fn unique(mut self) -> Self {
        self.unique = true;
        self
    }

    /// Attaches a type-safe [`DefaultValue`] to this column.
    #[must_use]
    pub fn default(mut self, value: DefaultValue) -> Self {
        self.default = Some(value);
        self
    }

    fn format_sql(&self, dialect: SqlDialect) -> Result<String> {
        self.col_type.validate()?;
        if self.primary_key && self.nullable {
            return Err(ddl_error(format!(
                "PRIMARY KEY column '{}' cannot be nullable",
                self.name
            ))
            .with_context(self.name.as_str()));
        }
        if !self.nullable && matches!(self.default, Some(DefaultValue::Null)) {
            return Err(ddl_error(format!(
                "NOT NULL column '{}' cannot have DEFAULT NULL",
                self.name
            ))
            .with_context(self.name.as_str()));
        }

        let mut out = format!(
            "{} {}",
            self.name.quote(dialect),
            self.col_type.to_sql(dialect)?
        );

        if !self.nullable {
            out.push_str(" NOT NULL");
        }
        if self.primary_key {
            out.push_str(" PRIMARY KEY");
        }
        if self.unique {
            out.push_str(" UNIQUE");
        }
        if let Some(default_val) = &self.default {
            let rendered = default_val.to_sql(dialect)?;
            let _ = write!(out, " DEFAULT {rendered}");
        }

        Ok(out)
    }
}

/// Validated foreign key constraint definition for [`CreateTableBuilder`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForeignKeyDef {
    /// Optional validated `CONSTRAINT <name>` identifier.
    pub constraint_name: Option<Identifier>,
    /// Local table columns forming the foreign key.
    pub columns: Vec<Identifier>,
    /// Referenced parent table identifier.
    pub ref_table: Identifier,
    /// Referenced parent table columns (matching `columns.len()`).
    pub ref_columns: Vec<Identifier>,
    /// Optional `ON DELETE` referential action.
    pub on_delete: Option<ReferentialAction>,
    /// Optional `ON UPDATE` referential action.
    pub on_update: Option<ReferentialAction>,
}

impl ForeignKeyDef {
    /// Creates a validated single-column [`ForeignKeyDef`].
    ///
    /// # Errors
    ///
    /// Returns [`crate::ERR_DATA_INVALID_IDENTIFIER`] if any identifier is invalid.
    pub fn new(
        column: impl IntoIdentifier,
        ref_table: impl IntoIdentifier,
        ref_column: impl IntoIdentifier,
    ) -> Result<Self> {
        Ok(Self {
            constraint_name: None,
            columns: vec![column.into_identifier()?],
            ref_table: ref_table.into_identifier()?,
            ref_columns: vec![ref_column.into_identifier()?],
            on_delete: None,
            on_update: None,
        })
    }

    /// Creates a validated composite (multi-column) [`ForeignKeyDef`].
    ///
    /// # Errors
    ///
    /// Returns [`crate::ERR_DATA_INVALID_IDENTIFIER`] if any identifier is
    /// invalid, or [`ERR_DATA_INVALID_DDL`] if either column list is empty,
    /// their lengths differ, or duplicate columns appear within either list.
    pub fn composite<C, R>(
        columns: impl IntoIterator<Item = C>,
        ref_table: impl IntoIdentifier,
        ref_columns: impl IntoIterator<Item = R>,
    ) -> Result<Self>
    where
        C: IntoIdentifier,
        R: IntoIdentifier,
    {
        let cols: Vec<Identifier> = columns
            .into_iter()
            .map(IntoIdentifier::into_identifier)
            .collect::<Result<_>>()?;
        let ref_cols: Vec<Identifier> = ref_columns
            .into_iter()
            .map(IntoIdentifier::into_identifier)
            .collect::<Result<_>>()?;
        let ref_table = ref_table.into_identifier()?;

        validate_fk_columns(&cols, &ref_cols)?;

        Ok(Self {
            constraint_name: None,
            columns: cols,
            ref_table,
            ref_columns: ref_cols,
            on_delete: None,
            on_update: None,
        })
    }

    /// Attaches a validated `CONSTRAINT <name>` identifier to this foreign key.
    ///
    /// # Errors
    ///
    /// Returns [`crate::ERR_DATA_INVALID_IDENTIFIER`] if `name` is invalid.
    pub fn with_constraint_name(mut self, name: impl IntoIdentifier) -> Result<Self> {
        self.constraint_name = Some(name.into_identifier()?);
        Ok(self)
    }

    /// Sets the `ON DELETE` [`ReferentialAction`].
    #[must_use]
    pub const fn on_delete(mut self, action: ReferentialAction) -> Self {
        self.on_delete = Some(action);
        self
    }

    /// Sets the `ON UPDATE` [`ReferentialAction`].
    #[must_use]
    pub const fn on_update(mut self, action: ReferentialAction) -> Self {
        self.on_update = Some(action);
        self
    }

    fn format_sql(&self, dialect: SqlDialect) -> Result<String> {
        validate_fk_columns(&self.columns, &self.ref_columns)?;

        let mut out = String::new();
        if let Some(name) = &self.constraint_name {
            let _ = write!(out, "CONSTRAINT {} ", name.quote(dialect));
        }

        let local_cols = quote_ident_list(&self.columns, dialect);
        let ref_cols = quote_ident_list(&self.ref_columns, dialect);
        let _ = write!(
            out,
            "FOREIGN KEY ({local_cols}) REFERENCES {} ({ref_cols})",
            self.ref_table.quote(dialect)
        );

        if let Some(action) = self.on_delete {
            let _ = write!(out, " ON DELETE {}", action.as_sql());
        }
        if let Some(action) = self.on_update {
            let _ = write!(out, " ON UPDATE {}", action.as_sql());
        }

        Ok(out)
    }
}

/// Fluent multi-dialect `CREATE TABLE` DDL builder.
#[derive(Debug, Clone, PartialEq)]
pub struct CreateTableBuilder {
    dialect: SqlDialect,
    table: Identifier,
    if_not_exists: bool,
    columns: Vec<ColumnDef>,
    primary_key: Vec<Identifier>,
    foreign_keys: Vec<ForeignKeyDef>,
}

impl CreateTableBuilder {
    /// Starts a `CREATE TABLE` builder for `table` targeting `dialect`.
    ///
    /// # Errors
    ///
    /// Returns [`crate::ERR_DATA_INVALID_IDENTIFIER`] if `table` is invalid.
    pub fn new(dialect: SqlDialect, table: impl IntoIdentifier) -> Result<Self> {
        Ok(Self {
            dialect,
            table: table.into_identifier()?,
            if_not_exists: false,
            columns: Vec::new(),
            primary_key: Vec::new(),
            foreign_keys: Vec::new(),
        })
    }

    /// Returns the target [`SqlDialect`].
    pub const fn dialect(&self) -> SqlDialect {
        self.dialect
    }

    /// Returns the validated target table [`Identifier`].
    pub const fn table(&self) -> &Identifier {
        &self.table
    }

    /// Returns whether `IF NOT EXISTS` creation semantics are enabled.
    pub const fn is_if_not_exists(&self) -> bool {
        self.if_not_exists
    }

    /// Returns the configured column definitions in declaration order.
    pub fn column_defs(&self) -> &[ColumnDef] {
        &self.columns
    }

    /// Returns the table-level `PRIMARY KEY` column list (empty if unset or inline).
    pub fn primary_key_columns(&self) -> &[Identifier] {
        &self.primary_key
    }

    /// Returns the configured [`ForeignKeyDef`] constraints.
    pub fn foreign_key_defs(&self) -> &[ForeignKeyDef] {
        &self.foreign_keys
    }

    /// Enables dialect-appropriate `IF NOT EXISTS` creation semantics.
    #[must_use]
    pub const fn if_not_exists(mut self) -> Self {
        self.if_not_exists = true;
        self
    }

    /// Explicitly configures `IF NOT EXISTS` creation semantics.
    #[must_use]
    pub const fn with_if_not_exists(mut self, enabled: bool) -> Self {
        self.if_not_exists = enabled;
        self
    }

    /// Appends a [`ColumnDef`] to the table definition.
    #[must_use]
    pub fn column(mut self, column: ColumnDef) -> Self {
        self.columns.push(column);
        self
    }

    /// Appends multiple [`ColumnDef`]s to the table definition.
    #[must_use]
    pub fn columns(mut self, columns: impl IntoIterator<Item = ColumnDef>) -> Self {
        self.columns.extend(columns);
        self
    }

    /// Declares a table-level (single or composite) `PRIMARY KEY (...)` clause.
    ///
    /// # Errors
    ///
    /// Returns [`crate::ERR_DATA_INVALID_IDENTIFIER`] if any column name is
    /// invalid, or [`ERR_DATA_INVALID_DDL`] if `columns` is empty or contains
    /// duplicate column names.
    pub fn primary_key<I: IntoIdentifier>(
        mut self,
        columns: impl IntoIterator<Item = I>,
    ) -> Result<Self> {
        let cols: Vec<Identifier> = columns
            .into_iter()
            .map(IntoIdentifier::into_identifier)
            .collect::<Result<_>>()?;
        if cols.is_empty() {
            return Err(ddl_error(
                "table-level PRIMARY KEY requires at least one column",
            ));
        }
        ensure_unique_identifiers(&cols, "PRIMARY KEY")?;
        self.primary_key = cols;
        Ok(self)
    }

    /// Appends a validated [`ForeignKeyDef`] to the table definition.
    #[must_use]
    pub fn foreign_key(mut self, fk: ForeignKeyDef) -> Self {
        self.foreign_keys.push(fk);
        self
    }

    /// Validates all table columns and constraints and compiles the dialect-specific
    /// `CREATE TABLE` DDL string.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_INVALID_DDL`] if:
    /// - No columns are defined.
    /// - Duplicate column names exist (ASCII case-insensitive).
    /// - Any column has an invalid [`ColumnType`] or [`DefaultValue`].
    /// - Multiple inline `PRIMARY KEY` columns or both inline and table-level
    ///   `PRIMARY KEY` constraints are specified.
    /// - Any table-level `PRIMARY KEY` or [`ForeignKeyDef`] references an
    ///   undefined column or repeats a constraint name.
    pub fn build(&self) -> Result<String> {
        if self.columns.is_empty() {
            return Err(ddl_error("CREATE TABLE requires at least one column")
                .with_context(self.table.as_str()));
        }

        let mut seen_cols = BTreeSet::new();
        let mut inline_pk_count = 0_usize;
        let mut clauses = Vec::with_capacity(
            self.columns.len()
                + usize::from(!self.primary_key.is_empty())
                + self.foreign_keys.len(),
        );

        for col in &self.columns {
            let key = col.name.as_str().to_ascii_lowercase();
            if !seen_cols.insert(key) {
                return Err(ddl_error(format!(
                    "duplicate column name '{}' in table '{}'",
                    col.name, self.table
                ))
                .with_context(col.name.as_str()));
            }
            if col.primary_key {
                inline_pk_count += 1;
            }
            clauses.push(col.format_sql(self.dialect)?);
        }

        if inline_pk_count > 1 {
            return Err(ddl_error(format!(
                "table '{}' defines multiple inline PRIMARY KEY columns; use CreateTableBuilder::primary_key for composite keys",
                self.table
            ))
            .with_context(self.table.as_str()));
        }

        if !self.primary_key.is_empty() {
            if inline_pk_count > 0 {
                return Err(ddl_error(format!(
                    "table '{}' defines both an inline PRIMARY KEY and a table-level PRIMARY KEY",
                    self.table
                ))
                .with_context(self.table.as_str()));
            }
            ensure_unique_identifiers(&self.primary_key, "PRIMARY KEY")?;
            for pk_col in &self.primary_key {
                if !seen_cols.contains(&pk_col.as_str().to_ascii_lowercase()) {
                    return Err(ddl_error(format!(
                        "PRIMARY KEY column '{}' is not defined in table '{}'",
                        pk_col, self.table
                    ))
                    .with_context(pk_col.as_str()));
                }
            }
            clauses.push(format!(
                "PRIMARY KEY ({})",
                quote_ident_list(&self.primary_key, self.dialect)
            ));
        }

        let mut seen_constraints = BTreeSet::new();
        for fk in &self.foreign_keys {
            if let Some(name) = &fk.constraint_name {
                let key = name.as_str().to_ascii_lowercase();
                if !seen_constraints.insert(key) {
                    return Err(ddl_error(format!(
                        "duplicate constraint name '{}' in table '{}'",
                        name, self.table
                    ))
                    .with_context(name.as_str()));
                }
            }
            for col in &fk.columns {
                if !seen_cols.contains(&col.as_str().to_ascii_lowercase()) {
                    return Err(ddl_error(format!(
                        "FOREIGN KEY column '{}' is not defined in table '{}'",
                        col, self.table
                    ))
                    .with_context(col.as_str()));
                }
            }
            clauses.push(fk.format_sql(self.dialect)?);
        }

        let quoted_table = self.table.quote(self.dialect);
        let body = clauses.join(", ");

        let sql = match (self.dialect, self.if_not_exists) {
            (SqlDialect::SqlServer, true) => {
                format!(
                    "IF OBJECT_ID(N'{quoted_table}', N'U') IS NULL CREATE TABLE {quoted_table} ({body})"
                )
            }
            (SqlDialect::Ansi | SqlDialect::Postgres | SqlDialect::Sqlite, true) => {
                format!("CREATE TABLE IF NOT EXISTS {quoted_table} ({body})")
            }
            (_, false) => format!("CREATE TABLE {quoted_table} ({body})"),
        };

        Ok(sql)
    }
}

/// Fluent multi-dialect `CREATE [UNIQUE] INDEX` DDL builder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreateIndexBuilder {
    dialect: SqlDialect,
    index_name: Identifier,
    table: Identifier,
    unique: bool,
    if_not_exists: bool,
    columns: Vec<Identifier>,
}

impl CreateIndexBuilder {
    /// Starts a `CREATE INDEX` builder for `index_name` on `table`.
    ///
    /// # Errors
    ///
    /// Returns [`crate::ERR_DATA_INVALID_IDENTIFIER`] if `index_name` or
    /// `table` is invalid.
    pub fn new(
        dialect: SqlDialect,
        index_name: impl IntoIdentifier,
        table: impl IntoIdentifier,
    ) -> Result<Self> {
        Ok(Self {
            dialect,
            index_name: index_name.into_identifier()?,
            table: table.into_identifier()?,
            unique: false,
            if_not_exists: false,
            columns: Vec::new(),
        })
    }

    /// Returns the target [`SqlDialect`].
    pub const fn dialect(&self) -> SqlDialect {
        self.dialect
    }

    /// Returns the validated index [`Identifier`].
    pub const fn index_name(&self) -> &Identifier {
        &self.index_name
    }

    /// Returns the validated target table [`Identifier`].
    pub const fn table(&self) -> &Identifier {
        &self.table
    }

    /// Returns whether this index is `UNIQUE`.
    pub const fn is_unique(&self) -> bool {
        self.unique
    }

    /// Returns whether `IF NOT EXISTS` creation semantics are enabled.
    pub const fn is_if_not_exists(&self) -> bool {
        self.if_not_exists
    }

    /// Returns the configured indexed columns in declaration order.
    pub fn column_list(&self) -> &[Identifier] {
        &self.columns
    }

    /// Marks the index as `UNIQUE`.
    #[must_use]
    pub const fn unique(mut self) -> Self {
        self.unique = true;
        self
    }

    /// Explicitly configures whether the index is `UNIQUE`.
    #[must_use]
    pub const fn with_unique(mut self, unique: bool) -> Self {
        self.unique = unique;
        self
    }

    /// Enables dialect-appropriate `IF NOT EXISTS` index creation semantics.
    #[must_use]
    pub const fn if_not_exists(mut self) -> Self {
        self.if_not_exists = true;
        self
    }

    /// Explicitly configures `IF NOT EXISTS` index creation semantics.
    #[must_use]
    pub const fn with_if_not_exists(mut self, enabled: bool) -> Self {
        self.if_not_exists = enabled;
        self
    }

    /// Appends a single validated indexed column.
    ///
    /// # Errors
    ///
    /// Returns [`crate::ERR_DATA_INVALID_IDENTIFIER`] if `column` is invalid.
    pub fn column(mut self, column: impl IntoIdentifier) -> Result<Self> {
        self.columns.push(column.into_identifier()?);
        Ok(self)
    }

    /// Appends multiple validated indexed columns.
    ///
    /// # Errors
    ///
    /// Returns [`crate::ERR_DATA_INVALID_IDENTIFIER`] if any column name is invalid.
    pub fn columns<I: IntoIdentifier>(
        mut self,
        columns: impl IntoIterator<Item = I>,
    ) -> Result<Self> {
        for col in columns {
            self.columns.push(col.into_identifier()?);
        }
        Ok(self)
    }

    /// Validates index columns and compiles the dialect-specific `CREATE INDEX` DDL.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_INVALID_DDL`] if no columns are specified or duplicate
    /// column names exist.
    pub fn build(&self) -> Result<String> {
        if self.columns.is_empty() {
            return Err(ddl_error("CREATE INDEX requires at least one column")
                .with_context(self.index_name.as_str()));
        }
        ensure_unique_identifiers(&self.columns, "CREATE INDEX")?;

        let unique_kw = if self.unique { "UNIQUE " } else { "" };
        let quoted_index = self.index_name.quote(self.dialect);
        let quoted_table = self.table.quote(self.dialect);
        let cols = quote_ident_list(&self.columns, self.dialect);

        let sql = match (self.dialect, self.if_not_exists) {
            (SqlDialect::SqlServer, true) => format!(
                "IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'{}' AND object_id = OBJECT_ID(N'{quoted_table}')) CREATE {unique_kw}INDEX {quoted_index} ON {quoted_table} ({cols})",
                self.index_name.as_str()
            ),
            (SqlDialect::Ansi | SqlDialect::Postgres | SqlDialect::Sqlite, true) => {
                format!(
                    "CREATE {unique_kw}INDEX IF NOT EXISTS {quoted_index} ON {quoted_table} ({cols})"
                )
            }
            (_, false) => {
                format!("CREATE {unique_kw}INDEX {quoted_index} ON {quoted_table} ({cols})")
            }
        };

        Ok(sql)
    }
}

/// Multi-dialect `ALTER TABLE ... ADD [COLUMN]` DDL builder.
#[derive(Debug, Clone, PartialEq)]
pub struct AlterTableAddColumn {
    dialect: SqlDialect,
    table: Identifier,
    column: ColumnDef,
}

impl AlterTableAddColumn {
    /// Creates an [`AlterTableAddColumn`] statement targeting `table` in `dialect`.
    ///
    /// # Errors
    ///
    /// Returns [`crate::ERR_DATA_INVALID_IDENTIFIER`] if `table` is invalid, or
    /// [`ERR_DATA_INVALID_DDL`] if `column.col_type` fails validation.
    pub fn new(dialect: SqlDialect, table: impl IntoIdentifier, column: ColumnDef) -> Result<Self> {
        let table = table.into_identifier()?;
        column.col_type.validate()?;
        Ok(Self {
            dialect,
            table,
            column,
        })
    }

    /// Validates the column definition and compiles the dialect-specific
    /// `ALTER TABLE` statement.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_INVALID_DDL`] if column validation fails.
    pub fn build(&self) -> Result<String> {
        let col_sql = self.column.format_sql(self.dialect)?;
        let quoted_table = self.table.quote(self.dialect);
        let sql = match self.dialect {
            SqlDialect::SqlServer => format!("ALTER TABLE {quoted_table} ADD {col_sql}"),
            SqlDialect::Ansi | SqlDialect::Postgres | SqlDialect::Sqlite => {
                format!("ALTER TABLE {quoted_table} ADD COLUMN {col_sql}")
            }
        };
        Ok(sql)
    }
}

/// Fluent multi-dialect `DROP TABLE` DDL builder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DropTableBuilder {
    dialect: SqlDialect,
    table: Identifier,
    if_exists: bool,
    cascade: bool,
}

impl DropTableBuilder {
    /// Starts a `DROP TABLE` builder for `table` targeting `dialect`.
    ///
    /// # Errors
    ///
    /// Returns [`crate::ERR_DATA_INVALID_IDENTIFIER`] if `table` is invalid.
    pub fn new(dialect: SqlDialect, table: impl IntoIdentifier) -> Result<Self> {
        Ok(Self {
            dialect,
            table: table.into_identifier()?,
            if_exists: false,
            cascade: false,
        })
    }

    /// Adds `IF EXISTS` to the `DROP TABLE` statement.
    #[must_use]
    pub const fn if_exists(mut self) -> Self {
        self.if_exists = true;
        self
    }

    /// Explicitly configures `IF EXISTS`.
    #[must_use]
    pub const fn with_if_exists(mut self, enabled: bool) -> Self {
        self.if_exists = enabled;
        self
    }

    /// Appends `CASCADE` (supported on [`SqlDialect::Ansi`] and
    /// [`SqlDialect::Postgres`]; rejected on [`SqlDialect::SqlServer`] and
    /// [`SqlDialect::Sqlite`]).
    #[must_use]
    pub const fn cascade(mut self) -> Self {
        self.cascade = true;
        self
    }

    /// Explicitly configures `CASCADE`.
    #[must_use]
    pub const fn with_cascade(mut self, enabled: bool) -> Self {
        self.cascade = enabled;
        self
    }

    /// Returns the validated target table [`Identifier`].
    pub const fn table(&self) -> &Identifier {
        &self.table
    }

    /// Returns whether `IF EXISTS` is enabled.
    pub const fn is_if_exists(&self) -> bool {
        self.if_exists
    }

    /// Returns whether `CASCADE` is enabled.
    pub const fn is_cascade(&self) -> bool {
        self.cascade
    }

    /// Validates options and compiles the dialect-specific `DROP TABLE` DDL.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_INVALID_DDL`] if `cascade` is enabled for
    /// [`SqlDialect::SqlServer`] or [`SqlDialect::Sqlite`].
    pub fn build(&self) -> Result<String> {
        if self.cascade && matches!(self.dialect, SqlDialect::SqlServer | SqlDialect::Sqlite) {
            return Err(ddl_error(format!(
                "DROP TABLE ... CASCADE is not supported by dialect {:?}",
                self.dialect
            ))
            .with_context(self.table.as_str()));
        }

        let if_exists_kw = if self.if_exists { "IF EXISTS " } else { "" };
        let cascade_kw = if self.cascade { " CASCADE" } else { "" };
        Ok(format!(
            "DROP TABLE {if_exists_kw}{}{cascade_kw}",
            self.table.quote(self.dialect)
        ))
    }
}

fn ddl_error(message: impl Into<String>) -> ForgeError {
    ForgeError::new(ERR_DATA_INVALID_DDL, message)
}

fn quote_ident_list(idents: &[Identifier], dialect: SqlDialect) -> String {
    idents
        .iter()
        .map(|id| id.quote(dialect))
        .collect::<Vec<_>>()
        .join(", ")
}

fn ensure_unique_identifiers(idents: &[Identifier], clause_name: &str) -> Result<()> {
    let mut seen = BTreeSet::new();
    for id in idents {
        if !seen.insert(id.as_str().to_ascii_lowercase()) {
            return Err(
                ddl_error(format!("duplicate column '{id}' in {clause_name} clause"))
                    .with_context(id.as_str()),
            );
        }
    }
    Ok(())
}

fn validate_fk_columns(columns: &[Identifier], ref_columns: &[Identifier]) -> Result<()> {
    if columns.is_empty() || ref_columns.is_empty() {
        return Err(ddl_error(
            "FOREIGN KEY requires at least one local and one referenced column",
        ));
    }
    if columns.len() != ref_columns.len() {
        return Err(ddl_error(format!(
            "FOREIGN KEY column count ({}) must match referenced column count ({})",
            columns.len(),
            ref_columns.len()
        )));
    }
    ensure_unique_identifiers(columns, "FOREIGN KEY")?;
    ensure_unique_identifiers(ref_columns, "REFERENCES")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::ERR_DATA_INVALID_IDENTIFIER;

    use super::*;

    fn build_orders_table(dialect: SqlDialect) -> Result<String> {
        CreateTableBuilder::new(dialect, "orders")?
            .if_not_exists()
            .column(ColumnDef::new("id", ColumnType::BigInt)?.primary_key())
            .column(ColumnDef::new("customer_id", ColumnType::BigInt)?)
            .column(ColumnDef::new("code", ColumnType::VarChar(64))?.unique())
            .column(ColumnDef::new("notes", ColumnType::Text)?.nullable())
            .column(
                ColumnDef::new("is_paid", ColumnType::Boolean)?.default(DefaultValue::Bool(false)),
            )
            .column(ColumnDef::new("weight", ColumnType::Double)?)
            .column(ColumnDef::new(
                "total",
                ColumnType::Decimal {
                    precision: 12,
                    scale: 2,
                },
            )?)
            .column(ColumnDef::new("payload", ColumnType::Blob)?.nullable())
            .column(
                ColumnDef::new("created_at", ColumnType::TimestampUtc)?
                    .default(DefaultValue::CurrentTimestamp),
            )
            .foreign_key(
                ForeignKeyDef::new("customer_id", "customers", "id")?
                    .with_constraint_name("fk_orders_customer")?
                    .on_delete(ReferentialAction::Cascade)
                    .on_update(ReferentialAction::NoAction),
            )
            .build()
    }

    #[test]
    fn create_table_renders_accurate_ddl_across_all_four_dialects() -> Result<()> {
        let ansi = build_orders_table(SqlDialect::Ansi)?;
        assert_eq!(
            ansi,
            concat!(
                "CREATE TABLE IF NOT EXISTS \"orders\" (",
                "\"id\" BIGINT NOT NULL PRIMARY KEY, ",
                "\"customer_id\" BIGINT NOT NULL, ",
                "\"code\" VARCHAR(64) NOT NULL UNIQUE, ",
                "\"notes\" TEXT, ",
                "\"is_paid\" BOOLEAN NOT NULL DEFAULT FALSE, ",
                "\"weight\" DOUBLE PRECISION NOT NULL, ",
                "\"total\" DECIMAL(12, 2) NOT NULL, ",
                "\"payload\" BLOB, ",
                "\"created_at\" TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP, ",
                "CONSTRAINT \"fk_orders_customer\" FOREIGN KEY (\"customer_id\") ",
                "REFERENCES \"customers\" (\"id\") ON DELETE CASCADE ON UPDATE NO ACTION)"
            )
        );

        let pg = build_orders_table(SqlDialect::Postgres)?;
        assert!(pg.contains("\"payload\" BYTEA"));
        assert!(pg.contains("\"created_at\" TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP"));
        assert!(pg.contains("\"is_paid\" BOOLEAN NOT NULL DEFAULT FALSE"));

        let mssql = build_orders_table(SqlDialect::SqlServer)?;
        assert!(
            mssql.starts_with("IF OBJECT_ID(N'[orders]', N'U') IS NULL CREATE TABLE [orders] (")
        );
        assert!(mssql.contains("[code] NVARCHAR(64) NOT NULL UNIQUE"));
        assert!(mssql.contains("[notes] NVARCHAR(MAX)"));
        assert!(mssql.contains("[is_paid] BIT NOT NULL DEFAULT 0"));
        assert!(mssql.contains("[weight] FLOAT NOT NULL"));
        assert!(mssql.contains("[payload] VARBINARY(MAX)"));
        assert!(mssql.contains("[created_at] DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME()"));
        assert!(mssql.contains("CONSTRAINT [fk_orders_customer] FOREIGN KEY ([customer_id]) REFERENCES [customers] ([id])"));

        let sqlite = build_orders_table(SqlDialect::Sqlite)?;
        assert!(sqlite.starts_with("CREATE TABLE IF NOT EXISTS \"orders\" ("));
        assert!(sqlite.contains("\"is_paid\" INTEGER NOT NULL DEFAULT 0"));
        assert!(sqlite.contains("\"weight\" REAL NOT NULL"));
        assert!(sqlite.contains("\"payload\" BLOB"));
        assert!(sqlite.contains("\"created_at\" TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP"));

        Ok(())
    }

    #[test]
    fn create_index_alter_table_and_drop_table_render_per_dialect() -> Result<()> {
        let pg_idx =
            CreateIndexBuilder::new(SqlDialect::Postgres, "idx_orders_cust_code", "orders")?
                .unique()
                .if_not_exists()
                .columns(["customer_id", "code"])?
                .build()?;
        assert_eq!(
            pg_idx,
            "CREATE UNIQUE INDEX IF NOT EXISTS \"idx_orders_cust_code\" ON \"orders\" (\"customer_id\", \"code\")"
        );

        let mssql_idx =
            CreateIndexBuilder::new(SqlDialect::SqlServer, "idx_orders_cust_code", "orders")?
                .unique()
                .columns(["customer_id", "code"])?
                .build()?;
        assert_eq!(
            mssql_idx,
            "CREATE UNIQUE INDEX [idx_orders_cust_code] ON [orders] ([customer_id], [code])"
        );

        let pg_alter = AlterTableAddColumn::new(
            SqlDialect::Postgres,
            "orders",
            ColumnDef::new("region", ColumnType::VarChar(32))?
                .default(DefaultValue::Text("us-east".to_owned())),
        )?
        .build()?;
        assert_eq!(
            pg_alter,
            "ALTER TABLE \"orders\" ADD COLUMN \"region\" VARCHAR(32) NOT NULL DEFAULT 'us-east'"
        );

        let mssql_alter = AlterTableAddColumn::new(
            SqlDialect::SqlServer,
            "orders",
            ColumnDef::new("region", ColumnType::VarChar(32))?
                .default(DefaultValue::Text("o'hare".to_owned())),
        )?
        .build()?;
        assert_eq!(
            mssql_alter,
            "ALTER TABLE [orders] ADD [region] NVARCHAR(32) NOT NULL DEFAULT N'o''hare'"
        );

        let pg_drop = DropTableBuilder::new(SqlDialect::Postgres, "orders")?
            .if_exists()
            .cascade()
            .build()?;
        assert_eq!(pg_drop, "DROP TABLE IF EXISTS \"orders\" CASCADE");

        let mssql_drop = DropTableBuilder::new(SqlDialect::SqlServer, "orders")?
            .if_exists()
            .build()?;
        assert_eq!(mssql_drop, "DROP TABLE IF EXISTS [orders]");

        let sqlite_cascade_err = DropTableBuilder::new(SqlDialect::Sqlite, "orders")?
            .cascade()
            .build();
        assert_eq!(
            sqlite_cascade_err.err().map(|e| e.code()),
            Some(ERR_DATA_INVALID_DDL)
        );

        Ok(())
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn rejects_invalid_types_duplicates_constraints_and_sql_injection() -> Result<()> {
        // SQL injection in table, column, index, and constraint names.
        assert_eq!(
            CreateTableBuilder::new(SqlDialect::Postgres, "users; DROP TABLE users--")
                .err()
                .map(|e| e.code()),
            Some(ERR_DATA_INVALID_IDENTIFIER)
        );
        assert_eq!(
            ColumnDef::new("col' OR '1'='1", ColumnType::Text)
                .err()
                .map(|e| e.code()),
            Some(ERR_DATA_INVALID_IDENTIFIER)
        );
        assert_eq!(
            CreateIndexBuilder::new(SqlDialect::Postgres, "idx--bad", "users")
                .err()
                .map(|e| e.code()),
            Some(ERR_DATA_INVALID_IDENTIFIER)
        );
        assert_eq!(
            ForeignKeyDef::new("user_id", "users", "id")?
                .with_constraint_name("fk;drop")
                .err()
                .map(|e| e.code()),
            Some(ERR_DATA_INVALID_IDENTIFIER)
        );

        // Invalid ColumnTypes: VarChar(0) and invalid Decimal precision/scale.
        assert_eq!(
            ColumnDef::new("code", ColumnType::VarChar(0))
                .err()
                .map(|e| e.code()),
            Some(ERR_DATA_INVALID_DDL)
        );
        assert_eq!(
            ColumnDef::new(
                "amt",
                ColumnType::Decimal {
                    precision: 0,
                    scale: 0
                }
            )
            .err()
            .map(|e| e.code()),
            Some(ERR_DATA_INVALID_DDL)
        );
        assert_eq!(
            ColumnDef::new(
                "amt",
                ColumnType::Decimal {
                    precision: 39,
                    scale: 2
                }
            )
            .err()
            .map(|e| e.code()),
            Some(ERR_DATA_INVALID_DDL)
        );
        assert_eq!(
            ColumnDef::new(
                "amt",
                ColumnType::Decimal {
                    precision: 5,
                    scale: 6
                }
            )
            .err()
            .map(|e| e.code()),
            Some(ERR_DATA_INVALID_DDL)
        );

        // Empty table and duplicate column names (including case-insensitive duplicate).
        assert_eq!(
            CreateTableBuilder::new(SqlDialect::Ansi, "empty_tbl")?
                .build()
                .err()
                .map(|e| e.code()),
            Some(ERR_DATA_INVALID_DDL)
        );
        assert_eq!(
            CreateTableBuilder::new(SqlDialect::Ansi, "dup_tbl")?
                .column(ColumnDef::new("id", ColumnType::Integer)?)
                .column(ColumnDef::new("ID", ColumnType::Integer)?)
                .build()
                .err()
                .map(|e| e.code()),
            Some(ERR_DATA_INVALID_DDL)
        );

        // Foreign key referencing undefined local column.
        assert_eq!(
            CreateTableBuilder::new(SqlDialect::Postgres, "items")?
                .column(ColumnDef::new("id", ColumnType::BigInt)?.primary_key())
                .foreign_key(ForeignKeyDef::new("missing_col", "parents", "id")?)
                .build()
                .err()
                .map(|e| e.code()),
            Some(ERR_DATA_INVALID_DDL)
        );

        // Empty index.
        assert_eq!(
            CreateIndexBuilder::new(SqlDialect::Postgres, "idx_empty", "items")?
                .build()
                .err()
                .map(|e| e.code()),
            Some(ERR_DATA_INVALID_DDL)
        );

        // Conflicting inline + table-level PRIMARY KEY.
        assert_eq!(
            CreateTableBuilder::new(SqlDialect::Postgres, "conflict_pk")?
                .column(ColumnDef::new("id", ColumnType::BigInt)?.primary_key())
                .column(ColumnDef::new("tenant_id", ColumnType::BigInt)?)
                .primary_key(["id", "tenant_id"])?
                .build()
                .err()
                .map(|e| e.code()),
            Some(ERR_DATA_INVALID_DDL)
        );

        // Non-finite float default and NOT NULL + DEFAULT NULL rejection.
        assert_eq!(
            CreateTableBuilder::new(SqlDialect::Postgres, "bad_default")?
                .column(
                    ColumnDef::new("ratio", ColumnType::Double)?
                        .default(DefaultValue::Float(f64::NAN)),
                )
                .build()
                .err()
                .map(|e| e.code()),
            Some(ERR_DATA_INVALID_DDL)
        );
        assert_eq!(
            CreateTableBuilder::new(SqlDialect::Postgres, "null_default")?
                .column(ColumnDef::new("name", ColumnType::Text)?.default(DefaultValue::Null))
                .build()
                .err()
                .map(|e| e.code()),
            Some(ERR_DATA_INVALID_DDL)
        );

        Ok(())
    }

    #[test]
    fn supports_composite_primary_keys_and_composite_foreign_keys() -> Result<()> {
        let sql = CreateTableBuilder::new(SqlDialect::Postgres, "order_lines")?
            .column(ColumnDef::new("tenant_id", ColumnType::BigInt)?)
            .column(ColumnDef::new("order_id", ColumnType::BigInt)?)
            .column(ColumnDef::new("line_no", ColumnType::Integer)?)
            .primary_key(["tenant_id", "order_id", "line_no"])?
            .foreign_key(
                ForeignKeyDef::composite(["tenant_id", "order_id"], "orders", ["tenant_id", "id"])?
                    .with_constraint_name("fk_order_lines_order")?
                    .on_delete(ReferentialAction::SetNull),
            )
            .build()?;

        assert_eq!(
            sql,
            concat!(
                "CREATE TABLE \"order_lines\" (",
                "\"tenant_id\" BIGINT NOT NULL, ",
                "\"order_id\" BIGINT NOT NULL, ",
                "\"line_no\" INTEGER NOT NULL, ",
                "PRIMARY KEY (\"tenant_id\", \"order_id\", \"line_no\"), ",
                "CONSTRAINT \"fk_order_lines_order\" FOREIGN KEY (\"tenant_id\", \"order_id\") ",
                "REFERENCES \"orders\" (\"tenant_id\", \"id\") ON DELETE SET NULL)"
            )
        );
        Ok(())
    }
}
