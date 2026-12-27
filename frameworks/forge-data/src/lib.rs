//! Data access, parameterized SQL query building, transactional storage, and
//! idempotent schema migrations for **FORGE**.
//!
//! `forge-data` sits in Layer 4 (`frameworks/`) of the FORGE workspace dependency
//! graph, depending only on Layer 1 crates (`forge-foundation` and `forge-security`).
//! It is strictly `#![forbid(unsafe_code)]` and `#![deny(missing_docs)]`.
//!
//! # Provided Capabilities
//!
//! - **Injection-Safe SQL Identifiers:** [`Identifier`] strictly enforces ASCII
//!   `[A-Za-z_][A-Za-z0-9_]*` (length `1..=128`) before any SQL is constructed.
//! - **Strictly Parameterized Query Builder:** [`QueryBuilder`] supports
//!   [`SqlDialect::Ansi`], [`SqlDialect::Postgres`], [`SqlDialect::SqlServer`],
//!   and [`SqlDialect::Sqlite`] with [`SelectBuilder`] (including validated
//!   `INNER JOIN` / `LEFT JOIN`, `WHERE IN`, `GROUP BY`, `HAVING`, and multi-column
//!   `ORDER BY`), [`InsertBuilder`], [`UpdateBuilder`], and [`DeleteBuilder`]. Every
//!   user value is bound in [`BuiltQuery::params`] and never interpolated into
//!   [`BuiltQuery::sql`].
//! - **Optimistic Concurrency Control:** [`RowVersion`], [`VersionedRecord`],
//!   [`OptimisticStore`], [`update_with_version`], and [`build_optimistic_update`]
//!   detect stale concurrent writes and reject them with [`ERR_DATA_CONCURRENCY_CONFLICT`]
//!   while leaving newer committed state intact.
//! - **Transactional In-Memory Store:** [`InMemoryDataStore`] implements [`DataStore`]
//!   with [`InMemoryTx`] (implementing [`Transaction`]), providing atomic commits and
//!   automatic rollback on explicit [`Transaction::rollback`] or on `Drop`.
//! - **Idempotent Schema Migration Runner:** [`MigrationRunner`] tracks versions and
//!   `forge_security::sha256_hex` checksums in `_forge_migrations`, skips applied
//!   versions idempotently, rejects checksum tampering, and rolls back atomically on
//!   mid-sequence failure.
//!
//! # Examples
//!
//! ```
//! use forge_data::{Identifier, ParamValue, QueryBuilder, SortDirection, SqlDialect};
//!
//! let qb = QueryBuilder::new(SqlDialect::Postgres);
//! let built = qb
//!     .select(Identifier::new("users")?)
//!     .columns([Identifier::new("id")?, Identifier::new("email")?])
//!     .where_eq(Identifier::new("active")?, true)
//!     .order_by(Identifier::new("id")?, SortDirection::Asc)
//!     .limit(10)
//!     .build()?;
//!
//! assert_eq!(
//!     built.sql,
//!     "SELECT \"id\", \"email\" FROM \"users\" WHERE \"active\" = $1 ORDER BY \"id\" ASC LIMIT 10"
//! );
//! assert_eq!(built.params, vec![ParamValue::Bool(true)]);
//! # Ok::<(), forge_foundation::ForgeError>(())
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod batch;
pub mod concurrency;
pub mod ddl;
pub mod health;
pub mod identifier;
pub mod migration;
pub mod pagination;
pub mod query;
pub mod store;

use forge_foundation::{ErrorCode, ErrorDomain};

pub use batch::{BatchExecutor, BatchOperation, BatchReport, execute_batch_in_tx};
pub use concurrency::{
    OptimisticStore, RowVersion, VersionedRecord, build_optimistic_update, update_with_version,
};
pub use ddl::{
    AlterTableAddColumn, ColumnDef as DdlColumnDef, ColumnType as DdlColumnType,
    CreateIndexBuilder, CreateTableBuilder, DefaultValue, DropTableBuilder, ForeignKeyDef,
    IntoIdentifier, MAX_DECIMAL_PRECISION, ReferentialAction,
};
pub use health::{DatabaseHealthProbe, DatabaseHealthReport, DatabaseHealthStatus};
pub use identifier::{Identifier, MAX_IDENTIFIER_LEN};
pub use migration::{MIGRATIONS_TABLE, Migration, MigrationReport, MigrationRunner};
pub use pagination::{
    DEFAULT_MAX_PAGE_SIZE, KeysetCursor, PageRequest, PageResponse, paginate_rows,
};
pub use query::{
    AggregateFunction, BuiltQuery, ColumnRef, ComparisonOp, DeleteBuilder, HavingExpr,
    InsertBuilder, JoinClause, JoinSpec, JoinType, ParamValue, QueryBuilder, SelectBuilder,
    SortDirection, SqlDialect, SqlValue, UpdateBuilder,
};
pub use store::{
    ColumnDef, ColumnType, DataStore, InMemoryDataStore, InMemoryTx, Row, TableSchema, Transaction,
};

/// Error code for an invalid or injection-suspect SQL [`Identifier`].
pub const ERR_DATA_INVALID_IDENTIFIER: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 1100);

/// Error code for a structurally invalid SQL query builder specification.
pub const ERR_DATA_INVALID_QUERY: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 1101);

/// Error code when creating a table that already exists in a data store.
pub const ERR_DATA_TABLE_EXISTS: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 1102);

/// Error code when referencing a table that does not exist in a data store.
pub const ERR_DATA_TABLE_NOT_FOUND: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 1103);

/// Error code when a row or column violates a [`TableSchema`] constraint.
pub const ERR_DATA_SCHEMA_VIOLATION: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 1104);

/// Error code for a transaction commit conflict or poisoned store state.
pub const ERR_DATA_TX_CONFLICT: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 1105);

/// Error code for an invalid migration sequence (e.g., version 0, duplicate, or unsorted).
pub const ERR_DATA_MIGRATION_INVALID: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 1106);

/// Error code when an already-applied migration's checksum does not match.
pub const ERR_DATA_MIGRATION_CHECKSUM_MISMATCH: ErrorCode =
    ErrorCode::new(ErrorDomain::Foundation, 1107);

/// Error code for invalid pagination parameters (e.g., `limit == 0` or exceeding max page size).
pub const ERR_DATA_INVALID_PAGE: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 1108);

/// Error code for an atomic batch execution failure.
pub const ERR_DATA_BATCH_FAILED: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 1109);

/// Error code when a [`DatabaseHealthProbe`] reports an unhealthy store state.
pub const ERR_DATA_HEALTH_CHECK_FAILED: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 1110);

/// Error code when an optimistic concurrency check detects a stale [`RowVersion`].
pub const ERR_DATA_CONCURRENCY_CONFLICT: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 1111);

/// Error code for a structurally invalid SQL DDL schema builder specification.
pub const ERR_DATA_INVALID_DDL: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 1112);
