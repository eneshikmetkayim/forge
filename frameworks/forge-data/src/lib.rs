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
//! - **Idempotent Schema Migration Runner:** [`MigrationRunner`] supports both
//!   WAL-durable [`EmbeddedDatabase`] schema migrations persisted in
//!   [`SCHEMA_MIGRATIONS_TABLE`] (`_forge_schema_migrations`, with deterministic
//!   IEEE CRC32 checksums, declarative [`MigrationAction`]s or transactional
//!   [`EmbeddedTx`] closures, drift detection, and [`MigrationRunner::status`]) and
//!   [`InMemoryDataStore`] migrations in [`MIGRATIONS_TABLE`] (`_forge_migrations`).
//! - **Crash-Safe Durable WAL Storage, Secondary B-Tree Indexes, BM25 FTS & Query Planner:**
//!   [`wal`] provides a pure-safe, IEEE `CRC32`-checksummed Write-Ahead Log
//!   (`FGWL`) with torn-tail recovery, mid-log corruption detection, and atomic
//!   snapshot compaction; [`EmbeddedDatabase`] executes DDL constraints (`PRIMARY
//!   KEY`, `UNIQUE`, `NOT NULL`, `DEFAULT`, `FOREIGN KEY`), WAL-persisted &
//!   checkpointed single/composite secondary B-Tree indexes ([`CreateIndexSpec`]),
//!   pure-safe Okapi BM25 full-text search indexes ([`FtsIndexSpec`], [`FtsIndex`]),
//!   ACID transactions with `UPSERT` (`ON CONFLICT DO NOTHING / DO UPDATE`), nested
//!   `SAVEPOINT` / `ROLLBACK TO SAVEPOINT` / `RELEASE SAVEPOINT`, [`RowVersion`]
//!   optimistic concurrency, an index-aware query planner with
//!   [`EmbeddedDatabase::explain_select`] ([`QueryExplainPlan`], [`AccessPath`]),
//!   and [`SelectBuilder`]/[`QueryPlan`] relational queries (`WHERE`, `INNER JOIN`/
//!   `LEFT JOIN`, `GROUP BY`, aggregates, `HAVING`, `ORDER BY`, `LIMIT`/`OFFSET`).
//!
//! - **PostgreSQL Wire Protocol v3.0 Client & Connection Pool:** [`pgwire`]
//!   provides a 100% pure-safe PostgreSQL v3.0 TCP client ([`PgConnection`],
//!   [`PgClientConfig`], [`PgTx`], [`PgPool`], [`PooledPgConnection`]) with
//!   RFC 5802 / RFC 7677 `SCRAM-SHA-256` authentication backed by OS CSPRNG
//!   nonces, legacy `MD5` & opt-in cleartext auth, Extended Query parameterized
//!   execution (`Parse`/`Bind`/`Describe`/`Execute`/`Sync`), structured
//!   `ErrorResponse` SQLSTATE parsing, pre-allocation frame size enforcement,
//!   and bounded `Mutex` + `Condvar` connection pooling.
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
pub mod embedded;
pub mod fts;
pub mod health;
pub mod identifier;
pub mod index;
pub mod migration;
pub mod pagination;
pub mod pgwire;
pub mod query;
pub mod sql_cache;
pub mod sql_exec;
pub mod store;
pub mod wal;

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
pub use embedded::{
    AccessPath, CheckpointStats, ConflictAction, ConflictTarget, CreateTableSpec, EmbeddedDatabase,
    EmbeddedTx, JoinExplainStep, QueryExecutionStats, QueryExplainPlan, QueryPlan, StoredRow,
    UpsertOutcome,
};
pub use fts::{
    BM25_B, BM25_K1, ENGLISH_STOPWORDS, FtsHit, FtsIndex, FtsIndexSpec, FtsSearchOptions,
    FtsTokenizer,
};
pub use health::{DatabaseHealthProbe, DatabaseHealthReport, DatabaseHealthStatus};
pub use identifier::{Identifier, MAX_IDENTIFIER_LEN};
pub use index::{CreateIndexSpec, IndexKey, OrderedSqlValue};
pub use migration::{
    AppliedMigration, MIGRATIONS_TABLE, Migration, MigrationAction, MigrationReport,
    MigrationRunner, MigrationStatus, PendingMigration, SCHEMA_MIGRATIONS_TABLE,
};
pub use pagination::{
    DEFAULT_MAX_PAGE_SIZE, KeysetCursor, PageRequest, PageResponse, paginate_rows,
};
pub use pgwire::{
    BackendMessage, DEFAULT_MAX_COPY_BYTES, DEFAULT_MAX_FRAME_BYTES, DEFAULT_MAX_NOTIFICATIONS,
    DEFAULT_PG_APPLICATION_NAME, DEFAULT_PG_CONNECT_TIMEOUT, DEFAULT_PG_IO_TIMEOUT,
    DEFAULT_PG_POOL_ACQUIRE_TIMEOUT, DEFAULT_PG_POOL_MAX_CONNECTIONS, DEFAULT_PG_PORT,
    FrontendMessage, MAX_SCRAM_ITERATIONS, MIN_PG_FRAME_BYTES, OID_BOOL, OID_BPCHAR, OID_BYTEA,
    OID_FLOAT4, OID_FLOAT8, OID_INT2, OID_INT4, OID_INT8, OID_TEXT, OID_VARCHAR,
    PG_PROTOCOL_VERSION_3_0, PG_SSL_REQUEST_CODE, PgClientConfig, PgColumnDescription, PgConfig,
    PgConnection, PgCopyFormat, PgCopyResponse, PgErrorDetails, PgFieldFormat, PgIoStream,
    PgNotification, PgPool, PgPoolConfig, PgPoolStats, PgQueryResult, PgRow, PgSslMode,
    PgTargetKind, PgTlsUpgrader, PgTransactionStatus, PgTx, PooledPgConnection,
    SCRAM_CLIENT_NONCE_BYTES, SCRAM_SHA_256_MECHANISM, ScramClient,
};
pub use query::{
    AggregateFunction, BuiltQuery, ColumnRef, ComparisonOp, DeleteBuilder, HavingClause,
    HavingExpr, InsertBuilder, JoinClause, JoinSpec, JoinType, ParamValue, QueryBuilder,
    SelectBuilder, SelectProjection, SortDirection, SqlDialect, SqlValue, UpdateBuilder,
    WherePredicate,
};
pub use sql_cache::{DEFAULT_PREPARED_SQL_CACHE_CAPACITY, PreparedSqlCache, PreparedSqlCacheStats};
pub use sql_exec::{
    DEFAULT_MAX_EXPR_DEPTH, DEFAULT_MAX_SQL_BYTES, SqlConflictAction, SqlCountExpr, SqlDeleteStmt,
    SqlExecResult, SqlExpr, SqlHavingClause, SqlInsertStmt, SqlOnConflictClause, SqlParseError,
    SqlParserLimits, SqlSelectStmt, SqlStatement, SqlUpdateStmt, SqlUpsertValue, SqlValueExpr,
    parse_sql, parse_sql_with_limits,
};
pub use store::{
    ColumnDef, ColumnType, DataStore, InMemoryDataStore, InMemoryTx, Row, TableSchema, Transaction,
};
pub use wal::{
    CommittedTx, RecoveryStats, ReplayResult, SNAPSHOT_FORMAT_VERSION, SNAPSHOT_MAGIC,
    SnapshotEnvelope, WAL_FILE_HEADER_LEN, WAL_FORMAT_VERSION, WAL_MAGIC, WalFile, WalReader,
    WalRecord, WalRecordTag, WalWriter, crc32_ieee, crc32_ieee_update,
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

/// Error code for a filesystem I/O failure while reading, writing, or syncing WAL/snapshot files.
pub const ERR_DATA_WAL_IO: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 1113);

/// Error code when WAL or snapshot format validation or IEEE CRC32 checksum verification fails.
pub const ERR_DATA_WAL_CORRUPTION: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 1114);

/// Error code when creating a secondary index whose name already exists.
pub const ERR_DATA_INDEX_EXISTS: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 1115);

/// Error code when dropping or referencing a secondary index that does not exist.
pub const ERR_DATA_INDEX_NOT_FOUND: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 1116);

/// Error code when rolling back to or releasing a transaction savepoint that does not exist.
pub const ERR_DATA_SAVEPOINT_NOT_FOUND: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 1117);

/// Error code for a PostgreSQL TCP connection, socket I/O, or closed-session failure.
pub const ERR_DATA_PG_CONNECTION: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 1118);

/// Error code for a PostgreSQL authentication failure (`SCRAM-SHA-256`, `MD5`, or cleartext policy rejection).
pub const ERR_DATA_PG_AUTH: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 1119);

/// Error code for a PostgreSQL Wire Protocol v3.0 framing, codec, or state-machine violation.
pub const ERR_DATA_PG_PROTOCOL: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 1120);

/// Error code when an incoming PostgreSQL backend wire frame exceeds `max_frame_bytes` (rejected before allocation).
pub const ERR_DATA_PG_FRAME_TOO_LARGE: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 1121);

/// Error code for a structured PostgreSQL `ErrorResponse` returned by the database server.
pub const ERR_DATA_PG_SERVER_ERROR: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 1122);

/// Error code when acquiring a connection from a saturated [`PgPool`] exceeds `acquire_timeout`.
pub const ERR_DATA_PG_POOL_TIMEOUT: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 1123);

/// Error code when PostgreSQL TLS (`SSLRequest`) is required by [`PgSslMode::Require`]
/// (or accepted by the server with `'S'`) but unavailable or refused by the server (`'N'`).
pub const ERR_DATA_PG_TLS_REQUIRED: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 1124);

/// Error code when a PostgreSQL `COPY OUT` stream exceeds the configured `max_copy_bytes` bound.
pub const ERR_DATA_PG_COPY_LIMIT_EXCEEDED: ErrorCode =
    ErrorCode::new(ErrorDomain::Foundation, 1125);

/// Error code when a PostgreSQL `COPY IN` operation is aborted via `CopyFail`.
pub const ERR_DATA_PG_COPY_FAILED: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 1126);

/// Error code when the safe SQL-subset lexer or parser rejects invalid syntax,
/// multi-statement smuggling, or `DoS` limit violations.
pub const ERR_DATA_SQL_PARSE: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 1127);
