//! Pure-safe PostgreSQL Frontend/Backend Wire Protocol v3.0 client,
//! RFC 5802 / RFC 7677 `SCRAM-SHA-256` authentication, Extended Query
//! parameterized execution, and bounded connection pooling.
//!
//! All components in this module strictly uphold `#![forbid(unsafe_code)]`,
//! `#![deny(missing_docs)]`, fail-closed OS CSPRNG nonce generation via
//! [`forge_foundation::fill_os_random_bytes`], constant-time server signature
//! verification via [`forge_security::ct_eq_bytes`], and pre-allocation frame
//! size bounds (`max_frame_bytes` with [`Vec::try_reserve_exact`]).

pub mod auth;
pub mod client;
pub mod codec;
pub mod pool;

pub use auth::{
    MAX_SCRAM_ITERATIONS, SCRAM_CLIENT_NONCE_BYTES, SCRAM_SHA_256_MECHANISM, ScramClient,
    compute_pg_md5_password, decode_base64, encode_base64,
};
pub use client::{
    DEFAULT_MAX_COPY_BYTES, DEFAULT_MAX_NOTIFICATIONS, DEFAULT_PG_APPLICATION_NAME,
    DEFAULT_PG_CONNECT_TIMEOUT, DEFAULT_PG_IO_TIMEOUT, DEFAULT_PG_PORT, PgClientConfig, PgConfig,
    PgConnection, PgIoStream, PgQueryResult, PgRow, PgSslMode, PgTlsUpgrader, PgTx,
};
pub use codec::{
    BackendMessage, DEFAULT_MAX_FRAME_BYTES, FrontendMessage, MIN_PG_FRAME_BYTES, OID_BOOL,
    OID_BPCHAR, OID_BYTEA, OID_FLOAT4, OID_FLOAT8, OID_INT2, OID_INT4, OID_INT8, OID_TEXT,
    OID_VARCHAR, PG_PROTOCOL_VERSION_3_0, PG_SSL_REQUEST_CODE, PgColumnDescription, PgCopyFormat,
    PgCopyResponse, PgErrorDetails, PgFieldFormat, PgNotification, PgTargetKind,
    PgTransactionStatus, decode_backend_payload, decode_pg_value, encode_frontend_message,
    encode_sql_value_text, parse_command_complete_rows, read_backend_message,
    read_backend_message_after_tag, sql_value_type_oid, validate_frame_length,
    write_frontend_message,
};
pub use pool::{
    DEFAULT_PG_POOL_ACQUIRE_TIMEOUT, DEFAULT_PG_POOL_MAX_CONNECTIONS, PgPool, PgPoolConfig,
    PgPoolStats, PooledPgConnection,
};
