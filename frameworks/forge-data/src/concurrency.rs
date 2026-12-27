//! Optimistic concurrency control (`RowVersion`, `VersionedRecord`, `OptimisticStore`,
//! and version-checked relational updates) for `forge-data`.
//!
//! Optimistic concurrency prevents lost updates when multiple concurrent writers
//! read the same record and attempt conflicting modifications without holding
//! long-lived database locks:
//!
//! 1. Each persisted record carries a monotonically increasing [`RowVersion`].
//! 2. Callers submit writes together with the `expected_version` they read.
//! 3. If the stored version still equals `expected_version`, the update commits
//!    atomically and increments `version -> version + 1`.
//! 4. If a concurrent writer already advanced the version, the stale update is
//!    rejected with [`ERR_DATA_CONCURRENCY_CONFLICT`] and the newer committed
//!    state remains completely intact.

use core::fmt;
use std::collections::BTreeMap;
use std::sync::RwLock;

use forge_foundation::{ForgeError, Result};
use serde::{Deserialize, Serialize};

use crate::identifier::Identifier;
use crate::query::{BuiltQuery, ParamValue, QueryBuilder, SqlDialect};
use crate::store::{DataStore, Transaction};
use crate::{ERR_DATA_CONCURRENCY_CONFLICT, ERR_DATA_INVALID_QUERY, ERR_DATA_TX_CONFLICT};

/// Monotonically increasing optimistic concurrency version token attached to a record.
///
/// Versions start at [`RowVersion::INITIAL`] (`1`) and advance strictly by `+1`
/// on every committed update via [`RowVersion::next`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct RowVersion(u64);

impl RowVersion {
    /// Initial version assigned to a newly inserted record (`1`).
    pub const INITIAL: Self = Self(1);

    /// Wraps a raw numeric version counter.
    pub const fn new(version: u64) -> Self {
        Self(version)
    }

    /// Returns the underlying `u64` version number.
    pub const fn as_u64(self) -> u64 {
        self.0
    }

    /// Computes the next strictly incremented version (`version + 1`).
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_CONCURRENCY_CONFLICT`] if incrementing would overflow `u64::MAX`.
    pub fn next(self) -> Result<Self> {
        self.0.checked_add(1).map(Self).ok_or_else(|| {
            ForgeError::new(
                ERR_DATA_CONCURRENCY_CONFLICT,
                "row version counter overflowed u64::MAX",
            )
        })
    }

    /// Converts this [`RowVersion`] into a signed 64-bit SQL [`ParamValue::I64`].
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_CONCURRENCY_CONFLICT`] if the version exceeds `i64::MAX`.
    pub fn to_param_value(self) -> Result<ParamValue> {
        let signed = i64::try_from(self.0).map_err(|_| {
            ForgeError::new(
                ERR_DATA_CONCURRENCY_CONFLICT,
                "row version exceeds signed 64-bit SQL integer range",
            )
        })?;
        Ok(ParamValue::I64(signed))
    }

    /// Extracts a [`RowVersion`] from a [`ParamValue::I64`] column value.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_CONCURRENCY_CONFLICT`] if `value` is not a non-negative `ParamValue::I64`.
    pub fn from_param_value(value: &ParamValue) -> Result<Self> {
        match value {
            ParamValue::I64(raw) => {
                let version = u64::try_from(*raw).map_err(|_| {
                    ForgeError::new(
                        ERR_DATA_CONCURRENCY_CONFLICT,
                        "stored row version column must be a non-negative integer",
                    )
                })?;
                Ok(Self(version))
            }
            _ => Err(ForgeError::new(
                ERR_DATA_CONCURRENCY_CONFLICT,
                "stored row version column is not an integer",
            )),
        }
    }
}

impl Default for RowVersion {
    fn default() -> Self {
        Self::INITIAL
    }
}

impl fmt::Display for RowVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "v{}", self.0)
    }
}

impl From<u64> for RowVersion {
    fn from(value: u64) -> Self {
        Self(value)
    }
}

impl TryFrom<i64> for RowVersion {
    type Error = ForgeError;

    fn try_from(value: i64) -> Result<Self> {
        u64::try_from(value).map(Self).map_err(|_| {
            ForgeError::new(
                ERR_DATA_CONCURRENCY_CONFLICT,
                "row version cannot be negative",
            )
        })
    }
}

/// A domain value paired with its committed optimistic concurrency [`RowVersion`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VersionedRecord<T> {
    /// Committed payload value.
    pub value: T,
    /// Monotonically increasing optimistic concurrency version.
    pub version: RowVersion,
}

impl<T> VersionedRecord<T> {
    /// Wraps `value` with [`RowVersion::INITIAL`] (`v1`).
    pub const fn new(value: T) -> Self {
        Self {
            value,
            version: RowVersion::INITIAL,
        }
    }

    /// Wraps `value` with an explicit [`RowVersion`].
    pub const fn with_version(value: T, version: RowVersion) -> Self {
        Self { value, version }
    }

    /// Returns the record's committed [`RowVersion`].
    pub const fn version(&self) -> RowVersion {
        self.version
    }

    /// Returns a shared reference to the record payload.
    pub const fn value(&self) -> &T {
        &self.value
    }

    /// Consumes the wrapper and returns `(value, version)`.
    pub fn into_inner(self) -> (T, RowVersion) {
        (self.value, self.version)
    }
}

/// Thread-safe in-memory key-value store enforcing optimistic concurrency via [`RowVersion`].
///
/// Every mutation validates the caller's `expected_version` under an exclusive write lock,
/// increments `version -> version + 1` atomically on match, and rejects stale writers with
/// [`ERR_DATA_CONCURRENCY_CONFLICT`] without modifying the newer committed record.
#[derive(Debug)]
pub struct OptimisticStore<K, V> {
    records: RwLock<BTreeMap<K, VersionedRecord<V>>>,
}

impl<K, V> Default for OptimisticStore<K, V> {
    fn default() -> Self {
        Self {
            records: RwLock::new(BTreeMap::new()),
        }
    }
}

impl<K, V> OptimisticStore<K, V>
where
    K: Ord,
    V: Clone,
{
    /// Creates an empty [`OptimisticStore`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts a new record at [`RowVersion::INITIAL`] (`v1`) and returns the committed snapshot.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_CONCURRENCY_CONFLICT`] if a record with `key` already exists,
    /// or [`ERR_DATA_TX_CONFLICT`] if the internal lock is poisoned.
    pub fn insert(&self, key: K, value: V) -> Result<VersionedRecord<V>> {
        let mut guard = self.records.write().map_err(|_| {
            ForgeError::new(
                ERR_DATA_TX_CONFLICT,
                "optimistic store write lock is poisoned",
            )
        })?;
        if guard.contains_key(&key) {
            return Err(ForgeError::new(
                ERR_DATA_CONCURRENCY_CONFLICT,
                "cannot insert record: key already exists in optimistic store",
            ));
        }
        let record = VersionedRecord::new(value);
        guard.insert(key, record.clone());
        Ok(record)
    }

    /// Reads the current committed [`VersionedRecord`] for `key`, if present.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_TX_CONFLICT`] if the internal lock is poisoned.
    pub fn get(&self, key: &K) -> Result<Option<VersionedRecord<V>>> {
        let guard = self.records.read().map_err(|_| {
            ForgeError::new(
                ERR_DATA_TX_CONFLICT,
                "optimistic store read lock is poisoned",
            )
        })?;
        Ok(guard.get(key).cloned())
    }

    /// Atomically updates `key` to `new_value` only if the committed version equals
    /// `expected_version`, incrementing the version to `expected_version + 1`.
    ///
    /// If `key` does not exist or its committed version differs from `expected_version`,
    /// returns [`ERR_DATA_CONCURRENCY_CONFLICT`] and leaves the existing committed
    /// state untouched.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_CONCURRENCY_CONFLICT`] on missing key, version mismatch, or
    /// version overflow, or [`ERR_DATA_TX_CONFLICT`] if the internal lock is poisoned.
    pub fn update_with_version(
        &self,
        key: &K,
        expected_version: RowVersion,
        new_value: V,
    ) -> Result<VersionedRecord<V>> {
        let mut guard = self.records.write().map_err(|_| {
            ForgeError::new(
                ERR_DATA_TX_CONFLICT,
                "optimistic store write lock is poisoned",
            )
        })?;

        let Some(entry) = guard.get_mut(key) else {
            return Err(ForgeError::new(
                ERR_DATA_CONCURRENCY_CONFLICT,
                "optimistic update failed: target record does not exist",
            ));
        };

        if entry.version != expected_version {
            return Err(ForgeError::new(
                ERR_DATA_CONCURRENCY_CONFLICT,
                format!(
                    "optimistic concurrency conflict: expected {}, but current version is {}",
                    expected_version, entry.version
                ),
            ));
        }

        let next_version = expected_version.next()?;
        entry.value = new_value;
        entry.version = next_version;
        Ok(entry.clone())
    }

    /// Atomically deletes `key` only if the committed version equals `expected_version`.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_CONCURRENCY_CONFLICT`] if `key` is missing or its version
    /// does not match `expected_version`, leaving the newer committed state intact.
    pub fn delete_with_version(
        &self,
        key: &K,
        expected_version: RowVersion,
    ) -> Result<VersionedRecord<V>> {
        let mut guard = self.records.write().map_err(|_| {
            ForgeError::new(
                ERR_DATA_TX_CONFLICT,
                "optimistic store write lock is poisoned",
            )
        })?;

        let Some(existing) = guard.get(key) else {
            return Err(ForgeError::new(
                ERR_DATA_CONCURRENCY_CONFLICT,
                "optimistic delete failed: target record does not exist",
            ));
        };

        if existing.version != expected_version {
            return Err(ForgeError::new(
                ERR_DATA_CONCURRENCY_CONFLICT,
                format!(
                    "optimistic concurrency conflict on delete: expected {}, but current version is {}",
                    expected_version, existing.version
                ),
            ));
        }

        guard.remove(key).ok_or_else(|| {
            ForgeError::new(
                ERR_DATA_CONCURRENCY_CONFLICT,
                "optimistic delete failed: target record disappeared",
            )
        })
    }

    /// Returns the number of committed records stored.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_TX_CONFLICT`] if the internal lock is poisoned.
    pub fn len(&self) -> Result<usize> {
        let guard = self.records.read().map_err(|_| {
            ForgeError::new(
                ERR_DATA_TX_CONFLICT,
                "optimistic store read lock is poisoned",
            )
        })?;
        Ok(guard.len())
    }

    /// Returns `true` if the store contains zero records.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_TX_CONFLICT`] if the internal lock is poisoned.
    pub fn is_empty(&self) -> Result<bool> {
        Ok(self.len()? == 0)
    }
}

/// Performs an atomic optimistic-concurrency update against a relational [`DataStore`].
///
/// Inside a transaction, this helper verifies that the unique row matching
/// `id_col == id_val` currently has `version_col == expected_version`. On match,
/// it applies `updates` together with `version_col = expected_version + 1` and
/// commits atomically, returning the new [`RowVersion`].
///
/// On version mismatch, missing row, or concurrent transaction commit conflict,
/// the transaction rolls back and returns [`ERR_DATA_CONCURRENCY_CONFLICT`],
/// leaving the newer committed row completely intact.
///
/// # Errors
///
/// - Returns [`ERR_DATA_CONCURRENCY_CONFLICT`] if no row matches `id_col == id_val`,
///   if multiple rows match, if the stored `version_col` differs from `expected_version`,
///   or if a concurrent commit conflicts.
/// - Returns [`ERR_DATA_INVALID_QUERY`] if `updates` attempts to set `version_col`
///   directly (version increments are managed exclusively by this helper).
/// - Propagates [`crate::ERR_DATA_TABLE_NOT_FOUND`] and [`crate::ERR_DATA_SCHEMA_VIOLATION`].
pub fn update_with_version<S: DataStore>(
    store: &S,
    table: &Identifier,
    id_col: &Identifier,
    id_val: &ParamValue,
    version_col: &Identifier,
    expected_version: RowVersion,
    updates: &[(Identifier, ParamValue)],
) -> Result<RowVersion> {
    if updates.iter().any(|(col, _)| col == version_col) {
        return Err(ForgeError::new(
            ERR_DATA_INVALID_QUERY,
            "optimistic update caller must not manually assign the managed version column",
        )
        .with_context(version_col.as_str()));
    }

    let next_version = expected_version.next()?;
    let next_param = next_version.to_param_value()?;

    let mut tx = store.begin_transaction()?;
    let matching = tx.query_eq(table, id_col, id_val)?;
    if matching.is_empty() {
        let _ = tx.rollback();
        return Err(ForgeError::new(
            ERR_DATA_CONCURRENCY_CONFLICT,
            "optimistic update failed: target row not found",
        )
        .with_context(table.as_str()));
    }
    if matching.len() > 1 {
        let _ = tx.rollback();
        return Err(ForgeError::new(
            ERR_DATA_CONCURRENCY_CONFLICT,
            "optimistic update requires a unique row key; multiple rows matched",
        )
        .with_context(format!("{table}.{id_col}")));
    }

    let current_val = matching[0].get(version_col).ok_or_else(|| {
        ForgeError::new(
            ERR_DATA_CONCURRENCY_CONFLICT,
            "target row is missing the configured optimistic version column",
        )
        .with_context(format!("{table}.{version_col}"))
    })?;
    let current_version = RowVersion::from_param_value(current_val)?;
    if current_version != expected_version {
        let _ = tx.rollback();
        return Err(ForgeError::new(
            ERR_DATA_CONCURRENCY_CONFLICT,
            format!(
                "optimistic concurrency conflict on {table}: expected {expected_version}, found {current_version}"
            ),
        ));
    }

    let mut all_updates = Vec::with_capacity(updates.len() + 1);
    all_updates.extend_from_slice(updates);
    all_updates.push((version_col.clone(), next_param));

    tx.update_eq(table, id_col, id_val, &all_updates)?;
    tx.commit().map_err(|err| {
        if err.code() == ERR_DATA_TX_CONFLICT {
            ForgeError::new(
                ERR_DATA_CONCURRENCY_CONFLICT,
                "concurrent transaction modified store during optimistic commit",
            )
            .with_source(err)
        } else {
            err
        }
    })?;

    Ok(next_version)
}

/// Compiles a strictly parameterized optimistic-concurrency SQL `UPDATE` statement:
///
/// `UPDATE <table> SET ..., <version_col> = <next_version> WHERE <id_col> = <id_val> AND <version_col> = <expected_version>`
///
/// # Errors
///
/// Returns [`ERR_DATA_INVALID_QUERY`] if `updates` directly assigns `version_col`
/// or contains duplicate columns, or [`ERR_DATA_CONCURRENCY_CONFLICT`] if
/// `expected_version` overflows.
pub fn build_optimistic_update(
    dialect: SqlDialect,
    table: Identifier,
    id_col: Identifier,
    id_val: impl Into<ParamValue>,
    version_col: Identifier,
    expected_version: RowVersion,
    updates: impl IntoIterator<Item = (Identifier, ParamValue)>,
) -> Result<BuiltQuery> {
    let next_version = expected_version.next()?;
    let next_param = next_version.to_param_value()?;
    let expected_param = expected_version.to_param_value()?;

    let mut builder = QueryBuilder::new(dialect).update(table);
    for (col, val) in updates {
        if col == version_col {
            return Err(ForgeError::new(
                ERR_DATA_INVALID_QUERY,
                "optimistic update caller must not manually assign the managed version column",
            )
            .with_context(version_col.as_str()));
        }
        builder = builder.set(col, val);
    }

    builder
        .set(version_col.clone(), next_param)
        .where_eq(id_col, id_val.into())
        .where_eq(version_col, expected_param)
        .build()
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Barrier};
    use std::thread;

    use crate::store::{ColumnDef, ColumnType, InMemoryDataStore, Row, TableSchema};

    use super::*;

    #[test]
    fn optimistic_store_increments_version_and_rejects_stale_writer() -> Result<()> {
        let store = OptimisticStore::new();
        let inserted = store.insert(String::from("order-1"), String::from("pending"))?;
        assert_eq!(inserted.version(), RowVersion::INITIAL);
        assert_eq!(inserted.value(), "pending");

        // Duplicate insert is rejected cleanly.
        let dup = store.insert(String::from("order-1"), String::from("duplicate"));
        assert!(matches!(
            dup,
            Err(err) if err.code() == ERR_DATA_CONCURRENCY_CONFLICT
        ));

        // Writer A and Writer B both read v1.
        let reader_a = store
            .get(&String::from("order-1"))?
            .ok_or_else(|| ForgeError::new(ERR_DATA_CONCURRENCY_CONFLICT, "missing record"))?;
        let reader_b = store
            .get(&String::from("order-1"))?
            .ok_or_else(|| ForgeError::new(ERR_DATA_CONCURRENCY_CONFLICT, "missing record"))?;
        assert_eq!(reader_a.version(), RowVersion::new(1));
        assert_eq!(reader_b.version(), RowVersion::new(1));

        // Writer A commits v1 -> v2.
        let updated_a = store.update_with_version(
            &String::from("order-1"),
            reader_a.version(),
            String::from("paid"),
        )?;
        assert_eq!(updated_a.version(), RowVersion::new(2));
        assert_eq!(updated_a.value(), "paid");

        // Writer B tries to commit stale v1 -> rejected with ERR_DATA_CONCURRENCY_CONFLICT!
        let stale_b = store.update_with_version(
            &String::from("order-1"),
            reader_b.version(),
            String::from("cancelled"),
        );
        assert!(matches!(
            stale_b,
            Err(err) if err.code() == ERR_DATA_CONCURRENCY_CONFLICT
        ));

        // Newer committed state ("paid", v2) remains completely intact!
        let current = store
            .get(&String::from("order-1"))?
            .ok_or_else(|| ForgeError::new(ERR_DATA_CONCURRENCY_CONFLICT, "missing record"))?;
        assert_eq!(current.version(), RowVersion::new(2));
        assert_eq!(current.value(), "paid");

        // Stale delete with v1 is also rejected; delete with v2 succeeds.
        let stale_del = store.delete_with_version(&String::from("order-1"), RowVersion::new(1));
        assert!(matches!(
            stale_del,
            Err(err) if err.code() == ERR_DATA_CONCURRENCY_CONFLICT
        ));
        let deleted = store.delete_with_version(&String::from("order-1"), RowVersion::new(2))?;
        assert_eq!(deleted.value(), "paid");
        assert!(store.is_empty()?);
        Ok(())
    }

    #[test]
    fn optimistic_store_concurrent_threads_allow_exactly_one_winner_per_version() -> Result<()> {
        let store = Arc::new(OptimisticStore::new());
        store.insert(1_u64, 0_i64)?;

        let workers = 8_usize;
        let barrier = Arc::new(Barrier::new(workers));
        let mut handles = Vec::with_capacity(workers);

        for worker_id in 0..workers {
            let store_clone = Arc::clone(&store);
            let barrier_clone = Arc::clone(&barrier);
            handles.push(thread::spawn(move || {
                barrier_clone.wait();
                let new_val = i64::try_from(worker_id + 100).unwrap_or(100);
                store_clone.update_with_version(&1_u64, RowVersion::INITIAL, new_val)
            }));
        }

        let mut winners = 0_usize;
        let mut conflicts = 0_usize;
        let mut winning_value = None;
        for handle in handles {
            let outcome = handle.join().map_err(|_| {
                ForgeError::new(ERR_DATA_TX_CONFLICT, "concurrent worker thread panicked")
            })?;
            match outcome {
                Ok(record) => {
                    winners += 1;
                    assert_eq!(record.version(), RowVersion::new(2));
                    winning_value = Some(*record.value());
                }
                Err(err) => {
                    assert_eq!(err.code(), ERR_DATA_CONCURRENCY_CONFLICT);
                    conflicts += 1;
                }
            }
        }

        assert_eq!(winners, 1);
        assert_eq!(conflicts, workers - 1);

        let committed = store
            .get(&1_u64)?
            .ok_or_else(|| ForgeError::new(ERR_DATA_CONCURRENCY_CONFLICT, "missing record"))?;
        assert_eq!(committed.version(), RowVersion::new(2));
        assert_eq!(Some(*committed.value()), winning_value);
        Ok(())
    }

    #[test]
    fn relational_update_with_version_protects_in_memory_data_store_and_builds_sql() -> Result<()> {
        let store = InMemoryDataStore::new();
        let table = Identifier::new("accounts")?;
        let id = Identifier::new("id")?;
        let balance = Identifier::new("balance")?;
        let row_version = Identifier::new("row_version")?;

        store.create_table(TableSchema::new(
            table.clone(),
            vec![
                ColumnDef::new(id.clone(), ColumnType::I64),
                ColumnDef::new(balance.clone(), ColumnType::I64),
                ColumnDef::new(row_version.clone(), ColumnType::I64),
            ],
        )?)?;

        store.insert_row(
            &table,
            Row::new()
                .with_column(id.clone(), 42_i64)
                .with_column(balance.clone(), 1000_i64)
                .with_column(row_version.clone(), RowVersion::INITIAL.to_param_value()?),
        )?;

        // First writer succeeds: v1 -> v2.
        let v2 = update_with_version(
            &store,
            &table,
            &id,
            &ParamValue::I64(42),
            &row_version,
            RowVersion::INITIAL,
            &[(balance.clone(), ParamValue::I64(1250))],
        )?;
        assert_eq!(v2, RowVersion::new(2));

        // Second stale writer using v1 is rejected cleanly!
        let stale = update_with_version(
            &store,
            &table,
            &id,
            &ParamValue::I64(42),
            &row_version,
            RowVersion::INITIAL,
            &[(balance.clone(), ParamValue::I64(500))],
        );
        assert!(matches!(
            stale,
            Err(err) if err.code() == ERR_DATA_CONCURRENCY_CONFLICT
        ));

        // Newer committed state (balance = 1250, row_version = 2) is intact.
        let rows = store.query_eq(&table, &id, &ParamValue::I64(42))?;
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].get(&balance), Some(&ParamValue::I64(1250)));
        assert_eq!(rows[0].get(&row_version), Some(&ParamValue::I64(2)));

        // Parameterized optimistic SQL builder emits strict WHERE id = ? AND row_version = ?
        let built = build_optimistic_update(
            SqlDialect::Postgres,
            table,
            id,
            42_i64,
            row_version,
            v2,
            [(balance, ParamValue::I64(1500))],
        )?;
        assert_eq!(
            built.sql,
            "UPDATE \"accounts\" SET \"balance\" = $1, \"row_version\" = $2 WHERE \"id\" = $3 AND \"row_version\" = $4"
        );
        assert_eq!(
            built.params,
            vec![
                ParamValue::I64(1500),
                ParamValue::I64(3),
                ParamValue::I64(42),
                ParamValue::I64(2),
            ]
        );
        Ok(())
    }

    #[test]
    fn row_version_rejects_overflow_and_negative_values() {
        let max_v = RowVersion::new(u64::MAX);
        assert!(matches!(
            max_v.next(),
            Err(err) if err.code() == ERR_DATA_CONCURRENCY_CONFLICT
        ));
        assert!(matches!(
            RowVersion::try_from(-1_i64),
            Err(err) if err.code() == ERR_DATA_CONCURRENCY_CONFLICT
        ));
        assert!(matches!(
            RowVersion::from_param_value(&ParamValue::from("v1")),
            Err(err) if err.code() == ERR_DATA_CONCURRENCY_CONFLICT
        ));
    }
}
