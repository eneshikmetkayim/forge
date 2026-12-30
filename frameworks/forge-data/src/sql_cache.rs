//! Bounded thread-safe LRU cache of parsed SQL ASTs ([`PreparedSqlCache`]).
//!
//! Repeated parameterized queries (`SELECT ... WHERE id = $1`, `INSERT ... ON
//! CONFLICT ...`, analytical `JOIN` + `GROUP BY` + `HAVING`) skip lexing and
//! recursive-descent parsing on cache hits while binding fresh `&[SqlValue]`
//! parameters per execution.
//!
//! All [`SqlParserLimits`] and multi-statement smuggling rejections remain
//! strictly enforced on every cache miss; parse failures are never cached.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};

use forge_foundation::{ForgeError, Result};
use serde::{Deserialize, Serialize};

use crate::ERR_DATA_INVALID_QUERY;
use crate::embedded::{EmbeddedDatabase, EmbeddedTx, QueryExplainPlan};
use crate::query::SqlValue;
use crate::sql_exec::{SqlExecResult, SqlParserLimits, SqlStatement, parse_sql_with_limits};
use crate::store::Row;

/// Default maximum number of cached parsed SQL ASTs in [`PreparedSqlCache`].
pub const DEFAULT_PREPARED_SQL_CACHE_CAPACITY: usize = 256;

/// Snapshot of [`PreparedSqlCache`] operational hit, miss, and eviction metrics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct PreparedSqlCacheStats {
    /// Total number of cache hits that bypassed lexing and parsing.
    pub hits: u64,
    /// Total number of cache misses that parsed SQL text.
    pub misses: u64,
    /// Total number of least-recently-used AST entries evicted due to capacity bounds.
    pub evictions: u64,
    /// Current number of cached SQL statements.
    pub entries: usize,
    /// Configured maximum number of cached SQL statements.
    pub capacity: usize,
}

#[derive(Debug)]
struct CachedEntry {
    statement: Arc<SqlStatement>,
    last_used_seq: u64,
}

#[derive(Debug)]
struct CacheInner {
    max_entries: usize,
    next_seq: u64,
    entries: HashMap<String, CachedEntry>,
    lru_order: BTreeMap<u64, String>,
    hits: u64,
    misses: u64,
    evictions: u64,
}

impl CacheInner {
    fn new(max_entries: usize) -> Self {
        Self {
            max_entries,
            next_seq: 1,
            entries: HashMap::with_capacity(max_entries.min(1024)),
            lru_order: BTreeMap::new(),
            hits: 0,
            misses: 0,
            evictions: 0,
        }
    }

    fn bump_seq(&mut self) -> u64 {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        seq
    }

    fn get(&mut self, sql: &str) -> Option<Arc<SqlStatement>> {
        let new_seq = self.bump_seq();
        let entry = self.entries.get_mut(sql)?;
        let old_seq = entry.last_used_seq;
        entry.last_used_seq = new_seq;
        let stmt = Arc::clone(&entry.statement);

        let _ = self.lru_order.remove(&old_seq);
        self.lru_order.insert(new_seq, sql.to_owned());
        self.hits = self.hits.saturating_add(1);
        Some(stmt)
    }

    fn record_miss(&mut self) {
        self.misses = self.misses.saturating_add(1);
    }

    fn insert(&mut self, sql: String, stmt: Arc<SqlStatement>) -> Arc<SqlStatement> {
        // Handle concurrent cache miss races cleanly by refreshing an already-inserted key.
        if self.entries.contains_key(&sql) {
            let new_seq = self.bump_seq();
            if let Some(existing) = self.entries.get_mut(&sql) {
                let old_seq = existing.last_used_seq;
                existing.last_used_seq = new_seq;
                let ret = Arc::clone(&existing.statement);
                let _ = self.lru_order.remove(&old_seq);
                self.lru_order.insert(new_seq, sql);
                return ret;
            }
        }

        while self.entries.len() >= self.max_entries {
            if let Some((_, oldest_key)) = self.lru_order.pop_first() {
                if self.entries.remove(&oldest_key).is_some() {
                    self.evictions = self.evictions.saturating_add(1);
                }
            } else {
                break;
            }
        }

        let seq = self.bump_seq();
        self.lru_order.insert(seq, sql.clone());
        self.entries.insert(
            sql,
            CachedEntry {
                statement: Arc::clone(&stmt),
                last_used_seq: seq,
            },
        );
        stmt
    }

    fn invalidate(&mut self, sql: &str) -> bool {
        if let Some(removed) = self.entries.remove(sql) {
            let _ = self.lru_order.remove(&removed.last_used_seq);
            true
        } else {
            false
        }
    }

    fn clear(&mut self) {
        self.entries.clear();
        self.lru_order.clear();
    }

    fn stats(&self) -> PreparedSqlCacheStats {
        PreparedSqlCacheStats {
            hits: self.hits,
            misses: self.misses,
            evictions: self.evictions,
            entries: self.entries.len(),
            capacity: self.max_entries,
        }
    }
}

/// Bounded thread-safe LRU cache of parsed [`SqlStatement`] ASTs.
///
/// Cloning [`PreparedSqlCache`] shares the same underlying cache state and
/// hit/miss/eviction counters across worker tasks or HTTP request handlers.
#[derive(Debug, Clone)]
pub struct PreparedSqlCache {
    limits: SqlParserLimits,
    inner: Arc<Mutex<CacheInner>>,
}

impl PreparedSqlCache {
    /// Creates a bounded [`PreparedSqlCache`] with capacity `max_entries` and
    /// default [`SqlParserLimits`].
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_INVALID_QUERY`] if `max_entries == 0`.
    pub fn new(max_entries: usize) -> Result<Self> {
        Self::with_limits(max_entries, SqlParserLimits::default())
    }

    /// Creates a bounded [`PreparedSqlCache`] enforcing explicit [`SqlParserLimits`].
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_INVALID_QUERY`] if `max_entries == 0` or either limit
    /// in `limits` is zero.
    pub fn with_limits(max_entries: usize, limits: SqlParserLimits) -> Result<Self> {
        if max_entries == 0 {
            return Err(ForgeError::new(
                ERR_DATA_INVALID_QUERY,
                "PreparedSqlCache max_entries must be greater than zero",
            ));
        }
        if limits.max_sql_bytes == 0 || limits.max_expr_depth == 0 {
            return Err(ForgeError::new(
                ERR_DATA_INVALID_QUERY,
                "PreparedSqlCache parser limits must be greater than zero",
            ));
        }
        Ok(Self {
            limits,
            inner: Arc::new(Mutex::new(CacheInner::new(max_entries))),
        })
    }

    /// Creates a [`PreparedSqlCache`] with [`DEFAULT_PREPARED_SQL_CACHE_CAPACITY`]
    /// (`256`) and [`SqlParserLimits::default`].
    pub fn with_defaults() -> Self {
        Self {
            limits: SqlParserLimits::default(),
            inner: Arc::new(Mutex::new(CacheInner::new(
                DEFAULT_PREPARED_SQL_CACHE_CAPACITY,
            ))),
        }
    }

    /// Returns the configured [`SqlParserLimits`].
    pub const fn limits(&self) -> SqlParserLimits {
        self.limits
    }

    /// Returns the maximum number of entries retained before LRU eviction.
    pub fn capacity(&self) -> usize {
        self.inner.lock().map_or(0, |guard| guard.max_entries)
    }

    /// Returns the current number of cached SQL AST entries.
    pub fn len(&self) -> usize {
        self.inner.lock().map_or(0, |guard| guard.entries.len())
    }

    /// Returns `true` if no parsed statements are currently cached.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Returns a snapshot of hit, miss, eviction, and occupancy metrics.
    pub fn stats(&self) -> PreparedSqlCacheStats {
        self.inner
            .lock()
            .map_or_else(|_| PreparedSqlCacheStats::default(), |guard| guard.stats())
    }

    /// Removes a specific SQL text entry from the cache, returning `true` if present.
    pub fn invalidate(&self, sql: &str) -> bool {
        self.inner
            .lock()
            .is_ok_and(|mut guard| guard.invalidate(sql))
    }

    /// Evicts all cached SQL ASTs without resetting cumulative metrics.
    pub fn clear(&self) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.clear();
        }
    }

    /// Returns the cached [`SqlStatement`] AST for `sql`, or parses and caches
    /// it on a miss.
    ///
    /// Parse errors are never cached and do not evict valid entries.
    ///
    /// # Errors
    ///
    /// Returns [`crate::ERR_DATA_SQL_PARSE`] if `sql` fails lexing, parsing,
    /// multi-statement smuggling checks, or [`SqlParserLimits`].
    pub fn get_or_parse(&self, sql: &str) -> Result<Arc<SqlStatement>> {
        {
            let mut guard = self.inner.lock().map_err(|_| {
                ForgeError::new(ERR_DATA_INVALID_QUERY, "PreparedSqlCache lock is poisoned")
            })?;
            if let Some(hit) = guard.get(sql) {
                return Ok(hit);
            }
            guard.record_miss();
        }

        // Parse outside the cache mutex so concurrent readers are never blocked by parsing.
        let parsed = parse_sql_with_limits(sql, self.limits).map_err(ForgeError::from)?;
        let arc_stmt = Arc::new(parsed);

        let mut guard = self.inner.lock().map_err(|_| {
            ForgeError::new(ERR_DATA_INVALID_QUERY, "PreparedSqlCache lock is poisoned")
        })?;
        Ok(guard.insert(sql.to_owned(), arc_stmt))
    }

    /// Executes `sql` against `db` using the cached AST and fresh `params`.
    ///
    /// # Errors
    ///
    /// Propagates parse, parameter-binding, schema, constraint, or WAL errors.
    pub fn execute(
        &self,
        db: &EmbeddedDatabase,
        sql: &str,
        params: &[SqlValue],
    ) -> Result<SqlExecResult> {
        let stmt = self.get_or_parse(sql)?;
        db.execute_prepared_sql(&stmt, params)
    }

    /// Executes a `SELECT` query against `db` using the cached AST and fresh `params`.
    ///
    /// # Errors
    ///
    /// Propagates parse, query-type, parameter-binding, or table/schema errors.
    pub fn query(&self, db: &EmbeddedDatabase, sql: &str, params: &[SqlValue]) -> Result<Vec<Row>> {
        let stmt = self.get_or_parse(sql)?;
        db.query_prepared_sql(&stmt, params)
    }

    /// Plans a `SELECT` or `EXPLAIN SELECT` statement against `db` using the cached AST.
    ///
    /// # Errors
    ///
    /// Propagates parse, query-type, parameter-binding, or table/schema errors.
    pub fn explain(
        &self,
        db: &EmbeddedDatabase,
        sql: &str,
        params: &[SqlValue],
    ) -> Result<QueryExplainPlan> {
        let stmt = self.get_or_parse(sql)?;
        db.explain_prepared_sql(&stmt, params)
    }

    /// Executes `sql` inside `tx` using the cached AST and fresh `params`.
    ///
    /// # Errors
    ///
    /// Propagates parse, parameter-binding, schema, or constraint errors.
    pub fn execute_tx(
        &self,
        tx: &mut EmbeddedTx<'_>,
        sql: &str,
        params: &[SqlValue],
    ) -> Result<SqlExecResult> {
        let stmt = self.get_or_parse(sql)?;
        tx.execute_prepared_sql(&stmt, params)
    }

    /// Executes a `SELECT` query inside `tx` using the cached AST and fresh `params`.
    ///
    /// # Errors
    ///
    /// Propagates parse, query-type, parameter-binding, or table/schema errors.
    pub fn query_tx(
        &self,
        tx: &EmbeddedTx<'_>,
        sql: &str,
        params: &[SqlValue],
    ) -> Result<Vec<Row>> {
        let stmt = self.get_or_parse(sql)?;
        tx.query_prepared_sql(&stmt, params)
    }

    /// Plans a `SELECT` or `EXPLAIN SELECT` inside `tx` using the cached AST.
    ///
    /// # Errors
    ///
    /// Propagates parse, query-type, parameter-binding, or table/schema errors.
    pub fn explain_tx(
        &self,
        tx: &EmbeddedTx<'_>,
        sql: &str,
        params: &[SqlValue],
    ) -> Result<QueryExplainPlan> {
        let stmt = self.get_or_parse(sql)?;
        tx.explain_prepared_sql(&stmt, params)
    }
}

impl Default for PreparedSqlCache {
    fn default() -> Self {
        Self::with_defaults()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ERR_DATA_SQL_PARSE;

    #[test]
    fn prepared_sql_cache_lru_hits_misses_evictions_and_fresh_param_binding() -> Result<()> {
        assert!(PreparedSqlCache::new(0).is_err());

        let db = EmbeddedDatabase::open_in_memory();
        let cache = PreparedSqlCache::new(2)?;

        cache.execute(
            &db,
            "CREATE TABLE accounts (id INT PRIMARY KEY, owner TEXT NOT NULL, balance INT NOT NULL)",
            &[],
        )?;
        assert_eq!(cache.stats().misses, 1);
        assert_eq!(cache.stats().hits, 0);
        assert_eq!(cache.len(), 1);

        let upsert_sql = "INSERT INTO accounts (id, owner, balance) VALUES ($1, $2, $3)
                          ON CONFLICT (id) DO UPDATE SET balance = EXCLUDED.balance";
        cache.execute(
            &db,
            upsert_sql,
            &[
                SqlValue::I64(1),
                SqlValue::Text("Alice".to_owned()),
                SqlValue::I64(100),
            ],
        )?;
        // Second call with fresh parameters hits cache!
        cache.execute(
            &db,
            upsert_sql,
            &[
                SqlValue::I64(2),
                SqlValue::Text("Bob".to_owned()),
                SqlValue::I64(250),
            ],
        )?;
        // Third call updates Alice via cached UPSERT AST
        cache.execute(
            &db,
            upsert_sql,
            &[
                SqlValue::I64(1),
                SqlValue::Text("Alice".to_owned()),
                SqlValue::I64(175),
            ],
        )?;

        let stats_mid = cache.stats();
        assert_eq!(stats_mid.misses, 2);
        assert_eq!(stats_mid.hits, 2);
        assert_eq!(stats_mid.evictions, 0);
        assert_eq!(stats_mid.entries, 2);

        // Inserting a 3rd distinct statement evicts the LRU entry (CREATE TABLE), keeping upsert_sql!
        let select_sql = "SELECT owner, balance FROM accounts WHERE id = $1";
        let r1 = cache.query(&db, select_sql, &[SqlValue::I64(1)])?;
        assert_eq!(r1[0].get_by_name("balance"), Some(&SqlValue::I64(175)));
        let r2 = cache.query(&db, select_sql, &[SqlValue::I64(2)])?;
        assert_eq!(r2[0].get_by_name("balance"), Some(&SqlValue::I64(250)));

        // upsert_sql should STILL be a hit because it was more recently used than CREATE TABLE!
        let st_before = cache.stats();
        assert_eq!(st_before.evictions, 1);
        let _ = cache.get_or_parse(upsert_sql)?;
        assert_eq!(cache.stats().hits, st_before.hits + 1);

        // Parse errors are never cached and never trigger eviction
        let before_err = cache.stats();
        let err = cache
            .get_or_parse("SELECT * FROM accounts; DROP TABLE accounts")
            .err();
        assert_eq!(err.map(|e| e.code()), Some(ERR_DATA_SQL_PARSE));
        assert_eq!(cache.stats().evictions, before_err.evictions);
        assert_eq!(cache.stats().entries, before_err.entries);
        Ok(())
    }
}
