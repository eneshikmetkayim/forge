//! Thread-safe bounded PostgreSQL connection pool (`PgPool`, `PgPoolConfig`,
//! `PgPoolStats`, and RAII `PooledPgConnection`).

use core::fmt;
use core::mem;
use core::ops::{Deref, DerefMut};
use std::collections::VecDeque;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use forge_foundation::{ForgeError, Result};

use crate::health::{DatabaseHealthReport, DatabaseHealthStatus};
use crate::pgwire::client::{PgClientConfig, PgConnection};
use crate::{ERR_DATA_HEALTH_CHECK_FAILED, ERR_DATA_PG_CONNECTION, ERR_DATA_PG_POOL_TIMEOUT};

/// Default maximum number of concurrent connections managed by [`PgPool`].
pub const DEFAULT_PG_POOL_MAX_CONNECTIONS: usize = 8;

/// Default wait timeout when acquiring a connection from a saturated [`PgPool`].
pub const DEFAULT_PG_POOL_ACQUIRE_TIMEOUT: Duration = Duration::from_secs(5);

/// Configuration parameters for [`PgPool`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PgPoolConfig {
    /// Maximum total (active + idle) connections allowed in the pool (must be `>= 1`).
    pub max_connections: usize,
    /// Maximum duration [`PgPool::acquire`] will wait for a connection slot.
    pub acquire_timeout: Duration,
    /// When `true`, idle connections are verified with `ping()` (`SELECT 1`) before checkout.
    pub validate_on_checkout: bool,
}

impl Default for PgPoolConfig {
    fn default() -> Self {
        Self {
            max_connections: DEFAULT_PG_POOL_MAX_CONNECTIONS,
            acquire_timeout: DEFAULT_PG_POOL_ACQUIRE_TIMEOUT,
            validate_on_checkout: true,
        }
    }
}

impl PgPoolConfig {
    /// Creates a [`PgPoolConfig`] with `max_connections` and default timeout/validation settings.
    pub const fn new(max_connections: usize) -> Self {
        Self {
            max_connections,
            acquire_timeout: DEFAULT_PG_POOL_ACQUIRE_TIMEOUT,
            validate_on_checkout: true,
        }
    }

    /// Sets the checkout wait timeout.
    #[must_use]
    pub const fn with_acquire_timeout(mut self, timeout: Duration) -> Self {
        self.acquire_timeout = timeout;
        self
    }

    /// Controls whether idle connections are validated with `SELECT 1` upon checkout.
    #[must_use]
    pub const fn with_validate_on_checkout(mut self, validate: bool) -> Self {
        self.validate_on_checkout = validate;
        self
    }
}

/// Point-in-time snapshot of [`PgPool`] utilization and lifecycle counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PgPoolStats {
    /// Configured upper bound on simultaneous connections.
    pub max_connections: usize,
    /// Number of currently checked-out connections.
    pub active_connections: usize,
    /// Number of currently idle connections waiting in the pool.
    pub idle_connections: usize,
    /// Cumulative number of fresh [`PgConnection`]s created by this pool.
    pub total_created: u64,
    /// Cumulative number of broken, closed, or non-idle connections evicted by this pool.
    pub total_evicted: u64,
    /// Cumulative number of successful [`PgPool::acquire`] checkouts.
    pub total_checkouts: u64,
    /// Whether the pool has been closed via [`PgPool::close`].
    pub closed: bool,
}

struct PoolState {
    idle: VecDeque<PgConnection>,
    active: usize,
    closed: bool,
    total_created: u64,
    total_evicted: u64,
    total_checkouts: u64,
}

struct PgPoolInner {
    client_config: PgClientConfig,
    pool_config: PgPoolConfig,
    state: Mutex<PoolState>,
    available: Condvar,
}

impl PgPoolInner {
    fn lock_state(&self) -> Result<std::sync::MutexGuard<'_, PoolState>> {
        self.state.lock().map_err(|_| {
            ForgeError::new(
                ERR_DATA_PG_CONNECTION,
                "PostgreSQL connection pool mutex is poisoned",
            )
        })
    }

    fn return_connection(&self, conn: PgConnection) {
        let mut to_drop: Option<PgConnection> = None;
        if let Ok(mut state) = self.state.lock() {
            state.active = state.active.saturating_sub(1);
            if !state.closed
                && conn.is_healthy_for_pool()
                && state.idle.len().saturating_add(state.active) < self.pool_config.max_connections
            {
                state.idle.push_back(conn);
            } else {
                state.total_evicted = state.total_evicted.saturating_add(1);
                to_drop = Some(conn);
            }
            self.available.notify_one();
        } else {
            to_drop = Some(conn);
        }
        // Drop outside mutex lock so Terminate socket I/O never blocks waiters.
        drop(to_drop);
    }
}

/// Thread-safe, bounded PostgreSQL connection pool backed by `Mutex` + `Condvar`.
///
/// Cloning a [`PgPool`] cheaply clones an internal [`Arc`] handle to the same
/// shared pool state.
#[derive(Clone)]
pub struct PgPool {
    inner: Arc<PgPoolInner>,
}

impl fmt::Debug for PgPool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let stats = self.stats();
        f.debug_struct("PgPool")
            .field("client_config", &self.inner.client_config)
            .field("pool_config", &self.inner.pool_config)
            .field("stats", &stats)
            .finish()
    }
}

impl PgPool {
    /// Creates a new bounded [`PgPool`]. Connections are established lazily upon
    /// [`Self::acquire`].
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_PG_CONNECTION`] if `pool_config.max_connections == 0`.
    pub fn new(client_config: PgClientConfig, pool_config: PgPoolConfig) -> Result<Self> {
        if pool_config.max_connections == 0 {
            return Err(ForgeError::new(
                ERR_DATA_PG_CONNECTION,
                "PgPoolConfig::max_connections must be at least 1",
            ));
        }
        Ok(Self {
            inner: Arc::new(PgPoolInner {
                client_config,
                pool_config,
                state: Mutex::new(PoolState {
                    idle: VecDeque::with_capacity(pool_config.max_connections),
                    active: 0,
                    closed: false,
                    total_created: 0,
                    total_evicted: 0,
                    total_checkouts: 0,
                }),
                available: Condvar::new(),
            }),
        })
    }

    /// Acquires a healthy [`PooledPgConnection`] from the pool, creating a fresh
    /// connection if capacity permits or waiting up to `acquire_timeout` for an
    /// active connection to be returned.
    ///
    /// # Errors
    ///
    /// - Returns [`ERR_DATA_PG_POOL_TIMEOUT`] if no connection becomes available
    ///   within `acquire_timeout`.
    /// - Returns [`ERR_DATA_PG_CONNECTION`] if the pool is closed or establishing
    ///   a new connection fails.
    pub fn acquire(&self) -> Result<PooledPgConnection> {
        let deadline = Instant::now() + self.inner.pool_config.acquire_timeout;

        loop {
            if let Some(mut conn) = self.wait_for_slot_or_idle(deadline)? {
                let healthy = if !conn.is_healthy_for_pool() {
                    false
                } else if self.inner.pool_config.validate_on_checkout {
                    conn.ping().is_ok() && conn.is_healthy_for_pool()
                } else {
                    true
                };

                if healthy {
                    let mut state = self.inner.lock_state()?;
                    state.total_checkouts = state.total_checkouts.saturating_add(1);
                    drop(state);
                    return Ok(PooledPgConnection {
                        pool: Arc::clone(&self.inner),
                        conn,
                    });
                }

                // Evict unhealthy idle connection and retry acquiring within remaining deadline.
                {
                    let mut state = self.inner.lock_state()?;
                    state.active = state.active.saturating_sub(1);
                    state.total_evicted = state.total_evicted.saturating_add(1);
                    self.inner.available.notify_one();
                }
                drop(conn);
            } else {
                match PgConnection::connect(self.inner.client_config.clone()) {
                    Ok(conn) => {
                        let mut state = self.inner.lock_state()?;
                        state.total_created = state.total_created.saturating_add(1);
                        state.total_checkouts = state.total_checkouts.saturating_add(1);
                        drop(state);
                        return Ok(PooledPgConnection {
                            pool: Arc::clone(&self.inner),
                            conn,
                        });
                    }
                    Err(err) => {
                        if let Ok(mut state) = self.inner.state.lock() {
                            state.active = state.active.saturating_sub(1);
                            self.inner.available.notify_one();
                        }
                        return Err(err);
                    }
                }
            }
        }
    }

    fn wait_for_slot_or_idle(&self, deadline: Instant) -> Result<Option<PgConnection>> {
        let mut state = self.inner.lock_state()?;
        loop {
            if state.closed {
                return Err(ForgeError::new(
                    ERR_DATA_PG_CONNECTION,
                    "PostgreSQL connection pool is closed",
                ));
            }

            if let Some(conn) = state.idle.pop_front() {
                state.active = state.active.saturating_add(1);
                return Ok(Some(conn));
            }

            if state.active < self.inner.pool_config.max_connections {
                // Reserve capacity slot before releasing lock for TCP handshake.
                state.active = state.active.saturating_add(1);
                return Ok(None);
            }

            let now = Instant::now();
            if now >= deadline {
                return Err(self.timeout_error());
            }
            let remaining = deadline.saturating_duration_since(now);
            let (new_guard, wait_result) = self
                .inner
                .available
                .wait_timeout(state, remaining)
                .map_err(|_| {
                    ForgeError::new(
                        ERR_DATA_PG_CONNECTION,
                        "PostgreSQL connection pool condvar wait poisoned",
                    )
                })?;
            state = new_guard;
            if wait_result.timed_out()
                && state.idle.is_empty()
                && state.active >= self.inner.pool_config.max_connections
            {
                return Err(self.timeout_error());
            }
        }
    }

    fn timeout_error(&self) -> ForgeError {
        ForgeError::new(
            ERR_DATA_PG_POOL_TIMEOUT,
            format!(
                "timed out after {:?} waiting for a PostgreSQL connection (max_connections={})",
                self.inner.pool_config.acquire_timeout, self.inner.pool_config.max_connections
            ),
        )
    }

    /// Returns a snapshot of current pool counts and cumulative metrics.
    pub fn stats(&self) -> PgPoolStats {
        if let Ok(state) = self.inner.state.lock() {
            PgPoolStats {
                max_connections: self.inner.pool_config.max_connections,
                active_connections: state.active,
                idle_connections: state.idle.len(),
                total_created: state.total_created,
                total_evicted: state.total_evicted,
                total_checkouts: state.total_checkouts,
                closed: state.closed,
            }
        } else {
            PgPoolStats {
                max_connections: self.inner.pool_config.max_connections,
                active_connections: 0,
                idle_connections: 0,
                total_created: 0,
                total_evicted: 0,
                total_checkouts: 0,
                closed: true,
            }
        }
    }

    /// Executes a readiness probe by checking out a pooled connection and
    /// verifying `SELECT 1`, returning a structured [`DatabaseHealthReport`].
    pub fn health_probe(&self, name: impl Into<String>) -> DatabaseHealthReport {
        let name = name.into();
        let started = Instant::now();
        let mut conn = match self.acquire() {
            Ok(conn) => conn,
            Err(err) => {
                return DatabaseHealthReport {
                    name,
                    status: DatabaseHealthStatus::Unhealthy,
                    latency_ms: elapsed_ms(started),
                    detail: format!("failed to acquire pooled PostgreSQL connection: {err}"),
                };
            }
        };

        if let Err(err) = conn.ping() {
            return DatabaseHealthReport {
                name,
                status: DatabaseHealthStatus::Unhealthy,
                latency_ms: elapsed_ms(started),
                detail: format!("PostgreSQL readiness ping failed: {err}"),
            };
        }

        let pid_detail = conn
            .backend_pid()
            .map_or_else(String::new, |pid| format!(" (backend_pid={pid})"));
        DatabaseHealthReport {
            name,
            status: DatabaseHealthStatus::Healthy,
            latency_ms: elapsed_ms(started),
            detail: format!("PostgreSQL pool connection healthy{pid_detail}"),
        }
    }

    /// Executes [`Self::health_probe`] and returns [`ERR_DATA_HEALTH_CHECK_FAILED`]
    /// if the probe reports [`DatabaseHealthStatus::Unhealthy`].
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_HEALTH_CHECK_FAILED`] when the pool is unhealthy.
    pub fn health_probe_result(&self, name: impl Into<String>) -> Result<DatabaseHealthReport> {
        let report = self.health_probe(name);
        if report.status == DatabaseHealthStatus::Unhealthy {
            return Err(ForgeError::new(ERR_DATA_HEALTH_CHECK_FAILED, report.detail)
                .with_context(report.name));
        }
        Ok(report)
    }

    /// Closes the pool, terminating all currently idle connections and waking
    /// any waiting callers.
    pub fn close(&self) {
        let drained = if let Ok(mut state) = self.inner.state.lock() {
            state.closed = true;
            let conns: Vec<PgConnection> = state.idle.drain(..).collect();
            self.inner.available.notify_all();
            conns
        } else {
            Vec::new()
        };
        drop(drained);
    }
}

/// RAII checked-out PostgreSQL connection handle returned by [`PgPool::acquire`].
///
/// Dereferences directly to [`PgConnection`]. On `Drop`, healthy idle
/// connections are returned to the pool while broken, closed, or uncommitted
/// failed-transaction connections are automatically evicted.
pub struct PooledPgConnection {
    pool: Arc<PgPoolInner>,
    conn: PgConnection,
}

impl fmt::Debug for PooledPgConnection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PooledPgConnection")
            .field("conn", &self.conn)
            .finish_non_exhaustive()
    }
}

impl Deref for PooledPgConnection {
    type Target = PgConnection;

    fn deref(&self) -> &Self::Target {
        &self.conn
    }
}

impl DerefMut for PooledPgConnection {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.conn
    }
}

impl Drop for PooledPgConnection {
    fn drop(&mut self) {
        let conn = mem::replace(&mut self.conn, PgConnection::detached());
        self.pool.return_connection(conn);
    }
}

fn elapsed_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}
