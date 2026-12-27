//! Supervised background worker execution, restart policies, and ordered
//! reverse-order graceful shutdown for FORGE Rust-native hosts.

use core::fmt;
use core::future::Future;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use forge_config::{ConfigBuilder, ConfigRoot};
use forge_di::{ServiceCollection, ServiceProvider};
use forge_foundation::{ForgeError, Result};
use forge_logging::LogConfig;
use tokio::sync::{oneshot, watch};
use tokio::task::JoinHandle;

use crate::{
    BackgroundService, BoxFuture, DEFAULT_SHUTDOWN_TIMEOUT, ERR_HOST_INVALID_STATE,
    ERR_HOST_SERVICE_FAULT, ERR_HOST_SHUTDOWN_TIMEOUT, HostState, ServiceContext, ShutdownToken,
};

/// Restart policy applied by [`SupervisedHost`] when a hosted background worker
/// exits with an error.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum RestartPolicy {
    /// Do not restart the worker; surface the failure immediately.
    #[default]
    Never,
    /// Restart transient worker failures up to `max_restarts` times, sleeping
    /// `backoff_ms` milliseconds between attempts.
    OnFailure {
        /// Maximum number of restart attempts allowed after the initial failure.
        max_restarts: u32,
        /// Delay in milliseconds waited before each restart attempt.
        backoff_ms: u64,
    },
}

/// Injectable async backoff sleeper used between worker restart attempts.
///
/// Production hosts default to [`TokioSleeper`], while deterministic tests can
/// inject [`DeterministicSleeper`] to verify exact backoff durations without
/// wall-clock delays.
pub trait BackoffSleeper: Send + Sync + 'static {
    /// Suspends the current task for `duration`.
    fn sleep(&self, duration: Duration) -> BoxFuture<'_, ()>;
}

/// Default [`BackoffSleeper`] backed by [`tokio::time::sleep`].
#[derive(Debug, Clone, Copy, Default)]
pub struct TokioSleeper;

impl BackoffSleeper for TokioSleeper {
    fn sleep(&self, duration: Duration) -> BoxFuture<'_, ()> {
        Box::pin(tokio::time::sleep(duration))
    }
}

/// Deterministic zero-delay [`BackoffSleeper`] for flake-free tests.
///
/// Records every requested backoff [`Duration`] in invocation order and yields
/// cooperatively without waiting on wall-clock time.
#[derive(Debug, Clone, Default)]
pub struct DeterministicSleeper {
    delays: Arc<Mutex<Vec<Duration>>>,
}

impl DeterministicSleeper {
    /// Creates a new [`DeterministicSleeper`] with an empty delay log.
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns a snapshot of all requested backoff durations in call order.
    pub fn recorded_delays(&self) -> Vec<Duration> {
        self.delays
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl BackoffSleeper for DeterministicSleeper {
    fn sleep(&self, duration: Duration) -> BoxFuture<'_, ()> {
        self.delays
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(duration);
        Box::pin(async {
            tokio::task::yield_now().await;
        })
    }
}

/// Terminal lifecycle state reached by a supervised background worker.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WorkerTerminalState {
    /// Worker exited with `Ok(())` on its own before shutdown was requested.
    Completed,
    /// Worker stopped cleanly after receiving its cooperative [`ShutdownToken`].
    Stopped,
    /// Worker failed permanently after exhausting its [`RestartPolicy`] budget.
    RestartLimitExceeded,
}

impl fmt::Display for WorkerTerminalState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Completed => f.write_str("Completed"),
            Self::Stopped => f.write_str("Stopped"),
            Self::RestartLimitExceeded => f.write_str("RestartLimitExceeded"),
        }
    }
}

/// Per-worker execution summary recorded inside [`HostLifecycleReport`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkerLifecycleReport {
    name: String,
    restart_count: u32,
    terminal_state: WorkerTerminalState,
    last_error: Option<String>,
}

impl WorkerLifecycleReport {
    /// Returns the registered worker name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns how many times the worker was restarted after transient failures.
    pub const fn restart_count(&self) -> u32 {
        self.restart_count
    }

    /// Returns the worker's terminal lifecycle state.
    pub const fn terminal_state(&self) -> WorkerTerminalState {
        self.terminal_state
    }

    /// Returns the formatted final error message if the worker terminated with a failure.
    pub fn last_error(&self) -> Option<&str> {
        self.last_error.as_deref()
    }
}

/// Structured lifecycle report returned by [`SupervisedHost::run_until_shutdown`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostLifecycleReport {
    startup_order: Vec<String>,
    shutdown_order: Vec<String>,
    workers: Vec<WorkerLifecycleReport>,
    final_state: HostState,
    elapsed: Duration,
}

impl HostLifecycleReport {
    /// Returns worker names in exact startup (registration) order.
    pub fn startup_order(&self) -> &[String] {
        &self.startup_order
    }

    /// Returns worker names in exact graceful shutdown order (reverse of startup).
    pub fn shutdown_order(&self) -> &[String] {
        &self.shutdown_order
    }

    /// Returns per-worker lifecycle summaries in registration order.
    pub fn workers(&self) -> &[WorkerLifecycleReport] {
        &self.workers
    }

    /// Looks up a single worker's lifecycle summary by name.
    pub fn worker(&self, name: &str) -> Option<&WorkerLifecycleReport> {
        self.workers.iter().find(|entry| entry.name == name)
    }

    /// Returns `true` if every worker reached `Completed` or `Stopped` without
    /// exceeding its restart budget.
    pub const fn completed_cleanly(&self) -> bool {
        matches!(self.final_state, HostState::Stopped)
    }

    /// Returns `true` if any worker reached [`WorkerTerminalState::RestartLimitExceeded`].
    pub fn has_failures(&self) -> bool {
        self.workers
            .iter()
            .any(|w| w.terminal_state == WorkerTerminalState::RestartLimitExceeded)
    }

    /// Returns the terminal [`HostState`] reached by the supervised host.
    pub const fn final_state(&self) -> HostState {
        self.final_state
    }

    /// Returns the total elapsed time from startup to shutdown completion.
    pub const fn elapsed(&self) -> Duration {
        self.elapsed
    }

    /// Converts this report into `Err(ERR_HOST_SERVICE_FAULT)` if any worker
    /// exceeded its restart limit, or `Ok(self)` if every worker completed or
    /// stopped cleanly.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_HOST_SERVICE_FAULT`] naming all failed workers when
    /// [`Self::has_failures`] is `true`.
    pub fn into_result(self) -> Result<Self> {
        let failed: Vec<&str> = self
            .workers
            .iter()
            .filter(|w| w.terminal_state == WorkerTerminalState::RestartLimitExceeded)
            .map(|w| w.name.as_str())
            .collect();
        if failed.is_empty() {
            Ok(self)
        } else {
            let summary = failed.join(", ");
            Err(ForgeError::new(
                ERR_HOST_SERVICE_FAULT,
                format!("supervised workers exceeded restart budget: {summary}"),
            )
            .with_context(summary))
        }
    }
}

type ConfigCallback = Box<dyn FnOnce(ConfigBuilder) -> ConfigBuilder>;
type ServiceCallback = Box<dyn FnOnce(&mut ServiceCollection, &ConfigRoot) -> Result<()>>;
type SupervisedWorkerFactory =
    Box<dyn FnOnce(&ServiceProvider) -> Result<(Arc<dyn BackgroundService>, RestartPolicy)>>;

struct RegisteredWorker {
    service: Arc<dyn BackgroundService>,
    policy: RestartPolicy,
}

/// Fluent builder for constructing a [`SupervisedHost`] with validated DI,
/// restart policies, injectable backoff sleeper, and ordered graceful shutdown.
#[derive(Default)]
pub struct SupervisedHostBuilder {
    config_callbacks: Vec<ConfigCallback>,
    log_config: Option<LogConfig>,
    service_callbacks: Vec<ServiceCallback>,
    worker_factories: Vec<SupervisedWorkerFactory>,
    shutdown_timeout: Option<Duration>,
    sleeper: Option<Arc<dyn BackoffSleeper>>,
}

impl SupervisedHostBuilder {
    /// Creates an empty [`SupervisedHostBuilder`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a configuration step applied to [`ConfigBuilder`] in registration order.
    #[must_use]
    pub fn configure<F>(mut self, f: F) -> Self
    where
        F: FnOnce(ConfigBuilder) -> ConfigBuilder + 'static,
    {
        self.config_callbacks.push(Box::new(f));
        self
    }

    /// Configures structured logging initialized during [`Self::build`].
    #[must_use]
    pub fn configure_logging(mut self, config: LogConfig) -> Self {
        self.log_config = Some(config);
        self
    }

    /// Registers services into the host's [`ServiceCollection`].
    #[must_use]
    pub fn configure_services<F>(mut self, f: F) -> Self
    where
        F: FnOnce(&mut ServiceCollection, &ConfigRoot) + 'static,
    {
        self.service_callbacks.push(Box::new(move |services, cfg| {
            f(services, cfg);
            Ok(())
        }));
        self
    }

    /// Fallible variant of [`Self::configure_services`].
    #[must_use]
    pub fn try_configure_services<F>(mut self, f: F) -> Self
    where
        F: FnOnce(&mut ServiceCollection, &ConfigRoot) -> Result<()> + 'static,
    {
        self.service_callbacks.push(Box::new(f));
        self
    }

    /// Registers a supervised [`BackgroundService`] with an explicit [`RestartPolicy`].
    #[must_use]
    pub fn add_worker<S, F>(mut self, policy: RestartPolicy, factory: F) -> Self
    where
        S: BackgroundService,
        F: FnOnce(&ServiceProvider) -> Result<S> + 'static,
    {
        self.worker_factories.push(Box::new(move |provider| {
            let service = factory(provider)?;
            Ok((Arc::new(service), policy))
        }));
        self
    }

    /// Overrides the shutdown timeout applied while draining workers in reverse order.
    #[must_use]
    pub const fn with_shutdown_timeout(mut self, timeout: Duration) -> Self {
        self.shutdown_timeout = Some(timeout);
        self
    }

    /// Injects a custom [`BackoffSleeper`] (for example [`DeterministicSleeper`]
    /// in unit and integration tests).
    #[must_use]
    pub fn with_sleeper<S: BackoffSleeper>(mut self, sleeper: S) -> Self {
        self.sleeper = Some(Arc::new(sleeper));
        self
    }

    /// Builds configuration, initializes logging (if configured), validates and
    /// builds the [`ServiceProvider`], and instantiates all supervised workers.
    ///
    /// # Errors
    ///
    /// Propagates configuration, logging, DI validation, or worker factory errors.
    pub fn build(self) -> Result<SupervisedHost> {
        let mut cfg_builder = ConfigBuilder::new();
        for callback in self.config_callbacks {
            cfg_builder = callback(cfg_builder);
        }
        let config = Arc::new(cfg_builder.build()?);

        if let Some(log_config) = &self.log_config {
            forge_logging::init_logging(log_config)?;
        }

        let shutdown_token = ShutdownToken::new();
        let mut service_collection = ServiceCollection::new();
        service_collection.add_singleton_instance::<ConfigRoot>(Arc::clone(&config));
        service_collection
            .add_singleton_instance::<ShutdownToken>(Arc::new(shutdown_token.clone()));

        for callback in self.service_callbacks {
            callback(&mut service_collection, &config)?;
        }

        let services = service_collection.build_validated()?;

        let mut workers = Vec::with_capacity(self.worker_factories.len());
        for factory in self.worker_factories {
            let (service, policy) = factory(&services)?;
            workers.push(RegisteredWorker { service, policy });
        }

        Ok(SupervisedHost {
            config,
            services,
            shutdown_token,
            state: HostState::Created,
            workers,
            shutdown_timeout: self.shutdown_timeout.unwrap_or(DEFAULT_SHUTDOWN_TIMEOUT),
            sleeper: self.sleeper.unwrap_or_else(|| Arc::new(TokioSleeper)),
        })
    }
}

impl fmt::Debug for SupervisedHostBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SupervisedHostBuilder")
            .field("config_steps", &self.config_callbacks.len())
            .field("logging_configured", &self.log_config.is_some())
            .field("service_steps", &self.service_callbacks.len())
            .field("workers", &self.worker_factories.len())
            .field("shutdown_timeout", &self.shutdown_timeout)
            .field("custom_sleeper", &self.sleeper.is_some())
            .finish_non_exhaustive()
    }
}

struct RunningSupervisedWorker {
    index: usize,
    name: String,
    token: ShutdownToken,
    handle: JoinHandle<WorkerLifecycleReport>,
}

/// Application host that supervises named [`BackgroundService`] workers with
/// restart budgets, ordered startup, and reverse-order graceful shutdown.
pub struct SupervisedHost {
    config: Arc<ConfigRoot>,
    services: ServiceProvider,
    shutdown_token: ShutdownToken,
    state: HostState,
    workers: Vec<RegisteredWorker>,
    shutdown_timeout: Duration,
    sleeper: Arc<dyn BackoffSleeper>,
}

impl SupervisedHost {
    /// Returns the host's layered [`ConfigRoot`].
    pub const fn config(&self) -> &Arc<ConfigRoot> {
        &self.config
    }

    /// Returns the host's root [`ServiceProvider`].
    pub const fn services(&self) -> &ServiceProvider {
        &self.services
    }

    /// Returns the host's cooperative [`ShutdownToken`].
    pub const fn shutdown_token(&self) -> &ShutdownToken {
        &self.shutdown_token
    }

    /// Returns the current [`HostState`].
    pub const fn state(&self) -> HostState {
        self.state
    }

    /// Starts all supervised workers in registration order, monitors them until
    /// `trigger` resolves, [`Self::shutdown_token`] is cancelled, or any worker
    /// exceeds its restart budget, then performs **reverse-order graceful shutdown**.
    ///
    /// # Errors
    ///
    /// - [`ERR_HOST_INVALID_STATE`] if called when the host is not in [`HostState::Created`]
    ///   or outside an active Tokio runtime.
    /// - [`ERR_HOST_SHUTDOWN_TIMEOUT`] if any worker fails to stop within the
    ///   configured shutdown timeout.
    pub async fn run_until_shutdown(
        &mut self,
        trigger: impl Future<Output = ()>,
    ) -> Result<HostLifecycleReport> {
        if self.state != HostState::Created {
            return Err(ForgeError::new(
                ERR_HOST_INVALID_STATE,
                format!("cannot run supervised host from state '{}'", self.state),
            )
            .with_context(self.state.to_string()));
        }

        let handle_rt = tokio::runtime::Handle::try_current().map_err(|err| {
            ForgeError::new(
                ERR_HOST_INVALID_STATE,
                "cannot run supervised host outside an active Tokio runtime",
            )
            .with_source(err)
        })?;

        let started_at = Instant::now();
        self.state = HostState::Running;

        let (failure_tx, mut failure_rx) = watch::channel::<Option<String>>(None);
        let failure_tx = Arc::new(failure_tx);

        let mut startup_order = Vec::with_capacity(self.workers.len());
        let mut running = Vec::with_capacity(self.workers.len());

        // Start workers sequentially in registration order, waiting for each
        // supervisor task to begin execution before launching the next.
        for (index, worker) in self.workers.iter().enumerate() {
            let name = worker.service.name().to_owned();
            startup_order.push(name.clone());

            let worker_token = ShutdownToken::new();
            let ctx = ServiceContext {
                config: Arc::clone(&self.config),
                services: self.services.clone(),
                shutdown_token: worker_token.clone(),
            };
            let service = Arc::clone(&worker.service);
            let policy = worker.policy;
            let sleeper = Arc::clone(&self.sleeper);
            let fail_tx = Arc::clone(&failure_tx);
            let task_name = name.clone();
            let task_token = worker_token.clone();

            let (started_tx, started_rx) = oneshot::channel::<()>();
            let handle = handle_rt.spawn(async move {
                let _ = started_tx.send(());
                supervise_worker(
                    task_name, service, ctx, task_token, policy, sleeper, fail_tx,
                )
                .await
            });
            let _ = started_rx.await;

            running.push(RunningSupervisedWorker {
                index,
                name,
                token: worker_token,
                handle,
            });
        }

        let host_token = self.shutdown_token.clone();
        tokio::select! {
            () = trigger => {}
            () = host_token.cancelled() => {}
            () = wait_for_permanent_failure(&mut failure_rx) => {}
        }

        // Enter reverse-order graceful shutdown.
        self.state = HostState::Stopping;
        self.shutdown_token.cancel();

        let (shutdown_order, workers) =
            match drain_workers_in_reverse(running, self.shutdown_timeout).await {
                Ok(result) => result,
                Err(err) => {
                    self.state = HostState::Faulted;
                    return Err(err);
                }
            };

        let any_failed = workers
            .iter()
            .any(|w| w.terminal_state == WorkerTerminalState::RestartLimitExceeded);
        self.state = if any_failed {
            HostState::Faulted
        } else {
            HostState::Stopped
        };

        Ok(HostLifecycleReport {
            startup_order,
            shutdown_order,
            workers,
            final_state: self.state,
            elapsed: started_at.elapsed(),
        })
    }
}

async fn drain_workers_in_reverse(
    running: Vec<RunningSupervisedWorker>,
    timeout: Duration,
) -> Result<(Vec<String>, Vec<WorkerLifecycleReport>)> {
    let deadline = Instant::now() + timeout;
    let mut shutdown_order = Vec::with_capacity(running.len());
    let mut timed_out = Vec::new();
    let mut collected: Vec<(usize, WorkerLifecycleReport)> = Vec::with_capacity(running.len());

    for mut worker in running.into_iter().rev() {
        worker.token.cancel();
        let remaining = deadline.saturating_duration_since(Instant::now());
        match tokio::time::timeout(remaining, &mut worker.handle).await {
            Ok(Ok(report)) => {
                shutdown_order.push(worker.name);
                collected.push((worker.index, report));
            }
            Ok(Err(join_err)) => {
                shutdown_order.push(worker.name.clone());
                collected.push((
                    worker.index,
                    WorkerLifecycleReport {
                        name: worker.name,
                        restart_count: 0,
                        terminal_state: WorkerTerminalState::RestartLimitExceeded,
                        last_error: Some(format!("worker task join error: {join_err}")),
                    },
                ));
            }
            Err(_elapsed) => {
                worker.handle.abort();
                timed_out.push(worker.name);
            }
        }
    }

    if !timed_out.is_empty() {
        let joined = timed_out.join(", ");
        return Err(ForgeError::new(
            ERR_HOST_SHUTDOWN_TIMEOUT,
            format!("timed out waiting for supervised workers to stop: {joined}"),
        )
        .with_context(joined));
    }

    collected.sort_by_key(|(idx, _)| *idx);
    let workers: Vec<WorkerLifecycleReport> =
        collected.into_iter().map(|(_, report)| report).collect();
    Ok((shutdown_order, workers))
}

impl fmt::Debug for SupervisedHost {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SupervisedHost")
            .field("config", &self.config)
            .field("services", &self.services)
            .field("shutdown_token", &self.shutdown_token)
            .field("state", &self.state)
            .field("workers", &self.workers.len())
            .field("shutdown_timeout", &self.shutdown_timeout)
            .finish_non_exhaustive()
    }
}

async fn wait_for_permanent_failure(rx: &mut watch::Receiver<Option<String>>) {
    if rx.borrow_and_update().is_some() {
        return;
    }
    while rx.changed().await.is_ok() {
        if rx.borrow_and_update().is_some() {
            return;
        }
    }
    std::future::pending::<()>().await;
}

async fn supervise_worker(
    name: String,
    service: Arc<dyn BackgroundService>,
    ctx: ServiceContext,
    token: ShutdownToken,
    policy: RestartPolicy,
    sleeper: Arc<dyn BackoffSleeper>,
    failure_tx: Arc<watch::Sender<Option<String>>>,
) -> WorkerLifecycleReport {
    let mut restart_count = 0_u32;

    loop {
        match service.run(ctx.clone()).await {
            Ok(()) => {
                let terminal_state = if token.is_cancelled() {
                    WorkerTerminalState::Stopped
                } else {
                    WorkerTerminalState::Completed
                };
                return WorkerLifecycleReport {
                    name,
                    restart_count,
                    terminal_state,
                    last_error: None,
                };
            }
            Err(err) => {
                if token.is_cancelled() {
                    return WorkerLifecycleReport {
                        name,
                        restart_count,
                        terminal_state: WorkerTerminalState::RestartLimitExceeded,
                        last_error: Some(err.to_string()),
                    };
                }

                let (can_restart, backoff_ms) = match policy {
                    RestartPolicy::Never => (false, 0),
                    RestartPolicy::OnFailure {
                        max_restarts,
                        backoff_ms,
                    } => (restart_count < max_restarts, backoff_ms),
                };

                if !can_restart {
                    tracing::error!(
                        worker = %name,
                        restarts = restart_count,
                        error = %err,
                        "supervised worker exceeded restart budget"
                    );
                    let err_msg = err.to_string();
                    let _ = failure_tx.send(Some(name.clone()));
                    return WorkerLifecycleReport {
                        name,
                        restart_count,
                        terminal_state: WorkerTerminalState::RestartLimitExceeded,
                        last_error: Some(err_msg),
                    };
                }

                restart_count = restart_count.saturating_add(1);
                tracing::warn!(
                    worker = %name,
                    restart_attempt = restart_count,
                    backoff_ms,
                    error = %err,
                    "restarting supervised worker after transient failure"
                );

                let backoff = Duration::from_millis(backoff_ms);
                tokio::select! {
                    () = token.cancelled() => {
                        return WorkerLifecycleReport {
                            name,
                            restart_count,
                            terminal_state: WorkerTerminalState::Stopped,
                            last_error: None,
                        };
                    }
                    () = sleeper.sleep(backoff) => {}
                }

                if token.is_cancelled() {
                    return WorkerLifecycleReport {
                        name,
                        restart_count,
                        terminal_state: WorkerTerminalState::Stopped,
                        last_error: None,
                    };
                }
            }
        }
    }
}
