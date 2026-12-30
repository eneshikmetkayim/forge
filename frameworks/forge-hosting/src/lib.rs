//! Composable async application host for FORGE Rust-native applications.
//!
//! `forge-hosting` sits in Layer 4 (`frameworks/`) and composes [`forge_config`],
//! [`forge_logging`], [`forge_di`], and [`tokio`] into a clean lifecycle host:
//!
//! - Cooperative cancellation via [`ShutdownToken`].
//! - Object-safe async [`BackgroundService`] trait returning [`BoxFuture`].
//! - Fluent [`HostBuilder`] wiring layered configuration, logging, DI services,
//!   and hosted background services.
//! - Deterministic [`Host`] lifecycle (`Created -> Running -> Stopping -> Stopped | Faulted`)
//!   with bounded shutdown timeouts and structured [`HostReport`] results.
//!
//! # Examples
//!
//! ```
//! use std::sync::Arc;
//! use std::sync::atomic::{AtomicBool, Ordering};
//! use std::time::Duration;
//! use forge_foundation::Result;
//! use forge_hosting::{BackgroundService, BoxFuture, HostBuilder, HostState, ServiceContext};
//!
//! struct MarkerService {
//!     stopped: Arc<AtomicBool>,
//! }
//!
//! impl BackgroundService for MarkerService {
//!     fn name(&self) -> &str {
//!         "marker"
//!     }
//!
//!     fn run(&self, ctx: ServiceContext) -> BoxFuture<'_, Result<()>> {
//!         Box::pin(async move {
//!             ctx.shutdown_token().cancelled().await;
//!             self.stopped.store(true, Ordering::SeqCst);
//!             Ok(())
//!         })
//!     }
//! }
//!
//! let runtime = tokio::runtime::Builder::new_current_thread()
//!     .enable_all()
//!     .build()
//!     .map_err(|err| forge_foundation::ForgeError::foundation(499, err.to_string()))?;
//!
//! runtime.block_on(async {
//!     let stopped = Arc::new(AtomicBool::new(false));
//!     let flag = Arc::clone(&stopped);
//!
//!     let mut host = HostBuilder::new()
//!         .configure(|cfg| cfg.add_memory([("app:name", "doc-example")]))
//!         .add_hosted_service(move |_sp| Ok(MarkerService { stopped: flag }))
//!         .with_shutdown_timeout(Duration::from_secs(2))
//!         .build()?;
//!
//!     let report = host.run_until_shutdown(async {}).await?;
//!     assert!(stopped.load(Ordering::SeqCst));
//!     assert!(report.completed_cleanly());
//!     assert_eq!(host.state(), HostState::Stopped);
//!     Ok::<(), forge_foundation::ForgeError>(())
//! })?;
//! # Ok::<(), forge_foundation::ForgeError>(())
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs)]

/// Pure-safe in-process topic event bus, backpressure policies, and dead-letter queue.
pub mod event_bus;
/// Structured liveness and readiness health probe registry with RFC 8259 JSON serialization.
pub mod health_registry;
/// Deterministic fencing-token lease manager preventing split-brain writes.
pub mod lease;
/// Transactional outbox store and deterministic relay processor with dead-lettering.
pub mod outbox;
/// Deterministic 5-field cron parser and fault-isolated job scheduler.
pub mod scheduler;
/// Supervised background worker runner, restart policies, and reverse-order graceful shutdown.
pub mod supervised;

use core::fmt;
use core::future::Future;
use core::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};

use forge_config::{ConfigBuilder, ConfigRoot};
use forge_di::{ServiceCollection, ServiceProvider, ServiceScope};
use forge_foundation::{ErrorCode, ErrorDomain, ForgeError, Result};
use forge_logging::LogConfig;
use tokio::sync::watch;
use tokio::task::JoinHandle;

pub use crate::event_bus::{
    BackpressurePolicy, DeadLetterEntry, DispatchReport, EventBus, EventBusBackgroundService,
    EventBusClock, EventBusMetrics, EventEnvelope, EventHandler, ManualEventBusClock,
    PublishReport, SubscriptionId, SystemEventBusClock, TopicPattern, validate_topic,
};
pub use crate::health_registry::{
    HealthCheckEntry, HealthProbe, HealthRegistry, HealthReport, HealthStatus, ProbeKind,
    ProbeOutcome,
};
pub use crate::lease::{LeaseGrant, LeaseManager};
pub use crate::outbox::{
    InMemoryOutboxStore, ManualOutboxClock, OutboxClock, OutboxDispatcher, OutboxInsertOutcome,
    OutboxMessage, OutboxPollReport, OutboxRelay, OutboxRelayConfig, OutboxStatus,
    SystemOutboxClock,
};
pub use crate::scheduler::{
    CronSchedule, JobHandler, JobRunSummary, JobScheduler, JobTrigger, ManualSchedulerClock,
    ScheduledJob, SchedulerClock, SystemSchedulerClock, TickReport, UtcDateTime,
};
pub use crate::supervised::{
    BackoffSleeper, DeterministicSleeper, HostLifecycleReport, RestartPolicy, SupervisedHost,
    SupervisedHostBuilder, TokioSleeper, WorkerLifecycleReport, WorkerTerminalState,
};

/// Error code returned when a host lifecycle transition is invalid for its current state.
pub const ERR_HOST_INVALID_STATE: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 400);
/// Error code returned when stopping hosted services exceeds the shutdown timeout.
pub const ERR_HOST_SHUTDOWN_TIMEOUT: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 401);
/// Error code returned when one or more hosted services fail during execution or shutdown.
pub const ERR_HOST_SERVICE_FAULT: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 402);
/// Error code returned when a 5-field cron expression or UTC date/time is invalid.
pub const ERR_SCHEDULER_INVALID_CRON: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 403);
/// Error code returned when a scheduled job registration or scheduler configuration is invalid.
pub const ERR_SCHEDULER_INVALID_JOB: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 404);
/// Error code returned when an [`EventBus`] topic name or [`TopicPattern`] is invalid.
pub const ERR_EVENT_BUS_INVALID_TOPIC: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 405);
/// Error code returned when an [`EventBus`] subscription configuration or handle is invalid.
pub const ERR_EVENT_BUS_INVALID_SUBSCRIPTION: ErrorCode =
    ErrorCode::new(ErrorDomain::Foundation, 406);
/// Error code returned when an [`EventBus`] rejects a publish under [`BackpressurePolicy::RejectFull`].
pub const ERR_EVENT_BUS_QUEUE_FULL: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 407);
/// Error code returned when an operation targets an [`EventBus`] that has been shut down.
pub const ERR_EVENT_BUS_SHUTDOWN: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 408);
/// Error code returned when a Dead-Letter Queue entry identifier cannot be found for replay.
pub const ERR_EVENT_BUS_DEAD_LETTER_NOT_FOUND: ErrorCode =
    ErrorCode::new(ErrorDomain::Foundation, 409);
/// Error code returned when an [`OutboxRelayConfig`] is invalid.
pub const ERR_OUTBOX_INVALID_CONFIG: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 410);
/// Error code returned when an [`OutboxMessage`] topic or deduplication key is invalid.
pub const ERR_OUTBOX_INVALID_MESSAGE: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 411);
/// Error code returned when an [`OutboxMessage`] identifier cannot be found in [`InMemoryOutboxStore`].
pub const ERR_OUTBOX_MESSAGE_NOT_FOUND: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 412);
/// Error code returned when a [`HealthRegistry`] probe registration has an empty or duplicate name.
pub const ERR_HEALTH_INVALID_PROBE: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 413);

const DEFAULT_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);

/// Object-safe heap-allocated future alias used by [`BackgroundService`].
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Cooperative cancellation token shared across a [`Host`] and its hosted services.
///
/// Cloning a [`ShutdownToken`] is cheap and shares the same underlying signal.
#[derive(Clone)]
pub struct ShutdownToken {
    sender: Arc<watch::Sender<bool>>,
}

impl Default for ShutdownToken {
    fn default() -> Self {
        Self::new()
    }
}

impl ShutdownToken {
    /// Creates a new uncancelled [`ShutdownToken`].
    pub fn new() -> Self {
        let (sender, _receiver) = watch::channel(false);
        Self {
            sender: Arc::new(sender),
        }
    }

    /// Returns `true` if [`Self::cancel`] has already been called.
    pub fn is_cancelled(&self) -> bool {
        *self.sender.borrow()
    }

    /// Signals cancellation to all tasks awaiting [`Self::cancelled`].
    ///
    /// This method is idempotent.
    pub fn cancel(&self) {
        self.sender.send_if_modified(|cancelled| {
            if *cancelled {
                false
            } else {
                *cancelled = true;
                true
            }
        });
    }

    /// Waits asynchronously until cancellation is signaled.
    ///
    /// Resolves immediately if [`Self::cancel`] was already called.
    pub async fn cancelled(&self) {
        let mut rx = self.sender.subscribe();
        if *rx.borrow_and_update() {
            return;
        }
        while rx.changed().await.is_ok() {
            if *rx.borrow_and_update() {
                return;
            }
        }
    }
}

impl fmt::Debug for ShutdownToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShutdownToken")
            .field("cancelled", &self.is_cancelled())
            .finish()
    }
}

/// Execution context supplied to each [`BackgroundService::run`] invocation.
#[derive(Clone, Debug)]
pub struct ServiceContext {
    config: Arc<ConfigRoot>,
    services: ServiceProvider,
    shutdown_token: ShutdownToken,
}

impl ServiceContext {
    /// Returns the shared layered application [`ConfigRoot`].
    pub const fn config(&self) -> &Arc<ConfigRoot> {
        &self.config
    }

    /// Returns the root [`ServiceProvider`].
    pub const fn services(&self) -> &ServiceProvider {
        &self.services
    }

    /// Returns the cooperative [`ShutdownToken`] for this host.
    pub const fn shutdown_token(&self) -> &ShutdownToken {
        &self.shutdown_token
    }

    /// Creates a new isolated [`ServiceScope`] for a unit of background work.
    pub fn create_scope(&self) -> ServiceScope {
        self.services.create_scope()
    }
}

/// Object-safe trait implemented by long-running background services managed by [`Host`].
pub trait BackgroundService: Send + Sync + 'static {
    /// Returns a human-readable identifier for this background service.
    fn name(&self) -> &str;

    /// Executes the service until natural completion or cooperative cancellation
    /// signaled through [`ServiceContext::shutdown_token`].
    fn run(&self, ctx: ServiceContext) -> BoxFuture<'_, Result<()>>;
}

/// Lifecycle state machine of a [`Host`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HostState {
    /// Constructed via [`HostBuilder::build`], not yet started.
    Created,
    /// Hosted background services are actively executing.
    Running,
    /// Cooperative shutdown has been requested and tasks are draining.
    Stopping,
    /// All hosted services terminated cleanly.
    Stopped,
    /// One or more hosted services faulted or timed out during shutdown.
    Faulted,
}

impl fmt::Display for HostState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Created => f.write_str("Created"),
            Self::Running => f.write_str("Running"),
            Self::Stopping => f.write_str("Stopping"),
            Self::Stopped => f.write_str("Stopped"),
            Self::Faulted => f.write_str("Faulted"),
        }
    }
}

/// Summary report returned when [`Host::run_until_shutdown`] completes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostReport {
    started_services: Vec<String>,
    completed_cleanly: bool,
    elapsed: Duration,
    final_state: HostState,
}

impl HostReport {
    /// Returns the names of hosted services started during this run, in registration order.
    pub fn started_services(&self) -> &[String] {
        &self.started_services
    }

    /// Returns `true` if every hosted service stopped cleanly within the shutdown timeout.
    pub const fn completed_cleanly(&self) -> bool {
        self.completed_cleanly
    }

    /// Returns the total wall-clock duration from host startup through shutdown completion.
    pub const fn elapsed(&self) -> Duration {
        self.elapsed
    }

    /// Returns the terminal [`HostState`] reached by the host.
    pub const fn final_state(&self) -> HostState {
        self.final_state
    }
}

type ConfigCallback = Box<dyn FnOnce(ConfigBuilder) -> ConfigBuilder>;
type ServiceCallback = Box<dyn FnOnce(&mut ServiceCollection, &ConfigRoot) -> Result<()>>;
type HostedServiceFactory = Box<dyn FnOnce(&ServiceProvider) -> Result<Arc<dyn BackgroundService>>>;

/// Fluent builder for composing configuration, logging, dependency injection, and
/// hosted [`BackgroundService`] instances into a [`Host`].
#[derive(Default)]
pub struct HostBuilder {
    config_callbacks: Vec<ConfigCallback>,
    log_config: Option<LogConfig>,
    service_callbacks: Vec<ServiceCallback>,
    hosted_factories: Vec<HostedServiceFactory>,
    shutdown_timeout: Option<Duration>,
}

impl HostBuilder {
    /// Creates a new empty [`HostBuilder`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a configuration step applied to the [`ConfigBuilder`] in registration order.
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

    /// Registers services into the host's [`ServiceCollection`] with access to the
    /// built [`ConfigRoot`].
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

    /// Fallible variant of [`Self::configure_services`] allowing configuration binding
    /// errors to propagate during [`Self::build`].
    #[must_use]
    pub fn try_configure_services<F>(mut self, f: F) -> Self
    where
        F: FnOnce(&mut ServiceCollection, &ConfigRoot) -> Result<()> + 'static,
    {
        self.service_callbacks.push(Box::new(f));
        self
    }

    /// Registers a hosted [`BackgroundService`] factory invoked after the
    /// [`ServiceProvider`] is built.
    #[must_use]
    pub fn add_hosted_service<S, F>(mut self, factory: F) -> Self
    where
        S: BackgroundService,
        F: FnOnce(&ServiceProvider) -> Result<S> + 'static,
    {
        self.hosted_factories.push(Box::new(move |provider| {
            let service = factory(provider)?;
            Ok(Arc::new(service))
        }));
        self
    }

    /// Overrides the default shutdown timeout used by [`Host::run_until_shutdown`].
    #[must_use]
    pub const fn with_shutdown_timeout(mut self, timeout: Duration) -> Self {
        self.shutdown_timeout = Some(timeout);
        self
    }

    /// Builds configuration, initializes logging (if configured), constructs the
    /// [`ServiceProvider`], and instantiates all hosted services.
    ///
    /// [`ConfigRoot`] and [`ShutdownToken`] are automatically registered as
    /// singleton instances inside the resulting [`ServiceProvider`].
    ///
    /// # Errors
    ///
    /// Propagates configuration, logging, service registration, or hosted service
    /// factory errors as structured [`ForgeError`] values.
    pub fn build(self) -> Result<Host> {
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

        let services = service_collection.build();

        let mut hosted_services = Vec::with_capacity(self.hosted_factories.len());
        for factory in self.hosted_factories {
            hosted_services.push(factory(&services)?);
        }

        Ok(Host {
            config,
            services,
            shutdown_token,
            state: HostState::Created,
            hosted_services,
            running_tasks: Vec::new(),
            shutdown_timeout: self.shutdown_timeout.unwrap_or(DEFAULT_SHUTDOWN_TIMEOUT),
        })
    }
}

impl fmt::Debug for HostBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HostBuilder")
            .field("config_steps", &self.config_callbacks.len())
            .field("logging_configured", &self.log_config.is_some())
            .field("service_steps", &self.service_callbacks.len())
            .field("hosted_services", &self.hosted_factories.len())
            .field("shutdown_timeout", &self.shutdown_timeout)
            .finish()
    }
}

struct RunningService {
    name: String,
    handle: JoinHandle<Result<()>>,
}

/// Composed async application host managing configuration, DI services, cooperative
/// cancellation, and hosted [`BackgroundService`] tasks.
pub struct Host {
    config: Arc<ConfigRoot>,
    services: ServiceProvider,
    shutdown_token: ShutdownToken,
    state: HostState,
    hosted_services: Vec<Arc<dyn BackgroundService>>,
    running_tasks: Vec<RunningService>,
    shutdown_timeout: Duration,
}

impl Host {
    /// Returns the layered [`ConfigRoot`] built for this host.
    pub const fn config(&self) -> &Arc<ConfigRoot> {
        &self.config
    }

    /// Returns the root [`ServiceProvider`] built for this host.
    pub const fn services(&self) -> &ServiceProvider {
        &self.services
    }

    /// Returns the cooperative [`ShutdownToken`] controlled by this host.
    pub const fn shutdown_token(&self) -> &ShutdownToken {
        &self.shutdown_token
    }

    /// Returns the current [`HostState`].
    pub const fn state(&self) -> HostState {
        self.state
    }

    /// Returns the configured default shutdown timeout.
    pub const fn shutdown_timeout(&self) -> Duration {
        self.shutdown_timeout
    }

    /// Starts all registered [`BackgroundService`] instances on the active Tokio runtime.
    ///
    /// # Errors
    ///
    /// - [`ERR_HOST_INVALID_STATE`] if the host is not in [`HostState::Created`], or
    ///   if no active Tokio runtime handle is available in the current context.
    pub fn start(&mut self) -> Result<()> {
        if self.state != HostState::Created {
            return Err(ForgeError::new(
                ERR_HOST_INVALID_STATE,
                format!("cannot start host from state '{}'", self.state),
            )
            .with_context(self.state.to_string()));
        }

        let handle_rt = tokio::runtime::Handle::try_current().map_err(|err| {
            ForgeError::new(
                ERR_HOST_INVALID_STATE,
                "cannot start host outside an active Tokio runtime",
            )
            .with_source(err)
        })?;

        let base_ctx = ServiceContext {
            config: Arc::clone(&self.config),
            services: self.services.clone(),
            shutdown_token: self.shutdown_token.clone(),
        };

        self.running_tasks.clear();
        for service in &self.hosted_services {
            let service_arc = Arc::clone(service);
            let name = service_arc.name().to_owned();
            let ctx = base_ctx.clone();
            let log_name = name.clone();

            tracing::info!(service = %log_name, "starting hosted background service");

            let handle = handle_rt.spawn(async move {
                let outcome = service_arc.run(ctx).await;
                match &outcome {
                    Ok(()) => {
                        tracing::info!(service = %log_name, "hosted background service stopped cleanly");
                    }
                    Err(err) => {
                        tracing::error!(
                            service = %log_name,
                            error = %err,
                            "hosted background service faulted"
                        );
                    }
                }
                outcome
            });

            self.running_tasks.push(RunningService { name, handle });
        }

        self.state = HostState::Running;
        Ok(())
    }

    /// Signals cooperative cancellation and awaits all running hosted services up to
    /// `timeout`.
    ///
    /// # Errors
    ///
    /// - [`ERR_HOST_INVALID_STATE`] if called when the host is already stopping or faulted.
    /// - [`ERR_HOST_SHUTDOWN_TIMEOUT`] if any hosted service fails to exit within `timeout`
    ///   (remaining tasks are aborted and host transitions to [`HostState::Faulted`]).
    /// - [`ERR_HOST_SERVICE_FAULT`] if any hosted service returns an error or aborts.
    pub async fn stop(&mut self, timeout: Duration) -> Result<()> {
        match self.state {
            HostState::Stopped => return Ok(()),
            HostState::Created => {
                self.shutdown_token.cancel();
                self.state = HostState::Stopped;
                return Ok(());
            }
            HostState::Stopping | HostState::Faulted => {
                return Err(ForgeError::new(
                    ERR_HOST_INVALID_STATE,
                    format!("cannot stop host from state '{}'", self.state),
                )
                .with_context(self.state.to_string()));
            }
            HostState::Running => {}
        }

        self.state = HostState::Stopping;
        self.shutdown_token.cancel();

        let deadline = Instant::now() + timeout;
        let running = std::mem::take(&mut self.running_tasks);
        let mut timed_out = Vec::new();
        let mut faults: Vec<(String, ForgeError)> = Vec::new();

        for mut task in running {
            let remaining = deadline.saturating_duration_since(Instant::now());
            match tokio::time::timeout(remaining, &mut task.handle).await {
                Ok(Ok(Ok(()))) => {}
                Ok(Ok(Err(service_err))) => {
                    faults.push((task.name, service_err));
                }
                Ok(Err(join_err)) => {
                    let err = ForgeError::new(
                        ERR_HOST_SERVICE_FAULT,
                        format!("hosted service '{}' task terminated abnormally", task.name),
                    )
                    .with_context(task.name.clone())
                    .with_source(join_err);
                    faults.push((task.name, err));
                }
                Err(_elapsed) => {
                    task.handle.abort();
                    timed_out.push(task.name);
                }
            }
        }

        if !timed_out.is_empty() {
            self.state = HostState::Faulted;
            let joined = timed_out.join(", ");
            return Err(ForgeError::new(
                ERR_HOST_SHUTDOWN_TIMEOUT,
                format!("timed out waiting for hosted services to stop: {joined}"),
            )
            .with_context(joined));
        }

        if !faults.is_empty() {
            self.state = HostState::Faulted;
            let names: Vec<&str> = faults.iter().map(|(name, _)| name.as_str()).collect();
            let summary = names.join(", ");
            let mut iter = faults.into_iter();
            let first_err = iter.next().map(|(_, err)| err);
            let mut err = ForgeError::new(
                ERR_HOST_SERVICE_FAULT,
                format!("one or more hosted services faulted: {summary}"),
            )
            .with_context(summary);
            if let Some(cause) = first_err {
                err = err.with_source(cause);
            }
            return Err(err);
        }

        self.state = HostState::Stopped;
        Ok(())
    }

    /// Starts the host (if in [`HostState::Created`]), waits until `trigger` resolves
    /// or [`ShutdownToken::cancel`] is signaled, stops all hosted services cleanly,
    /// and returns a [`HostReport`].
    ///
    /// # Errors
    ///
    /// Propagates errors from [`Self::start`] or [`Self::stop`].
    pub async fn run_until_shutdown(
        &mut self,
        trigger: impl Future<Output = ()>,
    ) -> Result<HostReport> {
        let started_at = Instant::now();
        if self.state == HostState::Created {
            self.start()?;
        }

        let started_services: Vec<String> = self
            .hosted_services
            .iter()
            .map(|service| service.name().to_owned())
            .collect();

        let token = self.shutdown_token.clone();
        tokio::select! {
            () = trigger => {}
            () = token.cancelled() => {}
        }

        self.stop(self.shutdown_timeout).await?;

        Ok(HostReport {
            started_services,
            completed_cleanly: self.state == HostState::Stopped,
            elapsed: started_at.elapsed(),
            final_state: self.state,
        })
    }
}

impl fmt::Debug for Host {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Host")
            .field("config", &self.config)
            .field("services", &self.services)
            .field("shutdown_token", &self.shutdown_token)
            .field("state", &self.state)
            .field("hosted_services", &self.hosted_services.len())
            .field("running_tasks", &self.running_tasks.len())
            .field("shutdown_timeout", &self.shutdown_timeout)
            .finish()
    }
}

/// Returns a future that resolves when the process receives a `Ctrl+C` signal.
///
/// If installing the OS signal handler fails, logs an error and remains pending
/// rather than panicking.
pub async fn ctrl_c_trigger() {
    if let Err(err) = tokio::signal::ctrl_c().await {
        tracing::error!(error = %err, "failed to listen for Ctrl+C shutdown signal");
        std::future::pending::<()>().await;
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU32, Ordering};

    use tokio::sync::Notify;

    use super::*;

    struct TickCounter {
        ticks: AtomicU32,
        target: u32,
        reached_target: Notify,
    }

    impl TickCounter {
        fn new(target: u32) -> Self {
            Self {
                ticks: AtomicU32::new(0),
                target,
                reached_target: Notify::new(),
            }
        }

        fn increment(&self) -> u32 {
            let next = self.ticks.fetch_add(1, Ordering::SeqCst) + 1;
            if next >= self.target {
                self.reached_target.notify_waiters();
            }
            next
        }

        fn count(&self) -> u32 {
            self.ticks.load(Ordering::SeqCst)
        }
    }

    struct TickerService {
        counter: Arc<TickCounter>,
        interval: Duration,
    }

    impl BackgroundService for TickerService {
        fn name(&self) -> &'static str {
            "ticker-service"
        }

        fn run(&self, ctx: ServiceContext) -> BoxFuture<'_, Result<()>> {
            Box::pin(async move {
                let mut ticker = tokio::time::interval(self.interval);
                loop {
                    tokio::select! {
                        () = ctx.shutdown_token().cancelled() => {
                            return Ok(());
                        }
                        _ = ticker.tick() => {
                            self.counter.increment();
                        }
                    }
                }
            })
        }
    }

    struct FaultingService;

    impl BackgroundService for FaultingService {
        fn name(&self) -> &'static str {
            "faulting-service"
        }

        fn run(&self, _ctx: ServiceContext) -> BoxFuture<'_, Result<()>> {
            Box::pin(async { Err(ForgeError::foundation(490, "simulated service failure")) })
        }
    }

    struct UnresponsiveService;

    impl BackgroundService for UnresponsiveService {
        fn name(&self) -> &'static str {
            "unresponsive-service"
        }

        fn run(&self, _ctx: ServiceContext) -> BoxFuture<'_, Result<()>> {
            Box::pin(async {
                std::future::pending::<()>().await;
                Ok(())
            })
        }
    }

    #[tokio::test]
    async fn host_runs_background_service_and_shuts_down_cleanly() -> Result<()> {
        let mut host = HostBuilder::new()
            .configure(|cfg| cfg.add_memory([("service:name", "hosting-test")]))
            .configure_services(|services, _cfg| {
                services.add_singleton_instance(Arc::new(TickCounter::new(3)));
            })
            .add_hosted_service(|sp| {
                let counter = sp.resolve::<TickCounter>()?;
                Ok(TickerService {
                    counter,
                    interval: Duration::from_millis(5),
                })
            })
            .with_shutdown_timeout(Duration::from_secs(2))
            .build()?;

        assert_eq!(host.state(), HostState::Created);
        assert_eq!(host.config().get_str("service:name"), Some("hosting-test"));

        let counter = host.services().resolve::<TickCounter>()?;
        let trigger_counter = Arc::clone(&counter);
        let report = host
            .run_until_shutdown(async move {
                while trigger_counter.count() < 3 {
                    trigger_counter.reached_target.notified().await;
                }
            })
            .await?;

        assert_eq!(host.state(), HostState::Stopped);
        assert!(host.shutdown_token().is_cancelled());
        assert!(report.completed_cleanly());
        assert_eq!(report.final_state(), HostState::Stopped);
        assert_eq!(report.started_services(), &["ticker-service"]);
        assert!(counter.count() >= 3);
        Ok(())
    }

    #[tokio::test]
    async fn host_reports_service_fault_and_transitions_to_faulted() -> Result<()> {
        let mut host = HostBuilder::new()
            .add_hosted_service(|_sp| Ok(FaultingService))
            .build()?;

        host.start()?;
        tokio::time::sleep(Duration::from_millis(10)).await;
        let stop_err = host.stop(Duration::from_secs(1)).await.err();

        assert_eq!(host.state(), HostState::Faulted);
        assert!(stop_err.is_some());
        if let Some(err) = stop_err {
            assert_eq!(err.domain(), ErrorDomain::Foundation);
            assert_eq!(err.code(), ERR_HOST_SERVICE_FAULT);
            assert!(err.message().contains("faulting-service"));
        }
        Ok(())
    }

    #[tokio::test]
    async fn host_reports_shutdown_timeout_for_unresponsive_service() -> Result<()> {
        let mut host = HostBuilder::new()
            .add_hosted_service(|_sp| Ok(UnresponsiveService))
            .build()?;

        host.start()?;
        let stop_err = host.stop(Duration::from_millis(30)).await.err();

        assert_eq!(host.state(), HostState::Faulted);
        assert!(stop_err.is_some());
        if let Some(err) = stop_err {
            assert_eq!(err.domain(), ErrorDomain::Foundation);
            assert_eq!(err.code(), ERR_HOST_SHUTDOWN_TIMEOUT);
            assert!(err.message().contains("unresponsive-service"));
        }
        Ok(())
    }

    #[tokio::test]
    async fn shutdown_token_resolves_immediately_if_already_cancelled() {
        let token = ShutdownToken::new();
        assert!(!token.is_cancelled());
        token.cancel();
        token.cancel();
        assert!(token.is_cancelled());

        let completed = tokio::time::timeout(Duration::from_millis(50), token.cancelled()).await;
        assert!(completed.is_ok());
    }

    struct OrderedWorker {
        name: &'static str,
        fail_times: u32,
        attempts: AtomicU32,
        ready_tx: watch::Sender<bool>,
        shutdown_log: Arc<std::sync::Mutex<Vec<String>>>,
        complete_immediately: bool,
    }

    impl BackgroundService for OrderedWorker {
        fn name(&self) -> &str {
            self.name
        }

        fn run(&self, ctx: ServiceContext) -> BoxFuture<'_, Result<()>> {
            Box::pin(async move {
                let attempt = self.attempts.fetch_add(1, Ordering::SeqCst);
                if attempt < self.fail_times {
                    return Err(ForgeError::foundation(
                        491,
                        format!("{} transient failure #{}", self.name, attempt + 1),
                    ));
                }
                let _ = self.ready_tx.send(true);
                if self.complete_immediately {
                    return Ok(());
                }
                ctx.shutdown_token().cancelled().await;
                self.shutdown_log
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .push(self.name.to_owned());
                Ok(())
            })
        }
    }

    impl OrderedWorker {
        fn new(
            name: &'static str,
            fail_times: u32,
            ready_tx: watch::Sender<bool>,
            shutdown_log: Arc<std::sync::Mutex<Vec<String>>>,
            complete_immediately: bool,
        ) -> Self {
            Self {
                name,
                fail_times,
                attempts: AtomicU32::new(0),
                ready_tx,
                shutdown_log,
                complete_immediately,
            }
        }
    }

    #[tokio::test]
    async fn supervised_host_restarts_transient_worker_and_shuts_down_in_reverse_order()
    -> Result<()> {
        let sleeper = DeterministicSleeper::new();
        let shutdown_log = Arc::new(std::sync::Mutex::new(Vec::new()));
        let (alpha_tx, _alpha_rx) = watch::channel(false);
        let (flaky_tx, mut flaky_rx) = watch::channel(false);
        let (oneshot_tx, mut oneshot_rx) = watch::channel(false);
        let (omega_tx, mut omega_rx) = watch::channel(false);

        let log_a = Arc::clone(&shutdown_log);
        let log_b = Arc::clone(&shutdown_log);
        let log_c = Arc::clone(&shutdown_log);

        let mut host = SupervisedHostBuilder::new()
            .with_sleeper(sleeper.clone())
            .with_shutdown_timeout(Duration::from_secs(2))
            .add_worker(RestartPolicy::Never, move |_sp| {
                Ok(OrderedWorker::new("alpha", 0, alpha_tx, log_a, false))
            })
            .add_worker(
                RestartPolicy::OnFailure {
                    max_restarts: 3,
                    backoff_ms: 40,
                },
                move |_sp| Ok(OrderedWorker::new("flaky-beta", 2, flaky_tx, log_b, false)),
            )
            .add_worker(RestartPolicy::Never, move |_sp| {
                Ok(OrderedWorker::new(
                    "gamma-oneshot",
                    0,
                    oneshot_tx,
                    Arc::new(std::sync::Mutex::new(Vec::new())),
                    true,
                ))
            })
            .add_worker(RestartPolicy::Never, move |_sp| {
                Ok(OrderedWorker::new("omega", 0, omega_tx, log_c, false))
            })
            .build()?;

        let report = host
            .run_until_shutdown(async move {
                let _ = flaky_rx.wait_for(|ready| *ready).await;
                let _ = oneshot_rx.wait_for(|ready| *ready).await;
                let _ = omega_rx.wait_for(|ready| *ready).await;
            })
            .await?;

        assert!(report.completed_cleanly());
        assert!(!report.has_failures());
        assert_eq!(host.state(), HostState::Stopped);
        assert_eq!(
            report.startup_order(),
            &["alpha", "flaky-beta", "gamma-oneshot", "omega"]
        );
        assert_eq!(
            report.shutdown_order(),
            &["omega", "gamma-oneshot", "flaky-beta", "alpha"]
        );
        assert_eq!(
            *shutdown_log
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            vec!["omega", "flaky-beta", "alpha"]
        );
        assert_eq!(
            sleeper.recorded_delays(),
            vec![Duration::from_millis(40), Duration::from_millis(40)]
        );
        let flaky = report.worker("flaky-beta");
        assert!(flaky.is_some_and(|w| {
            w.restart_count() == 2
                && w.terminal_state() == WorkerTerminalState::Stopped
                && w.last_error().is_none()
        }));
        let oneshot = report.worker("gamma-oneshot");
        assert!(oneshot.is_some_and(|w| {
            w.restart_count() == 0 && w.terminal_state() == WorkerTerminalState::Completed
        }));
        let _ = report.into_result()?;
        Ok(())
    }

    #[tokio::test]
    async fn supervised_host_immediately_surfaces_permanent_failure_past_budget() -> Result<()> {
        let sleeper = DeterministicSleeper::new();
        let shutdown_log = Arc::new(std::sync::Mutex::new(Vec::new()));
        let log_a = Arc::clone(&shutdown_log);
        let log_c = Arc::clone(&shutdown_log);
        let (first_tx, _first_rx) = watch::channel(false);
        let (last_tx, _last_rx) = watch::channel(false);

        let mut host = SupervisedHostBuilder::new()
            .with_sleeper(sleeper.clone())
            .with_shutdown_timeout(Duration::from_secs(2))
            .add_worker(RestartPolicy::Never, move |_sp| {
                Ok(OrderedWorker {
                    name: "first-healthy",
                    fail_times: 0,
                    attempts: AtomicU32::new(0),
                    ready_tx: first_tx,
                    shutdown_log: log_a,
                    complete_immediately: false,
                })
            })
            .add_worker(
                RestartPolicy::OnFailure {
                    max_restarts: 2,
                    backoff_ms: 15,
                },
                |_sp| Ok(FaultingService),
            )
            .add_worker(RestartPolicy::Never, move |_sp| {
                Ok(OrderedWorker {
                    name: "last-healthy",
                    fail_times: 0,
                    attempts: AtomicU32::new(0),
                    ready_tx: last_tx,
                    shutdown_log: log_c,
                    complete_immediately: false,
                })
            })
            .build()?;

        // Trigger never fires — permanent failure past budget must interrupt immediately.
        let report = host
            .run_until_shutdown(std::future::pending::<()>())
            .await?;

        assert!(!report.completed_cleanly());
        assert!(report.has_failures());
        assert_eq!(host.state(), HostState::Faulted);
        assert_eq!(report.final_state(), HostState::Faulted);
        assert_eq!(
            report.startup_order(),
            &["first-healthy", "faulting-service", "last-healthy"]
        );
        assert_eq!(
            report.shutdown_order(),
            &["last-healthy", "faulting-service", "first-healthy"]
        );
        assert_eq!(
            sleeper.recorded_delays(),
            vec![Duration::from_millis(15), Duration::from_millis(15)]
        );

        let faulted = report.worker("faulting-service");
        assert!(faulted.is_some());
        if let Some(w) = faulted {
            assert_eq!(w.restart_count(), 2);
            assert_eq!(
                w.terminal_state(),
                WorkerTerminalState::RestartLimitExceeded
            );
            assert!(
                w.last_error()
                    .is_some_and(|msg| msg.contains("simulated service failure"))
            );
        }

        // Healthy sibling workers were still gracefully shut down in reverse order.
        let recorded_shutdown = shutdown_log
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        assert_eq!(recorded_shutdown, vec!["last-healthy", "first-healthy"]);

        let err = report.into_result().err();
        assert!(err.is_some());
        if let Some(err) = err {
            assert_eq!(err.code(), ERR_HOST_SERVICE_FAULT);
            assert!(err.message().contains("faulting-service"));
        }
        Ok(())
    }
}
