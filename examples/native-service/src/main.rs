//! Phase 8A runnable Rust-native application service example.
//!
//! Demonstrates end-to-end composition of FORGE's Rust-native application
//! framework crates:
//!
//! - [`forge_config`]: layered defaults + JSON + environment variable overrides
//!   bound into strongly-typed [`AppSettings`] with secret-safe redaction.
//! - [`forge_logging`]: structured logging configured from [`LogConfig`].
//! - [`forge_di`]: singleton telemetry counter, trait-object greeter, and scoped
//!   request context with scope isolation and root-resolution guards.
//! - [`forge_hosting`]: async [`HostBuilder`] and [`BackgroundService`] lifecycle
//!   with cooperative cancellation and graceful shutdown.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use forge_config::{ConfigRoot, REDACTED_VALUE};
use forge_di::ERR_SCOPED_FROM_ROOT;
use forge_foundation::{ForgeError, Result};
use forge_hosting::{
    BackgroundService, BoxFuture, HostBuilder, HostState, ServiceContext, ctrl_c_trigger,
};
use forge_logging::{LogConfig, LogFormat, LogLevel};
use serde::Deserialize;

const DEFAULT_JSON_CONFIG: &str = r#"{
    "service": {
        "name": "forge-native-service",
        "environment": "development",
        "tick_interval_ms": 250
    },
    "auth": {
        "api_key": "forge_demo_secret_key_001"
    },
    "database": {
        "password": "forge_demo_db_password"
    },
    "logging": {
        "level": "info",
        "format": "compact",
        "with_target": true,
        "with_ansi": false
    }
}"#;

#[derive(Debug, Clone, Deserialize)]
struct ServiceSettings {
    name: String,
    environment: String,
    tick_interval_ms: u64,
}

#[derive(Debug, Clone, Deserialize)]
struct AppSettings {
    service: ServiceSettings,
    #[serde(default)]
    logging: LogConfig,
}

/// Singleton telemetry counter tracking background heartbeat ticks.
struct TelemetryCounter {
    ticks: AtomicU64,
}

impl TelemetryCounter {
    const fn new() -> Self {
        Self {
            ticks: AtomicU64::new(0),
        }
    }

    fn record_tick(&self) -> u64 {
        self.ticks.fetch_add(1, Ordering::SeqCst) + 1
    }

    fn total_ticks(&self) -> u64 {
        self.ticks.load(Ordering::SeqCst)
    }
}

/// Trait-object service demonstrating interface-based DI registration.
trait Greeter: Send + Sync {
    fn greet(&self, subject: &str) -> String;
}

struct ServiceGreeter {
    service_name: String,
    environment: String,
}

impl Greeter for ServiceGreeter {
    fn greet(&self, subject: &str) -> String {
        format!(
            "Hello {subject} from {} ({})",
            self.service_name, self.environment
        )
    }
}

/// Scoped per-operation context proving per-scope DI isolation.
struct RequestContext {
    scope_id: u64,
}

struct ScopeSequence {
    next_id: AtomicU64,
}

impl ScopeSequence {
    const fn new() -> Self {
        Self {
            next_id: AtomicU64::new(0),
        }
    }

    fn next(&self) -> u64 {
        self.next_id.fetch_add(1, Ordering::SeqCst) + 1
    }
}

/// Hosted async background service ticking on an interval and stopping cleanly
/// on cancellation (or after `max_ticks` in deterministic smoke-test mode).
struct HeartbeatService {
    interval: Duration,
    max_ticks: Option<u64>,
    counter: Arc<TelemetryCounter>,
    greeter: Arc<dyn Greeter + Send + Sync>,
}

impl BackgroundService for HeartbeatService {
    fn name(&self) -> &'static str {
        "heartbeat-service"
    }

    fn run(&self, ctx: ServiceContext) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            let mut ticker = tokio::time::interval(self.interval);
            loop {
                tokio::select! {
                    () = ctx.shutdown_token().cancelled() => {
                        tracing::info!(
                            total_ticks = self.counter.total_ticks(),
                            "heartbeat service received shutdown signal"
                        );
                        return Ok(());
                    }
                    _ = ticker.tick() => {
                        let scope = ctx.create_scope();
                        let req_ctx = scope.resolve::<RequestContext>()?;
                        let tick = self.counter.record_tick();
                        let greeting = self.greeter.greet(&format!("tick-{tick}"));

                        tracing::info!(
                            tick,
                            scope_id = req_ctx.scope_id,
                            greeting = %greeting,
                            "heartbeat tick processed"
                        );

                        if let Some(limit) = self.max_ticks
                            && tick >= limit
                        {
                            ctx.shutdown_token().cancel();
                            return Ok(());
                        }
                    }
                }
            }
        })
    }
}

fn build_host(smoke_test: bool) -> Result<forge_hosting::Host> {
    let log_level = if smoke_test {
        LogLevel::Warn
    } else {
        LogLevel::Info
    };

    HostBuilder::new()
        .configure(move |cfg| {
            let cfg = cfg
                .add_memory([
                    ("service:name", "default-service"),
                    ("service:environment", "local"),
                    ("service:tick_interval_ms", "500"),
                ])
                .add_json_str(DEFAULT_JSON_CONFIG)
                .add_env_prefix("FORGE_");

            if smoke_test {
                cfg.add_env_iter(
                    "FORGE_",
                    [
                        ("FORGE_SERVICE__ENVIRONMENT", "smoke-test"),
                        ("FORGE_SERVICE__TICK_INTERVAL_MS", "10"),
                    ],
                )
            } else {
                cfg
            }
        })
        .configure_logging(
            LogConfig::new()
                .with_level(log_level)
                .with_format(LogFormat::Compact),
        )
        .try_configure_services(|services, cfg| {
            let settings: AppSettings = cfg.bind()?;
            let service_name = settings.service.name.clone();
            let environment = settings.service.environment.clone();

            services.add_singleton_instance(Arc::new(settings));
            services.add_singleton_instance(Arc::new(TelemetryCounter::new()));
            services.add_singleton_instance(Arc::new(ScopeSequence::new()));
            services.add_singleton::<dyn Greeter + Send + Sync, _>(move |_sp| {
                let greeter: Arc<dyn Greeter + Send + Sync> = Arc::new(ServiceGreeter {
                    service_name: service_name.clone(),
                    environment: environment.clone(),
                });
                Ok(greeter)
            });
            services.add_scoped::<RequestContext, _>(|sp| {
                let seq = sp.resolve::<ScopeSequence>()?;
                Ok(Arc::new(RequestContext {
                    scope_id: seq.next(),
                }))
            });
            Ok(())
        })
        .add_hosted_service(move |sp| {
            let settings = sp.resolve::<AppSettings>()?;
            let counter = sp.resolve::<TelemetryCounter>()?;
            let greeter = sp.resolve::<dyn Greeter + Send + Sync>()?;
            Ok(HeartbeatService {
                interval: Duration::from_millis(settings.service.tick_interval_ms),
                max_ticks: if smoke_test { Some(3) } else { None },
                counter,
                greeter,
            })
        })
        .with_shutdown_timeout(Duration::from_secs(3))
        .build()
}

async fn run_smoke_test(mut host: forge_hosting::Host) -> Result<()> {
    let settings = host.services().resolve::<AppSettings>()?;
    let counter = host.services().resolve::<TelemetryCounter>()?;
    let greeter = host.services().resolve::<dyn Greeter + Send + Sync>()?;

    // Deterministic smoke-test verification of DI lifetimes, config redaction, and host lifecycle.
    let first_scope = host.services().create_scope();
    let second_scope = host.services().create_scope();

    let singleton_from_first = first_scope.resolve::<TelemetryCounter>()?;
    let singleton_from_second = second_scope.resolve::<TelemetryCounter>()?;
    let singleton_shared = Arc::ptr_eq(&counter, &singleton_from_first)
        && Arc::ptr_eq(&counter, &singleton_from_second);

    let first_req = first_scope.resolve::<RequestContext>()?;
    let first_req_again = first_scope.resolve::<RequestContext>()?;
    let second_req = second_scope.resolve::<RequestContext>()?;
    let scoped_isolated =
        Arc::ptr_eq(&first_req, &first_req_again) && !Arc::ptr_eq(&first_req, &second_req);

    let scoped_root_guard = host
        .services()
        .resolve::<RequestContext>()
        .err()
        .is_some_and(|err| err.code() == ERR_SCOPED_FROM_ROOT);

    let redacted_secrets = verify_config_redaction(host.config());
    let greeting = greeter.greet("FORGE");

    let report = host
        .run_until_shutdown(tokio::time::sleep(Duration::from_secs(5)))
        .await?;

    let ticks = counter.total_ticks();
    if ticks != 3
        || !singleton_shared
        || !scoped_isolated
        || !scoped_root_guard
        || !redacted_secrets
        || !report.completed_cleanly()
        || host.state() != HostState::Stopped
    {
        return Err(ForgeError::foundation(
            499,
            format!(
                "smoke-test verification failed: ticks={ticks}, singleton_shared={singleton_shared}, scoped_isolated={scoped_isolated}, scoped_root_guard={scoped_root_guard}, redacted_secrets={redacted_secrets}, host_state={}",
                host.state()
            ),
        ));
    }

    println!("FORGE Phase 8A Native Service Smoke Test: PASS");
    println!("service_name={}", settings.service.name);
    println!("environment={}", settings.service.environment);
    println!("greeting={greeting}");
    println!("ticks={ticks}");
    println!("singleton_shared={singleton_shared}");
    println!("scoped_isolated={scoped_isolated}");
    println!("scoped_root_guard={scoped_root_guard}");
    println!("redacted_secrets={redacted_secrets}");
    println!("started_services={}", report.started_services().join(","));
    println!("completed_cleanly={}", report.completed_cleanly());
    println!("host_state={}", host.state());
    Ok(())
}

async fn run_service(smoke_test: bool) -> Result<()> {
    let mut host = build_host(smoke_test)?;
    if smoke_test {
        return run_smoke_test(host).await;
    }

    let settings = host.services().resolve::<AppSettings>()?;
    let counter = host.services().resolve::<TelemetryCounter>()?;

    tracing::info!(
        service = %settings.service.name,
        environment = %settings.service.environment,
        log_level = %settings.logging.level,
        "starting forge-native-service (press Ctrl+C to stop)"
    );
    let report = host.run_until_shutdown(ctrl_c_trigger()).await?;
    tracing::info!(
        services = ?report.started_services(),
        elapsed_ms = report.elapsed().as_millis(),
        total_ticks = counter.total_ticks(),
        "forge-native-service exited cleanly"
    );
    Ok(())
}

fn verify_config_redaction(config: &ConfigRoot) -> bool {
    let summary = config.redacted_summary();
    let api_key_redacted = summary
        .get("auth:api_key")
        .is_some_and(|val| val == REDACTED_VALUE);
    let password_redacted = summary
        .get("database:password")
        .is_some_and(|val| val == REDACTED_VALUE);
    let non_secret_visible = summary
        .get("service:environment")
        .is_some_and(|val| val == "smoke-test");
    api_key_redacted && password_redacted && non_secret_visible
}

#[tokio::main]
async fn main() -> ExitCode {
    let smoke_test = std::env::args().any(|arg| arg == "--smoke-test");
    match run_service(smoke_test).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("forge-native-service error: {err}");
            ExitCode::FAILURE
        }
    }
}
