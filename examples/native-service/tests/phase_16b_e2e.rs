//! Phase 16B end-to-end integration tests for FORGE's Rust-native Generic Host,
//! `OptionsMonitor` atomic live reload, Keyed/Multi DI + startup captive-dependency
//! validation, supervised background workers with deterministic restart & reverse-order
//! graceful shutdown, and redacted structured JSON logging.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use forge_config::{ConfigBuilder, ERR_OPTIONS_VALIDATION, OptionsMonitor};
use forge_di::{ERR_CAPTIVE_DEPENDENCY, ERR_INVALID_SERVICE_KEY, ServiceCollection};
use forge_foundation::{ForgeError, Result};
use forge_hosting::{
    BackgroundService, BoxFuture, DeterministicSleeper, HostState, RestartPolicy, ServiceContext,
    SupervisedHostBuilder, WorkerTerminalState,
};
use forge_logging::{
    LogCorrelation, LogLevel, REDACTED_VALUE, format_json_log_line, with_captured_logs,
};
use serde::Deserialize;
use tokio::sync::watch;

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
struct PipelineOptions {
    max_batch_size: u32,
    region: String,
}

fn validate_pipeline_options(opts: &PipelineOptions) -> Result<()> {
    if opts.max_batch_size == 0 || opts.max_batch_size > 1_000 {
        return Err(ForgeError::new(
            ERR_OPTIONS_VALIDATION,
            format!(
                "max_batch_size {} out of range 1..=1000",
                opts.max_batch_size
            ),
        ));
    }
    if opts.region.trim().is_empty() {
        return Err(ForgeError::new(
            ERR_OPTIONS_VALIDATION,
            "region must not be blank",
        ));
    }
    Ok(())
}

trait PipelineHook: Send + Sync {
    fn stage_name(&self) -> &str;
}

struct NamedHook(&'static str);

impl PipelineHook for NamedHook {
    fn stage_name(&self) -> &str {
        self.0
    }
}

trait RegionClient: Send + Sync {
    fn endpoint(&self) -> &str;
}

struct StaticRegionClient(&'static str);

impl RegionClient for StaticRegionClient {
    fn endpoint(&self) -> &str {
        self.0
    }
}

struct ScopedCorrelation;

struct SupervisedPipelineWorker {
    name: &'static str,
    fail_before_ready: u32,
    attempts: AtomicU32,
    ready_tx: watch::Sender<bool>,
    shutdown_events: Arc<Mutex<Vec<String>>>,
}

impl SupervisedPipelineWorker {
    fn new(
        name: &'static str,
        fail_before_ready: u32,
        ready_tx: watch::Sender<bool>,
        shutdown_events: Arc<Mutex<Vec<String>>>,
    ) -> Self {
        Self {
            name,
            fail_before_ready,
            attempts: AtomicU32::new(0),
            ready_tx,
            shutdown_events,
        }
    }
}

impl BackgroundService for SupervisedPipelineWorker {
    fn name(&self) -> &str {
        self.name
    }

    fn run(&self, ctx: ServiceContext) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            let attempt = self.attempts.fetch_add(1, Ordering::SeqCst);
            if attempt < self.fail_before_ready {
                return Err(ForgeError::foundation(
                    495,
                    format!("{} transient fault on attempt {}", self.name, attempt + 1),
                ));
            }

            // Exercise keyed DI, multi-registration DI, and OptionsMonitor from inside the worker.
            let primary = ctx
                .services()
                .resolve_keyed::<dyn RegionClient + Send + Sync>("primary")?;
            let hooks = ctx
                .services()
                .resolve_all::<dyn PipelineHook + Send + Sync>()?;
            let monitor = ctx
                .services()
                .resolve::<OptionsMonitor<PipelineOptions>>()?;
            assert_eq!(primary.endpoint(), "https://us-east.forge.local");
            assert_eq!(hooks.len(), 3);
            assert!(monitor.current().max_batch_size > 0);

            let _ = self.ready_tx.send(true);
            ctx.shutdown_token().cancelled().await;
            self.shutdown_events
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(self.name.to_owned());
            Ok(())
        })
    }
}

#[test]
fn options_monitor_and_di_startup_validation_e2e() -> Result<()> {
    let initial_cfg = ConfigBuilder::new()
        .add_json_str(r#"{"pipeline": {"max_batch_size": 100, "region": "us-east"}}"#)
        .build()?;
    let monitor =
        OptionsMonitor::from_config_section(&initial_cfg, "pipeline", validate_pipeline_options)?;
    assert_eq!(monitor.generation(), 0);
    assert_eq!(monitor.current().max_batch_size, 100);

    let reload_history: Arc<Mutex<Vec<(u32, u64)>>> = Arc::new(Mutex::new(Vec::new()));
    let history_ref = Arc::clone(&reload_history);
    let subscription = monitor.on_change(move |opts, generation| {
        history_ref
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((opts.max_batch_size, generation));
    });

    assert_eq!(
        monitor.reload(PipelineOptions {
            max_batch_size: 250,
            region: "eu-central".to_owned(),
        })?,
        1
    );

    // Invalid reload fails cleanly and preserves the last known-good snapshot intact.
    let invalid = monitor.reload(PipelineOptions {
        max_batch_size: 0,
        region: "broken".to_owned(),
    });
    assert_eq!(
        invalid.err().map(|e| e.code()),
        Some(ERR_OPTIONS_VALIDATION)
    );
    assert_eq!(monitor.current().max_batch_size, 250);
    assert_eq!(monitor.generation(), 1);

    // Dropping subscription cleanly unregisters without panicking.
    drop(subscription);
    assert_eq!(monitor.subscriber_count(), 0);
    assert_eq!(
        monitor.reload(PipelineOptions {
            max_batch_size: 500,
            region: "ap-south".to_owned(),
        })?,
        2
    );
    assert_eq!(
        *reload_history
            .lock()
            .unwrap_or_else(PoisonError::into_inner),
        vec![(250, 1)]
    );

    // Startup captive-dependency validation rejects Singleton -> Scoped before serving.
    let mut bad_services = ServiceCollection::new();
    bad_services
        .add_scoped::<ScopedCorrelation, _>(|_sp| Ok(Arc::new(ScopedCorrelation)))
        .add_singleton::<StaticRegionClient, _>(|_sp| Ok(Arc::new(StaticRegionClient("bad"))))
        .declare_dependency::<StaticRegionClient, ScopedCorrelation>();
    assert_eq!(
        bad_services.validate().err().map(|e| e.code()),
        Some(ERR_CAPTIVE_DEPENDENCY)
    );
    assert_eq!(
        bad_services
            .add_singleton_keyed::<StaticRegionClient, _>("", |_sp| {
                Ok(Arc::new(StaticRegionClient("empty")))
            })
            .err()
            .map(|e| e.code()),
        Some(ERR_INVALID_SERVICE_KEY)
    );
    Ok(())
}

fn register_pipeline_services(
    services: &mut ServiceCollection,
    monitor: OptionsMonitor<PipelineOptions>,
) -> Result<()> {
    services.add_singleton_instance(Arc::new(monitor));
    services.add_singleton_keyed::<dyn RegionClient + Send + Sync, _>("primary", |_sp| {
        let client: Arc<dyn RegionClient + Send + Sync> =
            Arc::new(StaticRegionClient("https://us-east.forge.local"));
        Ok(client)
    })?;
    services.add_singleton_keyed::<dyn RegionClient + Send + Sync, _>("secondary", |_sp| {
        let client: Arc<dyn RegionClient + Send + Sync> =
            Arc::new(StaticRegionClient("https://eu-central.forge.local"));
        Ok(client)
    })?;
    services
        .add_collection_singleton_instance::<dyn PipelineHook + Send + Sync>(Arc::new(NamedHook(
            "ingest",
        )))
        .add_collection_singleton_instance::<dyn PipelineHook + Send + Sync>(Arc::new(NamedHook(
            "transform",
        )))
        .add_collection_singleton_instance::<dyn PipelineHook + Send + Sync>(Arc::new(NamedHook(
            "publish",
        )));
    Ok(())
}

#[tokio::test]
async fn supervised_host_keyed_multi_di_restart_and_reverse_shutdown_e2e() -> Result<()> {
    let monitor = OptionsMonitor::new(
        PipelineOptions {
            max_batch_size: 250,
            region: "us-east".to_owned(),
        },
        validate_pipeline_options,
    )?;

    let sleeper = DeterministicSleeper::new();
    let shutdown_events = Arc::new(Mutex::new(Vec::new()));
    let (watcher_tx, mut watcher_rx) = watch::channel(false);
    let (processor_tx, mut processor_rx) = watch::channel(false);
    let (flusher_tx, mut flusher_rx) = watch::channel(false);

    let watcher_events = Arc::clone(&shutdown_events);
    let processor_events = Arc::clone(&shutdown_events);
    let flusher_events = Arc::clone(&shutdown_events);

    let mut host = SupervisedHostBuilder::new()
        .with_sleeper(sleeper.clone())
        .with_shutdown_timeout(Duration::from_secs(2))
        .try_configure_services(move |services, _cfg| register_pipeline_services(services, monitor))
        .add_worker(RestartPolicy::Never, move |_sp| {
            Ok(SupervisedPipelineWorker::new(
                "config-watcher",
                0,
                watcher_tx,
                watcher_events,
            ))
        })
        .add_worker(
            RestartPolicy::OnFailure {
                max_restarts: 3,
                backoff_ms: 25,
            },
            move |_sp| {
                Ok(SupervisedPipelineWorker::new(
                    "flaky-processor",
                    2,
                    processor_tx,
                    processor_events,
                ))
            },
        )
        .add_worker(RestartPolicy::Never, move |_sp| {
            Ok(SupervisedPipelineWorker::new(
                "metrics-flusher",
                0,
                flusher_tx,
                flusher_events,
            ))
        })
        .build()?;

    let hooks = host
        .services()
        .resolve_all::<dyn PipelineHook + Send + Sync>()?;
    let hook_names: Vec<&str> = hooks.iter().map(|h| h.stage_name()).collect();
    assert_eq!(hook_names, vec!["ingest", "transform", "publish"]);
    assert_eq!(
        host.services()
            .resolve_keyed::<dyn RegionClient + Send + Sync>("secondary")?
            .endpoint(),
        "https://eu-central.forge.local"
    );

    let report = host
        .run_until_shutdown(async move {
            let _ = watcher_rx.wait_for(|ready| *ready).await;
            let _ = processor_rx.wait_for(|ready| *ready).await;
            let _ = flusher_rx.wait_for(|ready| *ready).await;
        })
        .await?;

    assert!(report.completed_cleanly());
    assert_eq!(host.state(), HostState::Stopped);
    assert_eq!(
        report.startup_order(),
        &["config-watcher", "flaky-processor", "metrics-flusher"]
    );
    assert_eq!(
        report.shutdown_order(),
        &["metrics-flusher", "flaky-processor", "config-watcher"]
    );
    assert_eq!(
        *shutdown_events
            .lock()
            .unwrap_or_else(PoisonError::into_inner),
        vec!["metrics-flusher", "flaky-processor", "config-watcher"]
    );
    assert_eq!(
        sleeper.recorded_delays(),
        vec![Duration::from_millis(25), Duration::from_millis(25)]
    );
    assert!(report.worker("flaky-processor").is_some_and(|worker| {
        worker.restart_count() == 2 && worker.terminal_state() == WorkerTerminalState::Stopped
    }));
    Ok(())
}

#[test]
fn redacted_structured_json_logging_e2e() {
    let ((), captured) = with_captured_logs(LogLevel::Info, || {
        tracing::info!(
            region = "ap-south",
            batch_size = 500_u32,
            Password = "db-secret-password",
            client_secret = "oauth-secret-value",
            refresh_token = "tok_refresh_xyz",
            Authorization = "Bearer secret.jwt.token",
            API_KEY = "forge_api_key_secret",
            cookie = "sid=secret_cookie",
            "pipeline batch completed"
        );
    });
    assert_eq!(captured.len(), 1);
    let correlation = LogCorrelation::new()
        .with_service("forge-native-service")
        .with_trace_id("4bf92f3577b34da6a3ce929d0e0e4736")
        .with_span_id("00f067aa0ba902b7");
    let json_line = format_json_log_line(&captured[0], &correlation);

    assert!(json_line.contains("\"service\":\"forge-native-service\""));
    assert!(json_line.contains("\"trace_id\":\"4bf92f3577b34da6a3ce929d0e0e4736\""));
    assert!(json_line.contains("\"span_id\":\"00f067aa0ba902b7\""));
    assert!(json_line.contains("\"region\":\"ap-south\""));
    assert!(json_line.contains("\"batch_size\":\"500\""));
    for key in [
        "Password",
        "client_secret",
        "refresh_token",
        "Authorization",
        "API_KEY",
        "cookie",
    ] {
        assert!(json_line.contains(&format!("\"{key}\":\"{REDACTED_VALUE}\"")));
    }
    for leaked in [
        "db-secret-password",
        "oauth-secret-value",
        "tok_refresh_xyz",
        "Bearer secret.jwt.token",
        "forge_api_key_secret",
        "sid=secret_cookie",
    ] {
        assert!(!json_line.contains(leaked), "leaked secret: {leaked}");
    }
}
