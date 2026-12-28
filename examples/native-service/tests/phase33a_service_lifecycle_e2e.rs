//! Phase 33A production service lifecycle and UUID v7 correlation end-to-end test.
//!
//! Verifies end-to-end composition across FORGE's Rust-native production stack:
//! - [`SupervisedHost`] deterministic startup, restart policy, and strict reverse-order
//!   graceful shutdown.
//! - [`OptionsMonitor`] atomic live configuration reload with validation rollback and
//!   subscriber notification while workers are running.
//! - Keyed DI (`add_singleton_keyed`, `add_scoped_keyed`, `resolve_keyed`,
//!   `try_resolve_keyed`) with startup dependency validation.
//! - W3C `TraceContext` (`traceparent`) propagation across hosted workers via [`EventBus`]
//!   and into [`LogCorrelation`].
//! - Redacted single-line RFC 8259 JSON logging via [`format_json_log_line`].
//! - Strictly monotonic RFC 9562 [`Uuid::new_v7`] / [`MonotonicUuidV7Generator`]
//!   correlation IDs paired with [`UtcTimestamp`] RFC 3339 timestamps.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use forge_config::{ConfigBuilder, ERR_OPTIONS_VALIDATION, OptionsMonitor};
use forge_di::ServiceCollection;
use forge_foundation::{
    ForgeError, MonotonicUuidV7Generator, Result, UtcTimestamp, Uuid, UuidVariant, os_random_array,
};
use forge_hosting::{
    BackgroundService, BackpressurePolicy, BoxFuture, DeterministicSleeper, EventBus, HostState,
    RestartPolicy, ServiceContext, SupervisedHostBuilder, TopicPattern, WorkerTerminalState,
};
use forge_logging::{
    LogCorrelation, LogLevel, REDACTED_VALUE, format_json_log_line, with_captured_logs,
};
use serde::Deserialize;
use tokio::sync::watch;

const BASE_TIMESTAMP_MS: u64 = 1_766_917_200_123;

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
struct ServiceRuntimeOptions {
    environment: String,
    max_concurrency: u32,
    timeout_ms: u64,
}

fn validate_runtime_options(opts: &ServiceRuntimeOptions) -> Result<()> {
    if opts.environment.trim().is_empty() {
        return Err(ForgeError::new(
            ERR_OPTIONS_VALIDATION,
            "environment must not be empty",
        ));
    }
    if opts.max_concurrency == 0 || opts.max_concurrency > 512 {
        return Err(ForgeError::new(
            ERR_OPTIONS_VALIDATION,
            format!(
                "max_concurrency {} out of valid range 1..=512",
                opts.max_concurrency
            ),
        ));
    }
    if opts.timeout_ms < 10 {
        return Err(ForgeError::new(
            ERR_OPTIONS_VALIDATION,
            "timeout_ms must be at least 10ms",
        ));
    }
    Ok(())
}

/// Parsed W3C `TraceContext` (`traceparent` version `00`) carrier.
#[derive(Debug, Clone, PartialEq, Eq)]
struct W3cTraceContext {
    trace_id: String,
    span_id: String,
    trace_flags: String,
}

impl W3cTraceContext {
    fn new_root() -> Result<Self> {
        let trace_bytes: [u8; 16] = os_random_array()?;
        let span_bytes: [u8; 8] = os_random_array()?;
        Ok(Self {
            trace_id: encode_hex(&trace_bytes),
            span_id: encode_hex(&span_bytes),
            trace_flags: String::from("01"),
        })
    }

    fn child_span(&self) -> Result<Self> {
        let span_bytes: [u8; 8] = os_random_array()?;
        Ok(Self {
            trace_id: self.trace_id.clone(),
            span_id: encode_hex(&span_bytes),
            trace_flags: self.trace_flags.clone(),
        })
    }

    fn to_traceparent(&self) -> String {
        format!("00-{}-{}-{}", self.trace_id, self.span_id, self.trace_flags)
    }

    fn parse_traceparent(raw: &str) -> Result<Self> {
        let parts: Vec<&str> = raw.split('-').collect();
        if parts.len() != 4
            || parts[0] != "00"
            || parts[1].len() != 32
            || parts[2].len() != 16
            || parts[3].len() != 2
            || !parts[1].bytes().all(|b| b.is_ascii_hexdigit())
            || !parts[2].bytes().all(|b| b.is_ascii_hexdigit())
            || !parts[3].bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(ForgeError::foundation(
                498,
                format!("invalid W3C traceparent header: {raw}"),
            ));
        }
        Ok(Self {
            trace_id: parts[1].to_ascii_lowercase(),
            span_id: parts[2].to_ascii_lowercase(),
            trace_flags: parts[3].to_ascii_lowercase(),
        })
    }
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0x0F)]));
    }
    out
}

trait DownstreamClient: Send + Sync {
    fn target_uri(&self) -> &str;
}

struct StaticDownstreamClient(&'static str);

impl DownstreamClient for StaticDownstreamClient {
    fn target_uri(&self) -> &str {
        self.0
    }
}

struct ScopedCorrelationToken {
    correlation_id: Uuid,
    created_utc: UtcTimestamp,
}

#[derive(Debug, Clone)]
struct RecordedAuditEntry {
    worker: String,
    correlation_id: Uuid,
    traceparent: String,
    json_log_line: String,
}

struct LifecycleWorker {
    name: &'static str,
    fail_attempts: u32,
    attempts: AtomicU32,
    emit_events: bool,
    ready_tx: watch::Sender<bool>,
    shutdown_order: Arc<Mutex<Vec<String>>>,
    audit_log: Arc<Mutex<Vec<RecordedAuditEntry>>>,
}

impl LifecycleWorker {
    fn new(
        name: &'static str,
        fail_attempts: u32,
        emit_events: bool,
        ready_tx: watch::Sender<bool>,
        shutdown_order: Arc<Mutex<Vec<String>>>,
        audit_log: Arc<Mutex<Vec<RecordedAuditEntry>>>,
    ) -> Self {
        Self {
            name,
            fail_attempts,
            attempts: AtomicU32::new(0),
            emit_events,
            ready_tx,
            shutdown_order,
            audit_log,
        }
    }
}

impl BackgroundService for LifecycleWorker {
    fn name(&self) -> &str {
        self.name
    }

    fn run(&self, ctx: ServiceContext) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            let attempt = self.attempts.fetch_add(1, Ordering::SeqCst);
            if attempt < self.fail_attempts {
                return Err(ForgeError::foundation(
                    496,
                    format!("{} transient startup fault #{}", self.name, attempt + 1),
                ));
            }

            // Resolve Keyed DI singleton clients + OptionsMonitor + EventBus.
            let ledger = ctx
                .services()
                .resolve_keyed::<dyn DownstreamClient + Send + Sync>("ledger")?;
            let billing = ctx
                .services()
                .resolve_keyed::<dyn DownstreamClient + Send + Sync>("billing")?;
            let missing = ctx
                .services()
                .try_resolve_keyed::<dyn DownstreamClient + Send + Sync>("unregistered")?;
            assert_eq!(ledger.target_uri(), "https://ledger.internal.forge");
            assert_eq!(billing.target_uri(), "https://billing.internal.forge");
            assert!(missing.is_none());

            let options = ctx
                .services()
                .resolve::<OptionsMonitor<ServiceRuntimeOptions>>()?;
            let bus = ctx.services().resolve::<EventBus>()?;

            if self.emit_events {
                let root_trace = W3cTraceContext::new_root()?;
                for idx in 0_u32..4 {
                    // Each request gets a fresh DI scope resolving a keyed scoped UUID v7 correlation token.
                    let scope = ctx.create_scope();
                    let token = scope.resolve_keyed::<ScopedCorrelationToken>("request")?;
                    let same_scope_token =
                        scope.resolve_keyed::<ScopedCorrelationToken>("request")?;
                    assert_eq!(token.correlation_id, same_scope_token.correlation_id);
                    assert_eq!(token.correlation_id.version(), 7);
                    assert_eq!(token.correlation_id.variant(), UuidVariant::Rfc9562);

                    let child_trace = root_trace.child_span()?;
                    let traceparent = child_trace.to_traceparent();

                    let mut headers = BTreeMap::new();
                    headers.insert(String::from("traceparent"), traceparent.clone());
                    headers.insert(
                        String::from("correlation_id"),
                        token.correlation_id.to_hyphenated_string(),
                    );
                    bus.publish(
                        "orders.processed",
                        format!("order-{idx}:{}", token.correlation_id).into_bytes(),
                        headers,
                    )?;

                    let snap = options.current();
                    let correlation_id_str = token.correlation_id.to_hyphenated_string();
                    let created_rfc3339 = token.created_utc.to_rfc3339();
                    let ((), captured) = with_captured_logs(LogLevel::Info, || {
                        tracing::info!(
                            worker = self.name,
                            environment = %snap.environment,
                            max_concurrency = snap.max_concurrency,
                            correlation_id = %correlation_id_str,
                            timestamp_utc = %created_rfc3339,
                            Password = "prod-db-password-999",
                            client_secret = "svc-oauth-secret-xyz",
                            access_token = "tok_live_phase33a",
                            Authorization = "Bearer jwt.phase33a.secret",
                            api_key = "ak_phase33a_secret",
                            cookie = "sid=phase33a_cookie",
                            "processed correlated service operation"
                        );
                    });
                    assert_eq!(captured.len(), 1);
                    let log_corr = LogCorrelation::new()
                        .with_service("forge-native-service")
                        .with_trace_id(child_trace.trace_id.clone())
                        .with_span_id(child_trace.span_id.clone());
                    let json_line = format_json_log_line(&captured[0], &log_corr);

                    self.audit_log
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .push(RecordedAuditEntry {
                            worker: self.name.to_owned(),
                            correlation_id: token.correlation_id,
                            traceparent,
                            json_log_line: json_line,
                        });
                }
            }

            let _ = self.ready_tx.send(true);
            ctx.shutdown_token().cancelled().await;
            self.shutdown_order
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(self.name.to_owned());
            Ok(())
        })
    }
}

fn configure_phase33a_services(
    services: &mut ServiceCollection,
    monitor: OptionsMonitor<ServiceRuntimeOptions>,
    id_gen: Arc<MonotonicUuidV7Generator>,
    bus: Arc<EventBus>,
) -> Result<()> {
    services.add_singleton_instance(Arc::new(monitor));
    services.add_singleton_instance(id_gen);
    services.add_singleton_instance(bus);

    services.add_singleton_keyed::<dyn DownstreamClient + Send + Sync, _>("ledger", |_sp| {
        let client: Arc<dyn DownstreamClient + Send + Sync> =
            Arc::new(StaticDownstreamClient("https://ledger.internal.forge"));
        Ok(client)
    })?;
    services.add_singleton_keyed::<dyn DownstreamClient + Send + Sync, _>("billing", |_sp| {
        let client: Arc<dyn DownstreamClient + Send + Sync> =
            Arc::new(StaticDownstreamClient("https://billing.internal.forge"));
        Ok(client)
    })?;
    services.add_scoped_keyed::<ScopedCorrelationToken, _>("request", |sp| {
        let generator = sp.resolve::<MonotonicUuidV7Generator>()?;
        let correlation_id = generator.next_v7(BASE_TIMESTAMP_MS)?;
        let ts_ms = correlation_id
            .timestamp_millis_v7()
            .ok_or_else(|| ForgeError::foundation(497, "expected RFC 9562 UUID v7 timestamp"))?;
        let ts_i64 = i64::try_from(ts_ms)
            .map_err(|_| ForgeError::foundation(497, "UUID v7 timestamp overflowed i64"))?;
        let created_utc = UtcTimestamp::from_unix_millis(ts_i64)?;
        Ok(Arc::new(ScopedCorrelationToken {
            correlation_id,
            created_utc,
        }))
    })?;
    services
        .declare_keyed_dependency::<ScopedCorrelationToken, MonotonicUuidV7Generator>("request")?;
    Ok(())
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn phase33a_production_service_lifecycle_and_uuidv7_correlation_e2e() -> Result<()> {
    let initial_cfg = ConfigBuilder::new()
        .add_json_str(
            r#"{
                "runtime": {
                    "environment": "staging",
                    "max_concurrency": 32,
                    "timeout_ms": 1500
                }
            }"#,
        )
        .build()?;
    let monitor =
        OptionsMonitor::from_config_section(&initial_cfg, "runtime", validate_runtime_options)?;
    assert_eq!(monitor.generation(), 0);
    assert_eq!(monitor.current().environment, "staging");

    let reload_events: Arc<Mutex<Vec<(String, u32, u64)>>> = Arc::new(Mutex::new(Vec::new()));
    let reload_events_ref = Arc::clone(&reload_events);
    let _sub = monitor.on_change(move |opts, generation| {
        reload_events_ref
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((opts.environment.clone(), opts.max_concurrency, generation));
    });

    // Set up EventBus with a subscriber capturing propagated W3C traceparent headers.
    let bus = Arc::new(EventBus::new());
    let received_traces: Arc<Mutex<Vec<(String, String)>>> = Arc::new(Mutex::new(Vec::new()));
    let traces_ref = Arc::clone(&received_traces);
    let _bus_sub = bus.subscribe(
        "orders-audit-consumer",
        TopicPattern::parse("orders.*")?,
        16,
        BackpressurePolicy::RejectFull,
        0,
        move |env| {
            let traceparent = env.traceparent().unwrap_or_default().to_owned();
            let corr = env.header("correlation_id").unwrap_or_default().to_owned();
            traces_ref
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push((traceparent, corr));
            Ok(())
        },
    )?;

    let id_gen = Arc::new(MonotonicUuidV7Generator::new());
    let sleeper = DeterministicSleeper::new();
    let shutdown_order = Arc::new(Mutex::new(Vec::new()));
    let audit_log = Arc::new(Mutex::new(Vec::new()));

    let (reloader_tx, mut reloader_rx) = watch::channel(false);
    let (processor_tx, mut processor_rx) = watch::channel(false);
    let (exporter_tx, mut exporter_rx) = watch::channel(false);

    let monitor_for_host = monitor.clone();
    let bus_for_host = Arc::clone(&bus);
    let gen_for_host = Arc::clone(&id_gen);

    let s1 = Arc::clone(&shutdown_order);
    let s2 = Arc::clone(&shutdown_order);
    let s3 = Arc::clone(&shutdown_order);
    let a1 = Arc::clone(&audit_log);
    let a2 = Arc::clone(&audit_log);
    let a3 = Arc::clone(&audit_log);

    let mut host = SupervisedHostBuilder::new()
        .with_sleeper(sleeper.clone())
        .with_shutdown_timeout(Duration::from_secs(3))
        .try_configure_services(move |services, _cfg| {
            configure_phase33a_services(services, monitor_for_host, gen_for_host, bus_for_host)
        })
        .add_worker(RestartPolicy::Never, move |_sp| {
            Ok(LifecycleWorker::new(
                "config-reloader",
                0,
                false,
                reloader_tx,
                s1,
                a1,
            ))
        })
        .add_worker(
            RestartPolicy::OnFailure {
                max_restarts: 2,
                backoff_ms: 15,
            },
            move |_sp| {
                Ok(LifecycleWorker::new(
                    "order-processor",
                    1,
                    true,
                    processor_tx,
                    s2,
                    a2,
                ))
            },
        )
        .add_worker(RestartPolicy::Never, move |_sp| {
            Ok(LifecycleWorker::new(
                "metrics-exporter",
                0,
                false,
                exporter_tx,
                s3,
                a3,
            ))
        })
        .build()?;

    // Drive live OptionsMonitor reload while supervised workers are up, then trigger clean shutdown.
    let reload_monitor = monitor.clone();
    let report = host
        .run_until_shutdown(async move {
            let _ = reloader_rx.wait_for(|ready| *ready).await;
            let _ = processor_rx.wait_for(|ready| *ready).await;
            let _ = exporter_rx.wait_for(|ready| *ready).await;

            // Valid live reload from updated ConfigRoot.
            let updated_cfg = ConfigBuilder::new()
                .add_json_str(
                    r#"{
                        "runtime": {
                            "environment": "production",
                            "max_concurrency": 128,
                            "timeout_ms": 2000
                        }
                    }"#,
                )
                .build();
            assert!(updated_cfg.is_ok());
            if let Ok(cfg) = updated_cfg {
                let gen_res = reload_monitor.reload_from_config_section(&cfg, "runtime");
                assert_eq!(gen_res.ok(), Some(1));
            }

            // Invalid live reload must be rejected while preserving production snapshot intact.
            let invalid = reload_monitor.reload(ServiceRuntimeOptions {
                environment: String::from("broken"),
                max_concurrency: 0,
                timeout_ms: 5,
            });
            assert_eq!(
                invalid.err().map(|e| e.code()),
                Some(ERR_OPTIONS_VALIDATION)
            );
        })
        .await?;

    // 1. SupervisedHost lifecycle + reverse-order graceful shutdown assertions.
    assert!(report.completed_cleanly());
    assert_eq!(host.state(), HostState::Stopped);
    assert_eq!(
        report.startup_order(),
        &["config-reloader", "order-processor", "metrics-exporter"]
    );
    assert_eq!(
        report.shutdown_order(),
        &["metrics-exporter", "order-processor", "config-reloader"]
    );
    assert_eq!(
        *shutdown_order
            .lock()
            .unwrap_or_else(PoisonError::into_inner),
        vec!["metrics-exporter", "order-processor", "config-reloader"]
    );
    assert_eq!(sleeper.recorded_delays(), vec![Duration::from_millis(15)]);
    assert!(report.worker("order-processor").is_some_and(|w| {
        w.restart_count() == 1 && w.terminal_state() == WorkerTerminalState::Stopped
    }));

    // 2. OptionsMonitor live reload assertions.
    assert_eq!(monitor.generation(), 1);
    assert_eq!(monitor.current().environment, "production");
    assert_eq!(monitor.current().max_concurrency, 128);
    assert_eq!(
        *reload_events.lock().unwrap_or_else(PoisonError::into_inner),
        vec![(String::from("production"), 128, 1)]
    );

    // 3. Dispatch EventBus and verify W3C TraceContext propagation + monotonic UUID v7 IDs.
    let dispatch = bus.drain();
    assert_eq!(dispatch.delivered, 4);
    assert_eq!(dispatch.dead_lettered, 0);

    let audit_entries = audit_log
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    assert_eq!(audit_entries.len(), 4);

    let delivered = received_traces
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    assert_eq!(delivered.len(), 4);

    let first_trace = W3cTraceContext::parse_traceparent(&delivered[0].0)?;
    let mut prev_id: Option<Uuid> = None;
    let mut prev_span_ids = Vec::new();
    let expected_rfc3339 = UtcTimestamp::from_unix_millis(
        i64::try_from(BASE_TIMESTAMP_MS)
            .map_err(|_| ForgeError::foundation(497, "timestamp conversion failed"))?,
    )?
    .to_rfc3339();

    for (entry, (delivered_tp, delivered_corr)) in audit_entries.iter().zip(delivered.iter()) {
        assert_eq!(entry.worker, "order-processor");
        assert_eq!(entry.correlation_id.version(), 7);
        assert_eq!(entry.correlation_id.variant(), UuidVariant::Rfc9562);
        assert_eq!(
            entry.correlation_id.timestamp_millis_v7(),
            Some(BASE_TIMESTAMP_MS)
        );
        assert_eq!(entry.correlation_id.to_hyphenated_string(), *delivered_corr);
        assert_eq!(entry.traceparent, *delivered_tp);

        // Strict monotonic byte and string order within the exact same millisecond.
        if let Some(prev) = prev_id {
            assert!(entry.correlation_id > prev);
            assert!(entry.correlation_id.to_hyphenated_string() > prev.to_hyphenated_string());
        }
        prev_id = Some(entry.correlation_id);

        // W3C TraceContext shares trace_id across child spans with unique span_ids.
        let parsed_tp = W3cTraceContext::parse_traceparent(delivered_tp)?;
        assert_eq!(parsed_tp.trace_id, first_trace.trace_id);
        assert!(!prev_span_ids.contains(&parsed_tp.span_id));
        prev_span_ids.push(parsed_tp.span_id.clone());

        // 4. Redacted JSON log line verification (correlation + UTC timestamp + zero secret leaks).
        assert!(!entry.json_log_line.contains('\n'));
        assert!(
            entry
                .json_log_line
                .contains("\"service\":\"forge-native-service\"")
        );
        assert!(
            entry
                .json_log_line
                .contains(&format!("\"trace_id\":\"{}\"", parsed_tp.trace_id))
        );
        assert!(
            entry
                .json_log_line
                .contains(&format!("\"span_id\":\"{}\"", parsed_tp.span_id))
        );
        assert!(
            entry
                .json_log_line
                .contains(&format!("\"correlation_id\":\"{delivered_corr}\""))
        );
        assert!(
            entry
                .json_log_line
                .contains(&format!("\"timestamp_utc\":\"{expected_rfc3339}\""))
        );

        for secret_key in [
            "Password",
            "client_secret",
            "access_token",
            "Authorization",
            "api_key",
            "cookie",
        ] {
            assert!(
                entry
                    .json_log_line
                    .contains(&format!("\"{secret_key}\":\"{REDACTED_VALUE}\"")),
                "expected redacted field {secret_key} in {}",
                entry.json_log_line
            );
        }
        for secret_val in [
            "prod-db-password-999",
            "svc-oauth-secret-xyz",
            "tok_live_phase33a",
            "Bearer jwt.phase33a.secret",
            "ak_phase33a_secret",
            "phase33a_cookie",
        ] {
            assert!(
                !entry.json_log_line.contains(secret_val),
                "leaked secret `{secret_val}` in {}",
                entry.json_log_line
            );
        }
    }

    // Standalone Uuid::new_v7 check confirming exact timestamp preservation.
    let standalone = Uuid::new_v7(BASE_TIMESTAMP_MS + 42)?;
    assert_eq!(standalone.version(), 7);
    assert_eq!(standalone.variant(), UuidVariant::Rfc9562);
    assert_eq!(
        standalone.timestamp_millis_v7(),
        Some(BASE_TIMESTAMP_MS + 42)
    );
    assert!(standalone > audit_entries[3].correlation_id);

    Ok(())
}
